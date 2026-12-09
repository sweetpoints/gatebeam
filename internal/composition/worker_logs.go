package composition

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability"
	"gatebeam/internal/modules/observability/application/ingest"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/modules/observability/infrastructure/logfile"
	observabilitypg "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/jobs"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"time"
)

// runLogWorker owns an independent bounded loop. It never claims edge or
// certificate jobs and never delays health/DNS checks. Volumes are process config.
func runLogWorker(ctx context.Context, cfg bootstrap.Config, p *pgxpool.Pool) error {
	w := newLogWorker(cfg, p)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			w.pass(ctx, now)
		}
	}
}

// logWorker is what runLogWorker keeps from one pass to the next.
type logWorker struct {
	p     *pgxpool.Pool
	store *observabilitypg.Store
	// open opens the ingestor and the log volume for one pass.
	open func() (*ingest.Ingestor, *logfile.Source, error)
	// enqueueRotation enqueues the rotation job of the minute key.
	enqueueRotation            func(ctx context.Context, key string) error
	lastDiagnostic, nextRotate time.Time
	cursor                     int
	// spoolFull is set when a batch fails on the spool budget, and cleared
	// when a batch commits. A failed batch stays unread, so a later pass
	// retries it.
	spoolFull bool
	// capacityAlert is the state this worker last set through
	// Store.CapacityAlert, true for firing; nil until such a call succeeds.
	capacityAlert *bool
}

func newLogWorker(cfg bootstrap.Config, p *pgxpool.Pool) *logWorker {
	logs, spool := cfg.LogDirectory, cfg.LogSpoolDirectory
	if logs == "" {
		logs = "/var/lib/gatebeam/logs"
	}
	if spool == "" {
		spool = "/var/lib/gatebeam/spool"
	}
	w := &logWorker{p: p, store: observabilitypg.New()}
	w.open = func() (*ingest.Ingestor, *logfile.Source, error) {
		return observability.NewIngestor(p, logs, spool)
	}
	w.enqueueRotation = func(ctx context.Context, key string) error {
		_, e := jobs.New(p).Enqueue(ctx, "deployment.rotate_logs", key, json.RawMessage(`{}`))
		return e
	}
	if cfg.RuntimeProtocol == 1 {
		w.store = observabilitypg.NewNode(cfg.NodeID)
		w.open = func() (*ingest.Ingestor, *logfile.Source, error) {
			return observability.NewNodeIngestor(p, logs, spool, cfg.NodeID)
		}
		w.enqueueRotation = func(ctx context.Context, key string) error {
			return postgres.NewRunner(p).Within(ctx, func(sc transaction.Scope) error {
				_, e := jobs.New(p).EnqueueTargetWithin(sc, "deployment.node.rotate_logs.v1", key, json.RawMessage(`{}`), jobs.ClaimTarget{NodeID: cfg.NodeID, Epoch: cfg.NodeEpoch})
				return e
			})
		}
	}
	return w
}

// pass is one tick of the log worker at now. It passes the next of the
// segments that Unread returns, in turn, to Ingest, and, unless the pass has
// failed by then, enqueues the rotation job at most once a minute. The byte
// budget stops neither; the entry budget stops both. local-logs is not ready
// after a pass that fails before or while it ingests, as one over the entry
// budget does, nor while a batch has failed on the spool budget with none
// committed since. The node's capacity alert fires while the volume is over
// either budget or that spool condition holds, and resolves on a pass that
// lists the volume and finds neither. At most one failure diagnostic is
// written a minute.
func (w *logWorker) pass(ctx context.Context, now time.Time) {
	step, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	listed, overBytes, overEntries := false, false, false
	collector, source, e := w.open()
	if e == nil {
		var segments []domain.Segment
		segments, overBytes, e = source.List(step)
		listed, overEntries = e == nil, errors.Is(e, domain.ErrCapacity)
		if e == nil {
			segments, e = collector.Unread(step, segments)
		}
		if e == nil && len(segments) > 0 {
			w.cursor %= len(segments)
			var batch domain.Batch
			batch, e = collector.Ingest(step, segments[w.cursor])
			w.cursor++
			if errors.Is(e, domain.ErrCapacity) {
				w.spoolFull = true
			} else if e == nil && batch.ID != "" {
				w.spoolFull = false
			}
		}
		source.Close()
	}
	workerComponentReady(ctx, e == nil && !w.spoolFull)
	if overBytes || overEntries || w.spoolFull {
		w.setCapacityAlert(step, true)
	} else if listed {
		w.setCapacityAlert(step, false)
	}
	if e == nil && now.After(w.nextRotate) {
		e = w.enqueueRotation(step, "observability/"+now.UTC().Truncate(time.Minute).Format(time.RFC3339))
		if e == nil {
			w.nextRotate = now.Add(time.Minute)
		}
	}
	reason := ""
	if e != nil {
		reason = "ingest_unavailable"
		if errors.Is(e, domain.ErrCapacity) {
			reason = "capacity"
		}
		if errors.Is(e, domain.ErrSourceChanged) {
			reason = "source_changed"
		}
	} else if overBytes {
		reason = "capacity"
	}
	if reason != "" && ctx.Err() == nil && now.Sub(w.lastDiagnostic) >= time.Minute {
		// Fixed reason only. File names, raw errors and input records are excluded.
		if reason == "capacity" {
			_ = w.store.CapacityFailure(step, w.p, now)
		} else {
			_ = w.store.Failure(step, w.p, reason, now)
		}
		fmt.Fprintf(os.Stderr, "{\"component\":\"log_worker\",\"reason\":%q}\n", reason)
		w.lastDiagnostic = now
	}
}

// setCapacityAlert fires the node's capacity alert when firing is true, and
// otherwise resolves it, unless this worker already set that state.
func (w *logWorker) setCapacityAlert(ctx context.Context, firing bool) {
	if w.capacityAlert != nil && *w.capacityAlert == firing {
		return
	}
	if w.store.CapacityAlert(ctx, w.p, firing) == nil {
		w.capacityAlert = &firing
	}
}
