//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability"
	"gatebeam/internal/modules/observability/application/archive"
	"gatebeam/internal/modules/observability/application/ingest"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/modules/observability/infrastructure/logfile"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/jobs"
	"gatebeam/internal/platform/lifecycle"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// retirementRecord is one complete access-log record in the edge log format.
const retirementRecord = `{"schema_version":1,"site_id":"11111111-1111-4111-8111-111111111111","request_id":"0123456789abcdef0123456789abcdef","time":"2026-11-07T00:00:00Z","route":"-1","method":"GET","status":200,"bytes_sent":5,"request_time":"0.001"}` + "\n"

const retirementNode = "22222222-2222-4222-8222-222222222222"

// acknowledgingArchive stands in for the remote archive store: it acknowledges
// every upload with exactly the batch's objects.
type acknowledgingArchive struct{}

func (acknowledgingArchive) Upload(_ context.Context, b domain.Batch) (domain.Manifest, error) {
	return domain.Manifest{BatchID: b.ID, Objects: b.Objects}, nil
}
func (acknowledgingArchive) Cleanup(domain.Object) error                 { return nil }
func (acknowledgingArchive) Delete(context.Context, domain.Object) error { return nil }

// retirementVolume is a log volume with its spool and database, run through
// the real ingestion, archive and retirement code. A node volume is stamped
// for node; a legacy volume (node "") is not.
type retirementVolume struct {
	t           *testing.T
	p           *pgxpool.Pool
	logs, spool string
	node        string
	// When positive, maxFiles and maxBytes replace the default entry and byte
	// budgets of every source that open returns, and spoolMaxFiles the entry
	// budget of the spool of a log worker that worker returns.
	maxFiles      int
	maxBytes      int64
	spoolMaxFiles int
}

func newRetirementVolume(t *testing.T, node string) *retirementVolume {
	t.Helper()
	v := &retirementVolume{t: t, p: testkit.Postgres(t), logs: t.TempDir(), spool: t.TempDir(), node: node}
	if node != "" {
		if e := logfile.InitializeNodeVolume(v.logs, node); e != nil {
			t.Fatal(e)
		}
	}
	return v
}

// defaultLogBudgets returns the byte and entry budgets a newly opened log
// volume has.
func defaultLogBudgets(t *testing.T) (int64, int) {
	t.Helper()
	s, e := logfile.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	return s.MaxBytes, s.MaxFiles
}

func (v *retirementVolume) store() *repo.Store {
	if v.node == "" {
		return repo.New()
	}
	return repo.NewNode(v.node)
}

// open opens the volume as the archive worker does, with the budgets of v.
func (v *retirementVolume) open() (*logfile.Source, error) {
	var s *logfile.Source
	var e error
	if v.node == "" {
		s, e = logfile.Open(v.logs)
	} else {
		s, e = logfile.OpenNode(v.logs, v.node)
	}
	if e != nil {
		return nil, e
	}
	if v.maxFiles > 0 {
		s.MaxFiles = v.maxFiles
	}
	if v.maxBytes > 0 {
		s.MaxBytes = v.maxBytes
	}
	return s, nil
}

// retire runs one retirement pass of the archive worker over the volume.
func (v *retirementVolume) retire() error {
	return retireSources(v.t.Context(), postgres.NewRunner(v.p), v.store(), func() (retirementSource, error) {
		s, e := v.open()
		if e != nil {
			return nil, e
		}
		return s, nil
	})
}

// write writes content to the log file name and, when closed is true, creates
// its zero-byte .closed marker.
func (v *retirementVolume) write(name, content string, closed bool) {
	v.t.Helper()
	if e := os.WriteFile(filepath.Join(v.logs, name), []byte(content), 0600); e != nil {
		v.t.Fatal(e)
	}
	if closed {
		if e := os.WriteFile(filepath.Join(v.logs, name+".closed"), nil, 0600); e != nil {
			v.t.Fatal(e)
		}
	}
}

// ingest runs one ingestion of the segment name through the real ingestor,
// with default budgets, and returns the offset its batch ends at.
func (v *retirementVolume) ingest(name string) int64 {
	v.t.Helper()
	var collector *ingest.Ingestor
	var source *logfile.Source
	var e error
	if v.node == "" {
		collector, source, e = observability.NewIngestor(v.p, v.logs, v.spool)
	} else {
		collector, source, e = observability.NewNodeIngestor(v.p, v.logs, v.spool, v.node)
	}
	if e != nil {
		v.t.Fatal(e)
	}
	defer source.Close()
	segments, e := source.Discover(v.t.Context())
	if e != nil {
		v.t.Fatal("discover before ingestion", e)
	}
	for _, seg := range segments {
		if seg.Path == name {
			batch, e := collector.Ingest(v.t.Context(), seg)
			if e != nil {
				v.t.Fatal("ingest", name, e)
			}
			return batch.End
		}
	}
	v.t.Fatal("segment not discovered", name)
	return 0
}

// archiveBatches runs the real archive service until every batch of the volume
// is archived.
func (v *retirementVolume) archiveBatches() {
	v.t.Helper()
	service := archive.New(postgres.NewRunner(v.p), v.store(), acknowledgingArchive{})
	for range 100 {
		if v.unarchived() == 0 {
			return
		}
		if e := service.Step(v.t.Context()); e != nil {
			v.t.Fatal("archiving", e)
		}
	}
	v.t.Fatal("batches left unarchived", v.unarchived())
}

// unarchived counts the batches of the volume's node that have no committed
// manifest.
func (v *retirementVolume) unarchived() int {
	v.t.Helper()
	return v.count(`SELECT count(*) FROM observability_batches b WHERE b.node_id=$1 AND NOT EXISTS(SELECT 1 FROM observability_manifests m WHERE m.batch_id=b.id AND m.state='committed')`, v.nodeID())
}

// nodeID is the node that the volume's rows name: its node, or "legacy" for a
// legacy volume.
func (v *retirementVolume) nodeID() string {
	if v.node == "" {
		return "legacy"
	}
	return v.node
}

// writeArchived writes the closed segment name holding one record, ingests it
// in full and archives its batch.
func (v *retirementVolume) writeArchived(name string) {
	v.t.Helper()
	v.write(name, retirementRecord, true)
	if end := v.ingest(name); end != int64(len(retirementRecord)) {
		v.t.Fatal("segment not read in full", name, end)
	}
	v.archiveBatches()
}

// extendPastByteBudget sparsely extends the log file name to one byte past the
// default byte budget.
func (v *retirementVolume) extendPastByteBudget(name string) {
	v.t.Helper()
	maxBytes, _ := defaultLogBudgets(v.t)
	if e := os.Truncate(filepath.Join(v.logs, name), maxBytes+1); e != nil {
		v.t.Fatal(e)
	}
}

// beginRetirement records the retirement intent of the segment name through
// BeginRetirement.
func (v *retirementVolume) beginRetirement(name string) {
	v.t.Helper()
	s, e := v.open()
	if e != nil {
		v.t.Fatal(e)
	}
	defer s.Close()
	segments, e := s.Discover(v.t.Context())
	if e != nil {
		v.t.Fatal(e)
	}
	for _, seg := range segments {
		if seg.Path == name {
			if e = postgres.NewRunner(v.p).Within(v.t.Context(), func(sc transaction.Scope) error { return v.store().BeginRetirement(sc, seg) }); e != nil {
				v.t.Fatal("begin retirement", e)
			}
			return
		}
	}
	v.t.Fatal("segment not discovered", name)
}

func (v *retirementVolume) count(query string, args ...any) int {
	v.t.Helper()
	var n int
	if e := v.p.QueryRow(v.t.Context(), query, args...).Scan(&n); e != nil {
		v.t.Fatal(e)
	}
	return n
}

func (v *retirementVolume) present(name string) bool {
	v.t.Helper()
	_, e := os.Lstat(filepath.Join(v.logs, name))
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		v.t.Fatal(e)
	}
	return e == nil
}

// retired reports whether the segment name has a retired row.
func (v *retirementVolume) retired(name string) bool {
	v.t.Helper()
	return v.count(`SELECT count(*) FROM observability_segments WHERE source_name=$1 AND retired`, name) > 0
}

// retiredAndRemoved reports whether the segment name has a retired row and
// neither the segment nor its marker is present.
func (v *retirementVolume) retiredAndRemoved(name string) bool {
	v.t.Helper()
	return !v.present(name) && !v.present(name+".closed") && v.retired(name)
}

// discover runs Discover on a source that open returns.
func (v *retirementVolume) discover() error {
	v.t.Helper()
	s, e := v.open()
	if e != nil {
		v.t.Fatal(e)
	}
	defer s.Close()
	_, e = s.Discover(v.t.Context())
	return e
}

// entries counts the entries of the volume directory.
func (v *retirementVolume) entries() int {
	v.t.Helper()
	listed, e := os.ReadDir(v.logs)
	if e != nil {
		v.t.Fatal(e)
	}
	return len(listed)
}

// overBudget reports whether the access*.log files of the volume add up to
// more bytes than the byte budget of a source that open returns, or the
// volume has more entries than its entry budget.
func (v *retirementVolume) overBudget() bool {
	v.t.Helper()
	s, e := v.open()
	if e != nil {
		v.t.Fatal(e)
	}
	defer s.Close()
	listed, e := os.ReadDir(v.logs)
	if e != nil {
		v.t.Fatal(e)
	}
	var size int64
	for _, entry := range listed {
		if matched, _ := filepath.Match("access*.log", entry.Name()); matched {
			info, e := entry.Info()
			if e != nil {
				v.t.Fatal(e)
			}
			size += info.Size()
		}
	}
	return size > s.MaxBytes || len(listed) > s.MaxFiles
}

// segmentName returns the rotated segment name with sequence number i.
func segmentName(i int) string { return fmt.Sprintf("access.20261107T120000.%09d.log", i) }

func TestRetirementRemovesArchivedSegmentWithActiveLogOverByteBudget(t *testing.T) {
	for _, node := range []string{retirementNode, ""} {
		name := "node"
		if node == "" {
			name = "legacy"
		}
		t.Run(name, func(t *testing.T) {
			v := newRetirementVolume(t, node)
			segment := segmentName(0)
			v.writeArchived(segment)
			v.write("access.log", retirementRecord, false)
			v.extendPastByteBudget("access.log")

			if e := v.retire(); e != nil {
				t.Fatal("retirement pass failed", e)
			}
			if !v.retiredAndRemoved(segment) {
				t.Fatal("archived segment not retired", v.present(segment), v.present(segment+".closed"), v.retired(segment))
			}
			if !v.overBudget() {
				t.Fatal("volume is within its budgets")
			}
			if !v.present("access.log") {
				t.Fatal("active log removed")
			}
		})
	}
}

func TestRetirementPassesBringArchivedSurplusBackUnderEntryBudget(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	for i := range 20 {
		v.writeArchived(segmentName(i))
	}
	v.maxFiles = 8
	if v.entries() <= v.maxFiles {
		t.Fatal("volume is not over its entry budget", v.entries())
	}
	for pass := 0; v.entries() > v.maxFiles; pass++ {
		if pass == 10 {
			t.Fatal("volume still over its entry budget", v.entries())
		}
		before := v.entries()
		if e := v.retire(); e != nil {
			t.Fatal("retirement pass failed", pass, e)
		}
		if v.entries() >= before {
			t.Fatal("retirement pass removed nothing", pass, before)
		}
	}
	if e := v.discover(); e != nil {
		t.Fatal("volume not discoverable within its entry budget", v.entries(), e)
	}
}

func TestRetirementFinishesRecordedIntentOverLogVolumeBudgets(t *testing.T) {
	for _, budget := range []string{"bytes", "entries"} {
		t.Run(budget, func(t *testing.T) {
			v := newRetirementVolume(t, retirementNode)
			// Both segments have a recorded intent; unlinked has no file left
			// for the listing to find, only its marker.
			segment, unlinked := segmentName(0), segmentName(1)
			for _, name := range []string{segment, unlinked} {
				v.writeArchived(name)
				v.beginRetirement(name)
			}
			if e := os.Remove(filepath.Join(v.logs, unlinked)); e != nil {
				t.Fatal(e)
			}
			if budget == "bytes" {
				v.write("access.log", retirementRecord, false)
				v.extendPastByteBudget("access.log")
			} else {
				v.maxFiles = v.entries() - 1
			}
			if !v.overBudget() {
				t.Fatal("volume is within its budgets")
			}

			if e := v.retire(); e != nil {
				t.Fatal("retirement pass failed", e)
			}
			for _, name := range []string{segment, unlinked} {
				if !v.retiredAndRemoved(name) {
					t.Fatal("recorded retirement not finished", name, v.present(name), v.present(name+".closed"), v.retired(name))
				}
			}
		})
	}
}

func TestRetirementOverLogVolumeBudgetsKeepsSegmentsWithoutArchiveProof(t *testing.T) {
	for _, budget := range []string{"bytes", "entries"} {
		t.Run(budget, func(t *testing.T) {
			v := newRetirementVolume(t, retirementNode)
			archived, unread, partial, unarchived, unmarked := segmentName(0), segmentName(1), segmentName(2), segmentName(3), segmentName(4)
			v.write(archived, retirementRecord, true)
			v.write(partial, retirementRecord, false)
			v.write(unmarked, retirementRecord, false)
			v.write("access.log", retirementRecord, false)
			for _, name := range []string{archived, partial, unmarked, "access.log"} {
				if end := v.ingest(name); end != int64(len(retirementRecord)) {
					t.Fatal("segment not read in full", name, end)
				}
			}
			v.archiveBatches()
			v.write(unarchived, retirementRecord, true)
			if end := v.ingest(unarchived); end != int64(len(retirementRecord)) {
				t.Fatal("segment not read in full", unarchived, end)
			}
			v.write(partial, retirementRecord+retirementRecord, true)
			v.write(unread, retirementRecord, true)
			if budget == "bytes" {
				v.extendPastByteBudget("access.log")
			} else {
				// The entries other than the archived segment and its marker
				// exceed the budget on their own.
				v.maxFiles = v.entries() - 3
			}
			if !v.overBudget() {
				t.Fatal("volume is within its budgets")
			}

			if e := v.retire(); e != nil {
				t.Fatal("retirement pass failed", e)
			}
			if !v.retiredAndRemoved(archived) {
				t.Fatal("archived segment not retired")
			}
			for _, name := range []string{unread, partial, unarchived, unmarked, "access.log"} {
				if !v.present(name) || v.retired(name) {
					t.Fatal("segment retired or removed", name, v.present(name), v.retired(name))
				}
			}
			for _, name := range []string{unread, partial, unarchived} {
				if !v.present(name + ".closed") {
					t.Fatal("marker removed", name)
				}
			}
		})
	}
}

// runNodeLogWorker runs the node log worker over the volume, as the
// local-logs component of r, until a LogIngestFailed receipt exists or 10 s
// have passed, and for 2.5 s after that, and stops it.
func (v *retirementVolume) runNodeLogWorker(r *logBudgetReadiness) {
	v.t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runLogWorker(ctx, bootstrap.Config{RuntimeProtocol: 1, NodeID: v.node, NodeEpoch: 1, LogDirectory: v.logs, LogSpoolDirectory: v.spool}, v.p)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for v.count(`SELECT count(*) FROM outbox WHERE event_type='LogIngestFailed'`) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(2500 * time.Millisecond)
	cancel()
	select {
	case e := <-done:
		if e != nil {
			v.t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		v.t.Fatal("log worker did not stop")
	}
}

// logBudgetReadiness is the readiness of one node's worker role whose
// components other than local-logs are ready. ctx is the context of its
// local-logs component.
type logBudgetReadiness struct {
	t          *testing.T
	p          *pgxpool.Pool
	components *workerComponents
	state      *lifecycle.State
	ctx        context.Context
	deliveries int
}

func newLogBudgetReadiness(t *testing.T, p *pgxpool.Pool) *logBudgetReadiness {
	components := newWorkerComponents()
	for _, name := range workerComponentNames {
		if name != "local-logs" {
			workerComponentReady(withWorkerComponent(context.Background(), components, name), true)
		}
	}
	return &logBudgetReadiness{t: t, p: p, components: components, state: lifecycle.New(time.Now), ctx: withWorkerComponent(context.Background(), components, "local-logs")}
}

// localLogsReady reports whether local-logs reported itself ready last.
func (r *logBudgetReadiness) localLogsReady() bool {
	r.components.mu.RLock()
	defer r.components.mu.RUnlock()
	return r.components.ready["local-logs"]
}

// claim enqueues a notification delivery and returns the error of a
// notification claim on the node.
func (r *logBudgetReadiness) claim() error {
	r.t.Helper()
	r.deliveries++
	if _, e := jobs.New(r.p).Enqueue(r.t.Context(), "notification.delivery", fmt.Sprintf("log-budget/%d", r.deliveries), json.RawMessage(`{}`)); e != nil {
		r.t.Fatal(e)
	}
	_, e := jobs.New(r.p).ClaimKinds(lifecycle.WithState(r.t.Context(), r.state), "notification", time.Minute, []string{"notification.delivery"})
	return e
}

// requireReady records the role's GlobalJobs readiness from its components,
// as the worker role's readiness probe does. It fails the test unless
// local-logs and that readiness are both ready, and a notification claim
// succeeds, when ready is true, or are both not ready when it is false.
func (r *logBudgetReadiness) requireReady(ready bool, when string) {
	r.t.Helper()
	local := r.localLogsReady()
	r.state.SetProbeResult(lifecycle.GlobalJobs, r.components.readyError())
	global := r.state.Ready(lifecycle.GlobalJobs)
	if local != ready || global != ready {
		r.t.Fatal("readiness", when, "want ready", ready, "local-logs", local, "global jobs", global)
	}
	if ready {
		if e := r.claim(); e != nil {
			r.t.Fatal("notification claim", when, e)
		}
	}
}

// firstColumn returns the first column of every row that query returns.
func (v *retirementVolume) firstColumn(query string, args ...any) []string {
	v.t.Helper()
	rows, e := v.p.Query(v.t.Context(), query, args...)
	if e != nil {
		v.t.Fatal(e)
	}
	out, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		v.t.Fatal(e)
	}
	return out
}

// capacityAlertResource is the resource of the node's capacity alert.
func (v *retirementVolume) capacityAlertResource() string {
	return "local-log-volume/" + v.nodeID()
}

// capacityAlert returns the states of the node's capacity alert transitions,
// in order.
func (v *retirementVolume) capacityAlert() []string {
	v.t.Helper()
	return v.firstColumn(`SELECT payload->>'state' FROM outbox WHERE event_type='LogPipelineChanged' AND aggregate_id=$1 AND payload->>'fingerprint'='capacity' ORDER BY aggregate_version`, v.capacityAlertResource())
}

// capacityFailures counts the node's LogIngestFailed events with the
// capacity reason.
func (v *retirementVolume) capacityFailures() int {
	v.t.Helper()
	return v.count(`SELECT count(*) FROM outbox WHERE event_type='LogIngestFailed' AND payload->>'reason'='capacity' AND aggregate_id=$1`, v.capacityAlertResource())
}

// rotations counts the pending rotation jobs for the node at epoch 1.
func (v *retirementVolume) rotations() int {
	v.t.Helper()
	return v.count(`SELECT count(*) FROM jobs WHERE kind='deployment.node.rotate_logs.v1' AND target_node_id=$1 AND target_node_epoch=1 AND status='pending'`, v.node)
}

func TestLogVolumeBudgetsGateCutoffAndOnlyEntryBudgetGatesIngestion(t *testing.T) {
	_, maxFiles := defaultLogBudgets(t)
	for _, budget := range []string{"bytes", "entries"} {
		t.Run(budget, func(t *testing.T) {
			v := newRetirementVolume(t, retirementNode)
			segment := segmentName(0)
			v.writeArchived(segment)
			if budget == "bytes" {
				v.write("access.log", retirementRecord, false)
				v.extendPastByteBudget("access.log")
			} else {
				for i := 1; i <= maxFiles/2+1; i++ {
					v.write(segmentName(i), retirementRecord, true)
				}
			}

			if e := v.retire(); e != nil {
				t.Fatal("retirement pass failed", e)
			}
			if !v.retiredAndRemoved(segment) {
				t.Fatal("archived segment not retired")
			}

			if e := v.discover(); !errors.Is(e, domain.ErrCapacity) {
				t.Fatal("Discover returned no capacity error", e)
			}
			if _, e := observability.CaptureLogCutoff(t.Context(), v.logs, v.node); !errors.Is(e, domain.ErrCapacity) {
				t.Fatal("log cutoff returned no capacity error", e)
			}

			stats := `SELECT count(*)+coalesce(sum(requests),0) FROM observability_stats`
			batches, requests := v.count(`SELECT count(*) FROM observability_batches`), v.count(stats)
			r := newLogBudgetReadiness(t, v.p)
			v.runNodeLogWorker(r)
			ingested := v.count(`SELECT count(*) FROM observability_batches`) != batches || v.count(stats) != requests
			if budget == "bytes" {
				if v.count(stats) <= requests {
					t.Fatal("no statistics committed over the byte budget")
				}
				if v.rotations() == 0 {
					t.Fatal("no rotation job over the byte budget")
				}
				if !r.localLogsReady() {
					t.Fatal("local-logs not ready over the byte budget")
				}
			} else {
				if ingested {
					t.Fatal("log worker ingested from the volume over the entry budget")
				}
				if v.rotations() != 0 {
					t.Fatal("rotation job over the entry budget")
				}
				if r.localLogsReady() {
					t.Fatal("local-logs ready over the entry budget")
				}
			}
			if v.count(`SELECT count(*) FROM outbox WHERE event_type='LogIngestFailed' AND payload->>'reason'='capacity'`) == 0 {
				t.Fatal("no capacity LogIngestFailed receipt")
			}
			if got := v.capacityAlert(); len(got) == 0 || got[len(got)-1] != "firing" {
				t.Fatal("capacity alert of the node not firing", got)
			}
		})
	}
}
