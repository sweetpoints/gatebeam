//go:build integration

package notificationevents_test

import (
	"fmt"
	"gatebeam/internal/modules/notification/application/alerts"
	notifications "gatebeam/internal/modules/notification/infrastructure/postgres"
	"gatebeam/internal/modules/observability/application/ingest"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/modules/observability/infrastructure/logfile"
	"gatebeam/internal/modules/observability/infrastructure/parquet"
	observations "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProductionIngestionUnknownLagPreservesFailureUntilObservedRecovery(t *testing.T) {
	for _, recovery := range []string{"drained", "fresh_with_backlog"} {
		t.Run(recovery, func(t *testing.T) {
			p := testkit.Postgres(t)
			tx := postgres.NewRunner(p)
			sourceStore := observations.New()
			sink := notifications.New()
			consumer := alerts.New(tx, sink, sink)
			valid := func(at time.Time) string {
				return fmt.Sprintf(`{"schema_version":1,"site_id":"11111111-1111-4111-8111-111111111111","request_id":"0123456789abcdef0123456789abcdef","time":%q,"route":"0","method":"GET","status":200,"bytes_sent":20,"request_time":"0.012"}`+"\n", at.UTC().Format(time.RFC3339Nano))
			}
			// The real logfile adapter stops the first batch at its 1024-row limit.
			// Its next 1-MiB read contains only rejected rows, with additional bytes still unread.
			old := strings.Repeat(valid(time.Now().Add(-2*time.Minute)), 1024)
			invalid := strings.Repeat("!\n", (1<<20)/2)
			tail := "!\n" // Draining even malformed-only bytes establishes zero backlog.
			if recovery == "fresh_with_backlog" {
				tail = strings.Repeat(valid(time.Now()), 1025)
			}
			input := old + invalid + tail
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			source, err := logfile.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			spool, err := parquet.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			producer := ingest.New(tx, sourceStore, source, spool)
			segments, err := source.Discover(t.Context())
			if err != nil || len(segments) != 1 {
				t.Fatal(segments, err)
			}
			segment := segments[0]
			assertLag := func(want string, events int) {
				t.Helper()
				if err := consumer.Consume(t.Context()); err != nil {
					t.Fatal(err)
				}
				var state string
				var count int
				if err := p.QueryRow(t.Context(), `SELECT state FROM notification_incidents WHERE event->>'kind'='ingestion_lag'`).Scan(&state); err != nil || state != want {
					t.Fatal("incorrect derived lag state", state, want, err)
				}
				if err := p.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE event_type='IngestionLagChanged'`).Scan(&count); err != nil || count != events {
					t.Fatal("unexpected lag transition", count, events, err)
				}
			}
			first, err := producer.Ingest(t.Context(), segment)
			if err != nil {
				t.Fatal(err)
			}
			if !first.LagKnown || first.LagSeconds < 120 || first.End >= segment.Size {
				t.Fatal("fixture did not produce observed stale backlog", first.LagSeconds)
			}
			assertLag("firing", 1)
			unknown, err := producer.Ingest(t.Context(), segment)
			if err != nil {
				t.Fatal(err)
			}
			if unknown.LagKnown || unknown.Invalid == 0 || len(unknown.Buckets) != 0 || unknown.End >= segment.Size {
				t.Fatal("fixture did not produce malformed-only backlog")
			}
			assertLag("firing", 1)
			var rejected string
			if err = p.QueryRow(t.Context(), `SELECT state FROM observability_alert_outcomes WHERE kind='LogRecordsChanged'`).Scan(&rejected); err != nil || rejected != "firing" {
				t.Fatal("bad-row alert lost", rejected, err)
			}
			final, err := producer.Ingest(t.Context(), segment)
			if err != nil {
				t.Fatal(err)
			}
			if !final.LagKnown || recovery == "drained" && final.End != segment.Size || recovery == "fresh_with_backlog" && final.End >= segment.Size {
				t.Fatal("incorrect recovery evidence")
			}
			assertLag("resolved", 2)
			if err = tx.Within(t.Context(), func(sc transaction.Scope) error { return sourceStore.CommitWithin(sc, segment, unknown) }); err != nil {
				t.Fatal(err)
			}
			assertLag("resolved", 2)
		})
	}
}

func TestProductionIngestionMeasuresLagFromUnattributedLines(t *testing.T) {
	p := testkit.Postgres(t)
	tx := postgres.NewRunner(p)
	sourceStore := observations.New()
	sink := notifications.New()
	consumer := alerts.New(tx, sink, sink)
	// Lines of the compiled edge log format take site_id "" and "management"
	// in turn. fill returns the next lines stamped at, as many whole lines as
	// one read of domain.MaxRead bytes holds; the line written after each fill
	// has the length of the line that did not fit, so each read below stops
	// where its fill ends.
	n := 0
	line := func(at time.Time) string {
		site := []string{"", "management"}[n%2]
		return fmt.Sprintf(`{"schema_version":1,"site_id":%q,"request_id":"%032x","time":%q,"method":"GET","path_pattern":"/","route":"default","config_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","target_id":"","upstream_outcome":"none","rate_req":"","rate_conn":"","status":200,"bytes_sent":0,"request_time":"0.000"}`+"\n", site, n, at.UTC().Format(time.RFC3339))
	}
	fill := func(at time.Time) string {
		var b strings.Builder
		for b.Len()+len(line(at)) <= domain.MaxRead {
			b.WriteString(line(at))
			n++
		}
		return b.String()
	}
	stale := fill(time.Now().Add(-2 * time.Minute))
	fresh := fill(time.Now())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(stale+fresh+line(time.Now())), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := logfile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	spool, err := parquet.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	producer := ingest.New(tx, sourceStore, source, spool)
	segments, err := source.Discover(t.Context())
	if err != nil || len(segments) != 1 {
		t.Fatal(segments, err)
	}
	segment := segments[0]
	read := func(end int, lag string) ingest.Batch {
		t.Helper()
		batch, err := producer.Ingest(t.Context(), segment)
		if err != nil {
			t.Fatal(err)
		}
		if batch.End != int64(end) || batch.End >= segment.Size {
			t.Fatalf("batch ended at %d of %d, want %d with bytes left unread", batch.End, segment.Size, end)
		}
		if batch.Invalid != 0 || batch.Schema != 0 || batch.Oversize != 0 || len(batch.Buckets) != 0 {
			t.Errorf("invalid=%d schema=%d oversize=%d buckets=%d, want all 0", batch.Invalid, batch.Schema, batch.Oversize, len(batch.Buckets))
		}
		if err := consumer.Consume(t.Context()); err != nil {
			t.Fatal(err)
		}
		var state string
		if err := p.QueryRow(t.Context(), `SELECT state FROM notification_incidents WHERE event->>'kind'='ingestion_lag'`).Scan(&state); err != nil || state != lag {
			t.Errorf("ingestion_lag incident %q (%v), want %q", state, err, lag)
		}
		var rejected string
		var events int
		if err := p.QueryRow(t.Context(), `SELECT state FROM observability_alert_outcomes WHERE kind='LogRecordsChanged'`).Scan(&rejected); err != nil || rejected == "firing" {
			t.Errorf("LogRecordsChanged outcome %q (%v), want not firing", rejected, err)
		}
		if err := p.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE event_type='LogRecordsRejected'`).Scan(&events); err != nil || events != 0 {
			t.Errorf("%d LogRecordsRejected events (%v), want 0", events, err)
		}
		return batch
	}
	if batch := read(len(stale), "firing"); !batch.LagKnown || batch.LagSeconds < 120 {
		t.Errorf("stale unattributed read: lag known=%v seconds=%d, want known and at least 120", batch.LagKnown, batch.LagSeconds)
	}
	if batch := read(len(stale)+len(fresh), "resolved"); !batch.LagKnown || batch.LagSeconds >= 60 {
		t.Errorf("current unattributed read: lag known=%v seconds=%d, want known and below 60", batch.LagKnown, batch.LagSeconds)
	}
}
