//go:build integration

package postgres_test

import (
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOldManifestReplayCannotResolveLaterPipelineFailure(t *testing.T) {
	p := testkit.Postgres(t)
	tx := postgres.NewRunner(p)
	r := repo.New()
	segment := domain.Segment{ID: strings.Repeat("c", 64), Path: "access.log", Fingerprint: "owned", Size: 1}
	if e := tx.Within(t.Context(), func(sc transaction.Scope) error {
		if _, e := r.CursorWithin(sc, segment); e != nil {
			return e
		}
		return r.CommitWithin(sc, segment, domain.Batch{ID: "batch", SegmentID: segment.ID, SourceChecksum: "owned", Start: 0, End: 1})
	}); e != nil {
		t.Fatal(e)
	}
	commit := func() {
		t.Helper()
		if e := tx.Within(t.Context(), func(sc transaction.Scope) error { return r.CommitManifestWithin(sc, domain.Manifest{BatchID: "batch"}) }); e != nil {
			t.Fatal(e)
		}
	}
	commit()
	if e := r.Failure(t.Context(), p, "archive_unavailable", time.Now()); e != nil {
		t.Fatal(e)
	}
	commit()
	var state string
	if e := p.QueryRow(t.Context(), `SELECT state FROM observability_alert_outcomes WHERE kind='ArchivePipelineChanged'`).Scan(&state); e != nil || state != "firing" {
		t.Fatal("replayed old archive cleared current failure", state, e)
	}
	if e := tx.Within(t.Context(), func(sc transaction.Scope) error { return r.CleanedWithin(sc, "batch") }); e != nil {
		t.Fatal(e)
	}
	if e := p.QueryRow(t.Context(), `SELECT state FROM observability_alert_outcomes WHERE kind='ArchivePipelineChanged'`).Scan(&state); e != nil || state != "resolved" {
		t.Fatal("completed archive did not recover", state, e)
	}
	if e := r.Failure(t.Context(), p, "archive_unavailable", time.Now().Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	if e := tx.Within(t.Context(), func(sc transaction.Scope) error { return r.CleanedWithin(sc, "batch") }); e != nil {
		t.Fatal(e)
	}
	if e := p.QueryRow(t.Context(), `SELECT state FROM observability_alert_outcomes WHERE kind='ArchivePipelineChanged'`).Scan(&state); e != nil || state != "firing" {
		t.Fatal("duplicate cleanup cleared newer failure", state, e)
	}
}

// logBudgetTransitions returns the states of the LogPipelineChanged events
// recorded for resource, in version order.
func logBudgetTransitions(t *testing.T, p *pgxpool.Pool, resource string) []string {
	t.Helper()
	rows, e := p.Query(t.Context(), `SELECT payload->>'state' FROM outbox WHERE event_type='LogPipelineChanged' AND aggregate_id=$1 ORDER BY aggregate_version`, resource)
	if e != nil {
		t.Fatal(e)
	}
	states, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		t.Fatal(e)
	}
	return states
}

// logBudgetCommit commits one batch of a segment of node through the store
// of that node.
func logBudgetCommit(t *testing.T, tx transaction.Runner, node, id string) {
	t.Helper()
	r := repo.NewNode(node)
	segment := domain.Segment{ID: id, NodeID: node, Path: "access.log", Fingerprint: "owned", Size: 1}
	if e := tx.Within(t.Context(), func(sc transaction.Scope) error {
		if _, e := r.CursorWithin(sc, segment); e != nil {
			return e
		}
		return r.CommitWithin(sc, segment, domain.Batch{ID: id + "-0-1", NodeID: node, SegmentID: id, SourceChecksum: "owned", Start: 0, End: 1})
	}); e != nil {
		t.Fatal(e)
	}
}

func TestCapacityAlertIsPerNodeAndOnlyItsNodeResolvesIt(t *testing.T) {
	p := testkit.Postgres(t)
	tx := postgres.NewRunner(p)
	ctx := t.Context()
	nodeA, nodeB := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	a, b := repo.NewNode(nodeA), repo.NewNode(nodeB)
	alertA, alertB := "local-log-volume/"+nodeA, "local-log-volume/"+nodeB

	for range 2 {
		if e := a.CapacityAlert(ctx, p, true); e != nil {
			t.Fatal(e)
		}
	}
	if got := logBudgetTransitions(t, p, alertA); !slices.Equal(got, []string{"firing"}) {
		t.Fatal("capacity alert of A after two firings", got)
	}
	logBudgetCommit(t, tx, nodeA, strings.Repeat("a", 64))
	logBudgetCommit(t, tx, nodeB, strings.Repeat("b", 64))
	if e := b.CapacityAlert(ctx, p, false); e != nil {
		t.Fatal(e)
	}
	if got := logBudgetTransitions(t, p, alertA); !slices.Equal(got, []string{"firing"}) {
		t.Fatal("capacity alert of A after batch commits of both nodes and B's resolve", got)
	}
	if got := logBudgetTransitions(t, p, alertB); len(got) != 0 {
		t.Fatal("capacity alert of B recorded without firing", got)
	}
	for range 2 {
		if e := a.CapacityAlert(ctx, p, false); e != nil {
			t.Fatal(e)
		}
	}
	if got := logBudgetTransitions(t, p, alertA); !slices.Equal(got, []string{"firing", "resolved"}) {
		t.Fatal("capacity alert of A after two resolves", got)
	}
	var fingerprint string
	if e := p.QueryRow(ctx, `SELECT fingerprint FROM observability_alert_outcomes WHERE kind='LogPipelineChanged' AND resource_id=$1`, alertA).Scan(&fingerprint); e != nil || fingerprint != "capacity" {
		t.Fatal("capacity alert fingerprint", fingerprint, e)
	}

	// A source_changed failure and a batch commit leave A's capacity alert as it is.
	if e := a.Failure(ctx, p, "source_changed", time.Now()); e != nil {
		t.Fatal(e)
	}
	logBudgetCommit(t, tx, nodeA, strings.Repeat("c", 64))
	if got := logBudgetTransitions(t, p, alertA); !slices.Equal(got, []string{"firing", "resolved"}) {
		t.Fatal("capacity alert of A after a source_changed failure and a batch commit", got)
	}
}

func TestCapacityFailureWritesOneEventPerNodeAndMinute(t *testing.T) {
	p := testkit.Postgres(t)
	ctx := t.Context()
	nodeA, nodeB := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	minute := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	for _, write := range []struct {
		node string
		at   time.Time
	}{{nodeA, minute}, {nodeB, minute.Add(10 * time.Second)}, {nodeA, minute.Add(50 * time.Second)}, {nodeA, minute.Add(time.Minute)}} {
		if e := repo.NewNode(write.node).CapacityFailure(ctx, p, write.at); e != nil {
			t.Fatal(e)
		}
	}
	rows, e := p.Query(ctx, `SELECT aggregate_id FROM outbox WHERE event_type='LogIngestFailed' AND payload->>'reason'='capacity' ORDER BY aggregate_id`)
	if e != nil {
		t.Fatal(e)
	}
	events, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		t.Fatal(e)
	}
	if want := []string{"local-log-volume/" + nodeA, "local-log-volume/" + nodeA, "local-log-volume/" + nodeB}; !slices.Equal(events, want) {
		t.Fatal("capacity LogIngestFailed events", events)
	}
	var alerts int
	if e = p.QueryRow(ctx, `SELECT count(*) FROM observability_alert_outcomes`).Scan(&alerts); e != nil || alerts != 0 {
		t.Fatal("capacity LogIngestFailed changed an alert", alerts, e)
	}
}
