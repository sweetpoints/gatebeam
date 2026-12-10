//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"testing"
	"time"
)

const (
	holdNodeA = "11111111-1111-4111-8111-111111111111"
	holdNodeB = "22222222-2222-4222-8222-222222222222"
	holdNodeC = "44444444-4444-4444-8444-444444444444"
	holdSite  = "33333333-3333-4333-8333-333333333333"
)

type holdFixture struct {
	t      *testing.T
	pool   *pgxpool.Pool
	runner transaction.Runner
	at     time.Time
}

func newHoldFixture(t *testing.T) *holdFixture {
	p := testkit.Postgres(t)
	return &holdFixture{t: t, pool: p, runner: postgres.NewRunner(p), at: time.Now().UTC()}
}

// batch commits a one-object spool batch numbered n on node and returns it.
func (f *holdFixture) batch(node string, n int) domain.Batch {
	f.t.Helper()
	physical := fmt.Sprintf("%064x", n)
	hour := f.at.Format("2006-01-02/15")
	seg := domain.Segment{NodeID: node, ID: physical, Fingerprint: "owned", Path: "access.log", Size: 1}
	object := domain.Object{NodeID: node, SchemaVersion: 2, SiteID: holdSite, Hour: hour, Key: holdSite + "/" + hour + "/" + node + "/" + physical + "-0-1.parquet", Checksum: strings.Repeat("a", 64), Rows: 1, Bytes: 10, MinTime: f.at, MaxTime: f.at}
	b := domain.Batch{NodeID: node, ID: physical, SegmentID: physical, Start: 0, End: 1, SourceChecksum: "owned", Objects: []domain.Object{object}}
	r := repo.NewNode(node)
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		if _, e := r.CursorWithin(sc, seg); e != nil {
			return e
		}
		return r.CommitWithin(sc, seg, b)
	}); e != nil {
		f.t.Fatal(e)
	}
	return b
}

// submit submits a local query over the fixture's site, prepares one part for
// each of nodes, at epoch 1, as query.Service.Submit does in node mode, and
// checks that the query is coordinating and froze want objects.
func (f *holdFixture) submit(want int, nodes ...string) query.Job {
	f.t.Helper()
	r := repo.New()
	targets := []query.LocalNode{}
	for _, n := range nodes {
		targets = append(targets, query.LocalNode{NodeID: n, Epoch: 1})
	}
	var j query.Job
	filter := query.Filter{Source: "local", SiteIDs: []string{holdSite}, From: f.at.Add(-time.Minute), To: f.at.Add(time.Minute)}
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		var e error
		if j, e = r.SubmitWithin(sc, query.ActorRef{UserID: "owned", AuthVersion: 1, CredentialKind: "session", CredentialID: "c"}, filter); e != nil {
			return e
		}
		j, e = r.PrepareLocalWithin(sc, j, targets)
		return e
	}); e != nil {
		f.t.Fatal(e)
	}
	if j.State != "coordinating" || j.ManifestObjects != want {
		f.t.Fatal("local query", j, want)
	}
	return j
}

// cleanup runs CleanupWithin on b through its node's repository and reports
// its error and whether it ran the unlink effect.
func (f *holdFixture) cleanup(b domain.Batch) (unlinked bool, err error) {
	f.t.Helper()
	err = f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		return repo.NewNode(b.NodeID).CleanupWithin(sc, b, func() error { unlinked = true; return nil })
	})
	return
}

func (f *holdFixture) requireHeld(b domain.Batch) {
	f.t.Helper()
	if unlinked, e := f.cleanup(b); !errors.Is(e, domain.ErrQueryBusy) || unlinked {
		f.t.Fatal("cleanup of a batch that a part can read was not held back", unlinked, e)
	}
}

func (f *holdFixture) requireReleased(b domain.Batch) {
	f.t.Helper()
	if unlinked, e := f.cleanup(b); e != nil || !unlinked {
		f.t.Fatal("cleanup of a batch that no part can read was held back", unlinked, e)
	}
}

func (f *holdFixture) requireStates(id string, want string, parts map[string]string) {
	f.t.Helper()
	var state string
	if e := f.pool.QueryRow(f.t.Context(), `SELECT state FROM observability_queries WHERE id=$1`, id).Scan(&state); e != nil || state != want {
		f.t.Fatal("query state", state, want, e)
	}
	for node, wantPart := range parts {
		var part string
		if e := f.pool.QueryRow(f.t.Context(), `SELECT state FROM observability_query_parts WHERE node_id=$2 AND query_id=$1`, id, node).Scan(&part); e != nil || part != wantPart {
			f.t.Fatal("part state", node, part, wantPart, e)
		}
	}
}

func (f *holdFixture) claim(node string) query.Input {
	f.t.Helper()
	var in query.Input
	var found bool
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) (e error) {
		in, found, e = repo.NewNodeScope(node, 1).ClaimWithin(sc)
		return
	}); e != nil || !found || in.Target.NodeID != node {
		f.t.Fatal("part not claimed", node, found, e)
	}
	return in
}

func TestNodeQueryHoldsCleanupOnlyWhileAPartCanRead(t *testing.T) {
	t.Run("queued part holds its node's batch", func(t *testing.T) {
		f := newHoldFixture(t)
		b := f.batch(holdNodeA, 1)
		j := f.submit(1, holdNodeA, holdNodeB)
		f.requireStates(j.ID, "coordinating", map[string]string{holdNodeA: "queued"})
		f.requireHeld(b)
	})
	t.Run("running part holds its node's batch", func(t *testing.T) {
		f := newHoldFixture(t)
		b := f.batch(holdNodeA, 1)
		j := f.submit(1, holdNodeA, holdNodeB)
		f.claim(holdNodeA)
		f.requireStates(j.ID, "coordinating", map[string]string{holdNodeA: "running"})
		f.requireHeld(b)
	})
	t.Run("succeeded part releases its node's batch while another part is queued", func(t *testing.T) {
		f := newHoldFixture(t)
		b, other := f.batch(holdNodeA, 1), f.batch(holdNodeB, 2)
		j := f.submit(2, holdNodeA, holdNodeB)
		in := f.claim(holdNodeA)
		if e := f.runner.Within(t.Context(), func(sc transaction.Scope) error {
			return repo.NewNodeScope(holdNodeA, 1).CompleteWithin(sc, in, nil, "")
		}); e != nil {
			t.Fatal(e)
		}
		f.requireStates(j.ID, "coordinating", map[string]string{holdNodeA: "succeeded", holdNodeB: "queued"})
		f.requireReleased(b)
		f.requireHeld(other)
	})
	t.Run("query older than 90 seconds holds nothing", func(t *testing.T) {
		f := newHoldFixture(t)
		whileCoordinating, afterExpiry := f.batch(holdNodeA, 1), f.batch(holdNodeA, 2)
		j := f.submit(2, holdNodeA, holdNodeB)
		if _, e := f.pool.Exec(t.Context(), `UPDATE observability_queries SET created_at=clock_timestamp()-interval '2 minutes' WHERE id=$1`, j.ID); e != nil {
			t.Fatal(e)
		}
		f.requireStates(j.ID, "coordinating", map[string]string{holdNodeA: "queued", holdNodeB: "queued"})
		f.requireReleased(whileCoordinating)
		if e := f.runner.Within(t.Context(), func(sc transaction.Scope) error { return repo.NewNodeScope(holdNodeB, 1).ExpireLocalWithin(sc, j.ID) }); e != nil {
			t.Fatal(e)
		}
		f.requireStates(j.ID, "succeeded", map[string]string{holdNodeA: "queued", holdNodeB: "queued"})
		f.requireReleased(afterExpiry)
	})
	t.Run("cancelled query holds nothing", func(t *testing.T) {
		f := newHoldFixture(t)
		b := f.batch(holdNodeA, 1)
		j := f.submit(1, holdNodeA, holdNodeB)
		if e := f.runner.Within(t.Context(), func(sc transaction.Scope) error { return repo.New().CancelWithin(sc, j.ID) }); e != nil {
			t.Fatal(e)
		}
		f.requireStates(j.ID, "cancelled", map[string]string{holdNodeA: "queued", holdNodeB: "queued"})
		f.requireReleased(b)
	})
	t.Run("object on a node without a part is not held", func(t *testing.T) {
		f := newHoldFixture(t)
		assigned, unassigned := f.batch(holdNodeA, 1), f.batch(holdNodeC, 2)
		j := f.submit(2, holdNodeA, holdNodeB)
		if j.Coverage != "local_unassigned" {
			t.Fatal("query coverage", j.Coverage)
		}
		f.requireReleased(unassigned)
		f.requireHeld(assigned)
	})
}
