//go:build integration

package observability_test

import (
	"context"
	"fmt"
	"gatebeam/internal/modules/observability"
	"gatebeam/internal/modules/observability/application/archive"
	query "gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	observabilitypg "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"testing"
	"time"
)

// countingArchive is an archive.Store that counts the uploads of each batch
// and records the object keys passed to Cleanup.
type countingArchive struct {
	uploads map[string]int
	cleaned map[string]bool
}

func newCountingArchive() *countingArchive {
	return &countingArchive{uploads: map[string]int{}, cleaned: map[string]bool{}}
}
func (a *countingArchive) Upload(_ context.Context, b domain.Batch) (domain.Manifest, error) {
	a.uploads[b.ID]++
	return domain.Manifest{BatchID: b.ID, Objects: b.Objects}, nil
}
func (a *countingArchive) Cleanup(o domain.Object) error               { a.cleaned[o.Key] = true; return nil }
func (a *countingArchive) Delete(context.Context, domain.Object) error { return nil }

const (
	archiveNodeA = "11111111-1111-4111-8111-111111111111"
	archiveNodeB = "22222222-2222-4222-8222-222222222222"
	archiveSite  = "33333333-3333-4333-8333-333333333333"
)

// archiveFixture holds spool batches of node A, local queries with one part
// for node A and one for node B, neither of which any node claims, and archive
// Services of node A that share one countingArchive.
type archiveFixture struct {
	t       *testing.T
	pool    *pgxpool.Pool
	runner  transaction.Runner
	node    *observabilitypg.Store
	queries *query.Service
	actor   query.ActorRef
	store   *countingArchive
	service *archive.Service
}

func newArchiveFixture(t *testing.T) *archiveFixture {
	p := testkit.Postgres(t)
	f := &archiveFixture{t: t, pool: p, runner: postgres.NewRunner(p), node: observabilitypg.NewNode(archiveNodeA), actor: query.ActorRef{UserID: "owned"}, store: newCountingArchive()}
	f.queries = query.New(f.runner, nodeQuerySecurity{}, observabilitypg.New())
	f.queries.SetNodes(nodeQueryTargets{{NodeID: archiveNodeA, Epoch: 1}, {NodeID: archiveNodeB, Epoch: 1}})
	f.fresh()
	return f
}

// fresh replaces the fixture's Service with a new one built by archive.New.
func (f *archiveFixture) fresh() {
	f.service = archive.New(f.runner, f.node, f.store)
}

// add commits on node A a batch of segment seg that starts at offset start,
// ends one byte later and holds one object of the fixture's site at time at.
func (f *archiveFixture) add(seg int, start int64, at time.Time) domain.Batch {
	f.t.Helper()
	physical := fmt.Sprintf("%064x", seg)
	at = at.UTC()
	hour := at.Format("2006-01-02/15")
	segment := domain.Segment{NodeID: archiveNodeA, ID: physical, Fingerprint: "owned", Path: "access.log", Size: start + 1}
	object := domain.Object{NodeID: archiveNodeA, SchemaVersion: 2, SiteID: archiveSite, Hour: hour, Key: fmt.Sprintf("%s/%s/%s/%s-%d-%d.parquet", archiveSite, hour, archiveNodeA, physical, start, start+1), Checksum: strings.Repeat("a", 64), Rows: 1, Bytes: 10, MinTime: at, MaxTime: at}
	b := domain.Batch{NodeID: archiveNodeA, ID: fmt.Sprintf("%s-%d", physical, start), SegmentID: physical, Start: start, End: start + 1, SourceChecksum: "owned", Objects: []domain.Object{object}}
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		if _, e := f.node.CursorWithin(sc, segment); e != nil {
			return e
		}
		return f.node.CommitWithin(sc, segment, b)
	}); e != nil {
		f.t.Fatal(e)
	}
	return b
}

// submit submits a local query over the fixture's site for [from, to) and
// checks that it is coordinating and froze want objects.
func (f *archiveFixture) submit(from, to time.Time, want int) query.Job {
	f.t.Helper()
	j, e := f.queries.Submit(f.t.Context(), f.actor, query.Filter{Source: "local", SiteIDs: []string{archiveSite}, From: from, To: to})
	if e != nil || j.State != "coordinating" || j.ManifestObjects != want {
		f.t.Fatal("local query", j, want, e)
	}
	return j
}

// commitManifest commits b's manifest through node A's repository without
// uploading b.
func (f *archiveFixture) commitManifest(b domain.Batch) {
	f.t.Helper()
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		return f.node.CommitManifestWithin(sc, domain.Manifest{BatchID: b.ID, Objects: b.Objects})
	}); e != nil {
		f.t.Fatal(e)
	}
}

func (f *archiveFixture) cancel(j query.Job) {
	f.t.Helper()
	if e := f.queries.Cancel(f.t.Context(), f.actor, j.ID); e != nil {
		f.t.Fatal(e)
	}
}

// step calls Step on the current Service n times.
func (f *archiveFixture) step(n int) {
	f.t.Helper()
	for i := range n {
		if e := f.service.Step(f.t.Context()); e != nil {
			f.t.Fatal("step", i, e)
		}
	}
}

// committed reports whether b has a committed manifest.
func (f *archiveFixture) committed(b domain.Batch) bool {
	f.t.Helper()
	var ok bool
	if e := f.pool.QueryRow(f.t.Context(), `SELECT EXISTS(SELECT 1 FROM observability_manifests WHERE batch_id=$1 AND state='committed')`, b.ID).Scan(&ok); e != nil {
		f.t.Fatal(e)
	}
	return ok
}

// localCleaned reports whether b is marked locally cleaned.
func (f *archiveFixture) localCleaned(b domain.Batch) bool {
	f.t.Helper()
	var ok bool
	if e := f.pool.QueryRow(f.t.Context(), `SELECT local_cleaned FROM observability_batches WHERE id=$1`, b.ID).Scan(&ok); e != nil {
		f.t.Fatal(e)
	}
	return ok
}

// requireCoordinating checks that each query is coordinating and less than 90
// seconds old, so that its queued parts still hold their objects.
func (f *archiveFixture) requireCoordinating(jobs ...query.Job) {
	f.t.Helper()
	for _, j := range jobs {
		var state string
		var current bool
		if e := f.pool.QueryRow(f.t.Context(), `SELECT state,clock_timestamp()-created_at<interval '90 seconds' FROM observability_queries WHERE id=$1`, j.ID).Scan(&state, &current); e != nil || state != "coordinating" || !current {
			f.t.Fatal("query not coordinating or at least 90 seconds old", j.ID, state, current, e)
		}
	}
}

// requireArchivedOnce checks that each batch was uploaded exactly once and
// has a committed manifest.
func (f *archiveFixture) requireArchivedOnce(batches ...domain.Batch) {
	f.t.Helper()
	for _, b := range batches {
		if f.store.uploads[b.ID] != 1 || !f.committed(b) {
			f.t.Fatal("batch not archived exactly once", b.ID, f.store.uploads[b.ID], f.committed(b))
		}
	}
}

// requireCleaned checks that each batch is locally cleaned and that its
// object was passed to Cleanup.
func (f *archiveFixture) requireCleaned(batches ...domain.Batch) {
	f.t.Helper()
	for _, b := range batches {
		if !f.localCleaned(b) || !f.store.cleaned[b.Objects[0].Key] {
			f.t.Fatal("batch not cleaned", b.ID, f.localCleaned(b), f.store.cleaned[b.Objects[0].Key])
		}
	}
}

// requireKept checks that each batch is not locally cleaned and that its
// object was never passed to Cleanup.
func (f *archiveFixture) requireKept(batches ...domain.Batch) {
	f.t.Helper()
	for _, b := range batches {
		if f.localCleaned(b) || f.store.cleaned[b.Objects[0].Key] {
			f.t.Fatal("batch a query can read was cleaned", b.ID, f.localCleaned(b), f.store.cleaned[b.Objects[0].Key])
		}
	}
}

func TestArchiveDefersOnlyTheCleanupOfBatchesAQueryCanRead(t *testing.T) {
	f := newArchiveFixture(t)
	now := time.Now()
	first, second := f.add(1, 0, now), f.add(2, 0, now)
	q := f.submit(now.Add(-time.Hour), now.Add(time.Hour), 2)
	newer := f.add(3, 0, now)
	f.step(5)
	f.requireCoordinating(q)
	f.requireArchivedOnce(first, second, newer)
	f.requireKept(first, second)
	f.requireCleaned(newer)

	f.cancel(q)
	f.fresh()
	f.step(2)
	f.requireCleaned(first, second)
	f.requireArchivedOnce(first, second, newer)
}

func TestArchiveCleansAReleasedBatchBehindManyHeldBatches(t *testing.T) {
	f := newArchiveFixture(t)
	now := time.Now()
	at := now.Add(-3 * time.Hour)
	older := make([]domain.Batch, 200)
	for i := range older {
		older[i] = f.add(i+1, 0, at)
	}
	q1 := f.submit(at.Add(-30*time.Minute), at.Add(30*time.Minute), len(older))
	for _, b := range older {
		f.commitManifest(b)
	}
	released := f.add(len(older)+1, 0, now)
	q2 := f.submit(now.Add(-30*time.Minute), now.Add(30*time.Minute), 1)
	for i := 0; i < 5 && !f.committed(released); i++ {
		f.step(1)
	}
	f.requireCoordinating(q1, q2)
	f.requireArchivedOnce(released)
	f.requireKept(released)
	f.requireKept(older...)

	f.cancel(q2)
	f.fresh()
	newer := []domain.Batch{}
	for i := range 15 {
		newer = append(newer, f.add(len(older)+2+i, 0, now))
		f.step(1)
	}
	f.requireCoordinating(q1)
	f.requireCleaned(released)
	f.requireKept(older...)
	f.requireArchivedOnce(released)
	f.requireArchivedOnce(newer...)
	for _, b := range older {
		if f.store.uploads[b.ID] != 0 {
			t.Fatal("batch with a committed manifest was uploaded", b.ID, f.store.uploads[b.ID])
		}
	}
}

func TestArchiveCleansAReleasedBatchAheadOfAHeldBatch(t *testing.T) {
	f := newArchiveFixture(t)
	now := time.Now()
	t1, t2 := now.Add(-3*time.Hour), now.Add(-time.Hour)
	released, held := f.add(1, 0, t1), f.add(2, 0, t2)
	q1 := f.submit(t1.Add(-30*time.Minute), t1.Add(30*time.Minute), 1)
	q2 := f.submit(t2.Add(-30*time.Minute), t2.Add(30*time.Minute), 1)
	for i := 0; i < 5 && !(f.committed(released) && f.committed(held)); i++ {
		f.step(1)
	}
	f.requireCoordinating(q1, q2)
	f.requireArchivedOnce(released, held)
	f.requireKept(released, held)

	f.cancel(q1)
	newer := []domain.Batch{}
	for i := range 3 {
		newer = append(newer, f.add(3+i, 0, now))
		f.step(1)
	}
	f.requireCoordinating(q2)
	f.requireCleaned(released)
	f.requireKept(held)
	f.requireArchivedOnce(released, held)
	f.requireArchivedOnce(newer...)
}

func TestArchiveReadiesLogCutoffWhileAQueryCanReadAnOlderBatch(t *testing.T) {
	f := newArchiveFixture(t)
	now := time.Now()
	held := f.add(1, 0, now)
	q := f.submit(now.Add(-time.Hour), now.Add(time.Hour), 1)
	sameSegment := f.add(1, held.End, now)
	nextSegment := f.add(2, 0, now)
	f.step(5)
	f.requireCoordinating(q)
	for _, b := range []domain.Batch{sameSegment, nextSegment} {
		segment := domain.Segment{NodeID: archiveNodeA, ID: b.SegmentID, Fingerprint: "owned", Size: b.End}
		ready, e := observability.VerifyLogCutoff(t.Context(), f.pool, archiveNodeA, []domain.Segment{segment}, true)
		if e != nil || !ready {
			t.Fatal("archived log cutoff not ready", b.SegmentID, ready, e)
		}
	}
	f.requireKept(held)
}
