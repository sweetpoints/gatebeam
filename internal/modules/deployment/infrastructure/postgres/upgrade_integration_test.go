//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"gatebeam/internal/modules/deployment/application/upgrade"
	"gatebeam/internal/modules/deployment/domain"
	repo "gatebeam/internal/modules/deployment/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgconn"
	"strings"
	"testing"
)

func TestUpgradeJournalFencesConcurrentBatchesAndStaleOwner(t *testing.T) {
	p := testkit.Postgres(t)
	s := repo.UpgradeStore{Pool: p}
	ctx := t.Context()
	r := upgrade.Run{Plan: upgrade.Plan{ID: "33333333-3333-4333-8333-333333333333"}, Owner: "projects/owned/zones/us-west1-c/instances/old", Revision: 1, State: "running"}
	if e := s.Create(ctx, r); e != nil {
		t.Fatal(e)
	}
	other := r
	other.Plan.ID = "44444444-4444-4444-8444-444444444444"
	if e := s.Create(ctx, other); e == nil {
		t.Fatal("concurrent active upgrade")
	}
	r.Revision = 2
	r.State = "paused"
	if e := s.Save(ctx, r, 1); e != nil {
		t.Fatal(e)
	}
	next := r
	next.Revision = 3
	next.Owner = "projects/owned/zones/us-west1-c/instances/new"
	next.State = "running"
	if e := s.Save(ctx, next, 2); e != nil {
		t.Fatal(e)
	}
	r.Revision = 3
	if e := s.Save(ctx, r, 2); e == nil {
		t.Fatal("stale owner resumed after takeover")
	}
	got, e := s.Load(ctx, r.Plan.ID)
	if e != nil || got.Owner != next.Owner || got.State != "running" {
		t.Fatal(got, e)
	}
}

func TestUpgradeImageApprovalRequiresRecordedPreviousPolicy(t *testing.T) {
	p := testkit.Postgres(t)
	ctx := t.Context()
	s := repo.UpgradeStore{Pool: p}
	id := "11111111-1111-4111-8111-111111111111"
	old := strings.Repeat("a", 64)
	next := strings.Repeat("b", 64)
	n := domain.NodeDeployment{Node: domain.NodeRef{ID: id, Epoch: 1}, Roles: map[string]domain.RoleDeployment{"management": {Image: "registry.test/api@sha256:" + old}}}
	step := upgrade.Step{ID: "33333333-3333-4333-8333-333333333333-001", Kind: "approve-images", Node: n.Node, Targets: []domain.NodeDeployment{n}, Images: map[string]string{"management": "registry.test/api@sha256:" + next}}
	run := upgrade.Run{Plan: upgrade.Plan{ID: step.ID[:36]}, Owner: "owned", Revision: 1, State: "running", Pending: &step}
	if e := s.Create(ctx, run); e != nil {
		t.Fatal(e)
	}
	insert := func(digest string) {
		body, _ := json.Marshal(map[string]any{"BridgeImages": map[string]string{"management": "sha256:" + digest}})
		if _, e := p.Exec(ctx, `INSERT INTO deployment_nodes(id,epoch,principal,registration,enabled) VALUES($1,1,'owned-principal',$2,true) ON CONFLICT(id) DO UPDATE SET registration=$2`, id, body); e != nil {
			t.Fatal(e)
		}
	}
	insert(strings.Repeat("c", 64))
	if e := s.ApproveUpgradeImages(ctx, step); e == nil {
		t.Fatal("concurrent registry policy overwritten")
	}
	insert(old)
	if e := s.ApproveUpgradeImages(ctx, step); e != nil {
		t.Fatal(e)
	}
	var before, after []byte
	if e := p.QueryRow(ctx, `SELECT registration FROM deployment_nodes WHERE id=$1`, id).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if e := s.VerifyUpgradeImages(ctx, step); e != nil {
		t.Fatal(e)
	}
	if e := p.QueryRow(ctx, `SELECT registration FROM deployment_nodes WHERE id=$1`, id).Scan(&after); e != nil || !bytes.Equal(before, after) {
		t.Fatal("verification mutated policy", e)
	}
}

func TestLocalUpgradeJournalFencesWorkstationProcesses(t *testing.T) {
	base := repo.UpgradeStore{Pool: testkit.Postgres(t)}
	ctx := t.Context()
	first, releaseFirst, err := base.LockLocalJournal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseFirst()
	if _, releaseUnexpected, err := base.LockLocalJournal(ctx); err == nil {
		releaseUnexpected()
		t.Fatal("second process obtained the local upgrade journal")
	}
	run := upgrade.Run{
		Plan:  upgrade.Plan{ID: "33333333-3333-4333-8333-333333333333"},
		Owner: "local/11111111-1111-4111-8111-111111111111", Revision: 1, State: "running",
	}
	if err = first.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	releaseFirst()
	second, releaseSecond, err := base.LockLocalJournal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseSecond()
	run.Revision = 2
	if err = first.Save(ctx, run, 1); err == nil {
		t.Fatal("old process reconnected and wrote after fencing")
	}
	run.Owner = "local/22222222-2222-4222-8222-222222222222"
	if err = second.Save(ctx, run, 1); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyIngressRejectsActiveOrUnknownRelease(t *testing.T) {
	pool := testkit.Postgres(t)
	store := repo.UpgradeStore{Pool: pool}
	ctx := t.Context()
	setRelease := func(id, state, snapshot string) {
		t.Helper()
		_, err := pool.Exec(ctx, `WITH c AS (
          INSERT INTO deployment_candidates(id, body, input_digest) VALUES($1, $2::jsonb, repeat('a',64)) RETURNING id
        ) INSERT INTO deployment_releases(id,state) SELECT id,$3 FROM c`, id, snapshot, state)
		if err != nil {
			t.Fatal(err)
		}
		if state == "succeeded" {
			_, err = pool.Exec(ctx, `INSERT INTO deployment_runtime(id,release_id,artifact_id,version)
              VALUES(true,$1,repeat('a',64),'v') ON CONFLICT(id) DO UPDATE SET release_id=excluded.release_id`, id)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func() error {
		_, release, err := store.LockEmptyIngress(ctx)
		if err == nil {
			release()
		}
		return err
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	setRelease("11111111-1111-4111-8111-111111111111", "succeeded", `{"snapshot":{"sites":[{"config":{"enabled":false}}]}}`)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	setRelease("22222222-2222-4222-8222-222222222222", "succeeded", `{"snapshot":{"sites":[{"config":{"enabled":true}}]}}`)
	if err := check(); err == nil {
		t.Fatal("enabled published site bypassed the empty ingress guard")
	}
	setRelease("33333333-3333-4333-8333-333333333333", "succeeded", `{"snapshot":{"sites":[]}}`)
	setRelease("44444444-4444-4444-8444-444444444444", "queued", `{"snapshot":{"sites":[]}}`)
	if err := check(); err == nil {
		t.Fatal("in-flight publication bypassed the empty ingress guard")
	}
}

func TestEmptyIngressFencesPublicationDuringAndAfterExecutorSession(t *testing.T) {
	pool := testkit.Postgres(t)
	ctx := t.Context()
	store := repo.UpgradeStore{Pool: pool}
	candidate := "11111111-1111-4111-8111-111111111111"
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_candidates(id,body,input_digest) VALUES($1,'{}',repeat('a',64))`, candidate); err != nil {
		t.Fatal(err)
	}
	check, release, err := store.LockEmptyIngress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// A legacy API can still read, but its original insert must contend
	// with the rollout even if it has no knowledge of the journal.
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM deployment_releases").Scan(&count); err != nil {
		t.Fatal(err)
	}
	legacy, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Rollback(ctx)
	_, err = legacy.Exec(ctx, "LOCK TABLE deployment_releases IN ROW EXCLUSIVE MODE NOWAIT")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("legacy release writers did not contend: %v", err)
	}
	queue := func() error {
		return postgres.NewRunner(pool).Within(ctx, func(sc transaction.Scope) error {
			_, _, err := repo.New().Queue(sc, candidate)
			return err
		})
	}
	if err := queue(); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("running empty rollout must block queue: %v", err)
	}
	run := upgrade.Run{
		Plan: upgrade.Plan{
			ID:      "33333333-3333-4333-8333-333333333333",
			Request: upgrade.Request{EmptyIngress: true},
		},
		Owner: "local/11111111-1111-4111-8111-111111111111", Revision: 1, State: "running",
	}
	if err := store.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx); err != nil {
		t.Fatal(err)
	}
	release()
	if err := check(ctx); err == nil {
		t.Fatal("the lost guard still passed its safety check")
	}
	if err := queue(); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("persisted rollout must block queue after session release: %v", err)
	}
	run.Revision, run.State = 2, "completed"
	if err := store.Save(ctx, run, 1); err != nil {
		t.Fatal(err)
	}
	if err := queue(); err != nil {
		t.Fatalf("completed rollout must permit queue: %v", err)
	}
}
