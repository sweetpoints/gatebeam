//go:build integration

package observability_test

import (
	"gatebeam/internal/modules/observability/application/query"
	observabilitypg "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func localExpiryFixture(t *testing.T, due, fresh int) (*pgxpool.Pool, *query.Service, query.ActorRef, []query.Job) {
	t.Helper()
	pool := testkit.Postgres(t)
	service := query.New(postgres.NewRunner(pool), nodeQuerySecurity{}, observabilitypg.New())
	service.SetNodes(nodeQueryTargets{
		{NodeID: "11111111-1111-4111-8111-111111111111", Epoch: 1},
		{NodeID: "22222222-2222-4222-8222-222222222222", Epoch: 1},
	})
	actor := query.ActorRef{UserID: "reader"}
	now := time.Now()
	filter := query.Filter{
		Source: "local", SiteIDs: []string{"33333333-3333-4333-8333-333333333333"},
		From: now.Add(-time.Minute), To: now,
	}
	var jobs []query.Job
	for i := range due + fresh {
		job, err := service.Submit(t.Context(), actor, filter)
		if err != nil {
			t.Fatal(err)
		}
		if i < due {
			if _, err := pool.Exec(t.Context(), `UPDATE observability_queries SET created_at=clock_timestamp()-interval '2 minutes' WHERE id=$1`, job.ID); err != nil {
				t.Fatal(err)
			}
		}
		jobs = append(jobs, job)
	}
	return pool, service, actor, jobs
}

func requireLocalExpiryState(t *testing.T, pool *pgxpool.Pool, job query.Job, state, coverage string) {
	t.Helper()
	var gotState, gotCoverage string
	err := pool.QueryRow(t.Context(), `SELECT state, coverage FROM observability_queries WHERE id=$1`, job.ID).Scan(&gotState, &gotCoverage)
	if err != nil || gotState != state || gotCoverage != coverage {
		t.Errorf("job %s has state %q and coverage %q (%v), want %q and %q", job.ID, gotState, gotCoverage, err, state, coverage)
	}
}

func TestResultReadFinishesOnlyTheReadJob(t *testing.T) {
	pool, service, actor, jobs := localExpiryFixture(t, 2, 1)
	page, err := service.Fetch(t.Context(), actor, jobs[1].ID, "")
	if err != nil || page.Job.ID != jobs[1].ID || page.Job.State != "succeeded" || page.Job.Coverage != "local_incomplete" {
		t.Fatalf("fetch returned %v (%v), want the read job finished with incomplete coverage", page.Job, err)
	}
	page, err = service.Fetch(t.Context(), actor, jobs[2].ID, "")
	if err != nil || page.Job.State != "coordinating" {
		t.Errorf("fetch returned state %q (%v), want coordinating for a job not yet due", page.Job.State, err)
	}
	requireLocalExpiryState(t, pool, jobs[0], "coordinating", "local_pending")
}

func auditLocalFinishes(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `
		CREATE TABLE local_finishes (job_id uuid PRIMARY KEY, tx_id text NOT NULL);
		CREATE FUNCTION record_local_finish() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			INSERT INTO local_finishes VALUES (NEW.id, pg_current_xact_id()::text);
			RETURN NEW;
		END $$;
		CREATE TRIGGER local_finish AFTER UPDATE ON observability_queries
			FOR EACH ROW WHEN (NEW.state = 'succeeded') EXECUTE FUNCTION record_local_finish();
	`); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerFinishesOneDueJobPerTransaction(t *testing.T) {
	pool, service, _, jobs := localExpiryFixture(t, 3, 0)
	auditLocalFinishes(t, pool)
	if err := query.NewCoordinator(service, nil).Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		requireLocalExpiryState(t, pool, job, "succeeded", "local_incomplete")
	}
	var finished, transactions int
	err := pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT tx_id) FROM local_finishes`).Scan(&finished, &transactions)
	if err != nil || finished != len(jobs) || transactions != finished {
		t.Errorf("recorded %d finishes in %d transactions (%v), want %d finishes in separate transactions", finished, transactions, err, len(jobs))
	}
}

func TestWorkersAndReaderFinishEachDueJobOnce(t *testing.T) {
	pool, service, actor, jobs := localExpiryFixture(t, 3, 0)
	auditLocalFinishes(t, pool)
	start := make(chan struct{})
	done := make(chan error, 3)
	for range 2 {
		go func() {
			<-start
			done <- query.NewCoordinator(service, nil).Step(t.Context())
		}()
	}
	go func() {
		<-start
		_, err := service.Fetch(t.Context(), actor, jobs[0].ID, "")
		done <- err
	}()
	close(start)
	for range 3 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	for _, job := range jobs {
		requireLocalExpiryState(t, pool, job, "succeeded", "local_incomplete")
	}
	var finished int
	err := pool.QueryRow(t.Context(), `SELECT count(*) FROM local_finishes`).Scan(&finished)
	if err != nil || finished != len(jobs) {
		t.Errorf("recorded %d finishes (%v), want one for each of %d jobs", finished, err, len(jobs))
	}
}
