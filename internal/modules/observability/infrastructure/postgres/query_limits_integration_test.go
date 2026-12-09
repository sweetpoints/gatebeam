//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"sync"
	"testing"
	"time"
)

// queryLimitSite is the site of every job a queryLimitFixture stores.
const queryLimitSite = "33333333-3333-4333-8333-333333333333"

// queryLimitFixture is a fresh database with the legacy job store on it.
type queryLimitFixture struct {
	t      *testing.T
	pool   *pgxpool.Pool
	runner transaction.Runner
	store  *repo.Store
	// seeded counts the rows seed has inserted, to space their creation
	// times.
	seeded int
}

func newQueryLimitFixture(t *testing.T) *queryLimitFixture {
	t.Helper()
	p := testkit.Postgres(t)
	return &queryLimitFixture{t: t, pool: p, runner: postgres.NewRunner(p), store: repo.New()}
}

// queryLimitActor returns a session credential of account.
func queryLimitActor(account string) query.ActorRef {
	return query.ActorRef{UserID: account, AuthVersion: 1, CredentialKind: "session", CredentialID: "session-of-" + account}
}

// queryLimitFilter is an archive query over queryLimitSite and the last hour.
func queryLimitFilter() query.Filter {
	to := time.Now().UTC()
	return query.Filter{SiteIDs: []string{queryLimitSite}, From: to.Add(-time.Hour), To: to}
}

// seed stores n jobs of account in state, without admission, and returns
// their IDs, oldest first. Each seeded job is created about five minutes
// before it is seeded, and later than the one seeded before it. A succeeded
// job has an empty result.
func (f *queryLimitFixture) seed(account, state string, n int) []string {
	f.t.Helper()
	actor, _ := json.Marshal(queryLimitActor(account))
	filter, _ := json.Marshal(queryLimitFilter())
	ids := make([]string, n)
	for i := range ids {
		ids[i] = uuid.NewString()
		f.seeded++
		if _, e := f.pool.Exec(f.t.Context(), `INSERT INTO observability_queries(id,state,actor,filter,objects,watermark,scan_bytes,result,created_at,expires_at) VALUES($1,$2,$3,$4,'[]',0,0,CASE WHEN $2='succeeded' THEN '[]'::jsonb END,clock_timestamp()-interval '5 minutes'+$5*interval '1 millisecond',clock_timestamp()+interval '5 minutes')`, ids[i], state, actor, filter, f.seeded); e != nil {
			f.t.Fatal(e)
		}
	}
	return ids
}

// submit admits a job for account through the store and returns it.
func (f *queryLimitFixture) submit(account string) query.Job {
	f.t.Helper()
	var j query.Job
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) (e error) {
		j, e = f.store.SubmitWithin(sc, queryLimitActor(account), queryLimitFilter())
		return
	}); e != nil {
		f.t.Fatal("submit:", e)
	}
	return j
}

// claim claims a job through the store and fails the test unless it is id.
func (f *queryLimitFixture) claim(id string) query.Input {
	f.t.Helper()
	var in query.Input
	var found bool
	if e := f.runner.Within(f.t.Context(), func(sc transaction.Scope) (e error) {
		in, found, e = f.store.ClaimWithin(sc)
		return
	}); e != nil || !found || in.Job.ID != id {
		f.t.Fatalf("claim returned job %q, found %v (%v), want job %s", in.Job.ID, found, e, id)
	}
	return in
}

// complete asks the store to complete the claimed job in as succeeded with
// no rows, and returns its error.
func (f *queryLimitFixture) complete(in query.Input) error {
	return f.runner.Within(f.t.Context(), func(sc transaction.Scope) error {
		return f.store.CompleteWithin(sc, in, []domain.QueryRow{}, "")
	})
}

// finish submits a job for account, claims it and completes it, and returns
// its ID.
func (f *queryLimitFixture) finish(account string) string {
	f.t.Helper()
	j := f.submit(account)
	if e := f.complete(f.claim(j.ID)); e != nil {
		f.t.Fatal("complete:", e)
	}
	return j.ID
}

// stored reports which of ids are still stored.
func (f *queryLimitFixture) stored(ids []string) map[string]bool {
	f.t.Helper()
	out := map[string]bool{}
	rows, e := f.pool.Query(f.t.Context(), `SELECT id::text FROM observability_queries WHERE id=ANY($1::uuid[])`, ids)
	if e != nil {
		f.t.Fatal(e)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			f.t.Fatal(e)
		}
		out[id] = true
	}
	if e = rows.Err(); e != nil {
		f.t.Fatal(e)
	}
	return out
}

// finished returns how many unexpired finished jobs are stored.
func (f *queryLimitFixture) finished() int {
	f.t.Helper()
	var n int
	if e := f.pool.QueryRow(f.t.Context(), `SELECT count(*) FROM observability_queries WHERE state IN ('succeeded','failed','cancelled') AND expires_at>clock_timestamp()`).Scan(&n); e != nil {
		f.t.Fatal(e)
	}
	return n
}

func TestFinishedLogQueryEvictionOrder(t *testing.T) {
	// holding is a run of finished jobs of one account.
	type holding struct {
		account string
		jobs    int
	}
	// job is the job at index, oldest first, among an account's held jobs.
	type job struct {
		account string
		index   int
	}
	for _, c := range []struct {
		name string
		// held lists the finished jobs stored before finisher's job
		// finishes, in creation order.
		held     []holding
		finisher string
		// evicted is the job that goes.
		evicted job
	}{
		{"a finishing account that ties for the most loses its own oldest job",
			[]holding{{"a", 13}, {"b", 13}, {"c", 13}, {"d", 13}, {"e", 12}}, "e", job{"e", 0}},
		{"a finishing account that holds the most loses its own oldest job",
			[]holding{{"b", 12}, {"c", 12}, {"d", 12}, {"a", 13}, {"e", 15}}, "e", job{"e", 0}},
		{"a smaller holder evicts the oldest job of the account that holds the most",
			[]holding{{"b", 31}, {"a", 33}}, "c", job{"a", 0}},
		{"among other accounts that tie for the most the oldest of their jobs goes",
			[]holding{{"b", 1}, {"a", 32}, {"b", 31}}, "c", job{"b", 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newQueryLimitFixture(t)
			jobs := map[string][]string{}
			var all []string
			for _, h := range c.held {
				ids := f.seed(h.account, "succeeded", h.jobs)
				jobs[h.account] = append(jobs[h.account], ids...)
				all = append(all, ids...)
			}
			if n := f.finished(); n != domain.MaxFinishedQueries {
				t.Fatalf("fixture stores %d finished jobs, want %d", n, domain.MaxFinishedQueries)
			}
			all = append(all, f.finish(c.finisher))
			gone := jobs[c.evicted.account][c.evicted.index]
			kept := f.stored(all)
			for _, id := range all {
				if kept[id] == (id == gone) {
					t.Errorf("job %s stored: %v, want %v", id, kept[id], id != gone)
				}
			}
			if n := f.finished(); n != domain.MaxFinishedQueries {
				t.Errorf("%d finished jobs stored after the job finished, want %d", n, domain.MaxFinishedQueries)
			}
		})
	}
}

// queryLimitSecurity lets every actor read every site.
type queryLimitSecurity struct{}

func (queryLimitSecurity) RequireWithin(transaction.Scope, query.ActorRef, []string) error {
	return nil
}

// queryLimitEngine is a log-query engine that closes started when it starts
// and then waits until its context ends or wait passes. It sends to stopped
// whether its context ended first, then waits until release is closed and
// returns no rows.
type queryLimitEngine struct {
	started, release chan struct{}
	stopped          chan bool
	wait             time.Duration
}

func newQueryLimitEngine(wait time.Duration) queryLimitEngine {
	return queryLimitEngine{started: make(chan struct{}), release: make(chan struct{}), stopped: make(chan bool, 1), wait: wait}
}

func (e queryLimitEngine) Execute(ctx context.Context, _ query.Filter, _ []domain.Object) ([]domain.QueryRow, error) {
	close(e.started)
	select {
	case <-ctx.Done():
		e.stopped <- true
	case <-time.After(e.wait):
		e.stopped <- false
	}
	<-e.release
	return []domain.QueryRow{}, nil
}

func TestEvictionPassesOverACancelledJobUntilItsExecutionStops(t *testing.T) {
	f := newQueryLimitFixture(t)
	ctx := t.Context()
	running := f.seed("a", "queued", 1)[0]
	held := f.seed("a", "succeeded", domain.MaxFinishedQueries-24)
	f.seed("b", "succeeded", 24)
	service := query.New(f.runner, queryLimitSecurity{}, f.store)
	engine := newQueryLimitEngine(5 * time.Second)
	release := sync.OnceFunc(func() { close(engine.release) })
	t.Cleanup(release)
	step := make(chan error, 1)
	go func() { step <- query.NewCoordinator(service, engine).Step(ctx) }()
	select {
	case <-engine.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the coordinator did not start executing the queued job")
	}
	var claimed query.Input
	if e := f.runner.Within(ctx, func(sc transaction.Scope) (e error) {
		claimed, _, e = f.store.FetchWithin(sc, running)
		return
	}); e != nil || claimed.Job.State != "running" {
		t.Fatalf("job is %q (%v), want running", claimed.Job.State, e)
	}

	if e := service.Cancel(ctx, queryLimitActor("a"), running); e != nil {
		t.Fatal("cancel:", e)
	}
	kept := f.stored([]string{running, held[0]})
	if !kept[running] || kept[held[0]] {
		t.Errorf("after the cancel, the cancelled job is stored: %v and the account's next oldest job is stored: %v, want true and false", kept[running], kept[held[0]])
	}
	if n := f.finished(); n != domain.MaxFinishedQueries {
		t.Errorf("%d finished jobs stored after the cancel, want %d", n, domain.MaxFinishedQueries)
	}
	select {
	case interrupted := <-engine.stopped:
		if !interrupted {
			t.Error("the cancelled job's execution ran until the engine gave up instead of being interrupted")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled job's execution was not interrupted")
	}
	if e := f.complete(claimed); !errors.Is(e, domain.ErrIncomplete) {
		t.Errorf("completion of the cancelled job before its execution returned gave %v, want domain.ErrIncomplete", e)
	}
	var state string
	if e := f.pool.QueryRow(ctx, `SELECT state FROM observability_queries WHERE id=$1`, running).Scan(&state); e != nil || state != "cancelled" {
		t.Errorf("the cancelled job is %q (%v) after the refused completion, want cancelled", state, e)
	}
	release()
	if e := <-step; e != nil {
		t.Error("coordinator step of the cancelled job:", e)
	}

	f.finish("c")
	kept = f.stored([]string{running, held[1]})
	if kept[running] || !kept[held[1]] {
		t.Errorf("after the execution stopped and another job finished, the cancelled job is stored: %v and the account's next oldest job is stored: %v, want false and true", kept[running], kept[held[1]])
	}
}

// queryLimitNodes is the set of nodes that local jobs target.
type queryLimitNodes []query.LocalNode

func (n queryLimitNodes) TargetsWithin(transaction.Scope) ([]query.LocalNode, error) {
	return n, nil
}

func TestEvictionPassesOverACancelledLocalJobUntilItsNodePartStops(t *testing.T) {
	f := newQueryLimitFixture(t)
	ctx := t.Context()
	node := query.LocalNode{NodeID: "44444444-4444-4444-8444-444444444444", Epoch: 1}
	service := query.New(f.runner, queryLimitSecurity{}, f.store)
	service.SetNodes(queryLimitNodes{node})
	local := queryLimitFilter()
	local.Source = "local"
	job, e := service.Submit(ctx, queryLimitActor("a"), local)
	if e != nil || job.State != "coordinating" {
		t.Fatalf("local submission returned state %q (%v), want coordinating", job.State, e)
	}
	// Every other account holds one finished job, so once the local job is
	// cancelled its account ties for the most and the local job is the first
	// in eviction order.
	var held []string
	for i := 0; i < domain.MaxFinishedQueries; i++ {
		held = append(held, f.seed(fmt.Sprintf("held-%d", i), "succeeded", 1)...)
	}
	parts := repo.NewNodeScope(node.NodeID, node.Epoch)
	engine := newQueryLimitEngine(5 * time.Second)
	release := sync.OnceFunc(func() { close(engine.release) })
	t.Cleanup(release)
	step := make(chan error, 1)
	go func() {
		step <- query.NewCoordinator(query.New(f.runner, queryLimitSecurity{}, parts), engine).Step(ctx)
	}()
	select {
	case <-engine.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the node did not start executing the local job's part")
	}
	part := query.Input{Job: query.Job{ID: job.ID}, Target: node}
	if e := f.pool.QueryRow(ctx, `SELECT lease::text FROM observability_query_parts WHERE query_id=$1 AND state='running'`, job.ID).Scan(&part.Token); e != nil {
		t.Fatal("the local job's part is not running:", e)
	}

	if e := service.Cancel(ctx, queryLimitActor("a"), job.ID); e != nil {
		t.Fatal("cancel:", e)
	}
	kept := f.stored([]string{job.ID, held[0]})
	if !kept[job.ID] || kept[held[0]] {
		t.Errorf("after the cancel, the cancelled local job is stored: %v and the next job in eviction order is stored: %v, want true and false", kept[job.ID], kept[held[0]])
	}
	if n := f.finished(); n != domain.MaxFinishedQueries {
		t.Errorf("%d finished jobs stored after the cancel, want %d", n, domain.MaxFinishedQueries)
	}
	select {
	case interrupted := <-engine.stopped:
		if !interrupted {
			t.Error("the cancelled local job's part ran until the engine gave up instead of being interrupted")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled local job's part was not interrupted")
	}
	if e := f.runner.Within(ctx, func(sc transaction.Scope) error {
		return parts.CompleteWithin(sc, part, []domain.QueryRow{}, "")
	}); !errors.Is(e, domain.ErrIncomplete) {
		t.Errorf("completion of the cancelled local job's part before its execution returned gave %v, want domain.ErrIncomplete", e)
	}
	release()
	if e := <-step; e != nil {
		t.Error("node coordinator step of the cancelled local job's part:", e)
	}

	next := f.finish("a")
	kept = f.stored([]string{job.ID, next})
	if kept[job.ID] || !kept[next] {
		t.Errorf("after the part stopped and the account's next job finished, the cancelled local job is stored: %v and the account's next job is stored: %v, want false and true", kept[job.ID], kept[next])
	}
	var n int
	if e := f.pool.QueryRow(ctx, `SELECT count(*) FROM observability_query_parts WHERE query_id=$1`, job.ID).Scan(&n); e != nil || n != 0 {
		t.Errorf("%d node parts of the cancelled local job are stored (%v), want none", n, e)
	}
}

func TestParallelCompletionsKeepTheFinishedStoreBounded(t *testing.T) {
	f := newQueryLimitFixture(t)
	for i := 0; i < domain.MaxFinishedQueries/16; i++ {
		f.seed(fmt.Sprintf("held-%d", i), "succeeded", 16)
	}
	var claimed []query.Input
	for _, id := range f.seed("running", "queued", domain.MaxAccountActiveQueries) {
		claimed = append(claimed, f.claim(id))
	}
	errs := make(chan error, len(claimed))
	start := make(chan struct{})
	for _, in := range claimed {
		go func() {
			<-start
			errs <- f.complete(in)
		}()
	}
	close(start)
	for range claimed {
		if e := <-errs; e != nil {
			t.Error("parallel completion:", e)
		}
	}
	if n := f.finished(); n != domain.MaxFinishedQueries {
		t.Errorf("%d finished jobs stored after the parallel completions, want %d", n, domain.MaxFinishedQueries)
	}
}

func TestParallelSubmissionsStayWithinEveryLimit(t *testing.T) {
	f := newQueryLimitFixture(t)
	service := query.New(f.runner, queryLimitSecurity{}, f.store)
	// submit calls service.Submit for each account in accounts at once, n
	// times each, and returns how many submissions were admitted. Every
	// other submission must get domain.ErrCapacity.
	submit := func(n int, accounts ...string) (admitted int) {
		t.Helper()
		results := make(chan error, n*len(accounts))
		start := make(chan struct{})
		for _, account := range accounts {
			for range n {
				go func() {
					<-start
					_, e := service.Submit(t.Context(), queryLimitActor(account), queryLimitFilter())
					results <- e
				}()
			}
		}
		close(start)
		for range n * len(accounts) {
			switch e := <-results; {
			case e == nil:
				admitted++
			case !errors.Is(e, domain.ErrCapacity):
				t.Error("parallel submission:", e)
			}
		}
		return
	}
	finishAll := func() {
		t.Helper()
		if _, e := f.pool.Exec(t.Context(), `UPDATE observability_queries SET state='succeeded',result='[]'`); e != nil {
			t.Fatal(e)
		}
	}
	if n := submit(3*domain.MaxAccountActiveQueries, "one"); n != domain.MaxAccountActiveQueries {
		t.Errorf("%d of one account's parallel submissions admitted, want %d", n, domain.MaxAccountActiveQueries)
	}
	finishAll()
	if n := submit(3*domain.MaxAccountActiveQueries, "one"); n != domain.MaxAccountRetainedQueries-domain.MaxAccountActiveQueries {
		t.Errorf("%d of parallel submissions from an account with %d finished jobs admitted, want %d", n, domain.MaxAccountActiveQueries, domain.MaxAccountRetainedQueries-domain.MaxAccountActiveQueries)
	}
	finishAll()
	if n := submit(3*domain.MaxAccountActiveQueries, "one"); n != 0 {
		t.Errorf("%d of parallel submissions from an account at its retained limit of %d jobs admitted, want none", n, domain.MaxAccountRetainedQueries)
	}
	var accounts []string
	for i := 0; i <= domain.MaxActiveQueries/domain.MaxAccountActiveQueries; i++ {
		accounts = append(accounts, fmt.Sprintf("many-%d", i))
	}
	if n := submit(domain.MaxAccountActiveQueries, accounts...); n != domain.MaxActiveQueries {
		t.Errorf("%d of %d accounts' parallel submissions admitted, want %d", n, len(accounts), domain.MaxActiveQueries)
	}
}
