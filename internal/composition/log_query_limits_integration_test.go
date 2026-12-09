//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gatebeam/internal/modules/identity/infrastructure/credential"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/testkit"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// queryLimitEngine is a log-query engine that returns no rows.
type queryLimitEngine struct{}

func (queryLimitEngine) Execute(context.Context, query.Filter, []domain.Object) ([]domain.QueryRow, error) {
	return []domain.QueryRow{}, nil
}

// queryLimitFixture is a fresh database with one site, the composed API
// handler on it, and a history coordinator whose engine is queryLimitEngine.
type queryLimitFixture struct {
	t      *testing.T
	pool   *pgxpool.Pool
	api    http.Handler
	site   string
	worker *query.Coordinator
}

func newQueryLimitFixture(t *testing.T) *queryLimitFixture {
	t.Helper()
	p := testkit.Postgres(t)
	return &queryLimitFixture{t: t, pool: p, api: logQueryAPI(t, p), site: newLogQuerySite(t, p), worker: query.NewCoordinator(NewHistory(p), queryLimitEngine{})}
}

// queryLimitCaller is one credential of an account, as logQueryReader
// describes it, and the site the caller's submissions query.
type queryLimitCaller struct {
	logQueryReader
	site string
}

// reader creates an active readonly account with a grant on the fixture's
// site and returns a view token of it.
func (f *queryLimitFixture) reader() queryLimitCaller {
	f.t.Helper()
	return f.readerOn(f.site)
}

// readerOn creates an active readonly account with a grant on site and
// returns a view token of it scoped to site.
func (f *queryLimitFixture) readerOn(site string) queryLimitCaller {
	f.t.Helper()
	return queryLimitCaller{newLogQueryReader(f.t, f.pool, site), site}
}

// viewToken adds a view token, scoped to c's site, to c's account and
// returns it.
func (f *queryLimitFixture) viewToken(c queryLimitCaller) queryLimitCaller {
	f.t.Helper()
	return queryLimitCaller{newLogQueryToken(f.t, f.pool, c.actor.UserID, c.site), c.site}
}

// session adds an interactive session to c's account and returns it, with
// c's site.
func (f *queryLimitFixture) session(c queryLimitCaller) queryLimitCaller {
	f.t.Helper()
	return queryLimitCaller{newLogQuerySession(f.t, f.pool, c.actor.UserID), c.site}
}

// admin creates an active administrator account without site grants and
// returns an interactive session of it, with the fixture's site.
func (f *queryLimitFixture) admin() queryLimitCaller {
	f.t.Helper()
	account, _ := credential.New().NewID()
	execSQL(f.t, f.pool, `INSERT INTO identity_accounts(id,name,state,auth_version,last_step,seed,invite_expires,locked_until,role)VALUES($1,$1,'active',1,-1,'','0001-01-01','0001-01-01','admin')`, account)
	return queryLimitCaller{newLogQuerySession(f.t, f.pool, account), f.site}
}

// send sends method path with body to the API as c and returns the response.
func (f *queryLimitFixture) send(c queryLimitCaller, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if c.session != "" {
		req.AddCookie(&http.Cookie{Name: "gatebeam-dev", Value: c.session})
		req.Header.Set("Origin", "http://localhost")
		req.Header.Set("X-CSRF-Token", c.csrf)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res := httptest.NewRecorder()
	f.api.ServeHTTP(res, req)
	return res
}

// submit sends POST /log-queries as c, for an archive query over c's site
// and the last hour, and returns the response.
func (f *queryLimitFixture) submit(c queryLimitCaller) *httptest.ResponseRecorder {
	f.t.Helper()
	to := time.Now().UTC().Truncate(time.Second)
	return f.submitOver(c, c.site, to.Add(-time.Hour), to)
}

// submitOver sends POST /log-queries as c, for an archive query over site
// from from to to, and returns the response.
func (f *queryLimitFixture) submitOver(c queryLimitCaller, site string, from, to time.Time) *httptest.ResponseRecorder {
	f.t.Helper()
	body, e := json.Marshal(map[string]any{"source": "archive", "SiteIDs": []string{site}, "From": from, "To": to})
	if e != nil {
		f.t.Fatal(e)
	}
	return f.send(c, "POST", "/log-queries", string(body))
}

// admitted submits as c and returns the job's ID. It fails the test unless
// the submission gets 202 with a job ID.
func (f *queryLimitFixture) admitted(c queryLimitCaller, what string) string {
	f.t.Helper()
	res := f.submit(c)
	var job query.Job
	if res.Code != 202 || json.Unmarshal(res.Body.Bytes(), &job) != nil || job.ID == "" {
		f.t.Fatalf("%s returned %d %.200s, want 202 with a job ID", what, res.Code, strings.TrimSpace(res.Body.String()))
	}
	return job.ID
}

// refused submits as c and fails the test unless the submission gets 413
// with only code query_limit.
func (f *queryLimitFixture) refused(c queryLimitCaller, what string) {
	f.t.Helper()
	wantError(f.t, what, f.submit(c), 413, "query_limit")
}

// drain runs coordinator steps, each of which claims and finishes at most
// one job, until no unexpired archive job is queued or running. After every
// step it checks the store with bounded.
func (f *queryLimitFixture) drain() {
	f.t.Helper()
	for i := 0; ; i++ {
		var pending int
		if e := f.pool.QueryRow(f.t.Context(), `SELECT count(*) FROM observability_queries WHERE state IN ('queued','running') AND expires_at>clock_timestamp()`).Scan(&pending); e != nil {
			f.t.Fatal(e)
		}
		if pending == 0 {
			return
		}
		if i > 4*domain.MaxActiveQueries {
			f.t.Fatalf("%d jobs still queued or running after %d coordinator steps", pending, i)
		}
		if e := f.worker.Step(f.t.Context()); e != nil {
			f.t.Fatal("coordinator step:", e)
		}
		f.bounded("after a coordinator step")
	}
}

// stored returns how many unexpired jobs the store holds that are finished,
// and how many it holds in any state.
func (f *queryLimitFixture) stored() (finished, all int) {
	f.t.Helper()
	if e := f.pool.QueryRow(f.t.Context(), `SELECT count(*) FILTER (WHERE state IN ('succeeded','failed','cancelled')),count(*) FROM observability_queries WHERE expires_at>clock_timestamp()`).Scan(&finished, &all); e != nil {
		f.t.Fatal(e)
	}
	return
}

// bounded fails the test unless the store holds at most
// domain.MaxFinishedQueries finished jobs, and at most that many plus
// domain.MaxActiveQueries jobs in any state. It holds whenever no cancelled
// job's execution is still running, which no test here leaves.
func (f *queryLimitFixture) bounded(when string) {
	f.t.Helper()
	most := domain.MaxFinishedQueries + domain.MaxActiveQueries
	if finished, all := f.stored(); finished > domain.MaxFinishedQueries || all > most {
		f.t.Fatalf("%s the store holds %d finished of %d jobs, want at most %d finished and %d in all", when, finished, all, domain.MaxFinishedQueries, most)
	}
}

// state returns the state and error code of job id. It fails the test if
// the job is not stored.
func (f *queryLimitFixture) state(id string) (state, code string) {
	f.t.Helper()
	if e := f.pool.QueryRow(f.t.Context(), `SELECT state,error FROM observability_queries WHERE id=$1`, id).Scan(&state, &code); e != nil {
		f.t.Fatalf("job %s: %v", id, e)
	}
	return
}

// listed reports whether c's GET /log-queries lists job id. It fails the
// test unless the list returns 200.
func (f *queryLimitFixture) listed(c queryLimitCaller, id string) bool {
	f.t.Helper()
	res := f.send(c, "GET", "/log-queries?limit=100", "")
	var out struct {
		Items []query.Job `json:"items"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil {
		f.t.Fatalf("list returned %d %.200s, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
	for _, j := range out.Items {
		if j.ID == id {
			return true
		}
	}
	return false
}

// accountJobs returns how many unexpired stored jobs of account are active,
// and how many there are in any state, whichever credential submitted them.
func (f *queryLimitFixture) accountJobs(account string) (active, all int) {
	f.t.Helper()
	if e := f.pool.QueryRow(f.t.Context(), `SELECT count(*) FILTER (WHERE state IN ('queued','running','coordinating')),count(*) FROM observability_queries WHERE actor->>'UserID'=$1 AND expires_at>clock_timestamp()`, account).Scan(&active, &all); e != nil {
		f.t.Fatal(e)
	}
	return
}

func TestLogQueryAccountLimitsAreSharedByItsCredentials(t *testing.T) {
	f := newQueryLimitFixture(t)
	token := f.reader()
	session := f.session(token)
	other := f.reader()
	both := []queryLimitCaller{token, session}

	for i := 0; i < domain.MaxAccountActiveQueries; i++ {
		f.admitted(both[i%2], fmt.Sprintf("submission %d from the account's token and session", i+1))
	}
	f.refused(token, "token's submission with the account's active limit reached")
	f.refused(session, "session's submission with the account's active limit reached")
	f.admitted(other, "another account's submission with the first account's active limit reached")
	f.drain()
	for i := domain.MaxAccountActiveQueries; i < domain.MaxAccountRetainedQueries; i++ {
		f.admitted(both[i%2], fmt.Sprintf("submission %d from the account's token and session", i+1))
	}
	f.drain()
	if active, all := f.accountJobs(token.actor.UserID); active != 0 || all != domain.MaxAccountRetainedQueries {
		t.Fatalf("the account holds %d active of %d stored jobs, want none active of %d", active, all, domain.MaxAccountRetainedQueries)
	}
	f.refused(token, "token's submission with the account's retained limit reached")
	f.refused(session, "session's submission with the account's retained limit reached")
	f.admitted(other, "another account's submission with the first account's retained limit reached")
}

func TestLogQueryActiveBoundCoversAllAccountsAndFreesOnCancel(t *testing.T) {
	f := newQueryLimitFixture(t)
	var owner queryLimitCaller
	var job string
	for a := 0; a < domain.MaxActiveQueries/domain.MaxAccountActiveQueries; a++ {
		r := f.readerOn(newLogQuerySite(t, f.pool))
		for i := 0; i < domain.MaxAccountActiveQueries; i++ {
			owner, job = r, f.admitted(r, fmt.Sprintf("account %d's submission %d", a+1, i+1))
		}
	}
	next, admin := f.readerOn(newLogQuerySite(t, f.pool)), f.admin()
	f.refused(next, "another account's submission with every active place taken")
	f.refused(admin, "an administrator's submission with every active place taken")
	f.cancel(owner, job)
	f.admitted(next, "the other account's submission after one active job was cancelled")
}

// cancel sends POST /log-queries/{id}/cancel as c and fails the test unless
// it gets 204.
func (f *queryLimitFixture) cancel(c queryLimitCaller, id string) {
	f.t.Helper()
	if res := f.send(c, "POST", "/log-queries/"+id+"/cancel", "{}"); res.Code != 204 {
		f.t.Fatalf("cancel of %s returned %d %.200s, want 204", id, res.Code, strings.TrimSpace(res.Body.String()))
	}
}

func TestLogQueryCancelFreesAnActivePlaceButNotARetainedOne(t *testing.T) {
	f := newQueryLimitFixture(t)
	below := f.reader()
	var jobs []string
	for i := 0; i < domain.MaxAccountActiveQueries; i++ {
		jobs = append(jobs, f.admitted(below, fmt.Sprintf("submission %d", i+1)))
	}
	f.refused(below, "submission with the active limit reached")
	f.cancel(below, jobs[0])
	f.admitted(below, "submission after cancelling an active job, below the retained limit")

	full := f.reader()
	for i := 0; i < domain.MaxAccountRetainedQueries-domain.MaxAccountActiveQueries; i++ {
		f.admitted(full, fmt.Sprintf("submission %d of the jobs run to succeeded", i+1))
	}
	f.drain()
	jobs = nil
	for i := 0; i < domain.MaxAccountActiveQueries; i++ {
		jobs = append(jobs, f.admitted(full, fmt.Sprintf("active submission %d", i+1)))
	}
	if active, all := f.accountJobs(full.actor.UserID); active != domain.MaxAccountActiveQueries || all != domain.MaxAccountRetainedQueries {
		t.Fatalf("the account holds %d active of %d stored jobs, want %d of %d", active, all, domain.MaxAccountActiveQueries, domain.MaxAccountRetainedQueries)
	}
	f.cancel(full, jobs[0])
	f.refused(full, "submission after cancelling an active job at the retained limit")
}

func TestLogQueryFullFinishedStoreAdmitsSubmissionsAndEvictsWhenOneFinishes(t *testing.T) {
	f := newQueryLimitFixture(t)
	holders := make([]queryLimitCaller, domain.MaxFinishedQueries/domain.MaxAccountRetainedQueries)
	for i := range holders {
		holders[i] = f.reader()
	}
	var oldest string
	for round := 0; round < domain.MaxAccountRetainedQueries/domain.MaxAccountActiveQueries; round++ {
		for a, h := range holders {
			for i := 0; i < domain.MaxAccountActiveQueries; i++ {
				id := f.admitted(h, fmt.Sprintf("account %d's submission %d", a+1, round*domain.MaxAccountActiveQueries+i+1))
				if oldest == "" {
					oldest = id
				}
			}
			f.drain()
		}
	}
	if finished, _ := f.stored(); finished != domain.MaxFinishedQueries {
		t.Fatalf("the store holds %d finished jobs, want %d", finished, domain.MaxFinishedQueries)
	}
	owner := holders[0]
	if !f.listed(owner, oldest) {
		t.Fatal("the owner's list misses its oldest job while it is stored")
	}

	job := f.admitted(f.reader(), "a new account's submission with the finished store full")
	f.bounded("after the new account's submission")
	if e := f.worker.Step(t.Context()); e != nil {
		t.Fatal("coordinator step:", e)
	}
	if state, _ := f.state(job); state != "succeeded" {
		t.Fatalf("the new account's job is %s after one coordinator step, want succeeded", state)
	}
	f.bounded("after the new account's job finished")
	// The four holders tie for the most finished jobs, so the oldest of
	// their jobs goes: the first holder's first job.
	for i, h := range holders {
		want := domain.MaxAccountRetainedQueries
		if i == 0 {
			want--
		}
		if _, all := f.accountJobs(h.actor.UserID); all != want {
			t.Errorf("account %d holds %d jobs after the new account's job finished, want %d", i+1, all, want)
		}
	}
	if f.listed(owner, oldest) {
		t.Error("the owner's list still shows its evicted job")
	}
	wantError(t, "the owner's fetch of its evicted job", f.send(owner, "GET", "/log-queries/"+oldest, ""), 403, "forbidden")
	wantError(t, "the owner's download of its evicted job", f.send(owner, "GET", "/log-queries/"+oldest+"/download", ""), 403, "forbidden")
	f.admitted(f.admin(), "an administrator's submission with the finished store full")
	f.bounded("after the administrator's submission")
}

func TestLogQueryStoreStaysBoundedWhileManyAccountsFinishJobs(t *testing.T) {
	f := newQueryLimitFixture(t)
	accounts := make([]queryLimitCaller, domain.MaxFinishedQueries/domain.MaxAccountRetainedQueries+2)
	for i := range accounts {
		accounts[i] = f.reader()
	}
	for round := 0; round < domain.MaxAccountRetainedQueries/domain.MaxAccountActiveQueries; round++ {
		for a, c := range accounts {
			for i := 0; i < domain.MaxAccountActiveQueries; i++ {
				what := fmt.Sprintf("account %d's submission %d", a+1, round*domain.MaxAccountActiveQueries+i+1)
				f.admitted(c, what)
				f.bounded("after " + what)
			}
		}
		f.drain()
	}
	if finished, all := f.stored(); finished != domain.MaxFinishedQueries || all != domain.MaxFinishedQueries {
		t.Fatalf("the store holds %d finished of %d jobs once every job finished, want %d of %d", finished, all, domain.MaxFinishedQueries, domain.MaxFinishedQueries)
	}
	// Eviction takes from the largest holder, so none of these accounts,
	// each of which finished more jobs than an even share of the store, is
	// left with fewer than an even share, rounded down.
	least := domain.MaxFinishedQueries / len(accounts)
	for a, c := range accounts {
		if _, all := f.accountJobs(c.actor.UserID); all < least {
			t.Errorf("account %d holds %d finished jobs, want at least %d", a+1, all, least)
		}
	}
}

func TestLogQueryJobStaysWithItsCredentialAndCountsForItsAccount(t *testing.T) {
	f := newQueryLimitFixture(t)
	token := f.reader()
	session := f.session(token)
	job := f.admitted(token, "the token's submission")
	if !f.listed(token, job) {
		t.Fatal("the token's list misses its own job")
	}
	if f.listed(session, job) {
		t.Error("the session's list shows the token's job")
	}
	wantError(t, "the session's fetch of the token's job", f.send(session, "GET", "/log-queries/"+job, ""), 403, "forbidden")
	wantError(t, "the session's download of the token's job", f.send(session, "GET", "/log-queries/"+job+"/download", ""), 403, "forbidden")
	wantError(t, "the session's cancel of the token's job", f.send(session, "POST", "/log-queries/"+job+"/cancel", "{}"), 403, "forbidden")
	if state, _ := f.state(job); state != "queued" {
		t.Fatalf("the token's job is %s after the session's cancel, want queued", state)
	}
	for i := 1; i < domain.MaxAccountActiveQueries; i++ {
		f.admitted(session, fmt.Sprintf("the session's submission %d", i))
	}
	f.refused(session, "the session's submission with its own jobs and the token's at the account's active limit")
}

func TestLogQueryAccountKeepsCountingJobsOfEndedCredentialsAndCancelledJobs(t *testing.T) {
	f := newQueryLimitFixture(t)
	token := f.reader()
	account := token.actor.UserID
	other, admin := f.reader(), f.admin()
	within := func(what string) {
		t.Helper()
		if active, all := f.accountJobs(account); active > domain.MaxAccountActiveQueries || all > domain.MaxAccountRetainedQueries {
			t.Fatalf("after %s the account holds %d active of %d stored jobs, want at most %d of %d", what, active, all, domain.MaxAccountActiveQueries, domain.MaxAccountRetainedQueries)
		}
	}
	admit := func(c queryLimitCaller, what string) string {
		t.Helper()
		id := f.admitted(c, what)
		within(what)
		return id
	}
	refuse := func(c queryLimitCaller, what string) {
		t.Helper()
		f.refused(c, what)
		within(what)
	}
	logout := func(c queryLimitCaller) {
		t.Helper()
		if res := f.send(c, "POST", "/auth/logout", "{}"); res.Code != 204 {
			t.Fatalf("logout returned %d %.200s, want 204", res.Code, strings.TrimSpace(res.Body.String()))
		}
	}
	// half submits the account's next domain.MaxAccountActiveQueries jobs,
	// from token and session in turn, and returns their IDs.
	half := func(round, first int, token, session queryLimitCaller) (jobs []string) {
		t.Helper()
		for i := 0; i < domain.MaxAccountActiveQueries; i++ {
			c := []queryLimitCaller{token, session}[i%2]
			jobs = append(jobs, admit(c, fmt.Sprintf("round %d's submission %d", round, first+i)))
		}
		return
	}
	// Each round starts once the account's jobs of the earlier rounds have
	// expired.
	for round := 1; round <= 5; round++ {
		if round > 1 {
			execSQL(t, f.pool, `UPDATE observability_queries SET expires_at=clock_timestamp()-interval '1 second' WHERE actor->>'UserID'=$1`, account)
		}
		session := f.session(token)
		half(round, 1, token, session)
		refuse(token, fmt.Sprintf("round %d's submission at the active limit", round))
		execSQL(t, f.pool, `UPDATE identity_tokens SET revoked=true WHERE id=$1`, token.actor.CredentialID)
		token = f.viewToken(token)
		refuse(token, fmt.Sprintf("round %d's submission from a new token at the active limit", round))
		logout(session)
		session = f.session(token)
		refuse(session, fmt.Sprintf("round %d's submission from a new session at the active limit", round))
		f.drain()

		jobs := half(round, domain.MaxAccountActiveQueries+1, token, session)
		refuse(token, fmt.Sprintf("round %d's submission at the active and retained limits", round))
		f.cancel(token, jobs[0])
		refuse(token, fmt.Sprintf("round %d's submission at the retained limit with one of its jobs cancelled", round))
		execSQL(t, f.pool, `UPDATE identity_tokens SET expires=now()-interval '1 second' WHERE id=$1`, token.actor.CredentialID)
		token = f.viewToken(token)
		refuse(token, fmt.Sprintf("round %d's submission from a new token at the retained limit", round))
		logout(session)
		refuse(f.session(token), fmt.Sprintf("round %d's submission from a new session at the retained limit", round))
		f.drain()
		if active, all := f.accountJobs(account); active != 0 || all != domain.MaxAccountRetainedQueries {
			t.Fatalf("after round %d the account holds %d active of %d stored jobs, want none active of %d", round, active, all, domain.MaxAccountRetainedQueries)
		}
		for _, o := range []queryLimitCaller{other, admin} {
			id := f.admitted(o, fmt.Sprintf("another account's submission after round %d", round))
			execSQL(t, f.pool, `UPDATE observability_queries SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, id)
		}
	}
}

func TestLogQueryJobsOfACutOffAccountEndDeniedAndStayStored(t *testing.T) {
	f := newQueryLimitFixture(t)
	revoked, disabled := f.reader(), f.reader()
	var jobs []string
	for i := 0; i < domain.MaxAccountActiveQueries; i++ {
		jobs = append(jobs, f.admitted(revoked, fmt.Sprintf("the revoked token's submission %d", i+1)), f.admitted(disabled, fmt.Sprintf("the disabled account's submission %d", i+1)))
	}
	execSQL(t, f.pool, `UPDATE identity_tokens SET revoked=true WHERE id=$1`, revoked.actor.CredentialID)
	execSQL(t, f.pool, `UPDATE identity_accounts SET state='disabled',auth_version=auth_version+1 WHERE id=$1`, disabled.actor.UserID)
	other, admin := f.reader(), f.admin()
	f.admitted(other, "another account's submission while the cut-off jobs are queued")
	f.admitted(admin, "an administrator's submission while the cut-off jobs are queued")
	f.drain()
	for _, id := range jobs {
		if state, code := f.state(id); state != "failed" || code != "denied" {
			t.Errorf("cut-off job %s is %s with code %q, want failed with code denied", id, state, code)
		}
	}
	f.admitted(other, "another account's submission once the cut-off jobs ended")
	f.admitted(admin, "an administrator's submission once the cut-off jobs ended")
}

// archive commits a manifest whose archived objects are objects.
func (f *queryLimitFixture) archive(objects []domain.Object) {
	f.t.Helper()
	id, _ := credential.New().NewID()
	raw, e := json.Marshal(objects)
	if e != nil {
		f.t.Fatal(e)
	}
	execSQL(f.t, f.pool, `INSERT INTO observability_segments(id,fingerprint,source_name,physical_id)VALUES($1,'',$1,$1)`, id)
	execSQL(f.t, f.pool, `INSERT INTO observability_batches(id,segment_id,start_offset,end_offset,source_checksum,objects,invalid_count,schema_count,oversize_count,local_cleaned)VALUES($1,$1,0,1,'','[]',0,0,0,true)`, id)
	execSQL(f.t, f.pool, `WITH m AS (INSERT INTO observability_manifests(batch_id)VALUES($1) RETURNING sequence) INSERT INTO observability_archive_objects(object_key,manifest_sequence,site_id,min_time,max_time,bytes,metadata) SELECT o->>'Key',m.sequence,o->>'SiteID',(o->>'MinTime')::timestamptz,(o->>'MaxTime')::timestamptz,(o->>'Bytes')::bigint,o FROM m,jsonb_array_elements($2::jsonb) o`, id, raw)
}

// queryLimitObjects returns n archived objects of site of bytes each, all
// within the hour that starts at hour.
func queryLimitObjects(site string, hour time.Time, n int, bytes int64) []domain.Object {
	out := make([]domain.Object, n)
	for i := range out {
		out[i] = domain.Object{
			SchemaVersion: 1,
			SiteID:        site,
			Hour:          hour.Format("2006-01-02/15"),
			Key:           fmt.Sprintf("%s/%s/%064x.parquet", site, hour.Format("2006-01-02/15"), i),
			Checksum:      fmt.Sprintf("%064x", i),
			Rows:          1,
			Bytes:         bytes,
			MinTime:       hour,
			MaxTime:       hour.Add(time.Hour - time.Second),
		}
	}
	return out
}

func TestLogQueryObjectScanAndAccountRefusalsReturnQueryLimit(t *testing.T) {
	f := newQueryLimitFixture(t)
	hour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	many, large := newLogQuerySite(t, f.pool), newLogQuerySite(t, f.pool)
	f.archive(append(queryLimitObjects(many, hour, domain.MaxQueryObjects+1, 1), queryLimitObjects(large, hour, 2, domain.MaxScanBytes/2+1)...))
	wantError(t, "a submission over more archived objects than one job may read", f.submitOver(f.readerOn(many), many, hour, hour.Add(time.Hour)), 413, "query_limit")
	wantError(t, "a submission over more archived bytes than one job may scan", f.submitOver(f.readerOn(large), large, hour, hour.Add(time.Hour)), 413, "query_limit")

	c := f.reader()
	for i := 0; i < domain.MaxAccountActiveQueries; i++ {
		f.admitted(c, fmt.Sprintf("submission %d", i+1))
	}
	f.refused(c, "submission at the account's active limit")
}

// queryLimitCopies stores n queued copies of job id without admission, each
// created later than the one before it and after every job stored before,
// and returns their IDs.
func queryLimitCopies(ctx context.Context, p *pgxpool.Pool, id string, n int) ([]string, error) {
	rows, e := p.Query(ctx, `INSERT INTO observability_queries SELECT (jsonb_populate_record(q,jsonb_build_object('id',gen_random_uuid(),'state','queued','result',NULL,'error','','lease',NULL,'lease_until',NULL,'created_at',clock_timestamp()+n*interval '1 millisecond','expires_at',clock_timestamp()+interval '10 minutes'))).* FROM observability_queries q,generate_series(1,$2::int) n WHERE q.id=$1 RETURNING id::text`, id, n)
	if e != nil {
		return nil, e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e == nil && len(ids) != n {
		e = fmt.Errorf("stored %d copies of job %s, want %d", len(ids), id, n)
	}
	return ids, e
}
