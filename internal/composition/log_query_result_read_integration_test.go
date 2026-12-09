//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatebeam/internal/modules/identity/infrastructure/credential"
	authHTTP "gatebeam/internal/modules/identity/transport/http"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/secrets"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// wireMeter counts the bytes PostgreSQL sends to a pool's connections and,
// as the pool's tracer, the pool's queries, execs and batched statements.
type wireMeter struct {
	received   atomic.Int64
	statements atomic.Int64
}

type meteredConn struct {
	net.Conn
	received *atomic.Int64
}

func (c meteredConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.received.Add(int64(n))
	return n, e
}

func (m *wireMeter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	m.statements.Add(1)
	return ctx
}
func (m *wireMeter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (m *wireMeter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (m *wireMeter) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {
	m.statements.Add(1)
}
func (m *wireMeter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func (m *wireMeter) reset() {
	m.received.Store(0)
	m.statements.Store(0)
}

// meteredPool opens a pool on p's database and schema whose connections
// report to the returned meter.
func meteredPool(t *testing.T, p *pgxpool.Pool) (*pgxpool.Pool, *wireMeter) {
	t.Helper()
	meter := &wireMeter{}
	cfg := p.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, e := dial(ctx, network, addr)
		if e != nil {
			return nil, e
		}
		return meteredConn{Conn: c, received: &meter.received}, nil
	}
	cfg.ConnConfig.Tracer = meter
	out, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(out.Close)
	return out, meter
}

// logQueryReader is an active readonly account with a grant on one site,
// and one credential of that account: a bearer token whose only action is
// view, scoped to that site, or a session, with its CSRF token, when session
// is set.
type logQueryReader struct {
	actor   query.ActorRef
	token   string
	session string
	csrf    string
}

// newLogQuerySite creates a site with one revision and returns its ID.
func newLogQuerySite(t *testing.T, p *pgxpool.Pool) string {
	t.Helper()
	site, _ := credential.New().NewID()
	ctx := t.Context()
	tx, e := p.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	for _, s := range []string{
		`INSERT INTO ingress_sites(id,name,draft_revision)VALUES($1,'log-query-read',1)`,
		`INSERT INTO ingress_site_revisions(site_id,revision,config)VALUES($1,1,'{}')`,
	} {
		if _, e = tx.Exec(ctx, s, site); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	return site
}

// execSQL runs sql with args on p and fails the test on an error.
func execSQL(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, e := p.Exec(t.Context(), sql, args...); e != nil {
		t.Fatal(e)
	}
}

// newLogQueryReader creates a logQueryReader for site.
func newLogQueryReader(t *testing.T, p *pgxpool.Pool, site string) logQueryReader {
	t.Helper()
	account, _ := credential.New().NewID()
	execSQL(t, p, `INSERT INTO identity_accounts(id,name,state,auth_version,last_step,seed,invite_expires,locked_until,role)VALUES($1,$1,'active',1,-1,'','0001-01-01','0001-01-01','readonly')`, account)
	execSQL(t, p, `INSERT INTO identity_grants(account_id,kind,resource_id)VALUES($1,'site',$2)`, account, site)
	return newLogQueryToken(t, p, account, site)
}

// newLogQueryToken adds to account a bearer token whose only action is view,
// scoped to site, and returns the account with that token as a
// logQueryReader.
func newLogQueryToken(t *testing.T, p *pgxpool.Pool, account, site string) logQueryReader {
	t.Helper()
	ids := credential.New()
	id, _ := ids.NewID()
	raw, _ := ids.Random()
	execSQL(t, p, `INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$3,1,ARRAY['view'],ARRAY[$4],now()+interval '1 hour')`, id, account, ids.Digest(raw), site)
	return logQueryReader{actor: query.ActorRef{UserID: account, CredentialKind: "token", CredentialID: id, AuthVersion: 1}, token: raw}
}

// newLogQuerySession adds a session to account and returns the account with
// that session as a logQueryReader.
func newLogQuerySession(t *testing.T, p *pgxpool.Pool, account string) logQueryReader {
	t.Helper()
	ids := credential.New()
	id, _ := ids.NewID()
	raw, _ := ids.Random()
	csrf, _ := ids.Random()
	execSQL(t, p, `INSERT INTO identity_sessions(id,account_id,token_hash,csrf_hash,auth_version,expires)VALUES($1,$2,$3,$4,1,now()+interval '1 hour')`, id, account, ids.Digest(raw), ids.Digest(csrf))
	return logQueryReader{actor: query.ActorRef{UserID: account, CredentialKind: "session", CredentialID: id, AuthVersion: 1}, session: raw, csrf: csrf}
}

// accessRows returns n access-log rows of site, one per second.
func accessRows(site string, n int) []domain.QueryRow {
	start := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	rows := make([]domain.QueryRow, n)
	for i := range rows {
		rows[i] = domain.QueryRow{
			Time:      start.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			SiteID:    site,
			RequestID: fmt.Sprintf("%032x", i),
			Route:     "/v1/items/{item_id}",
			Method:    "GET",
			Status:    200,
			ConfigID:  fmt.Sprintf("%064x", 1),
		}
	}
	return rows
}

// submitLogQuery submits r's query over site and returns the job's ID. The
// job is queued.
func submitLogQuery(t *testing.T, p *pgxpool.Pool, r logQueryReader, site string) string {
	t.Helper()
	to := time.Now().UTC()
	job, e := NewHistory(p).Submit(t.Context(), r.actor, query.Filter{SiteIDs: []string{site}, From: to.Add(-time.Hour), To: to})
	if e != nil {
		t.Fatal(e)
	}
	return job.ID
}

// claimedLogQuery submits r's query over site and claims it, so the job is
// running. When finish is not nil, it then runs finish on the claimed job in
// the same transaction. It returns the job's ID.
func claimedLogQuery(t *testing.T, p *pgxpool.Pool, r logQueryReader, site string, finish func(*repo.Store, transaction.Scope, query.Input) error) string {
	t.Helper()
	id := submitLogQuery(t, p, r, site)
	store := repo.New()
	if e := postgres.NewRunner(p).Within(t.Context(), func(sc transaction.Scope) error {
		in, found, e := store.ClaimWithin(sc)
		if e != nil {
			return e
		}
		if !found || in.Job.ID != id {
			return errors.New("the claim did not return the submitted job")
		}
		if finish == nil {
			return nil
		}
		return finish(store, sc, in)
	}); e != nil {
		t.Fatal(e)
	}
	return id
}

// completedLogQuery submits r's query over site, claims it and stores rows
// as its succeeded result. It returns the job's ID.
func completedLogQuery(t *testing.T, p *pgxpool.Pool, r logQueryReader, site string, rows []domain.QueryRow) string {
	t.Helper()
	return claimedLogQuery(t, p, r, site, func(store *repo.Store, sc transaction.Scope, in query.Input) error {
		return store.CompleteWithin(sc, in, rows, "")
	})
}

// wantStoredResult fails the test unless job id's stored result is the JSON
// value want.
func wantStoredResult(t *testing.T, p *pgxpool.Pool, id, want string) {
	t.Helper()
	var same bool
	if e := p.QueryRow(t.Context(), `SELECT coalesce(result=$2::jsonb,false) FROM observability_queries WHERE id=$1`, id, want).Scan(&same); e != nil || !same {
		t.Fatalf("job %s: stored result is not %s (%v)", id, want, e)
	}
}

// storedResultBytes returns the size of job id's stored result as JSON text.
func storedResultBytes(t *testing.T, p *pgxpool.Pool, id string) int64 {
	t.Helper()
	var n int64
	if e := p.QueryRow(t.Context(), `SELECT octet_length(result::text) FROM observability_queries WHERE id=$1`, id).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// logQueryAPI returns the composed API handler on p.
func logQueryAPI(t *testing.T, p *pgxpool.Pool) http.Handler {
	t.Helper()
	key := filepath.Join(t.TempDir(), "api.agekey")
	if e := secrets.EnsureIdentity(key); e != nil {
		t.Fatal(e)
	}
	se, e := secrets.New(key)
	if e != nil {
		t.Fatal(e)
	}
	h, e := newAPIHandler(p, se, authHTTP.Config{Origin: "http://localhost"})
	if e != nil {
		t.Fatal(e)
	}
	return h
}

// request returns GET path with r's credential.
func (r logQueryReader) request(path string) *http.Request {
	req := httptest.NewRequest("GET", path, nil)
	if r.session != "" {
		req.AddCookie(&http.Cookie{Name: "gatebeam-dev", Value: r.session})
	} else {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	return req
}

// get sends GET path to h with r's credential and returns the response.
func (r logQueryReader) get(h http.Handler, path string) *httptest.ResponseRecorder {
	res := httptest.NewRecorder()
	h.ServeHTTP(res, r.request(path))
	return res
}

func TestLogQueryDownloadReadsStoredResultOnce(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	want := accessRows(site, domain.MaxQueryRows)
	id := completedLogQuery(t, p, owner, site, want)
	stored := storedResultBytes(t, p, id)
	api, meter := meteredPool(t, p)
	h := logQueryAPI(t, api)

	meter.reset()
	res := owner.get(h, "/log-queries/"+id+"/download")
	if received := meter.received.Load(); received > 2*stored {
		t.Errorf("download received %d bytes from PostgreSQL, want at most twice the %d-byte stored result", received, stored)
	}
	if res.Code != 200 {
		t.Fatalf("download returned %d %s, want 200", res.Code, res.Body.String())
	}
	var rows []domain.QueryRow
	if e := json.Unmarshal(res.Body.Bytes(), &rows); e != nil || !slices.Equal(rows, want) {
		t.Fatalf("download returned %d rows (decode error %v), want the %d stored rows in stored order", len(rows), e, len(want))
	}
}

func TestLogQueryDownloadStatementsDoNotGrowWithRows(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	one := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	full := completedLogQuery(t, p, owner, site, accessRows(site, domain.MaxQueryRows))
	api, meter := meteredPool(t, p)
	h := logQueryAPI(t, api)
	download := func(id string) int64 {
		t.Helper()
		meter.reset()
		if res := owner.get(h, "/log-queries/"+id+"/download"); res.Code != 200 {
			t.Fatalf("download returned %d %s, want 200", res.Code, res.Body.String())
		}
		return meter.statements.Load()
	}
	// The first request opens the pool's connection; only later ones count.
	download(one)
	small, large := download(one), download(full)
	if large > small {
		t.Errorf("download of %d rows sent %d statements, want no more than the %d of a one-row download", domain.MaxQueryRows, large, small)
	}
}

// page sends GET path to h as r and decodes the 200 page it returns.
func (r logQueryReader) page(t *testing.T, h http.Handler, path string) query.Page {
	t.Helper()
	res := r.get(h, path)
	if res.Code != 200 {
		t.Fatalf("GET %s returned %d %s, want 200", path, res.Code, res.Body.String())
	}
	var out query.Page
	if e := json.Unmarshal(res.Body.Bytes(), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestLogQueryPageReceivesAtMostATenthOfStoredResult(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	want := accessRows(site, domain.MaxQueryRows)
	id := completedLogQuery(t, p, owner, site, want)
	stored := storedResultBytes(t, p, id)
	api, meter := meteredPool(t, p)
	h := logQueryAPI(t, api)
	for _, c := range []struct {
		cursor, next string
		from, to     int
	}{
		{"", "100", 0, 100},
		{"5000", "5100", 5000, 5100},
		{"9900", "", 9900, 10000},
		{"10000", "", 10000, 10000},
	} {
		meter.reset()
		got := owner.page(t, h, "/log-queries/"+id+"?cursor="+c.cursor)
		if received := meter.received.Load(); received > stored/10 {
			t.Errorf("page at cursor %q received %d bytes from PostgreSQL, want at most a tenth of the %d-byte stored result", c.cursor, received, stored)
		}
		if !slices.Equal(got.Rows, want[c.from:c.to]) || got.Cursor != c.next {
			t.Errorf("page at cursor %q returned %d rows and cursor %q, want stored rows %d to %d and cursor %q", c.cursor, len(got.Rows), got.Cursor, c.from, c.to, c.next)
		}
	}
}

func TestLogQueryEmptyResultsAndPageCursors(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	short := completedLogQuery(t, p, owner, site, accessRows(site, 101))
	none := completedLogQuery(t, p, owner, site, nil)
	wantStoredResult(t, p, none, "null")
	queued := submitLogQuery(t, p, owner, site)
	h := logQueryAPI(t, p)
	for _, cursor := range []string{"200", "50"} {
		if res := owner.get(h, "/log-queries/"+short+"?cursor="+cursor); res.Code != 400 {
			t.Errorf("cursor %s on a 101-row result returned %d %s, want 400", cursor, res.Code, res.Body.String())
		}
	}
	if got := owner.page(t, h, "/log-queries/"+none); len(got.Rows) != 0 || got.Cursor != "" || got.Job.State != "succeeded" {
		t.Errorf("page of a succeeded job stored as JSON null returned %d rows, cursor %q and state %q, want no rows, no cursor and succeeded", len(got.Rows), got.Cursor, got.Job.State)
	}
	if res := owner.get(h, "/log-queries/"+none+"/download"); res.Code != 200 || res.Body.String() != "[]\n" {
		t.Errorf("download of a succeeded job stored as JSON null returned %d %q, want 200 []", res.Code, res.Body.String())
	}
	if got := owner.page(t, h, "/log-queries/"+queued); len(got.Rows) != 0 || got.Cursor != "" || got.Job.State != "queued" {
		t.Errorf("page of a queued job returned %d rows, cursor %q and state %q, want no rows, no cursor and queued", len(got.Rows), got.Cursor, got.Job.State)
	}
}

// manifestObjects returns n archived objects of site, one per hour.
func manifestObjects(site string, n int) []domain.Object {
	start := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	out := make([]domain.Object, n)
	for i := range out {
		hour := start.Add(time.Duration(i) * time.Hour)
		out[i] = domain.Object{
			SchemaVersion: 1,
			SiteID:        site,
			Hour:          hour.Format("2006-01-02/15"),
			Key:           fmt.Sprintf("%s/%s/%064x.parquet", site, hour.Format("2006-01-02/15"), i),
			Checksum:      fmt.Sprintf("%064x", i),
			MinTime:       hour,
			MaxTime:       hour.Add(time.Hour - time.Second),
		}
	}
	return out
}

func TestLogQueryReadsSkipManifestObjectList(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	id := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	listed, _ := json.Marshal(manifestObjects(site, domain.MaxQueryObjects))
	var stored int64
	if e := p.QueryRow(t.Context(), `UPDATE observability_queries SET objects=$2 WHERE id=$1 RETURNING octet_length(objects::text)`, id, listed).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	api, meter := meteredPool(t, p)
	h := logQueryAPI(t, api)

	meter.reset()
	page := owner.page(t, h, "/log-queries/"+id)
	if received := meter.received.Load(); received >= stored/10 {
		t.Errorf("page received %d bytes from PostgreSQL, want less than a tenth of the %d-byte stored object list", received, stored)
	}
	if page.Job.ManifestObjects != domain.MaxQueryObjects {
		t.Errorf("page reported %d manifest objects, want %d", page.Job.ManifestObjects, domain.MaxQueryObjects)
	}
	meter.reset()
	if res := owner.get(h, "/log-queries/"+id+"/download"); res.Code != 200 {
		t.Fatalf("download returned %d %s, want 200", res.Code, res.Body.String())
	}
	if received := meter.received.Load(); received >= stored/10 {
		t.Errorf("download received %d bytes from PostgreSQL, want less than a tenth of the %d-byte stored object list", received, stored)
	}
}

// logQueryReadMarkKey is the request context key of a *logQueryReadMark.
type logQueryReadMarkKey struct{}

// logQueryReadMark goes in a request's context for the tracer of
// logQueryReadPool, which counts the request's statements on the log-query
// job store, the observability_queries table. A mark from
// newLogQueryReadHold also makes the tracer hold each such statement until
// the mark is freed.
type logQueryReadMark struct {
	statements atomic.Int64
	release    chan struct{}
	held       chan struct{}
	holdOnce   sync.Once
	freeOnce   sync.Once
}

// newLogQueryReadHold returns a mark whose request's job-store statements
// wait until the mark is freed.
func newLogQueryReadHold() *logQueryReadMark {
	return &logQueryReadMark{release: make(chan struct{}), held: make(chan struct{})}
}

// free lets the held statements of m's request, and its later ones, run.
func (m *logQueryReadMark) free() {
	if m.release != nil {
		m.freeOnce.Do(func() { close(m.release) })
	}
}

// logQueryReadTracer is the pool tracer of logQueryReadPool.
type logQueryReadTracer struct{}

func (logQueryReadTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	m, ok := ctx.Value(logQueryReadMarkKey{}).(*logQueryReadMark)
	if !ok || !strings.Contains(data.SQL, "observability_queries") {
		return ctx
	}
	m.statements.Add(1)
	if m.release != nil {
		m.holdOnce.Do(func() { close(m.held) })
		<-m.release
	}
	return ctx
}
func (logQueryReadTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// logQueryReadPool opens a pool on p's database and schema, with p's
// settings, whose tracer is logQueryReadTracer.
func logQueryReadPool(t *testing.T, p *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg := p.Config()
	cfg.ConnConfig.Tracer = logQueryReadTracer{}
	out, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(out.Close)
	return out
}

// logQueryReadWait bounds how long waitHeld waits.
const logQueryReadWait = 5 * time.Second

// logQueryReadCall is a request served in a goroutine of its own.
type logQueryReadCall struct {
	mark *logQueryReadMark
	res  *httptest.ResponseRecorder
	done chan struct{}
}

// logQueryReadStart starts serving req on h, with mark in its context, in a
// new goroutine, and returns without waiting for it. A cleanup of t frees
// mark and waits for the request to return.
func logQueryReadStart(t *testing.T, h http.Handler, req *http.Request, mark *logQueryReadMark) *logQueryReadCall {
	t.Helper()
	c := &logQueryReadCall{mark: mark, res: httptest.NewRecorder(), done: make(chan struct{})}
	req = req.WithContext(context.WithValue(req.Context(), logQueryReadMarkKey{}, mark))
	go func() {
		defer close(c.done)
		h.ServeHTTP(c.res, req)
	}()
	t.Cleanup(func() {
		mark.free()
		<-c.done
	})
	return c
}

// waitHeld returns once a job-store statement of c's request is held. It
// fails the test when the request returns first, or when logQueryReadWait
// passes.
func (c *logQueryReadCall) waitHeld(t *testing.T) {
	t.Helper()
	select {
	case <-c.mark.held:
	case <-c.done:
		t.Fatalf("request returned %d %.200s before a job-store statement of it was held", c.res.Code, strings.TrimSpace(c.res.Body.String()))
	case <-time.After(logQueryReadWait):
		t.Fatalf("no job-store statement of the request was held within %v", logQueryReadWait)
	}
}

// finish frees c's mark, waits for c's request to return and returns its
// response.
func (c *logQueryReadCall) finish() *httptest.ResponseRecorder {
	c.mark.free()
	<-c.done
	return c.res
}

// logQueryReadCounted serves req on h with a mark that counts the request's
// job-store statements without holding them, and returns the response and
// that count.
func logQueryReadCounted(h http.Handler, req *http.Request) (*httptest.ResponseRecorder, int64) {
	m := &logQueryReadMark{}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req.WithContext(context.WithValue(req.Context(), logQueryReadMarkKey{}, m)))
	return res, m.statements.Load()
}

// logQueryReadBusy reports whether res is 503 with a non-empty X-Request-ID,
// no Retry-After header, and a body of exactly code unavailable, message
// service busy and that X-Request-ID as request_id.
func logQueryReadBusy(res *httptest.ResponseRecorder) bool {
	var body map[string]string
	id := res.Header().Get("X-Request-ID")
	return json.Unmarshal(res.Body.Bytes(), &body) == nil && res.Code == 503 && len(body) == 3 && body["code"] == "unavailable" && body["message"] == "service busy" && id != "" && body["request_id"] == id && res.Header().Get("Retry-After") == ""
}

// wantLogQueryReadBusy fails the test unless logQueryReadBusy(res).
func wantLogQueryReadBusy(t *testing.T, what string, res *httptest.ResponseRecorder) {
	t.Helper()
	if !logQueryReadBusy(res) {
		t.Errorf("%s returned %d %.200s with X-Request-ID %q and Retry-After %q, want 503 with a non-empty X-Request-ID, no Retry-After and a body of only code unavailable, message service busy and the X-Request-ID as request_id", what, res.Code, strings.TrimSpace(res.Body.String()), res.Header().Get("X-Request-ID"), res.Header().Get("Retry-After"))
	}
}

func TestLogQueryResultReadOverItsAccountsLimitIsRefusedBusyWithoutReadingTheJob(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	id := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	h := logQueryAPI(t, logQueryReadPool(t, p))
	held := logQueryReadStart(t, h, owner.request("/log-queries/"+id+"/download"), newLogQueryReadHold())
	held.waitHeld(t)

	for _, path := range []string{"/log-queries/" + id, "/log-queries/" + id + "/download"} {
		res, statements := logQueryReadCounted(h, owner.request(path))
		wantLogQueryReadBusy(t, "GET "+path+" while the owner's download is held", res)
		if statements != 0 {
			t.Errorf("GET %s while the owner's download is held ran %d job-store statements, want none", path, statements)
		}
	}
	if res := held.finish(); res.Code != 200 {
		t.Errorf("held download returned %d %.200s once freed, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
}

func TestLogQueryResultReadLimitIsSharedByAnAccountsCredentials(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	token := newLogQueryReader(t, p, site)
	session := newLogQuerySession(t, p, token.actor.UserID)
	other := newLogQueryReader(t, p, site)
	tokenJob := completedLogQuery(t, p, token, site, accessRows(site, 1))
	sessionJob := completedLogQuery(t, p, session, site, accessRows(site, 1))
	otherJob := completedLogQuery(t, p, other, site, accessRows(site, 1))
	h := logQueryAPI(t, logQueryReadPool(t, p))
	held := logQueryReadStart(t, h, token.request("/log-queries/"+tokenJob+"/download"), newLogQueryReadHold())
	held.waitHeld(t)

	for _, path := range []string{"/log-queries/" + sessionJob, "/log-queries/" + sessionJob + "/download"} {
		res, statements := logQueryReadCounted(h, session.request(path))
		wantLogQueryReadBusy(t, "the account's session's GET "+path+" while its token's download is held", res)
		if statements != 0 {
			t.Errorf("the account's session's GET %s ran %d job-store statements, want none", path, statements)
		}
	}
	if res := other.get(h, "/log-queries/"+otherJob+"/download"); res.Code != 200 {
		t.Errorf("another account's download while the first account's download is held returned %d %.200s, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
	if res := held.finish(); res.Code != 200 {
		t.Errorf("held download returned %d %.200s once freed, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
}

func TestLogQueryResultReadsAreLimitedAcrossAccounts(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	readers := []logQueryReader{newLogQueryReader(t, p, site), newLogQueryReader(t, p, site), newLogQueryReader(t, p, site)}
	jobs := make([]string, len(readers))
	for i, r := range readers {
		jobs[i] = completedLogQuery(t, p, r, site, accessRows(site, 1))
	}
	h := logQueryAPI(t, logQueryReadPool(t, p))
	download := func(i int) string { return "/log-queries/" + jobs[i] + "/download" }
	first := logQueryReadStart(t, h, readers[0].request(download(0)), newLogQueryReadHold())
	second := logQueryReadStart(t, h, readers[1].request(download(1)), newLogQueryReadHold())
	first.waitHeld(t)
	second.waitHeld(t)

	res, statements := logQueryReadCounted(h, readers[2].request(download(2)))
	wantLogQueryReadBusy(t, "third account's download while two other accounts' downloads are held", res)
	if statements != 0 {
		t.Errorf("third account's download while two other accounts' downloads are held ran %d job-store statements, want none", statements)
	}
	if res := first.finish(); res.Code != 200 {
		t.Errorf("first held download returned %d %.200s once freed, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
	if res := readers[2].get(h, download(2)); res.Code != 200 {
		t.Errorf("third account's download, sent after the first held download had returned, got %d %.200s, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
	if res := second.finish(); res.Code != 200 {
		t.Errorf("second held download returned %d %.200s once freed, want 200", res.Code, strings.TrimSpace(res.Body.String()))
	}
}

func TestLogQueryResultReadFreesItsSlotWhenItReturns(t *testing.T) {
	p := testkit.Postgres(t)
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	succeeded := completedLogQuery(t, p, owner, site, accessRows(site, 1))
	queued := submitLogQuery(t, p, owner, site)
	h := logQueryAPI(t, logQueryReadPool(t, p))
	for _, c := range []struct {
		name, path string
		status     int
	}{
		{"page of a succeeded job", "/log-queries/" + succeeded, 200},
		{"download of a queued job", "/log-queries/" + queued + "/download", 409},
	} {
		held := logQueryReadStart(t, h, owner.request(c.path), newLogQueryReadHold())
		held.waitHeld(t)
		if res := held.finish(); res.Code != c.status {
			t.Fatalf("held %s returned %d %.200s once freed, want %d", c.name, res.Code, strings.TrimSpace(res.Body.String()), c.status)
		}
		for _, next := range []string{"/log-queries/" + succeeded, "/log-queries/" + succeeded + "/download"} {
			if res := owner.get(h, next); res.Code != 200 {
				t.Errorf("GET %s after the held %s answered %d returned %d %.200s, want 200", next, c.name, c.status, res.Code, strings.TrimSpace(res.Body.String()))
			}
		}
	}
}
