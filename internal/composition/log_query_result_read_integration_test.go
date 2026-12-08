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

// logQueryReader is an active readonly account with a grant on one site and
// a bearer token whose only action is view, scoped to that site.
type logQueryReader struct {
	actor query.ActorRef
	token string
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

// get sends GET path to h with r's bearer token and returns the response.
func (r logQueryReader) get(h http.Handler, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer "+r.token)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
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
