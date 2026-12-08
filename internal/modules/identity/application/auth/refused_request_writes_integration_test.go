//go:build integration

package auth_test

import (
	"context"
	"gatebeam/internal/modules/identity/domain"
	"gatebeam/internal/modules/identity/infrastructure/credential"
	"gatebeam/internal/modules/identity/infrastructure/password"
	repo "gatebeam/internal/modules/identity/infrastructure/postgres"
	authHTTP "gatebeam/internal/modules/identity/transport/http"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"testing"
	"time"
)

// storedRow is one committed row of a table in the fixture's schema: its
// primary key, the ID of the transaction that wrote its current version
// (xmin), and its contents. In a table without a primary key, the row's
// contents stand in for its key.
type storedRow struct{ table, key, xmin, contents string }

// storedRows reads the committed rows of every table in the fixture's schema
// through the pool, one table at a time.
func storedRows(t *testing.T, p *pgxpool.Pool) []storedRow {
	t.Helper()
	ctx := context.Background()
	listed, e := p.Query(ctx, `SELECT c.relname::text, coalesce(array_agg(a.attname::text ORDER BY k.n) FILTER (WHERE a.attname IS NOT NULL), '{}')
		FROM pg_class c JOIN pg_namespace s ON s.oid=c.relnamespace
		LEFT JOIN pg_index i ON i.indrelid=c.oid AND i.indisprimary
		LEFT JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY k(attnum, n) ON true
		LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.attnum
		WHERE s.nspname=current_schema() AND c.relkind='r'
		GROUP BY c.relname ORDER BY c.relname`)
	if e != nil {
		t.Fatal(e)
	}
	type table struct {
		name    string
		primary []string
	}
	tables, e := pgx.CollectRows(listed, func(row pgx.CollectableRow) (table, error) {
		var tb table
		return tb, row.Scan(&tb.name, &tb.primary)
	})
	if e != nil {
		t.Fatal(e)
	}
	var out []storedRow
	for _, tb := range tables {
		key := "to_jsonb(r)::text"
		if len(tb.primary) > 0 {
			columns := make([]string, len(tb.primary))
			for i, c := range tb.primary {
				columns[i] = "r." + pgx.Identifier{c}.Sanitize()
			}
			key = "jsonb_build_array(" + strings.Join(columns, ",") + ")::text"
		}
		rows, e := p.Query(ctx, "SELECT "+key+", xmin::text, to_jsonb(r)::text FROM "+pgx.Identifier{tb.name}.Sanitize()+" r")
		if e != nil {
			t.Fatal(e)
		}
		read, e := pgx.CollectRows(rows, func(row pgx.CollectableRow) (storedRow, error) {
			r := storedRow{table: tb.name}
			return r, row.Scan(&r.key, &r.xmin, &r.contents)
		})
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, read...)
	}
	return out
}

// changedRows returns the rows of after whose key before does not hold, or
// holds with another version or other contents, and the rows of before whose
// key after does not hold.
func changedRows(before, after []storedRow) []storedRow {
	type id struct{ table, key string }
	index := func(rows []storedRow) map[id]storedRow {
		in := make(map[id]storedRow, len(rows))
		for _, r := range rows {
			in[id{r.table, r.key}] = r
		}
		return in
	}
	had, has := index(before), index(after)
	var out []storedRow
	for _, r := range after {
		if old, ok := had[id{r.table, r.key}]; !ok || old != r {
			out = append(out, r)
		}
	}
	for _, r := range before {
		if _, ok := has[id{r.table, r.key}]; !ok {
			out = append(out, r)
		}
	}
	return out
}

// withoutVersions returns rows with xmin cleared, so that changedRows compares
// their contents alone.
func withoutVersions(rows []storedRow) []storedRow {
	out := make([]storedRow, len(rows))
	for i, r := range rows {
		out[i] = storedRow{table: r.table, key: r.key, contents: r.contents}
	}
	return out
}

func tablesOf(rows []storedRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.table
	}
	return out
}

// refusal is one login or recovery request that the service refuses after
// it has looked up the account name.
type refusal struct {
	name string
	// noOpWrite marks a refusal whose one write is the no-op write, which
	// changes no data.
	noOpWrite bool
	request   func() answer
}

// seedChallenge stores an unconsumed login challenge for the account through
// the Postgres repository.
func seedChallenge(t *testing.T, p *pgxpool.Pool, a domain.Account, expires time.Time) {
	t.Helper()
	creds := credential.New()
	token, e := creds.Random()
	if e != nil {
		t.Fatal(e)
	}
	if e = postgres.NewRunner(p).Within(context.Background(), func(sc transaction.Scope) error {
		return repo.New().SaveChallenge(sc, domain.Challenge{Hash: creds.Digest(token), AccountID: a.ID, AuthVersion: a.AuthVersion, Expires: expires})
	}); e != nil {
		t.Fatal(e)
	}
}

// seedRefusals builds a fixture, seeds accounts in it, each with one recovery
// code and one login challenge, and returns the fixture's pool and the
// refusals. Calling a refusal's request sends one request through the
// authentication API for one of those accounts or for the name unknown, which
// no account has.
func seedRefusals(t *testing.T) (*pgxpool.Pool, []refusal) {
	t.Helper()
	s, now, p := fixture(t)
	handler, e := authHTTP.New(s, p.Ping, authHTTP.Config{Origin: "https://admin.example", Production: true})
	if e != nil {
		t.Fatal(e)
	}
	const correct, wrong = "the stored password of the accounts", "a different password of some length"
	hash, e := password.New().Hash(correct)
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []domain.Account{
		{Name: "active-login", State: domain.Active, PasswordHash: hash},
		{Name: "active-recover", State: domain.Active, PasswordHash: hash},
		{Name: "active-code", State: domain.Active, PasswordHash: hash},
		{Name: "pending", State: domain.Pending},
		{Name: "disabled", State: domain.Disabled, PasswordHash: hash},
		{Name: "locked", State: domain.Active, PasswordHash: hash, LockedUntil: now.Add(time.Hour)},
		{Name: "malformed", State: domain.Active, PasswordHash: malformedHash},
	} {
		stored := seedAccount(t, p, a)
		seedRecoveryCode(t, p, stored.ID)
		seedChallenge(t, p, stored, now.Add(5*time.Minute))
	}
	login := func(name string) func() answer {
		return func() answer {
			return postJSON(t, handler, "/auth/login", map[string]string{"name": name, "password": wrong})
		}
	}
	// recoverWith returns a request that sends a recovery code no account holds.
	recoverWith := func(name, pw string) func() answer {
		return func() answer {
			return postJSON(t, handler, "/auth/recover", map[string]string{"name": name, "password": pw, "recovery_code": strings.Repeat("A", 43)})
		}
	}
	return p, []refusal{
		{"login/unknown name", true, login("unknown")},
		{"login/locked account", true, login("locked")},
		{"login/active account, wrong password", false, login("active-login")},
		{"login/pending account without a password", false, login("pending")},
		{"login/disabled account, wrong password", false, login("disabled")},
		{"login/malformed stored hash", false, login("malformed")},
		{"recovery/unknown name", true, recoverWith("unknown", wrong)},
		{"recovery/locked account", true, recoverWith("locked", correct)},
		{"recovery/pending account without a password", true, recoverWith("pending", wrong)},
		{"recovery/disabled account", true, recoverWith("disabled", correct)},
		{"recovery/active account, wrong password", false, recoverWith("active-recover", wrong)},
		{"recovery/active account, correct password and wrong code", false, recoverWith("active-code", correct)},
		{"recovery/malformed stored hash", false, recoverWith("malformed", wrong)},
	}
}

// TestLoginAndRecoveryRefusalsAfterTheAccountLookupCommitOneRowWrite counts,
// after each refusal, the rows that have a new committed version or are gone.
// A row written more than once in one transaction has one new committed
// version, so it counts once.
func TestLoginAndRecoveryRefusalsAfterTheAccountLookupCommitOneRowWrite(t *testing.T) {
	p, refusals := seedRefusals(t)
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			before := storedRows(t, p)
			if got := r.request(); got.status != 401 {
				t.Fatalf("answered %d, want 401", got.status)
			}
			if changed := changedRows(before, storedRows(t, p)); len(changed) != 1 {
				t.Errorf("%d rows, in %v, have a new committed version or are gone, want exactly one row", len(changed), tablesOf(changed))
			}
		})
	}
}

func TestLoginAndRecoveryRefusalsWithTheNoOpWriteLeaveStoredDataUnchanged(t *testing.T) {
	p, refusals := seedRefusals(t)
	for _, r := range refusals {
		if !r.noOpWrite {
			continue
		}
		t.Run(r.name, func(t *testing.T) {
			before := storedRows(t, p)
			if got := r.request(); got.status != 401 {
				t.Fatalf("answered %d, want 401", got.status)
			}
			if changed := changedRows(withoutVersions(before), withoutVersions(storedRows(t, p))); len(changed) != 0 {
				t.Errorf("rows in %v have other contents, are new or are gone, want every row as it was", tablesOf(changed))
			}
		})
	}
}
