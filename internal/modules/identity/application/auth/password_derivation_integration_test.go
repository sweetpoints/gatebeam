//go:build integration

package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gatebeam/internal/modules/identity/application/auth"
	"gatebeam/internal/modules/identity/domain"
	"gatebeam/internal/modules/identity/infrastructure/credential"
	"gatebeam/internal/modules/identity/infrastructure/password"
	repo "gatebeam/internal/modules/identity/infrastructure/postgres"
	authHTTP "gatebeam/internal/modules/identity/transport/http"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Stored password strings that the password adapter never derives at their
// own parameters: one that is not a PHC string, and one whose memory
// parameter is below the accepted minimum, with a salt and key of valid
// lengths.
const (
	malformedHash   = "not-a-phc-hash"
	belowBoundsHash = "$argon2id$v=19$m=4096,t=3,p=2$AQEBAQEBAQEBAQEBAQEBAQ$AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
)

// cost is the bytes allocated while serving one call, as
// runtime.MemStats.TotalAlloc counts them.
type cost struct {
	allocated uint64
}

func measure(fn func()) cost {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return cost{after.TotalAlloc - before.TotalAlloc}
}

// answer is the status of one POST to the authentication API, with what
// serving it cost.
type answer struct {
	status int
	cost
}

func postJSON(t *testing.T, h http.Handler, path string, body map[string]string) answer {
	t.Helper()
	raw, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
	req.Header.Set("Origin", "https://admin.example")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := measure(func() { h.ServeHTTP(rec, req) })
	return answer{rec.Code, c}
}

// seedAccount stores a with a new ID, AuthVersion 1, LastStep -1, an empty
// seed and, when a has no role, the Admin role, through the Postgres
// repository, and returns it as stored.
func seedAccount(t *testing.T, p *pgxpool.Pool, a domain.Account) domain.Account {
	t.Helper()
	id, e := credential.New().NewID()
	if e != nil {
		t.Fatal(e)
	}
	a.ID, a.AuthVersion, a.LastStep, a.Seed = id, 1, -1, []byte{}
	if a.Role == "" {
		a.Role = domain.Admin
	}
	if e = postgres.NewRunner(p).Within(context.Background(), func(sc transaction.Scope) error { return repo.New().CreateAccount(sc, a) }); e != nil {
		t.Fatal(e)
	}
	return a
}

func TestLoginAndRecoveryDenialsAfterTheAccountLookupDeriveOnce(t *testing.T) {
	s, now, p := fixture(t)
	handler, e := authHTTP.New(s, p.Ping, authHTTP.Config{Origin: "https://admin.example", Production: true})
	if e != nil {
		t.Fatal(e)
	}
	hasher := password.New()
	const correct, wrong = "the stored password of the accounts", "a different password of some length"
	hash, e := hasher.Hash(correct)
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []domain.Account{
		{Name: "active-login", State: domain.Active, PasswordHash: hash},
		{Name: "active-recover", State: domain.Active, PasswordHash: hash},
		{Name: "locked", State: domain.Active, PasswordHash: hash, LockedUntil: now.Add(time.Hour)},
		{Name: "pending", State: domain.Pending},
		{Name: "disabled-cleared", State: domain.Disabled},
		{Name: "disabled", State: domain.Disabled, PasswordHash: hash},
		{Name: "malformed", State: domain.Active, PasswordHash: malformedHash},
		{Name: "below-bounds", State: domain.Active, PasswordHash: belowBoundsHash},
	} {
		seedAccount(t, p, a)
	}
	login := func(name, pw string) func() answer {
		return func() answer {
			return postJSON(t, handler, "/auth/login", map[string]string{"name": name, "password": pw})
		}
	}
	recoverWith := func(name string) func() answer {
		return func() answer {
			return postJSON(t, handler, "/auth/recover", map[string]string{"name": name, "password": wrong, "recovery_code": strings.Repeat("A", 43)})
		}
	}
	// The test discards the answer to the first request through the handler and the pool.
	login("unknown", wrong)()

	kinds := []struct {
		name    string
		request func() answer
	}{
		{"login/unknown name", login("unknown", wrong)},
		{"recovery/unknown name", recoverWith("unknown")},
		{"login/active account, wrong password", login("active-login", wrong)},
		{"recovery/active account, wrong password", recoverWith("active-recover")},
		{"login/locked account", login("locked", wrong)},
		{"login/pending account without a password", login("pending", wrong)},
		{"login/disabled account without a password", login("disabled-cleared", wrong)},
		{"login/malformed stored hash", login("malformed", wrong)},
		{"login/stored hash below the accepted bounds", login("below-bounds", wrong)},
		{"recovery/locked account", recoverWith("locked")},
		{"recovery/pending account without a password", recoverWith("pending")},
		{"recovery/disabled account", recoverWith("disabled")},
		{"recovery/malformed stored hash", recoverWith("malformed")},
		{"recovery/stored hash below the accepted bounds", recoverWith("below-bounds")},
	}
	// The one-derivation reference is one direct Verify by the real hasher
	// against a hash it produced.
	reference := measure(func() { hasher.Verify(hash, correct) }).allocated
	least, most := reference*9/10, reference*11/10
	answers := make([]answer, len(kinds))
	for i, k := range kinds {
		answers[i] = k.request()
	}
	for i, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			r := answers[i]
			if r.status != 401 {
				t.Fatalf("answered %d, want 401", r.status)
			}
			if r.allocated < least || r.allocated > most {
				t.Errorf("allocated %d bytes, want between %d and %d, near what one reference Verify allocates", r.allocated, least, most)
			}
		})
	}
}

// recordingPassword passes each call to the real hasher. It records the
// plaintext of every Hash call and every string Hash returns, and the stored
// string of each Verify call since the test last cleared verified.
type recordingPassword struct {
	real       *password.Hasher
	plaintexts []string
	outputs    map[string]bool
	verified   []string
}

func newRecordingPassword() *recordingPassword {
	return &recordingPassword{real: password.New(), outputs: map[string]bool{}}
}
func (r *recordingPassword) Hash(plain string) (string, error) {
	out, e := r.real.Hash(plain)
	r.plaintexts = append(r.plaintexts, plain)
	if e == nil {
		r.outputs[out] = true
	}
	return out, e
}
func (r *recordingPassword) Verify(encoded, plain string) (bool, bool) {
	r.verified = append(r.verified, encoded)
	return r.real.Verify(encoded, plain)
}

// storedAccount reads the account called name back from the store.
func storedAccount(t *testing.T, p *pgxpool.Pool, name string) domain.Account {
	t.Helper()
	var a domain.Account
	e := postgres.NewRunner(p).Within(context.Background(), func(sc transaction.Scope) (e error) {
		a, e = repo.New().AccountByName(sc, name)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	return a
}

func TestDeniedRequestsTakeStandInsFromHash(t *testing.T) {
	recorder := newRecordingPassword()
	s, now, p := fixtureWithPassword(t, recorder)
	// Seed hashes come from another hasher, so the recorder never saw them.
	hash, e := password.New().Hash("the stored password of the accounts")
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []domain.Account{
		{Name: "locked", State: domain.Active, PasswordHash: hash, LockedUntil: now.Add(time.Hour)},
		{Name: "pending", State: domain.Pending},
		{Name: "disabled-cleared", State: domain.Disabled},
		{Name: "disabled", State: domain.Disabled, PasswordHash: hash},
		{Name: "malformed", State: domain.Active, PasswordHash: malformedHash},
		{Name: "below-bounds", State: domain.Active, PasswordHash: belowBoundsHash},
	} {
		seedAccount(t, p, a)
	}
	const pw = "a different password of some length"
	code := strings.Repeat("A", 43)
	login := func(name string) func() error {
		return func() error { _, e := s.BeginLogin(context.Background(), name, pw); return e }
	}
	recoverWith := func(name string) func() error {
		return func() error { _, e := s.Recover(context.Background(), name, pw, code); return e }
	}
	for _, c := range []struct {
		name    string
		request func() error
		// own says whether the account's own stored string, stored, may
		// reach the port. Otherwise only strings the recorder's Hash
		// returned may.
		own    bool
		stored string
	}{
		{"login/unknown name", login("unknown"), false, ""},
		{"recovery/unknown name", recoverWith("unknown"), false, ""},
		{"login/locked account", login("locked"), false, ""},
		{"recovery/locked account", recoverWith("locked"), false, ""},
		{"recovery/pending account without a password", recoverWith("pending"), false, ""},
		{"recovery/disabled account", recoverWith("disabled"), false, ""},
		{"login/pending account without a password", login("pending"), true, ""},
		{"login/disabled account without a password", login("disabled-cleared"), true, ""},
		{"login/malformed stored hash", login("malformed"), true, malformedHash},
		{"login/stored hash below the accepted bounds", login("below-bounds"), true, belowBoundsHash},
		{"recovery/malformed stored hash", recoverWith("malformed"), true, malformedHash},
		{"recovery/stored hash below the accepted bounds", recoverWith("below-bounds"), true, belowBoundsHash},
	} {
		t.Run(c.name, func(t *testing.T) {
			recorder.verified = nil
			if e := c.request(); !errors.Is(e, auth.ErrDenied) {
				t.Fatalf("request returned %v, want ErrDenied", e)
			}
			outputs := 0
			for _, v := range recorder.verified {
				switch {
				case recorder.outputs[v]:
					outputs++
				case c.own && v == c.stored:
				default:
					t.Errorf("Verify received %q, which the recorder's Hash did not return", v)
				}
			}
			if !c.own && (len(recorder.verified) != 1 || outputs != 1) {
				t.Errorf("Verify received %q, want exactly one string the recorder's Hash returned", recorder.verified)
			}
			if c.own && (len(recorder.verified) == 0 || outputs > 1) {
				t.Errorf("Verify received %q, want at least one call and at most one string the recorder's Hash returned", recorder.verified)
			}
		})
	}
}

// seedRecoveryCode stores the digest of a new recovery code for the account
// through the Postgres repository and returns the code.
func seedRecoveryCode(t *testing.T, p *pgxpool.Pool, accountID string) string {
	t.Helper()
	creds := credential.New()
	code, e := creds.Random()
	if e != nil {
		t.Fatal(e)
	}
	if e = postgres.NewRunner(p).Within(context.Background(), func(sc transaction.Scope) error {
		return repo.New().ReplaceRecovery(sc, accountID, []string{creds.Digest(code)})
	}); e != nil {
		t.Fatal(e)
	}
	return code
}

func recoveryCodeConsumed(t *testing.T, p *pgxpool.Pool, accountID, code string) bool {
	t.Helper()
	var consumed bool
	if e := p.QueryRow(context.Background(), "SELECT consumed FROM identity_recovery WHERE account_id=$1 AND hash=$2", accountID, credential.New().Digest(code)).Scan(&consumed); e != nil {
		t.Fatal(e)
	}
	return consumed
}

func storedChallenges(t *testing.T, p *pgxpool.Pool, accountID string) int {
	t.Helper()
	var n int
	if e := p.QueryRow(context.Background(), "SELECT count(*) FROM identity_challenges WHERE account_id=$1", accountID).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestStandInPlaintextsGrantNoAccessThroughARejectedStoredHash(t *testing.T) {
	recorder := newRecordingPassword()
	s, _, p := fixtureWithPassword(t, recorder)
	candidates := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(recorder.plaintexts), "unusable dummy authentication password"))))
	ctx := context.Background()
	for _, h := range []struct {
		name, stored    string
		recoverFailures int32
	}{
		{"empty", "", 0},
		{"malformed", malformedHash, 1},
		{"below-bounds", belowBoundsHash, 1},
	} {
		for i, candidate := range candidates {
			t.Run(fmt.Sprintf("%s stored hash/plaintext %d", h.name, i), func(t *testing.T) {
				a := seedAccount(t, p, domain.Account{Name: fmt.Sprintf("login-%s-%d", h.name, i), State: domain.Active, PasswordHash: h.stored})
				challenge, e := s.BeginLogin(ctx, a.Name, candidate)
				if !errors.Is(e, auth.ErrDenied) || challenge != (auth.LoginChallenge{}) {
					t.Errorf("login returned %+v, %v, want ErrDenied and no challenge", challenge, e)
				}
				if n := storedChallenges(t, p, a.ID); n != 0 {
					t.Errorf("login stored %d challenges, want none", n)
				}
				if got := storedAccount(t, p, a.Name).Failures; got != 1 {
					t.Errorf("login left %d failures, want 1", got)
				}

				r := seedAccount(t, p, domain.Account{Name: fmt.Sprintf("recover-%s-%d", h.name, i), State: domain.Active, PasswordHash: h.stored})
				code := seedRecoveryCode(t, p, r.ID)
				invitation, e := s.Recover(ctx, r.Name, candidate, code)
				if !errors.Is(e, auth.ErrDenied) || invitation != (auth.EnrollmentChallenge{}) {
					t.Errorf("recovery returned %+v, %v, want ErrDenied and no invitation", invitation, e)
				}
				if recoveryCodeConsumed(t, p, r.ID, code) {
					t.Error("recovery consumed the recovery code")
				}
				got := storedAccount(t, p, r.Name)
				if got.State != domain.Active || got.AuthVersion != r.AuthVersion || got.PasswordHash != r.PasswordHash {
					t.Errorf("recovery left state %s, version %d, hash %q; want %s, %d, %q", got.State, got.AuthVersion, got.PasswordHash, r.State, r.AuthVersion, r.PasswordHash)
				}
				if got.Failures != h.recoverFailures {
					t.Errorf("recovery left %d failures, want %d", got.Failures, h.recoverFailures)
				}
			})
		}
	}
}
