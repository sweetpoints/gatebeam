//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"fmt"
	"gatebeam/internal/modules/identity/infrastructure/credential"
	"gatebeam/internal/modules/identity/infrastructure/password"
	authHTTP "gatebeam/internal/modules/identity/transport/http"
	"gatebeam/internal/platform/secrets"
	"gatebeam/internal/platform/testkit"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Writes whose credential verifies draw on their own admission budget, apart
// from the anonymous /auth/* routes and from writes whose credential fails.
// These tests drive the composed API handler with the real identity service
// and PostgreSQL while anonymous logins fill their budget.

const admissionOrigin = "http://localhost"

type admissionFixture struct {
	pool         *pgxpool.Pool
	handler      http.Handler
	ids          *credential.Opaque
	adminSession string
	adminCSRF    string
	seed         string
	adminID      string
	targetID     string
}

func newAdmissionFixture(t *testing.T) *admissionFixture {
	t.Helper()
	p := testkit.Postgres(t)
	ctx := context.Background()
	key := filepath.Join(t.TempDir(), "identity")
	if e := secrets.EnsureIdentity(key); e != nil {
		t.Fatal(e)
	}
	se, e := secrets.New(key)
	if e != nil {
		t.Fatal(e)
	}
	handler, e := newAPIHandler(p, se, authHTTP.Config{Origin: admissionOrigin})
	if e != nil {
		t.Fatal(e)
	}
	ids := credential.New()
	adminID, _ := ids.NewID()
	targetID, _ := ids.NewID()
	sid, _ := ids.NewID()
	raw, _ := ids.Random()
	csrf, _ := ids.Random()
	seedKey, e := totp.Generate(totp.GenerateOpts{Issuer: "gatebeam", AccountName: "admission-admin"})
	if e != nil {
		t.Fatal(e)
	}
	seed := seedKey.Secret()
	cipher, e := se.Seal("identity/totp/"+adminID, []byte(seed))
	if e != nil {
		t.Fatal(e)
	}
	targetCipher, e := se.Seal("identity/totp/"+targetID, []byte(seed))
	if e != nil {
		t.Fatal(e)
	}
	hash, e := password.New().Hash("correct horse battery staple administrator")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Exec(ctx, `INSERT INTO identity_accounts(id,name,password_hash,state,auth_version,last_step,seed,invite_expires,locked_until,role) VALUES($1,'admission-admin',$2,'active',1,-1,$3,'0001-01-01','0001-01-01','admin')`, adminID, hash, cipher); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Exec(ctx, `INSERT INTO identity_accounts(id,name,password_hash,state,auth_version,last_step,seed,invite_expires,locked_until,role) VALUES($1,'admission-editor',$2,'active',1,-1,$3,'0001-01-01','0001-01-01','editor')`, targetID, hash, targetCipher); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Exec(ctx, `INSERT INTO identity_sessions(id,account_id,token_hash,csrf_hash,auth_version,expires) VALUES($1,$2,$3,$4,1,now()+interval '1 hour')`, sid, adminID, ids.Digest(raw), ids.Digest(csrf)); e != nil {
		t.Fatal(e)
	}
	return &admissionFixture{pool: p, handler: handler, ids: ids, adminSession: raw, adminCSRF: csrf, seed: seed, adminID: adminID, targetID: targetID}
}

// send serves r through the composed handler.
func (f *admissionFixture) send(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *admissionFixture) anonymousLogin() *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/auth/login", strings.NewReader(`{"name":"no-such-user","password":"anonymous-login-password"}`))
	r.Header.Set("Origin", admissionOrigin)
	r.Header.Set("Content-Type", "application/json")
	return f.send(r)
}

// totpCode returns a current TOTP code for the administrator, first clearing the
// last used step so consecutive writes may repeat a code.
func (f *admissionFixture) totpCode(t *testing.T) string {
	t.Helper()
	if _, e := f.pool.Exec(context.Background(), "UPDATE identity_accounts SET last_step=-1 WHERE id=$1", f.adminID); e != nil {
		t.Error(e)
	}
	code, e := totp.GenerateCode(f.seed, time.Now())
	if e != nil {
		t.Error(e)
	}
	return code
}

// adminWrite sends a write the way the browser and the upgrade canary do:
// session cookie, CSRF header, Origin, JSON and, when given, an Idempotency-Key.
func (f *admissionFixture) adminWrite(method, path, body, idempotency string) *httptest.ResponseRecorder {
	return f.sessionWrite(method, path, body, idempotency, f.adminSession, f.adminCSRF)
}

func (f *admissionFixture) sessionWrite(method, path, body, idempotency, session, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Origin", admissionOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", csrf)
	if idempotency != "" {
		r.Header.Set("Idempotency-Key", idempotency)
	}
	r.AddCookie(&http.Cookie{Name: "gatebeam-dev", Value: session})
	return f.send(r)
}

func (f *admissionFixture) adminDisable(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"totp_code": f.totpCode(t)})
	return f.adminWrite("POST", "/accounts/"+f.targetID+"/disable", string(body), "")
}

func (f *admissionFixture) requireTargetDisabled(t *testing.T) {
	t.Helper()
	var state string
	if e := f.pool.QueryRow(context.Background(), "SELECT state FROM identity_accounts WHERE id=$1", f.targetID).Scan(&state); e != nil || state != "disabled" {
		t.Fatalf("disabled account state %q, err %v", state, e)
	}
}

func refusedBusy(w *httptest.ResponseRecorder) bool {
	return w.Code == 503 && strings.Contains(w.Body.String(), "service busy")
}

type anonymousLoadResult struct{ admitted, atCapacity int64 }

func (r anonymousLoadResult) String() string {
	return fmt.Sprintf("anonymous load ran %d requests", r.admitted+r.atCapacity)
}

// requireFilled fails the test unless the anonymous budget was full at some
// point while the anonymous load ran.
func (r anonymousLoadResult) requireFilled(t *testing.T) {
	t.Helper()
	if r.atCapacity == 0 {
		t.Fatalf("%s: the anonymous budget never reached capacity during the run", r)
	}
}

// anonymousLoad keeps anonymous logins running on that many goroutines until
// stop is called or the test ends; pause gives each goroutine's delay between
// logins. stop reports what the anonymous logins saw.
func (f *admissionFixture) anonymousLoad(t *testing.T, goroutines int, pause func() time.Duration) (stop func() anonymousLoadResult) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	var admitted, atCapacity atomic.Int64
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if refusedBusy(f.anonymousLogin()) {
					atCapacity.Add(1)
				} else {
					admitted.Add(1)
				}
				if d := pause(); d > 0 {
					time.Sleep(d)
				}
			}
		}()
	}
	var once sync.Once
	var result anonymousLoadResult
	stop = func() anonymousLoadResult {
		once.Do(func() {
			close(done)
			wg.Wait()
			result = anonymousLoadResult{admitted: admitted.Load(), atCapacity: atCapacity.Load()}
		})
		return result
	}
	t.Cleanup(func() { stop() })
	time.Sleep(300 * time.Millisecond)
	return stop
}

// Anonymous logins run back to back on several goroutines, and every
// administrator write is still admitted.
func TestAdministratorWritesAreAdmittedDuringContinuousAnonymousLogins(t *testing.T) {
	f := newAdmissionFixture(t)
	stop := f.anonymousLoad(t, 8, func() time.Duration { return 0 })
	attempts, refused := 20, 0
	for range attempts {
		// Disabling an already-disabled account is still an accepted 204 write.
		if refusedBusy(f.adminDisable(t)) {
			refused++
		}
		time.Sleep(50 * time.Millisecond)
	}
	load := stop()
	t.Logf("administrator writes refused busy %d/%d", refused, attempts)
	load.requireFilled(t)
	if refused > 0 {
		t.Fatalf("%d of %d administrator writes were refused with HTTP 503 service busy while anonymous logins ran", refused, attempts)
	}
	f.requireTargetDisabled(t)
}

// Anonymous clients pausing 2-20 ms between logins: every administrator write
// completes with its normal status.
func TestAdministratorWritesAreAdmittedDuringPacedAnonymousLogins(t *testing.T) {
	f := newAdmissionFixture(t)
	stop := f.anonymousLoad(t, 6, func() time.Duration { return time.Duration(2+rand.IntN(19)) * time.Millisecond })
	attempts, failed := 20, []string{}
	for range attempts {
		if w := f.adminDisable(t); w.Code != 204 {
			failed = append(failed, strings.TrimSpace(w.Body.String()))
		}
		time.Sleep(50 * time.Millisecond)
	}
	load := stop()
	t.Logf("administrator writes failed %d/%d", len(failed), attempts)
	load.requireFilled(t)
	if len(failed) > 0 {
		t.Fatalf("%d of %d administrator disables did not return 204 while paced anonymous logins ran: %v", len(failed), attempts, failed)
	}
}

func TestEveryModuleAdmitsAuthenticatedWritesWhileAnonymousLoginsRun(t *testing.T) {
	f := newAdmissionFixture(t)
	ctx := context.Background()
	w := f.adminWrite("POST", "/sites", `{"name":"admission","config":{"domains":["admission.example.test"]}}`, "admission-site")
	if w.Code != 201 {
		t.Fatalf("create site: HTTP %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ResourceID string `json:"resource_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &created) != nil || created.ResourceID == "" {
		t.Fatalf("create site response %s", w.Body.String())
	}
	site := created.ResourceID

	tokenID, _ := f.ids.NewID()
	token, _ := f.ids.Random()
	if _, e := f.pool.Exec(ctx, `INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$3,1,ARRAY['view'],ARRAY[$4],now()+interval '1 hour')`, tokenID, f.adminID, f.ids.Digest(token), site); e != nil {
		t.Fatal(e)
	}
	readWithToken := func() int {
		r := httptest.NewRequest("GET", "/sites/"+site, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return f.send(r).Code
	}
	if code := readWithToken(); code != 200 {
		t.Fatalf("token read before revocation: HTTP %d", code)
	}

	stop := f.anonymousLoad(t, 8, func() time.Duration { return 0 })
	t.Run("revoke token", func(t *testing.T) {
		body, _ := json.Marshal(map[string]string{"totp_code": f.totpCode(t)})
		if w := f.adminWrite("POST", "/tokens/"+tokenID+"/revoke", string(body), ""); w.Code != 204 {
			t.Fatalf("revoke: HTTP %d %s", w.Code, w.Body.String())
		}
		if code := readWithToken(); code != 401 {
			t.Fatalf("revoked token read: HTTP %d, want 401", code)
		}
	})
	t.Run("disable account", func(t *testing.T) {
		if w := f.adminDisable(t); w.Code != 204 {
			t.Fatalf("disable: HTTP %d %s", w.Code, w.Body.String())
		}
		f.requireTargetDisabled(t)
	})
	t.Run("site draft as the upgrade canary writes it", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/sites/"+site, nil)
		r.AddCookie(&http.Cookie{Name: "gatebeam-dev", Value: f.adminSession})
		read := f.send(r)
		var current struct {
			Revision int64
			Draft    json.RawMessage
		}
		if read.Code != 200 || json.Unmarshal(read.Body.Bytes(), &current) != nil || current.Revision < 1 || len(current.Draft) == 0 {
			t.Fatalf("read site: HTTP %d %s", read.Code, read.Body.String())
		}
		body, _ := json.Marshal(map[string]any{"config": current.Draft, "expected_revision": current.Revision})
		if w := f.adminWrite("PUT", "/sites/"+site+"/draft", string(body), "admission-draft"); w.Code != 200 {
			t.Fatalf("draft save: HTTP %d %s", w.Code, w.Body.String())
		}
	})
	for _, tc := range []struct {
		module, method, path string
		body                 func() string
	}{
		{"deployment", "POST", "/releases/prepare", func() string {
			return `{"site_ids":["` + site + `"],"expected":{"` + site + `":1}}`
		}},
		{"certificates", "POST", "/certificates/spec", func() string {
			return `{"config":{},"totp_code":"` + f.totpCode(t) + `"}`
		}},
		{"notification", "PUT", "/alert-channels", func() string {
			return `{"channel":{},"expected_revision":0,"totp":"` + f.totpCode(t) + `"}`
		}},
		{"observability", "POST", "/log-queries", func() string { return `{}` }},
	} {
		t.Run(tc.module, func(t *testing.T) {
			w := f.adminWrite(tc.method, tc.path, tc.body(), "")
			if refusedBusy(w) {
				t.Fatalf("%s %s was refused as busy while anonymous logins ran", tc.method, tc.path)
			}
			t.Logf("%s %s: HTTP %d", tc.method, tc.path, w.Code)
		})
	}
	stop().requireFilled(t)
}

func TestFailingCredentialWritesKeepTheirResponses(t *testing.T) {
	f := newAdmissionFixture(t)
	unknownSession, _ := f.ids.Random()
	if len(unknownSession) != 43 {
		t.Fatal("unknown session does not have the format of an issued session token")
	}
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"POST", "/accounts/" + f.targetID + "/disable", `{"totp_code":"123456"}`, 401, "unauthenticated"},
		{"POST", "/releases/00000000-0000-4000-8000-000000000001/publish", `{}`, 401, "unauthenticated"},
		{"POST", "/log-queries", `{}`, 401, "unauthenticated"},
		{"POST", "/certificates/spec", `{"config":{},"totp_code":"123456"}`, 403, "forbidden"},
		{"POST", "/certificates/spec", `{"config":`, 400, "invalid_request"},
		{"PUT", "/alert-channels", `{"channel":{},"totp":"123456"}`, 403, "forbidden"},
		{"PUT", "/alert-channels", `{"channel":`, 400, "invalid_request"},
	} {
		w := f.sessionWrite(tc.method, tc.path, tc.body, "", unknownSession, f.adminCSRF)
		var got struct{ Code string }
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if w.Code != tc.status || got.Code != tc.code {
			t.Errorf("%s %s %s with an unknown session: HTTP %d %s, want %d %s", tc.method, tc.path, tc.body, w.Code, w.Body.String(), tc.status, tc.code)
		}
	}
}
