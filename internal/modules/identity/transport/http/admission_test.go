package http

import (
	"context"
	"encoding/json"
	"errors"
	app "gatebeam/internal/modules/identity/application"
	"gatebeam/internal/modules/identity/application/access"
	"gatebeam/internal/modules/identity/application/auth"
	"gatebeam/internal/modules/identity/domain"
	"github.com/labstack/echo/v5"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	admissionOrigin = "https://admin.example"
	admissionCookie = "__Host-gatebeam"
	validSession    = "valid-session-token-0123456789abcdefghijklm"
	validCSRF       = "valid-csrf-token"
	validToken      = "valid-bearer-token"
	unknownToken    = "unknown-bearer-token"
)

// unknownSession and validSession have the format of a session token the
// identity service issues.
var unknownSession = strings.Repeat("u", 43)

// admissionService is a fake identity service. Its anonymous methods block
// until released when blockAnonymous is set; failing credentials block in
// verification until released when blockFailing is set.
type admissionService struct {
	blockAnonymous bool
	blockFailing   bool
	holdDisable    bool

	anonymousEntered chan string
	anonymousRelease chan struct{}
	failingEntered   chan struct{}
	failingRelease   chan struct{}
	disableHeld      chan struct{}
	disableRelease   chan struct{}

	mu             sync.Mutex
	calls          map[string]int
	sessionWrites  atomic.Int64
	tokenChecks    atomic.Int64
	releaseOnce    sync.Once
	disableRelOnce sync.Once
}

func newAdmissionService() *admissionService {
	return &admissionService{
		anonymousEntered: make(chan string, 256),
		anonymousRelease: make(chan struct{}),
		failingEntered:   make(chan struct{}, 256),
		failingRelease:   make(chan struct{}),
		disableHeld:      make(chan struct{}, 256),
		disableRelease:   make(chan struct{}),
		calls:            map[string]int{},
	}
}

func (f *admissionService) record(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}
func (f *admissionService) called(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}
func (f *admissionService) anonymous(ctx context.Context, name string) error {
	f.record(name)
	if !f.blockAnonymous {
		return nil
	}
	f.anonymousEntered <- name
	select {
	case <-f.anonymousRelease:
	case <-ctx.Done():
		return ctx.Err()
	}
	return auth.ErrDenied
}
func (f *admissionService) releaseAnonymous() {
	f.releaseOnce.Do(func() { close(f.anonymousRelease) })
}
func (f *admissionService) BeginLogin(ctx context.Context, _, _ string) (auth.LoginChallenge, error) {
	if e := f.anonymous(ctx, "BeginLogin"); e != nil {
		return auth.LoginChallenge{}, e
	}
	return auth.LoginChallenge{ChallengeID: "challenge"}, nil
}
func (f *admissionService) FinishLogin(ctx context.Context, _, _ string) (auth.Session, error) {
	if e := f.anonymous(ctx, "FinishLogin"); e != nil {
		return auth.Session{}, e
	}
	return auth.Session{Token: "session", CSRFToken: "csrf"}, nil
}
func (f *admissionService) EnrollTOTP(ctx context.Context, _, _, _ string) (auth.EnrollmentResult, error) {
	if e := f.anonymous(ctx, "EnrollTOTP"); e != nil {
		return auth.EnrollmentResult{}, e
	}
	return auth.EnrollmentResult{}, nil
}
func (f *admissionService) Recover(ctx context.Context, _, _, _ string) (auth.EnrollmentChallenge, error) {
	if e := f.anonymous(ctx, "Recover"); e != nil {
		return auth.EnrollmentChallenge{}, e
	}
	return auth.EnrollmentChallenge{}, nil
}
func (f *admissionService) Logout(ctx context.Context, _, _ string) error {
	return f.anonymous(ctx, "Logout")
}
func (f *admissionService) Authenticate(context.Context, string) (auth.Actor, error) {
	return auth.Actor{}, auth.ErrDenied
}
func (f *admissionService) denyFailing(ctx context.Context) (auth.Actor, error) {
	if f.blockFailing {
		f.failingEntered <- struct{}{}
		select {
		case <-f.failingRelease:
		case <-ctx.Done():
		}
	}
	return auth.Actor{}, auth.ErrDenied
}
func (f *admissionService) AuthenticateWrite(ctx context.Context, session, csrf string) (auth.Actor, error) {
	f.sessionWrites.Add(1)
	if session == validSession && csrf == validCSRF {
		return auth.Actor{UserID: "admin", CredentialKind: app.SessionCredential}, nil
	}
	return f.denyFailing(ctx)
}
func (f *admissionService) AuthenticateToken(ctx context.Context, token string) (auth.Actor, error) {
	f.tokenChecks.Add(1)
	if token == validToken {
		return auth.Actor{UserID: "admin", CredentialKind: app.TokenCredential}, nil
	}
	return f.denyFailing(ctx)
}
func (f *admissionService) verifications() int64 {
	return f.sessionWrites.Load() + f.tokenChecks.Load()
}
func (f *admissionService) CreateAccount(context.Context, auth.Actor, string, string, app.Role) (auth.EnrollmentChallenge, error) {
	return auth.EnrollmentChallenge{}, nil
}
func (f *admissionService) ResetAccount(context.Context, auth.Actor, string, string) (auth.EnrollmentChallenge, error) {
	return auth.EnrollmentChallenge{}, nil
}
func (f *admissionService) DisableAccount(ctx context.Context, _ auth.Actor, _, _ string) error {
	f.record("DisableAccount")
	if f.holdDisable {
		f.disableHeld <- struct{}{}
		select {
		case <-f.disableRelease:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (f *admissionService) releaseDisable() {
	f.disableRelOnce.Do(func() { close(f.disableRelease) })
}
func (f *admissionService) SetAuthority(context.Context, auth.Actor, string, string, app.Role, []domain.Grant) error {
	return nil
}
func (f *admissionService) IssueToken(context.Context, auth.Actor, string, []string, []string, time.Time) (auth.IssuedToken, error) {
	return auth.IssuedToken{}, nil
}
func (f *admissionService) RevokeToken(context.Context, auth.Actor, string, string) error {
	return nil
}
func (f *admissionService) Accounts(context.Context, auth.Actor, int32, int32) ([]access.AccountView, error) {
	return nil, nil
}
func (f *admissionService) Tokens(context.Context, auth.Actor, int32, int32) ([]access.TokenView, error) {
	return nil, nil
}
func (f *admissionService) Audit(context.Context, auth.Actor, int32, int32) ([]access.AuditView, error) {
	return nil, nil
}

// moduleRoutes stands in for the resources other modules register through
// New's registrations. /widgets/:id authenticates first and answers any
// authentication error with 401; /decoded/:id, like the certificate and
// notification writes, decodes the whole JSON body before it authenticates
// and answers authentication errors with 403. The X-Test-Outcome header picks
// how an admitted /widgets/:id request ends.
type moduleRoutes struct {
	held    chan struct{}
	release chan struct{}
	once    sync.Once
}

func newModuleRoutes() *moduleRoutes {
	return &moduleRoutes{held: make(chan struct{}, 256), release: make(chan struct{})}
}
func (m *moduleRoutes) releaseHeld() { m.once.Do(func() { close(m.release) }) }
func (m *moduleRoutes) register(s Service) func(*echo.Echo, string) {
	return func(e *echo.Echo, cookie string) {
		e.POST("/widgets/:id", func(c *echo.Context) error {
			if _, err := AuthenticateRequest(c, s, cookie, true); err != nil {
				return c.JSON(401, map[string]string{"code": "unauthenticated"})
			}
			switch c.Request().Header.Get("X-Test-Outcome") {
			case "hold":
				m.held <- struct{}{}
				select {
				case <-m.release:
				case <-c.Request().Context().Done():
					return c.Request().Context().Err()
				}
			case "twice":
				if _, err := AuthenticateRequest(c, s, cookie, true); err != nil {
					return c.JSON(401, map[string]string{"code": "unauthenticated"})
				}
			case "400":
				return c.JSON(400, map[string]string{"code": "invalid_request"})
			case "401":
				return c.JSON(401, map[string]string{"code": "unauthenticated"})
			case "403":
				return c.JSON(403, map[string]string{"code": "forbidden"})
			case "error":
				return errors.New("handler failed")
			case "panic":
				panic("handler panicked")
			case "deadline":
				<-c.Request().Context().Done()
				return c.Request().Context().Err()
			}
			return c.NoContent(204)
		})
		e.POST("/decoded/:id", func(c *echo.Context) error {
			var in struct {
				Code string `json:"totp_code"`
			}
			d := json.NewDecoder(http.MaxBytesReader(c.Response(), c.Request().Body, 16384))
			d.DisallowUnknownFields()
			var extra any
			if d.Decode(&in) != nil || d.Decode(&extra) != io.EOF {
				return c.JSON(400, map[string]string{"code": "invalid_request"})
			}
			if _, err := AuthenticateRequest(c, s, cookie, true); err != nil {
				return c.JSON(403, map[string]string{"code": "forbidden"})
			}
			if c.Request().Header.Get("X-Test-Outcome") == "hold" {
				m.held <- struct{}{}
				<-m.release
			}
			return c.NoContent(204)
		})
	}
}

type admissionHarness struct {
	t       *testing.T
	handler http.Handler
	fake    *admissionService
	routes  *moduleRoutes
	pending sync.WaitGroup
}

func newAdmissionHarness(t *testing.T, configure func(*admissionService)) *admissionHarness {
	t.Helper()
	fake := newAdmissionService()
	if configure != nil {
		configure(fake)
	}
	routes := newModuleRoutes()
	h, err := New(fake, func(context.Context) error { return nil }, Config{Origin: admissionOrigin, Production: true}, routes.register(fake))
	if err != nil {
		t.Fatal(err)
	}
	harness := &admissionHarness{t: t, handler: h, fake: fake, routes: routes}
	t.Cleanup(func() {
		fake.releaseAnonymous()
		fake.releaseDisable()
		routes.releaseHeld()
		close(fake.failingRelease)
		harness.pending.Wait()
	})
	return harness
}

type served struct {
	code     int
	body     string
	panicked bool
}

func (r served) busy() bool {
	return r.code == 503 && strings.Contains(r.body, `"code":"unavailable"`) && strings.Contains(r.body, "service busy")
}
func (r served) errorCode() string {
	var v struct{ Code string }
	_ = json.Unmarshal([]byte(r.body), &v)
	return v.Code
}

func (h *admissionHarness) serve(r *http.Request) (out served) {
	defer func() {
		if recover() != nil {
			out.panicked = true
		}
	}()
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return served{code: w.Code, body: w.Body.String()}
}

// start serves r in the background; the result arrives on the returned channel.
func (h *admissionHarness) start(r *http.Request) <-chan served {
	done := make(chan served, 1)
	h.pending.Add(1)
	go func() {
		defer h.pending.Done()
		done <- h.serve(r)
	}()
	return done
}

func await[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	panic("unreachable")
}

func jsonWrite(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", admissionOrigin)
	return r
}
func anonymousRequest(path string) *http.Request {
	bodies := map[string]string{
		"/auth/login":        `{"name":"no-such-user","password":"anonymous-login-password"}`,
		"/auth/login/finish": `{"challenge_id":"challenge","code":"123456"}`,
		"/auth/enroll":       `{"invite_id":"invite","password":"anonymous-login-password","code":"123456"}`,
		"/auth/recover":      `{"name":"no-such-user","password":"anonymous-login-password","recovery_code":"code"}`,
		"/auth/logout":       `{}`,
	}
	return jsonWrite("POST", path, bodies[path])
}
func withSession(r *http.Request, session, csrf string) *http.Request {
	r.AddCookie(&http.Cookie{Name: admissionCookie, Value: session})
	r.Header.Set("X-CSRF-Token", csrf)
	return r
}
func sessionWrite(method, target, body string) *http.Request {
	return withSession(jsonWrite(method, target, body), validSession, validCSRF)
}
func bearerWrite(method, target, body, token string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}
func outcome(r *http.Request, v string) *http.Request {
	r.Header.Set("X-Test-Outcome", v)
	return r
}

// fillAnonymous starts anonymous requests to path until one is refused as
// busy, so it needs no knowledge of the anonymous budget's capacity. It
// returns how many were admitted and are now blocked in the service.
func (h *admissionHarness) fillAnonymous(path string) int {
	h.t.Helper()
	for admitted := 0; admitted < 64; admitted++ {
		done := h.start(anonymousRequest(path))
		select {
		case <-h.fake.anonymousEntered:
		case r := <-done:
			if !r.busy() {
				h.t.Fatalf("anonymous %s ended with HTTP %d %s instead of entering the service or being refused as busy", path, r.code, r.body)
			}
			return admitted
		case <-time.After(5 * time.Second):
			h.t.Fatalf("anonymous %s neither entered the service nor was refused", path)
		}
	}
	h.t.Fatalf("anonymous %s requests were never refused as busy", path)
	return 0
}

// fillAuthenticated starts valid authenticated writes that hold their slot
// until one is refused as busy, and returns how many were admitted.
func (h *admissionHarness) fillAuthenticated() int {
	h.t.Helper()
	for admitted := 0; admitted < 64; admitted++ {
		done := h.start(outcome(sessionWrite("POST", "/widgets/held", `{}`), "hold"))
		select {
		case <-h.routes.held:
		case r := <-done:
			if !r.busy() {
				h.t.Fatalf("held authenticated write ended with HTTP %d %s instead of holding its slot or being refused as busy", r.code, r.body)
			}
			return admitted
		case <-time.After(5 * time.Second):
			h.t.Fatal("held authenticated write neither held its slot nor was refused")
		}
	}
	h.t.Fatal("held authenticated writes were never refused as busy")
	return 0
}

func TestAnonymousAuthRoutesNeverRefuseAuthenticatedWrites(t *testing.T) {
	for _, path := range []string{"/auth/login", "/auth/login/finish", "/auth/enroll", "/auth/recover", "/auth/logout"} {
		t.Run(path, func(t *testing.T) {
			h := newAdmissionHarness(t, func(f *admissionService) { f.blockAnonymous = true })
			if n := h.fillAnonymous(path); n == 0 {
				t.Fatalf("no anonymous %s request was admitted", path)
			}
			if r := h.serve(sessionWrite("POST", "/widgets/w1", `{}`)); r.code != 204 {
				t.Fatalf("session write while anonymous admission is full: HTTP %d %s", r.code, r.body)
			}
			if r := h.serve(bearerWrite("POST", "/widgets/w1", `{}`, validToken)); r.code != 204 {
				t.Fatalf("Bearer write while anonymous admission is full: HTTP %d %s", r.code, r.body)
			}
		})
	}
}

func TestAnonymousAuthRoutesKeepTheirCap(t *testing.T) {
	calls := map[string]string{"/auth/login": "BeginLogin", "/auth/login/finish": "FinishLogin", "/auth/enroll": "EnrollTOTP", "/auth/recover": "Recover", "/auth/logout": "Logout"}
	for path, method := range calls {
		t.Run(path, func(t *testing.T) {
			h := newAdmissionHarness(t, func(f *admissionService) { f.blockAnonymous = true })
			for range writeSlots {
				h.start(anonymousRequest("/auth/login"))
				await(t, h.fake.anonymousEntered, "an anonymous login to enter the service")
			}
			before := h.fake.called(method)
			if r := h.serve(anonymousRequest(path)); !r.busy() {
				t.Fatalf("anonymous request to %s beyond the anonymous budget: HTTP %d %s, want 503 service busy", path, r.code, r.body)
			}
			if got := h.fake.called(method); got != before {
				t.Fatalf("refused anonymous request to %s still reached %s", path, method)
			}
		})
	}
}

func TestOnlyVerifiedCredentialsUseTheAuthenticatedBudget(t *testing.T) {
	h := newAdmissionHarness(t, func(f *admissionService) {
		f.blockFailing = true
		f.blockAnonymous = true
	})
	results := make(chan served, 8)
	// More failing writes wait in verification than the authenticated budget
	// holds, with unknown session and Bearer credentials to an identity route and
	// a registered route.
	var failing []*http.Request
	for i := range writeSlots + 1 {
		if i%2 == 0 {
			failing = append(failing, withSession(jsonWrite("POST", "/accounts/a1/disable", `{"totp_code":"123456"}`), unknownSession, validCSRF))
		} else {
			failing = append(failing, bearerWrite("POST", "/widgets/w1", `{}`, unknownToken))
		}
	}
	for _, r := range failing {
		done := h.start(r)
		go func() { results <- <-done }()
		await(t, h.fake.failingEntered, "a failing credential to reach verification")
	}
	if r := h.serve(sessionWrite("POST", "/widgets/w1", `{}`)); r.code != 204 {
		t.Fatalf("valid session write while %d failing credentials are in verification: HTTP %d %s", len(failing), r.code, r.body)
	}
	if r := h.serve(bearerWrite("POST", "/widgets/w1", `{}`, validToken)); r.code != 204 {
		t.Fatalf("valid Bearer write while %d failing credentials are in verification: HTTP %d %s", len(failing), r.code, r.body)
	}
	for range failing {
		h.fake.failingRelease <- struct{}{}
		if r := await(t, results, "a failing-credential write to finish"); r.code != 401 || r.errorCode() != "unauthenticated" {
			t.Fatalf("failing-credential write: HTTP %d %s, want 401 unauthenticated", r.code, r.body)
		}
	}

	h.fillAnonymous("/auth/login")
	verified := h.fake.verifications()
	for _, path := range []string{"/auth/login", "/auth/logout"} {
		if r := h.serve(withSession(anonymousRequest(path), validSession, validCSRF)); !r.busy() {
			t.Fatalf("%s with a valid session while anonymous admission is full: HTTP %d %s, want 503 service busy", path, r.code, r.body)
		}
	}
	if got := h.fake.verifications(); got != verified {
		t.Fatalf("anonymous routes verified %d credentials before admission", got-verified)
	}
}

func TestWriteCredentialIsVerifiedOncePerRequest(t *testing.T) {
	h := newAdmissionHarness(t, nil)
	cases := []struct {
		name    string
		request func() *http.Request
		counter *atomic.Int64
		want    int
	}{
		{"session write to an identity route", func() *http.Request {
			return sessionWrite("POST", "/accounts/a1/disable", `{"totp_code":"123456"}`)
		}, &h.fake.sessionWrites, 204},
		{"Bearer write to an identity route", func() *http.Request {
			return bearerWrite("POST", "/accounts/a1/disable", `{"totp_code":"123456"}`, validToken)
		}, &h.fake.tokenChecks, 204},
		{"session write to a registered route", func() *http.Request { return sessionWrite("POST", "/widgets/w1", `{}`) }, &h.fake.sessionWrites, 204},
		{"Bearer write to a registered route", func() *http.Request { return bearerWrite("POST", "/widgets/w1", `{}`, validToken) }, &h.fake.tokenChecks, 204},
		{"session write to a body-first route", func() *http.Request { return sessionWrite("POST", "/decoded/d1", `{"totp_code":"123456"}`) }, &h.fake.sessionWrites, 204},
	}
	for _, tc := range cases {
		before, total := tc.counter.Load(), h.fake.verifications()
		if r := h.serve(tc.request()); r.code != tc.want {
			t.Fatalf("%s: HTTP %d %s", tc.name, r.code, r.body)
		}
		if got := tc.counter.Load() - before; got != 1 || h.fake.verifications()-total != 1 {
			t.Fatalf("%s: %d verifications of its kind, %d in total; want exactly 1", tc.name, got, h.fake.verifications()-total)
		}
	}

	h.start(outcome(sessionWrite("POST", "/widgets/w1", `{}`), "hold"))
	await(t, h.routes.held, "an authenticated write to hold its slot")
	before := h.fake.verifications()
	if r := h.serve(outcome(sessionWrite("POST", "/widgets/w2", `{}`), "twice")); r.code != 204 {
		t.Fatalf("handler checking its credential twice: HTTP %d %s", r.code, r.body)
	}
	if got := h.fake.verifications() - before; got != 1 {
		t.Fatalf("handler checking its credential twice caused %d verifications, want 1", got)
	}
}

// watchedBody records whether anything read the request body.
type watchedBody struct {
	r    io.Reader
	read atomic.Bool
}

func (b *watchedBody) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.r.Read(p)
}

func TestFailingCredentialWritesShareTheAnonymousBudget(t *testing.T) {
	h := newAdmissionHarness(t, func(f *admissionService) { f.blockAnonymous = true })
	h.fillAnonymous("/auth/login")
	for _, credential := range []string{"session", "Bearer"} {
		body := &watchedBody{r: strings.NewReader(`{"totp_code":"123456"}`)}
		var r *http.Request
		if credential == "session" {
			r = withSession(jsonWrite("POST", "/decoded/d1", ""), unknownSession, validCSRF)
		} else {
			r = bearerWrite("POST", "/decoded/d1", "", unknownToken)
		}
		r.Body = io.NopCloser(body)
		if got := h.serve(r); !got.busy() {
			t.Fatalf("failing %s write while anonymous admission is full: HTTP %d %s, want 503 service busy", credential, got.code, got.body)
		}
		if body.read.Load() {
			t.Fatalf("failing %s write refused as busy still had its body read", credential)
		}
	}
	if r := h.serve(sessionWrite("POST", "/decoded/d1", `{"totp_code":"123456"}`)); r.code != 204 {
		t.Fatalf("valid write to a body-first route while anonymous admission is full: HTTP %d %s", r.code, r.body)
	}

	h.fake.releaseAnonymous()
	h.pending.Wait()
	if r := h.serve(withSession(jsonWrite("POST", "/decoded/d1", `{"totp_code":`), unknownSession, validCSRF)); r.code != 400 || r.errorCode() != "invalid_request" {
		t.Fatalf("failing write with a malformed body: HTTP %d %s, want 400 invalid_request", r.code, r.body)
	}
	if r := h.serve(withSession(jsonWrite("POST", "/decoded/d1", `{"totp_code":"123456"}`), unknownSession, validCSRF)); r.code != 403 || r.errorCode() != "forbidden" {
		t.Fatalf("failing write with a well-formed body: HTTP %d %s, want 403 forbidden", r.code, r.body)
	}
}

func TestFullAuthenticatedBudgetRefusesOnlyAuthenticatedWrites(t *testing.T) {
	h := newAdmissionHarness(t, nil)
	h.fillAuthenticated()

	for name, r := range map[string]*http.Request{
		"identity route":                    sessionWrite("POST", "/accounts/a1/disable", `{"totp_code":"123456"}`),
		"route answering 401 on bad auth":   bearerWrite("POST", "/widgets/w3", `{}`, validToken),
		"route answering 403 on bad auth":   sessionWrite("POST", "/decoded/d1", `{"totp_code":"123456"}`),
		"Bearer write to an identity route": bearerWrite("POST", "/tokens/t1/revoke", `{"totp_code":"123456"}`, validToken),
	} {
		if got := h.serve(r); !got.busy() {
			t.Fatalf("valid write to %s while authenticated admission is full: HTTP %d %s, want 503 service busy", name, got.code, got.body)
		}
	}
	if r := h.serve(anonymousRequest("/auth/login")); r.code != 200 {
		t.Fatalf("anonymous login while authenticated admission is full: HTTP %d %s", r.code, r.body)
	}
	for _, tc := range []struct {
		request *http.Request
		status  int
		code    string
	}{
		{withSession(jsonWrite("POST", "/accounts/a1/disable", `{"totp_code":"123456"}`), unknownSession, validCSRF), 401, "unauthenticated"},
		{bearerWrite("POST", "/widgets/w3", `{}`, unknownToken), 401, "unauthenticated"},
		{withSession(jsonWrite("POST", "/decoded/d1", `{"totp_code":"123456"}`), unknownSession, validCSRF), 403, "forbidden"},
	} {
		if r := h.serve(tc.request); r.code != tc.status || r.errorCode() != tc.code {
			t.Fatalf("failing write to %s while authenticated admission is full: HTTP %d %s, want %d %s", tc.request.URL.Path, r.code, r.body, tc.status, tc.code)
		}
	}
}

func withDeadline(t *testing.T, r *http.Request) *http.Request {
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Millisecond)
	t.Cleanup(cancel)
	return r.WithContext(ctx)
}

func TestEveryWriteEndingReleasesItsSlot(t *testing.T) {
	h := newAdmissionHarness(t, func(f *admissionService) { f.blockAnonymous = true })
	endings := []struct {
		name    string
		request func() *http.Request
		check   func(served) bool
	}{
		{"400 from an identity route", func() *http.Request { return sessionWrite("POST", "/accounts/a1/disable", `{"totp_code":`) }, func(r served) bool { return r.code == 400 }},
		{"400", func() *http.Request { return outcome(sessionWrite("POST", "/widgets/w1", `{}`), "400") }, func(r served) bool { return r.code == 400 }},
		{"401", func() *http.Request { return outcome(bearerWrite("POST", "/widgets/w1", `{}`, validToken), "401") }, func(r served) bool { return r.code == 401 }},
		{"403", func() *http.Request { return outcome(sessionWrite("POST", "/widgets/w1", `{}`), "403") }, func(r served) bool { return r.code == 403 }},
		{"handler error", func() *http.Request { return outcome(sessionWrite("POST", "/widgets/w1", `{}`), "error") }, func(r served) bool { return r.code == 500 }},
		{"handler panic", func() *http.Request { return outcome(sessionWrite("POST", "/widgets/w1", `{}`), "panic") }, func(r served) bool { return r.panicked }},
		{"request deadline", func() *http.Request {
			return withDeadline(t, outcome(sessionWrite("POST", "/widgets/w1", `{}`), "deadline"))
		}, func(r served) bool { return !r.busy() && !r.panicked }},
		{"failing credential", func() *http.Request { return bearerWrite("POST", "/widgets/w1", `{}`, unknownToken) }, func(r served) bool { return r.code == 401 }},
		{"anonymous request deadline", func() *http.Request { return withDeadline(t, anonymousRequest("/auth/login")) }, func(r served) bool { return !r.busy() && !r.panicked }},
	}
	for _, ending := range endings {
		for i := range writeSlots + 1 {
			r := ending.request()
			got := h.serve(r)
			for len(h.fake.anonymousEntered) > 0 {
				<-h.fake.anonymousEntered
			}
			if !ending.check(got) {
				t.Fatalf("%s, attempt %d: HTTP %d %s (panicked %v)", ending.name, i+1, got.code, got.body, got.panicked)
			}
		}
	}

	if n := h.fillAuthenticated(); n != writeSlots {
		t.Fatalf("after every ending, %d authenticated writes were admitted at once, want %d", n, writeSlots)
	}
	if n := h.fillAnonymous("/auth/recover"); n != writeSlots {
		t.Fatalf("after every ending, %d anonymous requests were admitted at once, want %d", n, writeSlots)
	}
}

func TestAdmissionFollowsTheDispatchedRoute(t *testing.T) {
	h := newAdmissionHarness(t, func(f *admissionService) { f.blockAnonymous = true })
	h.fillAnonymous("/auth/login")
	h.fillAuthenticated()
	verified, logins := h.fake.verifications(), h.fake.called("BeginLogin")

	for _, tc := range []struct {
		method, target string
		status         int
	}{
		{"POST", "/missing", 404},
		{"PUT", "/auth/login", 405},
		{"DELETE", "/accounts/a1/disable", 405},
	} {
		r := withSession(jsonWrite(tc.method, tc.target, `{}`), validSession, validCSRF)
		if got := h.serve(r); got.code != tc.status {
			t.Fatalf("%s %s with both budgets full: HTTP %d %s, want %d", tc.method, tc.target, got.code, got.body, tc.status)
		}
	}
	if got := h.fake.verifications(); got != verified {
		t.Fatalf("requests that matched no route caused %d credential verifications", got-verified)
	}

	for _, target := range []string{"/auth/login/", "//auth/login", "/auth//login", "/auth/./login", "/auth/%6Cogin", "/auth/login%2F", "/AUTH/login", "/auth/login?next=/accounts"} {
		r := withSession(anonymousRequest("/auth/login"), validSession, validCSRF)
		alt := httptest.NewRequest("POST", target, r.Body)
		alt.Header = r.Header
		got := h.serve(alt)
		if !got.busy() && got.code != 404 && got.code != 405 {
			t.Fatalf("POST %s with a valid session while anonymous admission is full: HTTP %d %s", target, got.code, got.body)
		}
	}
	if got := h.fake.called("BeginLogin"); got != logins {
		t.Fatalf("%d logins reached the service without an anonymous slot", got-logins)
	}

	noOrigin := sessionWrite("POST", "/widgets/w3", `{}`)
	noOrigin.Header.Del("Origin")
	if got := h.serve(noOrigin); got.code != 403 {
		t.Fatalf("session write without Origin: HTTP %d %s, want 403", got.code, got.body)
	}
	textBody := sessionWrite("POST", "/widgets/w3", `{}`)
	textBody.Header.Set("Content-Type", "text/plain")
	if got := h.serve(textBody); got.code != 415 {
		t.Fatalf("session write without a JSON body: HTTP %d %s, want 415", got.code, got.body)
	}
	if got := h.fake.verifications(); got != verified {
		t.Fatalf("writes refused for Origin or Content-Type caused %d credential verifications", got-verified)
	}
	get := httptest.NewRequest("GET", "/accounts", nil)
	get.AddCookie(&http.Cookie{Name: admissionCookie, Value: validSession})
	if got := h.serve(get); got.busy() || got.code != 401 {
		t.Fatalf("GET with both budgets full: HTTP %d %s, want the handler's own 401", got.code, got.body)
	}
}
