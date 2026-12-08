//go:build integration

package acme_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	management "gatebeam-ca/internal/modules/pki/application"
	app "gatebeam-ca/internal/modules/pki/application/acme"
	statusapp "gatebeam-ca/internal/modules/pki/application/status"
	"gatebeam-ca/internal/modules/pki/domain"
	pkicrypto "gatebeam-ca/internal/modules/pki/infrastructure/crypto"
	josecrypto "gatebeam-ca/internal/modules/pki/infrastructure/jose"
	repo "gatebeam-ca/internal/modules/pki/infrastructure/postgres"
	transport "gatebeam-ca/internal/modules/pki/transport/acme"
	"gatebeam-ca/internal/platform/audit"
	"gatebeam-ca/internal/platform/postgres"
	"gatebeam-ca/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const rateLimited = "urn:ietf:params:acme:error:rateLimited"

var hostOrder = []byte(`{"identifiers":[{"type":"dns","value":"host.example"}]}`)

// principalAccount is one server-directory account. enroll registers each
// under a principal of its own.
type principalAccount struct {
	key *ecdsa.PrivateKey
	kid string
	ref app.AccountRef
}

// enroll authorizes a principal for host.example that stays valid for
// lifetime from the fixture clock, and registers one account for it.
func (f *fixture) enroll(lifetime time.Duration) principalAccount {
	f.t.Helper()
	ctx := context.Background()
	g, e := f.grants.Authorize(ctx, management.ActorRef{UserID: "admin"}, management.GrantSpec{Names: []string{"host.example"}, Purpose: domain.ServerAuth, Directory: "server", Expires: f.now.Add(lifetime)})
	if e != nil {
		f.t.Fatal(e)
	}
	b, e := f.grants.IssueEAB(ctx, management.ActorRef{UserID: "admin"}, g.ID)
	if e != nil {
		f.t.Fatal(e)
	}
	k := key(f.t)
	kid := f.register(k, b, "server")
	pub, e := (josecrypto.Crypto{}).PublicKey(public(f.t, k))
	if e != nil {
		f.t.Fatal(e)
	}
	return principalAccount{key: k, kid: kid, ref: app.AccountRef{Directory: "server", ID: strings.TrimPrefix(kid, f.server.URL+"/acme/server/account/"), Thumbprint: pub.Thumbprint}}
}

// signedOrder is a new-order for host.example signed by a, with a fresh nonce.
func (f *fixture) signedOrder(a principalAccount) []byte {
	f.t.Helper()
	return signed(f.t, a.key, "ES256", f.server.URL+"/acme/server/new-order", f.nonce(), a.kid, hostOrder)
}

// postOrder posts a signed new-order and returns the status, the order URL and
// the problem type of a refusal.
func (f *fixture) postOrder(raw []byte) (int, string, string) {
	f.t.Helper()
	status, h, body := f.post("/acme/server/new-order", raw)
	var problem struct{ Type string }
	if status != 201 {
		_ = json.Unmarshal(body, &problem)
	}
	return status, h.Get("Location"), problem.Type
}

// requestOrder posts one new-order for host.example from a.
func (f *fixture) requestOrder(a principalAccount) (int, string, string) {
	f.t.Helper()
	return f.postOrder(f.signedOrder(a))
}

// storedOrders counts the orders stored for a's account.
func (f *fixture) storedOrders(a principalAccount) int {
	f.t.Helper()
	return f.count("SELECT count(*) FROM pki_orders WHERE account_id=$1", a.ref.ID)
}

// count runs a count query.
func (f *fixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if e := f.db.QueryRow(context.Background(), query, args...).Scan(&n); e != nil {
		f.t.Fatal(e)
	}
	return n
}

// registerIssuer registers a new online issuer and moves the fixture clock to
// the present, at which the issuer is valid.
func (f *fixture) registerIssuer() pkicrypto.Issuer {
	f.t.Helper()
	i := issuerForOrders(f.t)
	if e := management.NewRegistry(postgres.NewRunner(f.db), repo.New()).Register(context.Background(), i.Metadata(), i.Certificate.Raw); e != nil {
		f.t.Fatal(e)
	}
	f.now = time.Now().UTC()
	return i
}

// orders builds an order service on the fixture clock with limits l.
func (f *fixture) orders(v app.HTTP01, signer app.Signer, l app.Limits) *app.OrderService {
	return app.NewOrdersWithLimits(postgres.NewRunner(f.db), repo.New(), pkicrypto.Random{}, v, signer, func() time.Time { return f.now }, l)
}

// countPause is how long pausedCounts waits after each count.
const countPause = 200 * time.Millisecond

// pausedCounts is the store; its OrderCounts and LiveCertificates count as the
// store does, then wait countPause, and then return the count.
type pausedCounts struct{ *repo.Store }

func (s pausedCounts) OrderCounts(sc transaction.Scope, principal string, createdAfter, pendingAfter time.Time) (int, int, error) {
	created, pending, e := s.Store.OrderCounts(sc, principal, createdAfter, pendingAfter)
	time.Sleep(countPause)
	return created, pending, e
}

func (s pausedCounts) LiveCertificates(sc transaction.Scope, principal string, notAfter time.Time) (int, error) {
	n, e := s.Store.LiveCertificates(sc, principal, notAfter)
	time.Sleep(countPause)
	return n, e
}

// pausedOrders builds an order service on the fixture clock with limits l,
// over pausedCounts.
func (f *fixture) pausedOrders(v app.HTTP01, signer app.Signer, l app.Limits) *app.OrderService {
	return app.NewOrdersWithLimits(postgres.NewRunner(f.db), pausedCounts{repo.New()}, pkicrypto.Random{}, v, signer, func() time.Time { return f.now }, l)
}

// serve makes the fixture's ACME handler use s, with revocation signed by
// issuer when issuer is not nil.
func (f *fixture) serve(s *app.OrderService, issuer *pkicrypto.Issuer) {
	f.t.Helper()
	p, e := transport.NewProtocol(f.server.URL, f.service, f.nonces, josecrypto.Crypto{}, s)
	if e != nil {
		f.t.Fatal(e)
	}
	if issuer != nil {
		p.SetRevocations(statusapp.New(postgres.NewRunner(f.db), repo.New(), pkicrypto.NewStatusSigner(*issuer), func() time.Time { return f.now }))
	}
	f.server.Config.Handler = p
}

// limits are the defaults with the given changes applied.
func limits(change func(*app.Limits)) app.Limits {
	l := app.Limits{Window: app.OrderWindow, Orders: app.OrdersPerWindow, Pending: app.PendingOrderLimit, Certificates: app.LiveCertificateLimit}
	change(&l)
	return l
}

var proved = validationFunc(func(context.Context, string, string, string) error { return nil })
var unproved = validationFunc(func(context.Context, string, string, string) error { return errors.New("no HTTP-01 response") })

// invalidOrder creates an order through s and answers its challenge; s's
// validator must reject the proof, and the helper fails the test unless the
// order is then invalid.
func invalidOrder(t *testing.T, s *app.OrderService, ref app.AccountRef) domain.Order {
	t.Helper()
	o, e := s.NewOrder(context.Background(), ref, []string{"host.example"})
	if e != nil {
		t.Fatal(e)
	}
	if o, e = s.Challenge(context.Background(), ref, o.ID, o.Challenges[0].ID); e != nil || o.Status != "invalid" {
		t.Fatal("failed proof did not invalidate the order", o.Status, e)
	}
	return o
}

// issue creates, proves and finalizes an order and returns its certificate.
func issue(t *testing.T, s *app.OrderService, ref app.AccountRef) domain.IssuedCertificate {
	t.Helper()
	o := readyOrder(t, s, ref)
	if _, e := s.Finalize(context.Background(), ref, o.ID, csrFor(t, "host.example")); e != nil {
		t.Fatal(e)
	}
	c, e := s.Certificate(context.Background(), ref, o.ID)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

// postAs posts payload to path, signed by a's account key with a fresh nonce,
// and returns the status and the problem type of an error response.
func (f *fixture) postAs(a principalAccount, path string, payload []byte) (int, string) {
	f.t.Helper()
	status, _, body := f.post(path, signed(f.t, a.key, "ES256", f.server.URL+path, f.nonce(), a.kid, payload))
	var problem struct{ Type string }
	if status >= 400 {
		_ = json.Unmarshal(body, &problem)
	}
	return status, problem.Type
}

// postFinalize finalizes order o of a through the ACME handler.
func (f *fixture) postFinalize(a principalAccount, o domain.Order) (int, string) {
	f.t.Helper()
	payload, _ := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(csrFor(f.t, "host.example"))})
	return f.postAs(a, "/acme/server/finalize/"+o.ID, payload)
}

// revokeCert revokes c through the ACME handler with a's account key.
func (f *fixture) revokeCert(a principalAccount, c domain.IssuedCertificate) int {
	f.t.Helper()
	payload, _ := json.Marshal(map[string]any{"certificate": base64.RawURLEncoding.EncodeToString(c.DER), "reason": 1})
	status, _ := f.postAs(a, "/acme/server/revoke-cert", payload)
	return status
}

func TestDefaultLimitsAdmitTheOrderWindowThenAnswerRateLimited(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(time.Hour)
	for i := range app.OrdersPerWindow {
		if status, _, kind := f.requestOrder(a); status != 201 {
			t.Fatalf("new-order %d answered %d %q", i+1, status, kind)
		}
	}
	refused := f.signedOrder(a)
	if status, _, kind := f.postOrder(refused); status != 429 || kind != rateLimited {
		t.Fatalf("new-order past the default limits answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != app.OrdersPerWindow {
		t.Fatalf("%d orders stored, want %d", n, app.OrdersPerWindow)
	}
	if status, _, kind := f.postOrder(refused); status != 400 || kind != "urn:ietf:params:acme:error:badNonce" {
		t.Fatalf("replayed nonce of a refused new-order answered %d %q", status, kind)
	}
}

func TestInvalidOrdersCountInTheOrderWindow(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(time.Hour)
	l := limits(func(l *app.Limits) { l.Orders = 4 })
	s := f.orders(unproved, nil, l)
	f.serve(s, nil)
	for range l.Orders {
		invalidOrder(t, s, a.ref)
	}
	if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
		t.Fatalf("new-order after the window's invalid orders answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != l.Orders {
		t.Fatalf("%d orders stored, want %d", n, l.Orders)
	}
}

func TestIssuedAndRevokedOrdersCountInTheOrderWindow(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(time.Hour)
	l := limits(func(l *app.Limits) { l.Orders = 3 })
	s := f.orders(proved, pkicrypto.OrderSigner{Issuer: issuer}, l)
	f.serve(s, &issuer)
	for range l.Orders {
		if status := f.revokeCert(a, issue(t, s, a.ref)); status != 200 {
			t.Fatal("revoke-cert answered", status)
		}
	}
	if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
		t.Fatalf("new-order after the window's issued and revoked orders answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != l.Orders {
		t.Fatalf("%d orders stored, want %d", n, l.Orders)
	}
	for _, table := range []string{"pki_certificates", "pki_serial_reservations", "pki_revocations"} {
		if n := f.count("SELECT count(*) FROM " + table); n != l.Orders {
			t.Fatalf("%s holds %d rows, want %d", table, n, l.Orders)
		}
	}
}

func TestPendingOrderLimitFreesSlotsWhenOrdersFailOrExpire(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(2 * time.Hour)
	l := limits(func(l *app.Limits) { l.Pending = 3 })
	s := f.orders(unproved, nil, l)
	f.serve(s, nil)
	var first string
	for i := range l.Pending {
		status, location, kind := f.requestOrder(a)
		if status != 201 {
			t.Fatalf("pending order %d answered %d %q", i+1, status, kind)
		}
		if i == 0 {
			first = location
		}
	}
	refused := f.signedOrder(a)
	if status, _, kind := f.postOrder(refused); status != 429 || kind != rateLimited {
		t.Fatalf("new-order past the pending limit answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != l.Pending {
		t.Fatalf("%d orders stored, want %d", n, l.Pending)
	}
	if status, _, kind := f.postOrder(refused); status != 400 || kind != "urn:ietf:params:acme:error:badNonce" {
		t.Fatalf("replayed nonce of a refused new-order answered %d %q", status, kind)
	}
	o, e := s.Order(context.Background(), a.ref, first[strings.LastIndex(first, "/")+1:])
	if e != nil {
		t.Fatal(e)
	}
	if o, e = s.Challenge(context.Background(), a.ref, o.ID, o.Challenges[0].ID); e != nil || o.Status != "invalid" {
		t.Fatal("failed proof did not invalidate the order", e)
	}
	if status, _, kind := f.requestOrder(a); status != 201 {
		t.Fatalf("new-order after a pending order became invalid answered %d %q", status, kind)
	}
	f.now = f.now.Add(time.Hour)
	if status, _, kind := f.requestOrder(a); status != 201 {
		t.Fatalf("new-order after the pending orders expired answered %d %q", status, kind)
	}
}

func TestOrderWindowFollowsTheCAClock(t *testing.T) {
	for _, outcome := range []string{"valid", "invalid"} {
		t.Run(outcome, func(t *testing.T) {
			f := newFixture(t)
			issuer := f.registerIssuer()
			a := f.enroll(3 * app.OrderWindow)
			l := limits(func(l *app.Limits) { l.Orders, l.Pending = 3, 3 })
			validator := proved
			if outcome == "invalid" {
				validator = unproved
			}
			s := f.orders(validator, pkicrypto.OrderSigner{Issuer: issuer}, l)
			f.serve(s, &issuer)
			for range l.Orders {
				if outcome == "valid" {
					issue(t, s, a.ref)
				} else {
					invalidOrder(t, s, a.ref)
				}
			}
			start := f.now
			f.now = start.Add(app.OrderWindow - time.Second)
			if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
				t.Fatalf("new-order inside the window answered %d %q", status, kind)
			}
			f.now = start.Add(app.OrderWindow + time.Second)
			for i := range l.Orders {
				if status, _, kind := f.requestOrder(a); status != 201 {
					t.Fatalf("new-order %d after the window passed answered %d %q", i+1, status, kind)
				}
			}
			if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
				t.Fatalf("new-order past the next window's limit answered %d %q", status, kind)
			}
		})
	}
}

func TestNewOrderRecordsItsCreationOnTheCAClock(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Add(72 * time.Hour).Truncate(time.Microsecond)
	a := f.enroll(time.Hour)
	status, location, kind := f.requestOrder(a)
	if status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	var created time.Time
	if e := f.db.QueryRow(context.Background(), "SELECT created_at FROM pki_orders WHERE id=$1", location[strings.LastIndex(location, "/")+1:]).Scan(&created); e != nil {
		t.Fatal(e)
	}
	if !created.Equal(f.now) {
		t.Fatalf("order created_at %s, want the CA clock reading %s", created.UTC(), f.now)
	}
}

func TestIdenticalNewOrdersCreateDistinctOrders(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(time.Hour)
	l := limits(func(l *app.Limits) { l.Orders = 2 })
	f.serve(f.orders(nil, nil, l), nil)
	_, first, _ := f.requestOrder(a)
	_, second, _ := f.requestOrder(a)
	if first == "" || second == "" || first == second {
		t.Fatalf("identical new-orders returned %q and %q", first, second)
	}
	if n := f.storedOrders(a); n != 2 {
		t.Fatalf("%d orders stored, want 2", n)
	}
	if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
		t.Fatalf("third identical new-order answered %d %q", status, kind)
	}
}

func TestConcurrentNewOrdersFillOnlyTheLastSlot(t *testing.T) {
	for _, slot := range []string{"window", "pending"} {
		t.Run(slot, func(t *testing.T) {
			f := newFixture(t)
			a := f.enroll(time.Hour)
			l := limits(func(l *app.Limits) { l.Orders, l.Pending = 3, 10 })
			if slot == "pending" {
				l.Orders, l.Pending = 10, 3
			}
			f.serve(f.pausedOrders(nil, nil, l), nil)
			for range 2 {
				if status, _, kind := f.requestOrder(a); status != 201 {
					t.Fatalf("new-order answered %d %q", status, kind)
				}
			}
			requests := make([][]byte, 8)
			for i := range requests {
				requests[i] = f.signedOrder(a)
			}
			var created, refused atomic.Int32
			var wg sync.WaitGroup
			for _, raw := range requests {
				wg.Go(func() {
					switch status, _, _ := f.postOrder(raw); status {
					case 201:
						created.Add(1)
					case 429:
						refused.Add(1)
					}
				})
			}
			wg.Wait()
			if created.Load() != 1 || refused.Load() != 7 || f.storedOrders(a) != 3 {
				t.Fatalf("concurrent new-orders for the last slot: %d created, %d refused, %d stored", created.Load(), refused.Load(), f.storedOrders(a))
			}
		})
	}
}

func TestOrderWindowHoldsAcrossRestartsAndInstances(t *testing.T) {
	f := newFixture(t)
	l := limits(func(l *app.Limits) { l.Orders = 3 })
	a := f.enroll(time.Hour)
	f.serve(f.orders(nil, nil, l), nil)
	for range l.Orders {
		if status, _, kind := f.requestOrder(a); status != 201 {
			t.Fatalf("new-order answered %d %q", status, kind)
		}
	}
	f.serve(f.orders(nil, nil, l), nil)
	if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
		t.Fatalf("restarted service answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != l.Orders {
		t.Fatalf("%d orders stored after the restarted service refused, want %d", n, l.Orders)
	}

	b := f.enroll(time.Hour)
	one, two := f.orders(nil, nil, l), f.orders(nil, nil, l)
	accepted := 0
	for i := range 2 * l.Orders {
		s := one
		if i%2 == 1 {
			s = two
		}
		_, e := s.NewOrder(context.Background(), b.ref, []string{"host.example"})
		switch {
		case e == nil:
			accepted++
		case !errors.Is(e, app.ErrRateLimited):
			t.Fatal(e)
		}
	}
	if n := f.storedOrders(b); accepted != l.Orders || n != l.Orders {
		t.Fatalf("two services accepted %d orders and stored %d, want %d", accepted, n, l.Orders)
	}

	c := f.enroll(time.Hour)
	for range l.Orders - 1 {
		if _, e := one.NewOrder(context.Background(), c.ref, []string{"host.example"}); e != nil {
			t.Fatal(e)
		}
	}
	pausedOne, pausedTwo := f.pausedOrders(nil, nil, l), f.pausedOrders(nil, nil, l)
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := range 8 {
		s := pausedOne
		if i%2 == 1 {
			s = pausedTwo
		}
		wg.Go(func() { _, e := s.NewOrder(context.Background(), c.ref, []string{"host.example"}); results <- e })
	}
	wg.Wait()
	close(results)
	created := 0
	for e := range results {
		switch {
		case e == nil:
			created++
		case !errors.Is(e, app.ErrRateLimited):
			t.Fatal(e)
		}
	}
	if created != 1 || f.storedOrders(c) != l.Orders {
		t.Fatalf("concurrent new-orders across two services for the last slot: %d created, %d stored", created, f.storedOrders(c))
	}
}

// windowChild is what TestOrderWindowHoldsAcrossProcesses hands its child.
type windowChild struct {
	Database, Schema string
	Ref              app.AccountRef
	Now              time.Time
	Orders           int
}

func TestOrderWindowHoldsAcrossProcesses(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(time.Hour)
	l := limits(func(l *app.Limits) { l.Orders = 3 })
	command, e := json.Marshal(windowChild{Database: f.db.Config().ConnString(), Schema: f.db.Config().ConnConfig.RuntimeParams["search_path"], Ref: a.ref, Now: f.now, Orders: l.Orders})
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "child.json")
	if e = os.WriteFile(path, command, 0600); e != nil {
		t.Fatal(e)
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run", "^TestOrderWindowChildProcess$", "-test.count", "1")
	cmd.Env = append(os.Environ(), "GATEBEAM_ACME_WINDOW_CHILD="+path)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("child process: %v\n%s", e, out)
	}
	if n := f.storedOrders(a); n != l.Orders {
		t.Fatalf("child process stored %d orders, want %d", n, l.Orders)
	}
	if _, e = f.orders(nil, nil, l).NewOrder(context.Background(), a.ref, []string{"host.example"}); !errors.Is(e, app.ErrRateLimited) {
		t.Fatal("new-order after another process filled the window:", e)
	}
}

// TestOrderWindowChildProcess is the child of TestOrderWindowHoldsAcrossProcesses:
// it creates the window's orders for one account in its own process.
func TestOrderWindowChildProcess(t *testing.T) {
	path := os.Getenv("GATEBEAM_ACME_WINDOW_CHILD")
	if path == "" {
		t.Skip("runs only as the child process of TestOrderWindowHoldsAcrossProcesses")
	}
	body, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var command windowChild
	if e = json.Unmarshal(body, &command); e != nil {
		t.Fatal(e)
	}
	cfg, e := pgxpool.ParseConfig(command.Database)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = command.Schema
	pool, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	s := app.NewOrdersWithLimits(postgres.NewRunner(pool), repo.New(), pkicrypto.Random{}, nil, nil, func() time.Time { return command.Now }, limits(func(l *app.Limits) { l.Orders = command.Orders }))
	for range command.Orders {
		if _, e = s.NewOrder(t.Context(), command.Ref, []string{"host.example"}); e != nil {
			t.Fatal(e)
		}
	}
}

func TestOnePrincipalAtItsLimitsLeavesAnotherUnaffected(t *testing.T) {
	for _, limit := range []string{"window", "pending", "certificates"} {
		t.Run(limit, func(t *testing.T) {
			f := newFixture(t)
			issuer := f.registerIssuer()
			a, b := f.enroll(time.Hour), f.enroll(time.Hour)
			l := limits(func(l *app.Limits) { l.Orders, l.Pending, l.Certificates = 10, 10, 10 })
			switch limit {
			case "window":
				l.Orders = 2
			case "pending":
				l.Pending = 2
			case "certificates":
				l.Certificates = 1
			}
			s := f.orders(proved, pkicrypto.OrderSigner{Issuer: issuer}, l)
			f.serve(s, &issuer)
			if limit == "certificates" {
				issue(t, s, a.ref)
				if status, kind := f.postFinalize(a, readyOrder(t, s, a.ref)); status != 429 || kind != rateLimited {
					t.Fatalf("finalize past the certificate limit answered %d %q", status, kind)
				}
			} else {
				for range 2 {
					if status, _, kind := f.requestOrder(a); status != 201 {
						t.Fatalf("new-order answered %d %q", status, kind)
					}
				}
				if status, _, kind := f.requestOrder(a); status != 429 || kind != rateLimited {
					t.Fatalf("new-order past the %s limit answered %d %q", limit, status, kind)
				}
			}
			if status, _, kind := f.requestOrder(b); status != 201 {
				t.Fatalf("another principal's new-order answered %d %q", status, kind)
			}
			if status, kind := f.postFinalize(b, readyOrder(t, s, b.ref)); status != 200 {
				t.Fatalf("another principal's finalize answered %d %q", status, kind)
			}
		})
	}
}

func TestDefaultLimitsIssueTheLiveCertificateLimitThenAnswerRateLimited(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(time.Hour)
	tx := postgres.NewRunner(f.db)
	s := app.NewOrders(tx, repo.New(), pkicrypto.Random{}, proved, pkicrypto.OrderSigner{Issuer: issuer}, func() time.Time { return f.now })
	f.serve(s, &issuer)
	var issued []domain.IssuedCertificate
	for range app.LiveCertificateLimit {
		issued = append(issued, issue(t, s, a.ref))
	}
	waiting := readyOrder(t, s, a.ref)
	if status, kind := f.postFinalize(a, waiting); status != 429 || kind != rateLimited {
		t.Fatalf("finalize past the default certificate limit answered %d %q", status, kind)
	}
	unchanged := func(when string) {
		t.Helper()
		var status string
		var revision int64
		if e := f.db.QueryRow(context.Background(), "SELECT status,revision FROM pki_orders WHERE id=$1", waiting.ID).Scan(&status, &revision); e != nil || status != "ready" || revision != waiting.Revision {
			t.Fatalf("%s: refused order is %s at revision %d, want ready at %d (%v)", when, status, revision, waiting.Revision, e)
		}
		certificates := f.count("SELECT count(*) FROM pki_certificates")
		serials := f.count("SELECT count(*) FROM pki_serial_reservations")
		if certificates != app.LiveCertificateLimit || serials != app.LiveCertificateLimit {
			t.Fatalf("%s: %d certificates and %d serial reservations stored, want %d each", when, certificates, serials, app.LiveCertificateLimit)
		}
	}
	unchanged("at the limit")
	if status := f.revokeCert(a, issued[0]); status != 200 {
		t.Fatal("revoke-cert at the certificate limit answered", status)
	}
	operator := statusapp.NewManagement(security{tx}, repo.New(), audit.New(), pkicrypto.Random{}, func() time.Time { return f.now })
	for _, c := range issued[1:] {
		if e := operator.Revoke(context.Background(), management.ActorRef{UserID: "admin"}, string(c.IssuerID), string(c.Serial), 1); e != nil {
			t.Fatal("operator revocation at the certificate limit:", e)
		}
	}
	if _, e := s.Finalize(context.Background(), a.ref, waiting.ID, csrFor(t, "host.example")); !errors.Is(e, app.ErrRateLimited) {
		t.Fatal("finalize after every certificate was revoked:", e)
	}
	restarted := app.NewOrders(postgres.NewRunner(f.db), repo.New(), pkicrypto.Random{}, proved, pkicrypto.OrderSigner{Issuer: issuer}, func() time.Time { return f.now })
	if _, e := restarted.Finalize(context.Background(), a.ref, waiting.ID, csrFor(t, "host.example")); !errors.Is(e, app.ErrRateLimited) {
		t.Fatal("finalize through a restarted service:", e)
	}
	unchanged("after revocation and restart")
}

func TestCertificateCountsUntilOneSecondAfterNotAfterPlusGrace(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(48 * time.Hour)
	s := f.orders(proved, pkicrypto.OrderSigner{Issuer: issuer}, limits(func(l *app.Limits) { l.Certificates = 1 }))
	c := issue(t, s, a.ref)
	boundary := c.NotAfter.Add(domain.CertificateGrace)
	f.now = boundary.Add(999 * time.Millisecond)
	if _, e := s.Finalize(context.Background(), a.ref, readyOrder(t, s, a.ref).ID, csrFor(t, "host.example")); !errors.Is(e, app.ErrRateLimited) {
		t.Fatal("finalize within the second of notAfter plus grace:", e)
	}
	f.now = boundary.Add(time.Second)
	if _, e := s.Finalize(context.Background(), a.ref, readyOrder(t, s, a.ref).ID, csrFor(t, "host.example")); e != nil {
		t.Fatal("finalize one second after notAfter plus grace:", e)
	}
}

func TestFinalizesPastTheRemainingCertificateSlotsAreRefused(t *testing.T) {
	for _, mode := range []string{"sequential", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			issuer := f.registerIssuer()
			a := f.enroll(time.Hour)
			l := limits(func(l *app.Limits) { l.Certificates = 3 })
			signer := pkicrypto.OrderSigner{Issuer: issuer}
			setup := f.orders(proved, signer, l)
			for range l.Certificates - 1 {
				issue(t, setup, a.ref)
			}
			ready := make([]domain.Order, 4)
			for i := range ready {
				ready[i] = readyOrder(t, setup, a.ref)
			}
			one, two := f.pausedOrders(proved, signer, l), f.pausedOrders(proved, signer, l)
			results := make([]error, len(ready))
			finalize := func(i int) {
				s := one
				if i%2 == 1 {
					s = two
				}
				_, results[i] = s.Finalize(context.Background(), a.ref, ready[i].ID, csrFor(t, "host.example"))
			}
			if mode == "sequential" {
				for i := range ready {
					finalize(i)
				}
			} else {
				var wg sync.WaitGroup
				for i := range ready {
					wg.Go(func() { finalize(i) })
				}
				wg.Wait()
			}
			issued := 0
			for i, e := range results {
				switch {
				case e == nil:
					issued++
				case errors.Is(e, app.ErrRateLimited):
					var status string
					if e := f.db.QueryRow(context.Background(), "SELECT status FROM pki_orders WHERE id=$1", ready[i].ID).Scan(&status); e != nil || status != "ready" {
						t.Fatalf("refused order is %s (%v), want ready", status, e)
					}
				default:
					t.Fatal(e)
				}
			}
			certificates := f.count("SELECT count(*) FROM pki_certificates")
			serials := f.count("SELECT count(*) FROM pki_serial_reservations")
			if issued != 1 || certificates != l.Certificates || serials != l.Certificates {
				t.Fatalf("%d finalizes issued, %d certificates and %d serial reservations stored; want 1, %d and %d", issued, certificates, serials, l.Certificates, l.Certificates)
			}
		})
	}
}

func TestFinalizeReadsTheCAClockOnce(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(time.Hour)
	o := readyOrder(t, f.orders(proved, nil, limits(func(*app.Limits) {})), a.ref)
	var readings atomic.Int32
	s := app.NewOrders(postgres.NewRunner(f.db), repo.New(), pkicrypto.Random{}, nil, pkicrypto.OrderSigner{Issuer: issuer}, func() time.Time { readings.Add(1); return f.now })
	if _, e := s.Finalize(context.Background(), a.ref, o.ID, csrFor(t, "host.example")); e != nil {
		t.Fatal(e)
	}
	if n := readings.Load(); n != 1 {
		t.Fatalf("one finalize read the CA clock %d times", n)
	}
}
