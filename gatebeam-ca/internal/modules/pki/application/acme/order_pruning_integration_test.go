//go:build integration

package acme_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	app "gatebeam-ca/internal/modules/pki/application/acme"
	statusapp "gatebeam-ca/internal/modules/pki/application/status"
	"gatebeam-ca/internal/modules/pki/domain"
	pkicrypto "gatebeam-ca/internal/modules/pki/infrastructure/crypto"
	repo "gatebeam-ca/internal/modules/pki/infrastructure/postgres"
	"gatebeam-ca/internal/platform/postgres"
	"gatebeam-ca/internal/platform/transaction"
	"golang.org/x/crypto/ocsp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pastRetention is a grant lifetime that outlasts the dead-order retention.
const pastRetention = 2 * app.DeadOrderRetention

var defaults = limits(func(*app.Limits) {})

// unissuedBefore counts a's orders that issued no certificate and were created
// before the given time.
func (f *fixture) unissuedBefore(a principalAccount, before time.Time) int {
	f.t.Helper()
	return f.count("SELECT count(*) FROM pki_orders WHERE account_id=$1 AND status<>'valid' AND created_at<$2", a.ref.ID, before)
}

// orderStored reports whether the order with the given ID is stored.
func (f *fixture) orderStored(id string) bool {
	f.t.Helper()
	return f.count("SELECT count(*) FROM pki_orders WHERE id=$1", id) == 1
}

// pendingOrders creates n pending orders for a through s.
func pendingOrders(t *testing.T, s *app.OrderService, a principalAccount, n int) []domain.Order {
	t.Helper()
	out := make([]domain.Order, n)
	for i := range out {
		o, e := s.NewOrder(context.Background(), a.ref, []string{"host.example"})
		if e != nil {
			t.Fatal(e)
		}
		out[i] = o
	}
	return out
}

func TestNewOrderDeletesOneBatchOfDeadOrdersOlderThanSevenDays(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(pastRetention)
	failing := f.orders(unproved, nil, defaults)
	passing := f.orders(proved, pkicrypto.OrderSigner{Issuer: issuer}, defaults)
	start := f.now
	issued := issue(t, passing, a.ref)
	const expired, invalid = 2 * app.DeadOrderBatch, 3
	pendingOrders(t, failing, a, expired)
	for range invalid {
		invalidOrder(t, failing, a.ref)
	}
	f.now = start.Add(app.DeadOrderRetention - time.Hour)
	recent := len(pendingOrders(t, failing, a, 2))
	invalidOrder(t, failing, a.ref)
	recent++

	f.now = start.Add(app.DeadOrderRetention + 2*time.Hour)
	old := start.Add(time.Second)
	for i := 1; i <= 3; i++ {
		if status, _, kind := f.requestOrder(a); status != 201 {
			t.Fatalf("new-order %d answered %d %q", i, status, kind)
		}
		if left, want := f.unissuedBefore(a, old), max(0, expired+invalid-i*app.DeadOrderBatch); left != want {
			t.Fatalf("after %d new-orders %d dead orders older than seven days are stored, want %d", i, left, want)
		}
	}
	if n, want := f.storedOrders(a), 1+recent+3; n != want {
		t.Fatalf("%d orders stored, want the issued order, %d recent dead orders and 3 new ones", n, recent)
	}
	if c, e := passing.Certificate(context.Background(), a.ref, issued.OrderID); e != nil || !slices.Equal(c.DER, issued.DER) {
		t.Fatal("issued order lost its certificate:", e)
	}
}

func TestNewOrderDeletesQuarantinedOrdersOlderThanSevenDays(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(pastRetention)
	start := f.now
	pendingOrders(t, f.orders(nil, nil, defaults), a, 3)
	if e := postgres.NewRunner(f.db).Within(context.Background(), repo.New().QuarantineRecovery); e != nil {
		t.Fatal(e)
	}
	if n := f.count("SELECT count(*) FROM pki_orders WHERE account_id=$1 AND status='invalid'", a.ref.ID); n != 3 {
		t.Fatalf("quarantine left %d of 3 orders invalid", n)
	}
	f.now = start.Add(app.DeadOrderRetention - time.Hour)
	b := f.enroll(pastRetention)
	if status, _, kind := f.requestOrder(b); status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != 3 {
		t.Fatalf("%d of 3 quarantined orders stored before seven days passed", n)
	}
	f.now = start.Add(app.DeadOrderRetention + time.Hour)
	if status, _, kind := f.requestOrder(b); status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	if n := f.storedOrders(a); n != 0 {
		t.Fatalf("%d quarantined orders older than seven days stored after a new-order", n)
	}
}

func TestNewOrderKeepsUnexpiredOrdersOlderThanSevenDays(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(pastRetention)
	created := f.now
	f.now = created.Add(app.DeadOrderRetention + 2*time.Hour)
	// insert stores an order of a's account with the given status, created at
	// created and expiring an hour after the CA clock, as the database owner.
	insert := func(id, status string) {
		t.Helper()
		if _, e := f.db.Exec(context.Background(), `INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision,created_at)
			VALUES($1,$2,'server','{host.example}','serverAuth',$3,$4,'[]',1,$5)`, id, a.ref.ID, status, f.now.Add(time.Hour), created); e != nil {
			t.Fatal(e)
		}
	}
	insert("kept-pending", "pending")
	insert("kept-ready", "ready")
	insert("deleted-invalid", "invalid")
	if status, _, kind := f.requestOrder(a); status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	if f.orderStored("deleted-invalid") {
		t.Fatal("new-order kept a dead order older than seven days")
	}
	for _, id := range []string{"kept-pending", "kept-ready"} {
		if !f.orderStored(id) {
			t.Fatalf("new-order deleted the unexpired order %s", id)
		}
	}
}

func TestNewOrderSkipsDeletionWhileAnotherDeletionHoldsTheLock(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(pastRetention)
	start := f.now
	pendingOrders(t, f.orders(nil, nil, defaults), a, 3)
	f.now = start.Add(app.DeadOrderRetention + 2*time.Hour)
	now := f.now
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	stop := func() { once.Do(func() { close(release) }) }
	defer stop()
	go func() {
		done <- postgres.NewRunner(f.db).Within(context.Background(), func(sc transaction.Scope) error {
			// Its cutoff precedes every order, so this transaction deletes nothing.
			if e := repo.New().PruneDeadOrders(sc, start.Add(-time.Hour), now, app.DeadOrderBatch); e != nil {
				return e
			}
			close(held)
			<-release
			return nil
		})
	}()
	select {
	case <-held:
	case e := <-done:
		t.Fatal(e)
	}
	status, _, kind := f.requestOrder(a)
	stored := f.storedOrders(a)
	stop()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if status != 201 || stored != 4 {
		t.Fatalf("new-order during another deletion answered %d %q with %d orders stored, want 201 with 4", status, kind, stored)
	}
	if status, _, kind := f.requestOrder(a); status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	if n := f.unissuedBefore(a, start.Add(time.Second)); n != 0 {
		t.Fatalf("%d dead orders older than seven days stored after the other transaction released the lock", n)
	}
}

func TestConcurrentNewOrdersSucceedWithDeadOrdersToDelete(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(pastRetention)
	start := f.now
	pendingOrders(t, f.orders(nil, nil, defaults), a, 2*app.DeadOrderBatch+3)
	f.now = start.Add(app.DeadOrderRetention + 2*time.Hour)
	principals := []principalAccount{f.enroll(pastRetention), f.enroll(pastRetention), f.enroll(pastRetention), f.enroll(pastRetention)}
	services := []*app.OrderService{f.orders(nil, nil, defaults), f.orders(nil, nil, defaults)}
	errs := make(chan error, 4*len(principals))
	var wg sync.WaitGroup
	for i, p := range principals {
		wg.Go(func() {
			for range 4 {
				_, e := services[i%2].NewOrder(context.Background(), p.ref, []string{"host.example"})
				errs <- e
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("concurrent new-order:", e)
		}
	}
	for _, p := range principals {
		if n := f.storedOrders(p); n != 4 {
			t.Fatalf("a principal stored %d of its 4 orders", n)
		}
	}
	pendingOrders(t, services[0], principals[0], 3)
	if n := f.unissuedBefore(a, start.Add(time.Second)); n != 0 {
		t.Fatalf("%d dead orders older than seven days stored after the concurrent new-orders and 3 more", n)
	}
}

// answer is the status and problem type of an ACME response.
type answer struct {
	status int
	kind   string
}

// orderURLs posts, as a's account, to the order, authorization, challenge,
// finalize and certificate URLs of order id and challenge cid, and returns each
// answer by URL name.
func (f *fixture) orderURLs(a principalAccount, id, cid string) map[string]answer {
	f.t.Helper()
	csr, _ := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(csrFor(f.t, "host.example"))})
	out := map[string]answer{}
	for name, request := range map[string]struct {
		path    string
		payload []byte
	}{
		"order":         {"/acme/server/order/" + id, nil},
		"authorization": {"/acme/server/authorization/" + id + "/" + cid, nil},
		"challenge":     {"/acme/server/challenge/" + id + "/" + cid, []byte("{}")},
		"finalize":      {"/acme/server/finalize/" + id, csr},
		"certificate":   {"/acme/server/certificate/" + id, nil},
	} {
		status, kind := f.postAs(a, request.path, request.payload)
		out[name] = answer{status, kind}
	}
	return out
}

// listedOrders returns the order URLs of a's orders list.
func (f *fixture) listedOrders(a principalAccount) []string {
	f.t.Helper()
	path := "/acme/server/account/" + a.ref.ID + "/orders"
	status, _, body := f.post(path, signed(f.t, a.key, "ES256", f.server.URL+path, f.nonce(), a.kid, nil))
	var list struct{ Orders []string }
	if status != 200 || json.Unmarshal(body, &list) != nil {
		f.t.Fatalf("orders list answered %d %s", status, body)
	}
	return list.Orders
}

func TestDeletedOrderAnswersLikeAnUnknownOrder(t *testing.T) {
	f := newFixture(t)
	a := f.enroll(pastRetention)
	start := f.now
	o := pendingOrders(t, f.orders(nil, nil, defaults), a, 1)[0]
	url := f.server.URL + "/acme/server/order/" + o.ID
	if !slices.Contains(f.listedOrders(a), url) {
		t.Fatal("orders list omits a stored order")
	}
	f.now = start.Add(app.DeadOrderRetention + 2*time.Hour)
	unknown := f.orderURLs(a, strings.Repeat("u", 43), strings.Repeat("v", 43))
	if status, _, kind := f.requestOrder(a); status != 201 {
		t.Fatalf("new-order answered %d %q", status, kind)
	}
	if f.orderStored(o.ID) {
		t.Fatal("new-order kept a dead order older than seven days")
	}
	deleted := f.orderURLs(a, o.ID, o.Challenges[0].ID)
	for name, want := range unknown {
		if deleted[name] != want {
			t.Fatalf("%s URL of a deleted order answered %v, an unknown order %v", name, deleted[name], want)
		}
	}
	if slices.Contains(f.listedOrders(a), url) {
		t.Fatal("orders list includes a deleted order")
	}
}

// certID is the OCSP certificate ID of c.
func certID(t *testing.T, c domain.IssuedCertificate, issuer pkicrypto.Issuer) statusapp.CertID {
	t.Helper()
	leaf, e := x509.ParseCertificate(c.DER)
	if e != nil {
		t.Fatal(e)
	}
	der, e := ocsp.CreateRequest(leaf, issuer.Certificate, nil)
	if e != nil {
		t.Fatal(e)
	}
	r, e := ocsp.ParseRequest(der)
	if e != nil {
		t.Fatal(e)
	}
	return statusapp.CertID{Hash: r.HashAlgorithm.String(), NameHash: r.IssuerNameHash, KeyHash: r.IssuerKeyHash, Serial: c.Serial}
}

// revocations returns the entries of issuer's CRL.
func revocations(t *testing.T, s *statusapp.Service, issuer pkicrypto.Issuer) []x509.RevocationListEntry {
	t.Helper()
	der, e := s.CRL(context.Background(), issuer.Metadata().ID)
	if e != nil {
		t.Fatal(e)
	}
	crl, e := x509.ParseRevocationList(der)
	if e != nil {
		t.Fatal(e)
	}
	return crl.RevokedCertificateEntries
}

func TestDeletingDeadOrdersKeepsIssuedRecordsAndTheirStatus(t *testing.T) {
	f := newFixture(t)
	issuer := f.registerIssuer()
	a := f.enroll(pastRetention)
	s := f.orders(proved, pkicrypto.OrderSigner{Issuer: issuer}, defaults)
	f.serve(s, &issuer)
	start := f.now
	good, revoked := issue(t, s, a.ref), issue(t, s, a.ref)
	if status := f.revokeCert(a, revoked); status != 200 {
		t.Fatal("revoke-cert answered", status)
	}
	dead := pendingOrders(t, s, a, 1)[0]
	f.now = start.Add(app.DeadOrderRetention + 2*time.Hour)
	if !f.now.After(revoked.NotAfter) {
		t.Fatal("the certificates have not expired")
	}
	status := statusapp.New(postgres.NewRunner(f.db), repo.New(), pkicrypto.NewStatusSigner(issuer), func() time.Time { return f.now })
	listed := revocations(t, status, issuer)
	if code, _, kind := f.requestOrder(a); code != 201 {
		t.Fatalf("new-order answered %d %q", code, kind)
	}
	if f.orderStored(dead.ID) {
		t.Fatal("new-order kept a dead order older than seven days")
	}
	for _, c := range []domain.IssuedCertificate{good, revoked} {
		o, e := s.Order(context.Background(), a.ref, c.OrderID)
		if e != nil || o.Status != "valid" {
			t.Fatal("issued order changed:", o.Status, e)
		}
		if kept, e := s.Certificate(context.Background(), a.ref, c.OrderID); e != nil || !slices.Equal(kept.DER, c.DER) {
			t.Fatal("certificate record changed:", e)
		}
		if n := f.count("SELECT count(*) FROM pki_serial_reservations WHERE issuer_id=$1 AND serial=$2", string(c.IssuerID), string(c.Serial)); n != 1 {
			t.Fatal("serial reservation changed")
		}
	}
	if n := f.count("SELECT count(*) FROM pki_revocations WHERE issuer_id=$1 AND serial=$2", string(revoked.IssuerID), string(revoked.Serial)); n != 1 {
		t.Fatal("revocation changed")
	}
	for _, c := range []struct {
		cert domain.IssuedCertificate
		want int
	}{{good, ocsp.Good}, {revoked, ocsp.Revoked}} {
		der, e := status.OCSP(context.Background(), certID(t, c.cert, issuer))
		if e != nil {
			t.Fatal(e)
		}
		r, e := ocsp.ParseResponse(der, issuer.Certificate)
		if e != nil || r.Status != c.want {
			t.Fatalf("OCSP status %d (%v), want %d", r.Status, e, c.want)
		}
	}
	after := revocations(t, status, issuer)
	same := slices.EqualFunc(listed, after, func(x, y x509.RevocationListEntry) bool {
		return x.SerialNumber.Cmp(y.SerialNumber) == 0 && x.RevocationTime.Equal(y.RevocationTime) && x.ReasonCode == y.ReasonCode
	})
	if !same {
		t.Fatalf("CRL after deleting dead orders lists %d revocations, the same CA-clock reading without deletion %d", len(after), len(listed))
	}
}
