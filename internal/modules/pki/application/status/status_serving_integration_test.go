//go:build integration

package status_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	management "gatebeam/internal/modules/pki/application"
	app "gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	repo "gatebeam/internal/modules/pki/infrastructure/postgres"
	"gatebeam/internal/modules/pki/infrastructure/postgres/dbgen"
	crltransport "gatebeam/internal/modules/pki/transport/crl"
	"gatebeam/internal/platform/audit"
	"gatebeam/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
)

// fetchCRL returns the CRL that service serves for the fixture's issuer, after
// checking that it parses and is signed by the issuer.
func (f *fixture) fetchCRL(t *testing.T, service *app.Service) ([]byte, *x509.RevocationList) {
	t.Helper()
	der, e := service.CRL(context.Background(), f.issuer.Metadata().ID)
	if e != nil {
		t.Fatal(e)
	}
	crl, e := x509.ParseRevocationList(der)
	if e != nil || crl.CheckSignatureFrom(f.issuer.Certificate) != nil || crl.Number == nil {
		t.Fatal("CRL invalid", e)
	}
	return der, crl
}

// crlVersionRow returns the issuer's CRL counter and the row version (xmin)
// of its pki_crl_versions row.
func (f *fixture) crlVersionRow(t *testing.T) (int64, string) {
	t.Helper()
	var number int64
	var version string
	if e := f.db.QueryRow(context.Background(), `SELECT number,xmin::text FROM pki_crl_versions WHERE issuer_id=$1`, string(f.issuer.Metadata().ID)).Scan(&number, &version); e != nil {
		t.Fatal(e)
	}
	return number, version
}

// storedCRLInstance returns a status service with a signer of its own on a
// new pool to the fixture's database, as another CA instance has.
func (f *fixture) storedCRLInstance(t *testing.T) *app.Service {
	t.Helper()
	pool, e := pgxpool.NewWithConfig(context.Background(), f.db.Config().Copy())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(pool.Close)
	return app.New(postgres.NewRunner(pool), repo.New(), pkicrypto.NewStatusSigner(f.issuer), nil)
}

// storedCRLClock is a clock that a test sets.
type storedCRLClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *storedCRLClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *storedCRLClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// storedCRLSigner passes calls to the fixture's signer, except that SignCRL
// fails while failing is set.
type storedCRLSigner struct {
	app.Signer
	failing atomic.Bool
}

func (s *storedCRLSigner) SignCRL(issuer domain.IssuerID, number int64, rows []domain.Revocation, now time.Time) ([]byte, error) {
	if s.failing.Load() {
		return nil, errors.New("signing unavailable")
	}
	return s.Signer.SignCRL(issuer, number, rows, now)
}

// lists reports whether crl lists serial.
func lists(crl *x509.RevocationList, serial *big.Int) bool {
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

func ocspStatus(t *testing.T, f *fixture, service *app.Service) int {
	t.Helper()
	b, e := service.OCSP(context.Background(), f.id(t))
	if e != nil {
		t.Fatal(e)
	}
	r, e := ocsp.ParseResponse(b, f.issuer.Certificate)
	if e != nil {
		t.Fatal(e)
	}
	return r.Status
}

func TestCRLServedAgainWithoutWritingItsVersionRow(t *testing.T) {
	f := newFixture(t)
	first, _ := f.fetchCRL(t, f.service)
	number, version := f.crlVersionRow(t)
	for range 5 {
		again, _ := f.fetchCRL(t, f.service)
		if !bytes.Equal(again, first) {
			t.Fatal("a repeated CRL call with no revocation in between returned different CRL bytes")
		}
	}
	if n, v := f.crlVersionRow(t); n != number || v != version {
		t.Fatalf("repeated CRL calls changed the issuer's CRL version row: number %d -> %d, row version %s -> %s", number, n, version, v)
	}
}

func TestCRLServedWhileItsVersionRowIsLocked(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first, _ := f.fetchCRL(t, f.service)
	lock, e := f.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Rollback(ctx)
	if _, e = lock.Exec(ctx, `SELECT 1 FROM pki_crl_versions WHERE issuer_id=$1 FOR UPDATE`, string(f.issuer.Metadata().ID)); e != nil {
		t.Fatal(e)
	}
	served, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	der, e := f.service.CRL(served, f.issuer.Metadata().ID)
	if e != nil {
		t.Fatal("CRL not served within 2s while another connection held its pki_crl_versions row FOR UPDATE:", e)
	}
	if !bytes.Equal(der, first) {
		t.Fatal("the CRL served while the row was held differs from the stored CRL")
	}
}

func TestCRLSignedAgainOnceHalfItsValidityHasPassed(t *testing.T) {
	f := newFixture(t)
	clock := &storedCRLClock{now: time.Now()}
	service := app.New(postgres.NewRunner(f.db), repo.New(), f.signer, clock.Now)
	first, crl := f.fetchCRL(t, service)
	half := crl.ThisUpdate.Add(crl.NextUpdate.Sub(crl.ThisUpdate) / 2)
	clock.Set(half.Add(-time.Second))
	if again, _ := f.fetchCRL(t, service); !bytes.Equal(again, first) {
		t.Fatal("CRL signed again before half its validity had passed")
	}
	clock.Set(half)
	next, signed := f.fetchCRL(t, service)
	if bytes.Equal(next, first) || signed.Number.Cmp(crl.Number) <= 0 || !signed.ThisUpdate.After(crl.ThisUpdate) {
		t.Fatal("CRL not signed again with a higher number once half its validity had passed", crl.Number, signed.Number)
	}
	if again, _ := f.fetchCRL(t, f.storedCRLInstance(t)); !bytes.Equal(again, next) {
		t.Fatal("another instance does not serve the CRL signed again")
	}
}

// TestCRLNumberedAboveTheIssuerCounter starts from a counter row with no
// stored CRL, as the upgrade to schema 32 leaves it, and then moves the
// counter past the stored CRL's number.
func TestCRLNumberedAboveTheIssuerCounter(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id := string(f.issuer.Metadata().ID)
	if _, e := f.db.Exec(ctx, `INSERT INTO pki_crl_versions(issuer_id,number) VALUES($1,7)`, id); e != nil {
		t.Fatal(e)
	}
	first, crl := f.fetchCRL(t, f.service)
	var stored []byte
	if e := f.db.QueryRow(ctx, `SELECT crl FROM pki_crl_versions WHERE issuer_id=$1`, id).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if crl.Number.Int64() != 8 || !bytes.Equal(stored, first) {
		t.Fatalf("first CRL over a counter of 7: number %d, stored %v; want number 8, stored", crl.Number, bytes.Equal(stored, first))
	}
	if _, e := f.db.Exec(ctx, `UPDATE pki_crl_versions SET number=number+1 WHERE issuer_id=$1`, id); e != nil {
		t.Fatal(e)
	}
	if next, signed := f.fetchCRL(t, f.service); bytes.Equal(next, first) || signed.Number.Int64() <= 9 {
		t.Fatalf("CRL served after the counter moved to 9 has number %d; want a CRL signed again with a number above 9", signed.Number)
	}
}

// storedCRLBarrier holds each SignCRL call until release is closed, and
// counts the calls that have started.
type storedCRLBarrier struct {
	app.Signer
	started *atomic.Int32
	arrived chan<- struct{}
	release <-chan struct{}
}

func (s storedCRLBarrier) SignCRL(issuer domain.IssuerID, number int64, rows []domain.Revocation, now time.Time) ([]byte, error) {
	s.started.Add(1)
	s.arrived <- struct{}{}
	<-s.release
	return s.Signer.SignCRL(issuer, number, rows, now)
}

func TestCRLStoredOnceWhenTwoInstancesSignForTheSameRevocation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.fetchCRL(t, f.service)
	counter, _ := f.crlVersionRow(t)
	var started atomic.Int32
	arrived, release := make(chan struct{}, 8), make(chan struct{})
	instances := make([]*app.Service, 2)
	for i := range instances {
		pool, e := pgxpool.NewWithConfig(ctx, f.db.Config().Copy())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(pool.Close)
		signer := storedCRLBarrier{Signer: pkicrypto.NewStatusSigner(f.issuer), started: &started, arrived: arrived, release: release}
		instances[i] = app.New(postgres.NewRunner(pool), repo.New(), signer, nil)
	}
	if e := f.admin.Revoke(ctx, management.ActorRef{UserID: "admin"}, string(f.issuer.Metadata().ID), f.serial(), 1); e != nil {
		t.Fatal(e)
	}
	served := make([][]byte, len(instances))
	failures := make([]error, len(instances))
	var wg sync.WaitGroup
	for i, instance := range instances {
		wg.Go(func() { served[i], failures[i] = instance.CRL(ctx, f.issuer.Metadata().ID) })
	}
	// Let both calls start signing before either goes on.
	timeout := time.After(2 * time.Second)
	for range instances {
		select {
		case <-arrived:
		case <-timeout:
		}
	}
	close(release)
	wg.Wait()
	for _, e := range failures {
		if e != nil {
			t.Fatal(e)
		}
	}
	if !bytes.Equal(served[0], served[1]) {
		t.Fatal("two instances acting on one revocation at once served different CRLs")
	}
	if n := started.Load(); n != 2 {
		t.Fatalf("%d CRL signatures started; the test needs both instances signing at once", n)
	}
	if n, _ := f.crlVersionRow(t); n != counter+1 {
		t.Fatalf("CRL counter %d after both instances signed, want one stored CRL, numbered %d", n, counter+1)
	}
	var stored []byte
	if e := f.db.QueryRow(ctx, `SELECT crl FROM pki_crl_versions WHERE issuer_id=$1`, string(f.issuer.Metadata().ID)).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(stored, served[0]) {
		t.Fatal("the stored CRL is not the one both instances served")
	}
	crl, e := x509.ParseRevocationList(stored)
	if e != nil || !lists(crl, f.leaf.SerialNumber) {
		t.Fatal("the stored CRL does not list the revocation", e)
	}
	for _, instance := range instances {
		if again, _ := f.fetchCRL(t, instance); !bytes.Equal(again, stored) {
			t.Fatal("an instance serves a CRL other than the stored one")
		}
	}
}

func TestRevocationShowsOnTheNextCRLAndOCSPOfBothInstances(t *testing.T) {
	for _, writer := range []string{"RevokeCertificate on instance A", "management Revoke on another pool", "row inserted with SQL"} {
		t.Run(writer, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			a, b := f.storedCRLInstance(t), f.storedCRLInstance(t)
			for _, instance := range []*app.Service{a, b} {
				if _, crl := f.fetchCRL(t, instance); lists(crl, f.leaf.SerialNumber) {
					t.Fatal("CRL lists the certificate before its revocation")
				}
				if ocspStatus(t, f, instance) != ocsp.Good {
					t.Fatal("certificate not good before its revocation")
				}
			}
			switch writer {
			case "RevokeCertificate on instance A":
				if e := a.RevokeCertificate(ctx, app.Request{Directory: "server", Certificate: f.leaf.Raw, Reason: 1, AccountID: "account", Thumbprint: "current-thumb"}); e != nil {
					t.Fatal(e)
				}
			case "management Revoke on another pool":
				pool, e := pgxpool.NewWithConfig(ctx, f.db.Config().Copy())
				if e != nil {
					t.Fatal(e)
				}
				defer pool.Close()
				admin := app.NewManagement(security{tx: postgres.NewRunner(pool)}, repo.New(), audit.New(), pkicrypto.Random{}, nil)
				if e = admin.Revoke(ctx, management.ActorRef{UserID: "admin"}, string(f.issuer.Metadata().ID), f.serial(), 1); e != nil {
					t.Fatal(e)
				}
			case "row inserted with SQL":
				if _, e := f.db.Exec(ctx, `INSERT INTO pki_revocations(issuer_id,serial,reason,revoked_at) VALUES($1,$2,1,now())`, string(f.issuer.Metadata().ID), f.serial()); e != nil {
					t.Fatal(e)
				}
			}
			for _, instance := range []*app.Service{a, b} {
				if _, crl := f.fetchCRL(t, instance); !lists(crl, f.leaf.SerialNumber) {
					t.Fatal("the next CRL does not list the revocation")
				}
				if ocspStatus(t, f, instance) != ocsp.Revoked {
					t.Fatal("the next OCSP response does not answer revoked")
				}
			}
		})
	}
}

func TestCRLSigningFailureAfterARevocationAnswersUnavailable(t *testing.T) {
	f := newFixture(t)
	signer := &storedCRLSigner{Signer: f.signer}
	service := app.New(postgres.NewRunner(f.db), repo.New(), signer, nil)
	stored, _ := f.fetchCRL(t, service)
	if e := f.admin.Revoke(context.Background(), management.ActorRef{UserID: "admin"}, string(f.issuer.Metadata().ID), f.serial(), 1); e != nil {
		t.Fatal(e)
	}
	signer.failing.Store(true)
	w := httptest.NewRecorder()
	crltransport.New(service).ServeHTTP(w, httptest.NewRequest("GET", "/crl/"+string(f.issuer.Metadata().ID)+".der", nil))
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" || bytes.Contains(w.Body.Bytes(), stored) {
		t.Fatalf("CRL request after a revocation with signing failing: HTTP %d, Cache-Control %q; want 503, no-store and not the stored CRL", w.Code, w.Header().Get("Cache-Control"))
	}
	signer.failing.Store(false)
	if _, crl := f.fetchCRL(t, service); !lists(crl, f.leaf.SerialNumber) {
		t.Fatal("once signing works again, the next CRL does not list the revocation")
	}
}

func TestCRLSigningFailureAtHalfValidityServesTheStoredCRLUntilItsNextUpdate(t *testing.T) {
	f := newFixture(t)
	clock := &storedCRLClock{now: time.Now()}
	signer := &storedCRLSigner{Signer: f.signer}
	service := app.New(postgres.NewRunner(f.db), repo.New(), signer, clock.Now)
	stored, crl := f.fetchCRL(t, service)
	signer.failing.Store(true)
	half := crl.ThisUpdate.Add(crl.NextUpdate.Sub(crl.ThisUpdate) / 2)
	for _, at := range []time.Time{half, crl.NextUpdate.Add(-time.Second)} {
		clock.Set(at)
		if served, _ := f.fetchCRL(t, service); !bytes.Equal(served, stored) {
			t.Fatal("stored CRL not served before its nextUpdate while signing fails", at)
		}
	}
	clock.Set(crl.NextUpdate)
	w := httptest.NewRecorder()
	crltransport.New(service).ServeHTTP(w, httptest.NewRequest("GET", "/crl/"+string(f.issuer.Metadata().ID)+".der", nil))
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("CRL request at the stored CRL's nextUpdate with signing failing: HTTP %d, Cache-Control %q; want 503 and no-store", w.Code, w.Header().Get("Cache-Control"))
	}
}

// ocspResponder returns the delegated responder certificate of the OCSP
// response that service gives for the fixture's certificate.
func ocspResponder(t *testing.T, f *fixture, ctx context.Context, service *app.Service) *x509.Certificate {
	t.Helper()
	b, e := service.OCSP(ctx, f.id(t))
	if e != nil {
		t.Fatal(e)
	}
	r, e := ocsp.ParseResponse(b, f.issuer.Certificate)
	if e != nil || r.Certificate == nil {
		t.Fatal("OCSP response without its delegated responder", e)
	}
	return r.Certificate
}

// responderRows returns the registration DER that pki_status_certificates
// holds for responder, nil when it holds none, and whether
// pki_serial_reservations reserves its serial.
func responderRows(t *testing.T, f *fixture, responder *x509.Certificate) ([]byte, bool) {
	t.Helper()
	ctx := context.Background()
	serial := fmt.Sprintf("%040x", responder.SerialNumber)
	var der []byte
	if e := f.db.QueryRow(ctx, `SELECT certificate_der FROM pki_status_certificates WHERE issuer_id=$1 AND serial=$2`, string(f.issuer.Metadata().ID), serial).Scan(&der); e != nil && !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal(e)
	}
	var reserved bool
	if e := f.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pki_serial_reservations WHERE issuer_id=$1 AND serial=$2)`, string(f.issuer.Metadata().ID), serial).Scan(&reserved); e != nil {
		t.Fatal(e)
	}
	return der, reserved
}

func TestLeafOCSPStatusServedWhileTheRegisteredResponderLockIsHeld(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	responder := ocspResponder(t, f, ctx, f.service)
	lock, e := f.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Rollback(ctx)
	if e = dbgen.New(lock).LockPrincipalID(ctx, repo.ResponderLockKey(f.issuer.Metadata().ID, domain.Serial(fmt.Sprintf("%040x", responder.SerialNumber)))); e != nil {
		t.Fatal(e)
	}
	served, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if again := ocspResponder(t, f, served, f.service); !bytes.Equal(again.Raw, responder.Raw) {
		t.Fatal("OCSP response served while the responder's advisory lock was held carries another responder")
	}
}

// responderRowVersions returns the row versions (xmin) of the responder's
// pki_status_certificates and pki_serial_reservations rows.
func responderRowVersions(t *testing.T, f *fixture, responder *x509.Certificate) (string, string) {
	t.Helper()
	var registration, reservation string
	if e := f.db.QueryRow(context.Background(), `SELECT (SELECT xmin::text FROM pki_status_certificates WHERE issuer_id=$1 AND serial=$2),(SELECT xmin::text FROM pki_serial_reservations WHERE issuer_id=$1 AND serial=$2)`, string(f.issuer.Metadata().ID), fmt.Sprintf("%040x", responder.SerialNumber)).Scan(&registration, &reservation); e != nil {
		t.Fatal(e)
	}
	return registration, reservation
}

func TestLeafOCSPStatusServedWithoutWritingTheResponderRows(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	responder := ocspResponder(t, f, ctx, f.service)
	registration, reservation := responderRowVersions(t, f, responder)
	for range 5 {
		if again := ocspResponder(t, f, ctx, f.service); !bytes.Equal(again.Raw, responder.Raw) {
			t.Fatal("OCSP response carries another responder")
		}
	}
	if r, s := responderRowVersions(t, f, responder); r != registration || s != reservation {
		t.Fatalf("OCSP requests for a registered responder wrote its rows: registration version %s -> %s, reservation version %s -> %s", registration, r, reservation, s)
	}
}

func TestLeafOCSPStatusResponderRegisteredBeforeItsFirstResponse(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	clock := &storedCRLClock{now: time.Now()}
	service := app.New(postgres.NewRunner(f.db), repo.New(), pkicrypto.NewStatusSigner(f.issuer), clock.Now)
	first := ocspResponder(t, f, ctx, service)
	if der, reserved := responderRows(t, f, first); !bytes.Equal(der, first.Raw) || !reserved {
		t.Fatal("first responder after start not registered and reserved before its response was returned")
	}
	// Step the clock near the responder's notAfter so the signer makes a new one.
	clock.Set(first.NotAfter.Add(-5 * time.Minute))
	rotated := ocspResponder(t, f, ctx, service)
	if rotated.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("responder not replaced near its notAfter")
	}
	if der, reserved := responderRows(t, f, rotated); !bytes.Equal(der, rotated.Raw) || !reserved {
		t.Fatal("rotated responder not registered and reserved before its first response was returned")
	}
}

func TestLeafOCSPStatusRefusedWhenTheResponderSerialIsRegisteredWithOtherDER(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	responder := ocspResponder(t, f, ctx, f.service)
	if _, e := f.db.Exec(ctx, `UPDATE pki_status_certificates SET certificate_der='other certificate' WHERE issuer_id=$1 AND serial=$2`, string(f.issuer.Metadata().ID), fmt.Sprintf("%040x", responder.SerialNumber)); e != nil {
		t.Fatal(e)
	}
	if _, e := f.service.OCSP(ctx, f.id(t)); !errors.Is(e, app.ErrDenied) {
		t.Fatal("OCSP for a responder whose serial is registered with other DER not refused with ErrDenied:", e)
	}
}
