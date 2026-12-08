//go:build integration

package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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

	"gatebeam/internal/modules/pki/application"
	statusapp "gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	pkipg "gatebeam/internal/modules/pki/infrastructure/postgres"
	crltransport "gatebeam/internal/modules/pki/transport/crl"
	ocsptransport "gatebeam/internal/modules/pki/transport/ocsp"
	platformpg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
)

const (
	testACMEOrigin   = "https://acme.internal.test"
	testStatusOrigin = "http://status.internal.test"
)

type caFixture struct {
	db      *pgxpool.Pool
	issuer  pkicrypto.Issuer
	server  *Server
	status  *httptest.Server
	serving atomic.Int64
	mu      sync.Mutex
	hold    *hold
	kept    atomic.Int64
	leaf    *x509.Certificate
	leafKey *ecdsa.PrivateKey
}

// newCAFixture starts one Server on a testkit pool, with each call of its
// status services passed through keep first. It serves the status handler on
// a real HTTP listener and records one issued server certificate. serving
// counts the status requests whose handler has started and not yet returned.
func newCAFixture(t *testing.T) *caFixture {
	t.Helper()
	ctx := t.Context()
	db := testkit.Postgres(t)
	dir := t.TempDir()
	online := filepath.Join(dir, "online")
	if err := (pkicrypto.Bootstrapper{}).Generate(ctx, application.BootstrapCommand{RootDirectory: filepath.Join(dir, "offline"), OnlineDirectory: online, RootName: "status test root", IntermediateName: "status test issuer", StatusOrigin: testStatusOrigin}); err != nil {
		t.Fatal(err)
	}
	issuer, err := pkicrypto.LoadIssuer(pkicrypto.Config{CertificateFile: filepath.Join(online, "issuer.pem"), RootFile: filepath.Join(online, "root.pem"), SignerFile: filepath.Join(online, "issuer.age"), IdentityFile: filepath.Join(online, "identity.agekey")})
	if err != nil {
		t.Fatal(err)
	}
	f := &caFixture{db: db, issuer: issuer}
	f.server, err = newServer(Config{
		ServerNames: []string{"service.internal.test"}, ClientNames: []string{"client.internal.test"},
		Origin: testACMEOrigin, IdentityFile: filepath.Join(online, "identity.agekey"),
		StatusOrigin: testStatusOrigin, RootCRLFile: filepath.Join(online, "root.crl.der"),
		RootOCSPCertificateFile: filepath.Join(online, "root-ocsp.pem"), RootOCSPSignerFile: filepath.Join(online, "root-ocsp.age"),
		ValidationNetworks: []string{"10.0.0.0/8"},
	}, db, issuer, f.wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err = RegisterIssuer(ctx, db, issuer); err != nil {
		t.Fatal(err)
	}
	if err = f.server.RegisterStatus(ctx, db); err != nil {
		t.Fatal(err)
	}
	handler := f.server.StatusHandler()
	f.status = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.serving.Add(1)
		defer f.serving.Add(-1)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.status.Close)
	f.issueLeaf(t)
	return f
}

// hold is what holdCalls puts in place; keep's doc comment says what keep does
// with the status service calls that start while it is.
type hold struct {
	release  chan struct{}
	once     sync.Once
	released atomic.Bool
}

// Release lets the calls that the hold keeps in flight go on, and lets later
// calls run straight away until holdCalls puts a new hold in place.
func (h *hold) Release() {
	h.once.Do(func() {
		h.released.Store(true)
		close(h.release)
	})
}

// holdCalls puts a hold in place for the status service calls that start from
// now on, registers the hold's Release as a cleanup of t, and returns the hold.
func (f *caFixture) holdCalls(t *testing.T) *hold {
	h := &hold{release: make(chan struct{})}
	t.Cleanup(h.Release)
	f.mu.Lock()
	f.hold = h
	f.mu.Unlock()
	return h
}

// keep returns at once unless a hold is in place. Otherwise it acquires one
// pool connection and keeps the call in flight with it until the hold is
// released or ctx is done. It returns an error when acquiring the connection
// fails or ctx is done first. kept counts the calls that keep holds with
// their connection.
func (f *caFixture) keep(ctx context.Context) error {
	f.mu.Lock()
	h := f.hold
	f.mu.Unlock()
	if h == nil || h.released.Load() {
		return nil
	}
	conn, err := f.db.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	f.kept.Add(1)
	defer f.kept.Add(-1)
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// wrap passes each call of the status services through keep first.
func (f *caFixture) wrap(s statusServices) statusServices {
	return statusServices{ocsp: keptOCSP{f, s.ocsp}, crl: keptCRL{f, s.crl}, rootCRL: keptRootCRL{f, s.rootCRL}}
}

type keptOCSP struct {
	f       *caFixture
	service ocsptransport.Service
}

func (s keptOCSP) OCSP(ctx context.Context, id statusapp.CertID) ([]byte, error) {
	if err := s.f.keep(ctx); err != nil {
		return nil, err
	}
	return s.service.OCSP(ctx, id)
}

type keptCRL struct {
	f       *caFixture
	service crltransport.Service
}

func (s keptCRL) CRL(ctx context.Context, id domain.IssuerID) ([]byte, error) {
	if err := s.f.keep(ctx); err != nil {
		return nil, err
	}
	return s.service.CRL(ctx, id)
}

type keptRootCRL struct {
	f       *caFixture
	service crltransport.RootReader
}

func (s keptRootCRL) ReadRootCRL(ctx context.Context) ([]byte, error) {
	if err := s.f.keep(ctx); err != nil {
		return nil, err
	}
	return s.service.ReadRootCRL(ctx)
}

// issueLeaf signs a server certificate with the issuer and records it with a
// grant, an account and an order.
func (f *caFixture) issueLeaf(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"service.internal.test"}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := domain.NewPolicy(names, domain.ServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pkicrypto.NewSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	der, err := f.issuer.SignCSR(csr, policy, names, serial, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if f.leaf, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	f.leafKey = key
	jwk, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	repo := pkipg.New()
	if err = platformpg.NewRunner(f.db).Within(t.Context(), func(sc transaction.Scope) error {
		if err := repo.InsertGrant(sc, application.Grant{ID: "grant", Principal: domain.Principal{ID: "principal", Names: names, Usage: domain.ServerAuth, Directory: "server", Expires: now.Add(time.Hour)}}); err != nil {
			return err
		}
		if err := repo.InsertAccount(sc, domain.Account{ID: "account", PrincipalID: "principal", Directory: "server", Key: jwk, Thumbprint: "thumbprint", Status: "valid"}); err != nil {
			return err
		}
		if err := repo.InsertOrder(sc, domain.Order{ID: "order", AccountID: "account", Directory: "server", Names: names, Usage: domain.ServerAuth, Status: "valid", Expires: now.Add(time.Hour), Revision: 1, Challenges: []domain.Challenge{}}); err != nil {
			return err
		}
		sn := domain.Serial(fmt.Sprintf("%040x", serial))
		if err := repo.ReserveSerial(sc, f.issuer.Metadata().ID, sn); err != nil {
			return err
		}
		return repo.InsertCertificate(sc, domain.IssuedCertificate{OrderID: "order", IssuerID: f.issuer.Metadata().ID, Serial: sn, DER: der, Chain: der, NotBefore: now, NotAfter: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *caFixture) maxConns() int { return int(f.db.Stat().MaxConns()) }

// newNonce sends an ACME new-nonce request to the server with the given
// budget and returns its status code, its nonce and how long it took.
func (f *caFixture) newNonce(budget time.Duration) (int, string, time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, testACMEOrigin+"/acme/server/new-nonce", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	start := time.Now()
	f.server.ServeHTTP(rec, req)
	return rec.Code, rec.Header().Get("Replay-Nonce"), time.Since(start)
}

// revokeLeaf asks the ACME server to revoke the issued certificate with a
// request signed by the certificate's key, after a new-nonce request, each
// with the given budget. It returns the status code of the first response
// that is not a success, or of the revocation, with a body or the step's name.
func (f *caFixture) revokeLeaf(t *testing.T, budget time.Duration) (int, string) {
	t.Helper()
	code, nonce, _ := f.newNonce(budget)
	if code != http.StatusNoContent {
		return code, "new-nonce"
	}
	url := testACMEOrigin + "/acme/server/revoke-cert"
	payload, err := json.Marshal(map[string]any{"certificate": base64.RawURLEncoding.EncodeToString(f.leaf.Raw)})
	if err != nil {
		t.Fatal(err)
	}
	options := (&jose.SignerOptions{}).WithHeader("url", url).WithHeader("nonce", nonce).WithHeader("jwk", jose.JSONWebKey{Key: &f.leafKey.PublicKey})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.leafKey}, options)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(jws.FullSerialize())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/jose+json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// ping pings the database through the pool and returns an error unless it
// answers within one second.
func (f *caFixture) ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return f.db.Ping(ctx)
}

// statusPath is one kind of request that the status handler serves.
type statusPath struct {
	name         string
	method, path string
	body         []byte
	issuer       *x509.Certificate // signs the CRL, or issued the certificate an OCSP request asks about
	ocsp         bool
}

func (f *caFixture) issuerCRL(*testing.T) statusPath {
	return statusPath{name: "issuer CRL", method: http.MethodGet, path: "/crl/" + string(f.issuer.Metadata().ID) + ".der", issuer: f.issuer.Certificate}
}

// leafOCSP returns the path of an OCSP POST for the issued server certificate.
func (f *caFixture) leafOCSP(t *testing.T) statusPath {
	t.Helper()
	der, err := ocsp.CreateRequest(f.leaf, f.issuer.Certificate, nil)
	if err != nil {
		t.Fatal(err)
	}
	return statusPath{name: "leaf OCSP", method: http.MethodPost, path: "/ocsp", body: der, issuer: f.issuer.Certificate, ocsp: true}
}

func (f *caFixture) rootCRL(*testing.T) statusPath {
	return statusPath{name: "root CRL", method: http.MethodGet, path: "/crl/root.der", issuer: f.issuer.Chain[0]}
}

// rootOCSP returns the path of an OCSP POST for the issuer certificate, whose
// issuer is the root.
func (f *caFixture) rootOCSP(t *testing.T) statusPath {
	t.Helper()
	der, err := ocsp.CreateRequest(f.issuer.Certificate, f.issuer.Chain[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	return statusPath{name: "root OCSP", method: http.MethodPost, path: "/ocsp", body: der, issuer: f.issuer.Chain[0], ocsp: true}
}

// served returns nil when a response is a 200 that carries a CRL, or an OCSP
// response, signed for the path's issuer.
func (p statusPath) served(code int, body []byte) error {
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d", code)
	}
	if p.ocsp {
		_, err := ocsp.ParseResponse(body, p.issuer)
		return err
	}
	list, err := x509.ParseRevocationList(body)
	if err != nil {
		return err
	}
	return list.CheckSignatureFrom(p.issuer)
}

// refused reports whether a response is a refusal: 503 with Cache-Control
// no-store, with the tryLater response as the body for OCSP.
func (p statusPath) refused(code int, header http.Header, body []byte) bool {
	if code != http.StatusServiceUnavailable || header.Get("Cache-Control") != "no-store" {
		return false
	}
	return !p.ocsp || bytes.Equal(body, ocsp.TryLaterErrorResponse)
}

// send sends one request of the path to the status listener and reads the
// whole response.
func (f *caFixture) send(ctx context.Context, client *http.Client, p statusPath) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, p.method, f.status.URL+p.path, bytes.NewReader(p.body))
	if err != nil {
		return 0, nil, nil, err
	}
	if p.ocsp {
		req.Header.Set("Content-Type", "application/ocsp-request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body, err
}

// baseline sends one request of each path and fails the test unless each is
// served.
func (f *caFixture) baseline(t *testing.T, paths ...statusPath) {
	t.Helper()
	for _, p := range paths {
		code, _, body, err := f.send(t.Context(), http.DefaultClient, p)
		if err != nil {
			t.Fatalf("%s before the test: %v", p.name, err)
		}
		if err = p.served(code, body); err != nil {
			t.Fatalf("%s before the test: %v", p.name, err)
		}
	}
}

// waitServing waits until n status requests are being served, and fails the
// test when that takes more than five seconds.
func (f *caFixture) waitServing(t *testing.T, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for f.serving.Load() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d status requests being served, want %d", f.serving.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

type outcome struct {
	path    statusPath
	code    int
	header  http.Header
	body    []byte
	err     error
	elapsed time.Duration
	early   bool // came back before the hold was released
}

// concurrentRequests are status requests that sendConcurrently started.
type concurrentRequests struct {
	total    int
	returned atomic.Int64
	mu       sync.Mutex
	wg       sync.WaitGroup
	outcomes []outcome
	client   *http.Client
}

// sendConcurrently starts perPath requests of each path at once and returns
// them; the returned requests record, for each one, whether it came back
// before h was released.
func (f *caFixture) sendConcurrently(ctx context.Context, h *hold, perPath int, paths ...statusPath) *concurrentRequests {
	r := &concurrentRequests{total: perPath * len(paths)}
	r.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: r.total}}
	for _, p := range paths {
		for range perPath {
			r.wg.Go(func() {
				start := time.Now()
				code, header, body, err := f.send(ctx, r.client, p)
				o := outcome{path: p, code: code, header: header, body: body, err: err, elapsed: time.Since(start), early: !h.released.Load()}
				r.returned.Add(1)
				r.mu.Lock()
				r.outcomes = append(r.outcomes, o)
				r.mu.Unlock()
			})
		}
	}
	return r
}

// cameBack returns the outcomes of the requests that have come back so far.
func (r *concurrentRequests) cameBack() []outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.outcomes)
}

// wait blocks until every request has come back and returns their outcomes.
func (r *concurrentRequests) wait() []outcome {
	r.wg.Wait()
	r.client.CloseIdleConnections()
	return r.outcomes
}

// settle waits until each request has come back or has its service call
// kept in flight with a pool connection, and fails the test when that takes
// more than five seconds.
func (f *caFixture) settle(t *testing.T, r *concurrentRequests) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for int(r.returned.Load())+int(f.kept.Load()) < r.total {
		if time.Now().After(deadline) {
			t.Fatalf("%d status requests came back and %d are kept in flight, want %d together", r.returned.Load(), f.kept.Load(), r.total)
		}
		time.Sleep(time.Millisecond)
	}
}

// requireHalfPool checks that the paths are served, that an ACME new-nonce
// request returns 204 and that a ping succeeds. It then puts a hold in place,
// sends as many requests of each path at once as the pool has connections,
// and fails the test unless, within five seconds, each has come back or has
// its call kept in flight with a pool connection. It then checks that at most
// half of the pool's connections are acquired, sends as many ACME new-nonce
// requests at once as half the pool's connections, checks that each returns
// 204 within two seconds, and checks that a ping after them succeeds. Last,
// it releases the hold and checks that every request got a response, that
// each one that came back before then was refused within one second, that at
// least one was, and that every other one was served or refused.
func requireHalfPool(t *testing.T, f *caFixture, paths ...statusPath) {
	t.Helper()
	f.baseline(t, paths...)
	if code, _, _ := f.newNonce(2 * time.Second); code != http.StatusNoContent {
		t.Fatalf("ACME new-nonce before the test returned %d", code)
	}
	if err := f.ping(); err != nil {
		t.Fatalf("pool ping before the test: %v", err)
	}
	half := f.maxConns() / 2

	h := f.holdCalls(t)
	requests := f.sendConcurrently(t.Context(), h, f.maxConns(), paths...)
	f.settle(t, requests)
	if held := int(f.db.Stat().AcquiredConns()); held > half {
		t.Errorf("status requests hold %d pool connections, want at most %d", held, half)
	}
	var acme sync.WaitGroup
	for range half {
		acme.Go(func() {
			if code, _, elapsed := f.newNonce(2 * time.Second); code != http.StatusNoContent || elapsed >= 2*time.Second {
				t.Errorf("ACME new-nonce returned %d after %s, want 204 within 2s", code, elapsed)
			}
		})
	}
	acme.Wait()
	if err := f.ping(); err != nil {
		t.Errorf("pool ping: %v", err)
	}

	h.Release()
	refusals := 0
	for _, o := range requests.wait() {
		switch {
		case o.err != nil:
			t.Errorf("%s request: %v", o.path.name, o.err)
		case o.early && !o.path.refused(o.code, o.header, o.body):
			t.Errorf("%s request came back before the hold was released with HTTP %d, want the refusal", o.path.name, o.code)
		case o.early && o.elapsed >= time.Second:
			t.Errorf("%s refusal took %s, want under 1s", o.path.name, o.elapsed)
		case o.early:
			refusals++
		case !o.path.refused(o.code, o.header, o.body):
			if err := o.path.served(o.code, o.body); err != nil {
				t.Errorf("%s response: %v", o.path.name, err)
			}
		}
	}
	if refusals == 0 {
		t.Error("no status request was refused within 1s")
	}
}

func TestStatusRequestsHoldAtMostHalfThePool(t *testing.T) {
	for _, c := range []struct {
		name string
		path func(*caFixture, *testing.T) statusPath
	}{
		{"issuer CRL", (*caFixture).issuerCRL},
		{"leaf OCSP", (*caFixture).leafOCSP},
		{"root CRL", (*caFixture).rootCRL},
		{"root OCSP", (*caFixture).rootOCSP},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newCAFixture(t)
			requireHalfPool(t, f, c.path(f, t))
		})
	}
}

func TestStatusPathsTogetherHoldAtMostHalfThePool(t *testing.T) {
	f := newCAFixture(t)
	requireHalfPool(t, f, f.issuerCRL(t), f.leafOCSP(t), f.rootCRL(t), f.rootOCSP(t))
}

func TestACMERevocationSucceedsWhileStatusRequestsFillTheirCap(t *testing.T) {
	f := newCAFixture(t)
	p := f.issuerCRL(t)
	f.baseline(t, p)
	h := f.holdCalls(t)
	requests := f.sendConcurrently(t.Context(), h, f.maxConns(), p)
	f.settle(t, requests)
	if !slices.ContainsFunc(requests.cameBack(), func(o outcome) bool { return p.refused(o.code, o.header, o.body) }) {
		t.Fatal("no status request was refused before the revocation")
	}
	if code, body := f.revokeLeaf(t, 2*time.Second); code != http.StatusOK {
		t.Errorf("ACME revocation: HTTP %d %s, want 200", code, body)
	}
	h.Release()
	requests.wait()
}

func TestOCSPRequestsAwaitingTheirBodyDoNotFillTheStatusCap(t *testing.T) {
	f := newCAFixture(t)
	crl := f.issuerCRL(t)
	post := f.leafOCSP(t)
	half := f.maxConns() / 2
	for range half {
		conn, err := net.Dial("tcp", f.status.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err = fmt.Fprintf(conn, "POST /ocsp HTTP/1.1\r\nHost: %s\r\nContent-Type: application/ocsp-request\r\nContent-Length: %d\r\n\r\n", f.status.Listener.Addr(), len(post.body)); err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Write(post.body[:1]); err != nil {
			t.Fatal(err)
		}
	}
	f.waitServing(t, int64(half))
	code, _, body, err := f.send(t.Context(), http.DefaultClient, crl)
	if err != nil {
		t.Fatal(err)
	}
	if err = crl.served(code, body); err != nil {
		t.Errorf("issuer CRL while OCSP request bodies are incomplete: %v", err)
	}
}

func TestCancelledStatusRequestsFreeTheirSlots(t *testing.T) {
	f := newCAFixture(t)
	p := f.issuerCRL(t)
	f.baseline(t, p)
	h := f.holdCalls(t)
	ctx, cancel := context.WithCancel(t.Context())
	requests := f.sendConcurrently(ctx, h, f.maxConns(), p)
	f.settle(t, requests)
	cancel()
	requests.wait()
	f.waitServing(t, 0)
	h.Release()

	h = f.holdCalls(t)
	again := f.sendConcurrently(t.Context(), h, f.maxConns()/2, p)
	f.settle(t, again)
	h.Release()
	for _, o := range again.wait() {
		switch {
		case o.err != nil:
			t.Errorf("issuer CRL after cancelled requests: %v", o.err)
		case o.early:
			t.Errorf("issuer CRL after cancelled requests came back before the hold was released with HTTP %d, want it kept in flight", o.code)
		default:
			if err := p.served(o.code, o.body); err != nil {
				t.Errorf("issuer CRL after cancelled requests: %v", err)
			}
		}
	}
}
