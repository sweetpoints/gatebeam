//go:build integration

package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatebeam/internal/modules/pki/application"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	pkipg "gatebeam/internal/modules/pki/infrastructure/postgres"
	platformpg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
)

// rootStatusFixture is a CA built by NewServer and RegisterStatus, without
// lifecycle state, with its status handler on a real HTTP listener and the
// offline root key at hand to sign root CRL files.
type rootStatusFixture struct {
	db      *pgxpool.Pool
	issuer  pkicrypto.Issuer
	server  *Server
	status  *httptest.Server
	crlFile string
	rootKey crypto.Signer
	// stopChecking ends the context passed to RegisterStatus.
	stopChecking context.CancelFunc
}

func newRootStatusFixture(t *testing.T) *rootStatusFixture {
	t.Helper()
	ctx := t.Context()
	db := testkit.Postgres(t)
	dir := t.TempDir()
	offline, online := filepath.Join(dir, "offline"), filepath.Join(dir, "online")
	if err := (pkicrypto.Bootstrapper{}).Generate(ctx, application.BootstrapCommand{RootDirectory: offline, OnlineDirectory: online, RootName: "root status test root", IntermediateName: "root status test issuer", StatusOrigin: testStatusOrigin}); err != nil {
		t.Fatal(err)
	}
	issuer, err := pkicrypto.LoadIssuer(pkicrypto.Config{CertificateFile: filepath.Join(online, "issuer.pem"), RootFile: filepath.Join(online, "root.pem"), SignerFile: filepath.Join(online, "issuer.age"), IdentityFile: filepath.Join(online, "identity.agekey")})
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(offline, "root-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("offline root key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	f := &rootStatusFixture{db: db, issuer: issuer, crlFile: filepath.Join(online, "root.crl.der"), rootKey: key.(crypto.Signer)}
	f.server, err = NewServer(Config{
		ServerNames: []string{"service.internal.test"}, ClientNames: []string{"client.internal.test"},
		Origin: testACMEOrigin, IdentityFile: filepath.Join(online, "identity.agekey"),
		StatusOrigin: testStatusOrigin, RootCRLFile: f.crlFile,
		RootOCSPCertificateFile: filepath.Join(online, "root-ocsp.pem"), RootOCSPSignerFile: filepath.Join(online, "root-ocsp.age"),
		ValidationNetworks: []string{"10.0.0.0/8"},
	}, db, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if err = RegisterIssuer(ctx, db, issuer); err != nil {
		t.Fatal(err)
	}
	checking, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	f.stopChecking = stop
	if err = f.server.RegisterStatus(checking, db); err != nil {
		t.Fatal(err)
	}
	f.status = httptest.NewServer(f.server.StatusHandler())
	t.Cleanup(f.status.Close)
	return f
}

// signRootCRL signs a root CRL with the offline root key. It lists revoked,
// each revoked a minute ago, and is valid from a minute ago until nextUpdate.
func (f *rootStatusFixture) signRootCRL(t *testing.T, number int64, nextUpdate time.Time, revoked ...*x509.Certificate) []byte {
	t.Helper()
	thisUpdate := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: thisUpdate, ReasonCode: 1})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries}, f.issuer.Chain[0], f.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// replaceRootCRL replaces the root CRL file with der in one rename, as the
// operations guide's renewal step does.
func (f *rootStatusFixture) replaceRootCRL(t *testing.T, der []byte) {
	t.Helper()
	next := f.crlFile + ".next"
	if err := os.WriteFile(next, der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, f.crlFile); err != nil {
		t.Fatal(err)
	}
}

// rootCRL sends a root CRL GET within budget. It returns the status code and
// the body.
func (f *rootStatusFixture) rootCRL(t *testing.T, budget time.Duration) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.status.URL+"/crl/root.der", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal("root CRL GET:", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// rootOCSP sends a root OCSP request for the intermediate within budget. It
// returns the status code and the parsed response, nil unless the code is 200.
func (f *rootStatusFixture) rootOCSP(t *testing.T, budget time.Duration) (int, *ocsp.Response) {
	t.Helper()
	return f.rootOCSPFor(t, budget, f.issuer.Certificate)
}

// rootOCSPFor sends a root OCSP request for the root-issued serial of cert
// within budget. It returns the status code and the parsed response, nil
// unless the code is 200.
func (f *rootStatusFixture) rootOCSPFor(t *testing.T, budget time.Duration, cert *x509.Certificate) (int, *ocsp.Response) {
	t.Helper()
	der, err := ocsp.CreateRequest(cert, f.issuer.Chain[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.status.URL+"/ocsp", bytes.NewReader(der))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal("root OCSP request:", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	parsed, err := ocsp.ParseResponse(body, f.issuer.Chain[0])
	if err != nil {
		t.Fatal("root OCSP response:", err)
	}
	return resp.StatusCode, parsed
}

// ocspStatusOf returns the status of r, or -1 when r is nil.
func ocspStatusOf(r *ocsp.Response) int {
	if r == nil {
		return -1
	}
	return r.Status
}

// rootCRLStateVersion returns the row version of the root's row in
// pki_root_crl_state, which changes on every write of the row.
func (f *rootStatusFixture) rootCRLStateVersion(t *testing.T) string {
	t.Helper()
	var version string
	if err := f.db.QueryRow(t.Context(), `SELECT xmin::text FROM pki_root_crl_state WHERE issuer_id=$1`, string(f.server.root.RootMetadata().ID)).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

// requireRootStatusServed fails the test unless a root CRL GET returns want
// and root OCSP answers state for the intermediate.
func (f *rootStatusFixture) requireRootStatusServed(t *testing.T, want []byte, state int) {
	t.Helper()
	if code, body := f.rootCRL(t, 2*time.Second); code != http.StatusOK || !bytes.Equal(body, want) {
		t.Fatalf("root CRL GET: HTTP %d, served the expected CRL: %v", code, bytes.Equal(body, want))
	}
	if code, r := f.rootOCSP(t, 2*time.Second); code != http.StatusOK || r.Status != state {
		t.Fatalf("root OCSP: HTTP %d, status %d, want status %d", code, ocspStatusOf(r), state)
	}
}

// requireRootStatusRefused fails the test unless a root CRL GET and a root
// OCSP request each get 503.
func (f *rootStatusFixture) requireRootStatusRefused(t *testing.T) {
	t.Helper()
	if code, _ := f.rootCRL(t, 2*time.Second); code != http.StatusServiceUnavailable {
		t.Fatalf("root CRL GET: HTTP %d, want 503", code)
	}
	if code, _ := f.rootOCSP(t, 2*time.Second); code != http.StatusServiceUnavailable {
		t.Fatalf("root OCSP: HTTP %d, want 503", code)
	}
}

func TestRootStatusServedWithoutWritingTheRootCRLState(t *testing.T) {
	f := newRootStatusFixture(t)
	want, err := os.ReadFile(f.crlFile)
	if err != nil {
		t.Fatal(err)
	}
	before := f.rootCRLStateVersion(t)
	for range 5 {
		f.requireRootStatusServed(t, want, ocsp.Good)
	}
	if after := f.rootCRLStateVersion(t); after != before {
		t.Fatalf("root CRL state row written while root status was requested: version %s, then %s", before, after)
	}
}

func TestRootStatusServedWhileTheRootCRLStateIsLocked(t *testing.T) {
	f := newRootStatusFixture(t)
	want, err := os.ReadFile(f.crlFile)
	if err != nil {
		t.Fatal(err)
	}
	locker, err := f.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback(context.Background())
	if _, err = locker.Exec(t.Context(), `SELECT 1 FROM pki_root_crl_state WHERE issuer_id=$1 FOR UPDATE`, string(f.server.root.RootMetadata().ID)); err != nil {
		t.Fatal(err)
	}
	f.requireRootStatusServed(t, want, ocsp.Good)
}

// TestRootCRLFileChangesReachRootStatusOnTheNextCheck changes the root CRL
// file after RegisterStatus and steps the root CRL check after each change.
func TestRootCRLFileChangesReachRootStatusOnTheNextCheck(t *testing.T) {
	other := &x509.Certificate{SerialNumber: big.NewInt(42)}
	hour := func() time.Time { return time.Now().Add(time.Hour) }
	for _, tc := range []struct {
		name string
		// accepted signs a file that a check accepts before the file under
		// test replaces it; nil keeps the file of the offline ceremony.
		accepted func(*testing.T, *rootStatusFixture) []byte
		// file signs the file under test; nil removes the file.
		file func(*testing.T, *rootStatusFixture) []byte
		// state is the root OCSP status of the intermediate once the file
		// is served, or -1 when root status must fail closed instead.
		state int
		// listed is a root-issued certificate that the file lists, which root
		// OCSP must answer revoked once the file is served.
		listed *x509.Certificate
	}{
		{
			name:   "newer CRL",
			file:   func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 2, hour(), other) },
			state:  ocsp.Good,
			listed: other,
		},
		{
			name: "newer CRL listing the intermediate",
			file: func(t *testing.T, f *rootStatusFixture) []byte {
				return f.signRootCRL(t, 2, hour(), f.issuer.Certificate)
			},
			state: ocsp.Revoked,
		},
		{
			name:     "older number",
			accepted: func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 3, hour()) },
			file:     func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 2, hour()) },
			state:    -1,
		},
		{
			name:     "same number with other bytes",
			accepted: func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 2, hour()) },
			file:     func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 2, hour().Add(time.Hour)) },
			state:    -1,
		},
		{
			name:     "drops an observed revocation",
			accepted: func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 2, hour(), other) },
			file:     func(t *testing.T, f *rootStatusFixture) []byte { return f.signRootCRL(t, 3, hour()) },
			state:    -1,
		},
		{name: "missing", state: -1},
		{
			name:  "invalid",
			file:  func(*testing.T, *rootStatusFixture) []byte { return []byte("not a CRL") },
			state: -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRootStatusFixture(t)
			if tc.accepted != nil {
				der := tc.accepted(t, f)
				f.replaceRootCRL(t, der)
				if err := f.server.rootService.Check(t.Context()); err != nil {
					t.Fatal("check of a file to accept:", err)
				}
				f.requireRootStatusServed(t, der, ocsp.Good)
			}
			var der []byte
			if tc.file == nil {
				if err := os.Remove(f.crlFile); err != nil {
					t.Fatal(err)
				}
			} else {
				der = tc.file(t, f)
				f.replaceRootCRL(t, der)
			}
			_ = f.server.rootService.Check(t.Context())
			if tc.state < 0 {
				f.requireRootStatusRefused(t)
				return
			}
			f.requireRootStatusServed(t, der, tc.state)
			if tc.listed == nil {
				return
			}
			if code, r := f.rootOCSPFor(t, 2*time.Second, tc.listed); code != http.StatusOK || r.Status != ocsp.Revoked {
				t.Fatalf("root OCSP for a serial the served file lists: HTTP %d, status %d, want revoked (%d)", code, ocspStatusOf(r), ocsp.Revoked)
			}
		})
	}
}

// TestRootCRLFileReplacedIsServedWithoutARestart replaces the root CRL file
// with a newer one and polls root status for the check period plus up to one
// second for the check to run.
func TestRootCRLFileReplacedIsServedWithoutARestart(t *testing.T) {
	f := newRootStatusFixture(t)
	der := f.signRootCRL(t, 2, time.Now().Add(time.Hour), f.issuer.Certificate)
	f.replaceRootCRL(t, der)
	deadline := time.Now().Add(2 * time.Second)
	for {
		code, body := f.rootCRL(t, 2*time.Second)
		if code == http.StatusOK && bytes.Equal(body, der) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("root CRL GET still HTTP %d without the replaced file two seconds after it was written", code)
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.requireRootStatusServed(t, der, ocsp.Revoked)
}

// TestRootCRLPastItsNextUpdateIsNotServed accepts a root CRL that is valid
// for a few more seconds, ends the root CRL check so the unchanged file is
// not read again, and sends root status requests once its nextUpdate has
// passed.
func TestRootCRLPastItsNextUpdateIsNotServed(t *testing.T) {
	f := newRootStatusFixture(t)
	nextUpdate := time.Now().Add(3 * time.Second).UTC().Truncate(time.Second)
	der := f.signRootCRL(t, 2, nextUpdate)
	f.replaceRootCRL(t, der)
	if err := f.server.rootService.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.requireRootStatusServed(t, der, ocsp.Good)
	f.stopChecking()
	time.Sleep(time.Until(nextUpdate.Add(100 * time.Millisecond)))
	f.requireRootStatusRefused(t)
}

// acmeOrders is an ACME account of the server directory, inserted with ready
// orders for service.internal.test.
type acmeOrders struct {
	key *ecdsa.PrivateKey
	url string
}

// readyOrders inserts a grant, an account and one ready order of each id.
func (f *rootStatusFixture) readyOrders(t *testing.T, ids ...string) acmeOrders {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey}
	encoded, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"service.internal.test"}
	expires := time.Now().Add(time.Hour)
	repo := pkipg.New()
	if err = platformpg.NewRunner(f.db).Within(t.Context(), func(sc transaction.Scope) error {
		if err := repo.InsertGrant(sc, application.Grant{ID: "grant", Principal: domain.Principal{ID: "principal", Names: names, Usage: domain.ServerAuth, Directory: "server", Expires: expires}}); err != nil {
			return err
		}
		if err := repo.InsertAccount(sc, domain.Account{ID: "account", PrincipalID: "principal", Directory: "server", Key: encoded, Thumbprint: base64.RawURLEncoding.EncodeToString(thumbprint), Status: "valid"}); err != nil {
			return err
		}
		for _, id := range ids {
			if err := repo.InsertOrder(sc, domain.Order{ID: id, AccountID: "account", Directory: "server", Names: names, Usage: domain.ServerAuth, Status: "ready", Expires: expires, Revision: 1, Challenges: []domain.Challenge{}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return acmeOrders{key: key, url: testACMEOrigin + "/acme/server/account/account"}
}

// finalize sends an ACME finalize request for the order with a CSR for its
// name, after a new-nonce request, and returns the status code and body.
func (a acmeOrders) finalize(t *testing.T, f *rootStatusFixture, order string) (int, string) {
	t.Helper()
	nonce := httptest.NewRecorder()
	f.server.ServeHTTP(nonce, httptest.NewRequest(http.MethodGet, testACMEOrigin+"/acme/server/new-nonce", nil).WithContext(t.Context()))
	if nonce.Code != http.StatusNoContent {
		t.Fatalf("nonce request: HTTP %d", nonce.Code)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"service.internal.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(csr)})
	if err != nil {
		t.Fatal(err)
	}
	url := testACMEOrigin + "/acme/server/finalize/" + order
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: a.key, KeyID: a.url}}, (&jose.SignerOptions{}).WithHeader("url", url).WithHeader("nonce", nonce.Header().Get("Replay-Nonce")))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(jws.FullSerialize())).WithContext(t.Context())
	req.Header.Set("Content-Type", "application/jose+json")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestACMEFinalizeUnavailableOnceTheRootCRLListsTheIssuer finalizes one ready
// order before and one after a check accepts a root CRL that lists the
// intermediate, without lifecycle state.
func TestACMEFinalizeUnavailableOnceTheRootCRLListsTheIssuer(t *testing.T) {
	f := newRootStatusFixture(t)
	// ACME order ids have 43 characters.
	before, after := strings.Repeat("b", 43), strings.Repeat("a", 43)
	orders := f.readyOrders(t, before, after)
	if code, body := orders.finalize(t, f, before); code != http.StatusOK {
		t.Fatalf("finalize before the root CRL lists the intermediate: HTTP %d %s", code, body)
	}
	der := f.signRootCRL(t, 2, time.Now().Add(time.Hour), f.issuer.Certificate)
	f.replaceRootCRL(t, der)
	if err := f.server.rootService.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, body := orders.finalize(t, f, after); code != http.StatusServiceUnavailable {
		t.Fatalf("finalize once the root CRL lists the intermediate: HTTP %d %s, want 503", code, body)
	}
	var issued int
	if err := f.db.QueryRow(t.Context(), `SELECT count(*) FROM pki_certificates WHERE order_id=$1`, after).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	if issued != 0 {
		t.Fatalf("%d certificates issued for the order finalized once the root CRL lists the intermediate", issued)
	}
	f.requireRootStatusServed(t, der, ocsp.Revoked)
}
