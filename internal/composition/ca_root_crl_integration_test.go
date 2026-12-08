//go:build integration

package composition

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	management "gatebeam/internal/modules/pki/application"
	statusapp "gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	pkicrypto "gatebeam/internal/modules/pki/infrastructure/crypto"
	pkipg "gatebeam/internal/modules/pki/infrastructure/postgres"
	"gatebeam/internal/platform/bootstrap"
	platformpg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	fixture "gatebeam/tests/fixtures/deployment"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rootCRLRole is a ca role configuration on the CA runtime login of the
// deployment privilege fixture, with the offline root key at hand to sign
// root CRL files.
type rootCRLRole struct {
	pool    *pgxpool.Pool
	cfg     bootstrap.Config
	issuer  pkicrypto.Issuer
	rootKey crypto.Signer
	acme    *http.Client
	status  *http.Client
	account *ecdsa.PrivateKey
}

func newRootCRLRole(t *testing.T) *rootCRLRole {
	t.Helper()
	pool := testkit.Postgres(t)
	login := fixture.RuntimeRoles(t, pool)["ca"]
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	offline, online := filepath.Join(directory, "offline"), filepath.Join(directory, "online")
	if err = (pkicrypto.Bootstrapper{}).Generate(t.Context(), management.BootstrapCommand{RootDirectory: offline, OnlineDirectory: online, RootName: "root CRL role root", IntermediateName: "root CRL role issuer", StatusOrigin: "http://status.internal.test"}); err != nil {
		t.Fatal(err)
	}
	issuerConfig := pkicrypto.Config{CertificateFile: filepath.Join(online, "issuer.pem"), RootFile: filepath.Join(online, "root.pem"), SignerFile: filepath.Join(online, "issuer.age"), IdentityFile: filepath.Join(online, "identity.agekey")}
	issuer, err := pkicrypto.LoadIssuer(issuerConfig)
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
	rootKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	transportKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	transport, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2026), DNSNames: []string{"ca.internal.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, issuer.Certificate, &transportKey.PublicKey, issuer.Signer)
	if err != nil {
		t.Fatal(err)
	}
	transportPKCS8, err := x509.MarshalPKCS8PrivateKey(transportKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, keyPath := filepath.Join(directory, "transport.pem"), filepath.Join(directory, "transport.key")
	if err = os.WriteFile(certificatePath, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: transport}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate.Raw})...), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: transportPKCS8}), 0600); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(os.Getenv("GATEBEAM_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	dsn.User = url.UserPassword(login.Name, login.Password)
	parameters := dsn.Query()
	parameters.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	dsn.RawQuery = parameters.Encode()
	database := filepath.Join(directory, "database")
	if err = os.WriteFile(database, []byte(dsn.String()), 0600); err != nil {
		t.Fatal(err)
	}
	reserve := func() string {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	listen := reserve()
	r := &rootCRLRole{pool: pool, issuer: issuer, rootKey: rootKey.(crypto.Signer), status: &http.Client{Timeout: 2 * time.Second}}
	r.cfg = bootstrap.Config{DatabaseFile: database, CAIdentityFile: issuerConfig.IdentityFile, CAListen: listen, CAStatusListen: reserve(), CAHostname: "ca.internal.test", CAOrigin: "https://" + listen, CATLSCertificateFile: certificatePath, CATLSKeyFile: keyPath, CACertificateFile: issuerConfig.CertificateFile, CARootFile: issuerConfig.RootFile, CASignerFile: issuerConfig.SignerFile, CARootOCSPCertificateFile: filepath.Join(online, "root-ocsp.pem"), CARootOCSPSignerFile: filepath.Join(online, "root-ocsp.age"), CARootCRLFile: filepath.Join(online, "root.crl.der"), CAStatusOrigin: "http://status.internal.test", CAServerNames: []string{"service.internal.test"}, CAClientNames: []string{"client.internal.test"}, CAValidationNetworks: []string{"10.0.0.0/8"}, HealthListen: reserve(), DrainSeconds: 1}
	trust := x509.NewCertPool()
	trust.AddCert(issuer.Chain[0])
	acmeTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, ServerName: "ca.internal.test", MinVersion: tls.VersionTLS12}}
	t.Cleanup(acmeTransport.CloseIdleConnections)
	r.acme = &http.Client{Timeout: 5 * time.Second, Transport: acmeTransport}
	return r
}

// start starts the role with cfg and returns a channel that receives its
// result and a stop function that cancels it and waits up to five seconds for
// it to return.
func (r *rootCRLRole) start(t *testing.T, cfg bootstrap.Config) (done chan error, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- Run(ctx, "ca", cfg) }()
	stopped := false
	stop = func() {
		t.Helper()
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("ca role:", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("ca role did not stop")
		}
	}
	t.Cleanup(stop)
	return done, stop
}

// waitServing waits until the status listener serves the root CRL, and in
// lifecycle mode also until both readiness probes pass.
func (r *rootCRLRole) waitServing(t *testing.T, cfg bootstrap.Config, done chan error) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("ca role returned before it served: %v", err)
		default:
		}
		ready := true
		if cfg.HealthListen != "" {
			ready = r.get(t, "http://"+cfg.HealthListen+"/readyz/status") == http.StatusOK && r.get(t, "http://"+cfg.HealthListen+"/readyz/acme") == http.StatusOK
		}
		if ready && r.get(t, "http://"+cfg.CAStatusListen+"/crl/root.der") == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("ca role not serving")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// get returns the status code of a GET, or 0 when it fails.
func (r *rootCRLRole) get(t *testing.T, target string) int {
	t.Helper()
	response, err := r.status.Get(target)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return response.StatusCode
}

// signRootCRL signs a root CRL with the offline root key, valid from
// thisUpdate until nextUpdate, that lists revoked.
func (r *rootCRLRole) signRootCRL(t *testing.T, number int64, thisUpdate, nextUpdate time.Time, revoked ...*x509.Certificate) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: thisUpdate, ReasonCode: 1})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries}, r.issuer.Chain[0], r.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// replaceRootCRL replaces the root CRL file in one rename; nil removes it.
func (r *rootCRLRole) replaceRootCRL(t *testing.T, der []byte) {
	t.Helper()
	if der == nil {
		if err := os.Remove(r.cfg.CARootCRLFile); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	next := r.cfg.CARootCRLFile + ".next"
	if err := os.WriteFile(next, der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, r.cfg.CARootCRLFile); err != nil {
		t.Fatal(err)
	}
}

// statusRequest sends a request to the status listener and returns the status
// code and body.
func (r *rootCRLRole) statusRequest(t *testing.T, cfg bootstrap.Config, method, path string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+cfg.CAStatusListen+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/ocsp-request")
	}
	response, err := r.status.Do(req)
	if err != nil {
		t.Fatal(method, path, err)
	}
	defer response.Body.Close()
	out, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, out
}

// ocspStatus sends an OCSP POST for cert, issued by issuer, and returns the
// HTTP status code and the certificate status, -1 unless the code is 200.
func (r *rootCRLRole) ocspStatus(t *testing.T, cfg bootstrap.Config, cert, issuer *x509.Certificate) (int, int) {
	t.Helper()
	der, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	code, body := r.statusRequest(t, cfg, http.MethodPost, "/ocsp", der)
	if code != http.StatusOK {
		return code, -1
	}
	parsed, err := ocsp.ParseResponse(body, issuer)
	if err != nil {
		t.Fatal("OCSP response:", err)
	}
	return code, parsed.Status
}

// requireRootStatus fails the test unless the root CRL GET returns want and
// root OCSP answers revoked for the intermediate.
func (r *rootCRLRole) requireRootStatus(t *testing.T, cfg bootstrap.Config, want []byte) {
	t.Helper()
	if code, body := r.statusRequest(t, cfg, http.MethodGet, "/crl/root.der", nil); code != http.StatusOK || !bytes.Equal(body, want) {
		t.Fatalf("root CRL GET: HTTP %d, served the CRL that lists the intermediate: %v", code, bytes.Equal(body, want))
	}
	if code, state := r.ocspStatus(t, cfg, r.issuer.Certificate, r.issuer.Chain[0]); code != http.StatusOK || state != ocsp.Revoked {
		t.Fatalf("root OCSP for the intermediate: HTTP %d, status %d, want revoked", code, state)
	}
}

// requireStatusServedWithRevokedIntermediate fails the test unless, across
// periods Status probe periods, root status serves revoked and Status
// readiness stays up, and then the issuer CRL GET and leaf OCSP for leaf
// return 200, with leaf good.
func (r *rootCRLRole) requireStatusServedWithRevokedIntermediate(t *testing.T, cfg bootstrap.Config, revoked []byte, leaf *x509.Certificate, periods int) {
	t.Helper()
	// The Status probe runs every second.
	for end := time.Now().Add(time.Duration(periods)*time.Second + 500*time.Millisecond); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		r.requireRootStatus(t, cfg, revoked)
		if code := r.get(t, "http://"+cfg.HealthListen+"/readyz/status"); code != http.StatusOK {
			t.Fatalf("Status readiness: HTTP %d", code)
		}
	}
	if code, _ := r.statusRequest(t, cfg, http.MethodGet, "/crl/"+string(r.issuer.Metadata().ID)+".der", nil); code != http.StatusOK {
		t.Fatalf("issuer CRL GET: HTTP %d", code)
	}
	if code, state := r.ocspStatus(t, cfg, leaf, r.issuer.Certificate); code != http.StatusOK || state != ocsp.Good {
		t.Fatalf("leaf OCSP: HTTP %d, status %d", code, state)
	}
}

// readyOrders inserts a grant, an account and n ready orders as the database
// owner, and returns the order ids.
func (r *rootCRLRole) readyOrders(t *testing.T, n int) []string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.account = key
	jwk := jose.JSONWebKey{Key: &key.PublicKey}
	encoded, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	names, expires := r.cfg.CAServerNames, time.Now().Add(time.Hour)
	ids := make([]string, n)
	repo := pkipg.New()
	if err = platformpg.NewRunner(r.pool).Within(t.Context(), func(sc transaction.Scope) error {
		if err := repo.InsertGrant(sc, management.Grant{ID: "grant", Principal: domain.Principal{ID: "principal", Names: names, Usage: domain.ServerAuth, Directory: "server", Expires: expires}}); err != nil {
			return err
		}
		if err := repo.InsertAccount(sc, domain.Account{ID: "account", PrincipalID: "principal", Directory: "server", Key: encoded, Thumbprint: base64.RawURLEncoding.EncodeToString(thumbprint), Status: "valid"}); err != nil {
			return err
		}
		for i := range ids {
			// ACME order ids have 43 characters.
			ids[i] = fmt.Sprintf("%043d", i)
			if err := repo.InsertOrder(sc, domain.Order{ID: ids[i], AccountID: "account", Directory: "server", Names: names, Usage: domain.ServerAuth, Status: "ready", Expires: expires, Revision: 1, Challenges: []domain.Challenge{}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return ids
}

// finalize sends an ACME finalize request for the order, after a new-nonce
// request, and returns the status code.
func (r *rootCRLRole) finalize(t *testing.T, cfg bootstrap.Config, order string) int {
	t.Helper()
	response, err := r.acme.Get("https://" + cfg.CAListen + "/acme/server/new-nonce")
	if err != nil {
		t.Fatal("nonce request:", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("nonce request: HTTP %d", response.StatusCode)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: cfg.CAServerNames}, key)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(csr)})
	if err != nil {
		t.Fatal(err)
	}
	path := "/acme/server/finalize/" + order
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: r.account, KeyID: cfg.CAOrigin + "/acme/server/account/account"}}, (&jose.SignerOptions{}).WithHeader("url", cfg.CAOrigin+path).WithHeader("nonce", response.Header.Get("Replay-Nonce")))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	response, err = r.acme.Post("https://"+cfg.CAListen+path, "application/jose+json", strings.NewReader(jws.FullSerialize()))
	if err != nil {
		t.Fatal("finalize:", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return response.StatusCode
}

// TestCARoleKeepsStatusAndRefusesIssuanceOnceTheRootCRLListsItsIntermediate
// runs the composed ca role in lifecycle mode, replaces its root CRL file with
// a newer one that lists its own intermediate, restarts it with that file in
// lifecycle and legacy mode, and then starts it with files it must refuse.
func TestCARoleKeepsStatusAndRefusesIssuanceOnceTheRootCRLListsItsIntermediate(t *testing.T) {
	r := newRootCRLRole(t)
	orders := r.readyOrders(t, 4)
	original, err := os.ReadFile(r.cfg.CARootCRLFile)
	if err != nil {
		t.Fatal(err)
	}
	done, stop := r.start(t, r.cfg)
	r.waitServing(t, r.cfg, done)
	if code := r.finalize(t, r.cfg, orders[0]); code != http.StatusOK {
		t.Fatalf("finalize before the root CRL lists the intermediate: HTTP %d", code)
	}
	var leafDER []byte
	if err = r.pool.QueryRow(t.Context(), `SELECT der FROM pki_certificates WHERE order_id=$1`, orders[0]).Scan(&leafDER); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	revoked := r.signRootCRL(t, 2, now.Add(-time.Minute), now.Add(time.Hour), r.issuer.Certificate)
	r.replaceRootCRL(t, revoked)
	// One check period, plus up to one second for the check to run.
	deadline := time.Now().Add(2 * time.Second)
	for {
		code, body := r.statusRequest(t, r.cfg, http.MethodGet, "/crl/root.der", nil)
		if code == http.StatusOK && bytes.Equal(body, revoked) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("root CRL GET: HTTP %d without the replaced file two seconds after it was written", code)
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.requireStatusServedWithRevokedIntermediate(t, r.cfg, revoked, leaf, 3)
	if code := r.finalize(t, r.cfg, orders[1]); code != http.StatusServiceUnavailable {
		t.Fatalf("finalize once the root CRL lists the intermediate: HTTP %d, want 503", code)
	}
	stop()

	t.Run("restart in lifecycle mode", func(t *testing.T) {
		done, stop := r.start(t, r.cfg)
		defer stop()
		r.waitServing(t, r.cfg, done)
		r.requireStatusServedWithRevokedIntermediate(t, r.cfg, revoked, leaf, 2)
		if code := r.finalize(t, r.cfg, orders[2]); code != http.StatusServiceUnavailable {
			t.Fatalf("finalize after a restart: HTTP %d, want 503", code)
		}
	})
	t.Run("restart in legacy mode", func(t *testing.T) {
		legacy := r.cfg
		legacy.HealthListen = ""
		done, stop := r.start(t, legacy)
		defer stop()
		r.waitServing(t, legacy, done)
		r.requireRootStatus(t, legacy, revoked)
		if code := r.finalize(t, legacy, orders[3]); code != http.StatusServiceUnavailable {
			t.Fatalf("finalize in legacy mode: HTTP %d, want 503", code)
		}
	})
	for _, tc := range []struct {
		name string
		file []byte
		// want is the error that reading or accepting the file gives.
		want error
	}{
		{"a missing file", nil, pkicrypto.ErrIssuer},
		{"an invalid file", []byte("not a CRL"), pkicrypto.ErrIssuer},
		{"an expired file", r.signRootCRL(t, 3, now.Add(-2*time.Hour), now.Add(-time.Hour), r.issuer.Certificate), pkicrypto.ErrIssuer},
		{"a rolled-back file", original, statusapp.ErrDenied},
	} {
		t.Run("startup fails with "+tc.name, func(t *testing.T) {
			r.replaceRootCRL(t, tc.file)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if err := Run(ctx, "ca", r.cfg); !errors.Is(err, tc.want) {
				t.Fatalf("ca role returned %v, want %v", err, tc.want)
			}
		})
	}
	// The same configuration starts again once the file is the accepted one.
	r.replaceRootCRL(t, revoked)
	done, stop = r.start(t, r.cfg)
	defer stop()
	r.waitServing(t, r.cfg, done)
}
