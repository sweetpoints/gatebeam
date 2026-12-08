//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gatebeam-ca/internal/modules/pki/application"
	accountapp "gatebeam-ca/internal/modules/pki/application/acme"
	pkicrypto "gatebeam-ca/internal/modules/pki/infrastructure/crypto"
	josecrypto "gatebeam-ca/internal/modules/pki/infrastructure/jose"
	pkipg "gatebeam-ca/internal/modules/pki/infrastructure/postgres"
	"gatebeam-ca/internal/platform/postgres"
	"gatebeam-ca/internal/platform/testkit"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
)

// The requests statusRequests returns wait while another transaction holds
// an ACCESS EXCLUSIVE lock on these tables.
var statusTables = []string{"pki_crl_versions", "pki_status_certificates", "pki_root_crl_state"}

func TestStatusRequestsOnEveryRouteTakeAtMostStatusConnections(t *testing.T) {
	if postgres.StatusConnections < 1 || postgres.StatusConnections >= 8 || postgres.StatusConnections >= postgres.Connections {
		t.Fatalf("postgres.StatusConnections is %d, want at least 1, fewer than 8 and fewer than postgres.Connections (%d)",
			postgres.StatusConnections, postgres.Connections)
	}
	ca := startServedCA(t)
	if err := ca.acmeAnswers(); err != nil {
		t.Fatal("ACME before the status requests:", err)
	}
	requests := ca.statusRequests(t)
	for _, r := range requests {
		if err := r.do(false); err != nil {
			t.Fatal(err)
		}
	}

	pid, release := ca.lockTables(t, "ACCESS EXCLUSIVE", statusTables...)
	defer release()
	wait := sendEach(requests, postgres.Connections+postgres.StatusConnections)
	// Sample until a while after the first session waits or a deadline
	// passes, whichever comes first, and stop early once more wait than the
	// status connections allow.
	most := 0
	for start, first := time.Now(), (time.Time{}); most <= postgres.StatusConnections; time.Sleep(20 * time.Millisecond) {
		most = max(most, ca.waitingBehind(t, pid))
		if most > 0 && first.IsZero() {
			first = time.Now()
		}
		if !first.IsZero() && time.Since(first) > 2*time.Second || time.Since(start) > 5*time.Second {
			break
		}
	}
	acme := ca.acmeAnswers()
	after := ca.waitingBehind(t, pid)
	release()
	problems := wait()

	if most < 1 || most > postgres.StatusConnections {
		t.Errorf("%d database sessions waited for the locked status tables, want at least 1 and at most postgres.StatusConnections (%d)",
			most, postgres.StatusConnections)
	}
	if acme != nil {
		t.Error("ACME while status requests waited:", acme)
	}
	if after < 1 {
		t.Error("no database session was still waiting for the locked status tables after the ACME requests")
	}
	for _, p := range problems {
		t.Error(p)
	}
	if err := ca.acmeAnswers(); err != nil {
		t.Error("ACME after the status requests:", err)
	}
}

func TestACMEKeepsAllItsConnectionsWhileStatusRequestsWait(t *testing.T) {
	if postgres.Connections < 8 {
		t.Fatalf("postgres.Connections is %d, want at least 8", postgres.Connections)
	}
	ca := startServedCA(t)
	statusPID, releaseStatus := ca.lockTables(t, "ACCESS EXCLUSIVE", statusTables...)
	waitStatus := sendEach(ca.statusRequests(t), postgres.Connections+postgres.StatusConnections)
	defer func() { releaseStatus(); waitStatus() }()
	if n := ca.waitUntil(t, statusPID, func(n int) bool { return n >= postgres.StatusConnections }); n < postgres.StatusConnections {
		t.Fatalf("%d database sessions waited for the locked status tables, want at least postgres.StatusConnections (%d)", n, postgres.StatusConnections)
	}

	// Lock pki_nonces and send postgres.Connections-1 new-nonce requests
	// through a client whose timeout outlasts the lock.
	noncePID, releaseNonces := ca.lockTables(t, "SHARE", "pki_nonces")
	defer releaseNonces()
	pending := postgres.Connections - 1
	patient := &http.Client{Timeout: 30 * time.Second, Transport: ca.acmeClient.Transport}
	nonces := make(chan error, pending)
	for range pending {
		go func() { nonces <- ca.newNonce(patient) }()
	}
	if n := ca.waitUntil(t, noncePID, func(n int) bool { return n == pending }); n != pending {
		t.Fatalf("%d database sessions waited for the locked nonce table, want postgres.Connections-1 (%d)", n, pending)
	}

	if err := ca.directory(ca.acmeClient); err != nil {
		t.Fatal(err)
	}
	if n := ca.waitingBehind(t, noncePID); n != pending {
		t.Fatalf("%d database sessions waited for the locked nonce table after the directory request, want %d", n, pending)
	}
	if n := ca.waitingBehind(t, statusPID); n < postgres.StatusConnections {
		t.Fatalf("%d database sessions waited for the locked status tables after the directory request, want at least postgres.StatusConnections (%d)", n, postgres.StatusConnections)
	}
	releaseNonces()
	for range pending {
		if err := <-nonces; err != nil {
			t.Error(err)
		}
	}
}

func TestACMERevocationNeedsNoStatusConnection(t *testing.T) {
	ca := startServedCA(t)
	account, ref := ca.newAccount(t)
	certificate := ca.issue(t, ref)

	// Root status requests take every status connection.
	var root []statusRequest
	for _, r := range ca.statusRequests(t) {
		if r.root {
			root = append(root, r)
		}
	}
	pid, release := ca.lockTables(t, "ACCESS EXCLUSIVE", statusTables...)
	wait := sendEach(root, postgres.Connections+postgres.StatusConnections)
	defer func() { release(); wait() }()
	if n := ca.waitUntil(t, pid, func(n int) bool { return n >= postgres.StatusConnections }); n < postgres.StatusConnections {
		t.Fatalf("%d database sessions waited for the locked status tables, want at least postgres.StatusConnections (%d)", n, postgres.StatusConnections)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := account.Certificates.Revoke(ctx, legoacme.RevokeCertMessage{Certificate: base64.RawURLEncoding.EncodeToString(certificate)}); err != nil {
		t.Fatal("revoke-cert:", err)
	}
	if n := ca.waitingBehind(t, pid); n < postgres.StatusConnections {
		t.Fatalf("%d database sessions waited for the locked status tables after the revocation, want at least postgres.StatusConnections (%d)", n, postgres.StatusConnections)
	}
}

// servedCA is a CA started with `gatebeam-ca serve` through run, and the
// test's own pool on the same database schema.
type servedCA struct {
	db           *pgxpool.Pool
	dir          string
	cfg          config
	issuerID     string
	root, issuer *x509.Certificate
	acmeClient   *http.Client
	statusClient *http.Client
}

// startServedCA initializes revocation continuity in a new schema,
// bootstraps a root and an issuer, starts `gatebeam-ca serve` with ACME and
// status listeners on loopback addresses, and returns once the ACME directory
// answers 200. The test's cleanup stops the CA.
func startServedCA(t *testing.T) *servedCA {
	t.Helper()
	db := testkit.Postgres(t)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	t.Cleanup(cancel)
	base, err := url.Parse(os.Getenv("GATEBEAM_CA_TEST_DATABASE_URL"))
	if err != nil || base.Scheme == "" {
		t.Fatal("test database URL syntax is required")
	}
	params := base.Query()
	params.Set("search_path", db.Config().ConnConfig.RuntimeParams["search_path"])
	base.RawQuery = params.Encode()

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := os.Mkdir(filepath.Join(dir, "continuity"), 0700); err != nil {
		t.Fatal(err)
	}
	c := config{
		DatabaseFile:   write("owner.dsn", []byte(base.String())),
		ContinuityFile: filepath.Join(dir, "continuity", "revocations"),
		ServerNames:    []string{"fixture.internal.test"}, ClientNames: []string{"client.internal.test"},
		ValidationNetworks: []string{"10.23.3.0/24"},
	}
	if err := run(ctx, []string{"initialize-continuity", "-database-file", c.DatabaseFile, "-continuity-file", c.ContinuityFile}, io.Discard); err != nil {
		t.Fatal(err)
	}
	c.Listen, c.StatusListen = unusedAddress(t), unusedAddress(t)
	for c.StatusListen == c.Listen {
		c.StatusListen = unusedAddress(t)
	}
	c.Origin, c.StatusOrigin = "https://"+c.Listen, "http://"+c.StatusListen
	offline, online := filepath.Join(dir, "offline"), filepath.Join(dir, "online")
	if err := run(ctx, []string{"bootstrap", "-offline", offline, "-online", online,
		"-root-name", "Fixture root", "-issuer-name", "Fixture issuer", "-status-origin", c.StatusOrigin}, io.Discard); err != nil {
		t.Fatal(err)
	}
	c.IssuerFile = filepath.Join(online, "issuer.pem")
	c.RootFile = filepath.Join(online, "root.pem")
	c.SignerFile = filepath.Join(online, "issuer.age")
	c.IdentityFile = filepath.Join(online, "identity.agekey")
	c.RootCRLFile = filepath.Join(online, "root.crl.der")
	c.RootOCSPCertificateFile = filepath.Join(online, "root-ocsp.pem")
	c.RootOCSPSignerFile = filepath.Join(online, "root-ocsp.age")

	root, issuer := readCert(t, c.RootFile), readCert(t, c.IssuerFile)
	keyPEM, err := os.ReadFile(filepath.Join(offline, "root-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("missing root key")
	}
	rootKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	transportKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		Subject: pkix.Name{CommonName: "CA transport fixture"}, SerialNumber: big.NewInt(2),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, root, &transportKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(transportKey)
	if err != nil {
		t.Fatal(err)
	}
	c.TLSCertificateFile = write("transport.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	c.TLSKeyFile = write("transport-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	servePath := write("serve.json", data)

	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "-config", servePath}, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("CA service:", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("CA did not shut down")
		}
	})
	trust := x509.NewCertPool()
	trust.AddCert(root)
	sum := sha256.Sum256(issuer.Raw)
	ca := &servedCA{
		db: db, dir: dir, cfg: c, issuerID: hex.EncodeToString(sum[:]),
		root: root, issuer: issuer,
		acmeClient: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
		}},
		statusClient: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
	}
	t.Cleanup(ca.acmeClient.CloseIdleConnections)
	t.Cleanup(ca.statusClient.CloseIdleConnections)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		r, err := ca.acmeClient.Get(ca.cfg.Origin + "/acme/server/directory")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatal("CA service exited while starting:", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("CA ACME directory did not answer 200:", err)
		}
	}
	return ca
}

// acmeAnswers requests the ACME directory and, once it answers 200, a new
// nonce, and returns the first error.
func (ca *servedCA) acmeAnswers() error {
	if err := ca.directory(ca.acmeClient); err != nil {
		return err
	}
	return ca.newNonce(ca.acmeClient)
}

// directory requests the server directory through client and returns an
// error unless it answers 200.
func (ca *servedCA) directory(client *http.Client) error {
	r, err := client.Get(ca.cfg.Origin + "/acme/server/directory")
	if err != nil {
		return fmt.Errorf("ACME directory request: %w", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("ACME directory answered HTTP %d", r.StatusCode)
	}
	return nil
}

// newNonce requests a nonce through client and returns an error unless the
// answer is a 200 that carries a Replay-Nonce.
func (ca *servedCA) newNonce(client *http.Client) error {
	r, err := client.Head(ca.cfg.Origin + "/acme/server/new-nonce")
	if err != nil {
		return fmt.Errorf("ACME new-nonce request: %w", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("Replay-Nonce") == "" {
		return fmt.Errorf("ACME new-nonce answered HTTP %d with Replay-Nonce %q", r.StatusCode, r.Header.Get("Replay-Nonce"))
	}
	return nil
}

// newAccount registers an account in the server directory with an EAB
// credential from the authorize and issue-eab commands, and returns a client
// signed in to it and its reference.
func (ca *servedCA) newAccount(t *testing.T) (*api.Core, accountapp.AccountRef) {
	t.Helper()
	recipient, err := os.ReadFile(filepath.Join(filepath.Dir(ca.cfg.IdentityFile), "recipient.txt"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config{
		DatabaseFile: ca.cfg.DatabaseFile, ContinuityFile: ca.cfg.ContinuityFile, Origin: ca.cfg.Origin,
		Recipient: strings.TrimSpace(string(recipient)), ServerNames: ca.cfg.ServerNames, ClientNames: ca.cfg.ClientNames,
	})
	if err != nil {
		t.Fatal(err)
	}
	adminPath := filepath.Join(ca.dir, "admin.json")
	if err := os.WriteFile(adminPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"authorize", "-config", adminPath, "-directory", "server", "-names", ca.cfg.ServerNames[0],
		"-expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, &out); err != nil {
		t.Fatal("authorize:", err)
	}
	var grant application.Grant
	if err := json.NewDecoder(&out).Decode(&grant); err != nil || grant.ID == "" {
		t.Fatal("missing grant", err)
	}
	eabPath := filepath.Join(ca.dir, "eab.json")
	if err := run(t.Context(), []string{"issue-eab", "-config", adminPath, "-grant", grant.ID, "-output", eabPath}, io.Discard); err != nil {
		t.Fatal("issue-eab:", err)
	}
	data, err = os.ReadFile(eabPath)
	if err != nil {
		t.Fatal(err)
	}
	var binding application.EABCredentials
	if err := json.Unmarshal(data, &binding); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := api.New(ca.acmeClient, "gatebeam-ca-test", ca.cfg.Origin+"/acme/server/directory", "", key)
	if err != nil {
		t.Fatal(err)
	}
	account, err := client.Accounts.NewEAB(t.Context(), legoacme.Account{TermsOfServiceAgreed: true}, binding.KeyID, binding.HMAC)
	if err != nil {
		t.Fatal("new-account:", err)
	}
	jwk, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	public, err := (josecrypto.Crypto{}).PublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return client, accountapp.AccountRef{
		Directory: "server", ID: strings.TrimPrefix(account.Location, ca.cfg.Origin+"/acme/server/account/"), Thumbprint: public.Thumbprint,
	}
}

// issue issues the account a certificate for the first server name, through
// an order service on the test's pool whose HTTP-01 validation always
// passes, and returns the certificate's DER.
func (ca *servedCA) issue(t *testing.T, ref accountapp.AccountRef) []byte {
	t.Helper()
	issuer, err := pkicrypto.LoadIssuer(pkicrypto.Config{
		CertificateFile: ca.cfg.IssuerFile, RootFile: ca.cfg.RootFile,
		SignerFile: ca.cfg.SignerFile, IdentityFile: ca.cfg.IdentityFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	orders := accountapp.NewOrders(postgres.NewRunner(ca.db), pkipg.New(), pkicrypto.Random{}, passingHTTP01{}, pkicrypto.OrderSigner{Issuer: issuer}, nil)
	names := ca.cfg.ServerNames[:1]
	order, err := orders.NewOrder(t.Context(), ref, names)
	if err != nil {
		t.Fatal(err)
	}
	if order, err = orders.Challenge(t.Context(), ref, order.ID, order.Challenges[0].ID); err != nil || order.Status != "ready" {
		t.Fatal("order not ready:", order.Status, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orders.Finalize(t.Context(), ref, order.ID, csr); err != nil {
		t.Fatal(err)
	}
	certificate, err := orders.Certificate(t.Context(), ref, order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return certificate.DER
}

type passingHTTP01 struct{}

func (passingHTTP01) Validate(context.Context, string, string, string) error { return nil }

// statusRequest is one kind of certificate status request, with the check a
// 200 answer must pass. root marks the kinds that the root answers for, and
// ocspRoute the kinds sent to an OCSP route.
type statusRequest struct {
	name            string
	root, ocspRoute bool
	send            func() (*http.Response, error)
	check           func(body []byte) error
}

// do sends the request once and returns an error unless the answer is a 200
// whose body passes the check or, when accept503 is set, a 503 that on an
// OCSP route carries an OCSP tryLater response.
func (r statusRequest) do(accept503 bool) error {
	resp, err := r.send()
	if err != nil {
		return fmt.Errorf("%s: %w", r.name, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s: %w", r.name, err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		err = r.check(body)
	case resp.StatusCode == http.StatusServiceUnavailable && accept503 && r.ocspRoute:
		var answer ocsp.ResponseError
		if _, e := ocsp.ParseResponse(body, nil); !errors.As(e, &answer) || answer.Status != ocsp.TryLater {
			err = fmt.Errorf("HTTP 503 without an OCSP tryLater response: %v", e)
		}
	case resp.StatusCode == http.StatusServiceUnavailable && accept503:
	default:
		err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", r.name, err)
	}
	return nil
}

// statusRequests returns one request of each of these kinds, which together
// reach every route that pki.NewServer registers for StatusHandler: the issuer
// CRL, leaf OCSP over POST and over GET, root OCSP over POST and the root CRL.
// Leaf OCSP asks about a random serial that the CA has not issued, and root
// OCSP about the issuer certificate. Each check passes a CRL that crlBody
// accepts, or an OCSP response that ocspBody accepts with status unknown for
// the leaf and good for the intermediate, from the intermediate (issuer CRL,
// leaf OCSP) or the root (root OCSP, root CRL).
func (ca *servedCA) statusRequests(t *testing.T) []statusRequest {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1))}, ca.issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ocsp.CreateRequest(ca.issuer, ca.root, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) func() (*http.Response, error) {
		return func() (*http.Response, error) { return ca.statusClient.Get(ca.cfg.StatusOrigin + path) }
	}
	post := func(body []byte) func() (*http.Response, error) {
		return func() (*http.Response, error) {
			return ca.statusClient.Post(ca.cfg.StatusOrigin+"/ocsp", "application/ocsp-request", bytes.NewReader(body))
		}
	}
	return []statusRequest{
		{name: "issuer CRL", send: get("/crl/" + ca.issuerID + ".der"), check: crlBody(ca.issuer)},
		{name: "leaf OCSP POST", ocspRoute: true, send: post(leaf), check: ocspBody(ca.issuer, ocsp.Unknown)},
		{name: "leaf OCSP GET", ocspRoute: true, send: get("/ocsp/" + url.PathEscape(base64.StdEncoding.EncodeToString(leaf))), check: ocspBody(ca.issuer, ocsp.Unknown)},
		{name: "root OCSP", root: true, ocspRoute: true, send: post(root), check: ocspBody(ca.root, ocsp.Good)},
		{name: "root CRL", root: true, send: get("/crl/root.der"), check: crlBody(ca.root)},
	}
}

// crlBody returns a check that passes a CRL that issuer signed.
func crlBody(issuer *x509.Certificate) func([]byte) error {
	return func(body []byte) error {
		list, err := x509.ParseRevocationList(body)
		if err != nil {
			return err
		}
		return list.CheckSignatureFrom(issuer)
	}
}

// ocspBody returns a check that passes a successful OCSP response with the
// status, signed by a responder certificate that the response carries and
// issuer signed.
func ocspBody(issuer *x509.Certificate, status int) func([]byte) error {
	return func(body []byte) error {
		r, err := ocsp.ParseResponse(body, issuer)
		if err != nil {
			return err
		}
		if r.Certificate == nil {
			return errors.New("OCSP response without a responder certificate")
		}
		if r.Status != status {
			return fmt.Errorf("OCSP status %d, want %d", r.Status, status)
		}
		return nil
	}
}

// sendEach starts n copies of each request at once. The returned wait
// returns, once every copy has finished, the error of each copy whose do,
// with accept503 set, returned one.
func sendEach(requests []statusRequest, n int) (wait func() []error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var problems []error
	for _, r := range requests {
		for range n {
			wg.Go(func() {
				if err := r.do(true); err != nil {
					mu.Lock()
					problems = append(problems, err)
					mu.Unlock()
				}
			})
		}
	}
	return func() []error {
		wg.Wait()
		return problems
	}
}

// lockTables locks the tables in mode, in a transaction on the test's pool,
// and returns the backend pid of that transaction's session and a release
// that rolls it back. The test's cleanup also runs release.
func (ca *servedCA) lockTables(t *testing.T, mode string, tables ...string) (pid int32, release func()) {
	t.Helper()
	tx, err := ca.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = tx.Rollback(context.Background()) }) }
	t.Cleanup(release)
	names := make([]string, len(tables))
	for i, table := range tables {
		names[i] = pgx.Identifier{table}.Sanitize()
	}
	if _, err := tx.Exec(t.Context(), "LOCK TABLE "+strings.Join(names, ", ")+" IN "+mode+" MODE"); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(t.Context(), "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid, release
}

// waitingBehind returns how many database sessions wait for the transaction
// of session pid, directly or behind another session that waits for it.
func (ca *servedCA) waitingBehind(t *testing.T, pid int32) int {
	t.Helper()
	var n int
	if err := ca.db.QueryRow(t.Context(), `WITH RECURSIVE queued(pid) AS (
		SELECT a.pid FROM pg_stat_activity a WHERE $1::integer = ANY(pg_blocking_pids(a.pid))
		UNION
		SELECT a.pid FROM pg_stat_activity a JOIN queued q ON q.pid = ANY(pg_blocking_pids(a.pid))
	) SELECT count(*) FROM queued`, pid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// waitUntil polls waitingBehind(pid) until done accepts the count or a fixed
// deadline passes, and returns the last count.
func (ca *servedCA) waitUntil(t *testing.T, pid int32, done func(int) bool) int {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		n := ca.waitingBehind(t, pid)
		if done(n) || time.Now().After(end) {
			return n
		}
	}
}
