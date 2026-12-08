//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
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

	"gatebeam-ca/internal/modules/pki/application"
	acmeapp "gatebeam-ca/internal/modules/pki/application/acme"
	"gatebeam-ca/internal/platform/testkit"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ocsp"
)

func TestStandaloneCA(t *testing.T) {
	t.Run("separate logins", func(t *testing.T) { testStandaloneCA(t, false) })
	t.Run("shared database owner", func(t *testing.T) { testStandaloneCA(t, true) })
}

func testStandaloneCA(t *testing.T, sharedLogin bool) {
	db := testkit.Postgres(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	base, err := url.Parse(os.Getenv("GATEBEAM_CA_TEST_DATABASE_URL"))
	if err != nil || base.Scheme == "" {
		t.Fatal("test database URL syntax is required")
	}
	params := base.Query()
	schema := db.Config().ConnConfig.RuntimeParams["search_path"]
	params.Set("search_path", schema)
	base.RawQuery = params.Encode()

	dir := t.TempDir()
	continuityDir := filepath.Join(dir, "continuity")
	if err := os.Mkdir(continuityDir, 0700); err != nil {
		t.Fatal(err)
	}
	continuity := filepath.Join(continuityDir, "revocations")
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	login := func(suffix string) string {
		t.Helper()
		name := pgx.Identifier{schema + "_" + suffix}.Sanitize()
		if _, err := db.Exec(ctx, "CREATE ROLE "+name+" LOGIN PASSWORD 'owned-fixture-only'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := db.Exec(context.Background(), "DROP OWNED BY "+name+"; DROP ROLE "+name); err != nil {
				t.Error(err)
			}
		})
		u := *base
		u.User = url.UserPassword(schema+"_"+suffix, "owned-fixture-only")
		return write(suffix+".dsn", []byte(u.String()))
	}
	ownerDSN := write("owner.dsn", []byte(base.String()))
	if err := run(ctx, []string{"initialize-continuity", "-database-file", ownerDSN, "-continuity-file", continuity}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"initialize-continuity", "-database-file", ownerDSN, "-continuity-file", continuity}, io.Discard); err == nil {
		t.Fatal("initialization replaced the continuity checkpoint")
	}
	runtimeDSN, operatorDSN, operatorID := ownerDSN, ownerDSN, base.User.Username()
	if !sharedLogin {
		operatorID = schema + "_admin"
		runtimeDSN, operatorDSN = login("runtime"), login("admin")
		grants, err := os.ReadFile(filepath.Join("..", "..", "internal", "platform", "testkit", "ca-privileges.sql"))
		if err != nil {
			t.Fatal(err)
		}
		privileges := strings.NewReplacer(
			"__fixture_schema__", pgx.Identifier{schema}.Sanitize(),
			"fixture_ca_issuer", pgx.Identifier{schema + "_runtime"}.Sanitize(),
			"fixture_ca_operator", pgx.Identifier{schema + "_admin"}.Sanitize(),
		).Replace(string(grants))
		if _, err := db.Exec(ctx, privileges); err != nil {
			t.Fatal(err)
		}
	}
	addr, statusAddr := unusedAddress(t), unusedAddress(t)
	if addr == statusAddr {
		statusAddr = unusedAddress(t)
	}
	c := config{
		DatabaseFile: runtimeDSN, ContinuityFile: continuity,
		Listen: addr, Origin: "https://" + addr,
		StatusListen: statusAddr, StatusOrigin: "http://" + statusAddr,
		ServerNames: []string{"fixture.internal.test"}, ClientNames: []string{"client.internal.test"},
		ValidationNetworks: []string{"10.23.3.0/24"},
	}
	offline := filepath.Join(dir, "offline")
	online := filepath.Join(dir, "online")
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

	root := readCert(t, c.RootFile)
	keyPEM, err := os.ReadFile(filepath.Join(offline, "root-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	signer, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	transportKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		Subject: pkix.Name{CommonName: "CA transport fixture"}, SerialNumber: big.NewInt(2),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &transportKey.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(transportKey)
	if err != nil {
		t.Fatal(err)
	}
	c.TLSCertificateFile = write("transport.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	c.TLSKeyFile = write("transport-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	encodeConfig := func(name string, c config) string {
		t.Helper()
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, data)
	}
	servePath := encodeConfig("serve.json", c)
	recipient, err := os.ReadFile(filepath.Join(online, "recipient.txt"))
	if err != nil {
		t.Fatal(err)
	}
	admin := config{
		DatabaseFile: operatorDSN, ContinuityFile: continuity, Origin: c.Origin,
		Recipient: strings.TrimSpace(string(recipient)), ServerNames: c.ServerNames, ClientNames: c.ClientNames,
	}
	adminPath := encodeConfig("admin.json", admin)
	var response bytes.Buffer
	authorize := []string{"authorize", "-config", adminPath, "-directory", "server", "-names", c.ServerNames[0],
		"-expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if err := run(ctx, authorize, &response); err != nil {
		t.Fatal("authorize:", err)
	}
	var grant application.Grant
	if err := json.NewDecoder(&response).Decode(&grant); err != nil || grant.ID == "" {
		t.Fatal("missing grant", err)
	}
	eabPath := filepath.Join(dir, "eab.json")
	if err := run(ctx, []string{"issue-eab", "-config", adminPath, "-grant", grant.ID, "-output", eabPath}, io.Discard); err != nil {
		t.Fatal("issue EAB:", err)
	}
	if !sharedLogin {
		if err := run(ctx, []string{"inspect", "-config", servePath}, io.Discard); err == nil {
			t.Fatal("runtime login acquired administration access")
		}
		// Enrollment commands also work when the login can assume issuance permissions.
		issuerLogin := pgx.Identifier{schema + "_runtime"}.Sanitize()
		operatorLogin := pgx.Identifier{schema + "_admin"}.Sanitize()
		if _, err := db.Exec(ctx, "GRANT "+issuerLogin+" TO "+operatorLogin+" WITH INHERIT FALSE, SET TRUE"); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"inspect", "-config", adminPath}, io.Discard); err != nil {
			t.Fatal("operator login with SET-reachable signing privileges was rejected", err)
		}
		if _, err := db.Exec(ctx, "REVOKE "+issuerLogin+" FROM "+operatorLogin); err != nil {
			t.Fatal(err)
		}
	}
	auditActors := 0
	if err := db.QueryRow(ctx, "SELECT count(*) FROM audit WHERE actor_id=$1", operatorID).Scan(&auditActors); err != nil || auditActors != 2 {
		t.Fatal("management audit missing", err)
	}

	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "-config", servePath}, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("CA service:", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("CA did not shut down")
		}
	})
	trust := x509.NewCertPool()
	trust.AddCert(root)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()
	directory := c.Origin + "/acme/server/directory"
	for range 100 {
		r, err := client.Get(directory)
		if err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	eabFile, err := os.Open(eabPath)
	if err != nil {
		t.Fatal(err)
	}
	defer eabFile.Close()
	var binding application.EABCredentials
	if err := json.NewDecoder(eabFile).Decode(&binding); err != nil {
		t.Fatal(err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lego, err := api.New(client, "gatebeam-ca-test", directory, "", accountKey)
	if err != nil {
		t.Fatal("Lego directory:", err)
	}
	if _, err := lego.Accounts.NewEAB(ctx, legoacme.Account{TermsOfServiceAgreed: true}, binding.KeyID, binding.HMAC); err != nil {
		t.Fatal("Lego EAB registration:", err)
	}
	if err := run(ctx, []string{"inspect", "-config", adminPath}, io.Discard); err != nil {
		t.Fatal("inspect:", err)
	}
	issuer := readCert(t, c.IssuerFile)
	ocspRequest, err := ocsp.CreateRequest(issuer, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	statusClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer statusClient.CloseIdleConnections()
	r, err := statusClient.Post(c.StatusOrigin+"/ocsp", "application/ocsp-request", bytes.NewReader(ocspRequest))
	body := readResponse(t, r, err)
	status, err := ocsp.ParseResponseForCert(body, issuer, root)
	if err != nil || status.Status != ocsp.Good {
		t.Fatal("invalid OCSP result:", err)
	}
	r, err = statusClient.Get(c.StatusOrigin + "/crl/root.der")
	crl, err := x509.ParseRevocationList(readResponse(t, r, err))
	if err != nil || crl.CheckSignatureFrom(root) != nil {
		t.Fatal("invalid root CRL:", err)
	}
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	return addr
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("missing certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func readResponse(t *testing.T, r *http.Response, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatal("unexpected HTTP status:", r.Status)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestServedNewOrdersDeleteDeadOrdersAndRefuseANewOrderPastTheDefaultLimits
// runs the serve command with the runtime login of ca-privileges.sql, registers
// one account through it with lego, and then makes only lego new-order calls.
func TestServedNewOrdersDeleteDeadOrdersAndRefuseANewOrderPastTheDefaultLimits(t *testing.T) {
	db := testkit.Postgres(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	base, err := url.Parse(os.Getenv("GATEBEAM_CA_TEST_DATABASE_URL"))
	if err != nil || base.Scheme == "" {
		t.Fatal("test database URL syntax is required")
	}
	params := base.Query()
	schema := db.Config().ConnConfig.RuntimeParams["search_path"]
	params.Set("search_path", schema)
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
	login := func(suffix string) string {
		t.Helper()
		name := pgx.Identifier{schema + "_" + suffix}.Sanitize()
		if _, err := db.Exec(ctx, "CREATE ROLE "+name+" LOGIN PASSWORD 'owned-fixture-only'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := db.Exec(context.Background(), "DROP OWNED BY "+name+"; DROP ROLE "+name); err != nil {
				t.Error(err)
			}
		})
		u := *base
		u.User = url.UserPassword(schema+"_"+suffix, "owned-fixture-only")
		return write(suffix+".dsn", []byte(u.String()))
	}
	continuityDir := filepath.Join(dir, "continuity")
	if err := os.Mkdir(continuityDir, 0700); err != nil {
		t.Fatal(err)
	}
	continuity := filepath.Join(continuityDir, "revocations")
	if err := run(ctx, []string{"initialize-continuity", "-database-file", write("owner.dsn", []byte(base.String())), "-continuity-file", continuity}, io.Discard); err != nil {
		t.Fatal(err)
	}
	runtimeDSN, operatorDSN := login("runtime"), login("admin")
	grants, err := os.ReadFile(filepath.Join("..", "..", "internal", "platform", "testkit", "ca-privileges.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, strings.NewReplacer(
		"__fixture_schema__", pgx.Identifier{schema}.Sanitize(),
		"fixture_ca_issuer", pgx.Identifier{schema + "_runtime"}.Sanitize(),
		"fixture_ca_operator", pgx.Identifier{schema + "_admin"}.Sanitize(),
	).Replace(string(grants))); err != nil {
		t.Fatal(err)
	}
	addr, statusAddr := unusedAddress(t), unusedAddress(t)
	if addr == statusAddr {
		statusAddr = unusedAddress(t)
	}
	c := config{
		DatabaseFile: runtimeDSN, ContinuityFile: continuity,
		Listen: addr, Origin: "https://" + addr,
		StatusListen: statusAddr, StatusOrigin: "http://" + statusAddr,
		ServerNames: []string{"fixture.internal.test"}, ClientNames: []string{"client.internal.test"},
		ValidationNetworks: []string{"10.23.3.0/24"},
	}
	offline, online := filepath.Join(dir, "offline"), filepath.Join(dir, "online")
	if err := run(ctx, []string{"bootstrap", "-offline", offline, "-online", online,
		"-root-name", "Fixture root", "-issuer-name", "Fixture issuer", "-status-origin", c.StatusOrigin}, io.Discard); err != nil {
		t.Fatal(err)
	}
	c.IssuerFile, c.RootFile = filepath.Join(online, "issuer.pem"), filepath.Join(online, "root.pem")
	c.SignerFile, c.IdentityFile = filepath.Join(online, "issuer.age"), filepath.Join(online, "identity.agekey")
	c.RootCRLFile = filepath.Join(online, "root.crl.der")
	c.RootOCSPCertificateFile, c.RootOCSPSignerFile = filepath.Join(online, "root-ocsp.pem"), filepath.Join(online, "root-ocsp.age")
	root := readCert(t, c.RootFile)
	keyPEM, err := os.ReadFile(filepath.Join(offline, "root-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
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
	encode := func(name string, c config) string {
		t.Helper()
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, data)
	}
	recipient, err := os.ReadFile(filepath.Join(online, "recipient.txt"))
	if err != nil {
		t.Fatal(err)
	}
	adminPath := encode("admin.json", config{
		DatabaseFile: operatorDSN, ContinuityFile: continuity, Origin: c.Origin,
		Recipient: strings.TrimSpace(string(recipient)), ServerNames: c.ServerNames, ClientNames: c.ClientNames,
	})
	var response bytes.Buffer
	if err := run(ctx, []string{"authorize", "-config", adminPath, "-directory", "server", "-names", c.ServerNames[0],
		"-expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, &response); err != nil {
		t.Fatal("authorize:", err)
	}
	var grant application.Grant
	if err := json.NewDecoder(&response).Decode(&grant); err != nil || grant.ID == "" {
		t.Fatal("missing grant", err)
	}
	eabPath := filepath.Join(dir, "eab.json")
	if err := run(ctx, []string{"issue-eab", "-config", adminPath, "-grant", grant.ID, "-output", eabPath}, io.Discard); err != nil {
		t.Fatal("issue EAB:", err)
	}
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "-config", encode("serve.json", c)}, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("CA service:", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("CA did not shut down")
		}
	})
	trust := x509.NewCertPool()
	trust.AddCert(root)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()
	directory := c.Origin + "/acme/server/directory"
	for range 100 {
		r, err := client.Get(directory)
		if err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	eab, err := os.ReadFile(eabPath)
	if err != nil {
		t.Fatal(err)
	}
	var binding application.EABCredentials
	if err := json.Unmarshal(eab, &binding); err != nil {
		t.Fatal(err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lego, err := api.New(client, "gatebeam-ca-test", directory, "", accountKey)
	if err != nil {
		t.Fatal("Lego directory:", err)
	}
	account, err := lego.Accounts.NewEAB(ctx, legoacme.Account{TermsOfServiceAgreed: true}, binding.KeyID, binding.HMAC)
	if err != nil {
		t.Fatal("Lego EAB registration:", err)
	}
	accountID := account.Location[strings.LastIndex(account.Location, "/")+1:]

	// seed stores n invalid orders of the account, whose dead-order retention
	// ended a day ago, as the database owner.
	seed := func(n int) {
		t.Helper()
		created := time.Now().Add(-acmeapp.DeadOrderRetention - 24*time.Hour)
		if _, err := db.Exec(ctx, `INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision,created_at)
			SELECT 'dead-'||gen_random_uuid(),$1,'server','{fixture.internal.test}','serverAuth','invalid',$3,'[]',1,$3
			FROM generate_series(1,$2)`, accountID, n, created); err != nil {
			t.Fatal(err)
		}
	}
	// dead counts the stored orders that are not valid and are older than the
	// dead-order retention.
	dead := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM pki_orders WHERE status<>'valid' AND created_at<$1`, time.Now().Add(-acmeapp.DeadOrderRetention)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	backlog := 2*acmeapp.DeadOrderBatch + 3
	seed(backlog)
	for i := range acmeapp.OrdersPerWindow {
		seed(1)
		if _, err := lego.Orders.New(ctx, c.ServerNames, nil); err != nil {
			t.Fatalf("new-order %d: %v", i+1, err)
		}
		backlog = max(0, backlog+1-acmeapp.DeadOrderBatch)
		if n := dead(); n != backlog {
			t.Fatalf("after new-order %d, %d dead orders older than seven days are stored, want %d", i+1, n, backlog)
		}
	}
	_, err = lego.Orders.New(ctx, c.ServerNames, nil)
	if _, ok := errors.AsType[*legoacme.RateLimitedError](err); !ok {
		t.Fatal("new-order past the default limits:", err)
	}
	var stored int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pki_orders WHERE account_id=$1`, accountID).Scan(&stored); err != nil || stored != acmeapp.OrdersPerWindow {
		t.Fatalf("%d orders stored, want %d (%v)", stored, acmeapp.OrdersPerWindow, err)
	}
}
