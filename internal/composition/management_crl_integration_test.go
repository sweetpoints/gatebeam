//go:build integration

package composition

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"gatebeam/internal/modules/certificates/infrastructure/status"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/lifecycle"
	"gatebeam/internal/platform/secrets"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/tlsidentity"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestManagementStartsWithStoredCRL(t *testing.T) {
	testManagementCRLStartup(t, true)
}

func TestManagementRecoversWhenCRLFetchResumes(t *testing.T) {
	testManagementCRLStartup(t, false)
}

func testManagementCRLStartup(t *testing.T, stored bool) {
	t.Helper()
	p := testkit.Postgres(t)
	dsn, err := url.Parse(os.Getenv("GATEBEAM_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	params := dsn.Query()
	params.Set("search_path", p.Config().ConnConfig.RuntimeParams["search_path"])
	dsn.RawQuery = params.Encode()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	identity := filepath.Join(dir, "identity")
	if err := secrets.EnsureIdentity(identity); err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(cert, parent *x509.Certificate, k, signer *ecdsa.PrivateKey) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, k.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	now := time.Now().UTC()
	rootKey := key()
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	rootDER := issue(rootTemplate, rootTemplate, rootKey, rootKey)
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(serial int64, name string, usage x509.ExtKeyUsage) ([]byte, []byte) {
		t.Helper()
		k := key()
		der := issue(&x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, root, k, rootKey)
		raw, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return encode("CERTIFICATE", der), encode("EC PRIVATE KEY", raw)
	}
	list := func(number int64, serials ...int64) []byte {
		t.Helper()
		template := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: root.NotBefore, NextUpdate: now.Add(time.Minute)}
		for _, serial := range serials {
			template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: root.NotBefore})
		}
		der, err := x509.CreateRevocationList(rand.Reader, template, root, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return encode("X509 CRL", der)
	}
	serverCert, serverKey := leaf(2, "management.test", x509.ExtKeyUsageServerAuth)
	trust := encode("CERTIFICATE", rootDER)
	tlsCfg := tlsidentity.Config{
		CertificateFile: write("cert", serverCert), KeyFile: write("key", serverKey), TrustFile: write("trust", trust),
		CRLFile: write("crl", list(2, 3)), StateFile: filepath.Join(dir, "state"), NodeID: "/0", ClientNames: []string{"gateway.test"},
	}
	if _, err := tlsidentity.New(tlsCfg); err != nil {
		t.Fatal(err)
	}
	fresh := list(3)
	if stored {
		seed := tlsCfg
		seed.FetchCRL = func(context.Context) ([]byte, error) { return fresh, nil }
		if _, err := tlsidentity.New(seed); err != nil {
			t.Fatal(err)
		}
	}
	write("crl", list(1))

	var online atomic.Bool
	fetches := make(chan struct{}, 3)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case fetches <- struct{}{}:
		default:
		}
		if !online.Load() {
			http.Error(w, "status unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(fresh)
	}))
	defer source.Close()
	id := sha256.Sum256(root.Raw)
	fp := hex.EncodeToString(id[:])
	profile, err := json.Marshal([]status.Profile{{
		ID: "fixture", Fingerprints: []string{fp}, AllowedNetworks: []string{"127.0.0.1/32"}, ResolverServers: []string{"127.0.0.1:53"},
		CRLURLs: map[string]string{fp: source.URL + "/crl"}, OCSPURLs: map[string]string{fp: source.URL + "/ocsp"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	address := func() string {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	cfg := bootstrap.Config{
		Environment: "development", APIListen: address(), HealthListen: address(), IdentityFile: identity,
		DatabaseFile: write("database", []byte(dsn.String())), DrainSeconds: 1, CertificateStatusProfilesFile: write("profiles", profile),
		APITLSCertificateFile: tlsCfg.CertificateFile, APITLSKeyFile: tlsCfg.KeyFile, APITLSTrustFile: tlsCfg.TrustFile,
		APITLSCRLFile: tlsCfg.CRLFile, APITLSStateFile: tlsCfg.StateFile, APITLSClientNames: tlsCfg.ClientNames,
	}
	cfg.APIOrigin = "https://" + cfg.APIListen
	startupLog, err := os.Create(filepath.Join(dir, "startup.log"))
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = startupLog
	defer func() {
		os.Stderr = stderr
		startupLog.Close()
	}()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = Run(ctx, "api", cfg)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("management shutdown deadline")
		}
	}()
	select {
	case <-fetches:
	case <-done:
		t.Fatalf("management exited before CRL fetch: %v", runErr)
	case <-time.After(5 * time.Second):
		t.Fatal("management did not fetch CRL")
	}
	probe := &http.Client{Timeout: 300 * time.Millisecond}
	defer probe.CloseIdleConnections()
	response := func(c *http.Client, url string) (int, error) {
		r, err := c.Get(url)
		if err != nil {
			return 0, err
		}
		r.Body.Close()
		return r.StatusCode, nil
	}
	wait := func(path string, want int) {
		t.Helper()
		deadline := time.NewTimer(10 * time.Second)
		defer deadline.Stop()
		poll := time.NewTicker(30 * time.Millisecond)
		defer poll.Stop()
		for {
			select {
			case <-done:
				t.Fatalf("management exited while waiting for %s: %v", path, runErr)
			case <-deadline.C:
				t.Fatalf("%s did not return %d", path, want)
			case <-poll.C:
				if code, err := response(probe, "http://"+cfg.HealthListen+path); err == nil && code == want {
					return
				}
			}
		}
	}
	request := func(serial int64) (int, error) {
		t.Helper()
		cert, private := leaf(serial, "gateway.test", x509.ExtKeyUsageClientAuth)
		pair, err := tls.X509KeyPair(cert, private)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(root)
		client := &http.Client{Timeout: 600 * time.Millisecond, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "management.test", Certificates: []tls.Certificate{pair}},
		}}
		return response(client, "https://"+cfg.APIListen+"/auth/session")
	}
	if !stored {
		wait("/livez", http.StatusOK)
		wait("/readyz/management", http.StatusServiceUnavailable)
		if conn, err := net.DialTimeout("tcp", cfg.APIListen, time.Second); err == nil {
			conn.Close()
			t.Error("management API listener bound before CRL recovery")
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("API connection must be refused before CRL recovery: %v", err)
		}
		retryDeadline := time.NewTimer(5 * time.Second)
		defer retryDeadline.Stop()
		for range 2 {
			select {
			case <-fetches:
			case <-done:
				t.Fatalf("management exited during CRL outage: %v", runErr)
			case <-retryDeadline.C:
				t.Fatal("management did not retry the CRL fetch")
			}
		}
		resp, err := probe.Get("http://" + cfg.HealthListen + "/status")
		if err != nil {
			t.Fatal(err)
		}
		var health lifecycle.Snapshot
		err = json.NewDecoder(resp.Body).Decode(&health)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got := health.Details[lifecycle.ManagementStartupFailure]; got != "management_crl_unavailable" {
			t.Errorf("management startup class = %q, want management_crl_unavailable", got)
		}
		log, err := os.ReadFile(startupLog.Name())
		if err != nil {
			t.Fatal(err)
		}
		if count := strings.Count(string(log), tlsidentity.ErrStartupCRLUnavailable.Error()); count != 1 {
			t.Errorf("management startup refusal logged %d times, want once", count)
		}
		online.Store(true)
	}
	wait("/readyz/management", http.StatusOK)
	if code, err := request(4); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("management session response = %d, %v", code, err)
	}
	if code, err := request(3); err == nil {
		t.Fatalf("management answered a revoked client: %d", code)
	}
}
