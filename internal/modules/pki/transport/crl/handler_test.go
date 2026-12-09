package crltransport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"gatebeam/internal/modules/pki/domain"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type storedCRL []byte

func (c storedCRL) CRL(context.Context, domain.IssuerID) ([]byte, error) { return c, nil }

// signedCRL returns a CRL whose nextUpdate is the given time from now.
func signedCRL(t *testing.T, untilNextUpdate time.Duration) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CRL max-age test issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(untilNextUpdate)}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// maxAge serves a CRL GET from the handler over crl and returns the
// Cache-Control max-age.
func maxAge(t *testing.T, crl []byte) int {
	t.Helper()
	rec := httptest.NewRecorder()
	New(storedCRL(crl)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/crl/"+strings.Repeat("a", 64)+".der", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("CRL GET: HTTP %d", rec.Code)
	}
	value, ok := strings.CutPrefix(rec.Header().Get("Cache-Control"), "public, max-age=")
	if !ok {
		t.Fatalf("Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
	seconds, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return seconds
}

func TestIssuerCRLMaxAgeEndsByItsNextUpdate(t *testing.T) {
	if seconds := maxAge(t, signedCRL(t, 120*time.Second)); seconds > 120 || seconds < 110 {
		t.Fatalf("max-age %d for a CRL whose nextUpdate is 120 s away", seconds)
	}
	if seconds := maxAge(t, signedCRL(t, time.Hour)); seconds != 300 {
		t.Fatalf("max-age %d for a CRL whose nextUpdate is an hour away, want 300", seconds)
	}
}
