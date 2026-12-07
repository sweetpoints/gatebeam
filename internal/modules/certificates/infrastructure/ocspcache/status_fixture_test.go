package ocspcache_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"gatebeam/internal/modules/certificates"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"golang.org/x/crypto/ocsp"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// statusCA is an issuing certificate authority that signs the OCSP responses
// for the certificates it issued.
type statusCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newStatusCA(t *testing.T, name string) *statusCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &statusCA{cert: cert, key: key}
}

// request is the OCSP request for the certificate with this serial number.
func (ca *statusCA) request(t *testing.T, serial int64) []byte {
	t.Helper()
	der, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(serial)}, ca.cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// good is a signed response that the certificate with this serial number is
// good, from a minute ago until an hour from now.
func (ca *statusCA) good(t *testing.T, serial int64) []byte {
	t.Helper()
	now := time.Now()
	der, err := ocsp.CreateResponse(ca.cert, ca.cert, ocsp.Response{SerialNumber: big.NewInt(serial), Status: ocsp.Good, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// issuedCert is a certificate that a statusCA issued: the OCSP request for it
// and a good response to that request.
type issuedCert struct {
	ca            *statusCA
	request, good []byte
}

func newIssuedCert(t *testing.T, issuer string, serial int64) issuedCert {
	t.Helper()
	ca := newStatusCA(t, issuer)
	return issuedCert{ca: ca, request: ca.request(t, serial), good: ca.good(t, serial)}
}

func newTwoIssuedCerts(t *testing.T) (first, second issuedCert) {
	t.Helper()
	return newIssuedCert(t, "first issuer", 11), newIssuedCert(t, "second issuer", 22)
}

// upstreamFunc stands in for the CAs' own OCSP responders.
type upstreamFunc func(ctx context.Context, issuer string, request []byte) ([]byte, error)

func (f upstreamFunc) Fetch(ctx context.Context, issuer string, request []byte) ([]byte, error) {
	return f(ctx, issuer, request)
}

var errNoStatus = errors.New("upstream has no status for this request")

// upstreamAnswers answers the request for each of these certificates with its
// good response.
func upstreamAnswers(certs ...issuedCert) upstreamFunc {
	return func(_ context.Context, _ string, request []byte) ([]byte, error) {
		for _, cert := range certs {
			if bytes.Equal(request, cert.request) {
				return cert.good, nil
			}
		}
		return nil, errNoStatus
	}
}

// statusResponder is the edge's OCSP responder over an on-disk status cache,
// with the issuing CAs registered and a stand-in upstream.
type statusResponder struct {
	service *statuscache.Service
	handler http.Handler
}

func newStatusResponder(t *testing.T, root string, upstream statuscache.Fetcher, cas ...*statusCA) *statusResponder {
	t.Helper()
	service, err := certificates.NewOfflineStatusCache(root)
	if err != nil {
		t.Fatal(err)
	}
	var issuers [][]byte
	for _, ca := range cas {
		issuers = append(issuers, ca.cert.Raw)
	}
	if err = certificates.ConfigureOfflineStatusCache(service, issuers, ""); err != nil {
		t.Fatal(err)
	}
	service.SetFetcher(upstream)
	return &statusResponder{service: service, handler: ocspcache.Handler(service)}
}

// statusAnswer is the responder's HTTP status code and body for one request.
type statusAnswer struct {
	code int
	body []byte
}

func (r *statusResponder) lookup(request []byte) statusAnswer {
	req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(request))
	req.Header.Set("Content-Type", "application/ocsp-request")
	writer := httptest.NewRecorder()
	r.handler.ServeHTTP(writer, req)
	return statusAnswer{code: writer.Code, body: writer.Body.Bytes()}
}

// answersGood reports whether the responder answered 200 with this response.
func (a statusAnswer) answersGood(response []byte) bool {
	return a.code == http.StatusOK && bytes.Equal(a.body, response)
}
