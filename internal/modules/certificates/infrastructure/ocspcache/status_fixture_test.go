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
	"os"
	"path/filepath"
	"sync"
	"syscall"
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
	return ca.response(t, ocsp.Response{SerialNumber: big.NewInt(serial), Status: ocsp.Good})
}

// revoked is a signed response that the certificate with this serial number
// is revoked, from a minute ago until an hour from now.
func (ca *statusCA) revoked(t *testing.T, serial int64) []byte {
	t.Helper()
	return ca.response(t, ocsp.Response{SerialNumber: big.NewInt(serial), Status: ocsp.Revoked, RevokedAt: time.Now().Add(-time.Hour)})
}

// response signs template, dated from a minute ago until an hour from now.
func (ca *statusCA) response(t *testing.T, template ocsp.Response) []byte {
	t.Helper()
	now := time.Now()
	template.ThisUpdate, template.NextUpdate = now.Add(-time.Minute), now.Add(time.Hour)
	der, err := ocsp.CreateResponse(ca.cert, ca.cert, template, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// issue is a certificate this CA issued with this serial number.
func (ca *statusCA) issue(t *testing.T, serial int64) issuedCert {
	t.Helper()
	return issuedCert{ca: ca, serial: serial, request: ca.request(t, serial), good: ca.good(t, serial)}
}

// issuedCert is a certificate that a statusCA issued: the OCSP request for it
// and a good response to that request.
type issuedCert struct {
	ca            *statusCA
	serial        int64
	request, good []byte
}

// revokedResponse is a signed response to the certificate's request that it
// is revoked.
func (c issuedCert) revokedResponse(t *testing.T) []byte {
	t.Helper()
	return c.ca.revoked(t, c.serial)
}

func newIssuedCert(t *testing.T, issuer string, serial int64) issuedCert {
	t.Helper()
	return newStatusCA(t, issuer).issue(t, serial)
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

// newClockedResponder is newStatusResponder with its service reading clock.
func newClockedResponder(t *testing.T, root string, clock *testClock, upstream statuscache.Fetcher, cas ...*statusCA) *statusResponder {
	t.Helper()
	responder := newStatusResponder(t, root, upstream, cas...)
	responder.service.SetClock(clock.Now)
	return responder
}

// statusAnswer is the responder's HTTP status code and body for one request.
type statusAnswer struct {
	code int
	body []byte
}

func (r *statusResponder) lookup(request []byte) statusAnswer {
	return r.lookupContext(context.Background(), request)
}

// lookupContext is lookup for a request whose context is ctx, as a request
// whose client goes away is cancelled.
func (r *statusResponder) lookupContext(ctx context.Context, request []byte) statusAnswer {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ocsp", bytes.NewReader(request))
	req.Header.Set("Content-Type", "application/ocsp-request")
	writer := httptest.NewRecorder()
	r.handler.ServeHTTP(writer, req)
	return statusAnswer{code: writer.Code, body: writer.Body.Bytes()}
}

// answersGood reports whether the responder answered 200 with this response.
func (a statusAnswer) answersGood(response []byte) bool {
	return a.code == http.StatusOK && bytes.Equal(a.body, response)
}

// statusUpstream stands in for the issuing CAs' responders. It answers each
// request with the response set for it by answer, or with errNoStatus, and
// counts the fetches for each request. A fetch for a request set by hold
// first waits until release is called or the fetch's context ends; started
// receives the request, if it has room, when such a fetch begins.
type statusUpstream struct {
	mu       sync.Mutex
	answers  map[string][]byte
	held     map[string]bool
	calls    map[string]int
	started  chan []byte
	released chan struct{}
	release  func()
}

func newStatusUpstream() *statusUpstream {
	u := &statusUpstream{answers: map[string][]byte{}, held: map[string]bool{}, calls: map[string]int{}, started: make(chan []byte, 64), released: make(chan struct{})}
	u.release = sync.OnceFunc(func() { close(u.released) })
	return u
}

// answer sets the response the upstream answers request with.
func (u *statusUpstream) answer(request, response []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.answers[string(request)] = response
}

// hold makes fetches for request wait for release.
func (u *statusUpstream) hold(request []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.held[string(request)] = true
}

func (u *statusUpstream) Fetch(ctx context.Context, _ string, request []byte) ([]byte, error) {
	u.mu.Lock()
	u.calls[string(request)]++
	held := u.held[string(request)]
	u.mu.Unlock()
	if held {
		select {
		case u.started <- request:
		default:
		}
		select {
		case <-u.released:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	u.mu.Lock()
	response, ok := u.answers[string(request)]
	u.mu.Unlock()
	if !ok {
		return nil, errNoStatus
	}
	return bytes.Clone(response), nil
}

// fetches is how many fetches the upstream has begun for request.
func (u *statusUpstream) fetches(request []byte) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls[string(request)]
}

// holdCacheLock takes the cache directory's write lock through an open of
// its lock file of its own, as another process writing to the directory
// would, and returns the function that releases it. The test's cleanup
// releases it too.
func holdCacheLock(t *testing.T, root string) (release func()) {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(root, "cache.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	})
	t.Cleanup(release)
	return release
}

// fileIdentity tells when a file has been replaced. It keeps the version it
// last saw open, so no later version can take that version's inode number.
type fileIdentity struct {
	path string
	file *os.File
	info os.FileInfo
}

func watchFile(t *testing.T, path string) *fileIdentity {
	t.Helper()
	w := &fileIdentity{path: path}
	w.open(t)
	return w
}

func (w *fileIdentity) open(t *testing.T) {
	t.Helper()
	file, err := os.Open(w.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	w.file, w.info = file, info
}

// replaced reports whether the path names a different file than when watchFile
// or the previous replaced call last looked, and then watches the new file.
func (w *fileIdentity) replaced(t *testing.T) bool {
	t.Helper()
	current, err := os.Lstat(w.path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(w.info, current) {
		return false
	}
	w.open(t)
	return true
}

// floorReplacements counts, for each floor file, floor.json and
// minimum.json, the looks that found it replaced, by file identity as
// fileIdentity tells it.
type floorReplacements struct {
	files  [2]*fileIdentity
	counts [2]int
}

func watchFloorFiles(t *testing.T, root string) *floorReplacements {
	t.Helper()
	return &floorReplacements{files: [2]*fileIdentity{watchFile(t, filepath.Join(root, "floor.json")), watchFile(t, filepath.Join(root, "minimum.json"))}}
}

// look counts each floor file that was replaced since watchFloorFiles or the
// previous look.
func (r *floorReplacements) look(t *testing.T) {
	t.Helper()
	for i, file := range r.files {
		if file.replaced(t) {
			r.counts[i]++
		}
	}
}

// atMost fails the test when look counted more than limit replacements of
// either file; during says when they were counted.
func (r *floorReplacements) atMost(t *testing.T, limit int, during string) {
	t.Helper()
	for i, file := range r.files {
		if r.counts[i] > limit {
			t.Fatalf("%s found replaced at %d looks %s, want at most %d", filepath.Base(file.path), r.counts[i], during, limit)
		}
	}
}

// directoryState is what a directory holds: each entry's name and, for each
// entry, the file it names, kept open so no new file can take its inode
// number.
type directoryState map[string]os.FileInfo

func readDirectory(t *testing.T, root string) directoryState {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	state := directoryState{}
	for _, entry := range entries {
		file, err := os.Open(filepath.Join(root, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		state[entry.Name()] = info
	}
	return state
}

// changes lists the entries created, removed or replaced, or whose size or
// modification time changed, between two states.
func (before directoryState) changes(after directoryState) []string {
	var changed []string
	for name, old := range before {
		now, ok := after[name]
		if !ok || !os.SameFile(old, now) || old.Size() != now.Size() || !old.ModTime().Equal(now.ModTime()) {
			changed = append(changed, name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			changed = append(changed, name)
		}
	}
	return changed
}
