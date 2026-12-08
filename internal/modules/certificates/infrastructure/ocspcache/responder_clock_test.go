package ocspcache_test

import (
	"context"
	"errors"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/domain"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testClock is a clock that the test sets. A read returns the clock's value at
// the moment the read started, and the test can hold the next read open.
type testClock struct {
	mu       sync.Mutex
	now      time.Time
	started  chan struct{}
	released chan struct{}
}

// newTestClock starts a minute ahead of the real clock: ocsp.CreateResponse
// dates producedAt from the real clock, and a response dated after the
// service's clock is refused.
func newTestClock() *testClock {
	return &testClock{now: time.Now().UTC().Add(time.Minute)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	now, started, released := c.now, c.started, c.released
	c.started, c.released = nil, nil
	c.mu.Unlock()
	if started != nil {
		close(started)
		<-released
	}
	return now
}

// current returns the clock's value without reading it as the service does.
func (c *testClock) current() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// holdNextRead holds the next read open. started is closed when that read has
// begun; release lets it return.
func (c *testClock) holdNextRead() (started <-chan struct{}, release func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	begun, released := make(chan struct{}), make(chan struct{})
	c.started, c.released = begun, released
	return begun, sync.OnceFunc(func() { close(released) })
}

var errUpstreamUnreachable = errors.New("upstream unreachable")

// unreachable stands in for an upstream that cannot be reached, so every good
// answer after it is set comes from the cache.
func unreachable(context.Context, string, []byte) ([]byte, error) {
	return nil, errUpstreamUnreachable
}

// clockedIssuers is a responder for the issuers of two certificates, whose
// service reads clock.
type clockedIssuers struct {
	root          string
	clock         *testClock
	first, second issuedCert
	responder     *statusResponder
}

func newClockedIssuers(t *testing.T) *clockedIssuers {
	t.Helper()
	f := &clockedIssuers{root: filepath.Join(t.TempDir(), "cache"), clock: newTestClock()}
	f.first, f.second = newTwoIssuedCerts(t)
	f.responder = f.open(t, upstreamAnswers(f.first, f.second))
	return f
}

// open builds a responder over the cache directory with this upstream.
func (f *clockedIssuers) open(t *testing.T, upstream upstreamFunc) *statusResponder {
	t.Helper()
	responder := newStatusResponder(t, f.root, upstream, f.first.ca, f.second.ca)
	responder.service.SetClock(f.clock.Now)
	return responder
}

// cache has the responder fetch and store a good status for the certificate.
func (f *clockedIssuers) cache(t *testing.T, cert issuedCert) {
	t.Helper()
	if answer := f.responder.lookup(cert.request); !answer.answersGood(cert.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}
}

func refused(answer statusAnswer) bool { return answer.code == http.StatusServiceUnavailable }

func TestStatusLookupsAreAnsweredFromTheCacheWhenOneStartsDuringAnothersClockRead(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.cache(t, f.second)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))

	started, release := f.clock.holdNextRead()
	defer release()
	first := make(chan statusAnswer, 1)
	go func() { first <- f.responder.lookup(f.first.request) }()
	<-started
	f.clock.advance(time.Second)
	second := make(chan statusAnswer, 1)
	go func() { second <- f.responder.lookup(f.second.request) }()
	var secondAnswer statusAnswer
	secondDone := false
	select {
	case secondAnswer = <-second:
		secondDone = true
	case <-time.After(time.Second):
	}
	release()
	firstAnswer := <-first
	if !secondDone {
		secondAnswer = <-second
	}
	if !firstAnswer.answersGood(f.first.good) {
		t.Fatalf("lookup whose clock read started first answered %d, want 200 with its cached response", firstAnswer.code)
	}
	if !secondAnswer.answersGood(f.second.good) {
		t.Fatalf("lookup started after the clock advanced answered %d, want 200 with its cached response", secondAnswer.code)
	}
}

func TestStatusLookupsRefusedWhenTheClockReadsBeforeAnAnsweredLookup(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.cache(t, f.second)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))
	f.clock.advance(time.Second)
	answered := f.clock.current()
	if answer := f.responder.lookup(f.second.request); !answer.answersGood(f.second.good) {
		t.Fatalf("cached status answered %d, want 200", answer.code)
	}

	f.clock.set(answered.Add(-time.Nanosecond))
	if answer := f.responder.lookup(f.second.request); !refused(answer) {
		t.Fatalf("lookup for the same certificate with the clock behind answered %d, want 503", answer.code)
	}
	if answer := f.responder.lookup(f.first.request); !refused(answer) {
		t.Fatalf("lookup for another issuer's certificate with the clock behind answered %d, want 503", answer.code)
	}
	f.clock.set(answered)
	if answer := f.responder.lookup(f.second.request); !answer.answersGood(f.second.good) {
		t.Fatalf("cached status answered %d once the clock was back, want 200", answer.code)
	}
}

func TestStatusLookupsRefusedWhenTheClockReadsBeforeAFetchEnded(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.second)
	answers := upstreamAnswers(f.first)
	f.responder.service.SetFetcher(upstreamFunc(func(ctx context.Context, issuer string, request []byte) ([]byte, error) {
		f.clock.advance(time.Second)
		return answers(ctx, issuer, request)
	}))
	f.clock.advance(time.Second)
	if answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good) {
		t.Fatalf("fetched status answered %d, want 200", answer.code)
	}
	fetchEnded := f.clock.current()
	f.responder.service.SetFetcher(upstreamFunc(unreachable))

	f.clock.set(fetchEnded.Add(-time.Nanosecond))
	if answer := f.responder.lookup(f.first.request); !refused(answer) {
		t.Fatalf("lookup for the fetched certificate with the clock behind answered %d, want 503", answer.code)
	}
	if answer := f.responder.lookup(f.second.request); !refused(answer) {
		t.Fatalf("lookup for another issuer's certificate with the clock behind answered %d, want 503", answer.code)
	}

	reopened := f.open(t, unreachable)
	if answer := reopened.lookup(f.first.request); !refused(answer) {
		t.Fatalf("reopened cache with the clock behind answered %d, want 503", answer.code)
	}
	if answer := reopened.lookup(f.second.request); !refused(answer) {
		t.Fatalf("reopened cache with the clock behind answered %d for another issuer's certificate, want 503", answer.code)
	}
	f.clock.set(fetchEnded)
	if answer := reopened.lookup(f.first.request); !answer.answersGood(f.first.good) {
		t.Fatalf("reopened cache answered %d once the clock was back, want 200", answer.code)
	}
}

// recordingStore records the times the service hands to the on-disk store,
// and when each floor write starts, by the real clock. While fail is set, a
// floor write fails without reaching the on-disk store. While refuse names a
// certificate key, a floor write that carries it returns
// statuscache.ErrRevocationRefused without reaching the on-disk store. When
// recording is set, each floor write sends on it, if it can, as it starts.
// When loading is set, each Load calls it before it reads.
type recordingStore struct {
	*ocspcache.Store
	fail      atomic.Bool
	recording chan struct{}
	loading   func()
	mu        sync.Mutex
	refuse    string
	records   []time.Time
	saves     []time.Time
	attempts  []time.Time
}

var errFloorWrite = errors.New("floor write failed")

func (s *recordingStore) Record(ctx context.Context, at time.Time, revoked []string) error {
	s.mu.Lock()
	s.records = append(s.records, at)
	s.attempts = append(s.attempts, time.Now())
	refused := s.refuse != "" && slices.Contains(revoked, s.refuse)
	s.mu.Unlock()
	if s.recording != nil {
		select {
		case s.recording <- struct{}{}:
		default:
		}
	}
	if s.fail.Load() {
		return errFloorWrite
	}
	if refused {
		return statuscache.ErrRevocationRefused
	}
	return s.Store.Record(ctx, at, revoked)
}

// refuseRevocationOf makes floor writes that carry the certificate key of
// request return statuscache.ErrRevocationRefused.
func (s *recordingStore) refuseRevocationOf(t *testing.T, verifier statuscache.Verifier, request []byte) {
	t.Helper()
	id, err := verifier.Request(statuscache.Request{DER: request})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.refuse = id.CertKey
	s.mu.Unlock()
}

func (s *recordingStore) Load(ctx context.Context, key string) (domain.CachedStatus, error) {
	if s.loading != nil {
		s.loading()
	}
	return s.Store.Load(ctx, key)
}

// floorWrites returns when each floor write so far started.
func (s *recordingStore) floorWrites() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts)
}

func (s *recordingStore) Save(ctx context.Context, key string, status domain.CachedStatus) error {
	s.mu.Lock()
	s.saves = append(s.saves, status.ObservedAt)
	s.mu.Unlock()
	return s.Store.Save(ctx, key, status)
}

// recordingVerifier records the times the service hands to the verifier.
type recordingVerifier struct {
	*ocspcache.Verifier
	mu       sync.Mutex
	verifies []time.Time
}

func (v *recordingVerifier) Verify(r statuscache.Request, der []byte, now time.Time) (statuscache.Verdict, error) {
	v.mu.Lock()
	v.verifies = append(v.verifies, now)
	v.mu.Unlock()
	return v.Verifier.Verify(r, der, now)
}

// recordedCache is a responder whose service is built by statuscache.New over
// recording wrappers of the on-disk store and verifier.
type recordedCache struct {
	root      string
	store     *recordingStore
	verifier  *recordingVerifier
	responder *statusResponder
}

func newRecordedCache(t *testing.T, upstream statuscache.Fetcher, cas ...*statusCA) *recordedCache {
	t.Helper()
	root := filepath.Join(t.TempDir(), "cache")
	store, err := ocspcache.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := ocspcache.NewVerifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &recordedCache{root: root, store: &recordingStore{Store: store}, verifier: &recordingVerifier{Verifier: verifier}}
	service, err := statuscache.New(c.store, c.verifier, upstream)
	if err != nil {
		t.Fatal(err)
	}
	var issuers [][]byte
	for _, ca := range cas {
		issuers = append(issuers, ca.cert.Raw)
	}
	if err = service.AddIssuers(issuers); err != nil {
		t.Fatal(err)
	}
	c.responder = &statusResponder{service: service, handler: ocspcache.Handler(service)}
	return c
}

func TestStatusCacheHandsOnlyWallClockTimesToItsStoreAndVerifier(t *testing.T) {
	if !strings.Contains(time.Now().String(), "m=") {
		t.Fatal("time.Now carries no monotonic reading, so this test cannot tell")
	}
	fetched, observed := newIssuedCert(t, "fetched issuer", 44), newIssuedCert(t, "observed issuer", 45)
	store, err := ocspcache.NewStore(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := ocspcache.NewVerifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	recordedStore, recordedVerifier := &recordingStore{Store: store}, &recordingVerifier{Verifier: verifier}
	service, err := statuscache.New(recordedStore, recordedVerifier, upstreamAnswers(fetched))
	if err != nil {
		t.Fatal(err)
	}
	if err = service.AddIssuers([][]byte{fetched.ca.cert.Raw, observed.ca.cert.Raw}); err != nil {
		t.Fatal(err)
	}
	service.SetClock(time.Now)

	if _, err = service.Lookup(t.Context(), statuscache.Request{DER: fetched.request}); err != nil {
		t.Fatalf("cache miss: %v", err)
	}
	service.SetFetcher(upstreamFunc(unreachable))
	if _, err = service.Lookup(t.Context(), statuscache.Request{DER: fetched.request}); err != nil {
		t.Fatalf("cache hit: %v", err)
	}
	if err = service.Observe(t.Context(), statuscache.Request{DER: observed.request}, observed.good); err != nil {
		t.Fatal(err)
	}
	for _, recorded := range []struct {
		name  string
		times []time.Time
	}{{"Store.Record", recordedStore.records}, {"Store.Save ObservedAt", recordedStore.saves}, {"Verifier.Verify", recordedVerifier.verifies}} {
		if len(recorded.times) == 0 {
			t.Fatalf("service handed no time to %s", recorded.name)
		}
		for _, at := range recorded.times {
			if strings.Contains(at.String(), "m=") {
				t.Fatalf("service handed %s a time with a monotonic reading: %s", recorded.name, at)
			}
		}
	}
}

func TestStatusCacheHandsOnlyWallClockTimesFromHitsRefusalsAndObservations(t *testing.T) {
	if !strings.Contains(time.Now().String(), "m=") {
		t.Fatal("time.Now carries no monotonic reading, so this test cannot tell")
	}
	fetched, revoked, observed := newIssuedCert(t, "fetched issuer", 46), newIssuedCert(t, "revoked issuer", 47), newIssuedCert(t, "observed issuer", 48)
	upstream := newStatusUpstream()
	upstream.answer(fetched.request, fetched.good)
	upstream.answer(revoked.request, revoked.revokedResponse(t))
	c := newRecordedCache(t, upstream, fetched.ca, revoked.ca, observed.ca)
	service := c.responder.service
	// The clock reads time.Now, moved on by ahead; Add keeps the monotonic
	// reading of the value it moves.
	var ahead atomic.Int64
	service.SetClock(func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })

	if _, err := service.Lookup(t.Context(), statuscache.Request{DER: fetched.request}); err != nil {
		t.Fatalf("cache miss: %v", err)
	}
	for i := range 3 {
		ahead.Add(int64(600 * time.Millisecond))
		if _, err := service.Lookup(t.Context(), statuscache.Request{DER: fetched.request}); err != nil {
			t.Fatalf("cache hit %d: %v", i, err)
		}
	}
	if n := upstream.fetches(fetched.request); n != 1 {
		t.Fatalf("upstream fetched the cached status %d times, want 1", n)
	}
	for _, kind := range []string{"lookup fetching a revoked status", "lookup for a revoked certificate"} {
		if _, err := service.Lookup(t.Context(), statuscache.Request{DER: revoked.request}); err == nil {
			t.Fatalf("%s answered good", kind)
		}
	}
	if err := service.Observe(t.Context(), statuscache.Request{DER: observed.request}, observed.good); err != nil {
		t.Fatal(err)
	}
	c.store.mu.Lock()
	records, saves := slices.Clone(c.store.records), slices.Clone(c.store.saves)
	c.store.mu.Unlock()
	c.verifier.mu.Lock()
	verifies := slices.Clone(c.verifier.verifies)
	c.verifier.mu.Unlock()
	for _, recorded := range []struct {
		name  string
		times []time.Time
	}{{"Store.Record", records}, {"Store.Save ObservedAt", saves}, {"Verifier.Verify", verifies}} {
		if len(recorded.times) == 0 {
			t.Fatalf("service handed no time to %s", recorded.name)
		}
		for _, at := range recorded.times {
			if strings.Contains(at.String(), "m=") {
				t.Fatalf("service handed %s a time with a monotonic reading: %s", recorded.name, at)
			}
		}
	}
}

func TestStatusLookupsAreAnsweredWhenTheClockAdvancesDuringOnesCacheRead(t *testing.T) {
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 92)
	answers := upstreamAnswers(cert)
	var fromCache atomic.Bool
	c := newRecordedCache(t, upstreamFunc(func(ctx context.Context, issuer string, request []byte) ([]byte, error) {
		if fromCache.Load() {
			return unreachable(ctx, issuer, request)
		}
		return answers(ctx, issuer, request)
	}), ca)
	clock := newTestClock()
	c.responder.service.SetClock(clock.Now)
	// The first cache read waits until the test lets it read.
	reading, letRead := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	c.store.loading = func() {
		if held.CompareAndSwap(false, true) {
			close(reading)
			<-letRead
		}
	}

	firstDone := make(chan statusAnswer, 1)
	go func() { firstDone <- c.responder.lookup(cert.request) }()
	select {
	case <-reading:
	case <-time.After(5 * time.Second):
		close(letRead)
		t.Fatal("the first lookup never read the cache")
	}
	clock.advance(time.Second)
	second := c.responder.lookup(cert.request)
	// From here every good answer comes from the cache.
	fromCache.Store(true)
	close(letRead)
	first := <-firstDone
	if !first.answersGood(cert.good) {
		t.Fatalf("lookup whose cache read started first answered %d, want 200 with its response", first.code)
	}
	if !second.answersGood(cert.good) {
		t.Fatalf("lookup started after the clock advanced answered %d, want 200 with its response", second.code)
	}
}
