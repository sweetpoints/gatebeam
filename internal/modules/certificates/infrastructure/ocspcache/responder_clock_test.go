package ocspcache_test

import (
	"context"
	"errors"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/domain"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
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

// recordingStore records the times the service hands to the on-disk store.
type recordingStore struct {
	*ocspcache.Store
	mu     sync.Mutex
	checks []time.Time
	saves  []time.Time
}

func (s *recordingStore) Check(ctx context.Context, key string, now time.Time, revoked bool) (bool, error) {
	s.mu.Lock()
	s.checks = append(s.checks, now)
	s.mu.Unlock()
	return s.Store.Check(ctx, key, now, revoked)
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
	}{{"Store.Check", recordedStore.checks}, {"Store.Save ObservedAt", recordedStore.saves}, {"Verifier.Verify", recordedVerifier.verifies}} {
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
