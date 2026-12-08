package ocspcache_test

import (
	"context"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPersistedObservationTimeIsAtMostOneSecondBeforeTheLatestServedLookup(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))
	for i := range 15 {
		f.clock.advance(100 * time.Millisecond)
		if answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good) {
			t.Fatalf("cache hit %d answered %d, want 200", i, answer.code)
		}
	}
	latest := f.clock.current()
	f.clock.set(latest.Add(-time.Nanosecond))
	if answer := f.responder.lookup(f.first.request); !refused(answer) {
		t.Fatalf("lookup with the clock 1ns before the latest served lookup answered %d, want 503", answer.code)
	}
	f.clock.set(latest)

	store, err := ocspcache.NewStore(f.root)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := store.Floor(t.Context(), strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if persisted.At.Before(latest.Add(-time.Second)) {
		t.Fatalf("persisted observation time %s is more than 1s before the latest served lookup at %s", persisted.At, latest)
	}
	f.clock.set(persisted.At.Add(-time.Nanosecond))
	reopened := f.open(t, unreachable)
	if answer := reopened.lookup(f.first.request); !refused(answer) {
		t.Fatalf("reopened cache with the clock 1ns before its persisted floor answered %d, want 503", answer.code)
	}
	f.clock.set(persisted.At)
	if answer := reopened.lookup(f.first.request); !answer.answersGood(f.first.good) {
		t.Fatalf("reopened cache answered %d with the clock at its persisted floor, want 200", answer.code)
	}
}

func TestLookupMadeWhileAFetchedStatusWaitsToBeStoredIsAnsweredAsOfItsOwnClockReading(t *testing.T) {
	for _, tc := range []struct {
		name string
		// later is how far the second lookup's clock reading is after the
		// reading taken when the fetch returned.
		later time.Duration
		// expired is whether the response, good for an hour, has expired by
		// the second lookup's reading.
		expired bool
	}{
		{"a reading 1.5s later", 1500 * time.Millisecond, false},
		{"a reading after the response expired", 2 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cache")
			clock := newTestClock()
			ca := newStatusCA(t, "client issuer")
			cached, cert := ca.issue(t, 90), ca.issue(t, 91)
			upstream := newStatusUpstream()
			upstream.answer(cached.request, cached.good)
			upstream.answer(cert.request, cert.good)
			upstream.hold(cert.request)
			defer upstream.release()
			responder := newClockedResponder(t, root, clock, upstream, ca)
			// Caching a status persists the clock's time as the floor.
			if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
				t.Fatalf("status was not cached: %d", answer.code)
			}
			release := holdCacheLock(t, root)

			firstDone := make(chan statusAnswer, 1)
			go func() { firstDone <- responder.lookup(cert.request) }()
			select {
			case <-upstream.started:
			case <-time.After(5 * time.Second):
				t.Fatal("the first lookup never reached its upstream fetch")
			}
			fetchRead, releaseFetchRead := clock.holdNextRead()
			defer releaseFetchRead()
			upstream.release()
			select {
			case <-fetchRead:
			case <-time.After(5 * time.Second):
				t.Fatal("the fetch never read the clock as it returned")
			}
			clock.advance(tc.later)
			releaseFetchRead()

			secondRead, releaseSecondRead := clock.holdNextRead()
			defer releaseSecondRead()
			secondDone := make(chan statusAnswer, 1)
			go func() { secondDone <- responder.lookup(cert.request) }()
			select {
			case <-secondRead:
			case <-time.After(5 * time.Second):
				t.Fatal("the second lookup never read the clock")
			}
			reading := clock.current()
			releaseSecondRead()
			// Give the second lookup time to find no stored status and wait for
			// the fetch, whose status cannot be stored while the lock is held.
			time.Sleep(100 * time.Millisecond)
			release()

			if answer := <-firstDone; !answer.answersGood(cert.good) {
				t.Fatalf("lookup that fetched the status answered %d, want 200 with the upstream response", answer.code)
			}
			second := <-secondDone
			if tc.expired {
				if !refused(second) {
					t.Fatalf("lookup whose clock reading is after the response expired answered %d, want 503", second.code)
				}
				return
			}
			if !second.answersGood(cert.good) {
				t.Fatalf("second lookup answered %d, want 200 with the upstream response", second.code)
			}
			store, err := ocspcache.NewStore(root)
			if err != nil {
				t.Fatal(err)
			}
			persisted, err := store.Floor(t.Context(), strings.Repeat("a", 64))
			if err != nil {
				t.Fatal(err)
			}
			if persisted.At.Before(reading.Add(-time.Second)) {
				t.Fatalf("persisted observation time %s is more than 1s before the second lookup's clock reading at %s", persisted.At, reading)
			}
		})
	}
}

// answeredGoodWithin issues lookups for cert, 100ms apart, until one is
// answered 200 with cert's good response or limit has passed, and reports
// whether one was.
func answeredGoodWithin(responder *statusResponder, cert issuedCert, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		if responder.lookup(cert.request).answersGood(cert.good) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// refusedAtOnce reports whether a lookup is refused within 500ms, half the
// least gap between floor write attempts while writes fail.
func refusedAtOnce(responder *statusResponder, request []byte) (statusAnswer, bool) {
	start := time.Now()
	answer := responder.lookup(request)
	return answer, refused(answer) && time.Since(start) < 500*time.Millisecond
}

func TestFailedFloorWriteRefusesEveryLookupUntilAWriteSucceeds(t *testing.T) {
	t.Run("time floor", func(t *testing.T) {
		firstCA, secondCA := newStatusCA(t, "first issuer"), newStatusCA(t, "second issuer")
		first, second, uncached := firstCA.issue(t, 71), secondCA.issue(t, 72), firstCA.issue(t, 73)
		c := newRecordedCache(t, upstreamAnswers(first, second, uncached), firstCA, secondCA)
		clock := newTestClock()
		c.responder.service.SetClock(clock.Now)
		for _, cert := range []issuedCert{first, second} {
			if answer := c.responder.lookup(cert.request); !answer.answersGood(cert.good) {
				t.Fatalf("status was not cached: %d", answer.code)
			}
		}

		c.store.fail.Store(true)
		clock.advance(1500 * time.Millisecond)
		for _, lookup := range []struct {
			name    string
			request []byte
		}{{"cache hit", first.request}, {"cache hit for another issuer", second.request}, {"cache miss", uncached.request}} {
			if answer, ok := refusedAtOnce(c.responder, lookup.request); !ok {
				t.Fatalf("%s answered %d while floor writes failed, want 503 within 500ms", lookup.name, answer.code)
			}
		}

		c.store.fail.Store(false)
		if !answeredGoodWithin(c.responder, first, 3*time.Second) {
			t.Fatal("cached status was not answered 200 within 3s of the store no longer failing floor writes")
		}
	})
	t.Run("revocation", func(t *testing.T) {
		firstCA, secondCA := newStatusCA(t, "first issuer"), newStatusCA(t, "second issuer")
		revoked, cached := firstCA.issue(t, 74), secondCA.issue(t, 75)
		upstream := newStatusUpstream()
		upstream.answer(revoked.request, revoked.revokedResponse(t))
		upstream.answer(cached.request, cached.good)
		c := newRecordedCache(t, upstream, firstCA, secondCA)
		clock := newTestClock()
		c.responder.service.SetClock(clock.Now)
		if answer := c.responder.lookup(cached.request); !answer.answersGood(cached.good) {
			t.Fatalf("status was not cached: %d", answer.code)
		}

		c.store.fail.Store(true)
		if answer := c.responder.lookup(revoked.request); !refused(answer) {
			t.Fatalf("lookup fetching a revoked status answered %d, want 503", answer.code)
		}
		for i := range 3 {
			if answer, ok := refusedAtOnce(c.responder, cached.request); !ok {
				t.Fatalf("cache hit %d for another issuer answered %d while the revocation was not persisted, want 503 within 500ms", i, answer.code)
			}
		}

		c.store.fail.Store(false)
		if !answeredGoodWithin(c.responder, cached, 3*time.Second) {
			t.Fatal("cached status was not answered 200 within 3s of the store no longer failing floor writes")
		}
		if answer := c.responder.lookup(revoked.request); !refused(answer) {
			t.Fatalf("revoked certificate answered %d after floor writes recovered, want 503", answer.code)
		}
		reopened := newClockedResponder(t, c.root, clock, upstreamAnswers(revoked), firstCA, secondCA)
		if answer := reopened.lookup(revoked.request); !refused(answer) {
			t.Fatalf("reopened cache answered %d for the revoked certificate, want 503", answer.code)
		}
	})
}

func TestFloorWriteAttemptsAreSpacedOutWhileWritesFail(t *testing.T) {
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 76)
	c := newRecordedCache(t, upstreamAnswers(cert), ca)
	clock := newTestClock()
	c.responder.service.SetClock(clock.Now)
	if answer := c.responder.lookup(cert.request); !answer.answersGood(cert.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	c.store.fail.Store(true)
	clock.advance(1500 * time.Millisecond)
	before := len(c.store.floorWrites())
	if answer := c.responder.lookup(cert.request); !refused(answer) {
		t.Fatalf("cache hit answered %d while floor writes failed, want 503", answer.code)
	}
	start := time.Now()
	ctx, stop := context.WithDeadline(t.Context(), start.Add(3*time.Second))
	defer stop()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				c.responder.lookup(cert.request)
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	wg.Wait()

	// From the first failed attempt on. Each attempt is timed as the Record
	// wrapper is entered, after the write's goroutine is scheduled, so a gap
	// can measure short of the 1s the service keeps; allow 50ms for that.
	attempts := c.store.floorWrites()[before:]
	during := 0
	for i, at := range attempts {
		if !at.Before(start) && !at.After(start.Add(3*time.Second)) {
			during++
		}
		if i > 0 {
			if gap := at.Sub(attempts[i-1]); gap < time.Second-50*time.Millisecond {
				t.Fatalf("floor write attempt %d started %v after the one before it, want at least 950ms (1s less the 50ms allowance)", i, gap)
			}
		}
	}
	if during < 2 {
		t.Fatalf("%d floor write attempts started in the 3s of failing writes, want at least 2", during)
	}
}

func TestRevocationTheStoreRefusesFailsOnlyTheCallsThatLearnedIt(t *testing.T) {
	firstCA, secondCA := newStatusCA(t, "first issuer"), newStatusCA(t, "second issuer")
	refusedCert, cached, later := firstCA.issue(t, 77), secondCA.issue(t, 78), firstCA.issue(t, 79)
	upstream := newStatusUpstream()
	upstream.answer(refusedCert.request, refusedCert.revokedResponse(t))
	upstream.answer(cached.request, cached.good)
	upstream.answer(later.request, later.revokedResponse(t))
	c := newRecordedCache(t, upstream, firstCA, secondCA)
	clock := newTestClock()
	c.responder.service.SetClock(clock.Now)
	if answer := c.responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	c.store.refuseRevocationOf(t, c.verifier, refusedCert.request)
	if answer := c.responder.lookup(refusedCert.request); !refused(answer) {
		t.Fatalf("lookup whose revocation the store refused answered %d, want 503", answer.code)
	}
	if err := c.responder.service.Observe(t.Context(), statuscache.Request{DER: refusedCert.request}, refusedCert.revokedResponse(t)); err == nil {
		t.Fatal("observation whose revocation the store refused returned nil")
	}

	// A cache hit 1.5s on needs a floor write of its own.
	clock.advance(1500 * time.Millisecond)
	if answer := c.responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("cache hit for another issuer answered %d after the store refused a revocation, want 200", answer.code)
	}
	if n := upstream.fetches(cached.request); n != 1 {
		t.Fatalf("upstream fetched the cached status %d times, want 1", n)
	}
	if answer := c.responder.lookup(later.request); !refused(answer) {
		t.Fatalf("lookup fetching another revoked status answered %d, want 503", answer.code)
	}
	reopened := newClockedResponder(t, c.root, clock, upstreamAnswers(later), firstCA, secondCA)
	if answer := reopened.lookup(later.request); !refused(answer) {
		t.Fatalf("reopened cache answered %d for the revocation learned after the refused one, want 503", answer.code)
	}
}

func TestLookupMadeWhileARevocationIsBeingPersistedIsRefused(t *testing.T) {
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 81)
	c := newRecordedCache(t, upstreamAnswers(cert), ca)
	clock := newTestClock()
	c.responder.service.SetClock(clock.Now)
	if answer := c.responder.lookup(cert.request); !answer.answersGood(cert.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	release := holdCacheLock(t, c.root)
	c.store.recording = make(chan struct{}, 1)
	observed := make(chan error, 1)
	go func() {
		observed <- c.responder.service.Observe(context.Background(), statuscache.Request{DER: cert.request}, cert.revokedResponse(t))
	}()
	select {
	case <-c.store.recording:
	case <-time.After(5 * time.Second):
		t.Fatal("the revocation's floor write never started")
	}
	done := make(chan statusAnswer, 1)
	go func() { done <- c.responder.lookup(cert.request) }()
	var answer statusAnswer
	answered := false
	select {
	case answer = <-done:
		answered = true
	case <-time.After(500 * time.Millisecond):
	}
	release()
	if err := <-observed; err != nil {
		t.Fatalf("revoked observation: %v", err)
	}
	if !answered {
		answer = <-done
	}
	if !refused(answer) {
		t.Fatalf("lookup made while the revocation's floor write waited for the cache lock answered %d, want 503", answer.code)
	}
	if answer = c.responder.lookup(cert.request); !refused(answer) {
		t.Fatalf("lookup after the revocation was persisted answered %d, want 503", answer.code)
	}
}
