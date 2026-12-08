package ocspcache_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"gatebeam/internal/modules/certificates/application/statuscache"
	"gatebeam/internal/modules/certificates/infrastructure/ocspcache"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestKnownRevokedCertificateIsRefusedWithoutAFetchOrWaitingForAFloorWrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	clock := newTestClock()
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 41)
	upstream := newStatusUpstream()
	upstream.answer(cert.request, cert.revokedResponse(t))
	responder := newClockedResponder(t, root, clock, upstream, ca)
	if answer := responder.lookup(cert.request); !refused(answer) {
		t.Fatalf("lookup fetching a revoked status answered %d, want 503", answer.code)
	}
	if answer := newClockedResponder(t, root, clock, upstreamAnswers(cert), ca).lookup(cert.request); !refused(answer) {
		t.Fatalf("reopened cache answered %d for the revoked certificate, want 503", answer.code)
	}

	abandoned := filepath.Join(root, ".status-left-behind")
	if err := os.WriteFile(abandoned, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	replacements := watchFloorFiles(t, root)
	for i := range 50 {
		if answer := responder.lookup(cert.request); !refused(answer) {
			t.Fatalf("lookup %d for the revoked certificate answered %d, want 503", i, answer.code)
		}
		replacements.look(t)
	}
	if n := upstream.fetches(cert.request); n != 1 {
		t.Fatalf("upstream fetched %d times, want 1: the revocation answers every later lookup", n)
	}
	replacements.atMost(t, 0, "by lookups for the revoked certificate")
	if _, err := os.Lstat(abandoned); err != nil {
		t.Fatalf("temp file is gone after refused lookups: %v", err)
	}

	release := holdCacheLock(t, root)
	before := readDirectory(t, root)
	done := make(chan statusAnswer, 1)
	go func() { done <- responder.lookup(cert.request) }()
	select {
	case answer := <-done:
		if !refused(answer) {
			t.Fatalf("lookup for the revoked certificate answered %d while the cache lock was held, want 503", answer.code)
		}
	case <-time.After(time.Second):
		t.Fatal("lookup for the revoked certificate was not refused within 1s while the cache lock was held")
	}
	if changed := before.changes(readDirectory(t, root)); len(changed) != 0 {
		t.Fatalf("cache directory changed while its lock was held: %v", changed)
	}
	release()
}

func TestCacheHitsThatNeedNoFloorWriteLeaveTempFilesForTheNextOpenToRemove(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))
	abandoned := filepath.Join(f.root, ".status-left-behind")
	if err := os.WriteFile(abandoned, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		if answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good) {
			t.Fatalf("cache hit %d answered %d, want 200", i, answer.code)
		}
	}
	if _, err := os.Lstat(abandoned); err != nil {
		t.Fatalf("temp file is gone after cache hits: %v", err)
	}
	f.open(t, unreachable)
	if _, err := os.Lstat(abandoned); !os.IsNotExist(err) {
		t.Fatalf("temp file is still there after the cache was opened again: %v", err)
	}
}

func TestObservedRevocationIsPersistedBeforeObserveReturns(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	if err := f.responder.service.Observe(t.Context(), statuscache.Request{DER: f.first.request}, f.first.revokedResponse(t)); err != nil {
		t.Fatal(err)
	}
	reopened := f.open(t, upstreamAnswers(f.first, f.second))
	if answer := reopened.lookup(f.first.request); !refused(answer) {
		t.Fatalf("reopened cache answered %d for the revoked certificate, want 503", answer.code)
	}
	if answer := reopened.lookup(f.second.request); !answer.answersGood(f.second.good) {
		t.Fatalf("reopened cache answered %d for another certificate, want 200 with its upstream response", answer.code)
	}
}

func TestConcurrentGoodAndRevokedObservationsLeaveTheCertificateRefused(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.clock.advance(time.Second)
	revoked := f.first.revokedResponse(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, der := range [][]byte{f.first.good, revoked} {
		wg.Go(func() {
			errs[i] = f.responder.service.Observe(t.Context(), statuscache.Request{DER: f.first.request}, der)
		})
	}
	wg.Wait()
	if errs[1] != nil {
		t.Fatalf("revoked observation: %v", errs[1])
	}
	if answer := f.responder.lookup(f.first.request); !refused(answer) {
		t.Fatalf("lookup after both observations answered %d, want 503", answer.code)
	}
	if answer := f.open(t, upstreamAnswers(f.first)).lookup(f.first.request); !refused(answer) {
		t.Fatalf("reopened cache answered %d after both observations, want 503", answer.code)
	}
}

func TestStoredResponseObservationTimeIsPersistedBeforeTheCallReturns(t *testing.T) {
	t.Run("fetched", func(t *testing.T) {
		f := newClockedIssuers(t)
		f.cache(t, f.second)
		answers := upstreamAnswers(f.first)
		f.responder.service.SetFetcher(upstreamFunc(func(ctx context.Context, issuer string, request []byte) ([]byte, error) {
			f.clock.advance(1500 * time.Millisecond)
			return answers(ctx, issuer, request)
		}))
		if answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good) {
			t.Fatalf("fetched status answered %d, want 200", answer.code)
		}
		fetchEnded := f.clock.current()

		f.clock.set(fetchEnded.Add(-time.Nanosecond))
		reopened := f.open(t, unreachable)
		if answer := reopened.lookup(f.second.request); !refused(answer) {
			t.Fatalf("reopened cache with the clock 1ns before the fetch ended answered %d for a status cached earlier, want 503", answer.code)
		}
		f.clock.set(fetchEnded)
		if answer := reopened.lookup(f.second.request); !answer.answersGood(f.second.good) {
			t.Fatalf("reopened cache answered %d once the clock was back, want 200", answer.code)
		}
	})
	t.Run("observed", func(t *testing.T) {
		f := newClockedIssuers(t)
		f.cache(t, f.second)
		f.clock.advance(500 * time.Millisecond)
		observed := f.clock.current()
		if err := f.responder.service.Observe(t.Context(), statuscache.Request{DER: f.first.request}, f.first.good); err != nil {
			t.Fatal(err)
		}

		f.clock.set(observed.Add(-time.Nanosecond))
		reopened := f.open(t, unreachable)
		if answer := reopened.lookup(f.second.request); !refused(answer) {
			t.Fatalf("reopened cache with the clock 1ns before the observation answered %d for a status cached earlier, want 503", answer.code)
		}
		f.clock.set(observed)
		if answer := reopened.lookup(f.first.request); !answer.answersGood(f.first.good) {
			t.Fatalf("reopened cache answered %d for the observed status once the clock was back, want 200", answer.code)
		}
	})
}

func TestRevocationFromAnotherStoreOnTheSameDirectoryIsHonouredAndKept(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	clock := newTestClock()
	ca := newStatusCA(t, "client issuer")
	revokedElsewhere, fetched, revokedHere := ca.issue(t, 51), ca.issue(t, 52), ca.issue(t, 53)
	upstream := newStatusUpstream()
	upstream.answer(revokedElsewhere.request, revokedElsewhere.good)
	upstream.answer(fetched.request, fetched.good)
	upstream.answer(revokedHere.request, revokedHere.revokedResponse(t))
	first := newClockedResponder(t, root, clock, upstream, ca)
	second := newClockedResponder(t, root, clock, upstream, ca)

	for _, kind := range []string{"fetched", "cached"} {
		if answer := first.lookup(revokedElsewhere.request); !answer.answersGood(revokedElsewhere.good) {
			t.Fatalf("%s status answered %d, want 200", kind, answer.code)
		}
	}
	if err := second.service.Observe(t.Context(), statuscache.Request{DER: revokedElsewhere.request}, revokedElsewhere.revokedResponse(t)); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Second)
	if answer := first.lookup(fetched.request); !answer.answersGood(fetched.good) {
		t.Fatalf("status fetched after the other store's revocation answered %d, want 200", answer.code)
	}
	if answer := first.lookup(revokedHere.request); !refused(answer) {
		t.Fatalf("lookup fetching a revoked status answered %d, want 503", answer.code)
	}
	if answer := first.lookup(revokedElsewhere.request); !refused(answer) {
		t.Fatalf("certificate the other store revoked answered %d, want 503", answer.code)
	}

	later := newStatusUpstream()
	later.answer(revokedElsewhere.request, revokedElsewhere.good)
	later.answer(revokedHere.request, revokedHere.good)
	reopened := newClockedResponder(t, root, clock, later, ca)
	for _, cert := range []issuedCert{revokedElsewhere, revokedHere} {
		if answer := reopened.lookup(cert.request); !refused(answer) {
			t.Fatalf("reopened cache answered %d for a revoked certificate, want 503", answer.code)
		}
	}
}

func TestCacheDirectoryInTheStoredFormatKeepsLoading(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	ca := newStatusCA(t, "client issuer")
	revoked, cached := ca.issue(t, 61), ca.issue(t, 62)
	verifier, err := ocspcache.NewVerifier([][]byte{ca.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	revokedID, err := verifier.Request(statuscache.Request{DER: revoked.request})
	if err != nil {
		t.Fatal(err)
	}
	cachedID, err := verifier.Request(statuscache.Request{DER: cached.request})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	floor := fmt.Sprintf(`{"At":%q,"Revoked":{%q:true}}`, at, revokedID.CertKey)
	for name, content := range map[string]string{
		"floor.json":                floor,
		"minimum.json":              floor,
		cachedID.CacheKey + ".json": fmt.Sprintf(`{"DER":%q,"ObservedAt":%q}`, base64.StdEncoding.EncodeToString(cached.good), at),
	} {
		if err = os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	upstream := newStatusUpstream()
	upstream.answer(revoked.request, revoked.good)
	upstream.answer(cached.request, cached.good)
	responder := newStatusResponder(t, root, upstream, ca)
	if answer := responder.lookup(revoked.request); !refused(answer) {
		t.Fatalf("revoked certificate answered %d, want 503", answer.code)
	}
	if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("cached status answered %d, want 200 with the stored response", answer.code)
	}
	if n := upstream.fetches(cached.request); n != 0 {
		t.Fatalf("upstream fetched the cached status %d times, want 0", n)
	}
}

func TestCacheHitsReplaceEachFloorFileInAtMostTwoHitsPerSecondOfClockAdvance(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))
	replacements := watchFloorFiles(t, f.root)
	for i := range 30 {
		f.clock.advance(100 * time.Millisecond)
		if answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good) {
			t.Fatalf("cache hit %d answered %d, want 200", i, answer.code)
		}
		replacements.look(t)
	}
	replacements.atMost(t, 6, "by cache hits over 3s of clock advance")
}

func TestCacheHitIsNotServedWhileTheFloorWriteItNeedsWaitsForTheLock(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.first)
	f.responder.service.SetFetcher(upstreamFunc(unreachable))
	release := holdCacheLock(t, f.root)
	f.clock.advance(1500 * time.Millisecond)
	done := make(chan statusAnswer, 1)
	go func() { done <- f.responder.lookup(f.first.request) }()
	select {
	case answer := <-done:
		if answer.code == http.StatusOK {
			t.Fatal("cache hit answered 200 while the floor write it needs waited for the cache lock")
		}
	case <-time.After(500 * time.Millisecond):
	}

	release()
	deadline := time.Now().Add(3 * time.Second)
	for answer := f.responder.lookup(f.first.request); !answer.answersGood(f.first.good); answer = f.responder.lookup(f.first.request) {
		if time.Now().After(deadline) {
			t.Fatalf("cache hits still answered %d 3s after the cache lock was released, want 200", answer.code)
		}
		time.Sleep(100 * time.Millisecond)
	}
	<-done
}
