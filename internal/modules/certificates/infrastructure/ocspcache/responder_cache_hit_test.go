package ocspcache_test

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFiftyCacheHitsAfterCachingReplaceEachFloorFileInAtMostOneHit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ocsp-cache")
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 31)
	upstream := newStatusUpstream()
	upstream.answer(cert.request, cert.good)
	responder := newStatusResponder(t, root, upstream, ca)

	if answer := responder.lookup(cert.request); !answer.answersGood(cert.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}
	replacements := watchFloorFiles(t, root)
	for i := range 50 {
		if answer := responder.lookup(cert.request); !answer.answersGood(cert.good) {
			t.Fatalf("cache hit %d answered %d, want 200 with the cached response", i, answer.code)
		}
		replacements.look(t)
	}
	if n := upstream.fetches(cert.request); n != 1 {
		t.Fatalf("upstream fetched %d times, want 1: every lookup after the first is a cache hit", n)
	}
	replacements.atMost(t, 1, "after the status was cached")
}

func TestCachedStatusIsAnsweredWhileAnotherIssuersFetchWaits(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ocsp-cache")
	waitingCA, cachedCA := newStatusCA(t, "waiting issuer"), newStatusCA(t, "cached issuer")
	cached, waiting := cachedCA.issue(t, 32), waitingCA.issue(t, 33)
	upstream := newStatusUpstream()
	upstream.answer(cached.request, cached.good)
	upstream.hold(waiting.request)
	responder := newStatusResponder(t, root, upstream, waitingCA, cachedCA)

	if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	waitingDone := make(chan statusAnswer, 1)
	go func() { waitingDone <- responder.lookup(waiting.request) }()
	cachedDone := make(chan statusAnswer, 1)
	cachedPending := false
	defer func() {
		upstream.release()
		<-waitingDone
		if cachedPending {
			<-cachedDone
		}
	}()
	select {
	case <-upstream.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the uncached lookup never reached its upstream fetch")
	}

	cachedPending = true
	go func() { cachedDone <- responder.lookup(cached.request) }()
	select {
	case answer := <-cachedDone:
		cachedPending = false
		if !answer.answersGood(cached.good) {
			t.Fatalf("cached status answered %d while another issuer's fetch waited, want 200 with the cached response", answer.code)
		}
	case <-time.After(time.Second):
		t.Fatal("cached status was not answered within 1s while another issuer's fetch waited")
	}
}
