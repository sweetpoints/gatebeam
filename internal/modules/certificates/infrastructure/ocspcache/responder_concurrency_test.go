package ocspcache_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLookupsForOtherIssuersAreAnsweredWhileAFetchWaits(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	waitingCA, cachedCA, fetchedCA := newStatusCA(t, "waiting issuer"), newStatusCA(t, "cached issuer"), newStatusCA(t, "fetched issuer")
	waiting, cached, fetched := waitingCA.issue(t, 3), cachedCA.issue(t, 4), fetchedCA.issue(t, 5)
	upstream := newStatusUpstream()
	for _, cert := range []issuedCert{waiting, cached, fetched} {
		upstream.answer(cert.request, cert.good)
	}
	upstream.hold(waiting.request)
	defer upstream.release()
	responder := newStatusResponder(t, root, upstream, waitingCA, cachedCA, fetchedCA)
	if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	waitingDone := make(chan statusAnswer, 1)
	go func() { waitingDone <- responder.lookup(waiting.request) }()
	select {
	case <-upstream.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the uncached lookup never reached its upstream fetch")
	}
	for _, lookup := range []struct {
		name string
		cert issuedCert
	}{{"cached status", cached}, {"uncached status whose upstream answers at once", fetched}} {
		done := make(chan statusAnswer, 1)
		go func() { done <- responder.lookup(lookup.cert.request) }()
		select {
		case answer := <-done:
			if !answer.answersGood(lookup.cert.good) {
				t.Fatalf("%s answered %d while another issuer's fetch waited, want 200 with its own response", lookup.name, answer.code)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s was not answered within 1s while another issuer's fetch waited", lookup.name)
		}
	}
	select {
	case answer := <-waitingDone:
		t.Fatalf("the lookup whose fetch waits answered %d before its fetch was released", answer.code)
	default:
	}

	upstream.release()
	if answer := <-waitingDone; !answer.answersGood(waiting.good) {
		t.Fatalf("the lookup whose fetch was released answered %d, want 200 with its response", answer.code)
	}
	if answer := responder.lookup(fetched.request); !answer.answersGood(fetched.good) {
		t.Fatalf("a later lookup for the fetched status answered %d, want 200", answer.code)
	}
	if n := upstream.fetches(fetched.request); n != 1 {
		t.Fatalf("upstream fetched the fetched status %d times, want 1: the later lookup is a cache hit", n)
	}
}

func TestCacheHitThatNeedsNoFloorWriteIsAnsweredWhileAnotherWriterHoldsTheCacheLock(t *testing.T) {
	f := newClockedIssuers(t)
	f.cache(t, f.second)
	fetched := make(chan struct{})
	closeFetched := sync.OnceFunc(func() { close(fetched) })
	answers := upstreamAnswers(f.first)
	f.responder.service.SetFetcher(upstreamFunc(func(ctx context.Context, issuer string, request []byte) ([]byte, error) {
		defer closeFetched()
		return answers(ctx, issuer, request)
	}))
	release := holdCacheLock(t, f.root)
	before := readDirectory(t, f.root)

	missDone := make(chan statusAnswer, 1)
	go func() { missDone <- f.responder.lookup(f.first.request) }()
	// The uncached lookup's store write is next once its fetch returns.
	select {
	case <-fetched:
	case <-time.After(time.Second):
	}
	hitDone := make(chan statusAnswer, 1)
	go func() { hitDone <- f.responder.lookup(f.second.request) }()
	select {
	case answer := <-hitDone:
		if !answer.answersGood(f.second.good) {
			t.Fatalf("cache hit answered %d while the cache lock was held, want 200 with the cached response", answer.code)
		}
	case <-time.After(time.Second):
		t.Fatal("cache hit was not answered within 1s while the cache lock was held")
	}
	if changed := before.changes(readDirectory(t, f.root)); len(changed) != 0 {
		t.Fatalf("cache directory changed while its lock was held: %v", changed)
	}

	release()
	if answer := <-missDone; !answer.answersGood(f.first.good) {
		t.Fatalf("uncached status answered %d once the cache lock was released, want 200 with the upstream response", answer.code)
	}
}

func TestStatusLookupsAreAnsweredWhenTheClockAdvancesDuringOnesClockRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fetchFirst leaves the first certificate's status uncached, so it
		// is fetched, with its upstream advancing the clock by another
		// second.
		fetchFirst bool
		// firstLookup is the certificate the first lookup asks about.
		firstLookup func(*clockedIssuers) issuedCert
	}{
		{"two cache hits", false, func(f *clockedIssuers) issuedCert { return f.second }},
		{"a cache hit and a fetch for another certificate", true, func(f *clockedIssuers) issuedCert { return f.second }},
		{"two lookups for the fetched certificate", true, func(f *clockedIssuers) issuedCert { return f.first }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClockedIssuers(t)
			f.cache(t, f.second)
			if tc.fetchFirst {
				answers := upstreamAnswers(f.first)
				f.responder.service.SetFetcher(upstreamFunc(func(ctx context.Context, issuer string, request []byte) ([]byte, error) {
					f.clock.advance(time.Second)
					return answers(ctx, issuer, request)
				}))
			} else {
				f.cache(t, f.first)
				f.responder.service.SetFetcher(upstreamFunc(unreachable))
			}
			first := tc.firstLookup(f)

			started, release := f.clock.holdNextRead()
			defer release()
			firstDone := make(chan statusAnswer, 1)
			go func() { firstDone <- f.responder.lookup(first.request) }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("the first lookup never read the clock")
			}
			f.clock.advance(time.Second)
			secondDone := make(chan statusAnswer, 1)
			go func() { secondDone <- f.responder.lookup(f.first.request) }()
			var second statusAnswer
			secondReturned := false
			select {
			case second = <-secondDone:
				secondReturned = true
			case <-time.After(time.Second):
			}
			release()
			firstAnswer := <-firstDone
			if !secondReturned {
				second = <-secondDone
			}
			if !firstAnswer.answersGood(first.good) {
				t.Fatalf("lookup whose clock read started first answered %d, want 200 with its own response", firstAnswer.code)
			}
			if !second.answersGood(f.first.good) {
				t.Fatalf("lookup started after the clock advanced answered %d, want 200 with its own response", second.code)
			}
		})
	}
}

func TestConcurrentLookupsWithTheSameUncachedRequestShareOneFetch(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	ca := newStatusCA(t, "client issuer")
	cert := ca.issue(t, 12)
	upstream := newStatusUpstream()
	upstream.answer(cert.request, cert.good)
	upstream.hold(cert.request)
	defer upstream.release()
	responder := newStatusResponder(t, root, upstream, ca)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstDone := make(chan statusAnswer, 1)
	go func() { firstDone <- responder.lookupContext(ctx, cert.request) }()
	select {
	case <-upstream.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first lookup never reached its upstream fetch")
	}
	const others = 9
	answers := make(chan statusAnswer, others)
	for range others {
		go func() { answers <- responder.lookup(cert.request) }()
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("the cancelled lookup did not return within 1s of its cancel")
	}

	upstream.release()
	for range others {
		if answer := <-answers; !answer.answersGood(cert.good) {
			t.Fatalf("lookup answered %d once the fetch was released, want 200 with the upstream response", answer.code)
		}
	}
	if n := upstream.fetches(cert.request); n != 1 {
		t.Fatalf("upstream fetched %d times for %d concurrent lookups, want 1", n, others+1)
	}
}

func TestCancelledLookupReturnsWhileOtherFetchesWait(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	ca := newStatusCA(t, "client issuer")
	cached := ca.issue(t, 100)
	upstream := newStatusUpstream()
	upstream.answer(cached.request, cached.good)
	defer upstream.release()
	responder := newStatusResponder(t, root, upstream, ca)
	if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("status was not cached: %d", answer.code)
	}

	// slots is the number of requests ocspcache.Handler admits at a time.
	const slots = 16
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make([]chan statusAnswer, slots)
	for i := range slots {
		cert := ca.issue(t, int64(200+i))
		upstream.hold(cert.request)
		lookupCtx := context.Background()
		if i == 0 {
			lookupCtx = ctx
		}
		done[i] = make(chan statusAnswer, 1)
		go func() { done[i] <- responder.lookupContext(lookupCtx, cert.request) }()
	}
	var first time.Time
	for i := range slots {
		wait := 5 * time.Second
		if i > 0 {
			wait = time.Until(first.Add(time.Second))
		}
		select {
		case <-upstream.started:
			if i == 0 {
				first = time.Now()
			}
		case <-time.After(wait):
			t.Fatalf("only %d of %d upstream fetches started in time", i, slots)
		}
	}

	cancelled := time.Now()
	cancel()
	select {
	case <-done[0]:
		if elapsed := time.Since(cancelled); elapsed > 500*time.Millisecond {
			t.Fatalf("cancelled lookup returned %v after its cancel, want within 500ms", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancelled lookup did not return within 500ms of its cancel")
	}
	if answer := responder.lookup(cached.request); !answer.answersGood(cached.good) {
		t.Fatalf("cache hit answered %d after the cancelled lookup returned, want 200 with the cached response", answer.code)
	}
	for i := 1; i < slots; i++ {
		select {
		case answer := <-done[i]:
			t.Fatalf("a lookup whose fetch waits answered %d before its fetch was released", answer.code)
		default:
		}
	}
	upstream.release()
	for i := 1; i < slots; i++ {
		<-done[i]
	}
}
