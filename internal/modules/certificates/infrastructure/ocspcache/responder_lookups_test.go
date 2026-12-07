package ocspcache_test

import (
	"bytes"
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// heldUpstream returns held's good response to the first request for held
// only after release is closed, and closes started when that fetch begins.
// Later fetches for held get its response at once; other answers every other
// request.
type heldUpstream struct {
	held             issuedCert
	other            upstreamFunc
	started, release chan struct{}
	once             sync.Once
}

func (u *heldUpstream) fetch(ctx context.Context, issuer string, request []byte) ([]byte, error) {
	if !bytes.Equal(request, u.held.request) {
		return u.other(ctx, issuer, request)
	}
	first := false
	u.once.Do(func() { first = true; close(u.started) })
	if first {
		select {
		case <-u.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return u.held.good, nil
}

// newHeldFetch registers the issuers of two certificates, caches the second
// certificate's status, and returns an upstream that holds the first fetch of
// the first certificate's status.
func newHeldFetch(t *testing.T) (first, second issuedCert, responder *statusResponder, upstream *heldUpstream) {
	t.Helper()
	first, second = newTwoIssuedCerts(t)
	upstream = &heldUpstream{held: first, other: upstreamAnswers(second), started: make(chan struct{}), release: make(chan struct{})}
	responder = newStatusResponder(t, filepath.Join(t.TempDir(), "cache"), upstreamFunc(upstream.fetch), first.ca, second.ca)
	if answer := responder.lookup(second.request); !answer.answersGood(second.good) {
		t.Fatalf("second certificate's status was not cached: %d", answer.code)
	}
	return first, second, responder, upstream
}

// lookupDuringFetch starts a lookup for fetched, waits until its upstream
// fetch has begun, starts a lookup for during, and lets the fetch finish once
// the second lookup has had time to reach the service.
func lookupDuringFetch(responder *statusResponder, upstream *heldUpstream, fetched, during []byte) (statusAnswer, statusAnswer) {
	first := make(chan statusAnswer, 1)
	go func() { first <- responder.lookup(fetched) }()
	<-upstream.started
	second := make(chan statusAnswer, 1)
	go func() { second <- responder.lookup(during) }()
	time.Sleep(100 * time.Millisecond)
	close(upstream.release)
	return <-first, <-second
}

func TestCachedStatusAnswersALookupMadeDuringAnotherIssuersFetch(t *testing.T) {
	first, second, responder, upstream := newHeldFetch(t)

	fetched, cached := lookupDuringFetch(responder, upstream, first.request, second.request)
	if !fetched.answersGood(first.good) {
		t.Fatalf("fetched status answered %d, want 200 with the upstream response", fetched.code)
	}
	if !cached.answersGood(second.good) {
		t.Fatalf("cached status answered %d, want 200 with the cached response", cached.code)
	}
}

func TestStatusLookupMadeDuringAFetchForTheSameCertificateIsAnswered(t *testing.T) {
	first, _, responder, upstream := newHeldFetch(t)

	fetched, during := lookupDuringFetch(responder, upstream, first.request, first.request)
	if !fetched.answersGood(first.good) {
		t.Fatalf("fetched status answered %d, want 200 with the upstream response", fetched.code)
	}
	if !during.answersGood(first.good) {
		t.Fatalf("lookup made during the fetch answered %d, want 200 with a good response", during.code)
	}
}
