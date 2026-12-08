package statuscache

import (
	"bytes"
	"context"
	"errors"
	"gatebeam/internal/modules/certificates/domain"
	"sync"
	"time"
)

var ErrUnsafe = errors.New("OCSP status unavailable or unsafe")

const MaxDER = 64 << 10

// Service answers status lookups from the store, fetching a response upstream
// when none it holds is usable. floorState, in floor.go, keeps answers safe
// across clock steps, revocations and restarts. No lock that every lookup
// takes is held across an upstream fetch or a store write.
type Service struct {
	store    Store
	verifier Verifier
	floor    *floorState

	mu    sync.RWMutex
	fetch Fetcher
	clock Clock

	flightsMu sync.Mutex
	flights   map[string]*flight
}

// flight is one upstream fetch, shared by the lookups for one cache key that
// wait for it.
type flight struct {
	done chan struct{}
	// revoking is closed once the fetched response revoked the certificate.
	revoking chan struct{}
	der      []byte
	at       time.Time
	verdict  Verdict
	err      error
}

func New(store Store, verifier Verifier, fetch Fetcher) (*Service, error) {
	if store == nil || verifier == nil {
		return nil, ErrUnsafe
	}
	return &Service{store: store, verifier: verifier, floor: newFloorState(store), fetch: fetch, clock: time.Now, flights: map[string]*flight{}}, nil
}
func (s *Service) AddIssuers(issuers [][]byte) error { return s.verifier.AddIssuers(issuers) }
func (s *Service) Issuers() [][]byte                 { return s.verifier.Issuers() }
func (s *Service) SetFetcher(fetch Fetcher)          { s.mu.Lock(); defer s.mu.Unlock(); s.fetch = fetch }

// SetClock sets the clock that lookups and observations read. New sets the
// system clock.
func (s *Service) SetClock(clock Clock) { s.mu.Lock(); defer s.mu.Unlock(); s.clock = clock }

func (s *Service) settings() (Fetcher, Clock) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fetch, s.clock
}

// record checks a response observed at now and keeps what it says: a
// revocation in the floor, a good response in the store.
func (s *Service) record(ctx context.Context, r Request, id Identity, der []byte, now time.Time, revoking chan struct{}) (Verdict, error) {
	verdict, err := s.verifier.Verify(r, der, now)
	if err != nil {
		return verdict, err
	}
	if verdict.Revoked {
		if revoking != nil {
			close(revoking)
		}
		return verdict, s.floor.revoke(ctx, id.CertKey)
	}
	if !verdict.Good {
		return verdict, ErrUnsafe
	}
	if err = s.floor.awaitStorable(ctx, id.CertKey, now); err != nil {
		return verdict, err
	}
	if err = s.store.Save(ctx, id.CacheKey, domain.CachedStatus{DER: bytes.Clone(der), ObservedAt: now}); err != nil {
		return verdict, ErrUnsafe
	}
	return verdict, nil
}

// Observe records a response for a request. It returns nil only once a
// revocation is persisted or a good response is stored, and an error
// otherwise; it stores no response that is not good.
func (s *Service) Observe(ctx context.Context, r Request, der []byte) error {
	_, clock := s.settings()
	id, err := s.verifier.Request(r)
	if err != nil {
		return err
	}
	now, _, err := s.floor.begin(ctx, clock, id.CertKey)
	if err != nil {
		return err
	}
	_, err = s.record(ctx, r, id, der, now, nil)
	return err
}

// Lookup answers r with a good response, from the store or fetched upstream.
// It checks the response, and serves it as floorState allows, at a clock
// reading no earlier than its own first reading or the time the response was
// observed.
func (s *Service) Lookup(ctx context.Context, r Request) ([]byte, error) {
	fetch, clock := s.settings()
	id, err := s.verifier.Request(r)
	if err != nil {
		return nil, err
	}
	now, revoked, err := s.floor.begin(ctx, clock, id.CertKey)
	if err != nil || revoked {
		return nil, ErrUnsafe
	}
	cached, loadErr := s.store.Load(ctx, id.CacheKey)
	if loadErr == nil && now.Before(cached.ObservedAt) {
		// The response was stored after this lookup read the clock.
		if now, err = s.floor.read(clock); err != nil {
			return nil, ErrUnsafe
		}
	}
	if loadErr == nil && !now.Before(cached.ObservedAt) {
		if verdict, e := s.verifier.Verify(r, cached.DER, now); e == nil && verdict.Good {
			if s.floor.awaitServable(ctx, id.CertKey, now) != nil {
				return nil, ErrUnsafe
			}
			return bytes.Clone(cached.DER), nil
		}
	}
	if fetch == nil {
		return nil, ErrUnsafe
	}
	f, err := s.sharedFetch(ctx, fetch, clock, r, id)
	if err != nil || !f.verdict.Good {
		return nil, ErrUnsafe
	}
	at := f.at
	if now.After(at) {
		// The fetch returned before this lookup read the clock.
		if verdict, e := s.verifier.Verify(r, f.der, now); e != nil || !verdict.Good {
			return nil, ErrUnsafe
		}
		at = now
	}
	if s.floor.awaitServable(ctx, id.CertKey, at) != nil {
		return nil, ErrUnsafe
	}
	return bytes.Clone(f.der), nil
}

// sharedFetch waits for the fetch for r's cache key, starting it when none is
// in progress. The fetch runs apart from ctx. When ctx ends, sharedFetch
// returns at once, unless the fetched response has revoked the certificate;
// then sharedFetch waits until the fetch has finished with that revocation.
func (s *Service) sharedFetch(ctx context.Context, fetch Fetcher, clock Clock, r Request, id Identity) (*flight, error) {
	s.flightsMu.Lock()
	f := s.flights[id.CacheKey]
	if f == nil {
		f = &flight{done: make(chan struct{}), revoking: make(chan struct{})}
		s.flights[id.CacheKey] = f
		go s.runFlight(context.WithoutCancel(ctx), f, fetch, clock, r, id)
	}
	s.flightsMu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		select {
		case <-f.revoking:
			<-f.done
		default:
			return nil, ctx.Err()
		}
	}
	return f, f.err
}

func (s *Service) runFlight(ctx context.Context, f *flight, fetch Fetcher, clock Clock, r Request, id Identity) {
	defer func() {
		s.flightsMu.Lock()
		delete(s.flights, id.CacheKey)
		s.flightsMu.Unlock()
		close(f.done)
	}()
	fetchCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	der, err := fetch.Fetch(fetchCtx, id.IssuerFingerprint, r.DER)
	cancel()
	if err != nil {
		f.err = ErrUnsafe
		return
	}
	if f.at, f.err = s.floor.read(clock); f.err != nil {
		return
	}
	f.der = der
	f.verdict, f.err = s.record(ctx, r, id, der, f.at, f.revoking)
}
