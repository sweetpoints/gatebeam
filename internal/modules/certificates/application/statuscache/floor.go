package statuscache

import (
	"context"
	"errors"
	"sync"
	"time"
)

// persistBound is how far the persisted observation time may lag the latest
// observation used to serve a response.
const persistBound = time.Second

// retryGap is the least elapsed time between the starts of two floor writes
// while floor writes are failing.
const retryGap = time.Second

// floorState is the service's floor in memory: the latest observation, the
// certificates known to be revoked, and what of both is known to be
// persisted.
//
//   - begin reads the clock when a lookup or an observation starts, and read
//     takes each later reading, such as the one when an upstream fetch
//     returns. Each compares its reading with the observation floor in one
//     critical section that does no I/O, and an accepted reading becomes the
//     floor. A reading earlier than the floor, by any amount, is refused. The
//     floor is never earlier than the persisted time the store reports, so
//     after a restart a clock earlier than that time is refused too.
//   - Every observation time held or compared is a wall-clock time without a
//     monotonic reading: Go compares two times that both carry one by those
//     readings alone, and they never move backwards.
//   - A response is served only while the persisted observation time is at
//     most persistBound behind the observation it is served at. When it is
//     further behind, the lookup waits for a write of the floor, which the
//     lookups waiting at the time share. A lookup for a certificate known to
//     be revoked, one whose clock reading is refused, and one made while
//     floor writes are failing are refused without waiting for a write.
//   - A revocation applies in memory at once. The lookup or observation that
//     learned it returns once it is persisted, or with an error once a floor
//     write has failed or the store has refused it, as the last point
//     describes. A newly stored response is stored only once the persisted
//     time has reached its observation.
//   - One floor write runs at a time. It writes the latest observation and
//     every revocation this service learned and still holds. When the store
//     refuses the revocations that a write adds (ErrRevocationRefused), this
//     service drops them, and the lookups and observations that learned them
//     return an error; the lookups waiting for that write wait for the next
//     one, and no other lookup or observation is refused for it. When a write
//     fails in any other way, every lookup and observation is refused until a
//     write that holds every revocation this service learned and still holds
//     succeeds. While writes fail, the next write starts no sooner than
//     retryGap after the previous one started, from the first lookup or
//     observation after that.
type floorState struct {
	store Store

	mu sync.Mutex
	// observed is the latest clock reading or persisted time seen.
	observed time.Time
	// persistedAt is the latest observation time known to be persisted.
	persistedAt time.Time
	// revoked holds the certificate keys known to be revoked. The value is the
	// number of the revocation when this service learned it, and 0 when the
	// store reported it.
	revoked map[string]uint64
	// learned counts the revocations this service learned; persistedLearned
	// is learned as it stood when the latest successful write started.
	learned, persistedLearned uint64
	writing                   *floorWrite
	failed                    bool
	// lastWrite is when the latest write started. It is read only to measure
	// retryGap, so it keeps its monotonic reading.
	lastWrite time.Time
}

// floorWrite is one write of the floor in memory as it stood when it started.
type floorWrite struct {
	at      time.Time
	learned uint64
	done    chan struct{}
	err     error
}

func newFloorState(store Store) *floorState {
	return &floorState{store: store, revoked: map[string]uint64{}}
}

func wallClock(t time.Time) time.Time { return t.Round(0).UTC() }

// begin reads the persisted floor for certKey, then reads the clock for a
// lookup or an observation. It reports whether certKey is known revoked.
func (f *floorState) begin(ctx context.Context, clock Clock, certKey string) (time.Time, bool, error) {
	persisted, err := f.store.Floor(ctx, certKey)
	if err != nil {
		return time.Time{}, false, ErrUnsafe
	}
	at := wallClock(persisted.At)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.observed.Before(at) {
		f.observed = at
	}
	if f.persistedAt.Before(at) {
		f.persistedAt = at
	}
	if _, known := f.revoked[certKey]; persisted.Revoked && !known {
		f.revoked[certKey] = 0
	}
	now, err := f.readLocked(clock)
	if err != nil {
		return time.Time{}, false, err
	}
	_, revoked := f.revoked[certKey]
	return now, revoked, nil
}

// read takes a reading of the clock after begin's, such as the one when an
// upstream fetch returns.
func (f *floorState) read(clock Clock) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readLocked(clock)
}

func (f *floorState) readLocked(clock Clock) (time.Time, error) {
	if f.failed {
		f.retryLocked()
		return time.Time{}, ErrUnsafe
	}
	now := wallClock(clock())
	if now.Before(f.observed) {
		return time.Time{}, ErrUnsafe
	}
	f.observed = now
	return now, nil
}

// awaitServable returns once a response may be served for certKey at an
// observation at at.
func (f *floorState) awaitServable(ctx context.Context, certKey string, at time.Time) error {
	return f.awaitPersisted(ctx, certKey, at.Add(-persistBound))
}

// awaitStorable returns once a response observed at at may be stored for
// certKey.
func (f *floorState) awaitStorable(ctx context.Context, certKey string, at time.Time) error {
	return f.awaitPersisted(ctx, certKey, at)
}

// awaitPersisted returns nil once the persisted observation time is at least
// need. It returns ErrUnsafe at once when certKey is known revoked or floor
// writes are failing, and when the write it waits for fails or ctx ends. A
// write the store refused for its revocations alone is no failure here.
func (f *floorState) awaitPersisted(ctx context.Context, certKey string, need time.Time) error {
	for {
		f.mu.Lock()
		if _, revoked := f.revoked[certKey]; revoked {
			f.mu.Unlock()
			return ErrUnsafe
		}
		if f.failed {
			f.retryLocked()
			f.mu.Unlock()
			return ErrUnsafe
		}
		if !f.persistedAt.Before(need) {
			f.mu.Unlock()
			return nil
		}
		write := f.writeLocked()
		f.mu.Unlock()
		if err := write.wait(ctx); err != nil && !errors.Is(err, ErrRevocationRefused) {
			return ErrUnsafe
		}
	}
}

// revoke applies a revocation of certKey and returns once it is persisted. It
// returns ErrUnsafe once a write has failed or the store has refused the
// revocation. Cancelling ctx does not end the wait.
func (f *floorState) revoke(ctx context.Context, certKey string) error {
	ctx = context.WithoutCancel(ctx)
	f.mu.Lock()
	number, known := f.revoked[certKey]
	if !known {
		f.learned++
		number = f.learned
		f.revoked[certKey] = number
	}
	for number > f.persistedLearned && f.revoked[certKey] == number {
		if f.failed {
			f.retryLocked()
			f.mu.Unlock()
			return ErrUnsafe
		}
		write := f.writeLocked()
		f.mu.Unlock()
		if err := write.wait(ctx); err != nil && !errors.Is(err, ErrRevocationRefused) {
			return ErrUnsafe
		}
		f.mu.Lock()
	}
	held := f.revoked[certKey] == number
	f.mu.Unlock()
	if !held {
		// A write the store refused dropped it.
		return ErrUnsafe
	}
	return nil
}

// writeLocked returns the write in progress, or starts one.
func (f *floorState) writeLocked() *floorWrite {
	if f.writing == nil {
		f.startLocked()
	}
	return f.writing
}

// retryLocked starts a write once retryGap has passed since the last one
// started.
func (f *floorState) retryLocked() {
	if f.writing == nil && time.Since(f.lastWrite) >= retryGap {
		f.startLocked()
	}
}

func (f *floorState) startLocked() {
	write := &floorWrite{at: f.observed, learned: f.learned, done: make(chan struct{})}
	var keys []string
	for key, number := range f.revoked {
		if number > 0 {
			keys = append(keys, key)
		}
	}
	f.writing = write
	f.lastWrite = time.Now()
	go f.finish(write, keys)
}

func (f *floorState) finish(write *floorWrite, keys []string) {
	err := f.store.Record(context.Background(), write.at, keys)
	f.mu.Lock()
	f.writing = nil
	if err != nil {
		if !errors.Is(err, ErrRevocationRefused) || !f.dropLocked(keys) {
			f.failed = true
		}
	} else {
		if f.persistedAt.Before(write.at) {
			f.persistedAt = write.at
		}
		f.persistedLearned = max(f.persistedLearned, write.learned)
		if f.persistedLearned == f.learned {
			f.failed = false
		}
	}
	write.err = err
	f.mu.Unlock()
	close(write.done)
}

// dropLocked removes the revocations among keys that no write has persisted,
// the ones a refused write added, and reports whether there were any.
func (f *floorState) dropLocked(keys []string) bool {
	dropped := false
	for _, key := range keys {
		if f.revoked[key] > f.persistedLearned {
			delete(f.revoked, key)
			dropped = true
		}
	}
	return dropped
}

func (w *floorWrite) wait(ctx context.Context) error {
	select {
	case <-w.done:
		return w.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
