package statuscache

import (
	"context"
	"errors"
	"gatebeam/internal/modules/certificates/domain"
	"time"
)

type Request struct {
	DER               []byte
	IssuerFingerprint string
}

// Store keeps signed responses and the floor that makes serving them safe
// across restarts: the latest observation time and the certificate keys known
// to be revoked. Load and Floor only read: they wait for no writer and list
// no directory. Save and Record write durably before they return, and writers
// take turns, across every store on the same cache location. floorState, in
// floor.go, decides when Service writes the floor.
type Store interface {
	// Load returns the response stored under a cache key.
	Load(context.Context, string) (domain.CachedStatus, error)
	// Floor returns the persisted floor as it applies to one certificate key.
	Floor(context.Context, string) (Floor, error)
	// Save stores a response under a cache key.
	Save(context.Context, string, domain.CachedStatus) error
	// Record persists an observation time and certificate keys known to be
	// revoked. It refuses a time earlier than the persisted one. It never
	// drops a persisted revocation, including one that another store on the
	// same location persisted. When it refuses the revocations it was given,
	// it writes nothing and returns ErrRevocationRefused.
	Record(context.Context, time.Time, []string) error
}

// ErrRevocationRefused is the error Store.Record returns when it refuses the
// revocations it was given. Any other error from Record is a failed write.
var ErrRevocationRefused = errors.New("status store refused the revocations")

// Floor is the persisted floor as it applies to one certificate: the latest
// persisted observation time, and whether the certificate is known revoked.
type Floor struct {
	At      time.Time
	Revoked bool
}

type Fetcher interface {
	Fetch(context.Context, string, []byte) ([]byte, error)
}

// Clock reads the current time. The service uses only the wall-clock part of
// each reading.
type Clock func() time.Time

type Identity struct{ IssuerFingerprint, CertKey, CacheKey string }
type Verdict struct{ Good, Revoked bool }

// Verifier parses requests and checks responses. Service calls its methods
// without a lock of its own, so calls may run concurrently with one another.
type Verifier interface {
	Request(Request) (Identity, error)
	Verify(Request, []byte, time.Time) (Verdict, error)
	AddIssuers([][]byte) error
	Issuers() [][]byte
}
