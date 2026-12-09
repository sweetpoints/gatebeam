package status

import (
	"bytes"
	"context"
	"errors"
	"gatebeam/internal/modules/pki/domain"
	"gatebeam/internal/platform/transaction"
	"sync"
	"sync/atomic"
	"time"
)

// RootResponder is an offline-authorized status-only capability. It cannot
// issue certificates; its infrastructure owns standard CertID/CRL interpretation.
type RootResponder interface {
	MatchIssuer(CertID) error
	KnownIssuerID() domain.IssuerID
	// Registered refuses a registered intermediate other than the one that
	// root status answers for.
	Registered([]byte) error
	// Sign signs a root OCSP response from an accepted root CRL.
	Sign(CertID, RootCRL, time.Time) ([]byte, error)
	// RootList reads and validates the root CRL file.
	RootList(context.Context) (RootCRL, error)
}
type RootCRL struct {
	RevokedSerials []string
	Issuer         domain.IssuerID
	Number         int64
	DER            []byte
	NextUpdate     time.Time
	// IssuerRevoked reports that the CRL lists the intermediate that root
	// status answers for.
	IssuerRevoked bool
}
type RootRepository interface {
	AcceptRootCRL(transaction.Scope, RootCRL) error
	IssuerDER(transaction.Scope, domain.IssuerID) ([]byte, error)
}

// ErrNoRootCRL is returned for root status while no accepted root CRL is
// before its nextUpdate.
var ErrNoRootCRL = errors.New("no current accepted root CRL")

// rootCRLCheckPeriod is how often Start has the root CRL file checked.
const rootCRLCheckPeriod = time.Second

// RootService serves root status from the root CRL it last accepted. Requests
// read no file and touch no database; Check reads the file and accepts a
// changed one.
type RootService struct {
	tx        transaction.Runner
	repo      RootRepository
	responder RootResponder
	now       func() time.Time
	checking  sync.Mutex
	// accepted is the root CRL that Check last accepted, nil before the first
	// and after a check that fails closed; served refuses it once its
	// nextUpdate has passed.
	accepted atomic.Pointer[RootCRL]
	// issuerRevoked is set once an accepted root CRL lists the intermediate.
	issuerRevoked atomic.Bool
}

func NewRoot(tx transaction.Runner, repo RootRepository, responder RootResponder) *RootService {
	return &RootService{tx: tx, repo: repo, responder: responder, now: time.Now}
}

// Start confirms that the registered intermediate is the one root status
// answers for and accepts the root CRL file, then checks the file every
// second until ctx ends.
func (s *RootService) Start(ctx context.Context) error {
	registered, cancel := bounded(ctx)
	defer cancel()
	if e := s.tx.Within(registered, func(sc transaction.Scope) error {
		der, e := s.repo.IssuerDER(sc, s.responder.KnownIssuerID())
		if e != nil {
			return e
		}
		return s.responder.Registered(der)
	}); e != nil {
		return e
	}
	if e := s.Check(ctx); e != nil {
		return e
	}
	go func() {
		tick := time.NewTicker(rootCRLCheckPeriod)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				_ = s.Check(ctx)
			}
		}
	}()
	return nil
}

// Check reads the root CRL file once. A file with the bytes of the accepted
// CRL changes nothing. Any other file is served only once AcceptRootCRL has
// accepted it; a file that cannot be read, validated or accepted makes root
// status fail closed until a later check accepts one. A check that ends
// because ctx ended changes nothing.
func (s *RootService) Check(ctx context.Context) error {
	s.checking.Lock()
	defer s.checking.Unlock()
	bound, cancel := bounded(ctx)
	defer cancel()
	list, e := s.responder.RootList(bound)
	if e == nil {
		if accepted := s.accepted.Load(); accepted != nil && bytes.Equal(accepted.DER, list.DER) {
			return nil
		}
		e = s.tx.Within(bound, func(sc transaction.Scope) error { return s.repo.AcceptRootCRL(sc, list) })
	}
	if e != nil {
		if ctx.Err() == nil {
			s.accepted.Store(nil)
		}
		return e
	}
	if list.IssuerRevoked {
		s.issuerRevoked.Store(true)
	}
	s.accepted.Store(&list)
	return nil
}

// IssuerRevoked reports whether a root CRL accepted by this service has
// listed the intermediate.
func (s *RootService) IssuerRevoked() bool { return s.issuerRevoked.Load() }

// served returns the accepted root CRL while it is before its nextUpdate.
func (s *RootService) served() (RootCRL, error) {
	list := s.accepted.Load()
	if list == nil || !s.now().Before(list.NextUpdate) {
		return RootCRL{}, ErrNoRootCRL
	}
	return *list, nil
}

func (s *RootService) OCSP(_ context.Context, id CertID) ([]byte, error) {
	if e := s.responder.MatchIssuer(id); e != nil {
		return nil, e
	}
	list, e := s.served()
	if e != nil {
		return nil, e
	}
	return s.responder.Sign(id, list, s.now())
}

type OCSPService interface {
	OCSP(context.Context, CertID) ([]byte, error)
}
type Responders struct{ Leaf, Root OCSPService }

func (s Responders) OCSP(ctx context.Context, id CertID) ([]byte, error) {
	b, e := s.Leaf.OCSP(ctx, id)
	if e == ErrUnknownIssuer && s.Root != nil {
		return s.Root.OCSP(ctx, id)
	}
	return b, e
}

func (s *RootService) ReadRootCRL(context.Context) ([]byte, error) {
	list, e := s.served()
	if e != nil {
		return nil, e
	}
	return list.DER, nil
}
