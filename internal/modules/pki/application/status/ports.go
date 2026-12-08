// Package status owns authoritative certificate status and permanent revocation.
package status

import (
	"context"
	"errors"
	management "gatebeam/internal/modules/pki/application"
	"gatebeam/internal/modules/pki/domain"
	"gatebeam/internal/platform/transaction"
	"time"
)

var ErrUnknownIssuer = errors.New("unknown certificate issuer")
var ErrDenied = errors.New("certificate revocation denied")

type ActorRef = management.ActorRef
type CertID struct {
	Hash              string
	NameHash, KeyHash []byte
	Serial            domain.Serial
}
type Record struct {
	State      domain.CertificateStatus
	Revocation domain.Revocation
}
type Owner struct {
	PrincipalID, AccountID, Directory, OrderID string
	Names                                      []string
}
type Repository interface {
	Owner(transaction.Scope, domain.IssuerID, domain.Serial) (Owner, error)
	Principal(transaction.Scope, string) (domain.Principal, error)
	Account(transaction.Scope, string, string) (domain.Account, error)
	Certificate(transaction.Scope, string) (domain.IssuedCertificate, error)
	AuthorizedNames(transaction.Scope, string, time.Time) ([]string, error)
	Status(transaction.Scope, domain.IssuerID, domain.Serial) (Record, error)
	Revoke(transaction.Scope, domain.IssuerID, domain.Revocation) error
	ReserveResponder(transaction.Scope, domain.IssuerID, domain.Serial, []byte) error
	// CRLState reads, without a lock, the issuer's stored CRL, its CRL number
	// counter and its revocation count.
	CRLState(transaction.Scope, domain.IssuerID) (CRLState, error)
	// CRLRevocations reads the issuer's revocation count and then its
	// revocations, so the revocations include every one that the count covers.
	CRLRevocations(transaction.Scope, domain.IssuerID) (int64, []domain.Revocation, error)
	// StoreCRL stores der, which carries CRL number counter+1, as the issuer's
	// CRL signed at the given revocation count, and advances the counter to
	// its number. It stores nothing and returns false when the counter no
	// longer equals counter.
	StoreCRL(sc transaction.Scope, issuer domain.IssuerID, counter int64, der []byte, revocations int64) (bool, error)
}

// StoredCRL is an issuer's stored signed CRL. DER is nil when none is stored.
type StoredCRL struct {
	DER                    []byte
	Number                 int64
	ThisUpdate, NextUpdate time.Time
	// Revocations is the issuer's revocation count that the CRL was signed at.
	Revocations int64
}

// CRLState is what CRL reads before it serves an issuer CRL.
type CRLState struct {
	Stored StoredCRL
	// Counter is the issuer's CRL number counter, 0 before its first CRL.
	Counter int64
	// Revocations is the issuer's revocation count now.
	Revocations int64
}

// listsEveryRevocation reports whether the stored CRL was signed at the
// issuer's current revocation count, so that it lists every revocation.
func (c CRLState) listsEveryRevocation() bool {
	return c.Stored.DER != nil && c.Stored.Revocations == c.Revocations
}

// current reports whether the stored CRL is served as it is at now: it lists
// every revocation, carries the counter's number, and less than half of its
// validity, thisUpdate to nextUpdate, has passed.
func (c CRLState) current(now time.Time) bool {
	s := c.Stored
	return c.listsEveryRevocation() && s.Number == c.Counter && now.Before(s.ThisUpdate.Add(s.NextUpdate.Sub(s.ThisUpdate)/2))
}

type SignedResponse struct {
	DER, CredentialDER []byte
	CredentialSerial   domain.Serial
}
type Signer interface {
	MatchIssuer(CertID) (domain.IssuerID, error)
	CertificateID([]byte) (domain.IssuerID, domain.Serial, error)
	MatchCertificateKey([]byte, []byte) bool
	SignOCSP(CertID, Record, time.Time) (SignedResponse, error)
	SignCRL(domain.IssuerID, int64, []domain.Revocation, time.Time) ([]byte, error)
}
type Service struct {
	tx     transaction.Runner
	repo   Repository
	signer Signer
	now    func() time.Time
}

func New(tx transaction.Runner, repo Repository, signer Signer, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{tx, repo, signer, now}
}
func bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 10*time.Second)
}
func (s *Service) OCSP(ctx context.Context, id CertID) ([]byte, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	issuer, e := s.signer.MatchIssuer(id)
	if e != nil {
		return nil, e
	}
	var out []byte
	e = s.tx.Within(ctx, func(sc transaction.Scope) error {
		r, e := s.repo.Status(sc, issuer, id.Serial)
		if e != nil {
			return e
		}
		signed, e := s.signer.SignOCSP(id, r, s.now())
		if e != nil {
			return e
		}
		if e = s.repo.ReserveResponder(sc, issuer, signed.CredentialSerial, signed.CredentialDER); e != nil {
			return e
		}
		out = signed.DER
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}

// crlAttempts bounds how many times one CRL call signs a CRL that another
// call stores first.
const crlAttempts = 3

var errCRLContended = errors.New("issuer CRL stored by other calls on every attempt")

// CRL serves the issuer's stored CRL while it is current (CRLState.current),
// reading it without a lock and writing nothing. Otherwise it signs a CRL
// with the next number from every revocation, stores it and serves it. When
// another call stores a CRL first, it serves that one if it is current and
// otherwise signs again; when other calls store first after each of
// crlAttempts signatures, it fails without reading the stored CRL again.
// When reading the revocations, signing or storing fails, it serves
// the stored CRL only if it lists every revocation and its nextUpdate is
// still ahead. When reading CRLState fails, it fails.
func (s *Service) CRL(ctx context.Context, id domain.IssuerID) ([]byte, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	for range crlAttempts {
		var state CRLState
		e := s.tx.Within(ctx, func(sc transaction.Scope) error {
			var e error
			state, e = s.repo.CRLState(sc, id)
			return e
		})
		if e != nil {
			return nil, e
		}
		now := s.now()
		if state.current(now) {
			return state.Stored.DER, nil
		}
		der, stored, e := s.signCRL(ctx, id, state.Counter, now)
		if e != nil {
			if state.listsEveryRevocation() && now.Before(state.Stored.NextUpdate) {
				return state.Stored.DER, nil
			}
			return nil, e
		}
		if stored {
			return der, nil
		}
	}
	return nil, errCRLContended
}

// signCRL signs a CRL with number counter+1 from the issuer's revocations and
// stores it, unless the counter has moved; it reports whether it stored it.
func (s *Service) signCRL(ctx context.Context, id domain.IssuerID, counter int64, now time.Time) ([]byte, bool, error) {
	var der []byte
	var stored bool
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		count, rows, e := s.repo.CRLRevocations(sc, id)
		if e != nil {
			return e
		}
		if der, e = s.signer.SignCRL(id, counter+1, rows, now); e != nil {
			return e
		}
		stored, e = s.repo.StoreCRL(sc, id, counter, der, count)
		return e
	})
	return der, stored, e
}
