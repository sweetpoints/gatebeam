package acme

import (
	"context"
	"errors"
	"gatebeam-ca/internal/modules/pki/domain"
	"gatebeam-ca/internal/platform/transaction"
	"time"
)

var ErrOrderNotReady = errors.New("order is not ready")
var ErrBadCSR = errors.New("CSR rejected")
var ErrOrderNotFound = errors.New("order does not exist")

type OrderRepository interface {
	Account(transaction.Scope, string, string) (domain.Account, error)
	Principal(transaction.Scope, string) (domain.Principal, error)
	InsertOrder(transaction.Scope, domain.Order) error
	Order(transaction.Scope, string, string) (domain.Order, error)
	SaveOrder(transaction.Scope, domain.Order, int64) error
	Orders(transaction.Scope, string, string) ([]string, error)
	ReserveSerial(transaction.Scope, domain.IssuerID, domain.Serial) error
	InsertCertificate(transaction.Scope, domain.IssuedCertificate) error
	Certificate(transaction.Scope, string) (domain.IssuedCertificate, error)
	// OrderCounts returns how many orders the principal created after
	// createdAfter, and how many of its orders are pending or ready and expire
	// after pendingAfter.
	OrderCounts(sc transaction.Scope, principal string, createdAfter, pendingAfter time.Time) (created, pending int, err error)
	// LiveCertificates counts the principal's certificates whose notAfter is
	// at or after the given time, revoked ones included.
	LiveCertificates(transaction.Scope, string, time.Time) (int, error)
	// PruneDeadOrders deletes at most limit orders, of any principal, that
	// were created before createdBefore, have no certificate, and are invalid
	// or pending or ready with expires at or before now. It deletes nothing
	// while another transaction holds the pruning lock for the same schema.
	PruneDeadOrders(sc transaction.Scope, createdBefore, now time.Time, limit int) error
}
type HTTP01 interface {
	Validate(context.Context, string, string, string) error
}
type Signer interface {
	NewSerial() (domain.IssuerID, domain.Serial, error)
	Sign([]byte, domain.Policy, []string, domain.Serial, time.Time) (domain.IssuedCertificate, error)
}
type OrderService struct {
	tx        transaction.Runner
	repo      OrderRepository
	random    Random
	validator HTTP01
	signer    Signer
	now       Clock
	limits    issuanceLimiter
}

// NewOrders applies the issuance limits and dead-order retention that
// limits.go defines.
func NewOrders(tx transaction.Runner, r OrderRepository, random Random, v HTTP01, signer Signer, now Clock) *OrderService {
	if now == nil {
		now = time.Now
	}
	return &OrderService{tx, r, random, v, signer, now, defaultIssuanceLimiter()}
}

type AccountRef struct{ Directory, ID, Thumbprint string }

// current always locks principal before reading current account state. Key bytes
// used earlier for JWS verification are not a durable authorization decision.
func (s *OrderService) current(sc transaction.Scope, ref AccountRef, now time.Time) (domain.Account, domain.Principal, error) {
	a, e := s.repo.Account(sc, ref.Directory, ref.ID)
	if e != nil {
		return a, domain.Principal{}, e
	}
	p, e := s.repo.Principal(sc, a.PrincipalID)
	if e != nil {
		return a, p, e
	}
	a, e = s.repo.Account(sc, ref.Directory, ref.ID)
	if e != nil {
		return a, p, e
	}
	if a.Status == "deactivated" {
		return a, p, errors.Join(ErrDenied, domain.ErrAccountDeactivated)
	}
	if p.Authorize(ref.Directory, now) != nil || a.Status != "valid" || a.Thumbprint != ref.Thumbprint {
		return a, p, ErrDenied
	}
	return a, p, nil
}
func (s *OrderService) load(sc transaction.Scope, ref AccountRef, id string, now time.Time) (domain.Order, domain.Account, domain.Principal, error) {
	a, p, e := s.current(sc, ref, now)
	if e != nil {
		return domain.Order{}, a, p, e
	}
	o, e := s.repo.Order(sc, id, a.ID)
	if errors.Is(e, ErrNotFound) {
		e = ErrOrderNotFound
	}
	if e != nil {
		return o, a, p, e
	}
	if o.Authorize(p, now) != nil {
		return o, a, p, ErrDenied
	}
	return o, a, p, nil
}
func (s *OrderService) NewOrder(ctx context.Context, ref AccountRef, names []string) (domain.Order, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	var out domain.Order
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		now := s.now()
		a, p, e := s.current(sc, ref, now)
		if e != nil {
			return e
		}
		policy, e := domain.NewPolicy(p.Names, p.Usage)
		if e != nil || policy.Authorize(names) != nil {
			return ErrDenied
		}
		if e = s.limits.admitOrder(sc, s.repo, p.ID, now); e != nil {
			return e
		}
		if e = s.repo.PruneDeadOrders(sc, now.Add(-DeadOrderRetention), now, DeadOrderBatch); e != nil {
			return e
		}
		id, e := s.random.Random()
		if e != nil {
			return e
		}
		ch := make([]domain.Challenge, len(names))
		for i, n := range names {
			cid, e := s.random.Random()
			if e != nil {
				return e
			}
			token, e := s.random.Random()
			if e != nil {
				return e
			}
			ch[i] = domain.Challenge{ID: cid, Name: n, Token: token, Status: "pending"}
		}
		o, e := domain.NewOrder(id, a.ID, p, names, ch, now)
		if e != nil {
			return e
		}
		if e = s.repo.InsertOrder(sc, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	if e != nil {
		return domain.Order{}, e
	}
	return out, nil
}
func (s *OrderService) Order(ctx context.Context, ref AccountRef, id string) (domain.Order, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	var out domain.Order
	now := s.now()
	e := s.tx.Within(ctx, func(sc transaction.Scope) error { var e error; out, _, _, e = s.load(sc, ref, id, now); return e })
	if e != nil {
		return domain.Order{}, e
	}
	if out.Status != "valid" && !now.Before(out.Expires) {
		out.Status = "invalid"
	}
	return out, nil
}
func (s *OrderService) Orders(ctx context.Context, ref AccountRef, after string) ([]string, error) {
	ctx, cancel := bounded(ctx)
	defer cancel()
	var out []string
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		a, _, e := s.current(sc, ref, s.now())
		if e != nil {
			return e
		}
		out, e = s.repo.Orders(sc, a.ID, after)
		return e
	})
	return out, e
}
