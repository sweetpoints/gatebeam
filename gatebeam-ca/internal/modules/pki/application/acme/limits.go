package acme

import (
	"errors"
	"gatebeam-ca/internal/modules/pki/domain"
	"gatebeam-ca/internal/platform/transaction"
	"time"
)

// ErrRateLimited refuses a new-order or a finalize that would take a principal
// past one of its issuance limits. The refused call's transaction writes
// nothing.
var ErrRateLimited = errors.New("ACME issuance limit reached")

// The issuance limits of one principal, and how long a dead order is kept.
// They are code constants: NewOrders applies them, and no configuration
// changes or disables them.
const (
	// A principal creates at most OrdersPerWindow orders within any
	// OrderWindow, whatever became of them.
	OrderWindow     = 3 * time.Hour
	OrdersPerWindow = 300
	// PendingOrderLimit bounds a principal's unexpired pending or ready orders.
	PendingOrderLimit = 300
	// LiveCertificateLimit bounds a principal's certificates, revoked ones
	// included, whose notAfter plus domain.CertificateGrace falls in the
	// current second or later.
	LiveCertificateLimit = 140
	// DeadOrderRetention is how long after its creation an order that never
	// issued a certificate, and is invalid or expired, is kept before
	// new-order deletes it. It is at least OrderWindow, so every order that
	// the window counts is still stored.
	DeadOrderRetention = 7 * 24 * time.Hour
	// DeadOrderBatch bounds how many dead orders one new-order deletes.
	DeadOrderBatch = 128
)

// issuanceLimiter applies one principal's issuance limits. It runs inside the
// transaction that stores the order or the certificate, after
// OrderService.current has taken the principal's lock, and counts the stored
// orders and certificates. So the limits hold under concurrent requests,
// across restarts and across CA instances that share the database.
type issuanceLimiter struct {
	window                        time.Duration
	orders, pending, certificates int
}

func defaultIssuanceLimiter() issuanceLimiter {
	return issuanceLimiter{window: OrderWindow, orders: OrdersPerWindow, pending: PendingOrderLimit, certificates: LiveCertificateLimit}
}

// admitOrder refuses a new order when the principal has created the window's
// number of orders after now minus the window, or already holds the pending
// limit of unexpired pending or ready orders.
func (l issuanceLimiter) admitOrder(sc transaction.Scope, repo OrderRepository, principal string, now time.Time) error {
	created, pending, e := repo.OrderCounts(sc, principal, now.Add(-l.window), now)
	if e != nil {
		return e
	}
	if created >= l.orders || pending >= l.pending {
		return ErrRateLimited
	}
	return nil
}

// admitCertificate refuses a certificate when the principal already holds the
// limit of certificates whose notAfter plus domain.CertificateGrace is at or
// after now truncated to whole seconds. Revocation does not free a slot.
func (l issuanceLimiter) admitCertificate(sc transaction.Scope, repo OrderRepository, principal string, now time.Time) error {
	live, e := repo.LiveCertificates(sc, principal, now.Truncate(time.Second).Add(-domain.CertificateGrace))
	if e != nil {
		return e
	}
	if live >= l.certificates {
		return ErrRateLimited
	}
	return nil
}
