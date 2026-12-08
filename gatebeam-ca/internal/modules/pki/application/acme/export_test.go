package acme

import (
	"gatebeam-ca/internal/platform/transaction"
	"time"
)

// Limits holds issuance limits for NewOrdersWithLimits. It exists only in
// this package's test binary.
type Limits struct {
	Window                        time.Duration
	Orders, Pending, Certificates int
}

// NewOrdersWithLimits returns the order service that NewOrders returns, with
// the issuance limits l in place of the defaults.
func NewOrdersWithLimits(tx transaction.Runner, r OrderRepository, random Random, v HTTP01, signer Signer, now Clock, l Limits) *OrderService {
	s := NewOrders(tx, r, random, v, signer, now)
	s.limits = issuanceLimiter{window: l.Window, orders: l.Orders, pending: l.Pending, certificates: l.Certificates}
	return s
}
