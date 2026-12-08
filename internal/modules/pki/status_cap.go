package pki

import (
	"context"
	"errors"
	statusapp "gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	crltransport "gatebeam/internal/modules/pki/transport/crl"
	ocsptransport "gatebeam/internal/modules/pki/transport/ocsp"
)

// errStatusBusy is the error of a status service call that finds every slot
// of its statusCap taken.
var errStatusBusy = errors.New("status requests at capacity")

// statusServices are the services whose calls a Server's status handler
// makes in a slot of its statusCap: ocsp serves the OCSP routes, crl the
// issuer CRLs and rootCRL the root CRL.
type statusServices struct {
	ocsp    ocsptransport.Service
	crl     crltransport.Service
	rootCRL crltransport.RootReader
}

// statusCap caps how many service calls of a Server's status handler run at
// once, for issuer CRL, root CRL and OCSP requests alike. It has half of the
// pool's maximum connections as slots, rounded down, and at least one. A
// call that finds every slot taken is refused at once with errStatusBusy. A
// request holds a slot only for its service call, so reading the request and
// writing the response happen outside it. Nothing outside the status handler
// takes a slot: for example, ACME requests, revocation among them, and
// RegisterStatus.
type statusCap struct{ slots chan struct{} }

// newStatusCap sizes the cap from the pool's maximum connections.
func newStatusCap(maxConns int32) *statusCap {
	return &statusCap{slots: make(chan struct{}, max(1, maxConns/2))}
}

// call runs fn in a slot when one is free, and frees the slot when fn returns
// or panics.
func (c *statusCap) call(fn func() ([]byte, error)) ([]byte, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
		return fn()
	default:
		return nil, errStatusBusy
	}
}

type cappedCRL struct {
	statusCap *statusCap
	service   crltransport.Service
}

func (s cappedCRL) CRL(ctx context.Context, id domain.IssuerID) ([]byte, error) {
	return s.statusCap.call(func() ([]byte, error) { return s.service.CRL(ctx, id) })
}

type cappedRootCRL struct {
	statusCap *statusCap
	service   crltransport.RootReader
}

func (s cappedRootCRL) ReadRootCRL(ctx context.Context) ([]byte, error) {
	return s.statusCap.call(func() ([]byte, error) { return s.service.ReadRootCRL(ctx) })
}

type cappedOCSP struct {
	statusCap *statusCap
	service   ocsptransport.Service
}

func (s cappedOCSP) OCSP(ctx context.Context, id statusapp.CertID) ([]byte, error) {
	return s.statusCap.call(func() ([]byte, error) { return s.service.OCSP(ctx, id) })
}
