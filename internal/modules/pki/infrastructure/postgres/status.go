package postgres

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	acme "gatebeam/internal/modules/pki/application/acme"
	"gatebeam/internal/modules/pki/application/status"
	"gatebeam/internal/modules/pki/domain"
	"gatebeam/internal/modules/pki/infrastructure/postgres/dbgen"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"time"
)

func (*Store) Owner(sc transaction.Scope, issuer domain.IssuerID, serial domain.Serial) (status.Owner, error) {
	var out status.Owner
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		v, e := q.CertificateOwner(c, dbgen.CertificateOwnerParams{IssuerID: string(issuer), Serial: string(serial)})
		out = status.Owner{Names: v.Names, PrincipalID: v.PrincipalID, AccountID: v.AccountID, Directory: v.Directory, OrderID: v.OrderID}
		return e
	})
	return out, e
}
func (*Store) Status(sc transaction.Scope, issuer domain.IssuerID, serial domain.Serial) (status.Record, error) {
	out := status.Record{State: domain.StatusUnknown}
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		v, e := q.CertificateStatus(c, dbgen.CertificateStatusParams{IssuerID: string(issuer), Serial: string(serial)})
		if e != nil {
			return e
		}
		out.State = domain.StatusGood
		if v.RevokedAt.Valid {
			out.State = domain.StatusRevoked
			out.Revocation = domain.Revocation{Serial: serial, Reason: int(v.Reason.Int32), At: v.RevokedAt.Time}
		}
		return nil
	})
	if errors.Is(e, acme.ErrNotFound) {
		e = nil
	}
	return out, e
}
func (*Store) Revoke(sc transaction.Scope, issuer domain.IssuerID, r domain.Revocation) error {
	if err := leafFence(sc, true); err != nil {
		return err
	}
	return use(sc, func(c context.Context, q *dbgen.Queries) error {
		n, e := q.InsertRevocation(c, dbgen.InsertRevocationParams{IssuerID: string(issuer), Serial: string(r.Serial), Reason: int32(r.Reason), RevokedAt: pgtype.Timestamptz{Time: r.At, Valid: true}})
		if e == nil && n != 1 {
			return domain.ErrAlreadyRevoked
		}
		return e
	})
}
func (*Store) CRLState(sc transaction.Scope, issuer domain.IssuerID) (status.CRLState, error) {
	var out status.CRLState
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		v, e := q.StoredCRL(c, string(issuer))
		if e != nil {
			return e
		}
		out.Counter, out.Revocations = v.Number.Int64, v.Revocations
		if v.Crl != nil {
			out.Stored = status.StoredCRL{DER: v.Crl, Number: v.CrlNumber.Int64, ThisUpdate: v.CrlThisUpdate.Time, NextUpdate: v.CrlNextUpdate.Time, Revocations: v.CrlRevocations.Int64}
		}
		return nil
	})
	return out, e
}
func (*Store) CRLRevocations(sc transaction.Scope, issuer domain.IssuerID) (int64, []domain.Revocation, error) {
	var count int64
	var out []domain.Revocation
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		var e error
		if count, e = q.RevocationCount(c, string(issuer)); e != nil {
			return e
		}
		rows, e := q.ListRevocations(c, string(issuer))
		if e != nil {
			return e
		}
		for _, v := range rows {
			out = append(out, domain.Revocation{Serial: domain.Serial(v.Serial), Reason: int(v.Reason), At: v.RevokedAt.Time})
		}
		return nil
	})
	return count, out, e
}

var errCRLNumber = errors.New("CRL does not carry the next CRL number")

func (*Store) StoreCRL(sc transaction.Scope, issuer domain.IssuerID, counter int64, der []byte, revocations int64) (bool, error) {
	crl, e := x509.ParseRevocationList(der)
	if e != nil {
		return false, e
	}
	if crl.Number == nil || !crl.Number.IsInt64() || crl.Number.Int64() != counter+1 {
		return false, errCRLNumber
	}
	thisUpdate := pgtype.Timestamptz{Time: crl.ThisUpdate, Valid: true}
	nextUpdate := pgtype.Timestamptz{Time: crl.NextUpdate, Valid: true}
	count := pgtype.Int8{Int64: revocations, Valid: true}
	var n int64
	e = use(sc, func(c context.Context, q *dbgen.Queries) error {
		var e error
		if counter == 0 {
			n, e = q.StoreFirstCRL(c, dbgen.StoreFirstCRLParams{IssuerID: string(issuer), Crl: der, CrlThisUpdate: thisUpdate, CrlNextUpdate: nextUpdate, CrlRevocations: count})
		} else {
			n, e = q.StoreNextCRL(c, dbgen.StoreNextCRLParams{IssuerID: string(issuer), Number: counter, Crl: der, CrlThisUpdate: thisUpdate, CrlNextUpdate: nextUpdate, CrlRevocations: count})
		}
		return e
	})
	return n == 1, e
}

// ResponderLockKey is the key of the advisory lock that ReserveResponder
// takes for a responder whose registration is missing.
func ResponderLockKey(issuer domain.IssuerID, serial domain.Serial) string {
	return "gatebeam/pki/responder/" + string(issuer) + "/" + string(serial)
}

// ReserveResponder reads the responder's registration without a lock. A row
// with the same DER needs nothing more, and a row with other DER is refused.
// Only when the row is missing does it take the responder's advisory lock,
// read the row again, and, only if it is still missing, reserve the serial
// and insert the row.
func (s *Store) ReserveResponder(sc transaction.Scope, issuer domain.IssuerID, serial domain.Serial, der []byte) error {
	return use(sc, func(c context.Context, q *dbgen.Queries) error {
		registered := func() (bool, error) {
			existing, e := q.ReadResponder(c, dbgen.ReadResponderParams{IssuerID: string(issuer), Serial: string(serial)})
			if errors.Is(e, pgx.ErrNoRows) {
				return false, nil
			}
			if e != nil {
				return false, e
			}
			if !bytes.Equal(existing, der) {
				return false, status.ErrDenied
			}
			return true, nil
		}
		if ok, e := registered(); ok || e != nil {
			return e
		}
		// Serial-specific advisory lock makes registering one shared delegated cert
		// idempotent across concurrent requests without accepting a leaf collision.
		if e := q.LockPrincipalID(c, ResponderLockKey(issuer, serial)); e != nil {
			return e
		}
		if ok, e := registered(); ok || e != nil {
			return e
		}
		if e := q.ReserveSerial(c, dbgen.ReserveSerialParams{IssuerID: string(issuer), Serial: string(serial)}); e != nil {
			return e
		}
		return q.InsertResponder(c, dbgen.InsertResponderParams{IssuerID: string(issuer), Serial: string(serial), CertificateDer: der})
	})
}

func (*Store) AuthorizedNames(sc transaction.Scope, account string, now time.Time) ([]string, error) {
	var out []string
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		var e error
		out, e = q.CurrentAuthorizedNames(c, dbgen.CurrentAuthorizedNamesParams{AccountID: account, Expires: pgtype.Timestamptz{Time: now, Valid: true}})
		return e
	})
	return out, e
}

func (*Store) IssuerDER(sc transaction.Scope, id domain.IssuerID) ([]byte, error) {
	var out []byte
	e := use(sc, func(c context.Context, q *dbgen.Queries) error {
		var e error
		out, e = q.IssuerDER(c, string(id))
		return e
	})
	return out, e
}

func (*Store) AcceptRootCRL(sc transaction.Scope, v status.RootCRL) error {
	return use(sc, func(c context.Context, q *dbgen.Queries) error {
		n, e := q.AcceptRootCRL(c, dbgen.AcceptRootCRLParams{IssuerID: string(v.Issuer), Number: v.Number, Der: v.DER, RevokedSerials: v.RevokedSerials})
		if e == nil && n != 1 {
			return status.ErrDenied
		}
		return e
	})
}
