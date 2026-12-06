package notification

import (
	"context"
	repo "gatebeam/internal/modules/notification/infrastructure/postgres"
	pg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/secrets"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5/pgxpool"
	"time"
)

// RoleSecrets reports the stored channel secrets a notification identity
// opened, and which of them are still sealed under the legacy label.
type RoleSecrets = repo.RoleSecrets

// ErrUnreadableSecrets marks role maintenance that found a stored channel
// secret this identity opens under neither its destination label nor the
// legacy label, or, when binding, a legacy-label secret whose stored
// destination does not decode.
var ErrUnreadableSecrets = repo.ErrUnreadableSecrets

// RewrapRoleSecrets is controlled owner maintenance, never an HTTP operation.
// It does not alter logical identities, auth versions or immutable resources.
// Every row keeps its label form.
func RewrapRoleSecrets(ctx context.Context, p *pgxpool.Pool, identityFile string, recipients []string) (count int, err error) {
	err = roleSecrets(ctx, p, identityFile, recipients, func(sc transaction.Scope, s *secrets.Store) (e error) {
		count, e = repo.New().RewrapRoleWithin(sc, s)
		return
	})
	if err != nil {
		return 0, err
	}
	return
}

// VerifyRoleSecrets proves this replica can read history without resealing it.
func VerifyRoleSecrets(ctx context.Context, p *pgxpool.Pool, identityFile string, recipients []string) (out RoleSecrets, err error) {
	err = roleSecrets(ctx, p, identityFile, recipients, func(sc transaction.Scope, s *secrets.Store) (e error) {
		out, e = repo.New().VerifyRoleWithin(sc, s)
		return
	})
	if err != nil {
		return RoleSecrets{}, err
	}
	return
}

// BindRoleSecrets is controlled owner maintenance, never an HTTP operation. It
// reseals every channel secret stored under the legacy label under the
// label of the channel's stored destination, all or nothing, and reports how
// many it resealed.
func BindRoleSecrets(ctx context.Context, p *pgxpool.Pool, identityFile string, recipients []string) (count int, err error) {
	err = roleSecrets(ctx, p, identityFile, recipients, func(sc transaction.Scope, s *secrets.Store) (e error) {
		count, e = repo.New().BindRoleWithin(sc, s)
		return
	})
	if err != nil {
		return 0, err
	}
	return
}

func roleSecrets(ctx context.Context, p *pgxpool.Pool, identityFile string, recipients []string, run func(transaction.Scope, *secrets.Store) error) error {
	secret, e := secrets.NewRoleStore(identityFile, recipients)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return pg.NewRunner(p).Within(ctx, func(sc transaction.Scope) error { return run(sc, secret) })
}
