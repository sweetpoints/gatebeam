//go:build integration

package status_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gatebeam-ca/internal/modules/pki"
	management "gatebeam-ca/internal/modules/pki/application"
	app "gatebeam-ca/internal/modules/pki/application/status"
	"gatebeam-ca/internal/modules/pki/domain"
	pkicrypto "gatebeam-ca/internal/modules/pki/infrastructure/crypto"
	repo "gatebeam-ca/internal/modules/pki/infrastructure/postgres"
	"gatebeam-ca/internal/platform/audit"
	"gatebeam-ca/internal/platform/postgres"
	"gatebeam-ca/internal/platform/transaction"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ocsp"
)

// hookedStore wraps a store. When its Revoke returns without error, it first
// calls revoked with the context of the scope that Revoke was given.
type hookedStore struct {
	*repo.Store
	revoked func(context.Context)
}

func (s hookedStore) Revoke(sc transaction.Scope, issuer domain.IssuerID, r domain.Revocation) error {
	ctx := sc.Context()
	if err := s.Store.Revoke(sc, issuer, r); err != nil {
		return err
	}
	s.revoked(ctx)
	return nil
}

// withContinuity initializes a revocation checkpoint for f's database in a new
// 0700 directory and returns the checkpoint's path and a store that uses it.
func withContinuity(t *testing.T, f *fixture) (string, *repo.Store) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "continuity")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "revocations")
	if err := pki.InitializeContinuity(context.Background(), f.db, path); err != nil {
		t.Fatal(err)
	}
	store, err := repo.NewWithContinuity(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, store
}

// revokers revoke f's certificate in a transaction of tx through each use case
// that revokes: RevokeCertificate with a request whose key is the
// certificate's public key, and Management.Revoke, which also records an audit
// event.
var revokers = []struct {
	name    string
	audited bool
	revoke  func(context.Context, *fixture, transaction.Runner, app.Repository) error
}{
	{"certificate key", false, func(ctx context.Context, f *fixture, tx transaction.Runner, r app.Repository) error {
		key, err := json.Marshal(jose.JSONWebKey{Key: &f.key.PublicKey})
		if err != nil {
			return err
		}
		return app.New(tx, r, f.signer, nil).RevokeCertificate(ctx, app.Request{Directory: "server", Certificate: f.leaf.Raw, Key: key, Reason: 1})
	}},
	{"operator", true, func(ctx context.Context, f *fixture, tx transaction.Runner, r app.Repository) error {
		admin := app.NewManagement(security{tx: tx}, r, audit.New(), pkicrypto.Random{}, nil)
		return admin.Revoke(ctx, management.ActorRef{UserID: "operator"}, string(f.issuer.Metadata().ID), f.serial(), 1)
	}},
}

// committed returns how many revocations of f's certificate and how many
// audit events of its revocation the database holds.
func committed(t *testing.T, f *fixture) (revocations, events int) {
	t.Helper()
	ctx := context.Background()
	if err := f.db.QueryRow(ctx, "SELECT count(*) FROM pki_revocations WHERE issuer_id=$1 AND serial=$2", string(f.issuer.Metadata().ID), f.serial()).Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow(ctx, "SELECT count(*) FROM audit WHERE action='pki.certificate.revoked' AND payload->>'serial'=$1", f.serial()).Scan(&events); err != nil {
		t.Fatal(err)
	}
	return revocations, events
}

// requireRevoked fails t unless f's certificate has one committed revocation,
// one audit event when audited is set, a checkpoint at path that matches the
// database, and an OCSP status of revoked from a status service that reads
// through store.
func requireRevoked(t *testing.T, f *fixture, path string, store *repo.Store, audited bool) {
	t.Helper()
	revocations, events := committed(t, f)
	if revocations != 1 {
		t.Fatalf("revocation rows = %d, want 1", revocations)
	}
	if audited && events != 1 {
		t.Fatalf("audit events = %d, want 1", events)
	}
	if err := pki.CheckContinuity(context.Background(), f.db, path); err != nil {
		t.Fatalf("continuity check after the revocation: %v", err)
	}
	reader := *f
	reader.service = app.New(postgres.NewRunner(f.db), store, f.signer, nil)
	if got := statusOf(t, &reader, f.id(t)); got != ocsp.Revoked {
		t.Fatalf("OCSP status = %d, want revoked", got)
	}
}

func TestRevocationCommitsWhenCallerCancelsAfterStoreRevocation(t *testing.T) {
	for _, r := range revokers {
		t.Run(r.name, func(t *testing.T) {
			f := newFixture(t)
			path, store := withContinuity(t, f)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cancelled := hookedStore{Store: store, revoked: func(context.Context) { cancel() }}
			if err := r.revoke(ctx, f, postgres.NewRunner(f.db), cancelled); err != nil {
				t.Fatalf("revocation = %v, want nil", err)
			}
			if ctx.Err() == nil {
				t.Fatal("the caller's context was not cancelled after the store revocation")
			}
			requireRevoked(t, f, path, store, r.audited)
		})
	}
}

func TestRevocationCommitsWhenCallerDeadlinePassesAfterStoreRevocation(t *testing.T) {
	for _, r := range revokers {
		t.Run(r.name, func(t *testing.T) {
			f := newFixture(t)
			path, store := withContinuity(t, f)
			// Once the store revocation has returned, wait until the scope's
			// context ends. The 30s cap outlasts the caller's deadline and the
			// 10s bound that each use case sets.
			var ended bool
			expired := hookedStore{Store: store, revoked: func(scope context.Context) {
				select {
				case <-scope.Done():
					ended = true
				case <-time.After(30 * time.Second):
				}
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := r.revoke(ctx, f, postgres.NewRunner(f.db), expired); err != nil {
				t.Fatalf("revocation = %v, want nil", err)
			}
			if !ended {
				t.Fatal("the scope's context had not ended after the store revocation")
			}
			requireRevoked(t, f, path, store, r.audited)
		})
	}
}

func TestRevocationCancelledWhileWaitingBeforeCheckpointWriteChangesNothing(t *testing.T) {
	for _, r := range revokers {
		t.Run(r.name, func(t *testing.T) {
			f := newFixture(t)
			path, store := withContinuity(t, f)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			// One connection, so the revocation runs on the backend whose PID is read here.
			cfg := f.db.Config()
			cfg.MaxConns = 1
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			conn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			pid := int64(conn.Conn().PgConn().PID())
			conn.Release()
			// Hold the leaf-status lock in another transaction, so that the
			// revocation waits for it before it can write the checkpoint.
			holder, err := f.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback(ctx)
			if _, err = holder.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('gatebeam-ca/pki/leaf-status',0))"); err != nil {
				t.Fatal(err)
			}
			revocationCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- r.revoke(revocationCtx, f, postgres.NewRunner(pool), store) }()
			for waiting, deadline := false, time.Now().Add(15*time.Second); !waiting; {
				if time.Now().After(deadline) {
					t.Fatal("the revocation did not wait for the leaf-status lock")
				}
				time.Sleep(10 * time.Millisecond)
				if err = f.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1::int AND locktype='advisory' AND NOT granted)", pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the revocation did not return within 5s of its caller being cancelled")
			}
			if err == nil {
				t.Fatal("revocation cancelled while it waited for the lock = nil, want an error")
			}
			if revocations, events := committed(t, f); revocations != 0 || events != 0 {
				t.Fatalf("revocation rows = %d, audit events = %d; want none", revocations, events)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
				t.Fatalf("checkpoint changed by a cancelled revocation (read error %v)", err)
			}
			if err = holder.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err = pki.CheckContinuity(ctx, f.db, path); err != nil {
				t.Fatalf("continuity check after the cancelled revocation: %v", err)
			}
			if err = r.revoke(ctx, f, postgres.NewRunner(f.db), store); err != nil {
				t.Fatalf("revocation after the lock was released = %v, want nil", err)
			}
			requireRevoked(t, f, path, store, r.audited)
		})
	}
}

func TestRevocationCommitFailureFailsContinuityClosed(t *testing.T) {
	for _, r := range revokers {
		t.Run(r.name, func(t *testing.T) {
			f := newFixture(t)
			path, store := withContinuity(t, f)
			ctx := context.Background()
			if _, err := f.db.Exec(ctx, `CREATE FUNCTION fail_revocation_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owned commit failure'; END $$; CREATE CONSTRAINT TRIGGER owned_commit_failure AFTER INSERT ON pki_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_revocation_commit()`); err != nil {
				t.Fatal(err)
			}
			if err := r.revoke(ctx, f, postgres.NewRunner(f.db), store); err == nil {
				t.Fatal("revocation whose commit failed = nil, want an error")
			}
			if revocations, events := committed(t, f); revocations != 0 || events != 0 {
				t.Fatalf("revocation rows = %d, audit events = %d; want none", revocations, events)
			}
			if err := pki.CheckContinuity(ctx, f.db, path); !errors.Is(err, repo.ErrContinuity) {
				t.Fatalf("continuity check after a failed commit = %v, want %v", err, repo.ErrContinuity)
			}
		})
	}
}
