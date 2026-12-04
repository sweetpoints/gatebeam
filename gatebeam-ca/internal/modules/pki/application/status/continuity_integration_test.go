//go:build integration

package status_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	management "gatebeam-ca/internal/modules/pki/application"
	app "gatebeam-ca/internal/modules/pki/application/status"
	pkicrypto "gatebeam-ca/internal/modules/pki/infrastructure/crypto"
	repo "gatebeam-ca/internal/modules/pki/infrastructure/postgres"
	"gatebeam-ca/internal/platform/audit"
	"gatebeam-ca/internal/platform/postgres"
	"golang.org/x/crypto/ocsp"
)

func TestRevocationContinuityRejectsRestoredOlderState(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	tx := postgres.NewRunner(f.db)
	dir := filepath.Join(t.TempDir(), "continuity")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := repo.NewWithContinuity(filepath.Join(dir, "revocations"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Within(ctx, store.CheckContinuity); !errors.Is(err, repo.ErrContinuity) {
		t.Fatalf("missing checkpoint accepted: %v", err)
	}
	if err := tx.Within(ctx, store.InitializeContinuity); err != nil {
		t.Fatal(err)
	}
	f.service = app.New(tx, store, f.signer, nil)
	f.admin = app.NewManagement(security{tx: tx}, store, audit.New(), pkicrypto.Random{}, nil)
	id := f.id(t)
	if got := statusOf(t, f, id); got != ocsp.Good {
		t.Fatalf("before revocation = %d", got)
	}
	if err := f.admin.Revoke(ctx, management.ActorRef{UserID: "operator"}, string(f.issuer.Metadata().ID), f.serial(), 1); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(t, f, id); got != ocsp.Revoked {
		t.Fatalf("after revocation = %d", got)
	}
	// Rewind only the revocations in the disposable fixture, keeping the
	// database and schema identities to model an in-place older snapshot.
	if _, err := f.db.Exec(ctx, "TRUNCATE pki_revocations"); err != nil {
		t.Fatal(err)
	}
	if out, err := f.service.OCSP(ctx, id); !errors.Is(err, repo.ErrContinuity) || len(out) != 0 {
		t.Fatalf("OCSP signed from restored stale state: %v", err)
	}
	if out, err := f.service.CRL(ctx, f.issuer.Metadata().ID); !errors.Is(err, repo.ErrContinuity) || len(out) != 0 {
		t.Fatalf("CRL signed from restored stale state: %v", err)
	}
	if err := tx.Within(ctx, store.InitializeContinuity); !errors.Is(err, repo.ErrContinuity) {
		t.Fatalf("operator command replaced the checkpoint: %v", err)
	}
}
