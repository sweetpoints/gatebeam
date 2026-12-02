//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"gatebeam/internal/modules/deployment/application/upgrade"
	repo "gatebeam/internal/modules/deployment/infrastructure/postgres"
	"gatebeam/internal/platform/testkit"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestImageRestrictionPersistsAcrossExecutorsAndAliases(t *testing.T) {
	pool := testkit.Postgres(t)
	ctx := t.Context()
	store := repo.UpgradeStore{Pool: pool}
	digest := "sha256:" + strings.Repeat("a", 64)
	event := upgrade.ImageRestriction{Digest: digest, Advisory: "CVE-2026-12345", Action: "block", Evidence: "verified vendor advisory"}
	if err := store.RecordImageRestriction(ctx, event); err != nil {
		t.Fatal(err)
	}
	second := event
	second.Advisory = "CVE-2026-12346"
	if err := store.RecordImageRestriction(ctx, second); err != nil {
		t.Fatal(err)
	}
	otherBatch := repo.UpgradeStore{Pool: pool}
	called := false
	admit := func(image string) error {
		return otherBatch.WithImageAdmission(ctx, map[string]string{"nginx": image}, func() error {
			called = true
			return nil
		})
	}
	if err := admit("mirror.test/edge@" + digest); !errors.Is(err, upgrade.ErrImageRestricted) || called {
		t.Fatalf("blocked digest dispatched through an alias: %v", err)
	}

	event.Action, event.Evidence = "clear", "verified package backport"
	if err := store.RecordImageRestriction(ctx, event); err != nil {
		t.Fatal(err)
	}
	if err := admit("registry.test/edge@" + digest); !errors.Is(err, upgrade.ErrImageRestricted) || called {
		t.Fatalf("clearing one advisory cleared another: %v", err)
	}

	second.Action, second.Evidence = "clear", "independently verified patch evidence"
	if err := store.RecordImageRestriction(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := admit("registry.test/edge@" + digest); err != nil || !called {
		t.Fatalf("cleared digest was not admitted: %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM deployment_image_restrictions WHERE actor = session_user").Scan(&count); err != nil || count != 4 {
		t.Fatalf("expected four audited restriction changes, got %d: %v", count, err)
	}
}

func TestImageAdmissionFailsClosedWithoutRestrictionStore(t *testing.T) {
	pool := testkit.PostgresAt(t, 28)
	store := repo.UpgradeStore{Pool: pool}
	called := false
	err := store.WithImageAdmission(t.Context(), map[string]string{"nginx": "registry.test/edge@sha256:" + strings.Repeat("a", 64)}, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, upgrade.ErrImageRestrictionsUnavailable) || called {
		t.Fatalf("missing restriction table did not block dispatch: %v", err)
	}
}

func TestImageRestrictionWriterCannotAlterAuditHistory(t *testing.T) {
	pool := testkit.Postgres(t)
	ctx := t.Context()
	config := pool.Config()
	schema := config.ConnConfig.RuntimeParams["search_path"]
	user := schema + "_restrictions"
	login := pgx.Identifier{user}.Sanitize()
	schemaName := pgx.Identifier{schema}.Sanitize()
	if _, err := pool.Exec(ctx, "CREATE ROLE "+login+" LOGIN PASSWORD 'fixture-only'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DROP OWNED BY "+login+"; DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	if _, err := pool.Exec(ctx, "GRANT USAGE ON SCHEMA "+schemaName+" TO "+login+"; GRANT SELECT ON deployment_image_restrictions TO "+login); err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.User = user
	config.ConnConfig.Password = "fixture-only"
	operator, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()

	store := repo.UpgradeStore{Pool: operator}
	event := upgrade.ImageRestriction{Digest: "sha256:" + strings.Repeat("a", 64), Advisory: "CVE-2026-12345", Action: "block", Evidence: "vendor advisory"}
	if err := store.WithImageAdmission(ctx, map[string]string{"nginx": "registry.test/edge@" + event.Digest}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordImageRestriction(ctx, event); err == nil {
		t.Fatal("read-only deployment account recorded a restriction")
	}
	if _, err := pool.Exec(ctx, "GRANT INSERT(id,digest,advisory,blocked,evidence,revision) ON deployment_image_restrictions TO "+login); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordImageRestriction(ctx, event); err != nil {
		t.Fatal(err)
	}
	var actor string
	if err := operator.QueryRow(ctx, "SELECT actor FROM deployment_image_restrictions").Scan(&actor); err != nil || actor != user {
		t.Fatalf("audit actor was not the database login: %q, %v", actor, err)
	}
	if _, err := operator.Exec(ctx, "UPDATE deployment_image_restrictions SET blocked=false"); err == nil {
		t.Fatal("operator could rewrite audit history")
	}
	if _, err := operator.Exec(ctx, "DELETE FROM deployment_image_restrictions"); err == nil {
		t.Fatal("operator could delete audit history")
	}
	if _, err := operator.Exec(ctx, "INSERT INTO deployment_image_restrictions(actor) SELECT session_user WHERE false"); err == nil {
		t.Fatal("operator could supply an audit actor")
	}
}

func TestImageRestrictionCannotCommitDuringDispatch(t *testing.T) {
	store := repo.UpgradeStore{Pool: testkit.Postgres(t)}
	ctx := t.Context()
	event := upgrade.ImageRestriction{Digest: "sha256:" + strings.Repeat("c", 64), Advisory: "CVE-2026-12345", Action: "block", Evidence: "vendor advisory"}
	images := map[string]string{"nginx": "registry.test/edge@" + event.Digest}
	if err := store.WithImageAdmission(ctx, images, func() error {
		recordCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		err := store.RecordImageRestriction(recordCtx, event)
		if !errors.Is(err, upgrade.ErrImageRestrictionsUnavailable) || !errors.Is(recordCtx.Err(), context.DeadlineExceeded) {
			t.Fatalf("restriction writer did not wait for earlier admission: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordImageRestriction(ctx, event); err != nil {
		t.Fatalf("could not record after the dispatch finished: %v", err)
	}
	if err := store.WithImageAdmission(ctx, images, func() error {
		t.Error("later dispatch used the blocked digest")
		return nil
	}); !errors.Is(err, upgrade.ErrImageRestricted) {
		t.Fatalf("later dispatch did not observe recorded restriction: %v", err)
	}
}
