//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	deploymentfixture "gatebeam/tests/fixtures/deployment"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"sync"
	"testing"
	"time"
)

func TestSchemaMigrationWithoutRoleAdministration(t *testing.T) {
	owner := testkit.Postgres(t)
	schema := owner.Config().ConnConfig.RuntimeParams["search_path"] + "_external"
	login := pgx.Identifier{schema}.Sanitize()
	ctx := t.Context()
	if _, err := owner.Exec(ctx, "CREATE ROLE "+login+" LOGIN PASSWORD 'fixture-only' NOCREATEROLE; CREATE SCHEMA "+login+" AUTHORIZATION "+login); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.Exec(context.Background(), "DROP SCHEMA "+login+" CASCADE; DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	cfg := owner.Config()
	cfg.ConnConfig.User = schema
	cfg.ConnConfig.Password = "fixture-only"
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for range 2 {
		if err := postgres.Migrate(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	var version int64
	var enforced, canCreateRoles bool
	err = p.QueryRow(ctx, `
		SELECT (SELECT max(version_id) FROM goose_db_version WHERE is_applied),
			(SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'certificates_http_challenges'::regclass),
			(SELECT rolcreaterole FROM pg_roles WHERE rolname = session_user)
	`).Scan(&version, &enforced, &canCreateRoles)
	if err != nil || version != 32 || !enforced || canCreateRoles {
		t.Fatalf("schema migration: version=%d challenge policy enforced=%t role management=%t err=%v", version, enforced, canCreateRoles, err)
	}
}

func TestSchema27UpgradePreservesDataAndInstallsChallengePolicy(t *testing.T) {
	p := testkit.PostgresAt(t, 27)
	ctx := t.Context()
	const batchID = "6ea3ee81-2e75-4ede-873a-745fd3112884"
	if _, err := p.Exec(ctx, `
		INSERT INTO deployment_upgrade_runs(id, revision, owner_instance, state, document)
		VALUES ($1, 7, 'existing-executor', 'completed', '{"status":"existing"}')
	`, batchID); err != nil {
		t.Fatal(err)
	}
	var version int64
	var hasPolicy bool
	const schemaStatus = `
		SELECT (SELECT max(version_id) FROM goose_db_version WHERE is_applied),
			(SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
			 WHERE oid = 'certificates_http_challenges'::regclass)
	`
	if err := p.QueryRow(ctx, schemaStatus).Scan(&version, &hasPolicy); err != nil || version != 27 || hasPolicy {
		t.Fatalf("expected unmodified schema 27: version=%d policy=%t err=%v", version, hasPolicy, err)
	}
	if err := postgres.Migrate(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := p.QueryRow(ctx, schemaStatus).Scan(&version, &hasPolicy); err != nil || version != 32 || !hasPolicy {
		t.Fatalf("expected schema 32 with challenge policy: version=%d policy=%t err=%v", version, hasPolicy, err)
	}
	var revision int64
	var state, status string
	if err := p.QueryRow(ctx, `
		SELECT revision, state, document->>'status' FROM deployment_upgrade_runs WHERE id=$1
	`, batchID).Scan(&revision, &state, &status); err != nil || revision != 7 || state != "completed" || status != "existing" {
		t.Fatalf("existing upgrade record changed: revision=%d state=%s status=%s err=%v", revision, state, status, err)
	}
}

func TestConcurrentMigratorsSerialize(t *testing.T) {
	p := testkit.PostgresAt(t, 29)
	const schemaLock int64 = 0x474154454245414d
	conn, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(t.Context(), "SELECT pg_advisory_lock($1)", schemaLock); err != nil {
		conn.Release()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	err = postgres.Migrate(ctx, p)
	expired := ctx.Err() == context.DeadlineExceeded
	cancel()
	_, unlockErr := conn.Exec(t.Context(), "SELECT pg_advisory_unlock($1)", schemaLock)
	conn.Release()
	if unlockErr != nil || err == nil || !expired {
		t.Fatalf("migration ignored lock: migrate=%v unlock=%v", err, unlockErr)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() { errs <- postgres.Migrate(t.Context(), p) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := p.QueryRow(t.Context(), "SELECT count(*) FROM goose_db_version WHERE version_id=32 AND is_applied").Scan(&n); err != nil || n != 1 {
		t.Fatalf("concurrent migration history count=%d err=%v", n, err)
	}
}

func TestSchemaMigrationEnforcesHTTPChallengeAuthorization(t *testing.T) {
	p := testkit.Postgres(t)
	ctx := t.Context()
	if _, err := p.Exec(ctx, `
		INSERT INTO pki_principals(id,names,purpose,directory,expires)
		VALUES ('principal',ARRAY['service.test'],'serverAuth','server','infinity');
		INSERT INTO pki_accounts(id,principal_id,directory,thumbprint,public_key,status)
		VALUES ('account','principal','server','thumbprint','key','valid');
		INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision)
		VALUES ('order','account','server',ARRAY['service.test'],'serverAuth','pending','infinity','[{"Token":"approved"}]',1);
	`); err != nil {
		t.Fatal(err)
	}
	login := deploymentfixture.RuntimeRoles(t, p)["api"]
	cfg := p.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login.Name, login.Password
	publisher, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	const publish = "INSERT INTO certificates_http_challenges(owner,token,key_authorization) VALUES (gen_random_uuid(),$1,$2)"
	for _, attempt := range [][2]string{{"unapproved", "unapproved.thumbprint"}, {"approved", "approved.wrong"}} {
		_, err := publisher.Exec(ctx, publish, attempt[0], attempt[1])
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("challenge %q was not denied by PostgreSQL: %v", attempt[0], err)
		}
	}
	if _, err := publisher.Exec(ctx, publish, "approved", "approved.thumbprint"); err != nil {
		t.Fatal("approved challenge rejected:", err)
	}
}

func TestSchema29SharedLoginMigrationKeepsNodeRegistration(t *testing.T) {
	pool := testkit.PostgresAt(t, 29)
	ctx := t.Context()
	const original = "11111111-1111-4111-8111-111111111111"
	const added = "22222222-2222-4222-8222-222222222222"
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_nodes(id,epoch,principal,registration,enabled)
		VALUES ($1,7,'old_node_login','{"Principal":"old_node_login","RolePrincipals":{"background-jobs":"old_worker"},"BootArtifactID":"retained"}',true)`, original); err != nil {
		t.Fatal(err)
	}
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var retained bool
	if err := pool.QueryRow(ctx, `SELECT epoch=7 AND enabled AND registration->>'BootArtifactID'='retained'
		AND NOT (registration ?| ARRAY['Principal','RolePrincipals'])
		FROM deployment_nodes WHERE id=$1`, original).Scan(&retained); err != nil || !retained {
		t.Fatalf("migration lost registration data or retained account requirements: retained=%v err=%v", retained, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_nodes(id,epoch,registration) VALUES($1,1,'{}')`, added); err != nil {
		t.Fatalf("a database login was still required as a node property: %v", err)
	}
}
