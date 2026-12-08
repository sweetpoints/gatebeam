//go:build integration

package composition

import (
	"errors"
	"gatebeam/internal/modules/identity/infrastructure/credential"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"gatebeam/internal/platform/transaction"
	"slices"
	"testing"
	"time"
)

func TestHistoryFetchRechecksCurrentTokenAndSiteOnEveryPage(t *testing.T) {
	p := testkit.Postgres(t)
	ids := credential.New()
	uid, _ := ids.NewID()
	tid, _ := ids.NewID()
	site, _ := ids.NewID()
	ctx := t.Context()
	fixture, e := p.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer fixture.Rollback(ctx)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity_accounts(id,name,state,auth_version,last_step,seed,invite_expires,locked_until,role) VALUES($1,$1,'active',1,-1,'','0001-01-01','0001-01-01','readonly')`, []any{uid}},
		{`INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$1,1,ARRAY['view'],ARRAY[$3],now()+interval '1 hour')`, []any{tid, uid, site}},
		{`INSERT INTO ingress_sites(id,name,draft_revision) VALUES($1,'history',1)`, []any{site}},
		{`INSERT INTO identity_grants(account_id,kind,resource_id) VALUES($1,'site',$2)`, []any{uid, site}},
	} {
		if _, e := fixture.Exec(ctx, q.sql, q.args...); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = fixture.Exec(ctx, `INSERT INTO ingress_site_revisions(site_id,revision,config) VALUES($1,1,'{}')`, site); e != nil {
		t.Fatal(e)
	}
	if e = fixture.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	service := NewHistory(p)
	actor := query.ActorRef{UserID: uid, CredentialID: tid, CredentialKind: "token", AuthVersion: 1}
	now := time.Now()
	job, e := service.Submit(ctx, actor, query.Filter{SiteIDs: []string{site}, From: now, To: now.Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	r := repo.New()
	tx := postgres.NewRunner(p)
	if e = tx.Within(ctx, func(sc transaction.Scope) error {
		in, found, e := r.ClaimWithin(sc)
		if e != nil {
			return e
		}
		if !found {
			return errors.New("job missing")
		}
		return r.CompleteWithin(sc, in, make([]domain.QueryRow, 101), "")
	}); e != nil {
		t.Fatal(e)
	}
	first, e := service.Fetch(ctx, actor, job.ID, "")
	if e != nil || len(first.Rows) != 100 || first.Cursor != "100" {
		t.Fatal("first page", e, first.Cursor)
	}
	if _, e = p.Exec(ctx, `UPDATE identity_tokens SET revoked=true WHERE id=$1`, tid); e != nil {
		t.Fatal(e)
	}
	if _, e = service.Fetch(ctx, actor, job.ID, first.Cursor); !errors.Is(e, domain.ErrDenied) {
		t.Fatal("revoked token fetched cached page", e)
	}
	if _, e = p.Exec(ctx, `UPDATE identity_tokens SET revoked=false WHERE id=$1`, tid); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Exec(ctx, `DELETE FROM identity_grants WHERE account_id=$1`, uid); e != nil {
		t.Fatal(e)
	}
	if _, e = service.Fetch(ctx, actor, job.ID, first.Cursor); !errors.Is(e, domain.ErrDenied) {
		t.Fatal("removed site grant fetched cached page", e)
	}
}

func TestHistoryReadsRequireExactOwningCredentialAndCurrentAccess(t *testing.T) {
	p := testkit.Postgres(t)
	ctx := t.Context()
	ids := credential.New()
	site := newLogQuerySite(t, p)
	owner := newLogQueryReader(t, p, site)
	stored := accessRows(site, 101)
	id := completedLogQuery(t, p, owner, site, stored)
	service := NewHistory(p)
	security := historySecurity(p)
	tx := postgres.NewRunner(p)
	// allowed fails the test unless RequireWithin lets a view site.
	allowed := func(name string, a query.ActorRef) {
		t.Helper()
		if e := tx.Within(ctx, func(sc transaction.Scope) error { return security.RequireWithin(sc, a, []string{site}) }); e != nil {
			t.Fatalf("%s: RequireWithin refused view of the site: %v", name, e)
		}
	}
	// refused checks that Fetch, at the first page and at cursor 100, and
	// Download each return ErrDenied and no rows to a.
	refused := func(name string, a query.ActorRef) {
		t.Helper()
		for _, cursor := range []string{"", "100"} {
			if page, e := service.Fetch(ctx, a, id, cursor); !errors.Is(e, domain.ErrDenied) || page.Rows != nil {
				t.Errorf("%s: fetch at cursor %q returned %d rows, %v; want ErrDenied and no rows", name, cursor, len(page.Rows), e)
			}
		}
		if rows, e := service.Download(ctx, a, id); !errors.Is(e, domain.ErrDenied) || rows != nil {
			t.Errorf("%s: download returned %d rows, %v; want ErrDenied and no rows", name, len(rows), e)
		}
	}

	first, e := service.Fetch(ctx, owner.actor, id, "")
	if e != nil || !slices.Equal(first.Rows, stored[:100]) || first.Cursor != "100" {
		t.Fatalf("owner's fetch returned %d rows, cursor %q, %v; want the first 100 stored rows and cursor 100", len(first.Rows), first.Cursor, e)
	}
	rows, e := service.Download(ctx, owner.actor, id)
	if e != nil || !slices.Equal(rows, stored) {
		t.Fatalf("owner's download returned %d rows, %v; want the %d stored rows", len(rows), e, len(stored))
	}

	other := newLogQueryReader(t, p, site)
	second := newLogQueryToken(t, p, owner.actor.UserID, site)
	session := owner.actor
	session.CredentialKind = "session"
	session.CredentialID, _ = ids.NewID()
	execSQL(t, p, `INSERT INTO identity_sessions(id,account_id,token_hash,csrf_hash,auth_version,expires)VALUES($1,$2,$1,$1,1,clock_timestamp()+interval '1 hour')`, session.CredentialID, owner.actor.UserID)
	for _, c := range []struct {
		name  string
		actor query.ActorRef
	}{
		{"another account's token", other.actor},
		{"a second token of the owner", second.actor},
		{"a session of the owner", session},
	} {
		allowed(c.name, c.actor)
		refused(c.name, c.actor)
	}

	execSQL(t, p, `UPDATE identity_tokens SET revoked=true WHERE id=$1`, owner.actor.CredentialID)
	refused("revoked token", owner.actor)
	execSQL(t, p, `UPDATE identity_tokens SET revoked=false WHERE id=$1`, owner.actor.CredentialID)
	execSQL(t, p, `DELETE FROM identity_grants WHERE account_id=$1 AND resource_id=$2`, owner.actor.UserID, site)
	refused("owner's token after the account's site grant is removed", owner.actor)

	// Raising the auth version last keeps the two cases above each refused
	// for a single reason.
	execSQL(t, p, `INSERT INTO identity_grants(account_id,kind,resource_id)VALUES($1,'site',$2)`, owner.actor.UserID, site)
	execSQL(t, p, `UPDATE identity_accounts SET auth_version=2 WHERE id=$1`, owner.actor.UserID)
	execSQL(t, p, `UPDATE identity_tokens SET auth_version=2 WHERE id=$1`, owner.actor.CredentialID)
	raised := owner.actor
	raised.AuthVersion = 2
	allowed("token at a raised auth version", raised)
	refused("token at a raised auth version", raised)
}
