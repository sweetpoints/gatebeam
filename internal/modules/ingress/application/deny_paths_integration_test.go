//go:build integration

package application_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	app "gatebeam/internal/modules/ingress/application"
	"gatebeam/internal/modules/ingress/domain"
	"slices"
	"testing"
)

func TestDraftSavesKeepDenyPathsAsSent(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i, entry := range []string{"/%E7%AE%A1%E7%90%86", "/%e7%ae%a1%e7%90%86", "/管理", "/admin panel", "/admin%20panel", "/Admin", "/admın", "/."} {
		name := fmt.Sprintf("kept-%d", i)
		created, e := f.s.CreateSite(ctx, f.admin, app.CreateSite{Name: name, Config: domain.SiteConfig{Enabled: true, Domains: []string{name + ".example.test"}, Access: domain.AccessPolicy{DenyPaths: []string{entry}}}})
		if e != nil {
			t.Errorf("creating a site that denies %q: %v", entry, e)
			continue
		}
		cfg := created.Draft
		cfg.Access.DenyPaths = []string{"/other", entry}
		if _, e = f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: created.ID, Config: cfg}, created.Revision); e != nil {
			t.Errorf("saving a draft that denies %q: %v", cfg.Access.DenyPaths, e)
			continue
		}
		got, e := f.s.Site(ctx, f.admin, created.ID)
		if e != nil || !slices.Equal(got.Draft.Access.DenyPaths, cfg.Access.DenyPaths) {
			t.Errorf("stored deny paths %q (%v), want %q as sent", got.Draft.Access.DenyPaths, e, cfg.Access.DenyPaths)
		}
	}
}

func TestSiteSavesRejectMalformedAndEqualDenyPaths(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	site := f.site(t, "rejecting", nil)
	for i, entries := range [][]string{{"//"}, {"/./"}, {"/a//b"}, {"/x/../admin"}, {"/%2F"}, {"/%2E/"}, {"/x/%2e%2e/admin"}, {"/a%2F%2Fb"},
		{"/%zz"}, {"/%00"}, {"/%FF"}, {"/a\tb"}, {"/admin", "/admin"}, {"/admin", "/ADMIN"}, {"/admin", "/admın"}, {"/%E7%AE%A1%E7%90%86", "/管理"}} {
		cfg := site.Draft
		cfg.Access.DenyPaths = entries
		if _, e := f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: site.ID, Config: cfg}, site.Revision); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("saving a draft that denies %q: %v, want %v", entries, e, domain.ErrInvalid)
		}
		draft := app.Mutation{Kind: "site.save", ResourceID: site.ID, Expected: site.Revision, Draft: &app.Draft{Config: cfg}}
		if _, e := f.s.Mutate(ctx, f.admin, draft, fmt.Sprintf("deny-save-%d", i)); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("keyed draft save that denies %q: %v, want %v", entries, e, domain.ErrInvalid)
		}
		name := fmt.Sprintf("rejected-%d", i)
		cfg.Domains = []string{name + ".example.test"}
		if _, e := f.s.CreateSite(ctx, f.admin, app.CreateSite{Name: name, Config: cfg}); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("creating a site that denies %q: %v, want %v", entries, e, domain.ErrInvalid)
		}
	}
	if got, e := f.s.Site(ctx, f.admin, site.ID); e != nil || got.Revision != site.Revision {
		t.Errorf("site revision %d after rejected saves (%v), want %d", got.Revision, e, site.Revision)
	}
}

func TestNextSaveRejectsStoredDenyPathsThatSavesReject(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i, entry := range []string{"//", "/x/../admin", "/%2F", "/%zz", "/%00"} {
		site := f.site(t, fmt.Sprintf("stored-%d", i), nil)
		// Written into the stored draft directly, as an earlier version
		// accepted it.
		value, _ := json.Marshal([]string{entry})
		if _, e := f.p.Exec(ctx, `UPDATE ingress_site_revisions SET config=jsonb_set(config,'{access,deny_paths}',$1::jsonb) WHERE site_id=$2 AND revision=$3`, string(value), site.ID, site.Revision); e != nil {
			t.Fatal(e)
		}
		stored, e := f.s.Site(ctx, f.admin, site.ID)
		if e != nil || !slices.Equal(stored.Draft.Access.DenyPaths, []string{entry}) {
			t.Fatalf("stored draft deny paths %q (%v), want [%q]", stored.Draft.Access.DenyPaths, e, entry)
		}
		cfg := stored.Draft
		cfg.Maintenance.Message = "edited"
		if _, e = f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: site.ID, Config: cfg}, stored.Revision); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("unrelated edit of a draft that denies %q: %v, want %v", entry, e, domain.ErrInvalid)
		}
	}
}
