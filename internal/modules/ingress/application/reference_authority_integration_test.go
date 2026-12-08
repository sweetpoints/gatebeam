//go:build integration

package application_test

import (
	"context"
	"errors"
	app "gatebeam/internal/modules/ingress/application"
	"gatebeam/internal/modules/ingress/domain"
	"slices"
	"testing"
)

// entry is one way a caller reaches a use case: a direct service call, or
// Service.Mutate, the REST entry point, without or with an Idempotency-Key.
type entry string

var entries = []entry{"direct", "mutate", "keyed mutate"}

func (f *fixture) newID(t *testing.T) string {
	t.Helper()
	v, e := f.ids.NewID()
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func material(id string) *domain.MaterialRef {
	return &domain.MaterialRef{ID: id, Revision: 1, Status: "unavailable"}
}

// referenceField is a reference field of a site or a target config: the kind
// of resource it refers to, "target", "certificate" or "trust", and how to set
// it in a site config or in a target config.
type referenceField struct {
	kind   string
	site   func(*domain.SiteConfig, string)
	target func(*domain.TargetConfig, string)
}

var referenceFields = map[string]referenceField{
	"default target": {kind: "target", site: func(c *domain.SiteConfig, id string) { c.DefaultTarget = domain.TargetRef{ID: id} }},
	"route target": {kind: "target", site: func(c *domain.SiteConfig, id string) {
		c.Routes = append(c.Routes, domain.Route{Match: "prefix", Path: "/app", Target: domain.TargetRef{ID: id}})
	}},
	"entry certificate": {kind: "certificate", site: func(c *domain.SiteConfig, id string) { c.EntryCertificate = material(id) }},
	"client trust": {kind: "trust", site: func(c *domain.SiteConfig, id string) {
		c.ClientVerification = domain.ClientVerification{Mode: "required", Trust: material(id), Depth: 1, Revocation: "crl"}
	}},
	"trust":              {kind: "trust", target: func(c *domain.TargetConfig, id string) { c.Trust = material(id) }},
	"client certificate": {kind: "certificate", target: func(c *domain.TargetConfig, id string) { c.ClientCertificate = material(id) }},
}

// The names of the site and of the target reference fields, in the order the
// tests run them.
var (
	siteFields   = []string{"default target", "route target", "entry certificate", "client trust"}
	targetFields = []string{"trust", "client certificate"}
)

// fieldNamed returns the reference field called name, and panics on an
// unknown name.
func fieldNamed(name string) referenceField {
	v, ok := referenceFields[name]
	if !ok {
		panic("unknown reference field " + name)
	}
	return v
}

// fieldFor returns the first of names whose field refers to kind, and panics
// when none does.
func fieldFor(names []string, kind string) string {
	for _, name := range names {
		if fieldNamed(name).kind == kind {
			return name
		}
	}
	panic("no reference field for " + kind)
}

// withReference returns a copy of cfg with id in the site field called name,
// and panics when name is not a site field.
func withReference(cfg domain.SiteConfig, name, id string) domain.SiteConfig {
	set := fieldNamed(name).site
	if set == nil {
		panic(name + " is not a site field")
	}
	cfg.Domains = slices.Clone(cfg.Domains)
	cfg.Routes = slices.Clone(cfg.Routes)
	set(&cfg, id)
	return cfg
}

// withMaterial returns a copy of cfg with id in the target field called name,
// and panics when name is not a target field.
func withMaterial(cfg domain.TargetConfig, name, id string) domain.TargetConfig {
	set := fieldNamed(name).target
	if set == nil {
		panic(name + " is not a target field")
	}
	cfg = cfg.Clone()
	set(&cfg, id)
	return cfg
}

// tlsTargetConfig returns an https target config that trusts trust.
func tlsTargetConfig(trust string) domain.TargetConfig {
	return domain.TargetConfig{Name: "tls", Protocol: "https", TLSNameMode: "fixed", TLSName: "app.internal", Trust: material(trust), Members: []domain.TargetMember{{Address: "app.internal", Port: 8443, Weight: 1}}, AllowedNetworks: []string{"10.0.0.0/8"}}
}

// tlsTargetOnNewSite saves, as the administrator, an https target that trusts
// a new trust ID and a new site whose draft uses it as the default target, and
// returns both.
func (f *fixture) tlsTargetOnNewSite(t *testing.T) (domain.Site, domain.TargetGroup) {
	t.Helper()
	v, e := f.s.SaveTarget(context.Background(), f.admin, domain.TargetGroup{Config: tlsTargetConfig(f.newID(t))}, 0)
	if e != nil {
		t.Fatal(e)
	}
	return f.reference(t, f.site(t, f.newID(t), nil), v), v
}

// unreferenced returns the ID of a resource of kind "target", "certificate" or
// "trust" that no live site references, in state "new" (nothing mentions it),
// "unattached target" (only a target that no site uses mentions it, materials
// only) or "deleted site" (only a deleted, never published site's draft
// mentions it).
func (f *fixture) unreferenced(t *testing.T, kind, state string) string {
	t.Helper()
	ctx := context.Background()
	var id string
	if kind == "target" {
		id = f.target(t).ID
	} else {
		id = f.newID(t)
	}
	switch state {
	case "new":
	case "unattached target":
		cfg := withMaterial(tlsTargetConfig(f.newID(t)), fieldFor(targetFields, kind), id)
		if _, e := f.s.SaveTarget(ctx, f.admin, domain.TargetGroup{Config: cfg}, 0); e != nil {
			t.Fatal(e)
		}
	case "deleted site":
		s := f.site(t, f.newID(t), nil)
		r, e := f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: s.ID, Config: withReference(s.Draft, fieldFor(siteFields, kind), id)}, s.Revision)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.s.DeleteSite(ctx, f.admin, s.ID, r.Number); e != nil {
			t.Fatal(e)
		}
	default:
		panic("unknown resource state " + state)
	}
	f.closure(t, id)
	return id
}

func (f *fixture) affected(t *testing.T, id string) []string {
	t.Helper()
	got, e := f.s.AffectedSites(context.Background(), id)
	if e != nil {
		t.Fatal(e)
	}
	return got
}

// closure fails the test unless AffectedSites(id) is exactly sites.
func (f *fixture) closure(t *testing.T, id string, sites ...string) {
	t.Helper()
	slices.Sort(sites)
	if got := f.affected(t, id); !slices.Equal(got, sites) {
		t.Fatalf("AffectedSites(%s) = %v, want %v", id, got, sites)
	}
}

// rows counts the rows of the audit log, the idempotency receipts and the sites.
func (f *fixture) rows(t *testing.T) [3]int {
	t.Helper()
	var out [3]int
	for i, table := range []string{"audit", "ingress_idempotency", "ingress_sites"} {
		if e := f.p.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&out[i]); e != nil {
			t.Fatal(e)
		}
	}
	return out
}

// denied fails the test unless write returns ErrDenied and leaves the rows
// counts as they were.
func (f *fixture) denied(t *testing.T, what string, write func() error) {
	t.Helper()
	before := f.rows(t)
	if e := write(); !errors.Is(e, app.ErrDenied) {
		t.Fatalf("%s: %v, want ErrDenied", what, e)
	}
	if got := f.rows(t); got != before {
		t.Fatalf("denied %s wrote: audit, receipts and sites %v (were %v)", what, got, before)
	}
}

// targetAt fails the test unless target id is at revision.
func (f *fixture) targetAt(t *testing.T, id string, revision int64) {
	t.Helper()
	got, e := f.s.Target(context.Background(), f.admin, id)
	if e != nil {
		t.Fatal(e)
	}
	if got.Revision != revision {
		t.Fatalf("target revision %d, want %d", got.Revision, revision)
	}
}

// siteAt fails the test unless site id is at revision.
func (f *fixture) siteAt(t *testing.T, id string, revision int64) {
	t.Helper()
	got, e := f.s.Site(context.Background(), f.admin, id)
	if e != nil {
		t.Fatal(e)
	}
	if got.Revision != revision {
		t.Fatalf("site revision %d, want %d", got.Revision, revision)
	}
}

// saveTarget saves cfg as the next revision of v through en, with key as the
// Idempotency-Key of a keyed entry.
func (f *fixture) saveTarget(en entry, key string, a app.ActorRef, v domain.TargetGroup, cfg domain.TargetConfig) (app.Revision, error) {
	if en == "direct" {
		out, e := f.s.SaveTarget(context.Background(), a, domain.TargetGroup{ID: v.ID, Config: cfg}, v.Revision)
		return app.Revision{ResourceID: out.ID, Number: out.Revision}, e
	}
	if en == "mutate" {
		key = ""
	}
	return f.s.Mutate(context.Background(), a, app.Mutation{Kind: "target.save", ResourceID: v.ID, Expected: v.Revision, Target: &cfg}, key)
}

// deniedTargetSave fails the test unless saving cfg on v as a through en
// returns ErrDenied and leaves v's revision and the rows counts as they were.
func (f *fixture) deniedTargetSave(t *testing.T, en entry, a app.ActorRef, v domain.TargetGroup, cfg domain.TargetConfig) {
	t.Helper()
	f.denied(t, "target save through "+string(en), func() error {
		_, e := f.saveTarget(en, f.newID(t), a, v, cfg)
		return e
	})
	f.targetAt(t, v.ID, v.Revision)
}

func TestTargetSaveAddingUnreferencedMaterialNeedsAdministrator(t *testing.T) {
	f := setup(t)
	for _, field := range targetFields {
		kind := fieldNamed(field).kind
		for _, state := range []string{"new", "unattached target", "deleted site"} {
			for _, en := range entries {
				t.Run(field+"/"+state+"/"+string(en), func(t *testing.T) {
					s, target := f.tlsTargetOnNewSite(t)
					editor := f.actor(t, "editor")
					f.grant(t, editor, "site", s.ID)
					id := f.unreferenced(t, kind, state)
					cfg := withMaterial(target.Config, field, id)
					f.deniedTargetSave(t, en, editor, target, cfg)
					f.closure(t, id)
					key := f.newID(t)
					first, e := f.saveTarget(en, key, f.admin, target, cfg)
					if e != nil {
						t.Fatalf("administrator target save through %s: %v", en, e)
					}
					f.closure(t, id, s.ID)
					if en == "keyed mutate" {
						if again, e := f.saveTarget(en, key, f.admin, target, cfg); e != nil || again != first {
							t.Fatalf("administrator replay = %v, %v; want %v", again, e, first)
						}
					}
				})
			}
		}
	}
}

// materialSite saves, as the administrator, a new site that references id
// through the target field: a "trust" directly as its client verification
// trust, a "client certificate" through an https target it uses.
func (f *fixture) materialSite(t *testing.T, field, id string) domain.Site {
	t.Helper()
	if field == "trust" {
		s := f.site(t, f.newID(t), nil)
		r, e := f.s.SaveDraft(context.Background(), f.admin, app.Draft{SiteID: s.ID, Config: withReference(s.Draft, "client trust", id)}, s.Revision)
		if e != nil {
			t.Fatal(e)
		}
		s.Revision = r.Number
		return s
	}
	s, v := f.tlsTargetOnNewSite(t)
	if _, e := f.s.SaveTarget(context.Background(), f.admin, domain.TargetGroup{ID: v.ID, Config: withMaterial(v.Config, field, id)}, v.Revision); e != nil {
		t.Fatal(e)
	}
	return s
}

func TestTargetSaveAddingSharedMaterialNeedsEditOnItsSites(t *testing.T) {
	f := setup(t)
	for _, field := range targetFields {
		for _, en := range entries {
			t.Run(field+"/"+string(en), func(t *testing.T) {
				a, target := f.tlsTargetOnNewSite(t)
				id := f.newID(t)
				b := f.materialSite(t, field, id)
				f.closure(t, id, b.ID)
				editor := f.actor(t, "editor")
				f.grant(t, editor, "site", a.ID)
				cfg := withMaterial(target.Config, field, id)
				f.deniedTargetSave(t, en, editor, target, cfg)
				f.closure(t, id, b.ID)
				f.grant(t, editor, "site", b.ID)
				if _, e := f.saveTarget(en, f.newID(t), editor, target, cfg); e != nil {
					t.Fatalf("editor of every site that references the material: %v", e)
				}
				f.closure(t, id, a.ID, b.ID)
				c, other := f.tlsTargetOnNewSite(t)
				if _, e := f.saveTarget(en, f.newID(t), f.admin, other, withMaterial(other.Config, field, id)); e != nil {
					t.Fatalf("administrator: %v", e)
				}
				f.closure(t, id, a.ID, b.ID, c.ID)
			})
		}
	}
}

// savedTarget saves cfg as the next revision of v as a through en, fails the
// test when the save fails, and returns the target as read after the save.
func (f *fixture) savedTarget(t *testing.T, en entry, a app.ActorRef, v domain.TargetGroup, cfg domain.TargetConfig) domain.TargetGroup {
	t.Helper()
	if _, e := f.saveTarget(en, f.newID(t), a, v, cfg); e != nil {
		t.Fatalf("target save through %s: %v", en, e)
	}
	got, e := f.s.Target(context.Background(), f.admin, v.ID)
	if e != nil {
		t.Fatal(e)
	}
	return got
}

func TestTargetSaveKeepsMaterialReferencesItAlreadyHolds(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, en := range entries {
		t.Run(string(en), func(t *testing.T) {
			a, target := f.tlsTargetOnNewSite(t)
			trust, client := target.Config.Trust.ID, f.newID(t)
			target = f.savedTarget(t, "direct", f.admin, target, withMaterial(target.Config, "client certificate", client))
			b := f.site(t, f.newID(t), nil)
			cfg := withReference(withReference(b.Draft, "client trust", trust), "entry certificate", client)
			if _, e := f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: b.ID, Config: cfg}, b.Revision); e != nil {
				t.Fatal(e)
			}
			f.closure(t, trust, a.ID, b.ID)
			f.closure(t, client, a.ID, b.ID)
			editor := f.actor(t, "editor")
			f.grant(t, editor, "site", a.ID)

			// Other fields change.
			next := target.Config.Clone()
			next.Name = "renamed"
			target = f.savedTarget(t, en, editor, target, next)
			// Only the revisions of the held materials change.
			next = target.Config.Clone()
			next.Trust.Revision = 2
			next.ClientCertificate.Revision = 2
			target = f.savedTarget(t, en, editor, target, next)
			if target.Config.Trust.Revision != 2 || target.Config.ClientCertificate.Revision != 2 {
				t.Fatalf("material revisions not saved: %+v", target.Config)
			}

			// The draft takes back a material that only the published config holds.
			if _, e := f.p.Exec(ctx, `UPDATE ingress_targets SET published_revision=draft_revision WHERE id=$1`, target.ID); e != nil {
				t.Fatal(e)
			}
			next = target.Config.Clone()
			next.ClientCertificate = nil
			target = f.savedTarget(t, "direct", f.admin, target, next)
			target = f.savedTarget(t, en, editor, target, withMaterial(target.Config, "client certificate", client))
			if target.Config.ClientCertificate == nil || target.Config.ClientCertificate.ID != client {
				t.Fatalf("published client certificate not restored to the draft: %+v", target.Config)
			}
			f.closure(t, client, a.ID, b.ID)
		})
	}
}

func TestTargetSaveReplayRechecksAddedMaterials(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, target := f.tlsTargetOnNewSite(t)
	trust := f.newID(t)
	b := f.materialSite(t, "trust", trust)
	editor := f.actor(t, "editor")
	f.grant(t, editor, "site", a.ID)
	f.grant(t, editor, "site", b.ID)
	cfg := withMaterial(target.Config, "trust", trust)
	first, e := f.saveTarget("keyed mutate", "replay-key", editor, target, cfg)
	if e != nil {
		t.Fatal(e)
	}
	if again, e := f.saveTarget("keyed mutate", "replay-key", editor, target, cfg); e != nil || again != first {
		t.Fatalf("unchanged replay = %v, %v; want %v", again, e, first)
	}
	saved, e := f.s.Target(ctx, f.admin, target.ID)
	if e != nil {
		t.Fatal(e)
	}
	saved = f.savedTarget(t, "direct", f.admin, saved, withMaterial(saved.Config, "trust", f.newID(t)))
	if _, e = f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: b.ID, Config: b.Draft}, b.Revision); e != nil {
		t.Fatal(e)
	}
	f.closure(t, trust)
	f.denied(t, "replay adding a material no live site references", func() error {
		_, e := f.saveTarget("keyed mutate", "replay-key", editor, target, cfg)
		return e
	})
	f.targetAt(t, target.ID, saved.Revision)
	f.closure(t, trust)
}

// token returns an API token credential of a's account that may edit site.
func (f *fixture) token(t *testing.T, a app.ActorRef, site string) app.ActorRef {
	t.Helper()
	id := f.newID(t)
	if _, e := f.p.Exec(context.Background(), `INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$1,1,ARRAY['edit'],ARRAY[$3],now()+interval '1 hour')`, id, a.UserID, site); e != nil {
		t.Fatal(e)
	}
	a.CredentialKind = "token"
	a.CredentialID = id
	return a
}

func TestSiteScopedTokenCannotAddUnreferencedReference(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	s, target := f.tlsTargetOnNewSite(t)
	token := f.token(t, f.admin, s.ID)
	next := target.Config.Clone()
	next.Name = "renamed"
	target = f.savedTarget(t, "direct", token, target, next)
	for _, field := range targetFields {
		id := f.newID(t)
		f.deniedTargetSave(t, "direct", token, target, withMaterial(target.Config, field, id))
		f.closure(t, id)
	}
	s, e := f.s.Site(ctx, f.admin, s.ID)
	if e != nil {
		t.Fatal(e)
	}
	for _, field := range siteFields {
		id := f.unreferenced(t, fieldNamed(field).kind, "new")
		f.deniedDraft(t, "direct", token, s, withReference(s.Draft, field, id))
		f.closure(t, id)
	}
	if _, e = f.s.SaveDraft(ctx, token, app.Draft{SiteID: s.ID, Config: s.Draft}, s.Revision); e != nil {
		t.Fatalf("token draft with the references it already holds: %v", e)
	}
}

// saveDraft saves cfg as the next draft of s through en, with key as the
// Idempotency-Key of a keyed entry.
func (f *fixture) saveDraft(en entry, key string, a app.ActorRef, s domain.Site, cfg domain.SiteConfig) (app.Revision, error) {
	if en == "direct" {
		return f.s.SaveDraft(context.Background(), a, app.Draft{SiteID: s.ID, Config: cfg}, s.Revision)
	}
	if en == "mutate" {
		key = ""
	}
	return f.s.Mutate(context.Background(), a, app.Mutation{Kind: "site.save", ResourceID: s.ID, Expected: s.Revision, Draft: &app.Draft{Config: cfg}}, key)
}

// deniedDraft fails the test unless saving cfg as the next draft of s as a
// through en returns ErrDenied and leaves s's revision and the rows counts as
// they were.
func (f *fixture) deniedDraft(t *testing.T, en entry, a app.ActorRef, s domain.Site, cfg domain.SiteConfig) {
	t.Helper()
	f.denied(t, "draft save through "+string(en), func() error {
		_, e := f.saveDraft(en, f.newID(t), a, s, cfg)
		return e
	})
	f.siteAt(t, s.ID, s.Revision)
}

// createSite creates a site from in through en, with key as the
// Idempotency-Key of a keyed entry.
func (f *fixture) createSite(en entry, key string, a app.ActorRef, in app.CreateSite) (app.Revision, error) {
	if en == "direct" {
		v, e := f.s.CreateSite(context.Background(), a, in)
		return app.Revision{ResourceID: v.ID, Number: v.Revision}, e
	}
	if en == "mutate" {
		key = ""
	}
	return f.s.Mutate(context.Background(), a, app.Mutation{Kind: "site.create", Site: &in}, key)
}

// newSite returns a creation request for a site in groups, with its own domain
// and id in field.
func (f *fixture) newSite(t *testing.T, groups []string, field, id string) app.CreateSite {
	t.Helper()
	n := f.newID(t)
	return app.CreateSite{Name: n, GroupIDs: groups, Config: withReference(domain.SiteConfig{Enabled: true, Domains: []string{n + ".example.test"}}, field, id)}
}

func TestSiteWriteAddingUnreferencedResourceNeedsAdministrator(t *testing.T) {
	f := setup(t)
	g, e := f.s.SaveGroup(context.Background(), f.admin, domain.SiteGroup{Name: "team"}, 0)
	if e != nil {
		t.Fatal(e)
	}
	creator := f.actor(t, "editor")
	f.grant(t, creator, "group", g.ID)
	for _, field := range siteFields {
		kind := fieldNamed(field).kind
		states := []string{"new", "deleted site"}
		if kind != "target" {
			states = append(states, "unattached target")
		}
		for _, state := range states {
			for _, en := range entries {
				name := field + "/" + state + "/" + string(en)
				t.Run("draft/"+name, func(t *testing.T) {
					s := f.site(t, f.newID(t), nil)
					editor := f.actor(t, "editor")
					f.grant(t, editor, "site", s.ID)
					id := f.unreferenced(t, kind, state)
					cfg := withReference(s.Draft, field, id)
					f.deniedDraft(t, en, editor, s, cfg)
					f.closure(t, id)
					key := f.newID(t)
					first, e := f.saveDraft(en, key, f.admin, s, cfg)
					if e != nil {
						t.Fatalf("administrator draft: %v", e)
					}
					f.closure(t, id, s.ID)
					if en == "keyed mutate" {
						if again, e := f.saveDraft(en, key, f.admin, s, cfg); e != nil || again != first {
							t.Fatalf("administrator replay = %v, %v; want %v", again, e, first)
						}
					}
				})
				t.Run("create/"+name, func(t *testing.T) {
					id := f.unreferenced(t, kind, state)
					f.denied(t, "grouped creation through "+string(en), func() error {
						_, e := f.createSite(en, f.newID(t), creator, f.newSite(t, []string{g.ID}, field, id))
						return e
					})
					f.closure(t, id)
					key, in := f.newID(t), f.newSite(t, []string{g.ID}, field, id)
					first, e := f.createSite(en, key, f.admin, in)
					if e != nil {
						t.Fatalf("administrator creation: %v", e)
					}
					f.closure(t, id, first.ResourceID)
					if en == "keyed mutate" {
						if again, e := f.createSite(en, key, f.admin, in); e != nil || again != first {
							t.Fatalf("administrator replay = %v, %v; want %v", again, e, first)
						}
					}
				})
			}
		}
	}
}

func TestSiteWriteDeniesUnknownTargetLikeUnreferencedTarget(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	g, e := f.s.SaveGroup(ctx, f.admin, domain.SiteGroup{Name: "team"}, 0)
	if e != nil {
		t.Fatal(e)
	}
	editor := f.actor(t, "editor")
	f.grant(t, editor, "group", g.ID)
	s := f.site(t, f.newID(t), []string{g.ID})
	unknown, unreferenced := f.newID(t), f.target(t).ID
	for _, field := range []string{"default target", "route target"} {
		for _, id := range []string{unknown, unreferenced} {
			if _, e = f.s.SaveDraft(ctx, editor, app.Draft{SiteID: s.ID, Config: withReference(s.Draft, field, id)}, s.Revision); e != app.ErrDenied {
				t.Errorf("editor draft with %s %s: %v, want ErrDenied", field, id, e)
			}
			if _, e = f.s.CreateSite(ctx, editor, f.newSite(t, []string{g.ID}, field, id)); e != app.ErrDenied {
				t.Errorf("grouped creation with %s %s: %v, want ErrDenied", field, id, e)
			}
		}
		if _, e = f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: s.ID, Config: withReference(s.Draft, field, unknown)}, s.Revision); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("administrator draft with unknown %s: %v, want ErrInvalid", field, e)
		}
		if _, e = f.s.CreateSite(ctx, f.admin, f.newSite(t, []string{g.ID}, field, unknown)); !errors.Is(e, domain.ErrInvalid) {
			t.Errorf("administrator creation with unknown %s: %v, want ErrInvalid", field, e)
		}
	}
}

// draftHolds fails the test unless the stored draft of site references id.
func (f *fixture) draftHolds(t *testing.T, site, id string) {
	t.Helper()
	v, e := f.s.Site(context.Background(), f.admin, site)
	if e != nil {
		t.Fatal(e)
	}
	refs := []string{}
	for _, r := range v.Draft.TargetRefs() {
		refs = append(refs, r.ID)
	}
	for _, r := range v.Draft.Materials() {
		refs = append(refs, r.ID)
	}
	if !slices.Contains(refs, id) {
		t.Fatalf("draft of site %s holds %v, want %s among them", site, refs, id)
	}
}

func TestSiteWriteMayReferenceResourceOtherSitesUse(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a := f.site(t, f.newID(t), nil)
	ids := map[string]string{"default target": f.target(t).ID, "entry certificate": f.newID(t), "client trust": f.newID(t)}
	ids["route target"] = ids["default target"]
	cfg := withReference(withReference(withReference(a.Draft, "default target", ids["default target"]), "entry certificate", ids["entry certificate"]), "client trust", ids["client trust"])
	if _, e := f.s.SaveDraft(ctx, f.admin, app.Draft{SiteID: a.ID, Config: cfg}, a.Revision); e != nil {
		t.Fatal(e)
	}
	g, e := f.s.SaveGroup(ctx, f.admin, domain.SiteGroup{Name: "team"}, 0)
	if e != nil {
		t.Fatal(e)
	}
	editor := f.actor(t, "editor")
	f.grant(t, editor, "group", g.ID)
	for _, field := range siteFields {
		for _, en := range entries {
			t.Run(field+"/"+string(en), func(t *testing.T) {
				id := ids[field]
				b := f.site(t, f.newID(t), nil)
				f.grant(t, editor, "site", b.ID)
				if _, e := f.saveDraft(en, f.newID(t), editor, b, withReference(b.Draft, field, id)); e != nil {
					t.Fatalf("editor draft: %v", e)
				}
				created, e := f.createSite(en, f.newID(t), editor, f.newSite(t, []string{g.ID}, field, id))
				if e != nil {
					t.Fatalf("grouped creation: %v", e)
				}
				f.draftHolds(t, b.ID, id)
				f.draftHolds(t, created.ResourceID, id)
			})
		}
	}
}
