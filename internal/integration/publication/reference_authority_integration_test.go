//go:build integration

package publication_test

import (
	"context"
	ingress "gatebeam/internal/modules/ingress/application"
	id "gatebeam/internal/modules/ingress/domain"
	"slices"
	"testing"
)

func tlsRef(v string) *id.MaterialRef {
	return &id.MaterialRef{ID: v, Revision: 1, Status: "unavailable"}
}

func TestTargetSaveAddsUnreferencedMaterialOnlyWithAuthority(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	trust, _ := f.ids.NewID()
	otherTrust, _ := f.ids.NewID()
	spec, _ := f.ids.NewID()
	target, e := f.in.SaveTarget(ctx, ia(f.admin), id.TargetGroup{Config: id.TargetConfig{Name: "tls", Protocol: "https", TLSNameMode: "fixed", TLSName: "app.internal", Trust: tlsRef(trust), Members: []id.TargetMember{{Address: "app.internal", Port: 8443, Weight: 1}}, AllowedNetworks: []string{"10.0.0.0/8"}}}, 0)
	if e != nil {
		t.Fatal(e)
	}
	s := f.ref(t, f.site(t, "tls"), target)
	editor := f.actor(t, "editor")
	f.grant(t, editor, s.ID)
	for _, slot := range []struct{ field, id string }{{"client certificate", spec}, {"trust", otherTrust}} {
		cfg := target.Config.Clone()
		if slot.field == "trust" {
			cfg.Trust = tlsRef(slot.id)
		} else {
			cfg.ClientCertificate = tlsRef(slot.id)
		}
		if _, e = f.in.Mutate(ctx, ia(editor), ingress.Mutation{Kind: "target.save", ResourceID: target.ID, Expected: target.Revision, Target: &cfg}, ""); e != ingress.ErrDenied {
			t.Fatalf("editor adding %s: %v, want ErrDenied", slot.field, e)
		}
		got, e := f.in.Target(ctx, ia(f.admin), target.ID)
		if e != nil {
			t.Fatal(e)
		}
		if got.Revision != target.Revision || got.Config.ClientCertificate != nil || got.Config.Trust.ID != trust {
			t.Fatalf("denied target save changed the target: %+v", got)
		}
		if sites, e := f.in.AffectedSites(ctx, slot.id); e != nil || len(sites) != 0 {
			t.Fatalf("AffectedSites(%s) = %v, %v; want none", slot.field, sites, e)
		}
	}
	cfg := target.Config.Clone()
	cfg.ClientCertificate = tlsRef(spec)
	if _, e = f.in.Mutate(ctx, ia(f.admin), ingress.Mutation{Kind: "target.save", ResourceID: target.ID, Expected: target.Revision, Target: &cfg}, ""); e != nil {
		t.Fatalf("administrator adding the client certificate: %v", e)
	}
	if sites, e := f.in.AffectedSites(ctx, spec); e != nil || !slices.Equal(sites, []string{s.ID}) {
		t.Fatalf("AffectedSites(spec) = %v, %v; want [%s]", sites, e, s.ID)
	}
}

func TestSiteEditorAndPublisherKeepReferencesAnAdministratorAttached(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	target := f.target(t)
	certificate, _ := f.ids.NewID()
	s := f.site(t, "attached")
	s.Draft.DefaultTarget = id.TargetRef{ID: target.ID}
	s.Draft.EntryCertificate = tlsRef(certificate)
	s = f.save(t, s)
	editor := f.actor(t, "editor")
	f.grant(t, editor, s.ID)
	f.grant(t, f.publisher, s.ID)
	s.Draft.Maintenance.Message = "edited"
	r, e := f.in.SaveDraft(ctx, ia(editor), ingress.Draft{SiteID: s.ID, Config: s.Draft}, s.Revision)
	if e != nil {
		t.Fatalf("editor draft keeping the attached references: %v", e)
	}
	s.Revision = r.Number
	expected := selected(s)
	expected["target:"+target.ID] = target.Revision
	v := f.prepare(t, f.publisher, []string{s.ID}, expected)
	if _, e = f.pub.Publish(ctx, f.publisher, v.ID); e != nil {
		t.Fatalf("publisher publishing the attached references: %v", e)
	}
	found := false
	for _, site := range f.candidate(t, v.ID).Snapshot.Sites {
		if site.ID == s.ID {
			found = site.Config.DefaultTarget.ID == target.ID && site.Config.EntryCertificate != nil && site.Config.EntryCertificate.ID == certificate && site.Config.Maintenance.Message == "edited"
		}
	}
	if !found {
		t.Fatal("published snapshot lacks the edited draft with its attached references")
	}
}
