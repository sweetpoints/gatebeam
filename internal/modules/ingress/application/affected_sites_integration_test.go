//go:build integration

package application_test

import (
	"context"
	"gatebeam/internal/integration/ingressaccess"
	app "gatebeam/internal/modules/ingress/application"
	"gatebeam/internal/modules/ingress/domain"
	ingresspg "gatebeam/internal/modules/ingress/infrastructure/postgres"
	"gatebeam/internal/platform/audit"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"slices"
	"sync"
	"testing"
)

// recordingRepository is the PostgreSQL ingress store. It appends the name of
// every Repository method called on it to calls, in call order.
type recordingRepository struct {
	*ingresspg.Store
	mu    sync.Mutex
	calls []string
}

func (r *recordingRepository) record(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name)
}

// take returns the calls recorded since the last take and clears them.
func (r *recordingRepository) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.calls
	r.calls = nil
	return out
}
func (r *recordingRepository) ReadLock(sc transaction.Scope) error {
	r.record("ReadLock")
	return r.Store.ReadLock(sc)
}
func (r *recordingRepository) WriteLock(sc transaction.Scope) error {
	r.record("WriteLock")
	return r.Store.WriteLock(sc)
}
func (r *recordingRepository) Graph(sc transaction.Scope) (app.Graph, error) {
	r.record("Graph")
	return r.Store.Graph(sc)
}
func (r *recordingRepository) SiteGroups(sc transaction.Scope, id string) ([]string, error) {
	r.record("SiteGroups")
	return r.Store.SiteGroups(sc, id)
}
func (r *recordingRepository) SaveSite(sc transaction.Scope, s domain.Site, expected int64) error {
	r.record("SaveSite")
	return r.Store.SaveSite(sc, s, expected)
}
func (r *recordingRepository) DeleteSite(sc transaction.Scope, id string, expected int64) error {
	r.record("DeleteSite")
	return r.Store.DeleteSite(sc, id, expected)
}
func (r *recordingRepository) SaveTarget(sc transaction.Scope, t domain.TargetGroup, expected int64) error {
	r.record("SaveTarget")
	return r.Store.SaveTarget(sc, t, expected)
}
func (r *recordingRepository) DeleteTarget(sc transaction.Scope, id string, expected int64) error {
	r.record("DeleteTarget")
	return r.Store.DeleteTarget(sc, id, expected)
}
func (r *recordingRepository) SaveGroup(sc transaction.Scope, g domain.SiteGroup, expected int64) error {
	r.record("SaveGroup")
	return r.Store.SaveGroup(sc, g, expected)
}
func (r *recordingRepository) DeleteGroup(sc transaction.Scope, id string, expected int64) error {
	r.record("DeleteGroup")
	return r.Store.DeleteGroup(sc, id, expected)
}
func (r *recordingRepository) CommandDigest(b []byte) string {
	r.record("CommandDigest")
	return r.Store.CommandDigest(b)
}
func (r *recordingRepository) Receipt(sc transaction.Scope, k app.ReceiptKey) (app.Receipt, bool, error) {
	r.record("Receipt")
	return r.Store.Receipt(sc, k)
}
func (r *recordingRepository) SaveReceipt(sc transaction.Scope, k app.ReceiptKey, v app.Receipt) error {
	r.record("SaveReceipt")
	return r.Store.SaveReceipt(sc, k, v)
}
func (r *recordingRepository) ValidateSite(c domain.SiteConfig) error {
	r.record("ValidateSite")
	return r.Store.ValidateSite(c)
}
func (r *recordingRepository) ValidateTarget(c domain.TargetConfig) error {
	r.record("ValidateTarget")
	return r.Store.ValidateTarget(c)
}

// affectedByResource returns what AffectedSitesByResourceWithin answers for
// ids in a transaction of its own.
func (f *fixture) affectedByResource(t *testing.T, s *app.Service, ids []string) map[string][]string {
	t.Helper()
	var out map[string][]string
	if e := postgres.NewRunner(f.p).Within(context.Background(), func(sc transaction.Scope) error {
		var e error
		out, e = s.AffectedSitesByResourceWithin(sc, ids)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	return out
}

// affectedSites returns what AffectedSitesWithin answers for id in a
// transaction of its own.
func (f *fixture) affectedSites(t *testing.T, id string) []string {
	t.Helper()
	var out []string
	if e := postgres.NewRunner(f.p).Within(context.Background(), func(sc transaction.Scope) error {
		var e error
		out, e = f.s.AffectedSitesWithin(sc, id)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	return out
}

// draft saves change applied to s's current draft as s's new draft.
func (f *fixture) draft(t *testing.T, s domain.Site, change func(*domain.SiteConfig)) domain.Site {
	t.Helper()
	cfg := s.Draft.Clone()
	change(&cfg)
	v, e := f.s.SaveDraft(context.Background(), f.admin, app.Draft{SiteID: s.ID, Config: cfg}, s.Revision)
	if e != nil {
		t.Fatal(e)
	}
	s.Revision = v.Number
	s.Draft = cfg
	return s
}
func (f *fixture) markPublished(t *testing.T, table, id string) {
	t.Helper()
	if _, e := f.p.Exec(context.Background(), `UPDATE `+table+` SET published_revision=draft_revision WHERE id=$1`, id); e != nil {
		t.Fatal(e)
	}
}
func sorted(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func TestAffectedSitesByResourceTakesReadLockThenReadsGraphOnce(t *testing.T) {
	f := setup(t)
	target := f.target(t)
	f.reference(t, f.site(t, "a", nil), target)
	repo := &recordingRepository{Store: ingresspg.New()}
	s := app.New(postgres.NewRunner(f.p), repo, ingressaccess.Authorizer{Identity: f.access}, audit.New(), f.ids)
	many := []string{target.ID, target.ID}
	for range 8 {
		other, _ := f.ids.NewID()
		many = append(many, other)
	}
	for _, ids := range [][]string{{target.ID}, many} {
		repo.take()
		f.affectedByResource(t, s, ids)
		if calls := repo.take(); !slices.Equal(calls, []string{"ReadLock", "Graph"}) {
			t.Fatalf("AffectedSitesByResourceWithin for %d IDs made repository calls %v, want [ReadLock Graph]", len(ids), calls)
		}
	}
}

func TestAffectedSitesByResourceMatchesAffectedSitesForEachID(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	newID := func() string { v, _ := f.ids.NewID(); return v }

	// Default target, referenced by a live draft and by a deleted site.
	defaultTarget := f.target(t)
	byDefault := f.reference(t, f.site(t, "by-default", nil), defaultTarget)
	removed := f.reference(t, f.site(t, "removed", nil), defaultTarget)
	if e := f.s.DeleteSite(ctx, f.admin, removed.ID, removed.Revision); e != nil {
		t.Fatal(e)
	}

	// Route target.
	routeTarget := f.target(t)
	byRoute := f.draft(t, f.site(t, "by-route", nil), func(c *domain.SiteConfig) {
		c.Routes = []domain.Route{{Match: "prefix", Path: "/r/", Target: domain.TargetRef{ID: routeTarget.ID}}}
	})

	// Entry certificate and client-verification trust of a site.
	certificate, trust := newID(), newID()
	byCertificate := f.draft(t, f.site(t, "by-certificate", nil), func(c *domain.SiteConfig) { c.EntryCertificate = material(certificate) })
	byTrust := f.draft(t, f.site(t, "by-trust", nil), func(c *domain.SiteConfig) {
		c.ClientVerification = domain.ClientVerification{Mode: "required", Trust: material(trust), Depth: 1, Revocation: "crl"}
	})

	// A target that uses the same trust as by-trust in its published config,
	// a second trust in its draft config, and a client certificate in both.
	clientCertificate, draftTrust := newID(), newID()
	tls := f.target(t)
	tls.Config.Protocol, tls.Config.TLSNameMode, tls.Config.TLSName = "https", "fixed", "app.internal"
	tls.Config.Trust, tls.Config.ClientCertificate = material(trust), material(clientCertificate)
	tls, e := f.s.SaveTarget(ctx, f.admin, tls, tls.Revision)
	if e != nil {
		t.Fatal(e)
	}
	f.markPublished(t, "ingress_targets", tls.ID)
	tls.Config.Trust = material(draftTrust)
	if tls, e = f.s.SaveTarget(ctx, f.admin, tls, tls.Revision); e != nil {
		t.Fatal(e)
	}
	byTLS := f.reference(t, f.site(t, "by-tls", nil), tls)

	// A reference only in a published site's draft, and one only in a site's
	// published config.
	draftOnly, publishedOnly := f.target(t), f.target(t)
	inDraft := f.site(t, "in-draft", nil)
	f.markPublished(t, "ingress_sites", inDraft.ID)
	inDraft = f.reference(t, inDraft, draftOnly)
	inPublished := f.reference(t, f.site(t, "in-published", nil), publishedOnly)
	f.markPublished(t, "ingress_sites", inPublished.ID)
	f.draft(t, inPublished, func(c *domain.SiteConfig) { c.DefaultTarget = domain.TargetRef{} })

	unknown := newID()
	want := map[string][]string{
		defaultTarget.ID:  {byDefault.ID},
		routeTarget.ID:    {byRoute.ID},
		certificate:       {byCertificate.ID},
		trust:             sorted(byTrust.ID, byTLS.ID),
		draftTrust:        {byTLS.ID},
		clientCertificate: {byTLS.ID},
		tls.ID:            {byTLS.ID},
		draftOnly.ID:      {inDraft.ID},
		publishedOnly.ID:  {inPublished.ID},
		unknown:           {},
	}
	ids := []string{defaultTarget.ID}
	for id := range want {
		ids = append(ids, id)
	}
	got := f.affectedByResource(t, f.s, ids)
	if len(got) != len(want) {
		t.Fatalf("AffectedSitesByResourceWithin answered %d IDs, want one entry for each of %d distinct IDs", len(got), len(want))
	}
	for id, sites := range want {
		answer, ok := got[id]
		if !ok {
			t.Fatalf("AffectedSitesByResourceWithin has no entry for %s", id)
		}
		if !slices.Equal(answer, sites) {
			t.Errorf("AffectedSitesByResourceWithin(%s) = %v, want %v", id, answer, sites)
		}
		if single := f.affectedSites(t, id); !slices.Equal(answer, single) {
			t.Errorf("AffectedSitesByResourceWithin(%s) = %v, AffectedSitesWithin = %v", id, answer, single)
		}
	}
}
