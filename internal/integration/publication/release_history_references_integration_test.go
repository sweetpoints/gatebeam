//go:build integration

package publication_test

import (
	"context"
	"encoding/json"
	"fmt"
	pub "gatebeam/internal/integration/publication"
	releasehttp "gatebeam/internal/modules/deployment/transport/http"
	ingress "gatebeam/internal/modules/ingress/application"
	id "gatebeam/internal/modules/ingress/domain"
	ingresspg "gatebeam/internal/modules/ingress/infrastructure/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/labstack/echo/v5"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// releaseClient calls the release HTTP routes as one fixed caller.
type releaseClient struct {
	t      *testing.T
	server *echo.Echo
}

func (f *fixture) releaseClient(t *testing.T, caller pub.ActorRef) releaseClient {
	server := echo.New()
	releasehttp.Register(server, f.pub, func(*echo.Context, bool) (pub.ActorRef, error) { return caller, nil })
	return releaseClient{t: t, server: server}
}

// call sends one request, with body encoded as JSON unless it is nil, and
// returns the status, the code field of the reply and the reply body.
func (c releaseClient) call(method, path string, body any) (int, string, []byte) {
	c.t.Helper()
	var payload string
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		payload = string(raw)
	}
	w := httptest.NewRecorder()
	c.server.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(payload)))
	var reply struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &reply)
	return w.Code, reply.Code, w.Body.Bytes()
}

// list calls GET /releases?limit=100 and returns the status and the IDs of
// the listed releases, in order.
func (c releaseClient) list() (int, []string) {
	c.t.Helper()
	code, _, body := c.call("GET", "/releases?limit=100", nil)
	var page pub.VersionsPage
	if code == 200 {
		if err := json.Unmarshal(body, &page); err != nil {
			c.t.Fatal(err)
		}
	}
	out := []string{}
	for _, v := range page.Items {
		out = append(out, v.ID)
	}
	return code, out
}

// page calls GET /releases with limit and offset, fails the test unless the
// reply is 200 with a page body, and returns that page.
func (c releaseClient) page(limit, offset int) pub.VersionsPage {
	c.t.Helper()
	code, _, body := c.call("GET", fmt.Sprintf("/releases?limit=%d&offset=%d", limit, offset), nil)
	var out pub.VersionsPage
	if code != 200 {
		c.t.Fatalf("GET /releases?limit=%d&offset=%d answered %d", limit, offset, code)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		c.t.Fatal(err)
	}
	return out
}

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
func (r *recordingRepository) Graph(sc transaction.Scope) (ingress.Graph, error) {
	r.record("Graph")
	return r.Store.Graph(sc)
}
func (r *recordingRepository) SiteGroups(sc transaction.Scope, site string) ([]string, error) {
	r.record("SiteGroups")
	return r.Store.SiteGroups(sc, site)
}
func (r *recordingRepository) SaveSite(sc transaction.Scope, s id.Site, expected int64) error {
	r.record("SaveSite")
	return r.Store.SaveSite(sc, s, expected)
}
func (r *recordingRepository) DeleteSite(sc transaction.Scope, site string, expected int64) error {
	r.record("DeleteSite")
	return r.Store.DeleteSite(sc, site, expected)
}
func (r *recordingRepository) SaveTarget(sc transaction.Scope, t id.TargetGroup, expected int64) error {
	r.record("SaveTarget")
	return r.Store.SaveTarget(sc, t, expected)
}
func (r *recordingRepository) DeleteTarget(sc transaction.Scope, target string, expected int64) error {
	r.record("DeleteTarget")
	return r.Store.DeleteTarget(sc, target, expected)
}
func (r *recordingRepository) SaveGroup(sc transaction.Scope, g id.SiteGroup, expected int64) error {
	r.record("SaveGroup")
	return r.Store.SaveGroup(sc, g, expected)
}
func (r *recordingRepository) DeleteGroup(sc transaction.Scope, group string, expected int64) error {
	r.record("DeleteGroup")
	return r.Store.DeleteGroup(sc, group, expected)
}
func (r *recordingRepository) CommandDigest(b []byte) string {
	r.record("CommandDigest")
	return r.Store.CommandDigest(b)
}
func (r *recordingRepository) Receipt(sc transaction.Scope, k ingress.ReceiptKey) (ingress.Receipt, bool, error) {
	r.record("Receipt")
	return r.Store.Receipt(sc, k)
}
func (r *recordingRepository) SaveReceipt(sc transaction.Scope, k ingress.ReceiptKey, v ingress.Receipt) error {
	r.record("SaveReceipt")
	return r.Store.SaveReceipt(sc, k, v)
}
func (r *recordingRepository) ValidateSite(c id.SiteConfig) error {
	r.record("ValidateSite")
	return r.Store.ValidateSite(c)
}
func (r *recordingRepository) ValidateTarget(c id.TargetConfig) error {
	r.record("ValidateTarget")
	return r.Store.ValidateTarget(c)
}

// graphReads fails the test when calls hold more than one Graph call or a
// Graph call that does not directly follow a ReadLock, and returns the number
// of Graph calls.
func graphReads(t *testing.T, request string, calls []string) int {
	t.Helper()
	graphs := 0
	for i, call := range calls {
		if call != "Graph" {
			continue
		}
		if graphs++; graphs > 1 {
			t.Fatalf("%s read the graph more than once", request)
		}
		if i == 0 || calls[i-1] != "ReadLock" {
			t.Fatalf("%s read the graph without a ReadLock directly before it", request)
		}
	}
	return graphs
}

// releasesReferencing creates one site whose default target and routes refer
// to `targets` distinct targets in all, then prepares `count` releases that
// select the site and every target, as the admin. It returns the target IDs
// and the release IDs.
func (f *fixture) releasesReferencing(t *testing.T, targets, count int) ([]string, []string) {
	t.Helper()
	site := f.site(t, "site")
	expected := map[string]int64{}
	targetIDs := []string{}
	for i := range targets {
		target := f.target(t)
		targetIDs = append(targetIDs, target.ID)
		expected["target:"+target.ID] = target.Revision
		if i == 0 {
			site.Draft.DefaultTarget = id.TargetRef{ID: target.ID}
			continue
		}
		site.Draft.Routes = append(site.Draft.Routes, id.Route{Match: "prefix", Path: fmt.Sprintf("/r%d/", i), Target: id.TargetRef{ID: target.ID}})
	}
	site = f.save(t, site)
	expected["site:"+site.ID] = site.Revision
	out := []string{}
	for range count {
		out = append(out, f.prepare(t, f.admin, []string{site.ID}, expected).ID)
	}
	return targetIDs, out
}

func TestReleaseListResolvesReferencesFromOneGraphRead(t *testing.T) {
	repo := &recordingRepository{Store: ingresspg.New()}
	f := setupOn(t, repo)
	f.releasesReferencing(t, 6, 20)
	client := f.releaseClient(t, f.admin)
	repo.take()
	code, listed := client.list()
	calls := repo.take()
	if code != 200 || len(listed) != 20 {
		t.Fatalf("GET /releases answered %d with %d releases, want 200 with 20", code, len(listed))
	}
	if graphReads(t, "GET /releases", calls) != 1 {
		t.Fatal("GET /releases did not read the graph")
	}
}

func TestReleaseReadResolvesReferencesFromOneGraphRead(t *testing.T) {
	repo := &recordingRepository{Store: ingresspg.New()}
	f := setupOn(t, repo)
	_, releases := f.releasesReferencing(t, 6, 1)
	release := releases[0]
	client := f.releaseClient(t, f.admin)
	for _, path := range []string{"/releases/" + release, "/releases/" + release + "/diff"} {
		repo.take()
		code, _, _ := client.call("GET", path, nil)
		calls := repo.take()
		if code != 200 {
			t.Fatalf("GET %s answered %d, want 200", path, code)
		}
		if graphReads(t, "GET "+path, calls) != 1 {
			t.Fatalf("GET %s did not read the graph", path)
		}
	}
}

func TestReleaseHistoryVisibilityFollowsCurrentReferences(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	names := map[string]string{}
	// release prepares, as the admin, a release that selects a new site whose
	// default target is target, and grants the site to the publisher.
	release := func(name string, target id.TargetGroup) string {
		s := f.ref(t, f.site(t, name), target)
		f.grant(t, f.publisher, s.ID)
		expected := selected(s)
		expected["target:"+target.ID] = target.Revision
		v := f.prepare(t, f.admin, []string{s.ID}, expected).ID
		names[v] = name
		return v
	}
	trust, _ := f.ids.NewID()
	tlsTarget := func() id.TargetGroup {
		v := f.target(t)
		v.Config.Protocol, v.Config.TLSNameMode, v.Config.TLSName = "https", "fixed", "app.internal"
		v.Config.Trust = &id.MaterialRef{ID: trust, Revision: 1, Status: "unavailable"}
		v, e := f.in.SaveTarget(ctx, ia(f.admin), v, v.Revision)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	grantedTarget, draftTarget, publishedTarget, removedTarget, releaseTLS := f.target(t), f.target(t), f.target(t), f.target(t), tlsTarget()
	granted := release("granted", grantedTarget)
	inDraft := release("in-draft", draftTarget)
	inPublished := release("in-published", publishedTarget)
	byMaterial := release("by-material", releaseTLS)
	byRemoved := release("by-removed", removedTarget)
	releases := []string{granted, inDraft, inPublished, byMaterial, byRemoved}

	// Each release but granted has a second live site in its current reference
	// closure that the publisher holds no grant on.
	f.grant(t, f.publisher, f.ref(t, f.site(t, "granted-other"), grantedTarget).ID)
	f.ref(t, f.site(t, "draft-other"), draftTarget)
	other := f.ref(t, f.site(t, "published-other"), publishedTarget)
	f.publishedTarget(t, publishedTarget)
	f.publishedSite(t, other)
	other.Draft.DefaultTarget = id.TargetRef{}
	f.save(t, other)
	f.ref(t, f.site(t, "material-other"), tlsTarget())
	removed := f.ref(t, f.site(t, "removed-other"), removedTarget)

	admin, publisher := f.releaseClient(t, f.admin), f.releaseClient(t, f.publisher)
	next := func(p pub.VersionsPage) string {
		if p.NextOffset == nil {
			return "null"
		}
		return fmt.Sprint(*p.NextOffset)
	}
	check := func(visible ...string) {
		t.Helper()
		shown := map[string]bool{}
		for _, v := range visible {
			shown[v] = true
		}
		if _, all := admin.list(); len(all) != len(releases) {
			t.Fatalf("admin listed %v, want every release", all)
		}
		for offset := 0; offset < len(releases); offset += 2 {
			full, own := admin.page(2, offset), publisher.page(2, offset)
			want, got := []string{}, []string{}
			for _, v := range full.Items {
				if shown[v.ID] {
					want = append(want, names[v.ID])
				}
			}
			for _, v := range own.Items {
				got = append(got, names[v.ID])
			}
			if !slices.Equal(got, want) || own.HasMore != full.HasMore || next(own) != next(full) {
				t.Fatalf("publisher's page at offset %d listed %v (has_more %v, next_offset %s), want %v (has_more %v, next_offset %s) from the admin's page", offset, got, own.HasMore, next(own), want, full.HasMore, next(full))
			}
		}
		for _, v := range releases {
			want := 403
			if shown[v] {
				want = 200
			}
			if code, _, _ := publisher.call("GET", "/releases/"+v, nil); code != want {
				t.Fatalf("publisher's GET of %s answered %d, want %d", names[v], code, want)
			}
		}
	}
	check(granted)
	if e := f.in.DeleteSite(ctx, ia(f.admin), removed.ID, removed.Revision); e != nil {
		t.Fatal(e)
	}
	check(granted, byRemoved)
}
