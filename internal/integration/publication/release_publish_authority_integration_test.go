//go:build integration

package publication_test

import (
	"encoding/json"
	pub "gatebeam/internal/integration/publication"
	"testing"
)

// sourceSelection is the body of POST /releases/:id/prepare-historical.
type sourceSelection struct {
	SiteIDs  []string         `json:"site_ids"`
	Expected map[string]int64 `json:"expected"`
}

// expect sends one request and fails the test unless the reply has status
// and, in its code field, code.
func (c releaseClient) expect(method, path string, body any, status int, code string) {
	c.t.Helper()
	if got, reply, _ := c.call(method, path, body); got != status || reply != code {
		c.t.Fatalf("%s %s answered %d %q, want %d %q", method, path, got, reply, status, code)
	}
}

// adminToken stores an API token of the admin account with actions and site
// scope, and returns the admin acting through that token.
func (f *fixture) adminToken(t *testing.T, actions, sites []string) pub.ActorRef {
	t.Helper()
	token, _ := f.ids.NewID()
	f.exec(t, `INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$1,1,$3,$4,now()+interval '1 hour')`, token, f.admin.UserID, actions, sites)
	out := f.admin
	out.CredentialKind = "token"
	out.CredentialID = token
	return out
}

func TestReleaseClosureGateIncludesCurrentReferrers(t *testing.T) {
	f := setup(t)
	target := f.target(t)
	f.publishedTarget(t, target)
	a := f.ref(t, f.site(t, "a"), target)
	f.publishedSite(t, a)
	source := f.prepare(t, f.admin, []string{a.ID}, selected(a))
	f.verifiedFixture(t, source)
	candidate := f.prepare(t, f.admin, []string{a.ID}, selected(a))
	f.grant(t, f.publisher, a.ID)
	client := f.releaseClient(t, f.publisher)
	for _, v := range []string{source.ID, candidate.ID} {
		client.expect("GET", "/releases/"+v, nil, 200, "")
	}
	// b is in neither release's affected or selected sites; it refers to
	// their target from its current draft.
	b := f.ref(t, f.site(t, "b"), target)
	for _, v := range []string{source.ID, candidate.ID} {
		client.expect("GET", "/releases/"+v, nil, 403, "forbidden")
	}
	a.Draft.Maintenance.Enabled = true
	a = f.save(t, a)
	body := sourceSelection{[]string{a.ID}, map[string]int64{"site:" + a.ID: a.Revision + 1}}
	answers := func(status [3]int, codes [3]string) {
		t.Helper()
		jobs := f.count(t, "jobs")
		client.expect("POST", "/releases/"+source.ID+"/prepare-historical", body, status[0], codes[0])
		client.expect("POST", "/releases/"+candidate.ID+"/prepare-historical", body, status[1], codes[1])
		client.expect("POST", "/releases/"+candidate.ID+"/publish", nil, status[2], codes[2])
		if f.count(t, "jobs") != jobs {
			t.Fatal("publish enqueued a job")
		}
	}
	answers([3]int{403, 403, 403}, [3]string{"forbidden", "forbidden", "forbidden"})
	f.grant(t, f.publisher, b.ID)
	answers([3]int{409, 400, 409}, [3]string{"revision_conflict", "invalid_request", "revision_conflict"})
}

func TestPrepareHistoricalOfUnselectedSnapshotSiteRequiresSourceClosure(t *testing.T) {
	f := setup(t)
	a, h := f.site(t, "a"), f.site(t, "h")
	f.publishedSite(t, a)
	f.publishedSite(t, h)
	source := f.prepare(t, f.admin, []string{h.ID}, selected(h))
	f.verifiedFixture(t, source)
	f.grant(t, f.publisher, a.ID)
	f.releaseClient(t, f.publisher).expect("GET", "/releases/"+source.ID, nil, 403, "forbidden")
	candidates := f.count(t, "deployment_candidates")
	for _, caller := range []pub.ActorRef{f.publisher, f.adminToken(t, []string{"publish"}, []string{a.ID})} {
		f.releaseClient(t, caller).expect("POST", "/releases/"+source.ID+"/prepare-historical", sourceSelection{[]string{a.ID}, selected(a)}, 403, "forbidden")
	}
	if f.count(t, "deployment_candidates") != candidates {
		t.Fatal("denied prepare-historical stored a candidate")
	}
}

func TestReleaseClosureGateRequiresPublishAction(t *testing.T) {
	f := setup(t)
	a, h := f.site(t, "a"), f.site(t, "h")
	f.publishedSite(t, a)
	f.publishedSite(t, h)
	source := f.prepare(t, f.admin, []string{h.ID}, selected(h))
	f.verifiedFixture(t, source)

	publisher := f.releaseClient(t, f.adminToken(t, []string{"publish"}, []string{a.ID, h.ID}))
	code, reply, body := publisher.call("POST", "/releases/"+source.ID+"/prepare-historical", sourceSelection{[]string{a.ID}, selected(a)})
	var created pub.CandidateView
	if code != 201 || json.Unmarshal(body, &created) != nil {
		t.Fatalf("publish-only token's prepare-historical answered %d %q, want 201", code, reply)
	}
	publisher.expect("POST", "/releases/"+created.ID+"/publish", nil, 202, "")

	prepared := f.prepare(t, f.admin, []string{h.ID}, selected(h))
	readonly := f.actor(t, "readonly")
	f.grant(t, readonly, h.ID)
	for _, caller := range []pub.ActorRef{readonly, f.adminToken(t, []string{"view"}, []string{h.ID})} {
		client := f.releaseClient(t, caller)
		client.expect("GET", "/releases/"+prepared.ID, nil, 200, "")
		client.expect("POST", "/releases/"+prepared.ID+"/prepare-historical", sourceSelection{[]string{}, map[string]int64{}}, 403, "forbidden")
	}
}

func TestPublishOfHistoricalCandidateRequiresSourceClosure(t *testing.T) {
	f := setup(t)
	a, h := f.site(t, "a"), f.site(t, "h")
	f.publishedSite(t, a)
	f.publishedSite(t, h)
	source := f.prepare(t, f.admin, []string{h.ID}, selected(h))
	f.verifiedFixture(t, source)
	historical, e := f.pub.PrepareHistorical(t.Context(), f.admin, source.ID, []string{a.ID}, selected(a))
	if e != nil {
		t.Fatal(e)
	}
	f.grant(t, f.publisher, a.ID)
	client := f.releaseClient(t, f.publisher)
	client.expect("GET", "/releases/"+historical.ID, nil, 200, "")
	client.expect("GET", "/releases/"+source.ID, nil, 403, "forbidden")
	releases, jobs := f.count(t, "deployment_releases"), f.count(t, "jobs")
	client.expect("POST", "/releases/"+historical.ID+"/publish", nil, 403, "forbidden")
	f.exec(t, `UPDATE deployment_releases SET state='failed' WHERE id=$1`, source.ID)
	client.expect("POST", "/releases/"+historical.ID+"/publish", nil, 403, "forbidden")
	if f.count(t, "deployment_releases") != releases || f.count(t, "jobs") != jobs {
		t.Fatal("denied publish queued a release")
	}
	f.releaseClient(t, f.admin).expect("POST", "/releases/"+historical.ID+"/publish", nil, 400, "invalid_request")
}

func TestPrepareHistoricalOfSelectedSiteRequiresWholeSourceClosure(t *testing.T) {
	f := setup(t)
	a, x := f.site(t, "a"), f.site(t, "x")
	expected := selected(a)
	expected["site:"+x.ID] = x.Revision
	source := f.prepare(t, f.admin, []string{a.ID, x.ID}, expected)
	f.verifiedFixture(t, source)
	f.grant(t, f.publisher, a.ID)
	body := sourceSelection{[]string{a.ID}, selected(a)}
	path := "/releases/" + source.ID + "/prepare-historical"
	client := f.releaseClient(t, f.publisher)
	client.expect("GET", "/releases/"+source.ID, nil, 403, "forbidden")
	client.expect("POST", path, body, 403, "forbidden")
	f.grant(t, f.publisher, x.ID)
	if code, reply, _ := client.call("POST", path, body); code == 403 {
		t.Fatalf("POST %s answered %d %q with grants on a and x", path, code, reply)
	}
}
