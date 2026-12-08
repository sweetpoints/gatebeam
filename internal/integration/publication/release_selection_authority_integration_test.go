//go:build integration

package publication_test

import (
	"context"
	pub "gatebeam/internal/integration/publication"
	id "gatebeam/internal/modules/ingress/domain"
	"testing"
)

// scopedToken stores an API token of account's user with actions and site
// scope, and returns account acting through that token.
func (f *fixture) scopedToken(t *testing.T, account pub.ActorRef, actions, sites []string) pub.ActorRef {
	t.Helper()
	token, _ := f.ids.NewID()
	f.exec(t, `INSERT INTO identity_tokens(id,account_id,digest,auth_version,actions,site_ids,expires) VALUES($1,$2,$1,1,$3,$4,now()+interval '1 hour')`, token, account.UserID, actions, sites)
	out := account
	out.CredentialKind = "token"
	out.CredentialID = token
	return out
}

// saveTarget saves target as the admin over its current revision and returns
// it at its new revision.
func (f *fixture) saveTarget(t *testing.T, target id.TargetGroup) id.TargetGroup {
	t.Helper()
	v, e := f.in.SaveTarget(context.Background(), ia(f.admin), target, target.Revision)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

// expectAtRevisions sends POST path once for each revision from 1 to last,
// with body's expected revisions plus key set to that revision, and fails the
// test unless every reply has status and, in its code field, code.
func (c releaseClient) expectAtRevisions(path string, body sourceSelection, key string, last int64, status int, code string) {
	c.t.Helper()
	for n := int64(1); n <= last; n++ {
		expected := map[string]int64{key: n}
		for k, v := range body.Expected {
			if k != key {
				expected[k] = v
			}
		}
		if got, reply, _ := c.call("POST", path, sourceSelection{body.SiteIDs, expected}); got != status || reply != code {
			c.t.Fatalf("POST %s with %s at revision %d answered %d %q, want %d %q", path, key, n, got, reply, status, code)
		}
	}
}

func TestPrepareDeniesSiteWithoutPublishBeforeRevisionCheck(t *testing.T) {
	f := setup(t)
	a, b := f.site(t, "a"), f.site(t, "b")
	b.Draft.Maintenance.Enabled = true
	b = f.save(t, b)
	readonly := f.actor(t, "readonly")
	f.grant(t, f.publisher, a.ID)
	account := f.actor(t, "publisher")
	f.grant(t, account, a.ID)
	f.grant(t, account, b.ID)
	callers := map[string]pub.ActorRef{
		"readonly session":  readonly,
		"publisher session": f.publisher,
		"publisher token":   f.scopedToken(t, account, []string{"publish", "view"}, []string{a.ID}),
	}
	unknown, _ := f.ids.NewID()
	candidates := f.count(t, "deployment_candidates")
	for name, caller := range callers {
		t.Run(name, func(t *testing.T) {
			client := f.releaseClient(t, caller)
			client.expectAtRevisions("/releases/prepare", sourceSelection{SiteIDs: []string{unknown}}, "site:"+unknown, 1, 403, "forbidden")
			client.expectAtRevisions("/releases/prepare", sourceSelection{SiteIDs: []string{b.ID}}, "site:"+b.ID, b.Revision+2, 403, "forbidden")
		})
	}
	if f.count(t, "deployment_candidates") != candidates {
		t.Fatal("denied prepare stored a candidate")
	}
	// The session of the account with Publish on b gets the revision check.
	session := f.releaseClient(t, account)
	session.expect("POST", "/releases/prepare", sourceSelection{[]string{b.ID}, map[string]int64{"site:" + b.ID: b.Revision - 1}}, 409, "revision_conflict")
	session.expect("POST", "/releases/prepare", sourceSelection{[]string{b.ID}, selected(b)}, 201, "")
}

func TestPrepareOfTargetRequiresPublishOnEverySiteThatRefersToIt(t *testing.T) {
	f := setup(t)
	target := f.target(t)
	a := f.ref(t, f.site(t, "a"), target)
	b := f.ref(t, f.site(t, "b"), target)
	target.Config.Name = "changed"
	target = f.saveTarget(t, target)
	readonly := f.actor(t, "readonly")
	f.grant(t, f.publisher, a.ID)
	cases := map[string]struct {
		caller pub.ActorRef
		body   sourceSelection
	}{
		"readonly session":  {readonly, sourceSelection{SiteIDs: []string{}}},
		"publisher session": {f.publisher, sourceSelection{[]string{a.ID}, selected(a)}},
	}
	unknown, _ := f.ids.NewID()
	candidates := f.count(t, "deployment_candidates")
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			client := f.releaseClient(t, r.caller)
			client.expectAtRevisions("/releases/prepare", r.body, "target:"+unknown, 1, 403, "forbidden")
			client.expectAtRevisions("/releases/prepare", r.body, "target:"+target.ID, target.Revision+2, 403, "forbidden")
		})
	}
	if f.count(t, "deployment_candidates") != candidates {
		t.Fatal("denied prepare stored a candidate")
	}
	// With Publish on b as well, the publisher gets the revision check.
	f.grant(t, f.publisher, b.ID)
	client := f.releaseClient(t, f.publisher)
	client.expectAtRevisions("/releases/prepare", cases["publisher session"].body, "target:"+target.ID, target.Revision-1, 409, "revision_conflict")
	expected := selected(a)
	expected["target:"+target.ID] = target.Revision
	client.expect("POST", "/releases/prepare", sourceSelection{[]string{a.ID}, expected}, 201, "")
}

func TestPrepareOfUnreferencedTargetRequiresManage(t *testing.T) {
	f := setup(t)
	target := f.target(t)
	target.Config.Name = "changed"
	target = f.saveTarget(t, target)
	a := f.site(t, "a")
	f.grant(t, f.publisher, a.ID)
	body := sourceSelection{[]string{a.ID}, selected(a)}
	callers := map[string]pub.ActorRef{
		"publisher session": f.publisher,
		"admin token":       f.adminToken(t, []string{"publish"}, []string{a.ID}),
	}
	unknown, _ := f.ids.NewID()
	candidates := f.count(t, "deployment_candidates")
	for name, caller := range callers {
		t.Run(name, func(t *testing.T) {
			client := f.releaseClient(t, caller)
			client.expectAtRevisions("/releases/prepare", body, "target:"+unknown, 1, 403, "forbidden")
			client.expectAtRevisions("/releases/prepare", body, "target:"+target.ID, target.Revision+2, 403, "forbidden")
		})
	}
	if f.count(t, "deployment_candidates") != candidates {
		t.Fatal("denied prepare stored a candidate")
	}
	// An admin session gets the revision check at each revision from 1 to
	// current+2 other than the current one, and 201 at the current one.
	admin := f.releaseClient(t, f.admin)
	admin.expectAtRevisions("/releases/prepare", body, "target:"+target.ID, target.Revision-1, 409, "revision_conflict")
	expected := selected(a)
	for _, n := range []int64{target.Revision + 1, target.Revision + 2} {
		expected["target:"+target.ID] = n
		admin.expect("POST", "/releases/prepare", sourceSelection{[]string{a.ID}, expected}, 409, "revision_conflict")
	}
	expected["target:"+target.ID] = target.Revision
	admin.expect("POST", "/releases/prepare", sourceSelection{[]string{a.ID}, expected}, 201, "")
}

func TestPrepareHistoricalDeniesSiteWithoutPublishBeforeRevisionCheck(t *testing.T) {
	f := setup(t)
	a := f.site(t, "a")
	source := f.prepare(t, f.admin, []string{a.ID}, selected(a))
	f.verifiedFixture(t, source)
	b := f.site(t, "b")
	b.Draft.Maintenance.Enabled = true
	b = f.save(t, b)
	f.grant(t, f.publisher, a.ID)
	client := f.releaseClient(t, f.publisher)
	path := "/releases/" + source.ID + "/prepare-historical"
	unknown, _ := f.ids.NewID()
	candidates := f.count(t, "deployment_candidates")
	client.expectAtRevisions(path, sourceSelection{SiteIDs: []string{unknown}}, "site:"+unknown, 1, 403, "forbidden")
	client.expectAtRevisions(path, sourceSelection{SiteIDs: []string{b.ID}}, "site:"+b.ID, b.Revision+2, 403, "forbidden")
	if f.count(t, "deployment_candidates") != candidates {
		t.Fatal("denied prepare-historical stored a candidate")
	}
	// The publisher holds Publish on the source's sites.
	client.expect("POST", path, sourceSelection{[]string{a.ID}, selected(a)}, 201, "")
}

func TestPublishOfCandidateWithUnreferencedTargetRequiresManage(t *testing.T) {
	f := setup(t)
	target := f.target(t)
	a := f.site(t, "a")
	expected := selected(a)
	expected["target:"+target.ID] = target.Revision
	candidate := f.prepare(t, f.admin, []string{a.ID}, expected)
	f.grant(t, f.publisher, a.ID)
	client := f.releaseClient(t, f.publisher)
	releases, jobs := f.count(t, "deployment_releases"), f.count(t, "jobs")
	client.expect("POST", "/releases/"+candidate.ID+"/publish", nil, 403, "forbidden")
	target.Config.Name = "changed"
	f.saveTarget(t, target)
	client.expect("POST", "/releases/"+candidate.ID+"/publish", nil, 403, "forbidden")
	if f.count(t, "deployment_releases") != releases || f.count(t, "jobs") != jobs {
		t.Fatal("denied publish queued a release")
	}
	f.releaseClient(t, f.admin).expect("POST", "/releases/"+candidate.ID+"/publish", nil, 409, "revision_conflict")
}

func TestPrepareAndPrepareHistoricalRejectMalformedSelectionForAdminPublisherAndReadonly(t *testing.T) {
	f := setup(t)
	a := f.site(t, "a")
	source := f.prepare(t, f.admin, []string{a.ID}, selected(a))
	f.verifiedFixture(t, source)
	readonly := f.actor(t, "readonly")
	f.grant(t, f.publisher, a.ID)
	selectedWith := func(key string) map[string]int64 {
		out := selected(a)
		out[key] = 1
		return out
	}
	bodies := map[string]sourceSelection{
		"malformed site ID":         {[]string{"not-a-uuid"}, map[string]int64{"site:not-a-uuid": 1}},
		"repeated site ID":          {[]string{a.ID, a.ID}, selected(a)},
		"key without a prefix":      {[]string{a.ID}, selectedWith(a.ID)},
		"site key outside site_ids": {[]string{}, selected(a)},
		"malformed target ID":       {[]string{a.ID}, selectedWith("target:not-a-uuid")},
	}
	callers := map[string]pub.ActorRef{"admin": f.admin, "publisher": f.publisher, "readonly": readonly}
	for _, path := range []string{"/releases/prepare", "/releases/" + source.ID + "/prepare-historical"} {
		for caller, actor := range callers {
			client := f.releaseClient(t, actor)
			for problem, body := range bodies {
				if code, reply, _ := client.call("POST", path, body); code != 400 || reply != "invalid_request" {
					t.Errorf("%s's POST %s with a %s answered %d %q, want 400 \"invalid_request\"", caller, path, problem, code, reply)
				}
			}
		}
	}
}
