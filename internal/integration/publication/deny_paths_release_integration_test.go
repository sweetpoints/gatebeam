//go:build integration

package publication_test

import (
	"context"
	"encoding/json"
	edge "gatebeam/internal/modules/deployment/application/runtime"
	"gatebeam/internal/modules/deployment/infrastructure/nginx"
	"slices"
	"testing"
)

func TestReleaseAndRollbackPublishStoredDenyPaths(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	stored := []string{"//", "/./", "/a//b", "/x/../admin", "/../admin", "/%2F", "/%2E/", "/x/%2e%2e/admin", "/a%2F%2Fb", "/%zz", "/%00",
		"/.", "/admin/", "/%E7%AE%A1%E7%90%86", "/admin", "/Admin"}
	site := f.site(t, "stored-deny")
	// Written into the stored draft directly, as an earlier version accepted
	// them; a save now rejects several of them.
	value, _ := json.Marshal(stored)
	f.exec(t, `UPDATE ingress_site_revisions SET config=jsonb_set(config,'{access,deny_paths}',$1::jsonb) WHERE site_id=$2 AND revision=$3`, string(value), site.ID, site.Revision)
	// releasedDenyPaths checks that release id compiles, and returns the
	// deny paths of its site.
	releasedDenyPaths := func(id string) []string {
		t.Helper()
		// The edge compiles a release's snapshot under the release's ID.
		snapshot := f.candidate(t, id).Snapshot
		snapshot.Version = id
		if _, e := (nginx.Compiler{}).Compile(snapshot, edge.RuntimeState{Generation: "release-1"}); e != nil {
			t.Fatalf("release %s does not compile: %v", id, e)
		}
		return snapshot.Sites[0].Config.Access.DenyPaths
	}

	source := f.prepare(t, f.admin, []string{site.ID}, selected(site))
	if got := releasedDenyPaths(source.ID); !slices.Equal(got, stored) {
		t.Fatalf("released deny paths %q, want %q as stored", got, stored)
	}
	f.verifiedFixture(t, source)
	f.publishedSite(t, site)

	// A release that replaces the published config holding them.
	current, e := f.in.Site(ctx, ia(f.admin), site.ID)
	if e != nil {
		t.Fatal(e)
	}
	current.Draft.Access.DenyPaths = []string{"/admin"}
	current = f.save(t, current)
	next := f.prepare(t, f.admin, []string{site.ID}, selected(current))
	releasedDenyPaths(next.ID)
	if _, e = f.pub.Publish(ctx, f.admin, next.ID); e != nil {
		t.Fatal(e)
	}

	// A rollback to the revision holding them.
	historical, e := f.pub.PrepareHistorical(ctx, f.admin, source.ID, []string{site.ID}, selected(current))
	if e != nil {
		t.Fatal(e)
	}
	if got := releasedDenyPaths(historical.ID); !slices.Equal(got, stored) {
		t.Fatalf("rolled back deny paths %q, want %q as stored", got, stored)
	}
	if _, e = f.pub.Publish(ctx, f.admin, historical.ID); e != nil {
		t.Fatal(e)
	}
}
