//go:build integration

package publication_test

import (
	"context"
	pub "gatebeam/internal/integration/publication"
	ingress "gatebeam/internal/modules/ingress/application"
	"gatebeam/internal/platform/audit"
	"gatebeam/internal/platform/jobs"
	"gatebeam/internal/platform/transaction"
	"slices"
	"sync"
	"testing"
)

// resolvingIngress is the ingress service. It appends the IDs of every
// AffectedSitesByResourceWithin call to resolved, in call order.
type resolvingIngress struct {
	*ingress.Service
	mu       sync.Mutex
	resolved []string
}

func (r *resolvingIngress) AffectedSitesByResourceWithin(sc transaction.Scope, ids []string) (map[string][]string, error) {
	r.mu.Lock()
	r.resolved = append(r.resolved, ids...)
	r.mu.Unlock()
	return r.Service.AffectedSitesByResourceWithin(sc, ids)
}

func TestReleaseListResolvesEachSharedReferenceOnce(t *testing.T) {
	f := setup(t)
	targets, _ := f.releasesReferencing(t, 6, 20)
	slices.Sort(targets)
	in := &resolvingIngress{Service: f.in}
	coordinator := pub.New(f.tx, f.access, in, f.materials, f.releases, jobs.New(f.p), audit.New(), f.ids)
	page, e := coordinator.Versions(context.Background(), f.admin, 100, 0)
	if e != nil || len(page.Items) != 20 {
		t.Fatalf("Versions listed %d releases, want 20: %v", len(page.Items), e)
	}
	if !slices.Equal(slices.Sorted(slices.Values(in.resolved)), targets) {
		t.Fatal("Versions did not resolve each shared target exactly once")
	}
}
