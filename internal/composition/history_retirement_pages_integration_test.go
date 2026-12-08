//go:build integration

package composition

import "testing"

func TestRetirementPassRetiresArchivedSegmentsBeyondOneDirectoryPage(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	v.maxFiles = 2
	// One directory page of MaxFiles+1 entries cannot hold every archived
	// segment.
	archived := make([]string, v.maxFiles+2)
	for i := range archived {
		archived[i] = segmentName(i)
		v.writeArchived(archived[i])
	}

	if e := v.retire(); e != nil {
		t.Fatal("retirement pass failed", e)
	}
	for _, name := range archived {
		if !v.retiredAndRemoved(name) {
			t.Fatal("archived segment not retired", name, v.present(name), v.present(name+".closed"), v.retired(name))
		}
	}
}
