package logfile

import (
	"context"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability/domain"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const retiredName = "access.20261107T120000.000000000.log"

func TestMissingRetiredSourceFinishesMarkerCleanup(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	marker := filepath.Join(dir, retiredName+".closed")
	if e = os.WriteFile(marker, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.RemoveRetired(domain.Segment{Path: retiredName, Closed: true}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(marker); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("crash recovery leaked closed marker", e)
	}
}

func TestMissingRetirementRequiresSyncEvenAfterMarkerWasRemoved(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = os.WriteFile(filepath.Join(dir, retiredName+".closed"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	failure := errors.New("injected directory sync failure")
	seg := domain.Segment{Path: retiredName, Closed: true}
	calls := 0
	if e = s.removeRetired(seg, func() error { calls++; return failure }); !errors.Is(e, failure) {
		t.Fatal("sync failure reported success", e)
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	if e = s.removeRetired(seg, func() error { calls++; return nil }); e != nil || calls != 2 {
		t.Fatal("marker absence bypassed retry sync", e, calls)
	}
}
func TestRetirementRecoveryPreservesReplacementAndMarker(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	source := filepath.Join(dir, retiredName)
	marker := source + ".closed"
	if e = os.WriteFile(source, []byte("replacement\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(marker, nil, 0600); e != nil {
		t.Fatal(e)
	}
	synced := false
	if e = s.removeRetired(domain.Segment{Path: retiredName, ID: "old-inode", Fingerprint: "old", Closed: true}, func() error { synced = true; return nil }); e != nil || !synced {
		t.Fatal(e)
	}
	if data, e := os.ReadFile(source); e != nil || string(data) != "replacement\n" {
		t.Fatal("replacement removed", e)
	}
	if _, e = os.Stat(marker); e != nil {
		t.Fatal("replacement marker removed", e)
	}
	if e = s.finishMissingRetirement(retiredName, func() error { return nil }); !errors.Is(e, domain.ErrSourceChanged) {
		t.Fatal("missing branch accepted replacement", e)
	}
	if _, e = os.Stat(marker); e != nil {
		t.Fatal("replacement marker removed by missing branch", e)
	}
}

func TestRetirementCandidatesIgnoreBudgetsAndStopOnListingFailures(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for name, content := range map[string]string{retiredName: "closed\n", retiredName + ".closed": "", "access.20261107T130000.000000000.log": "unmarked\n", "access.log": "active\n"} {
		if e = os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s.MaxBytes, s.MaxFiles = 1, 1
	segments, e := s.RetirementCandidates(t.Context())
	if e != nil || len(segments) != 1 || segments[0].Path != retiredName || !segments[0].Closed {
		t.Fatal("closed segments over both budgets", segments, e)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = s.RetirementCandidates(cancelled); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled listing", e)
	}

	opened := false
	s.MaxFiles = -1
	if _, e = s.retirementCandidates(t.Context(), func() (directory, error) { opened = true; return s.root.Open(".") }); !errors.Is(e, domain.ErrInvalid) || opened {
		t.Fatal("negative entry budget not refused before listing", e, opened)
	}
	s.MaxFiles = 1

	outside := filepath.Join(t.TempDir(), "outside")
	if e = os.WriteFile(outside, []byte("private\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(dir, "access.log")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(outside, filepath.Join(dir, "access.log")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RetirementCandidates(t.Context()); !errors.Is(e, domain.ErrInvalid) {
		t.Fatal("symlinked log not refused as invalid", e)
	}
}

// pagedDirectory serves fixed entries as the volume's directory reader,
// records the n each ReadDir call asks for, and fails a read with n <= 0.
type pagedDirectory struct {
	entries []os.DirEntry
	reads   []int
}

func (d *pagedDirectory) ReadDir(n int) ([]os.DirEntry, error) {
	d.reads = append(d.reads, n)
	if n <= 0 {
		return nil, errors.New("unbounded directory read")
	}
	out := d.entries[:min(n, len(d.entries))]
	d.entries = d.entries[len(out):]
	if len(out) == 0 {
		return nil, io.EOF
	}
	return out, nil
}
func (d *pagedDirectory) Close() error { return nil }

func TestRetirementCandidatesReadVolumeInBoundedPages(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	var closed []string
	for i := range 18 {
		name := fmt.Sprintf("access.20261107T120000.%09d.log", i)
		closed = append(closed, name)
		for _, file := range []string{name, name + ".closed"} {
			if e = os.WriteFile(filepath.Join(dir, file), nil, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	s.MaxFiles = 8
	listed, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	// The directory reader serves the last two segments and their markers
	// after every other entry, beyond the first page.
	last := closed[len(closed)-2:]
	var served, after []os.DirEntry
	for _, entry := range listed {
		if slices.Contains(last, strings.TrimSuffix(entry.Name(), ".closed")) {
			after = append(after, entry)
		} else {
			served = append(served, entry)
		}
	}
	if len(served) <= s.MaxFiles+1 {
		t.Fatal("entries before the last segments fit in one page", len(served))
	}
	d := &pagedDirectory{entries: append(served, after...)}
	segments, e := s.retirementCandidates(t.Context(), func() (directory, error) { return d, nil })
	if e != nil {
		t.Fatal("listing failed", e)
	}
	if len(d.reads) == 0 || len(d.entries) != 0 {
		t.Fatal("volume not listed in full through the directory reader", d.reads, len(d.entries))
	}
	for _, n := range d.reads {
		if n <= 0 || n > s.MaxFiles+1 {
			t.Fatal("directory read outside 1..MaxFiles+1", d.reads)
		}
	}
	var paths []string
	for _, v := range segments {
		paths = append(paths, v.Path)
	}
	if !slices.Equal(paths, closed) {
		t.Fatal("listed segments differ from the closed segments", paths)
	}
}
