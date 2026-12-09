package logfile_test

import (
	"context"
	"errors"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/modules/observability/infrastructure/logfile"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlledNamesSymlinksPartialAndClosedTail(t *testing.T) {
	dir := t.TempDir()
	s, e := logfile.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	if _, e = s.Read(ctx, domain.Segment{Path: "../outside"}, domain.Cursor{}); !errors.Is(e, domain.ErrInvalid) {
		t.Fatal(e)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("private"), 0600)
	os.Symlink(outside, filepath.Join(dir, "access.log"))
	if _, e = s.Discover(ctx); e == nil {
		t.Fatal("symlink admitted")
	}
	os.Remove(filepath.Join(dir, "access.log"))
	name := "access.20261107T000000.000000001.log"
	os.WriteFile(filepath.Join(dir, name), []byte("bad\npartial"), 0600)
	segs, e := s.Discover(ctx)
	if e != nil || len(segs) != 1 {
		t.Fatal(segs, e)
	}
	r, e := s.Read(ctx, segs[0], domain.Cursor{})
	if e != nil || r.End != 4 || r.Invalid != 1 {
		t.Fatal(r, e)
	}
	os.WriteFile(filepath.Join(dir, name+".closed"), nil, 0600)
	segs, e = s.Discover(ctx)
	if e != nil {
		t.Fatal(e)
	}
	r, e = s.Read(ctx, segs[0], domain.Cursor{Offset: 4, Fingerprint: segs[0].Fingerprint})
	if e != nil || r.End != 11 || r.Invalid != 1 {
		t.Fatal(r, e)
	}
	s.MaxFiles = 1
	if _, e = s.Discover(ctx); !errors.Is(e, domain.ErrCapacity) {
		t.Fatal("file budget ignored", e)
	}
}

func TestRetirementNeverDeletesActiveOrChangedSource(t *testing.T) {
	dir := t.TempDir()
	source, e := logfile.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer source.Close()
	name := "access.20261107T120000.000000000.log"
	if e = os.WriteFile(filepath.Join(dir, name), []byte("first\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, name+".closed"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	segments, e := source.Discover(t.Context())
	if e != nil || len(segments) != 1 {
		t.Fatal(e)
	}
	seg := segments[0]
	bad := seg
	bad.Path = "access.log"
	if source.RemoveRetired(bad) == nil {
		t.Fatal("active removal allowed")
	}
	bad = seg
	bad.Size++
	if source.RemoveRetired(bad) == nil {
		t.Fatal("changed size accepted")
	}
	if e = source.RemoveRetired(seg); e != nil {
		t.Fatal(e)
	}
	if e = source.RemoveRetired(seg); e != nil {
		t.Fatal("crash retry", e)
	}
	if _, e = os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
		t.Fatal("closed source not removed")
	}
}

func TestDiscoverRefusesVolumeJustOverEitherBudget(t *testing.T) {
	dir := t.TempDir()
	closed := "access.20261107T120000.000000000.log"
	for name, content := range map[string]string{"access.log": "active\n", closed: "closed\n", closed + ".closed": ""} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := logfile.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	bytes, entries := int64(len("active\n")+len("closed\n")), 3
	for _, budget := range []struct {
		maxBytes int64
		maxFiles int
		over     bool
	}{{bytes, entries, false}, {bytes - 1, entries, true}, {bytes, entries - 1, true}} {
		s.MaxBytes, s.MaxFiles = budget.maxBytes, budget.maxFiles
		segments, e := s.Discover(t.Context())
		if budget.over && (!errors.Is(e, domain.ErrCapacity) || segments != nil) || !budget.over && (e != nil || len(segments) != 2) {
			t.Fatal("budget", budget, segments, e)
		}
	}
}

func TestListKeepsEverySegmentOverByteBudgetButNotOverEntryBudget(t *testing.T) {
	dir := t.TempDir()
	closed := "access.20261107T120000.000000000.log"
	for name, content := range map[string]string{"access.log": "active\n", closed: "closed\n", closed + ".closed": ""} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := logfile.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	bytes, entries := int64(len("active\n")+len("closed\n")), 3
	for _, budget := range []struct {
		maxBytes  int64
		maxFiles  int
		overBytes bool
	}{{bytes, entries, false}, {bytes - 1, entries, true}, {1, entries, true}} {
		s.MaxBytes, s.MaxFiles = budget.maxBytes, budget.maxFiles
		segments, overBytes, e := s.List(t.Context())
		if e != nil || overBytes != budget.overBytes || len(segments) != 2 || segments[0].Path != "access.20261107T120000.000000000.log" || !segments[0].Closed || segments[1].Path != "access.log" || segments[1].Closed {
			t.Fatal("byte budget", budget, segments, overBytes, e)
		}
	}
	s.MaxBytes, s.MaxFiles = bytes-1, entries-1
	if segments, overBytes, e := s.List(t.Context()); !errors.Is(e, domain.ErrCapacity) || segments != nil || overBytes {
		t.Fatal("entry budget", segments, overBytes, e)
	}
}

// closedSegment writes content as a closed segment in a new log volume and
// returns the opened source and its one discovered segment.
func closedSegment(t *testing.T, content string) (*logfile.Source, domain.Segment) {
	t.Helper()
	dir := t.TempDir()
	name := "access.20261107T000000.000000001.log"
	if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, name+".closed"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := logfile.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	segs, e := s.Discover(t.Context())
	if e != nil || len(segs) != 1 || !segs[0].Closed {
		t.Fatal(segs, e)
	}
	return s, segs[0]
}

// siteLine is an accepted line.
const siteLine = `{"schema_version":1,"site_id":"11111111-1111-4111-8111-111111111111","request_id":"0123456789abcdef0123456789abcdef","time":"2026-11-07T00:00:00Z","route":"0","method":"GET","status":200,"bytes_sent":20,"request_time":"0.012"}` + "\n"

// unattributedLine returns a line of the compiled edge log format with the
// given site_id and time.
func unattributedLine(site, at string) string {
	return `{"schema_version":1,"site_id":"` + site + `","request_id":"0123456789abcdef0123456789abcdef","time":"` + at + `","method":"GET","path_pattern":"/","route":"default","config_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","target_id":"","upstream_outcome":"none","rate_req":"","rate_conn":"","status":200,"bytes_sent":0,"request_time":"0.000"}` + "\n"
}

func TestReadConsumesUnattributedLinesWithoutEventsOrRejections(t *testing.T) {
	s, seg := closedSegment(t, siteLine+unattributedLine("", "2026-11-07T00:00:01Z")+unattributedLine("management", "2026-11-07T00:00:02Z"))
	r, e := s.Read(t.Context(), seg, domain.Cursor{})
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Events) != 1 || r.Events[0].SiteID != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("events = %+v, want only the site line's event", r.Events)
	}
	if r.Invalid != 0 || r.Schema != 0 || r.Oversize != 0 {
		t.Errorf("invalid=%d schema=%d oversize=%d, want all 0", r.Invalid, r.Schema, r.Oversize)
	}
	if r.End != seg.Size {
		t.Errorf("end = %d, want the segment size %d", r.End, seg.Size)
	}
}

func TestReadReportsNewestUnattributedTime(t *testing.T) {
	s, seg := closedSegment(t, unattributedLine("management", "2026-11-07T00:00:02Z")+unattributedLine("", "2026-11-07T01:00:01+01:00")+strings.Replace(siteLine, "00:00:00Z", "00:00:09Z", 1))
	r, e := s.Read(t.Context(), seg, domain.Cursor{})
	if e != nil {
		t.Fatal(e)
	}
	if want := time.Date(2026, 11, 7, 0, 0, 2, 0, time.UTC); !r.NewestUnattributed.Equal(want) {
		t.Errorf("newest unattributed time = %v, want %v", r.NewestUnattributed, want)
	}
	s, seg = closedSegment(t, siteLine)
	if r, e = s.Read(t.Context(), seg, domain.Cursor{}); e != nil || !r.NewestUnattributed.IsZero() {
		t.Errorf("newest unattributed time = %v (%v), want zero for a read of site lines only", r.NewestUnattributed, e)
	}
}
