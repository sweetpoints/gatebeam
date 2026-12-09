//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"errors"
	"gatebeam/internal/modules/deployment/application/upgrade"
	deploymentdomain "gatebeam/internal/modules/deployment/domain"
	"gatebeam/internal/modules/deployment/infrastructure/operations"
	"gatebeam/internal/modules/observability"
	"gatebeam/internal/modules/observability/application/ingest"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/modules/observability/infrastructure/logfile"
	"gatebeam/internal/modules/observability/infrastructure/parquet"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/lifecycle"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/testkit"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBudgetPeerNode is the node of the second volume in tests of two nodes.
const logBudgetPeerNode = "33333333-3333-4333-8333-333333333333"

// worker returns a log worker in node mode for the volume. While v sets a
// budget, each pass opens the volume with v's budgets and the spool with
// spoolMaxFiles as its entry budget when that is positive.
func (v *retirementVolume) worker() *logWorker {
	v.t.Helper()
	w := newLogWorker(bootstrap.Config{RuntimeProtocol: 1, NodeID: v.node, NodeEpoch: 1, LogDirectory: v.logs, LogSpoolDirectory: v.spool}, v.p)
	open := w.open
	w.open = func() (*ingest.Ingestor, *logfile.Source, error) {
		if v.maxFiles == 0 && v.maxBytes == 0 && v.spoolMaxFiles == 0 {
			return open()
		}
		source, e := v.open()
		if e != nil {
			return nil, nil, e
		}
		writer, e := parquet.NewNode(v.spool, v.node)
		if e != nil {
			source.Close()
			return nil, nil, e
		}
		if v.spoolMaxFiles > 0 {
			writer.MaxFiles = v.spoolMaxFiles
		}
		return ingest.New(postgres.NewRunner(v.p), v.store(), source, writer), source, nil
	}
	return w
}

// newLogBudgetPeer returns a volume of node on the database of v.
func newLogBudgetPeer(v *retirementVolume, node string) *retirementVolume {
	v.t.Helper()
	peer := &retirementVolume{t: v.t, p: v.p, logs: v.t.TempDir(), spool: v.t.TempDir(), node: node}
	if e := logfile.InitializeNodeVolume(peer.logs, node); e != nil {
		v.t.Fatal(e)
	}
	return peer
}

// appendRecord appends one record to the log file name.
func (v *retirementVolume) appendRecord(name string) {
	v.t.Helper()
	v.appendContent(name, retirementRecord)
}

// appendContent appends content to the log file name.
func (v *retirementVolume) appendContent(name, content string) {
	v.t.Helper()
	f, e := os.OpenFile(filepath.Join(v.logs, name), os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		v.t.Fatal(e)
	}
	_, e = f.WriteString(content)
	if e = errors.Join(e, f.Close()); e != nil {
		v.t.Fatal(e)
	}
}

// sizes returns the size of each entry of the volume directory.
func (v *retirementVolume) sizes() map[string]int64 {
	v.t.Helper()
	listed, e := os.ReadDir(v.logs)
	if e != nil {
		v.t.Fatal(e)
	}
	out := map[string]int64{}
	for _, entry := range listed {
		info, e := entry.Info()
		if e != nil {
			v.t.Fatal(e)
		}
		out[entry.Name()] = info.Size()
	}
	return out
}

// requireKept fails the test unless every entry of before, other than the
// names retired, is still in the volume and no smaller.
func (v *retirementVolume) requireKept(before map[string]int64, retired ...string) {
	v.t.Helper()
	after := v.sizes()
	for name, size := range before {
		if slices.Contains(retired, name) {
			continue
		}
		if now, ok := after[name]; !ok || now < size {
			v.t.Fatal("volume entry removed or shortened", name, size, now, ok)
		}
	}
}

// nodeBatches counts the batches of the volume's node.
func (v *retirementVolume) nodeBatches() int {
	v.t.Helper()
	return v.count(`SELECT count(*) FROM observability_batches WHERE node_id=$1`, v.nodeID())
}

// committedOffset returns the committed offset of the unretired segment name
// of the volume's node.
func (v *retirementVolume) committedOffset(name string) int64 {
	v.t.Helper()
	var offset int64
	if e := v.p.QueryRow(v.t.Context(), `SELECT source_offset FROM observability_segments WHERE source_name=$1 AND node_id=$2 AND NOT retired`, name, v.nodeID()).Scan(&offset); e != nil {
		v.t.Fatal(name, e)
	}
	return offset
}

// requests sums the requests of every statistics row.
func (v *retirementVolume) requests() int {
	v.t.Helper()
	return v.count(`SELECT coalesce(sum(requests),0) FROM observability_stats`)
}

// unreadBytes sums, over the access*.log files of the volume, the bytes past
// each file's committed offset, or all of a file's bytes when it has none.
func (v *retirementVolume) unreadBytes() int64 {
	v.t.Helper()
	var total int64
	for name, size := range v.sizes() {
		if matched, _ := filepath.Match("access*.log", name); !matched {
			continue
		}
		var offset int64
		if e := v.p.QueryRow(v.t.Context(), `SELECT coalesce(max(source_offset),0) FROM observability_segments WHERE source_name=$1 AND node_id=$2 AND NOT retired`, name, v.nodeID()).Scan(&offset); e != nil {
			v.t.Fatal(name, e)
		}
		total += size - offset
	}
	return total
}

func TestOverByteBudgetLogWorkerReadsEverySegmentAndRemovesNone(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	first, second := segmentName(0), segmentName(1)
	v.write(first, strings.Repeat(retirementRecord, 2), true)
	v.write(second, strings.Repeat(retirementRecord, 3), true)
	v.write("access.log", retirementRecord, false)
	v.extendPastByteBudget("access.log")
	before := v.sizes()
	r := newLogBudgetReadiness(t, v.p)
	w := v.worker()
	now := time.Now()
	drained := false
	for range 3 {
		unread := v.unreadBytes()
		w.pass(r.ctx, now)
		now = now.Add(time.Second)
		r.requireReady(true, "over the byte budget")
		drained = drained || v.unreadBytes() < unread
	}
	if !drained {
		t.Fatal("no pass over the byte budget read unread data")
	}
	if e := v.retire(); e != nil {
		t.Fatal("retirement pass failed", e)
	}

	for _, name := range []string{first, second} {
		if got := v.committedOffset(name); got != before[name] {
			t.Fatal("closed segment not read in full", name, got, before[name])
		}
	}
	if got := v.committedOffset("access.log"); got < int64(len(retirementRecord)) {
		t.Fatal("active log not read", got)
	}
	if got := v.requests(); got != 6 {
		t.Fatal("requests in statistics", got)
	}
	v.requireKept(before)
	if got := v.count(`SELECT count(*) FROM observability_segments WHERE retired OR retirement_size IS NOT NULL`); got != 0 {
		t.Fatal("unarchived segments retired", got)
	}
	if v.rotations() == 0 {
		t.Fatal("no rotation job over the byte budget")
	}
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
		t.Fatal("capacity alert over the byte budget", got)
	}
	if got := v.capacityFailures(); got != 1 {
		t.Fatal("capacity LogIngestFailed events", got)
	}
}

func TestVolumeOverByteBudgetGetsBackUnderItThroughReadingAndRetirement(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	maxBytes, _ := defaultLogBudgets(t)
	segment := segmentName(0)
	v.write(segment, strings.Repeat(retirementRecord, 4), true)
	v.write("access.log", retirementRecord, false)
	if e := os.Truncate(filepath.Join(v.logs, "access.log"), maxBytes-int64(len(retirementRecord))); e != nil {
		t.Fatal(e)
	}
	if !v.overBudget() {
		t.Fatal("volume is within its budgets")
	}
	before := v.sizes()
	r := newLogBudgetReadiness(t, v.p)
	w := v.worker()
	now := time.Now()
	for round := 0; v.overBudget(); round++ {
		if round == 10 {
			t.Fatal("volume still over its byte budget")
		}
		if _, e := observability.CaptureLogCutoff(t.Context(), v.logs, v.node); !errors.Is(e, domain.ErrCapacity) {
			t.Fatal("log cutoff over the byte budget returned no capacity error", e)
		}
		w.pass(r.ctx, now)
		now = now.Add(time.Second)
		r.requireReady(true, "over the byte budget")
		if got := v.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
			t.Fatal("capacity alert over the byte budget", got)
		}
		v.archiveBatches()
		if e := v.retire(); e != nil {
			t.Fatal("retirement pass failed", e)
		}
	}
	if !v.retiredAndRemoved(segment) {
		t.Fatal("segment not retired")
	}
	cutoff, e := observability.CaptureLogCutoff(t.Context(), v.logs, v.node)
	if e != nil || len(cutoff) != 1 || cutoff[0].Path != "access.log" {
		t.Fatal("log cutoff back under the byte budget", cutoff, e)
	}

	w.pass(r.ctx, now)
	r.requireReady(true, "back under the byte budget")
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing", "resolved"}) {
		t.Fatal("capacity alert back under the byte budget", got)
	}
	if got := v.requests(); got != 5 {
		t.Fatal("requests in statistics", got)
	}
	v.requireKept(before, segment, segment+".closed")
}

func TestCapacityAlertFiresAndResolvesPerNode(t *testing.T) {
	// Passes are 25 s apart, so of six passes the first and the fourth write
	// the diagnostic.
	const step = 25 * time.Second
	t.Run("log bytes", func(t *testing.T) {
		a := newRetirementVolume(t, retirementNode)
		b := newLogBudgetPeer(a, logBudgetPeerNode)
		for i := range 2 {
			a.write(segmentName(i), strings.Repeat(retirementRecord, 5), true)
		}
		a.write("access.log", retirementRecord, false)
		b.write("access.log", retirementRecord, false)
		a.maxBytes = int64(10 * len(retirementRecord))
		ra, rb := newLogBudgetReadiness(t, a.p), newLogBudgetReadiness(t, b.p)
		wa, wb := a.worker(), b.worker()
		now := time.Now()
		pass := func() {
			t.Helper()
			batchesA, batchesB := a.nodeBatches(), b.nodeBatches()
			b.appendRecord("access.log")
			wa.pass(ra.ctx, now)
			wb.pass(rb.ctx, now)
			now = now.Add(step)
			if a.nodeBatches() <= batchesA || b.nodeBatches() <= batchesB {
				t.Fatal("pass committed no batch", a.nodeBatches(), batchesA, b.nodeBatches(), batchesB)
			}
		}

		for range 6 {
			a.appendRecord("access.log")
			pass()
			if !a.overBudget() {
				t.Fatal("volume within its budgets")
			}
			ra.requireReady(true, "over the byte budget, more to read")
			if got := a.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
				t.Fatal("capacity alert of A over the byte budget", got)
			}
		}
		if got := a.capacityFailures(); got != 2 {
			t.Fatal("capacity LogIngestFailed events of A", got)
		}

		for round := 0; a.overBudget(); round++ {
			if round == 10 {
				t.Fatal("volume still over its byte budget")
			}
			a.archiveBatches()
			if e := a.retire(); e != nil {
				t.Fatal("retirement pass failed", e)
			}
			if got := a.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
				t.Fatal("capacity alert of A before a pass under the byte budget", got)
			}
		}
		a.appendRecord("access.log")
		pass()
		ra.requireReady(true, "back under the byte budget")
		for range 2 {
			a.appendRecord("access.log")
			pass()
		}
		if got := a.capacityAlert(); !slices.Equal(got, []string{"firing", "resolved"}) {
			t.Fatal("capacity alert of A back under the byte budget", got)
		}
		if got := b.capacityAlert(); len(got) != 0 {
			t.Fatal("capacity alert of B", got)
		}
	})
	t.Run("spool", func(t *testing.T) {
		a := newRetirementVolume(t, retirementNode)
		b := newLogBudgetPeer(a, logBudgetPeerNode)
		a.write("access.log", retirementRecord, false)
		b.write("access.log", retirementRecord, false)
		// A spool entry budget of one entry has no room for any batch.
		a.spoolMaxFiles = 1
		ra, rb := newLogBudgetReadiness(t, a.p), newLogBudgetReadiness(t, b.p)
		wa, wb := a.worker(), b.worker()
		now := time.Now()
		for range 6 {
			a.appendRecord("access.log")
			b.appendRecord("access.log")
			batchesB := b.nodeBatches()
			wa.pass(ra.ctx, now)
			wb.pass(rb.ctx, now)
			now = now.Add(step)
			if b.nodeBatches() <= batchesB {
				t.Fatal("no batch of B committed")
			}
			ra.requireReady(false, "with a full spool")
			if got := a.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
				t.Fatal("capacity alert of A with a full spool", got)
			}
		}
		if got := a.nodeBatches(); got != 0 {
			t.Fatal("batches of A committed with a full spool", got)
		}
		if got := a.capacityFailures(); got != 2 {
			t.Fatal("capacity LogIngestFailed events of A", got)
		}
		// Passes in turn over the rotated segment and an empty active log, which
		// yields no batch.
		a.rotate(segmentName(0))
		a.write("access.log", "", false)
		for range 2 {
			wa.pass(ra.ctx, now)
			now = now.Add(step)
			ra.requireReady(false, "with a full spool")
		}

		a.spoolMaxFiles = 0
		for pass := 0; a.nodeBatches() == 0; pass++ {
			if pass == 2 {
				t.Fatal("no batch of A committed with room in the spool")
			}
			wa.pass(ra.ctx, now)
			wb.pass(rb.ctx, now)
			now = now.Add(step)
		}
		ra.requireReady(true, "spool back under its budget")
		if got := a.capacityAlert(); !slices.Equal(got, []string{"firing", "resolved"}) {
			t.Fatal("capacity alert of A with room in the spool", got)
		}
		if got := b.capacityAlert(); len(got) != 0 {
			t.Fatal("capacity alert of B", got)
		}
	})
}

func TestOverEntryBudgetLogWorkerResumesOnceRetirementRuns(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	for i := range 3 {
		v.writeArchived(segmentName(i))
	}
	v.write("access.log", retirementRecord, false)
	v.maxFiles = v.entries() - 1
	r := newLogBudgetReadiness(t, v.p)
	w := v.worker()
	batches, before := v.nodeBatches(), v.requests()
	now := time.Now()
	for range 3 {
		w.pass(r.ctx, now)
		now = now.Add(25 * time.Second)
		r.requireReady(false, "over the entry budget")
	}
	if v.nodeBatches() != batches || v.rotations() != 0 {
		t.Fatal("log worker read or scheduled rotation over the entry budget", v.nodeBatches(), v.rotations())
	}
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
		t.Fatal("capacity alert over the entry budget", got)
	}
	if got := v.capacityFailures(); got != 1 {
		t.Fatal("capacity LogIngestFailed events", got)
	}

	if e := v.retire(); e != nil {
		t.Fatal("retirement pass failed", e)
	}
	if v.entries() > v.maxFiles {
		t.Fatal("volume still over its entry budget", v.entries())
	}
	w.pass(r.ctx, now)
	r.requireReady(true, "back under the entry budget")
	if got := v.requests(); got != before+1 {
		t.Fatal("record of the active log not in statistics", got, before)
	}
	if v.rotations() != 1 {
		t.Fatal("no rotation job back under the entry budget")
	}
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing", "resolved"}) {
		t.Fatal("capacity alert back under the entry budget", got)
	}

	// The cutoff that Discover takes with these budgets, as CaptureLogCutoff
	// does with the default ones, verifies once its records are read and
	// archived.
	source, e := v.open()
	if e != nil {
		t.Fatal(e)
	}
	cutoff, e := source.Discover(t.Context())
	source.Close()
	if e != nil {
		t.Fatal("cutoff back under the entry budget", e)
	}
	verify := func() bool {
		t.Helper()
		ready, e := observability.VerifyLogCutoff(t.Context(), v.p, v.node, cutoff, true)
		if e != nil {
			t.Fatal(e)
		}
		return ready
	}
	if verify() {
		t.Fatal("cutoff verified before its batches were archived")
	}
	v.archiveBatches()
	if !verify() {
		t.Fatal("cutoff not verified once read and archived")
	}
}

// logBudgetExampleNode returns node a of the example inventory.
func logBudgetExampleNode(t *testing.T) deploymentdomain.NodeDeployment {
	t.Helper()
	raw, e := os.ReadFile("../../deploy/nodes/a.example.json")
	if e != nil {
		t.Fatal(e)
	}
	raw = []byte(strings.ReplaceAll(strings.ReplaceAll(string(raw), "projects/REPLACE/", "projects/owned/"), "REPLACE_64_HEX", strings.Repeat("a", 64)))
	var n deploymentdomain.NodeDeployment
	if e = json.Unmarshal(raw, &n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestDrainCutoffIsRefusedOverEitherLogVolumeBudget(t *testing.T) {
	_, maxFiles := defaultLogBudgets(t)
	n := logBudgetExampleNode(t)
	node := n.Node.ID
	for _, budget := range []string{"bytes", "entries"} {
		t.Run(budget, func(t *testing.T) {
			// Unix socket paths have a short length limit.
			storage, e := os.MkdirTemp("/tmp", "gb-logs-")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { os.RemoveAll(storage) })
			logs := filepath.Join(storage, "edge-logs")
			if e = os.Mkdir(logs, 0700); e != nil {
				t.Fatal(e)
			}
			if e = logfile.InitializeNodeVolume(logs, node); e != nil {
				t.Fatal(e)
			}
			v := &retirementVolume{t: t, p: testkit.Postgres(t), logs: logs, spool: t.TempDir(), node: node}
			if budget == "bytes" {
				v.write("access.log", retirementRecord, false)
				v.extendPastByteBudget("access.log")
			} else {
				for i := 1; i <= maxFiles/2+1; i++ {
					v.write(segmentName(i), retirementRecord, true)
				}
			}
			if _, e = observability.CaptureLogCutoff(t.Context(), logs, node); !errors.Is(e, domain.ErrCapacity) {
				t.Fatal("log cutoff returned no capacity error", e)
			}

			state := lifecycle.New(time.Now)
			state.SetReady(lifecycle.LocalCleanup, true)
			handler := controlHandler(bootstrap.Config{Mode: "worker", RuntimeProtocol: 1, NodeID: node, LogDirectory: logs}, state)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("POST", "/logs/cutoff", strings.NewReader("{}")))
			if response.Code != 503 || strings.TrimSpace(response.Body.String()) != "cutoff unavailable" {
				t.Fatal("cutoff answer", response.Code, response.Body.String())
			}

			control := filepath.Join(storage, "background-jobs-control")
			if e = os.Mkdir(control, 0700); e != nil {
				t.Fatal(e)
			}
			socket := filepath.Join(control, "control.sock")
			listener, e := net.Listen("unix", socket)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Chmod(socket, 0600); e != nil {
				t.Fatal(e)
			}
			var mu sync.Mutex
			paths := []string{}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				handler.ServeHTTP(w, r)
			})}
			go server.Serve(listener)
			defer server.Close()
			host := operations.LocalHost{Configuration: operations.HostConfiguration{Node: n, StorageRoot: storage}}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if e = host.Execute(ctx, upgrade.Step{ID: "44444444-4444-4444-8444-444444444444-001", Kind: "log-flush", Node: n.Node, Targets: []deploymentdomain.NodeDeployment{n}}); e == nil {
				t.Fatal("log flush step succeeded")
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(paths, []string{"/logs/cutoff"}) {
				t.Fatal("log flush step requests", paths)
			}
		})
	}
}

func TestLogWorkerPassesSkipFullyReadSegments(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	for i := range 3 {
		v.write(segmentName(i), retirementRecord, true)
		v.ingest(segmentName(i))
	}
	v.write("access.log", retirementRecord, false)
	v.ingest("access.log")
	unread := segmentName(3)
	v.write(unread, strings.Repeat(retirementRecord, 2*domain.MaxRows+1), true)
	r := newLogBudgetReadiness(t, v.p)
	w := v.worker()
	now := time.Now()
	for tick := 1; tick <= 3; tick++ {
		batches := v.nodeBatches()
		w.pass(r.ctx, now)
		now = now.Add(time.Second)
		if got := v.nodeBatches(); got != batches+1 {
			t.Fatal("pass committed no batch", tick, got, batches)
		}
		if got := v.count(`SELECT count(*) FROM observability_batches b JOIN observability_segments s ON s.id=b.segment_id WHERE s.source_name=$1`, unread); got != tick {
			t.Fatal("batches of the segment with data to read", tick, got)
		}
	}
	if got, want := v.committedOffset(unread), int64(len(retirementRecord)*(2*domain.MaxRows+1)); got != want {
		t.Fatal("segment not read in full", got, want)
	}
}
