//go:build integration

package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"gatebeam/internal/modules/observability/application/archive"
	query "gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	repo "gatebeam/internal/modules/observability/infrastructure/postgres"
	"gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// logBudgetCleanupStatements returns the SQL blocks of the manual cleanup
// in the observability README's section on deployments without archive
// credentials, in their order there.
func logBudgetCleanupStatements(t *testing.T) []string {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "deploy", "observability", "README.md"))
	if e != nil {
		t.Fatal(e)
	}
	_, section, found := strings.Cut(string(raw), "\n## Deployments without archive credentials\n")
	if !found {
		t.Fatal("README has no section on deployments without archive credentials")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	statements := []string{}
	for {
		var block string
		if _, block, found = strings.Cut(section, "```sql\n"); !found {
			return statements
		}
		block, section, _ = strings.Cut(block, "```")
		lines := strings.Split(block, "\n")
		for i := range lines {
			lines[i] = strings.TrimPrefix(lines[i], "   ")
		}
		statements = append(statements, strings.Join(lines, "\n"))
	}
}

// logBudgetRunStatement runs the statements of one SQL block, with each
// :'name' psql variable replaced by the quoted literal of its value, as psql
// -v name=value does, in one transaction, as psql -1 does. It returns the
// first column of every row they return.
func logBudgetRunStatement(t *testing.T, v *retirementVolume, statement string, vars map[string]string) []string {
	t.Helper()
	for name, value := range vars {
		statement = strings.ReplaceAll(statement, ":'"+name+"'", "'"+strings.ReplaceAll(value, "'", "''")+"'")
	}
	if strings.Contains(statement, ":'") {
		t.Fatal("statement has an unbound variable", statement)
	}
	conn, e := v.p.Acquire(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Release()
	results, e := conn.Conn().PgConn().Exec(t.Context(), statement).ReadAll()
	if e != nil {
		t.Fatal(e)
	}
	out := []string{}
	for _, result := range results {
		for _, row := range result.Rows {
			out = append(out, string(row[0]))
		}
	}
	return out
}

// logBudgetNodeStamp returns the node and volume IDs of the volume's node
// stamp.
func logBudgetNodeStamp(t *testing.T, v *retirementVolume) (node, volume string) {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(v.logs, ".gatebeam-node.json"))
	if e != nil {
		t.Fatal(e)
	}
	var stamp struct{ NodeID, VolumeID string }
	if e = json.Unmarshal(raw, &stamp); e != nil {
		t.Fatal(e)
	}
	return stamp.NodeID, stamp.VolumeID
}

// rotate renames the active log to the segment name and creates its .closed
// marker, as rotation does.
func (v *retirementVolume) rotate(name string) {
	v.t.Helper()
	if e := os.Rename(filepath.Join(v.logs, "access.log"), filepath.Join(v.logs, name)); e != nil {
		v.t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(v.logs, name+".closed"), nil, 0600); e != nil {
		v.t.Fatal(e)
	}
}

// spoolEntries counts the files and directories under the spool directory.
func (v *retirementVolume) spoolEntries() int {
	v.t.Helper()
	n := -1
	if e := filepath.WalkDir(v.spool, func(string, fs.DirEntry, error) error { n++; return nil }); e != nil {
		v.t.Fatal(e)
	}
	return n
}

// closedSegments lists the closed segments of the volume as the README's
// cleanup lists them: name, device and inode, size, and the SHA-256 of the
// first line, or of the first 256 bytes when that line is longer.
func (v *retirementVolume) closedSegments() string {
	v.t.Helper()
	listed, e := os.ReadDir(v.logs)
	if e != nil {
		v.t.Fatal(e)
	}
	type file struct {
		Name        string `json:"name"`
		DevIno      string `json:"dev_ino"`
		Size        int64  `json:"size"`
		Fingerprint string `json:"fingerprint"`
	}
	files := []file{}
	for _, entry := range listed {
		if matched, _ := filepath.Match("access.*.log", entry.Name()); !matched || !v.present(entry.Name()+".closed") {
			continue
		}
		f, e := os.Open(filepath.Join(v.logs, entry.Name()))
		if e != nil {
			v.t.Fatal(e)
		}
		info, e := f.Stat()
		if e != nil {
			v.t.Fatal(e)
		}
		head := make([]byte, 256)
		n, e := f.ReadAt(head, 0)
		f.Close()
		if e != nil && e != io.EOF {
			v.t.Fatal(e)
		}
		head = head[:n]
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			head = head[:i+1]
		}
		st := info.Sys().(*syscall.Stat_t)
		files = append(files, file{entry.Name(), fmt.Sprintf("%d:%d", st.Dev, st.Ino), info.Size(), fmt.Sprintf("%x", sha256.Sum256(head))})
	}
	raw, e := json.Marshal(files)
	if e != nil {
		v.t.Fatal(e)
	}
	return string(raw)
}

type logBudgetQuerySecurity struct{}

func (logBudgetQuerySecurity) RequireWithin(transaction.Scope, query.ActorRef, []string) error {
	return nil
}

type logBudgetQueryNodes []query.LocalNode

func (n logBudgetQueryNodes) TargetsWithin(transaction.Scope) ([]query.LocalNode, error) {
	return n, nil
}

// logBudgetSpoolEngine runs a local history query by reading each of its
// objects from the spool and adding its key to read. It returns
// domain.ErrInvalid for an object that is missing or differs from its
// committed size and checksum.
type logBudgetSpoolEngine struct {
	spool string
	read  *[]string
}

func (s logBudgetSpoolEngine) Execute(_ context.Context, _ query.Filter, objects []domain.Object) ([]domain.QueryRow, error) {
	for _, o := range objects {
		content, e := os.ReadFile(filepath.Join(s.spool, filepath.FromSlash(o.Key)))
		if e != nil || int64(len(content)) != o.Bytes || fmt.Sprintf("%x", sha256.Sum256(content)) != o.Checksum {
			return nil, domain.ErrInvalid
		}
		*s.read = append(*s.read, o.Key)
	}
	return nil, nil
}

// submitLocalQuery submits a local history query on the volume's node, over
// a window that holds the time of retirementRecord, and returns its ID.
func (v *retirementVolume) submitLocalQuery() string {
	v.t.Helper()
	service := query.New(postgres.NewRunner(v.p), logBudgetQuerySecurity{}, repo.New())
	service.SetNodes(logBudgetQueryNodes{{NodeID: v.node, Epoch: 1}})
	at := time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)
	job, e := service.Submit(v.t.Context(), query.ActorRef{UserID: "owned"}, query.Filter{Source: "local", SiteIDs: []string{"11111111-1111-4111-8111-111111111111"}, From: at.Add(-time.Hour), To: at.Add(time.Hour)})
	if e != nil {
		v.t.Fatal("local history query", e)
	}
	return job.ID
}

// runLocalQuery runs one step of the node's local history query
// coordinator, with an engine that reads each object of the claimed query
// part from the spool. It returns the keys read and the state of the query id
// after the step.
func (v *retirementVolume) runLocalQuery(id string) ([]string, string) {
	v.t.Helper()
	read := []string{}
	coordinator := query.NewCoordinator(query.New(postgres.NewRunner(v.p), logBudgetQuerySecurity{}, repo.NewNodeScope(v.node, 1)), logBudgetSpoolEngine{v.spool, &read})
	if e := coordinator.Step(v.t.Context()); e != nil {
		v.t.Fatal("local history query step", e)
	}
	state := v.firstColumn(`SELECT state FROM observability_queries WHERE id=$1`, id)
	if len(state) != 1 {
		v.t.Fatal("local history query", id, state)
	}
	return read, state[0]
}

func TestLogVolumeCleanupWithoutArchiveCredentialsLetsCollectionResume(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	// Three fully read closed segments, each read while it was the active log.
	for i := range 3 {
		v.write("access.log", strings.Repeat(retirementRecord, i+1), false)
		if end := v.ingest("access.log"); end != int64((i+1)*len(retirementRecord)) {
			t.Fatal("segment not read in full", i, end)
		}
		v.rotate(segmentName(i))
	}
	// A closed segment with one record read and one left to read.
	partly := segmentName(3)
	v.write("access.log", retirementRecord, false)
	v.ingest("access.log")
	v.appendRecord("access.log")
	v.rotate(partly)
	// The active log, read up to its end.
	v.write("access.log", retirementRecord, false)
	if end := v.ingest("access.log"); end == 0 {
		t.Fatal("active log not read")
	}
	before := v.sizes()
	source, e := v.open()
	if e != nil {
		t.Fatal(e)
	}
	listed, _, e := source.List(t.Context())
	source.Close()
	if e != nil {
		t.Fatal(e)
	}
	segments := map[string]domain.Segment{}
	for _, seg := range listed {
		segments[seg.Path] = seg
	}
	fullyRead := []string{segmentName(0), segmentName(1), segmentName(2)}
	read := []string{}
	for _, name := range fullyRead {
		read = append(read, segments[name].ID)
	}
	objects := v.firstColumn(`SELECT o->>'Key' FROM observability_batches b JOIN observability_segments s ON s.id=b.segment_id, jsonb_array_elements(b.objects) o WHERE s.physical_id=ANY($1) ORDER BY 1`, read)
	if len(objects) != 3 {
		t.Fatal("spool objects of the fully read segments", objects)
	}

	// The volume is over its entry budget, and the spool has room for one
	// entry fewer than it holds, beside the entries a node spool reserves for
	// one batch.
	v.maxFiles = v.entries() - 1
	v.spoolMaxFiles = 5*domain.MaxRows + 1 + v.spoolEntries()
	r := newLogBudgetReadiness(t, v.p)
	now := time.Now()
	w := v.worker()
	w.pass(r.ctx, now)
	r.requireReady(false, "over the entry budget")
	maxFiles := v.maxFiles
	v.maxFiles = 0
	batches := v.nodeBatches()
	w.pass(r.ctx, now.Add(time.Second))
	r.requireReady(false, "with a full spool")
	if v.nodeBatches() != batches {
		t.Fatal("batch committed with a full spool")
	}
	v.maxFiles = maxFiles
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing"}) {
		t.Fatal("capacity alert before the cleanup", got)
	}
	// A local history query submitted before the cleanup lists every object.
	held := v.submitLocalQuery()

	// The cleanup, step by step. Step 1: the worker is stopped; it runs only
	// through pass.
	statements := logBudgetCleanupStatements(t)
	if len(statements) != 3 {
		t.Fatal("cleanup statements", len(statements))
	}
	// Step 2.
	node, volume := logBudgetNodeStamp(t, v)
	files := v.closedSegments()
	// Step 3.
	released := logBudgetRunStatement(t, v, statements[0], map[string]string{"node": node, "volume": volume, "files": files})
	slices.Sort(released)
	if !slices.Equal(released, fullyRead) {
		t.Fatal("released cursor rows", released)
	}
	// Step 4.
	for _, name := range released {
		for _, path := range []string{name, name + ".closed"} {
			if e = os.Remove(filepath.Join(v.logs, path)); e != nil {
				t.Fatal(e)
			}
		}
	}
	// Steps 5 and 6.
	clean := func() []string {
		t.Helper()
		keys := logBudgetRunStatement(t, v, statements[1], map[string]string{"node": node})
		for _, key := range keys {
			if e := os.Remove(filepath.Join(v.spool, filepath.FromSlash(key))); e != nil {
				t.Fatal(e)
			}
		}
		return keys
	}
	left := func() string {
		t.Helper()
		return logBudgetRunStatement(t, v, statements[2], map[string]string{"node": node})[0]
	}
	if keys := clean(); len(keys) != 0 {
		t.Fatal("spool objects removed while a local history query lists them", keys)
	}
	// Step 7: the worker starts again.
	w = v.worker()
	// Step 8.
	if got := left(); got != "3" {
		t.Fatal("batches left by step 5", got)
	}
	read, state := v.runLocalQuery(held)
	if state != "succeeded" {
		t.Fatal("local history query submitted before the cleanup", state)
	}
	for _, key := range objects {
		if !slices.Contains(read, key) {
			t.Fatal("local history query submitted before the cleanup did not read", key, read)
		}
	}
	if keys := clean(); !slices.Equal(keys, objects) {
		t.Fatal("spool objects listed for removal", keys, objects)
	}
	if got := left(); got != "0" {
		t.Fatal("batches left by step 5", got)
	}
	v.appendContent("access.log", strings.Replace(retirementRecord, `"status":200`, `"status":404`, 1))
	fresh := `SELECT coalesce(sum(requests),0) FROM observability_stats WHERE status_class=4`
	for pass := 0; v.count(fresh) == 0; pass++ {
		if pass == 4 {
			t.Fatal("no statistics for the record appended after the cleanup")
		}
		w.pass(r.ctx, now.Add(time.Duration(2+pass)*time.Second))
		r.requireReady(true, "after the cleanup")
	}
	if got := v.count(fresh); got != 1 {
		t.Fatal("requests of the record appended after the cleanup", got)
	}
	if v.rotations() == 0 {
		t.Fatal("no rotation job after the cleanup")
	}
	if got := v.capacityAlert(); !slices.Equal(got, []string{"firing", "resolved"}) {
		t.Fatal("capacity alert after the cleanup", got)
	}
	if got := v.count(`SELECT count(*) FROM outbox WHERE event_type='LogIngestFailed' AND payload->>'reason'='source_changed'`); got != 0 {
		t.Fatal("source_changed LogIngestFailed events", got)
	}
	v.requireKept(before, append(fullyRead, segmentName(0)+".closed", segmentName(1)+".closed", segmentName(2)+".closed")...)
	for _, name := range []string{".gatebeam-node.json", "access.log", partly, partly + ".closed"} {
		if !v.present(name) {
			t.Fatal("kept entry removed", name)
		}
	}

	// A later file on the inode of a removed segment starts at offset 0.
	for _, name := range fullyRead {
		seg := domain.Segment{ID: segments[name].ID, NodeID: v.node, Path: "access.log", Fingerprint: strings.Repeat("0", 64), Size: 1}
		var cursor domain.Cursor
		if e = postgres.NewRunner(v.p).Within(t.Context(), func(sc transaction.Scope) (e error) {
			cursor, e = v.store().CursorWithin(sc, seg)
			return
		}); e != nil || cursor.Offset != 0 {
			t.Fatal("cursor for a later file on the inode of a removed segment", name, cursor, e)
		}
	}

	// A local history query over that window reads only objects that are still
	// in the spool, unchanged.
	read, state = v.runLocalQuery(v.submitLocalQuery())
	if state != "succeeded" || len(read) == 0 {
		t.Fatal("local history query after the cleanup", state, read)
	}
	for _, key := range read {
		if slices.Contains(objects, key) {
			t.Fatal("local history query read a removed object", key)
		}
	}

	// With archive credentials added, the archive step uploads every batch
	// that is not locally cleaned.
	service := archive.New(postgres.NewRunner(v.p), v.store(), acknowledgingArchive{})
	pending := `SELECT count(*) FROM observability_batches b WHERE b.node_id=$1 AND NOT b.local_cleaned AND NOT EXISTS(SELECT 1 FROM observability_manifests m WHERE m.batch_id=b.id AND m.state='committed')`
	for step := 0; v.count(pending, v.nodeID()) > 0; step++ {
		if step == 10 {
			t.Fatal("batches left unarchived after the cleanup", v.count(pending, v.nodeID()))
		}
		if e := service.Step(t.Context()); e != nil {
			t.Fatal("archive step after the cleanup", e)
		}
	}
}

func TestLogVolumeCleanupReleasesOnlyUnchangedFullyReadSegments(t *testing.T) {
	v := newRetirementVolume(t, retirementNode)
	unchanged, changed, grown := segmentName(0), segmentName(1), segmentName(2)
	for _, name := range []string{unchanged, changed, grown} {
		v.write("access.log", retirementRecord, false)
		if end := v.ingest("access.log"); end != int64(len(retirementRecord)) {
			t.Fatal("segment not read in full", name, end)
		}
		v.rotate(name)
	}
	// The first line of changed is rewritten in place at the same size, and
	// grown gains a record after it was read.
	if e := os.WriteFile(filepath.Join(v.logs, changed), []byte(strings.Replace(retirementRecord, `"status":200`, `"status":201`, 1)), 0600); e != nil {
		t.Fatal(e)
	}
	v.appendRecord(grown)
	node, volume := logBudgetNodeStamp(t, v)
	released := logBudgetRunStatement(t, v, logBudgetCleanupStatements(t)[0], map[string]string{"node": node, "volume": volume, "files": v.closedSegments()})
	if !slices.Equal(released, []string{unchanged}) {
		t.Fatal("released cursor rows", released)
	}
	if got := v.count(`SELECT count(*) FROM observability_segments WHERE retired`); got != 1 {
		t.Fatal("retired cursor rows", got)
	}
}
