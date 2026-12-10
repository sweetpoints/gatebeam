//go:build integration

package multinode

import (
	"fmt"
	"gatebeam/internal/platform/lifecycle"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type deadlineRecorder struct {
	testing.TB
	fatal string
}

func (r *deadlineRecorder) Fatal(args ...any) { r.fatal = fmt.Sprintln(args...) }

func TestWaitDeadlineIncludesCALogs(t *testing.T) {
	dir := t.TempDir()
	docker := `#!/bin/sh
case "$*" in
    "logs --tail 8 missing-ca") printf 'CA fixture logs unavailable\n' >&2; exit 1 ;;
    "logs --tail 8 fixture-ca") printf 'CA status fixture\n' >&2 ;;
    "compose "*' logs --tail 8 management') printf 'management status fixture\n' ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	node := &Node{label: "a", Router: "router", CAContainer: "fixture-ca", ports: map[string]string{
		"router/19092": strings.TrimPrefix(server.URL, "http://"),
	}}
	r := &deadlineRecorder{TB: t}
	node.wait(r, "management", "management", 0)
	if !strings.Contains(r.fatal, "management status fixture") || !strings.Contains(r.fatal, "CA status fixture") {
		t.Fatalf("deadline must include both log tails, got %q", r.fatal)
	}

	node.CAContainer = "missing-ca"
	r.fatal = ""
	node.wait(r, "management", "management", 0)
	if !strings.Contains(r.fatal, "CA fixture logs unavailable") || !strings.Contains(r.fatal, "exit status 1") {
		t.Fatalf("deadline must include the log read error, got %q", r.fatal)
	}
}

func TestManagementStartupClassReportsCRLRefusal(t *testing.T) {
	const class = "management_crl_unavailable"
	snapshot := lifecycle.Snapshot{Details: map[string]string{lifecycle.ManagementStartupFailure: class}}
	if got := managementStartupClass(snapshot); got != class {
		t.Fatalf("management startup class = %q, want %q", got, class)
	}
}
