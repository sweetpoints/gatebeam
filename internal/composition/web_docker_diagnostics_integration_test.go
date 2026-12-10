//go:build integration

package composition

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebDockerFaultEdgeStartDeadlineDiagnostics(t *testing.T) {
	const child = "GATEBEAM_FIXTURE_WEB_DOCKER_DIAGNOSTICS"
	const container = "fixture-container"
	const config = "fixture-config-value"
	const budget = 200 * time.Millisecond
	if os.Getenv(child) == "1" {
		webDockerCommand(t, budget, "fault-edge-start", container, "start", "--detach-keys="+config, container)
		return
	}
	dir := t.TempDir()
	docker := `#!/bin/sh
case "$1" in
start) exec sleep 30 ;;
inspect) [ "$4" = "fixture-container" ] || exit 1; printf 'created exit=0 oom=false\n' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(child, "1")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWebDockerFaultEdgeStartDeadlineDiagnostics$", "-test.timeout=12s")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "owned Docker fixture command start") {
		t.Fatalf("expected command failure: %v\n%s", err, out)
	}
	diagnostic := ""
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "owned Docker fixture diagnostics:") {
			diagnostic = line
		}
	}
	for _, want := range []string{"step=fault-edge-start", "elapsed=", "budget=200ms", "context=context deadline exceeded", "status=created exit=0 oom=false", "docker_answer=answered", "docker_elapsed="} {
		if !strings.Contains(diagnostic, want) {
			t.Errorf("diagnostic missing %q: %s", want, diagnostic)
		}
	}
	if strings.Contains(diagnostic, container) || strings.Contains(diagnostic, dir) || strings.Contains(diagnostic, config) || strings.Contains(diagnostic, "--detach-keys") {
		t.Error("diagnostic contains command input, a file path or a configuration value")
	}
}
