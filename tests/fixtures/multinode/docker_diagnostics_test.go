//go:build integration

package multinode

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type dockerDeadlineTB struct {
	testing.TB
	ctx context.Context
}

func (t dockerDeadlineTB) Context() context.Context { return t.ctx }

func TestPrepareDockerRunDeadlineDiagnostics(t *testing.T) {
	const scenario = "GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS"
	const privateValue = "fixture-config-value"
	dir := os.Getenv("GATEBEAM_FIXTURE_DOCKER_DIR")
	if c := os.Getenv(scenario); c != "" {
		step, node, role := "ca-migrate", "", ""
		if c != "not-created" {
			step, node, role = "node-secret-permissions", "a", "nginx"
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		prepareDocker(dockerDeadlineTB{TB: t, ctx: ctx}, step, node, role, "run", "--rm", "-v", dir+":/fixture", "-e", privateValue, "fixture-image")
		return
	}
	dir = t.TempDir()
	docker := `#!/bin/sh
case "$1" in
run)
    case "$GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS" in
    not-created) ;;
    empty-cidfile) : > "$3" ;;
    *) printf '%064d' 1 > "$3" ;;
    esac
    exec sleep 30 ;;
inspect)
    if [ "$GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS" = "unavailable" ]; then exec sleep 30; fi
    [ "$4" = "$(printf '%064d' 1)" ] || exit 1
    if [ "$GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS" = "removed" ]; then
        printf 'Error: No such object: %s\n' "$4" >&2
        exit 1
    fi
    if [ "$GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS" = "removed-docker-29" ]; then
        printf 'error: no such object: %s\n' "$4" >&2
        exit 1
    fi
    printf 'removing exit=0 oom=false\n' ;;
info)
    if [ "$GATEBEAM_FIXTURE_DOCKER_DIAGNOSTICS" = "unavailable" ]; then exec sleep 30; fi
    printf 'fixture-server\n' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GATEBEAM_FIXTURE_DOCKER_DIR", dir)
	for _, tc := range []struct {
		name string
		want []string
	}{
		{"not-created", []string{"step=ca-migrate", "created=no", "status=absent", "docker_answer=answered", "docker_elapsed="}},
		{"removing", []string{"step=node-secret-permissions node=a role=nginx", "created=yes", "status=removing exit=0 oom=false", "docker_answer=answered", "docker_elapsed="}},
		{"empty-cidfile", []string{"step=node-secret-permissions node=a role=nginx", "created=unknown", "status=unavailable", "docker_answer=answered"}},
		{"removed", []string{"created=yes", "status=absent", "docker_answer=answered"}},
		{"removed-docker-29", []string{"created=yes", "status=absent", "docker_answer=answered"}},
		{"unavailable", []string{"created=yes", "status=unavailable", "docker_answer=deadline", "docker_elapsed="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(scenario, tc.name)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPrepareDockerRunDeadlineDiagnostics$", "-test.timeout=12s")
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "context deadline exceeded") {
				t.Fatalf("expected command deadline failure: %v\n%s", err, out)
			}
			diagnostic := ""
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "owned lab Docker diagnostics:") {
					diagnostic = line
				}
			}
			for _, want := range tc.want {
				if !strings.Contains(diagnostic, want) {
					t.Errorf("diagnostic missing %q: %s", want, diagnostic)
				}
			}
			for _, private := range []string{dir, privateValue, "--rm", "/fixture", "fixture-image", "fixture-server", "container-id"} {
				if strings.Contains(diagnostic, private) {
					t.Error("diagnostic contains command input or query output")
				}
			}
			if tc.name == "unavailable" && strings.Contains(diagnostic, "absent") {
				t.Error("diagnostic reports absence without a Docker answer")
			}
		})
	}
}
