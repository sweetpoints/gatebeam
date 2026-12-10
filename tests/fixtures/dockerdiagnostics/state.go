//go:build integration

// Package dockerdiagnostics samples Docker after a fixture command times out.
package dockerdiagnostics

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	queryBudget = 3 * time.Second
	stateFormat = "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}"
)

var stateLine = regexp.MustCompile(`^(created|running|paused|restarting|removing|exited|dead) exit=[0-9]+ oom=(true|false)$`)

func query(args ...string) (string, string, time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), queryBudget)
	defer cancel()
	start := time.Now()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	answer := "answered"
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		answer = "deadline"
	case err != nil:
		answer = "error"
	}
	return strings.TrimSpace(string(out)), answer, time.Since(start).Round(time.Millisecond)
}

// Container reports only recognized state fields. It reports absence only when
// Docker answers and either creation was ruled out or Docker no longer finds
// the referenced container.
func Container(ref string, notCreated bool) string {
	state := "unavailable"
	if ref != "" {
		out, answer, elapsed := query("inspect", "--format", stateFormat, ref)
		if answer == "answered" {
			if stateLine.MatchString(out) {
				return fmt.Sprintf("status=%s docker_answer=%s docker_elapsed=%s", out, answer, elapsed)
			}
			return fmt.Sprintf("status=%s docker_answer=%s docker_elapsed=%s", state, answer, elapsed)
		}
		// Docker CLI 29 prints "error: no such object: <ref>"; earlier ones capitalize it.
		notCreated = answer == "error" && (strings.EqualFold(out, "Error: No such object: "+ref) ||
			strings.EqualFold(out, "Error response from daemon: No such container: "+ref))
	}
	_, answer, elapsed := query("info", "--format", "{{.ServerVersion}}")
	if answer == "answered" && notCreated {
		state = "absent"
	}
	return fmt.Sprintf("status=%s docker_answer=%s docker_elapsed=%s", state, answer, elapsed)
}
