//go:build integration

package multinode

import (
	"context"
	"encoding/json"
	"errors"
	"gatebeam/internal/modules/deployment/domain"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type upgradeContainerState struct {
	Status     string
	ExitCode   int
	OOMKilled  bool
	StartedAt  time.Time
	FinishedAt time.Time
}

func logUpgradeRoleDiagnostics(
	logf func(string, ...any),
	captured map[string]upgradeObservation,
	readState func(string) (upgradeContainerState, error),
	readLog func(string) (string, error),
	loadTexts func() (map[string]struct{}, error),
) {
	load := sync.OnceValues(loadTexts)
	var listUnavailableLogged bool
	for _, role := range domain.NodeRoleNames() {
		row, observed := captured[role]
		if !observed || (row.class == "none" && fixtureReady(role, row.state)) {
			continue
		}

		state, err := readState(role)
		if err != nil {
			logf("upgrade container state: role=%s unavailable", role)
		} else {
			status := state.Status
			switch status {
			case "created", "running", "paused", "restarting", "removing", "exited", "dead":
			default:
				status = "unclassified"
			}
			logf("upgrade container state: role=%s state=%s exit=%d oom=%t started_at=%s finished_at=%s",
				role, status, state.ExitCode, state.OOMKilled, state.StartedAt.Format(time.RFC3339Nano), state.FinishedAt.Format(time.RFC3339Nano))
		}

		raw, err := readLog(role)
		if err != nil {
			logf("upgrade role log: role=%s unavailable", role)
			continue
		}
		var texts map[string]struct{}
		if strings.TrimSpace(raw) != "" {
			texts, err = load()
			if err != nil {
				texts = nil
				if !listUnavailableLogged {
					logf("upgrade role log error texts unavailable")
					listUnavailableLogged = true
				}
			}
		}
		logf("upgrade role log: role=%s error=%s", role, classifyUpgradeRoleLog(raw, texts))
	}
}

// Role-log diagnostics print only source-tree error texts and fixed words,
// never raw role-log text.
func classifyUpgradeRoleLog(log string, texts map[string]struct{}) string {
	lines := strings.Split(log, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if _, ok := texts[line]; ok {
			return line
		}
		var matched []string
		for _, segment := range strings.Split(line, ": ") {
			if _, ok := texts[segment]; ok {
				matched = append(matched, segment)
			}
		}
		if len(matched) != 0 {
			return strings.Join(matched, ": ")
		}
		break
	}
	return "unclassified"
}

func upgradeSourceErrorTexts() (map[string]struct{}, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return nil, errors.New("fixture source location unavailable")
	}
	return collectUpgradeErrorTexts(filepath.Join(filepath.Dir(file), "../../.."))
}

func collectUpgradeErrorTexts(root string) (map[string]struct{}, error) {
	texts := make(map[string]struct{})
	files := token.NewFileSet()
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := entry.Name()
			if entry.IsDir() {
				if name == "testdata" || name == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			if filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for node := range ast.Preorder(file) {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					continue
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "New" {
					continue
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "errors" {
					continue
				}
				arg, ok := call.Args[0].(*ast.BasicLit)
				if !ok || arg.Kind != token.STRING {
					continue
				}
				value, err := strconv.Unquote(arg.Value)
				if err != nil {
					return err
				}
				texts[value] = struct{}{}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return texts, nil
}

func (n *Node) upgradeRoleContainerState(ctx context.Context, role string) (upgradeContainerState, error) {
	var state upgradeContainerState
	out, err := upgradeDiagnosticDocker(ctx, (*exec.Cmd).Output, n.upgradeDiagnosticComposeArgs("ps", "-a", "-q", role)...)
	if err != nil {
		return state, err
	}
	ids := strings.Fields(string(out))
	if len(ids) != 1 {
		return state, errors.New("role container ID unavailable")
	}
	out, err = upgradeDiagnosticDocker(ctx, (*exec.Cmd).Output, "inspect", "--format", "{{json .State}}", ids[0])
	if err != nil {
		return state, err
	}
	return decodeUpgradeContainerState(out)
}

func decodeUpgradeContainerState(out []byte) (upgradeContainerState, error) {
	var state upgradeContainerState
	if err := json.Unmarshal(out, &state); err != nil {
		return state, err
	}
	if state.Status == "" {
		return state, errors.New("role container state unavailable")
	}
	return state, nil
}

func (n *Node) upgradeRoleLog(ctx context.Context, role string) (string, error) {
	args := n.upgradeDiagnosticComposeArgs("logs", "--no-color", "--no-log-prefix", "--tail", "8", role)
	out, err := upgradeDiagnosticDocker(ctx, (*exec.Cmd).CombinedOutput, args...)
	return string(out), err
}

func (n *Node) upgradeDiagnosticComposeArgs(args ...string) []string {
	return append([]string{"compose", "-p", n.Info.StoragePrefix, "-f", n.ComposeFile}, args...)
}

func upgradeDiagnosticDocker(ctx context.Context, output func(*exec.Cmd) ([]byte, error), args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cleanupBudget(3*time.Second))
	defer cancel()
	return output(exec.CommandContext(ctx, "docker", args...))
}
