//go:build integration

package multinode

import (
	"errors"
	"fmt"
	"gatebeam/internal/platform/lifecycle"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const tlsStatusUnavailable = "private TLS identity or status unavailable"

func TestUpgradeDiagnosticsReportOnlyLastUnreadyRoles(t *testing.T) {
	finished := time.Date(2026, 12, 10, 3, 4, 5, 0, time.UTC)
	ready := lifecycle.Snapshot{Live: true, Mode: "serving", Ready: map[string]bool{"data": true}}
	captured := map[string]upgradeObservation{
		"management": {class: "connection-refused"},
		"nginx":      {state: ready, class: "none"},
	}
	var lines []string
	logUpgradeRoleDiagnostics(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}, captured, func(role string) (upgradeContainerState, error) {
		if role != "management" {
			t.Fatalf("container state requested for %s", role)
		}
		return upgradeContainerState{Status: "exited", ExitCode: 1, FinishedAt: finished}, nil
	}, func(role string) (string, error) {
		if role != "management" {
			t.Fatalf("role log requested for %s", role)
		}
		return tlsStatusUnavailable, nil
	}, func() (map[string]struct{}, error) {
		return map[string]struct{}{tlsStatusUnavailable: {}}, nil
	})
	want := "upgrade container state: role=management state=exited exit=1 oom=false started_at=0001-01-01T00:00:00Z finished_at=2026-12-10T03:04:05Z\n" +
		"upgrade role log: role=management error=" + tlsStatusUnavailable
	if got := strings.Join(lines, "\n"); got != want {
		t.Errorf("diagnostic lines = %q, want %q", got, want)
	}
}

func TestUpgradeDiagnosticsReportRoleWithTransportErrorDespiteReadySnapshot(t *testing.T) {
	ready := lifecycle.Snapshot{Live: true, Mode: "serving", Ready: map[string]bool{"data": true}}
	captured := map[string]upgradeObservation{"nginx": {state: ready, class: "deadline"}}
	var lines []string
	logUpgradeRoleDiagnostics(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}, captured, func(string) (upgradeContainerState, error) {
		return upgradeContainerState{Status: "running"}, nil
	}, func(string) (string, error) {
		return "", nil
	}, func() (map[string]struct{}, error) {
		t.Error("loaded error texts for a blank log")
		return nil, nil
	})
	if got := strings.Join(lines, "\n"); len(lines) != 2 ||
		!strings.HasPrefix(lines[0], "upgrade container state: role=nginx state=running ") ||
		lines[1] != "upgrade role log: role=nginx error=unclassified" {
		t.Errorf("unexpected diagnostic lines: %q", got)
	}
}

func TestUpgradeDiagnosticsContinueAfterRoleReadFailures(t *testing.T) {
	captured := map[string]upgradeObservation{
		"nginx":      {class: "deadline"},
		"management": {class: "none"},
		"log-query":  {class: "deadline"},
	}
	const detail = "fixture read error detail"
	var lines []string
	logUpgradeRoleDiagnostics(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}, captured, func(role string) (upgradeContainerState, error) {
		if role == "nginx" {
			return upgradeContainerState{}, errors.New(detail)
		}
		if role == "log-query" {
			return upgradeContainerState{Status: "other", ExitCode: 137, OOMKilled: true}, nil
		}
		return upgradeContainerState{
			Status:     "running",
			StartedAt:  time.Date(2026, 12, 10, 3, 4, 6, 123456789, time.UTC),
			FinishedAt: time.Date(2026, 12, 10, 3, 4, 5, 987654321, time.UTC),
		}, nil
	}, func(role string) (string, error) {
		if role == "management" {
			return detail, errors.New(detail)
		}
		return "role refused", nil
	}, func() (map[string]struct{}, error) {
		return map[string]struct{}{"role refused": {}}, nil
	})
	got := strings.Join(lines, "\n")
	for _, want := range []string{
		"upgrade container state: role=nginx unavailable",
		"upgrade role log: role=nginx error=role refused",
		"upgrade role log: role=management unavailable",
		"upgrade container state: role=management state=running exit=0 oom=false started_at=2026-12-10T03:04:06.123456789Z finished_at=2026-12-10T03:04:05.987654321Z",
		"upgrade container state: role=log-query state=unclassified exit=137 oom=true ",
		"upgrade role log: role=log-query error=role refused",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diagnostics missing %q, got %q", want, got)
		}
	}
	if len(lines) != 6 || strings.Contains(got, detail) {
		t.Errorf("unexpected diagnostic lines: %q", got)
	}
}

func TestUpgradeDiagnosticsLoadErrorTextsOnlyForLogLines(t *testing.T) {
	const detail = "fixture read error detail"
	for _, tt := range []struct {
		name, log, wantLog string
		readErr            error
		wantLoads          int
	}{
		{"unavailable", "", " unavailable", errors.New(detail), 0},
		{"blank", "\n \t\n", " error=unclassified", nil, 0},
		{"nonblank", tlsStatusUnavailable, " error=unclassified", nil, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			captured := map[string]upgradeObservation{
				"nginx":      {class: "deadline"},
				"management": {class: "deadline"},
			}
			const unavailable = "upgrade role log error texts unavailable"
			var loads int
			var lines []string
			logUpgradeRoleDiagnostics(func(format string, args ...any) {
				lines = append(lines, fmt.Sprintf(format, args...))
			}, captured, func(string) (upgradeContainerState, error) {
				return upgradeContainerState{Status: "running"}, nil
			}, func(string) (string, error) {
				return tt.log, tt.readErr
			}, func() (map[string]struct{}, error) {
				loads++
				return nil, errors.New(detail)
			})
			got := strings.Join(lines, "\n")
			if loads != tt.wantLoads || strings.Count(got, unavailable) != tt.wantLoads || strings.Contains(got, detail) {
				t.Errorf("loads=%d, want %d, diagnostics=%q", loads, tt.wantLoads, got)
			}
			for _, role := range []string{"nginx", "management"} {
				if !strings.Contains(got, "upgrade role log: role="+role+tt.wantLog) {
					t.Errorf("missing log line for %s in %q", role, got)
				}
			}
		})
	}
}

func TestDecodeUpgradeContainerState(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		want      upgradeContainerState
		wantErr   bool
	}{
		{
			name: "exited",
			raw:  `{"Status":"exited","Running":false,"Paused":false,"Restarting":false,"OOMKilled":true,"Dead":false,"Pid":0,"ExitCode":137,"Error":"","StartedAt":"2026-12-10T03:04:05.123456789Z","FinishedAt":"2026-12-10T03:04:06.987654321Z"}`,
			want: upgradeContainerState{
				Status:     "exited",
				ExitCode:   137,
				OOMKilled:  true,
				StartedAt:  time.Date(2026, 12, 10, 3, 4, 5, 123456789, time.UTC),
				FinishedAt: time.Date(2026, 12, 10, 3, 4, 6, 987654321, time.UTC),
			},
		},
		{
			name: "running",
			raw:  `{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":42,"ExitCode":0,"Error":"","StartedAt":"2026-12-10T03:04:05Z","FinishedAt":"0001-01-01T00:00:00Z"}`,
			want: upgradeContainerState{
				Status:    "running",
				StartedAt: time.Date(2026, 12, 10, 3, 4, 5, 0, time.UTC),
			},
		},
		{name: "empty status", raw: `{"Status":""}`, wantErr: true},
		{name: "malformed", raw: `{"Status":"running"`, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeUpgradeContainerState([]byte(tt.raw))
			if tt.wantErr {
				if err == nil {
					t.Error("expected a container state decode error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("container state = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestClassifyUpgradeRoleLog(t *testing.T) {
	for _, tt := range []struct {
		name, log, want    string
		exactWithSeparator bool
	}{
		{"exact", "earlier line\n" + tlsStatusUnavailable + "\n \t\n", tlsStatusUnavailable, false},
		{"wrapped", "CRL validity window: " + tlsStatusUnavailable, tlsStatusUnavailable, false},
		{"CRLF", tlsStatusUnavailable + "\r\n", tlsStatusUnavailable, false},
		{"multiple", "role refused: /fixture/path: " + tlsStatusUnavailable, "role refused: " + tlsStatusUnavailable, false},
		{"whole before segments", "role refused: " + tlsStatusUnavailable, "role refused: " + tlsStatusUnavailable, true},
		{"no match", tlsStatusUnavailable + "\nlast check: /fixture/path", "unclassified", false},
		{"empty", "\n \t\n", "unclassified", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			texts := map[string]struct{}{tlsStatusUnavailable: {}, "role refused": {}}
			if tt.exactWithSeparator {
				texts = map[string]struct{}{tt.log: {}, "role refused": {}}
			}
			if got := classifyUpgradeRoleLog(tt.log, texts); got != tt.want {
				t.Errorf("log classification = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUpgradeErrorTextsIncludeSourceLiterals(t *testing.T) {
	texts, err := upgradeSourceErrorTexts()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := texts[tlsStatusUnavailable]; !ok {
		t.Error("missing TLS status error text")
	}
	literal := regexp.MustCompile(`\berrors\.New\s*\(\s*("(?:[^"\\\n]|\\.)*")\s*,?\s*\)`)
	for _, dir := range []string{"../../../internal", "../../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := entry.Name()
			switch {
			case entry.IsDir() && (name == "testdata" || name == "vendor"):
				return fs.SkipDir
			case entry.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go"):
				return nil
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, match := range literal.FindAllSubmatch(source, -1) {
				value, err := strconv.Unquote(string(match[1]))
				if err != nil {
					return err
				}
				if _, ok := texts[value]; !ok {
					t.Fatalf("missing errors.New text from %s: %q", path, value)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCollectUpgradeErrorTextsFiltersSourceFilesAndArguments(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"internal/role.go": "package role\nimport (\"errors\"; \"text/template\")\nvar message = \"nonliteral\"\n" +
			"var _, _, _ = errors.New(`raw text`), errors.New(message), errors.New(\"interpreted\\x20text\")\n" +
			"var _ = template.New(\"other\")\n",
		"internal/role_test.go":     "package role\nvar _ = errors.New(\"test text\")\n",
		"internal/testdata/role.go": "package role\nvar _ = errors.New(\"testdata text\")\n",
		"cmd/vendor/role.go":        "package role\nvar _ = errors.New(\"vendor text\")\n",
		"cmd/role.go":               "package role\nimport \"errors\"\nvar _ = errors.New(\"command text\")\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	texts, err := collectUpgradeErrorTexts(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(texts) != 3 {
		t.Errorf("collected %d texts, want 3", len(texts))
	}
	if _, ok := texts["other"]; ok {
		t.Error("collected a template.New argument as error text")
	}
	for _, want := range []string{"raw text", "interpreted text", "command text"} {
		if _, ok := texts[want]; !ok {
			t.Errorf("missing error text %q", want)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "invalid.go"), []byte("package"), 0600); err != nil {
		t.Fatal(err)
	}
	if texts, err := collectUpgradeErrorTexts(root); err == nil || texts != nil {
		t.Error("invalid source must make the entire list unavailable")
	}
	if texts, err := collectUpgradeErrorTexts(filepath.Join(root, "missing")); err == nil || texts != nil {
		t.Error("missing source must make the entire list unavailable")
	}
}
