//go:build integration

package compose_test

import (
	"go.yaml.in/yaml/v3"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProductionComposeHasFourGatewayRolesAndNoCAOrDatabase(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(source), "../../..")
	raw, e := os.ReadFile(filepath.Join(root, "compose.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	var cfg map[string]any
	if e = yaml.Unmarshal(raw, &cfg); e != nil {
		t.Fatal(e)
	}
	services := cfg["services"].(map[string]any)
	if len(services) != 4 || services["postgres"] != nil || services["internal-ca"] != nil {
		t.Fatal("production must have four gateway roles, an external CA and an external database")
	}
	for _, name := range []string{"nginx", "management", "background-jobs", "log-query"} {
		role, ok := services[name].(map[string]any)
		if !ok {
			t.Fatal("missing role", name)
		}
		if role["build"] != nil || role["depends_on"] != nil || role["mem_limit"] == nil || role["pids_limit"] == nil {
			t.Fatal("unbounded role or startup control dependency", name)
		}
		if role["restart"] != "on-failure:5" {
			t.Fatal("daemon restart could bypass host mount prerequisites", name)
		}
		if role["read_only"] != true {
			t.Fatal("writable image root", name)
		}
		if !strings.Contains(role["image"].(string), ":?") {
			t.Fatal("image must be explicit", name)
		}
	}
	if strings.Contains(string(raw), "edge-postgres") {
		t.Fatal("database storage in production")
	}
}

func TestProductionComposeKeepsManagementPrivateWithVIPHealthProbe(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(source), "../../..")
	for _, tc := range []struct{ name, probeBind, want string }{
		{"private by default", "", "10.42.0.30"},
		{"GCP VIP health probe", "0.0.0.0", "0.0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NODE_PRIVATE_ADDRESS", "10.42.0.30")
			t.Setenv("GATEBEAM_NGINX_HEALTH_BIND", tc.probeBind)
			t.Setenv("GATEBEAM_NGINX_HEALTH_PORT", "19091")
			cmd := exec.CommandContext(t.Context(), "docker", "compose", "--env-file", ".env.example", "-f", "compose.yaml", "config")
			cmd.Dir = root
			raw, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("render Compose ports: %v %s", err, raw)
			}
			var config struct {
				Services map[string]struct {
					Ports []struct {
						Address   string `yaml:"host_ip"`
						Target    int    `yaml:"target"`
						Published string `yaml:"published"`
					} `yaml:"ports"`
				} `yaml:"services"`
			}
			if err := yaml.Unmarshal(raw, &config); err != nil {
				t.Fatal(err)
			}
			expected := map[int]struct{ address, port string }{
				8445: {"10.42.0.30", "8445"},
				9090: {tc.want, "19091"},
			}
			seen := map[int]bool{}
			for _, port := range config.Services["nginx"].Ports {
				want, relevant := expected[port.Target]
				if !relevant {
					continue
				}
				if seen[port.Target] || port.Address != want.address || port.Published != want.port {
					t.Fatalf("unexpected published binding for container port %d: %+v", port.Target, port)
				}
				seen[port.Target] = true
			}
			if len(seen) != len(expected) {
				t.Fatalf("missing expected private management or data probe port: %v", seen)
			}
		})
	}
}
