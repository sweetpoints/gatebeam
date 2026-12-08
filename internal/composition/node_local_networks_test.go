package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	app "gatebeam/internal/modules/deployment/application"
	edge "gatebeam/internal/modules/deployment/application/runtime"
	"gatebeam/internal/modules/deployment/domain"
	runtimebootstrap "gatebeam/internal/modules/deployment/infrastructure/bootstrap"
	"gatebeam/internal/modules/deployment/infrastructure/dns"
	"gatebeam/internal/modules/deployment/infrastructure/nginx"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/lifecycle"
	"gatebeam/internal/platform/secrets"
)

// nodeLocalNetworks are the node-private and query-egress networks of
// compose.yaml.
var nodeLocalNetworks = []netip.Prefix{netip.MustParsePrefix("172.31.0.0/29"), netip.MustParsePrefix("172.29.0.0/29")}

// renderExampleNode renders node A of the two-node example from the deploy/
// templates with RenderNodeConfigs and returns its output directory, which
// holds <mode>/<mode>.json for each role.
func renderExampleNode(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	for _, name := range []string{"edge/edge.example.json", "edge/api.example.json", "edge/worker.example.json", "query/query.example.json", "nodes/a.example.json", "nodes/b.example.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(templates, name)
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(target, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	modes := map[string]string{"nginx": "edge", "management": "api", "background-jobs": "worker", "log-query": "query"}
	node := func(file, letter string) domain.NodeDeployment {
		raw, err := os.ReadFile(filepath.Join(templates, "nodes", file))
		if err != nil {
			t.Fatal(err)
		}
		var n domain.NodeDeployment
		if err = json.Unmarshal(raw, &n); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(root, letter)
		n.EnvironmentFile = out + ".env"
		n.Instance = "projects/owned/zones/us-west1-c/instances/gatebeam-" + letter
		n.InstanceGroup = "projects/owned/zones/us-west1-c/instanceGroups/gatebeam-" + letter
		n.PublicBackend = "projects/owned/regions/us-west1/backendServices/entry"
		n.PrivateBackend = "projects/owned/regions/us-west1/backendServices/ca"
		for name, r := range n.Roles {
			r.Image = "registry.example/gatebeam/" + name + "@sha256:" + strings.Repeat("a", 64)
			r.ConfigFile = filepath.Join(out, modes[name], modes[name]+".json")
			n.Roles[name] = r
		}
		return n
	}
	policy := secrets.RolePolicy{}
	own := map[string]string{}
	for _, role := range []string{"api", "provider", "notification", "ca", "leaf"} {
		for i := 0; i < 2; i++ {
			file := filepath.Join(root, role+strconv.Itoa(i))
			if err := secrets.EnsureIdentity(file); err != nil {
				t.Fatal(err)
			}
			s, err := secrets.New(file)
			if err != nil {
				t.Fatal(err)
			}
			policy[role] = append(policy[role], s.Recipient())
			if i == 0 {
				own[role] = s.Recipient()
			}
		}
	}
	out := filepath.Join(root, "a")
	request := NodeRenderRequest{Node: node("a.example.json", "a"), PeerNode: node("b.example.json", "b"), TemplatesDirectory: templates, OutputDirectory: out, Recipients: policy, NodeRecipients: own}
	if err := RenderNodeConfigs(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	return out
}

// renderedConfig returns the configuration a role of the rendered node runs
// with. The edge loads it with bootstrap.Load. The api and worker configs name
// secret files at absolute paths that a test cannot provide, so they are
// decoded with unknown fields refused instead.
func renderedConfig(t *testing.T, out, mode string) bootstrap.Config {
	t.Helper()
	path := filepath.Join(out, mode, mode+".json")
	if mode == "edge" {
		cfg, err := bootstrap.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cfg bootstrap.Config
	if err = decoder.Decode(&cfg); err != nil || cfg.Mode != mode {
		t.Fatalf("rendered %s config: %v", mode, err)
	}
	return cfg
}

func renderedProtected(t *testing.T, out, mode string) []netip.Prefix {
	t.Helper()
	protected, err := runtimeProtected(renderedConfig(t, out, mode))
	if err != nil {
		t.Fatal(err)
	}
	return protected
}

func coveredBy(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(address) {
			return true
		}
	}
	return false
}

func TestRenderedRolesProtectEveryNodeLocalAddress(t *testing.T) {
	out := renderExampleNode(t)
	// The example inventory's VM addresses, then the node-local networks.
	bounds := append([]netip.Prefix{netip.MustParsePrefix("10.42.0.30/32"), netip.MustParsePrefix("10.42.0.31/32")}, nodeLocalNetworks...)
	for _, mode := range []string{"edge", "api", "worker"} {
		t.Run(mode, func(t *testing.T) {
			protected := renderedProtected(t, out, mode)
			for _, network := range nodeLocalNetworks {
				for address := network.Addr(); network.Contains(address); address = address.Next() {
					if !coveredBy(protected, address) {
						t.Errorf("%s is not protected; protected networks %v", address, protected)
					}
				}
			}
			for _, raw := range []string{"10.42.0.30", "10.42.0.31"} {
				if !coveredBy(protected, netip.MustParseAddr(raw)) {
					t.Errorf("VM address %s is not protected; protected networks %v", raw, protected)
				}
			}
			for _, raw := range []string{"10.42.0.40", "172.31.0.9", "172.29.0.9"} {
				if coveredBy(protected, netip.MustParseAddr(raw)) {
					t.Errorf("%s outside the node-local networks is protected; protected networks %v", raw, protected)
				}
			}
			for _, p := range protected {
				inside := false
				for _, b := range bounds {
					inside = inside || (b.Bits() <= p.Bits() && b.Contains(p.Masked().Addr()))
				}
				if !inside {
					t.Errorf("protected network %s is not inside any of %v", p, bounds)
				}
			}
		})
	}
}

// compileMember compiles a snapshot whose one target allows network and has
// the one member address:8080, under the protected networks given.
func compileMember(protected []netip.Prefix, network, address string) (string, error) {
	snapshot := app.Snapshot{Version: "v1", Targets: []app.Target{{ID: "target", Revision: 1, Config: app.TargetConfig{Protocol: "http", AllowedNetworks: []string{network}, Members: []app.TargetMember{{Address: address, Port: 8080, Weight: 1}}}}}}
	artifact, err := (nginx.Compiler{}).Compile(snapshot, edge.RuntimeState{Generation: "g1", ProtectedNetworks: protected})
	return string(artifact.Files["nginx.conf"]), err
}

func TestRenderedEdgeRefusesNodeLocalMembers(t *testing.T) {
	protected := renderedProtected(t, renderExampleNode(t), "edge")
	for _, network := range nodeLocalNetworks {
		for address := network.Addr(); network.Contains(address); address = address.Next() {
			if _, err := compileMember(protected, network.String(), address.String()); err == nil {
				t.Errorf("member %s:8080 compiled with allowed network %s", address, network)
			}
		}
	}
}

func TestRenderedEdgeCompilesMembersOutsideNodeLocalNetworks(t *testing.T) {
	protected := renderedProtected(t, renderExampleNode(t), "edge")
	for _, tc := range []struct{ network, address string }{
		{"10.42.0.0/24", "10.42.0.40"},
		{"172.31.0.8/29", "172.31.0.9"},
		{"172.29.0.8/29", "172.29.0.9"},
	} {
		conf, err := compileMember(protected, tc.network, tc.address)
		if want := "server " + tc.address + ":8080 weight=1;"; err != nil || !strings.Contains(conf, want) {
			t.Errorf("member %s in %s: err %v, nginx.conf contains %q: %t", tc.address, tc.network, err, want, strings.Contains(conf, want))
		}
	}
}

// fixedAnswers answers every name with the same addresses.
type fixedAnswers []netip.Addr

func (a fixedAnswers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return a, nil
}

func TestRenderedWorkerTargetsRefuseNodeLocalMembers(t *testing.T) {
	protected := renderedProtected(t, renderExampleNode(t), "worker")
	resolve := func(network, member string, answers fixedAnswers) error {
		target := app.Target{ID: "target", Revision: 1, Config: app.TargetConfig{Protocol: "http", AllowedNetworks: []string{network}, Members: []app.TargetMember{{Address: member, Port: 8080, Weight: 1}}}}
		_, err := (dns.Targets{Lookup: answers, Protected: protected}).Resolve(context.Background(), target)
		return err
	}
	for _, network := range nodeLocalNetworks {
		for address := network.Addr(); network.Contains(address); address = address.Next() {
			if err := resolve(network.String(), address.String(), nil); !errors.Is(err, dns.ErrForbidden) {
				t.Errorf("member %s with allowed network %s: %v", address, network, err)
			}
		}
	}
	for _, answer := range []string{"172.31.0.4", "172.29.0.6"} {
		if err := resolve("172.16.0.0/12", "backend.example.test", fixedAnswers{netip.MustParseAddr(answer)}); !errors.Is(err, dns.ErrForbidden) {
			t.Errorf("member name answering %s: %v", answer, err)
		}
	}
	for _, tc := range []struct{ network, address string }{
		{"10.42.0.0/24", "10.42.0.40"},
		{"172.31.0.8/29", "172.31.0.9"},
		{"172.29.0.8/29", "172.29.0.9"},
	} {
		if err := resolve(tc.network, tc.address, nil); err != nil {
			t.Errorf("member %s with allowed network %s: %v", tc.address, tc.network, err)
		}
	}
}

// managementStateDirectory returns an empty directory that management state
// files accept: canonical and private to the owner.
func managementStateDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEdgeControlStagesNoNodeLocalManagementPeer(t *testing.T) {
	cfg := renderedConfig(t, renderExampleNode(t), "edge")
	cfg.ManagementAPIStateFile = filepath.Join(managementStateDirectory(t), "management-upstreams.json")
	primary, peer, additional, err := managementTargets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := runtimebootstrap.InitializeManagementState(cfg.ManagementAPIStateFile, primary, peer, additional...)
	if err != nil {
		t.Fatal(err)
	}
	register := func(cfg bootstrap.Config, address string) int {
		response := httptest.NewRecorder()
		controlHandler(cfg, lifecycle.New(time.Now)).ServeHTTP(response, httptest.NewRequest("POST", "/management-peers", strings.NewReader(`{"address":"`+address+`"}`)))
		return response.Code
	}
	listed := cfg
	listed.ProtectedNetworks = append(slices.Clone(cfg.ProtectedNetworks), "172.31.0.0/29", "172.29.0.0/29")
	for name, c := range map[string]bootstrap.Config{"rendered": cfg, "node-local networks listed": listed} {
		for _, address := range []string{"172.31.0.3:9443", "172.31.0.1:9443", "172.29.0.1:9443"} {
			if code := register(c, address); code != 409 {
				t.Errorf("%s config: %s answered %d, want 409", name, address, code)
			}
		}
	}
	state, err := runtimebootstrap.ReadManagementState(cfg.ManagementAPIStateFile, primary, peer, additional...)
	if err != nil || state.Digest() != initial.Digest() {
		t.Fatalf("management state changed: %+v, %v", state, err)
	}

	// The status is not asserted: after staging, the handler queues work
	// through the database, which this test does not provide.
	operator := cfg
	operator.ProtectedNetworks = append(slices.Clone(cfg.ProtectedNetworks), "10.42.0.0/24")
	register(operator, "10.42.0.32:9443")
	state, err = runtimebootstrap.ReadManagementState(cfg.ManagementAPIStateFile, primary, peer, additional...)
	if err != nil || !slices.Equal(state.DynamicPeers, []string{"10.42.0.32:9443"}) || !slices.Contains(state.Unavailable, "10.42.0.32:9443") {
		t.Fatalf("peer in the operator network not staged as unavailable: %+v, %v", state, err)
	}
}

type contextScope struct{ ctx context.Context }

func (s contextScope) Context() context.Context { return s.ctx }

func TestEdgeRuntimeStateRefusesStagedNodeLocalPeers(t *testing.T) {
	cfg := renderedConfig(t, renderExampleNode(t), "edge")
	protected, err := runtimeProtected(cfg)
	if err != nil {
		t.Fatal(err)
	}
	primary, peer, additional, err := managementTargets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := managementStateDirectory(t)
	material := filepath.Join(dir, "material.pem")
	if err = os.WriteFile(material, []byte("material"), 0600); err != nil {
		t.Fatal(err)
	}
	read := func(protected []netip.Prefix, staged string) (edge.RuntimeState, error) {
		path := filepath.Join(dir, "management-upstreams.json")
		body := fmt.Sprintf(`{"revision":1,"unavailable":[%q],"dynamic_peers":[%q]}`, staged, staged)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		source := &runtimebootstrap.Source{Domain: cfg.ManagementDomain, CertificateFile: material, KeyFile: material, TrustFile: material, APIAddress: primary, ProtectedNetworks: protected,
			PeerAPIAddress: peer, AdditionalAPIAddresses: additional, UpstreamName: cfg.ManagementAPIName, UpstreamTrustFile: material, UpstreamCertificateFile: material, UpstreamKeyFile: material, ManagementStateFile: path}
		return source.ReadWithin(contextScope{context.Background()}, app.Snapshot{Version: "v1"})
	}
	for _, staged := range []string{"172.31.0.3:9443", "172.31.0.4:9443", "172.29.0.1:9443"} {
		if _, err := read(protected, staged); err == nil {
			t.Errorf("runtime state accepted staged management peer %s", staged)
		}
	}
	state, err := read(append(slices.Clone(protected), netip.MustParsePrefix("10.42.0.0/24")), "10.42.0.32:9443")
	if err != nil || state.Management == nil || !slices.Contains(state.Management.AdditionalAPIAddresses, netip.MustParseAddrPort("10.42.0.32:9443")) {
		t.Fatalf("staged peer in the operator network refused: %v", err)
	}
}
