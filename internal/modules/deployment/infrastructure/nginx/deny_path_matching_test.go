package nginx_test

import (
	"fmt"
	app "gatebeam/internal/modules/deployment/application"
	edge "gatebeam/internal/modules/deployment/application/runtime"
	"gatebeam/internal/modules/deployment/domain"
	"gatebeam/internal/modules/deployment/infrastructure/nginx"
	"gatebeam/internal/platform/denypath"
	"strings"
	"testing"
	"time"
)

// pathsBackend is the live plain-HTTP target of every route in these tests.
var pathsBackend = app.TargetRef{ID: "backend"}

// routeKinds are a prefix route, a strip_prefix route and an exact route;
// a site that has them also has its default route.
var routeKinds = []app.Route{
	{Match: "prefix", Path: "/static/", Target: pathsBackend},
	{Match: "prefix", Path: "/strip/", StripPrefix: true, Target: pathsBackend},
	{Match: "exact", Path: "/exact", Target: pathsBackend},
}

// pathsSnapshot is one enabled plain-HTTP site, paths.test, with the given
// deny paths and routes, and pathsBackend as its default target.
func pathsSnapshot(denyPaths []string, routes []app.Route) app.Snapshot {
	return app.Snapshot{Version: "v1",
		Targets: []app.Target{{ID: pathsBackend.ID, Revision: 1, Config: app.TargetConfig{Protocol: "http", AllowedNetworks: []string{"10.40.0.0/16"}, Members: []app.TargetMember{{Address: "10.40.3.9", Port: 8080, Weight: 1}}}}},
		Sites: []app.Site{{ID: "paths", Revision: 1, Config: app.SiteConfig{Enabled: true, Domains: []string{"paths.test"}, DefaultTarget: pathsBackend, Routes: routes,
			Cloudflare: app.CFPolicy{Mode: "off"}, Access: app.AccessPolicy{DenyPaths: denyPaths}}}},
	}
}

// pathsConf compiles pathsSnapshot(denyPaths, routes) and parses its
// nginx.conf.
func pathsConf(t *testing.T, denyPaths []string, routes ...app.Route) []confDirective {
	t.Helper()
	a, e := (nginx.Compiler{}).Compile(pathsSnapshot(denyPaths, routes), edge.RuntimeState{Generation: "paths-1"})
	if e != nil {
		t.Fatalf("deny paths %q: %v", denyPaths, e)
	}
	return parseConf(t, string(a.Files["nginx.conf"]))
}

// pathsGet is the model's result for "GET target HTTP/1.1" to paths.test
// on the plain listener.
func pathsGet(t *testing.T, conf []confDirective, target string) modelResult {
	t.Helper()
	return runConf(t, conf, modelRequest{port: "8080", line: "GET " + target + " HTTP/1.1", host: "paths.test"})
}

// refusedBySite reports whether the site answered r with 403 itself,
// without proxying it.
func refusedBySite(r modelResult) bool {
	return !r.proxied && r.location == "" && r.stopped == "return 403"
}

func TestDenyPathsMatchWithoutRegardToASCIICase(t *testing.T) {
	routes := append([]app.Route{{Match: "exact", Path: "/ADMIN", Target: pathsBackend}}, routeKinds...)
	open := pathsConf(t, nil, routes...)
	denying := pathsConf(t, []string{"/admin", "/static/admin", "/strip/admin"}, routes...)
	for _, target := range []string{"/admin/x", "/ADMIN/x/y", "/Admin", "/aDMin/a", "/ADMIN", "/static/ADMIN/x", "/strip/Admin"} {
		if r := pathsGet(t, open, target); !r.proxied {
			t.Fatalf("%s without deny paths: %+v, want it proxied", target, r)
		}
		if r := pathsGet(t, denying, target); !refusedBySite(r) {
			t.Errorf("%s: %+v, want 403", target, r)
		}
	}
	for _, target := range []string{"/public", "/static/x", "/strip/x", "/exact", "/ad"} {
		if r := pathsGet(t, denying, target); !r.proxied {
			t.Errorf("%s, which no deny path names: %+v, want it proxied", target, r)
		}
	}
}

func TestDenyPathsFoldFourLettersOntoASCII(t *testing.T) {
	// ı (U+0131) and İ (U+0130) fold to i, ſ (U+017F) to s and K (U+212A,
	// the Kelvin sign) to k, in requests and in entries.
	conf := pathsConf(t, []string{"/admin", "/status", "/kx", "/ſecret"})
	for _, target := range []string{"/adm%C4%B1n/users", "/ADM%C4%B0N", "/%C5%BFtatus", "/%E2%84%AAx", "/secret/x", "/SECRET"} {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s: %+v, want 403", target, r)
		}
	}
	if r := pathsGet(t, conf, "/%C4%B1mages"); !r.proxied {
		t.Errorf("/%%C4%%B1mages, which no deny path names: %+v, want it proxied", r)
	}
	conf = pathsConf(t, []string{"/admın"})
	for _, target := range []string{"/admin", "/ADMIN", "/adm%C4%B0n"} {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s with /admın denied: %+v, want 403", target, r)
		}
	}
	conf = pathsConf(t, []string{"/Kw"})
	for _, target := range []string{"/kw", "/KW", "/%E2%84%AAw/x"} {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s with /%%E2%%84%%AAw denied: %+v, want 403", target, r)
		}
	}
}

func TestEncodedAndDecodedDenyPathsDenyTheSamePaths(t *testing.T) {
	for _, c := range []struct {
		entry   string
		denied  []string
		allowed []string
	}{
		{"/%E7%AE%A1%E7%90%86", []string{"/%E7%AE%A1%E7%90%86/users", "/%e7%ae%a1%e7%90%86"}, []string{"/public"}},
		{"/%e7%ae%a1%e7%90%86", []string{"/%E7%AE%A1%E7%90%86/users"}, []string{"/public"}},
		{"/管理", []string{"/%E7%AE%A1%E7%90%86/users"}, []string{"/public"}},
		{"/admin panel", []string{"/admin%20panel/", "/ADMIN%20Panel"}, []string{"/admin"}},
		{"/admin%20panel", []string{"/admin%20panel/", "/ADMIN%20Panel"}, []string{"/admin"}},
		{"/%C5%BFecret", []string{"/secret/x", "/SECRET"}, []string{"/public"}},
		{"/%2E", []string{"/.env", "/.git/config", "/%2Eenv"}, []string{"/", "/public"}},
		// An entry is decoded once: %2561 is %61, not a.
		{"/%2561dmin", nil, []string{"/admin"}},
	} {
		conf := pathsConf(t, []string{c.entry})
		for _, target := range c.denied {
			if r := pathsGet(t, conf, target); !refusedBySite(r) {
				t.Errorf("%s with %s denied: %+v, want 403", target, c.entry, r)
			}
		}
		for _, target := range c.allowed {
			if r := pathsGet(t, conf, target); !r.proxied {
				t.Errorf("%s with %s denied: %+v, want it proxied", target, c.entry, r)
			}
		}
	}
}

func TestDenyPathsStayPlainPrefixes(t *testing.T) {
	for _, c := range []struct {
		entry   string
		denied  []string
		allowed []string
	}{
		{"/admin", []string{"/admin", "/admin/x", "/administrator", "/admin-console"}, []string{"/public", "/ad"}},
		{"/admin/", []string{"/admin/", "/admin/x"}, []string{"/admin", "/administrator", "/admin-console"}},
	} {
		conf := pathsConf(t, []string{c.entry})
		for _, target := range c.denied {
			if r := pathsGet(t, conf, target); !refusedBySite(r) {
				t.Errorf("%s with %s denied: %+v, want 403", target, c.entry, r)
			}
		}
		for _, target := range c.allowed {
			if r := pathsGet(t, conf, target); !r.proxied {
				t.Errorf("%s with %s denied: %+v, want it proxied", target, c.entry, r)
			}
		}
	}
}

// parameterEntries are the deny paths of the tests for ";" parameters.
var parameterEntries = []string{"/admin", "/c/d", "/private/", "/strip/admin", "/api/v1/admin"}

// withParameter returns path with param after each one of its segments in
// turn, then after every segment.
func withParameter(path, param string) []string {
	segments := strings.Split(path[1:], "/")
	var out []string
	for i := range segments {
		s := append([]string{}, segments...)
		s[i] += param
		out = append(out, "/"+strings.Join(s, "/"))
	}
	return append(out, "/"+strings.Join(segments, param+"/")+param)
}

func TestDenyPathsIgnorePathParameters(t *testing.T) {
	conf := pathsConf(t, parameterEntries, routeKinds...)
	denied := []string{"/c;/d", "/c;x=1/d", "/C;x=1/D", "/c;p=1/d",
		"/private;/users", "/private;x=1/users", "/strip;x/admin", "/api;x/v1/admin", "/api/v1;x/admin", "/api;x/v1;y/admin", "/API;x/V1;y/ADMIN"}
	for _, path := range []string{"/c/d", "/private/users", "/api/v1/admin"} {
		for _, param := range []string{";", ";x=1", ";a;b", ";p=ABC"} {
			denied = append(denied, withParameter(path, param)...)
		}
	}
	for _, target := range denied {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s: %+v, want 403", target, r)
		}
	}
	for _, target := range []string{"/c;x=1/e", "/app;p=1/x", "/a;v=1/b", "/static/app;p=1/x"} {
		if r := pathsGet(t, conf, target); !r.proxied {
			t.Errorf("%s, which no deny path names: %+v, want it proxied", target, r)
		}
	}
}

// refusedTargets are requests that a site with parameterEntries and
// routeKinds refuses, and that a site without deny paths does not refuse.
// refusedSyntaxTargets in tests/integration/edge holds these requests too,
// for the native edge.
func refusedTargets() []string {
	targets := []string{
		// A ";" segment whose text before the ";" is "." or "..", or is
		// empty and not the last segment.
		"/;/b", "/;x=1/b", "/a/;/b", "/a/..;/b", "/a/.;/b", "/a/%2e%2e;/b",
		"/a/.%2e;/b", "/a/..;x=1/b", "/a/..;a;b/b", "/static/..;/x", "/static/;/x", "/strip/a/..;/b",
		// A backslash, raw or encoded.
		"/a\\b", "/a%5Cb", "/a%5cb", "/static/a\\b", "/static/a%5Cb", "/strip/a\\b",
		// An encoded "/" inside a ";" parameter.
		"/a;%2Fb", "/a;x=%2fb", "/a;%2F/b", "/static/a;%2Fb", "/strip/a;%2Fb",
		// "%" and two hex digits after one decode.
		"/%2541", "/a/%2562c", "/static/%2541",
	}
	for _, dot := range []string{".", "..", "%2e", "%2e%2e", ".%2e", "%2E."} {
		for _, param := range []string{";", ";x=1", ";a;b"} {
			targets = append(targets, "/a/"+dot+param+"/b")
		}
	}
	return targets
}

func TestPathSyntaxRefusalsOnSitesWithDenyPaths(t *testing.T) {
	snapshot := pathsSnapshot(parameterEntries, routeKinds)
	open := snapshot.Sites[0]
	open.ID, open.Config.Domains, open.Config.Access.DenyPaths = "open", []string{"open.test"}, nil
	snapshot.Sites = append(snapshot.Sites, open)
	a, e := (nginx.Compiler{}).Compile(snapshot, edge.RuntimeState{Generation: "paths-1"})
	if e != nil {
		t.Fatal(e)
	}
	conf := parseConf(t, string(a.Files["nginx.conf"]))
	request := func(host, target string) modelResult {
		return runConf(t, conf, modelRequest{port: "8080", line: "GET " + target + " HTTP/1.1", host: host})
	}
	forwarded := []string{"/app;p=1/x", "/a;v=1/b", "/static/app;p=1/x", "/app/;p=1", "/;p=1",
		"/c;x=1/e", "/100%25", "/public?next=/a/..;/b"}
	for _, target := range refusedTargets() {
		if r := request("paths.test", target); !refusedBySite(r) {
			t.Errorf("%s on the site with deny paths: %+v, want 403", target, r)
		}
		if r := request("open.test", target); !r.proxied {
			t.Errorf("%s on the site without deny paths: %+v, want it proxied", target, r)
		}
	}
	for _, target := range forwarded {
		for _, host := range []string{"paths.test", "open.test"} {
			if r := request(host, target); !r.proxied {
				t.Errorf("%s on %s: %+v, want it proxied", target, host, r)
			}
		}
	}
}

// rejectedEntries are deny paths that a save now rejects: a "//", "/./"
// or "/../", as written or once decoded, a "%" without two hex digits, or
// an escape of NUL.
var rejectedEntries = []string{"//", "/./", "/a//b", "/x/../admin", "/../admin", "/%2F", "/%2E/", "/x/%2e%2e/admin", "/a%2F%2Fb", "/%zz", "/%00"}

// denyRules returns the number of rules in the deny map of conf's one site.
func denyRules(t *testing.T, conf []confDirective) int {
	t.Helper()
	for _, m := range directivesNamed(directivesNamed(conf, "http")[0].children, "map") {
		if len(m.args) == 2 && m.args[0] == "$uri" && strings.HasPrefix(m.args[1], "$deny_") {
			return len(m.children) - 1
		}
	}
	t.Fatal("nginx.conf has no deny map")
	return 0
}

func TestStoredDenyPathsKeepCompilingAndDenyNoLess(t *testing.T) {
	conf := pathsConf(t, append([]string{"/.", "/admin/", "/%E7%AE%A1%E7%90%86", "/admin", "/Admin"}, rejectedEntries...))
	// Requests that the site with these entries answers with 403.
	for _, target := range []string{"/.env", "/.git/config", "/admin/x", "/admin", "/%25E7%25AE%25A1%25E7%2590%2586/x",
		"/%25zz", "/%2500", "/%252F", "/%252E/", "/x/%252e%252e/admin", "/a%252F%252Fb",
		"/ADMIN/x", "/%E7%AE%A1%E7%90%86/users"} {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s: %+v, want 403", target, r)
		}
	}
	if n := denyRules(t, pathsConf(t, []string{"/admin", "/Admin", "/ADMIN", "/%61dmin"})); n != 1 {
		t.Errorf("/admin, /Admin, /ADMIN and /%%61dmin compile into %d deny rules, want 1", n)
	}
}

// escapePath percent-encodes every byte of path other than ASCII letters,
// digits and "/_.~-".
func escapePath(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("/_.~-", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func TestDenyPathCharactersStayLiteral(t *testing.T) {
	entries := []string{"/a\"b", "/a'b", "/a$host", "/a${uri}", "/a{b}", "/a;b", "/a b", "/a\tb", "/a}x{",
		"/　x", "/ x", "/ıx", "/İy", "/ſz", "/Kw", "/管理"}
	a, e := (nginx.Compiler{}).Compile(pathsSnapshot(entries, nil), edge.RuntimeState{Generation: "paths-1"})
	if e != nil {
		t.Fatal(e)
	}
	text := string(a.Files["nginx.conf"])
	if strings.Contains(text, `\u`) {
		t.Fatalf("nginx.conf holds a \\u escape:\n%s", text)
	}
	conf := parseConf(t, text)
	if n := denyRules(t, conf); n != len(entries) {
		t.Fatalf("%d deny paths compile into %d deny rules, want one each", len(entries), n)
	}
	for _, entry := range entries {
		if r := pathsGet(t, conf, escapePath(entry)+"/x"); !refusedBySite(r) {
			t.Errorf("%s/x with %q denied: %+v, want 403", escapePath(entry), entry, r)
		}
	}
	for _, target := range []string{"/a", "/public", "/ab"} {
		if r := pathsGet(t, conf, target); !r.proxied {
			t.Errorf("%s: %+v, want it proxied", target, r)
		}
	}
}

func TestDenyPathCompilationIsDeterministic(t *testing.T) {
	entries := append([]string{"/admin", "/Admin", "/%E7%AE%A1%E7%90%86", "/管理", "/a b", "/admin%20panel", "/.", "/admin/", "/api/v1/admin"}, rejectedEntries...)
	snapshot := pathsSnapshot(entries, routeKinds)
	first, e := (nginx.Compiler{}).Compile(snapshot, edge.RuntimeState{Generation: "paths-1"})
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 20; i++ {
		again, e := (nginx.Compiler{}).Compile(snapshot, edge.RuntimeState{Generation: "paths-1"})
		if e != nil || again.ID != first.ID || string(again.Files["nginx.conf"]) != string(first.Files["nginx.conf"]) {
			t.Fatalf("compiling the same snapshot again gave a different artifact or an error: %v", e)
		}
	}
}

func TestBootKeepsSitesWithStoredDenyPathsAndAppliesCurrentMatching(t *testing.T) {
	now := time.Now()
	snapshot := pathsSnapshot(append([]string{"/admin", "/Admin", "/%E7%AE%A1%E7%90%86", "/."}, rejectedEntries...), routeKinds)
	other := snapshot.Sites[0]
	other.ID, other.Config.Domains, other.Config.Access.DenyPaths = "other", []string{"other.test"}, []string{"/%zz", "/admin/"}
	snapshot.Sites = append(snapshot.Sites, other)
	runtime := edge.RuntimeState{Generation: "paths-1", Now: now}
	node := domain.NodeRef{ID: "22222222-2222-4222-8222-222222222222", Epoch: 1}
	// The bundle was confirmed for an artifact other than the one this
	// compiler makes of its plan.
	bundle := edge.BootBundle{
		Manifest: domain.BootManifest{Format: domain.BootFormat, Node: node, ArtifactID: strings.Repeat("7", 64),
			Version: snapshot.Version + "/" + runtime.Generation, Generation: runtime.Generation, AuthorizationID: snapshot.Version, CreatedAt: now},
		Plan:         edge.Plan{Snapshot: snapshot, Runtime: runtime},
		CurrentFloor: domain.SecurityFloor{Node: node, RecordedAt: now},
		VerifiedAt:   now,
	}
	prepared, e := (nginx.BootPolicy{}).Prepare(t.Context(), bundle, now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if len(prepared.Plan.Snapshot.Sites) != 2 {
		t.Fatalf("boot plan keeps %d of the 2 enabled sites", len(prepared.Plan.Snapshot.Sites))
	}
	conf := parseConf(t, string(prepared.Files["nginx.conf"]))
	for _, target := range []string{"/ADMIN/x", "/%E7%AE%A1%E7%90%86/users", "/.env", "/static/..;/x"} {
		if r := pathsGet(t, conf, target); !refusedBySite(r) {
			t.Errorf("%s after boot: %+v, want 403", target, r)
		}
	}
	for _, target := range []string{"/", "/public"} {
		if r := pathsGet(t, conf, target); !r.proxied {
			t.Errorf("%s after boot: %+v, want it proxied", target, r)
		}
	}
}

func TestSaveRulesAndCompiledDenyRulesAgree(t *testing.T) {
	for _, c := range []struct {
		entries         []string
		denied, allowed []string // empty when denypath.Check rejects entries
	}{
		{[]string{"/admin"}, []string{"/admin/x"}, []string{"/public"}},
		{[]string{"/Admin/Panel"}, []string{"/admin/panel", "/ADMIN/PANEL/x"}, []string{"/admin"}},
		{[]string{"/a b"}, []string{"/a%20b"}, []string{"/a"}},
		{[]string{"/管理"}, []string{"/%E7%AE%A1%E7%90%86/x"}, []string{"/public"}},
		{[]string{"/%E7%AE%A1%E7%90%86"}, []string{"/%E7%AE%A1%E7%90%86/x"}, []string{"/public"}},
		{[]string{"/%e7%ae%a1%e7%90%86"}, []string{"/%E7%AE%A1%E7%90%86/x"}, []string{"/public"}},
		{[]string{"/admin%20panel"}, []string{"/admin%20panel/"}, []string{"/admin"}},
		{[]string{"/admın"}, []string{"/admin", "/adm%C4%B1n"}, []string{"/public"}},
		{[]string{"/%C5%BFecret"}, []string{"/secret", "/%C5%BFecret"}, []string{"/public"}},
		{[]string{"/a\"b"}, []string{"/a%22b"}, []string{"/a"}},
		{[]string{"/a'b"}, []string{"/a'b"}, []string{"/a"}},
		{[]string{"/a$b"}, []string{"/a$b"}, []string{"/a"}},
		{[]string{"/a{b"}, []string{"/a%7Bb"}, []string{"/a"}},
		{[]string{"/a}b"}, []string{"/a%7Db"}, []string{"/a"}},
		{[]string{"/a;b"}, []string{"/a;b"}, []string{"/a"}},
		{[]string{"/a%3Fb"}, []string{"/a%3Fb"}, []string{"/a"}},
		{[]string{"/　x"}, []string{"/%E3%80%80x"}, []string{"/x"}},
		{[]string{"/ x"}, []string{"/%C2%A0x"}, []string{"/x"}},
		{[]string{"/."}, []string{"/.env"}, []string{"/", "/public"}},
		{[]string{"/%2E"}, []string{"/.env"}, []string{"/", "/public"}},
		{[]string{"/.env"}, []string{"/.env"}, []string{"/", "/.git"}},
		{[]string{"/admin/"}, []string{"/admin/x"}, []string{"/administrator"}},
		{[]string{"/a\tb"}, nil, nil},
		{[]string{"//"}, nil, nil},
		{[]string{"/./"}, nil, nil},
		{[]string{"/../"}, nil, nil},
		{[]string{"/a//b"}, nil, nil},
		{[]string{"/%2F"}, nil, nil},
		{[]string{"/%2E/"}, nil, nil},
		{[]string{"/x/%2e%2e/admin"}, nil, nil},
		{[]string{"/a%2F%2Fb"}, nil, nil},
		{[]string{"/%00"}, nil, nil},
		{[]string{"/%zz"}, nil, nil},
		{[]string{"/%FF"}, nil, nil},
		{[]string{"/admin", "/admin"}, nil, nil},
		{[]string{"/admin", "/ADMIN"}, nil, nil},
		{[]string{"/admin", "/admın"}, nil, nil},
		{[]string{"/%E7%AE%A1%E7%90%86", "/管理"}, nil, nil},
	} {
		e := denypath.Check(c.entries)
		if len(c.denied) == 0 {
			if e == nil {
				t.Errorf("denypath.Check accepts %q, want it rejected", c.entries)
			}
			continue
		}
		if e != nil {
			t.Errorf("denypath.Check rejects %q: %v", c.entries, e)
			continue
		}
		conf := pathsConf(t, c.entries)
		for _, target := range c.denied {
			if r := pathsGet(t, conf, target); !refusedBySite(r) {
				t.Errorf("%s with %q denied: %+v, want 403", target, c.entries, r)
			}
		}
		for _, target := range c.allowed {
			if r := pathsGet(t, conf, target); !r.proxied {
				t.Errorf("%s with %q denied: %+v, want it proxied", target, c.entries, r)
			}
		}
	}
}
