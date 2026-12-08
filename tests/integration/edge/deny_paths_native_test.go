package edge_test

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	app "gatebeam/internal/modules/deployment/application"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// siteConnection sends requests to one site of a fixture, as raw request
// lines, over one TLS connection that it opens again after the edge closes
// it, and counts them in sent.
type siteConnection struct {
	f    *fixture
	site string
	conn *tls.Conn
	r    *bufio.Reader
	sent *sentRequests
}

// sentRequests counts, by site, the requests that a test sends and those of
// them that it expects the edge to pass to the upstream. It is safe for
// concurrent use.
type sentRequests struct {
	mu    sync.Mutex
	sites map[string]*requestCounts
}

// requestCounts are the requests sent to one site, and how many of them
// reached the upstream or were meant to.
type requestCounts struct{ requests, upstream int }

func (s *sentRequests) add(site string, upstream bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sites == nil {
		s.sites = map[string]*requestCounts{}
	}
	if s.sites[site] == nil {
		s.sites[site] = &requestCounts{}
	}
	s.sites[site].requests++
	if upstream {
		s.sites[site].upstream++
	}
}

// connect returns a siteConnection to site that counts into sent.
func (f *fixture) connect(t *testing.T, site string, sent *sentRequests) *siteConnection {
	c := &siteConnection{f: f, site: site, sent: sent}
	t.Cleanup(func() {
		if c.conn != nil {
			c.conn.Close()
		}
	})
	return c
}

// get sends "GET target HTTP/1.1" with the site's Host, exactly as target is
// written, and returns the reply's status and body. upstream says whether
// the test expects the edge to pass the request to the upstream.
func (c *siteConnection) get(t *testing.T, target string, upstream bool) (int, []byte) {
	t.Helper()
	if c.conn == nil {
		conn, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", "127.0.0.1:"+c.f.port, &tls.Config{RootCAs: c.f.pool, ServerName: c.site, MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(e)
		}
		c.conn, c.r = conn, bufio.NewReader(conn)
	}
	c.sent.add(c.site, upstream)
	c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e := io.WriteString(c.conn, rawRequest("GET "+target+" HTTP/1.1", "Host: "+c.site)); e != nil {
		t.Fatalf("send GET %s to %s: %v", target, c.site, e)
	}
	resp, e := http.ReadResponse(c.r, &http.Request{Method: "GET"})
	if e != nil {
		t.Fatalf("reply to GET %s on %s: %v", target, c.site, e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil {
		t.Fatalf("reply to GET %s on %s: %v", target, c.site, e)
	}
	if resp.Close {
		c.conn.Close()
		c.conn = nil
	}
	return resp.StatusCode, body
}

// refused checks that the edge answers target on the site with 403 and
// without the backend's reply.
func (c *siteConnection) refused(t *testing.T, target string) {
	t.Helper()
	if status, body := c.get(t, target, false); status != 403 || backendURI(body) != "" {
		t.Errorf("GET %s on %s: %d %q, want 403 from the edge", target, c.site, status, body)
	}
}

// reaches checks that target on the site gets the backend's reply, and that
// the backend received the request-target wantURI, unless wantURI is "".
func (c *siteConnection) reaches(t *testing.T, target, wantURI string) {
	t.Helper()
	status, body := c.get(t, target, true)
	if got := backendURI(body); status != 200 || got == "" || wantURI != "" && got != wantURI {
		t.Errorf("GET %s on %s: %d %q, want the backend's reply to %s", target, c.site, status, body, wantURI)
	}
}

// reachAll checks that each of targets on site gets the backend's reply,
// sending them from parallel subtests, each over its own connection.
func (f *fixture) reachAll(t *testing.T, site string, sent *sentRequests, targets []string) {
	t.Run(site, func(t *testing.T) {
		const connections = 8
		for i := range connections {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				c := f.connect(t, site, sent)
				for j := i; j < len(targets); j += connections {
					c.reaches(t, targets[j], "")
				}
			})
		}
	})
}

// backendURI returns the request-target that the backend fixture reports
// in body, or "" when body is not the backend fixture's reply.
func backendURI(body []byte) string {
	var data map[string]string
	if json.Unmarshal(body, &data) != nil {
		return ""
	}
	return data["uri"]
}

// upstreamRequestsAsSent checks the edge's access log for each site of
// sent: it must hold one entry for each request sent to the site, and as
// many entries with an upstream request as requests that the test expects
// to reach the upstream. Each of those got the backend's reply, so it has
// one of these entries, and no other request reached the upstream.
func (f *fixture) upstreamRequestsAsSent(t *testing.T, sent *sentRequests) {
	t.Helper()
	logged := map[string]*requestCounts{}
	for site := range sent.sites {
		logged[site] = &requestCounts{}
	}
	for _, line := range strings.Split(command(t, "docker", "exec", f.name, "cat", "/tmp/access.log"), "\n") {
		var entry struct {
			Site     string `json:"site_id"`
			Upstream string `json:"upstream_outcome"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil || logged[entry.Site] == nil {
			continue
		}
		logged[entry.Site].requests++
		if entry.Upstream != "none" {
			logged[entry.Site].upstream++
		}
	}
	for site, want := range sent.sites {
		if got := logged[site]; *got != *want {
			t.Errorf("%s: the access log has %d entries, %d with an upstream request; want %d and %d", site, got.requests, got.upstream, want.requests, want.upstream)
		}
	}
}

func TestNativeDenyPathsCompareCaseFoldedDecodedPaths(t *testing.T) {
	f := setup(t)
	backend := app.TargetRef{ID: "target"}
	plain := f.addSite(t, "plain.test")
	plain.Access.DenyPaths = []string{"/admin", "/管理", "/admin panel", "/strip/admin"}
	plain.Routes = []app.Route{{Match: "prefix", Path: "/strip/", StripPrefix: true, Target: backend}}
	f.addSite(t, "letters.test").Access.DenyPaths = []string{"/admin", "/status", "/kx", "/%C5%BFecret"}
	f.addSite(t, "dotless.test").Access.DenyPaths = []string{"/admın"}
	// Entries that an earlier version stored; a save now rejects "//".
	f.addSite(t, "stored.test").Access.DenyPaths = []string{"/.", "//"}
	// nginx -t, which start runs, accepts these entries.
	f.addSite(t, "literal.test").Access.DenyPaths = []string{"/a b", "/ıx", "/İy", "/ſz", "/Kw", "/　u", "/q\"r", "/d$host", "/b{c", "/s;t"}
	f.start(t)
	var sent sentRequests

	c := f.connect(t, "plain.test", &sent)
	for _, target := range []string{"/ADMIN/users", "/Admin", "/%E7%AE%A1%E7%90%86/users", "/admin%20panel/", "/ADMIN%20Panel",
		"/%61dmin", "/./admin", "//admin", "/%2Fadmin", "/x/../admin", "/strip/ADMIN", "/strip/Admin/x"} {
		c.refused(t, target)
	}
	c.reaches(t, "/public", "/public")
	c.reaches(t, "/strip/x", "/x")

	c = f.connect(t, "letters.test", &sent)
	for _, target := range []string{"/adm%C4%B1n/users", "/ADM%C4%B0N", "/%C5%BFtatus", "/%E2%84%AAx", "/secret/x", "/SECRET"} {
		c.refused(t, target)
	}
	c.reaches(t, "/%C4%B1mages", "")

	c = f.connect(t, "dotless.test", &sent)
	c.refused(t, "/admin")
	c.refused(t, "/ADMIN")
	c.reaches(t, "/public", "/public")

	c = f.connect(t, "stored.test", &sent)
	c.refused(t, "/.env")
	c.reaches(t, "/", "/")
	c.reaches(t, "/public", "/public")

	c = f.connect(t, "literal.test", &sent)
	for _, target := range []string{"/a%20b/x", "/%C4%B1x", "/IX", "/%C4%B0y", "/IY", "/%C5%BFz", "/SZ", "/%E2%84%AAw", "/KW",
		"/%E3%80%80u", "/q%22r", "/d$host", "/b%7Bc", "/s;t"} {
		c.refused(t, target)
	}
	c.reaches(t, "/a", "/a")
	c.reaches(t, "/s", "/s")

	f.upstreamRequestsAsSent(t, &sent)
}

// paramDenyPaths are the deny paths of the site in
// TestNativeRefusedPathSyntaxOnlyOnSitesWithDenyPaths that has deny paths.
var paramDenyPaths = []string{"/admin", "/c/d", "/private/", "/strip/admin", "/api/v1/admin"}

// refusedSyntaxTargets are request-targets that a site with deny paths
// refuses for their syntax alone. refusedTargets in the nginx compiler's
// tests holds the same requests, apart from the two in absolute form.
func refusedSyntaxTargets(site string) []string {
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
		// In absolute form.
		"https://" + site + "/a/..;/b", "https://" + site + "/a;%2Fb",
	}
	for _, dot := range []string{".", "..", "%2e", "%2e%2e", ".%2e", "%2E."} {
		for _, param := range []string{";", ";x=1", ";a;b"} {
			targets = append(targets, "/a/"+dot+param+"/b")
		}
	}
	return targets
}

// paramDeniedTargets are request-targets that paramDenyPaths deny once ";"
// parameters are set aside.
func paramDeniedTargets() []string {
	targets := []string{"/c;/d", "/c;x=1/d", "/C;x=1/D", "/c;p=1/d",
		"/private;/users", "/private;x=1/users", "/strip;x/admin", "/api;x/v1/admin", "/api/v1;x/admin", "/api;x/v1;y/admin", "/API;x/V1;y/ADMIN"}
	for _, path := range []string{"/c/d", "/private/users", "/api/v1/admin"} {
		segments := strings.Split(path[1:], "/")
		for _, param := range []string{";", ";x=1", ";a;b", ";p=ABC"} {
			for i := range segments {
				s := append([]string{}, segments...)
				s[i] += param
				targets = append(targets, "/"+strings.Join(s, "/"))
			}
			targets = append(targets, "/"+strings.Join(segments, param+"/")+param)
		}
	}
	return targets
}

func TestNativeRefusedPathSyntaxOnlyOnSitesWithDenyPaths(t *testing.T) {
	f := setup(t)
	backend := app.TargetRef{ID: "target"}
	routes := []app.Route{
		{Match: "prefix", Path: "/static", Target: backend},
		{Match: "prefix", Path: "/strip/", StripPrefix: true, Target: backend},
		{Match: "exact", Path: "/exact", Target: backend},
	}
	denying := f.addSite(t, "denying.test")
	denying.Access.DenyPaths, denying.Routes = paramDenyPaths, routes
	f.addSite(t, "open.test").Routes = routes
	f.start(t)
	var sent sentRequests
	forwarded := []string{"/app;p=1/x", "/a;v=1/b", "/static/app;p=1/x", "/app/;p=1", "/;p=1",
		"/c;x=1/e", "/100%25", "/public?next=/a/..;/b"}

	c := f.connect(t, "denying.test", &sent)
	for _, target := range append(refusedSyntaxTargets("denying.test"), paramDeniedTargets()...) {
		c.refused(t, target)
	}
	for _, target := range forwarded {
		c.reaches(t, target, "")
	}

	f.reachAll(t, "open.test", &sent, append(append(refusedSyntaxTargets("open.test"), paramDeniedTargets()...), forwarded...))

	f.upstreamRequestsAsSent(t, &sent)
}
