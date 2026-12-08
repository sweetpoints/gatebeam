package edge_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	app "gatebeam/internal/modules/deployment/application"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// rawReply is the edge's answer to one raw request.
type rawReply struct {
	status int // 0 when the reply does not start with a status line
	body   []byte
}

// exchangeRaw writes raw on a new TLS connection with server name sni and
// reads until the edge closes the connection.
func (f *fixture) exchangeRaw(t *testing.T, sni, raw string) rawReply {
	t.Helper()
	conn, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", "127.0.0.1:"+f.port, &tls.Config{RootCAs: f.pool, ServerName: sni, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = io.WriteString(conn, raw); e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(conn)
	if e != nil {
		t.Fatalf("read reply to %q: %v (%q)", raw, e, data)
	}
	if !bytes.HasPrefix(data, []byte("HTTP/")) {
		return rawReply{body: data}
	}
	resp, e := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if e != nil {
		t.Fatalf("parse reply to %q: %v", raw, e)
	}
	body, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal(e)
	}
	return rawReply{status: resp.StatusCode, body: body}
}

// backendHost returns the Host the backend fixture reports in body, and
// whether body is the backend fixture's reply at all.
func backendHost(body []byte) (string, bool) {
	var data map[string]string
	if json.Unmarshal(bytes.TrimSpace(body), &data) != nil {
		return "", false
	}
	host, ok := data["host"]
	return host, ok
}

// siteHost reports whether host is a Host for one of domains: equal to one
// of them, without regard to case, after removing the last ":" and the
// digits after it when only digits follow it, then one trailing dot. An
// empty host is not.
func siteHost(host string, domains []string) bool {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Trim(h[i+1:], "0123456789") == "" {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	for _, d := range domains {
		if h != "" && h == strings.ToLower(d) {
			return true
		}
	}
	return false
}

// rawRequest is line and headers, each ended by CRLF, then the empty line.
// A line without a version takes no headers and no empty line.
func rawRequest(line string, headers ...string) string {
	if !strings.Contains(line, " HTTP/") {
		return line + "\r\n"
	}
	return line + "\r\n" + strings.Join(append(headers, ""), "\r\n") + "\r\n"
}

func TestNativeUpstreamHostIsForTheRequestedSite(t *testing.T) {
	f := setup(t)
	c := f.addSite(t, "app.test")
	c.Routes = []app.Route{{Match: "prefix", Path: "/prefix/", Target: app.TargetRef{ID: "target"}}, {Match: "exact", Path: "/exact", Target: app.TargetRef{ID: "target"}}}
	f.addSite(t, "www.web.test")
	f.start(t)
	domains := map[string][]string{"app.test": {"app.test"}, "www.web.test": {"www.web.test"}}

	// The upstream must receive a Host for the site domain the request is
	// for, or the edge must answer 421 without reaching it. A request with
	// proxied set must reach the upstream.
	type upstreamCase struct {
		name, domain, raw string
		proxied           bool
	}
	cases := []upstreamCase{
		{name: "absolute-form with the site's Host", domain: "app.test", raw: rawRequest("GET https://app.test/ HTTP/1.1", "Host: app.test", "Connection: close"), proxied: true},
		{name: "upper-case scheme", domain: "app.test", raw: rawRequest("GET HTTPS://app.test/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "mixed-case scheme", domain: "app.test", raw: rawRequest("GET HtTpS://app.test/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "another scheme", domain: "app.test", raw: rawRequest("GET foo://app.test/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "mixed-case authority", domain: "app.test", raw: rawRequest("GET https://ApP.TeSt/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "authority with a port", domain: "app.test", raw: rawRequest("GET https://app.test:443/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "authority with an empty port", domain: "app.test", raw: rawRequest("GET https://app.test:/ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "authority with a trailing dot", domain: "app.test", raw: rawRequest("GET https://app.test./ HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "no path", domain: "app.test", raw: rawRequest("GET https://app.test HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "only a query", domain: "app.test", raw: rawRequest("GET https://app.test?x=1 HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "extra spaces", domain: "app.test", raw: rawRequest("GET  https://app.test/  HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "POST", domain: "app.test", raw: rawRequest("POST https://app.test/ HTTP/1.1", "Host: other.test", "Content-Length: 0", "Connection: close")},
		{name: "HTTP/1.0", domain: "app.test", raw: rawRequest("GET https://app.test/ HTTP/1.0", "Host: other.test")},
		{name: "prefix route", domain: "app.test", raw: rawRequest("GET https://app.test/prefix/x HTTP/1.1", "Host: other.test", "Connection: close")},
		{name: "exact route", domain: "app.test", raw: rawRequest("GET https://app.test/exact HTTP/1.1", "Host: other.test", "Connection: close")},
	}
	for _, u := range []struct{ name, target string }{
		{name: "URL in the query", target: "https://app.test/?u=https://other.test/"},
		{name: "URL in the path", target: "https://app.test/https://other.test/"},
	} {
		cases = append(cases,
			upstreamCase{name: u.name + ", another Host", domain: "app.test", raw: rawRequest("GET "+u.target+" HTTP/1.1", "Host: other.test", "Connection: close")},
			upstreamCase{name: u.name + ", the site's Host", domain: "app.test", raw: rawRequest("GET "+u.target+" HTTP/1.1", "Host: app.test", "Connection: close"), proxied: true},
			upstreamCase{name: u.name + ", no Host, HTTP/1.0", domain: "app.test", raw: rawRequest("GET " + u.target + " HTTP/1.0")},
			upstreamCase{name: u.name + ", no Host, HTTP/0.9", domain: "app.test", raw: rawRequest("GET " + u.target)},
		)
	}
	// Each Host shape that is not a Host for the site, and each request
	// without a Host, goes out with several spellings of the request line.
	shapes := []struct{ name, domain, host, version string }{
		{name: "another name", domain: "app.test", host: "other.test", version: "HTTP/1.1"},
		{name: "subdomain", domain: "app.test", host: "sub.app.test", version: "HTTP/1.1"},
		{name: "longer name after the domain", domain: "app.test", host: "app.test.example", version: "HTTP/1.1"},
		{name: "longer name before the domain", domain: "app.test", host: "xapp.test", version: "HTTP/1.1"},
		{name: "dot replaced by a dash", domain: "app.test", host: "app-test", version: "HTTP/1.1"},
		{name: "dot replaced by a letter", domain: "app.test", host: "appxtest", version: "HTTP/1.1"},
		{name: "first of two dots replaced", domain: "www.web.test", host: "www-web.test", version: "HTTP/1.1"},
		{name: "second of two dots replaced", domain: "www.web.test", host: "www.web-test", version: "HTTP/1.1"},
		{name: "another site's domain, for the first site", domain: "app.test", host: "www.web.test", version: "HTTP/1.1"},
		{name: "another site's domain, for the second site", domain: "www.web.test", host: "app.test", version: "HTTP/1.1"},
		{name: "no Host, HTTP/1.0", domain: "app.test", version: "HTTP/1.0"},
		{name: "no Host, HTTP/0.9", domain: "app.test"},
	}
	for _, s := range shapes {
		for _, spelling := range []struct{ name, prefix, sep string }{
			{name: "https", prefix: "https://", sep: " "},
			{name: "HTTPS", prefix: "HTTPS://", sep: " "},
			{name: "foo scheme", prefix: "foo://", sep: " "},
			{name: "extra spaces", prefix: "https://", sep: "  "},
		} {
			line := "GET" + spelling.sep + spelling.prefix + s.domain + "/"
			if s.version != "" {
				line += spelling.sep + s.version
			}
			var headers []string
			if s.host != "" {
				headers = append(headers, "Host: "+s.host, "Connection: close")
			}
			cases = append(cases, upstreamCase{name: s.name + ", " + spelling.name, domain: s.domain, raw: rawRequest(line, headers...)})
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reply := f.exchangeRaw(t, c.domain, c.raw)
			host, reached := backendHost(reply.body)
			switch {
			case reached && !siteHost(host, domains[c.domain]):
				t.Errorf("%q: backend received Host %q, want a Host for %v", c.raw, host, domains[c.domain])
			case reached && reply.status != 200 && reply.status != 0:
				t.Errorf("%q: status %d with the backend's reply", c.raw, reply.status)
			case !reached && c.proxied:
				t.Errorf("%q: status %d %q, want the backend's reply", c.raw, reply.status, reply.body)
			case !reached && reply.status == 0 && !bytes.Contains(reply.body, []byte("421 Misdirected Request")):
				t.Errorf("%q: reply %q, want the backend's reply or the 421 page", c.raw, reply.body)
			case !reached && reply.status != 0 && reply.status != 421:
				t.Errorf("%q: status %d, want the backend's reply or 421", c.raw, reply.status)
			}
		})
	}

	// These origin-form requests, whose path or query holds a URL, reach the
	// upstream with their Host header unchanged.
	for _, line := range []string{"GET /r?next=https://other.test/x HTTP/1.1", "GET /https://other.test/ HTTP/1.1"} {
		for _, host := range []string{"app.test", "ApP.TeSt:443"} {
			t.Run(line+" "+host, func(t *testing.T) {
				reply := f.exchangeRaw(t, "app.test", rawRequest(line, "Host: "+host, "Connection: close"))
				if got, reached := backendHost(reply.body); reply.status != 200 || !reached || got != host {
					t.Errorf("status %d, backend Host %q (reply %q), want 200 with Host %q", reply.status, got, reply.body, host)
				}
			})
		}
	}
}
