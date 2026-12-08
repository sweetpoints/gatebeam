package nginx_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	app "gatebeam/internal/modules/deployment/application"
	edge "gatebeam/internal/modules/deployment/application/runtime"
	"gatebeam/internal/modules/deployment/infrastructure/nginx"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// The gateway these tests compile publishes two sites. The first has two
// domains and, beside its default location, a prefix route, an exact route
// and a route to a target with an explicit upstream Host.
var (
	firstDomains  = []string{"site.test", "www.site.test"}
	secondDomains = []string{"second.test"}
)

const explicitHost = "backend.test"

func domainsOf(name string) []string {
	for _, domains := range [][]string{firstDomains, secondDomains} {
		for _, d := range domains {
			if d == name {
				return domains
			}
		}
	}
	panic("no site publishes " + name)
}

// entryKind is how a site's server is reached: over TLS on 8443 when the
// site has an entry certificate, otherwise over plain HTTP on 8080.
type entryKind struct {
	name, port, scheme string
	tls                bool
}

var entryKinds = []entryKind{
	{name: "entry certificate", port: "8443", scheme: "https", tls: true},
	{name: "no entry certificate", port: "8080", scheme: "http"},
}

// request is c's request on this entry. A TLS client also sends c.domain as
// its server name.
func (e entryKind) request(c hostCase) modelRequest {
	r := modelRequest{port: e.port, line: c.line, host: c.host, noHost: c.noHost}
	if e.tls {
		r.sni = c.domain
	}
	if c.routedBy {
		r.routedBy = c.domain
	}
	return r
}

func upstreamHostSnapshot(t *testing.T, entryTLS bool) (app.Snapshot, edge.RuntimeState) {
	t.Helper()
	now := time.Now()
	state := edge.RuntimeState{Generation: "g1", Now: now, Materials: map[string]edge.Material{}}
	target := func(id, host, address string) app.Target {
		return app.Target{ID: id, Revision: 1, Config: app.TargetConfig{Protocol: "http", HTTPHost: host, AllowedNetworks: []string{"10.0.0.0/8"}, Members: []app.TargetMember{{Address: address, Port: 80, Weight: 1}}}}
	}
	site := func(id string, domains []string, routes []app.Route) app.Site {
		c := app.SiteConfig{Enabled: true, Domains: domains, DefaultTarget: app.TargetRef{ID: "default"}, Routes: routes}
		if entryTLS {
			key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: domains, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if e != nil {
				t.Fatal(e)
			}
			keyDER, e := x509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				t.Fatal(e)
			}
			state.Materials[id] = edge.Material{Revision: 1, CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
			c.EntryCertificate = &app.MaterialRef{ID: id, Revision: 1}
		}
		return app.Site{ID: id, Revision: 1, Config: c}
	}
	return app.Snapshot{Version: "v1",
		Targets: []app.Target{target("default", "", "10.0.0.1"), target("explicit", explicitHost, "10.0.0.2")},
		Sites: []app.Site{
			site("first", firstDomains, []app.Route{
				{Match: "prefix", Path: "/prefix/", Target: app.TargetRef{ID: "default"}},
				{Match: "exact", Path: "/exact", Target: app.TargetRef{ID: "default"}},
				{Match: "prefix", Path: "/explicit/", Target: app.TargetRef{ID: "explicit"}},
			}),
			site("second", secondDomains, nil),
		},
	}, state
}

func upstreamHostConf(t *testing.T, entryTLS bool) []confDirective {
	t.Helper()
	snapshot, state := upstreamHostSnapshot(t, entryTLS)
	artifact, e := (nginx.Compiler{}).Compile(snapshot, state)
	if e != nil {
		t.Fatal(e)
	}
	return parseConf(t, string(artifact.Files["nginx.conf"]))
}

// namesSite reports whether host names one of domains: hostName(host) is
// one of them, without regard to case. An empty host names nothing.
func namesSite(host string, domains []string) bool {
	h := hostName(host)
	for _, d := range domains {
		if h != "" && h == strings.ToLower(d) {
			return true
		}
	}
	return false
}

// hostCase is a request for domain, one of a site's domains. When the edge
// proxies it, the upstream Host must name that site, or equal exactHost when
// that is set. When the edge does not, it must answer with 421, unless
// proxied says the request must reach the upstream.
type hostCase struct {
	name, domain, line, host string
	noHost, proxied          bool
	// routedBy makes the model select the server and $host by domain while
	// $request still reads as line says (fault injection).
	routedBy  bool
	exactHost string
	location  string // the location that must serve the request, when set
}

func checkUpstreamHost(t *testing.T, conf []confDirective, entry entryKind, c hostCase) {
	t.Helper()
	got := runConf(t, conf, entry.request(c))
	domains := domainsOf(c.domain)
	want := fmt.Sprintf("a Host value that names the site %v", domains)
	if c.exactHost != "" {
		want = fmt.Sprintf("the Host value %q", c.exactHost)
	}
	if !c.proxied {
		want += ", or 421"
	}
	switch {
	case got.proxied && c.exactHost != "" && got.host != c.exactHost,
		got.proxied && c.exactHost == "" && !namesSite(got.host, domains),
		!got.proxied && (c.proxied || got.stopped != "return 421"):
		t.Errorf("%q with Host %q (none: %v): proxied=%v at %q (%s) with Host value %q, want %s", c.line, c.host, c.noHost, got.proxied, got.location, got.stopped, got.host, want)
	case c.location != "" && got.location != c.location:
		t.Errorf("%q: served by location %q, want %q", c.line, got.location, c.location)
	}
}

// foreignHosts are Host values that name no domain of the site that domain
// belongs to.
var foreignHosts = []struct{ name, domain, host string }{
	{name: "another name", domain: "site.test", host: "other.test"},
	{name: "subdomain", domain: "site.test", host: "sub.site.test"},
	{name: "longer name after the domain", domain: "site.test", host: "site.test.example"},
	{name: "longer name before the domain", domain: "site.test", host: "xsite.test"},
	{name: "dot replaced by a dash", domain: "site.test", host: "site-test"},
	{name: "dot replaced by a letter", domain: "site.test", host: "sitextest"},
	{name: "first of two dots replaced", domain: "www.site.test", host: "www-site.test"},
	{name: "second of two dots replaced", domain: "www.site.test", host: "www.site-test"},
	{name: "another site's domain, for the first site", domain: "site.test", host: "second.test"},
	{name: "another site's domain, for the second site", domain: "second.test", host: "site.test"},
}

func mixedCase(s string) string {
	b := []byte(strings.ToLower(s))
	for i := 0; i < len(b); i += 2 {
		b[i] = strings.ToUpper(string(b[i]))[0]
	}
	return string(b)
}

func TestUpstreamHostNamesTheSite(t *testing.T) {
	for _, entry := range entryKinds {
		t.Run(entry.name, func(t *testing.T) {
			conf := upstreamHostConf(t, entry.tls)
			s := entry.scheme
			cases := []hostCase{
				{name: "origin-form", domain: "site.test", line: "GET / HTTP/1.1", host: "site.test", proxied: true},
				{name: "absolute-form with the site's Host", domain: "site.test", line: "GET " + s + "://site.test/ HTTP/1.1", host: "site.test", proxied: true},
				{name: "upper-case scheme", domain: "site.test", line: "GET " + strings.ToUpper(s) + "://site.test/ HTTP/1.1", host: "other.test"},
				{name: "mixed-case scheme", domain: "site.test", line: "GET " + mixedCase(s) + "://site.test/ HTTP/1.1", host: "other.test"},
				{name: "another scheme", domain: "site.test", line: "GET foo://site.test/ HTTP/1.1", host: "other.test"},
				{name: "mixed-case authority", domain: "site.test", line: "GET " + s + "://SiTe.TeSt/ HTTP/1.1", host: "other.test"},
				{name: "authority with a port", domain: "site.test", line: "GET " + s + "://site.test:443/ HTTP/1.1", host: "other.test"},
				{name: "authority with an empty port", domain: "site.test", line: "GET " + s + "://site.test:/ HTTP/1.1", host: "other.test"},
				{name: "authority with a trailing dot", domain: "site.test", line: "GET " + s + "://site.test./ HTTP/1.1", host: "other.test"},
				{name: "no path", domain: "site.test", line: "GET " + s + "://site.test HTTP/1.1", host: "other.test"},
				{name: "only a query", domain: "site.test", line: "GET " + s + "://site.test?x=1 HTTP/1.1", host: "other.test"},
				{name: "extra spaces", domain: "site.test", line: "GET  " + s + "://site.test/  HTTP/1.1", host: "other.test"},
				{name: "POST", domain: "site.test", line: "POST " + s + "://site.test/ HTTP/1.1", host: "other.test"},
				{name: "HTTP/1.0", domain: "site.test", line: "GET " + s + "://site.test/ HTTP/1.0", host: "other.test"},
				{name: "another domain of the same site", domain: "site.test", line: "GET " + s + "://site.test/ HTTP/1.1", host: "www.site.test", proxied: true},
				{name: "no Host, HTTP/1.0", domain: "site.test", line: "GET " + s + "://site.test/ HTTP/1.0", noHost: true},
				{name: "no Host, HTTP/0.9", domain: "site.test", line: "GET " + s + "://site.test/", noHost: true},
				{name: "prefix route", domain: "site.test", line: "GET " + s + "://site.test/prefix/x HTTP/1.1", host: "other.test", location: "^~ /prefix/"},
				{name: "exact route", domain: "site.test", line: "GET " + s + "://site.test/exact HTTP/1.1", host: "other.test", location: "= /exact"},
			}
			for _, f := range foreignHosts {
				cases = append(cases, hostCase{name: "absolute-form, " + f.name, domain: f.domain, line: "GET " + s + "://" + f.domain + "/ HTTP/1.1", host: f.host})
			}
			for _, u := range []struct{ name, target string }{
				{name: "URL in the query", target: s + "://site.test/?u=https://other.test/"},
				{name: "URL in the path", target: s + "://site.test/https://other.test/"},
			} {
				cases = append(cases,
					hostCase{name: u.name + ", another Host", domain: "site.test", line: "GET " + u.target + " HTTP/1.1", host: "other.test"},
					hostCase{name: u.name + ", the site's Host", domain: "site.test", line: "GET " + u.target + " HTTP/1.1", host: "site.test", proxied: true},
					hostCase{name: u.name + ", no Host, HTTP/1.0", domain: "site.test", line: "GET " + u.target + " HTTP/1.0", noHost: true},
					hostCase{name: u.name + ", no Host, HTTP/0.9", domain: "site.test", line: "GET " + u.target, noHost: true},
				)
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) { checkUpstreamHost(t, conf, entry, c) })
			}
		})
	}
}

// Fault injection: the model selects the server and $host by the site's
// domain while $request reads as an origin-form line. The upstream must
// still receive a Host that names the site, or the request is answered with
// 421. The prefix and exact routes belong to the first site, so only
// requests for that site use their paths.
func TestUpstreamHostIsCheckedWhenRequestLineReadsAsOriginForm(t *testing.T) {
	var cases []hostCase
	for _, p := range []struct{ name, path, location string }{
		{name: "default location", path: "/", location: "^~ /"},
		{name: "prefix route", path: "/prefix/x", location: "^~ /prefix/"},
		{name: "exact route", path: "/exact", location: "= /exact"},
	} {
		cases = append(cases,
			hostCase{name: p.name + ", no Host, HTTP/1.0", domain: "site.test", line: "GET " + p.path + " HTTP/1.0", noHost: true, routedBy: true, location: p.location},
			hostCase{name: p.name + ", no Host, HTTP/0.9", domain: "site.test", line: "GET " + p.path, noHost: true, routedBy: true, location: p.location},
		)
		for _, f := range foreignHosts {
			if p.path != "/" && !slices.Contains(firstDomains, f.domain) {
				continue
			}
			cases = append(cases, hostCase{name: p.name + ", " + f.name, domain: f.domain, line: "GET " + p.path + " HTTP/1.1", host: f.host, routedBy: true, location: p.location})
		}
	}
	for _, entry := range entryKinds {
		t.Run(entry.name, func(t *testing.T) {
			conf := upstreamHostConf(t, entry.tls)
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) { checkUpstreamHost(t, conf, entry, c) })
			}
		})
	}
}

func TestOriginFormUpstreamHostIsTheHostHeader(t *testing.T) {
	for _, entry := range entryKinds {
		t.Run(entry.name, func(t *testing.T) {
			conf := upstreamHostConf(t, entry.tls)
			for _, c := range []struct{ line, host, location string }{
				{line: "GET / HTTP/1.1", host: "site.test", location: "^~ /"},
				{line: "GET / HTTP/1.1", host: "SiTe.TeSt:443", location: "^~ /"},
				{line: "GET / HTTP/1.1", host: "www.site.test", location: "^~ /"},
				{line: "GET / HTTP/1.1", host: "second.test", location: "^~ /"},
				{line: "GET / HTTP/1.1", host: "Second.Test.", location: "^~ /"},
				{line: "GET /prefix/x HTTP/1.1", host: "site.test", location: "^~ /prefix/"},
				{line: "GET /exact HTTP/1.1", host: "site.test", location: "= /exact"},
				{line: "GET /r?next=https://other.test/x HTTP/1.1", host: "site.test", location: "^~ /"},
				{line: "GET /r?next=https://other.test/x HTTP/1.1", host: "SiTe.TeSt:443", location: "^~ /"},
				{line: "GET /https://other.test/ HTTP/1.1", host: "site.test", location: "^~ /"},
				{line: "GET /https://other.test/ HTTP/1.1", host: "SiTe.TeSt:443", location: "^~ /"},
			} {
				t.Run(c.line+" "+c.host, func(t *testing.T) {
					checkUpstreamHost(t, conf, entry, hostCase{domain: hostName(c.host), line: c.line, host: c.host, proxied: true, exactHost: c.host, location: c.location})
				})
			}
		})
	}
}

func TestExplicitUpstreamHostIsSent(t *testing.T) {
	for _, entry := range entryKinds {
		t.Run(entry.name, func(t *testing.T) {
			conf := upstreamHostConf(t, entry.tls)
			s := entry.scheme
			for _, c := range []hostCase{
				{name: "origin-form", line: "GET /explicit/x HTTP/1.1", host: "site.test", proxied: true},
				{name: "absolute-form with the site's Host", line: "GET " + s + "://site.test/explicit/x HTTP/1.1", host: "site.test", proxied: true},
				{name: "absolute-form with another Host", line: "GET " + s + "://site.test/explicit/x HTTP/1.1", host: "other.test"},
				{name: "no Host, HTTP/1.0", line: "GET " + s + "://site.test/explicit/x HTTP/1.0", noHost: true},
				{name: "no Host, HTTP/0.9", line: "GET " + s + "://site.test/explicit/x", noHost: true},
			} {
				c.domain, c.exactHost, c.location = "site.test", explicitHost, "^~ /explicit/"
				t.Run(c.name, func(t *testing.T) { checkUpstreamHost(t, conf, entry, c) })
			}
		})
	}
}

func TestSiteArtifactIsDeterministic(t *testing.T) {
	snapshot, state := upstreamHostSnapshot(t, true)
	a, e := (nginx.Compiler{}).Compile(snapshot, state)
	if e != nil {
		t.Fatal(e)
	}
	b, e := (nginx.Compiler{}).Compile(snapshot, state)
	if e != nil {
		t.Fatal(e)
	}
	if a.Digest != b.Digest || !bytes.Equal(a.Files["nginx.conf"], b.Files["nginx.conf"]) {
		t.Fatalf("two compiles of one snapshot differ: digest %s and %s", a.Digest, b.Digest)
	}
}
