package nginx_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// This file evaluates a compiled nginx.conf for one request, following the
// documented nginx behaviour that the Host and deny-path tests rely on:
// server selection by listen port and host name, $host versus $http_host,
// $request_uri and the normalized $uri (nginxURI), the rewrite-phase
// directives set, if and return, map lookups, exact and prefix locations,
// and the proxy_set_header Host value of the location that proxies. Some of
// what it does not model stops the test, for example a variable it does not
// know, an if condition other than =, != or a single value, a location
// modifier other than = or ^~, a map include, a rewrite, break, allow or
// deny directive, or a proxying location without a Host value.

// confDirective is one directive of a parsed nginx configuration.
type confDirective struct {
	name     string
	args     []string
	children []confDirective
}

type confLexeme struct {
	text  string
	punct byte // ';', '{' or '}'; 0 for a word or a quoted string
}

// lexConf splits nginx configuration text into words, quoted strings and
// punctuation. Quoted strings take nginx's escapes: \", \', \\, \t, \r and
// \n; any other backslash stays in the text, as in a regular expression.
func lexConf(t *testing.T, src string) []confLexeme {
	t.Helper()
	var out []confLexeme
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == ';' || c == '{' || c == '}':
			out = append(out, confLexeme{punct: c})
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			for i++; ; {
				if i >= len(src) {
					t.Fatal("nginx.conf: quoted string not closed")
				}
				if src[i] == c {
					i++
					break
				}
				if src[i] == '\\' && i+1 < len(src) {
					switch n := src[i+1]; n {
					case '"', '\'', '\\':
						b.WriteByte(n)
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'n':
						b.WriteByte('\n')
					default:
						b.WriteByte('\\')
						b.WriteByte(n)
					}
					i += 2
					continue
				}
				b.WriteByte(src[i])
				i++
			}
			out = append(out, confLexeme{text: b.String()})
		default:
			start := i
			for i < len(src) && !strings.ContainsRune(" \t\r\n;}", rune(src[i])) {
				if src[i] == '{' {
					if i == start || src[i-1] != '$' {
						break
					}
					for i < len(src) && src[i] != '}' { // ${name}
						i++
					}
				}
				i++
			}
			out = append(out, confLexeme{text: src[start:i]})
		}
	}
	return out
}

// parseConf parses nginx configuration text into its directives.
func parseConf(t *testing.T, src string) []confDirective {
	t.Helper()
	lexemes := lexConf(t, src)
	next := 0
	var block func(nested bool) []confDirective
	block = func(nested bool) []confDirective {
		var out []confDirective
		var words []string
		for next < len(lexemes) {
			l := lexemes[next]
			next++
			switch l.punct {
			case ';':
				if len(words) == 0 {
					t.Fatal("nginx.conf: empty directive")
				}
				out = append(out, confDirective{name: words[0], args: words[1:]})
				words = nil
			case '{':
				if len(words) == 0 {
					t.Fatal("nginx.conf: block without a directive")
				}
				d := confDirective{name: words[0], args: words[1:]}
				words = nil
				d.children = block(true)
				out = append(out, d)
			case '}':
				if !nested || len(words) > 0 {
					t.Fatal("nginx.conf: unexpected }")
				}
				return out
			default:
				words = append(words, l.text)
			}
		}
		if nested || len(words) > 0 {
			t.Fatal("nginx.conf: block or directive not closed")
		}
		return out
	}
	return block(false)
}

func directivesNamed(ds []confDirective, name string) []confDirective {
	var out []confDirective
	for _, d := range ds {
		if d.name == name {
			out = append(out, d)
		}
	}
	return out
}

// modelRequest is one request as the edge receives it.
type modelRequest struct {
	port   string // listen port the request arrives on
	sni    string // TLS server name; empty on a plain listener
	line   string // request line as sent, without its line end
	host   string // Host header value
	noHost bool   // the request carries no Host header
	// routedBy, when set, is the request-line authority that selects the
	// server and $host, while $request still reads as line says.
	routedBy string
}

// modelResult is what the edge does with a modelRequest.
type modelResult struct {
	proxied  bool
	host     string // the location's proxy_set_header Host value for the request
	location string // selected location, as "<modifier> <path>"
	// stopped is what answered the request instead of proxying: a return
	// directive as written, or "bad request" (nginxURI), "default server",
	// "no matching location" or "location without proxy_pass".
	stopped string
}

type confRun struct {
	t      *testing.T
	req    modelRequest
	http   []confDirective
	server confDirective
	// requestURI is the request-target without the scheme and authority of
	// an absolute-form target; uri is nginxURI of its path.
	authority, requestURI, uri string
	vars, captures             map[string]string
}

// hostName lower-cases v, removes the last ":" and the digits after it when
// only digits follow it, then removes one trailing dot.
func hostName(v string) string {
	v = strings.ToLower(v)
	if i := strings.LastIndexByte(v, ':'); i >= 0 && strings.Trim(v[i+1:], "0123456789") == "" {
		v = v[:i]
	}
	return strings.TrimSuffix(v, ".")
}

var schemePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// nginxURI is the $uri that nginx makes of a request-target path: each
// percent escape decoded once, then runs of "/" merged and "." and ".."
// segments resolved on the decoded path, so a decoded "/" separates
// segments too. A last segment "." or ".." leaves a trailing "/". It
// reports false where nginx answers 400 instead: an escape that is not "%"
// and two hex digits, an escape that decodes to NUL, or a ".." above the
// root.
func nginxURI(path string) (string, bool) {
	decoded := make([]byte, 0, len(path))
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '%' {
			if i+2 >= len(path) {
				return "", false
			}
			v, e := strconv.ParseUint(path[i+1:i+3], 16, 8)
			if e != nil || v == 0 {
				return "", false
			}
			c = byte(v)
			i += 2
		}
		decoded = append(decoded, c)
	}
	var segments []string
	trailing := false
	parts := strings.Split(string(decoded), "/")
	for i, s := range parts[1:] {
		last := i == len(parts)-2
		switch s {
		case "", ".":
			trailing = last
		case "..":
			if len(segments) == 0 {
				return "", false
			}
			segments = segments[:len(segments)-1]
			trailing = last
		default:
			segments = append(segments, s)
			trailing = false
		}
	}
	uri := "/" + strings.Join(segments, "/")
	if trailing && len(segments) > 0 {
		uri += "/"
	}
	return uri, true
}

// runConf evaluates conf, a parsed nginx.conf, for req.
func runConf(t *testing.T, conf []confDirective, req modelRequest) modelResult {
	t.Helper()
	http := directivesNamed(conf, "http")
	if len(http) != 1 {
		t.Fatalf("nginx.conf has %d http blocks", len(http))
	}
	r := &confRun{t: t, req: req, http: http[0].children, vars: map[string]string{}, captures: map[string]string{}}
	// nginx splits the request line at runs of spaces.
	method, _, _ := strings.Cut(req.line, " ")
	rest := strings.TrimLeft(strings.TrimPrefix(req.line, method), " ")
	target, _, _ := strings.Cut(rest, " ")
	path := target
	if m := schemePrefix.FindString(target); m != "" {
		r.authority = target[len(m):]
		path = ""
		if i := strings.IndexAny(r.authority, "/?"); i >= 0 {
			r.authority, path = r.authority[:i], r.authority[i:]
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
	}
	if req.routedBy != "" {
		r.authority = req.routedBy
	}
	r.requestURI = path
	path, _, _ = strings.Cut(path, "?")
	var valid bool
	if r.uri, valid = nginxURI(path); !valid {
		return modelResult{stopped: "bad request"}
	}
	name := hostName(req.host)
	if r.authority != "" {
		name = hostName(r.authority)
	}
	if !r.selectServer(name) {
		return modelResult{stopped: "default server"}
	}
	if stop := r.rewrite(r.server.children); stop != "" {
		return modelResult{stopped: stop}
	}
	loc, where := r.selectLocation()
	if loc == nil {
		return modelResult{stopped: "no matching location"}
	}
	if stop := r.rewrite(loc.children); stop != "" {
		return modelResult{location: where, stopped: stop}
	}
	if len(directivesNamed(loc.children, "proxy_pass")) != 1 {
		return modelResult{location: where, stopped: "location without proxy_pass"}
	}
	// proxy_set_header is inherited from the enclosing level only when a
	// level sets none of its own.
	expr := ""
	for _, level := range [][]confDirective{r.http, r.server.children, loc.children} {
		if headers := directivesNamed(level, "proxy_set_header"); len(headers) > 0 {
			expr = ""
			for _, h := range headers {
				if len(h.args) == 2 && strings.EqualFold(h.args[0], "Host") {
					expr = h.args[1]
				}
			}
		}
	}
	if expr == "" {
		t.Fatalf("model: location %q has no proxy_set_header Host value", where)
	}
	return modelResult{proxied: true, host: r.value(expr), location: where}
}

func (r *confRun) selectServer(name string) bool {
	for _, s := range directivesNamed(r.http, "server") {
		listens := false
		for _, l := range directivesNamed(s.children, "listen") {
			if l.args[0] == r.req.port || strings.HasSuffix(l.args[0], ":"+r.req.port) {
				listens = true
			}
		}
		if !listens {
			continue
		}
		for _, n := range directivesNamed(s.children, "server_name") {
			for _, a := range n.args {
				if strings.EqualFold(a, name) {
					r.server = s
					return true
				}
			}
		}
	}
	return false
}

// selectLocation picks an exact location that matches the URI, otherwise
// the longest matching prefix location.
func (r *confRun) selectLocation() (*confDirective, string) {
	var best, exact *confDirective
	where, exactWhere, longest := "", "", -1
	for i, d := range r.server.children {
		if d.name != "location" {
			continue
		}
		modifier, path := "", d.args[len(d.args)-1]
		if len(d.args) == 2 {
			modifier = d.args[0]
		} else if len(d.args) != 1 {
			r.t.Fatalf("model: unsupported location %v", d.args)
		}
		switch modifier {
		case "=":
			if r.uri == path && exact == nil {
				exact, exactWhere = &r.server.children[i], "= "+path
			}
		case "", "^~":
			if strings.HasPrefix(r.uri, path) && len(path) > longest {
				best, where, longest = &r.server.children[i], strings.TrimSpace(modifier+" "+path), len(path)
			}
		default:
			r.t.Fatalf("model: unsupported location modifier %q", modifier)
		}
	}
	if exact != nil {
		return exact, exactWhere
	}
	return best, where
}

// rewrite runs one level's rewrite-phase directives in order and returns the
// return directive that answered the request, if any.
func (r *confRun) rewrite(level []confDirective) string {
	for _, d := range level {
		switch d.name {
		case "set":
			r.vars[strings.TrimPrefix(d.args[0], "$")] = r.value(d.args[1])
		case "return":
			return strings.TrimSpace("return " + strings.Join(d.args, " "))
		case "if":
			if r.condition(d.args) {
				if stop := r.rewrite(d.children); stop != "" {
					return stop
				}
			}
		case "rewrite", "break", "allow", "deny":
			r.t.Fatalf("model: unsupported %s %v", d.name, d.args)
		}
	}
	return ""
}

func (r *confRun) condition(raw []string) bool {
	args := []string{}
	for i, a := range raw {
		if i == 0 {
			a = strings.TrimPrefix(a, "(")
		}
		if i == len(raw)-1 {
			a = strings.TrimSuffix(a, ")")
		}
		if a != "" {
			args = append(args, a)
		}
	}
	switch {
	case len(args) == 1:
		v := r.value(args[0])
		return v != "" && v != "0"
	case len(args) == 3 && args[1] == "=":
		return r.value(args[0]) == r.value(args[2])
	case len(args) == 3 && args[1] == "!=":
		return r.value(args[0]) != r.value(args[2])
	}
	r.t.Fatalf("model: unsupported if condition %v", raw)
	return false
}

var confVariable = regexp.MustCompile(`\$(?:\{(\w+)\}|(\w+))`)

// value evaluates text with nginx variables in it.
func (r *confRun) value(text string) string {
	return confVariable.ReplaceAllStringFunc(text, func(m string) string {
		parts := confVariable.FindStringSubmatch(m)
		return r.variable(parts[1] + parts[2])
	})
}

func (r *confRun) variable(name string) string {
	if v, ok := r.captures[name]; ok {
		return v
	}
	if v, ok := r.vars[name]; ok {
		return v
	}
	switch name {
	case "request":
		return r.req.line
	case "host":
		if r.authority != "" {
			return hostName(r.authority)
		}
		if r.req.host != "" && !r.req.noHost {
			return hostName(r.req.host)
		}
		return directivesNamed(r.server.children, "server_name")[0].args[0]
	case "http_host":
		if r.req.noHost {
			return ""
		}
		return r.req.host
	case "ssl_server_name":
		return r.req.sni
	case "request_uri":
		return r.requestURI
	case "uri":
		return r.uri
	}
	for _, m := range directivesNamed(r.http, "map") {
		if len(m.args) == 2 && m.args[1] == "$"+name {
			return r.lookup(m)
		}
	}
	r.t.Fatalf("model: unsupported variable $%s", name)
	return ""
}

// lookup evaluates a map: exact keys first, without regard to case, then
// hostnames wildcards, then regular expressions in order, then the default.
func (r *confRun) lookup(m confDirective) string {
	key := r.value(m.args[0])
	hostnames, fallback := false, ""
	for _, e := range m.children {
		switch e.name {
		case "hostnames":
			hostnames = true
		case "default":
			fallback = e.args[0]
		case "include":
			r.t.Fatal("model: unsupported map include")
		}
	}
	if hostnames {
		key = strings.TrimSuffix(key, ".")
	}
	low := strings.ToLower(key)
	entries := []confDirective{}
	for _, e := range m.children {
		if len(e.args) == 1 && e.name != "default" {
			entries = append(entries, e)
		}
	}
	wildcard := func(k string) bool {
		return hostnames && (strings.HasPrefix(k, ".") || strings.HasPrefix(k, "*.") || strings.HasSuffix(k, ".*"))
	}
	for _, e := range entries {
		if k := strings.ToLower(e.name); !strings.HasPrefix(k, "~") && !wildcard(k) && k == low {
			return r.value(e.args[0])
		}
	}
	for _, e := range entries {
		k := strings.ToLower(e.name)
		if wildcard(k) && ((strings.HasPrefix(k, "*.") && strings.HasSuffix(low, k[1:])) ||
			(strings.HasPrefix(k, ".") && (strings.HasSuffix(low, k) || low == k[1:])) ||
			(strings.HasSuffix(k, ".*") && strings.HasPrefix(low, k[:len(k)-1]))) {
			return r.value(e.args[0])
		}
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.name, "~") {
			continue
		}
		pattern := e.name[1:]
		if strings.HasPrefix(pattern, "*") {
			pattern = "(?i)" + pattern[1:]
		}
		re := regexp.MustCompile(pattern)
		match := re.FindStringSubmatch(key)
		if match == nil {
			continue
		}
		// Captures stay set for the rest of the request, as in nginx.
		for i, v := range match {
			r.captures[strconv.Itoa(i)] = v
			if n := re.SubexpNames()[i]; n != "" {
				r.captures[n] = v
			}
		}
		return r.value(e.args[0])
	}
	return r.value(fallback)
}
