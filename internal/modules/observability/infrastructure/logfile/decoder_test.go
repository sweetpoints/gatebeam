package logfile

import (
	"fmt"
	"gatebeam/internal/modules/observability/domain"
	"strings"
	"testing"
	"time"
)

func TestWhitelistAndSchema(t *testing.T) {
	line := `{"schema_version":1,"site_id":"11111111-1111-4111-8111-111111111111","request_id":"0123456789abcdef0123456789abcdef","time":"2026-11-07T00:00:00Z","route":"0","method":"GET","status":200,"bytes_sent":20,"request_time":"0.012","path":"/secret?token=SECRET","cookie":"SECRET","authorization":"Bearer SECRET","body":"4111111111111111","signature":"SECRET","query":"token=SECRET"}`
	e, reason := decode([]byte(line))
	if reason != "" || e.Micros != 12000 || e.Route != "0" {
		t.Fatalf("valid whitelist observation rejected: %+v %s", e, reason)
	}
	if strings.Contains(fmt.Sprint(e), "SECRET") || strings.Contains(fmt.Sprint(e), "4111111111111111") {
		t.Fatal("unlisted wire fields escaped into typed event")
	}
	longPattern := strings.Repeat("a", 2047)
	extended := strings.TrimSuffix(line, "}") + `,"path_pattern":"/` + longPattern + `"}`
	if _, reason := decode([]byte(extended)); reason != "" {
		t.Fatal("valid maximum configured path rejected", reason)
	}
	for _, p := range []struct{ old, new string }{{`"schema_version":1`, `"schema_version":2`}, {`"route":"0"`, `"route":"secret"`}, {`"request_time":"0.012"`, `"request_time":"NaN"`}} {
		if _, r := decode([]byte(strings.Replace(line, p.old, p.new, 1))); r == "" {
			t.Fatal("unsafe observation accepted")
		}
	}
}

func TestWireDecodeRejectsSchemaAndMalformedFieldsWithoutPayload(t *testing.T) {
	line := `{"schema_version":1,"site_id":"11111111-1111-4111-8111-111111111111","request_id":"0123456789abcdef0123456789abcdef","time":"2026-11-07T00:00:00Z","route":"0","method":"GET","status":200,"bytes_sent":20,"request_time":"0.012"}`
	cases := []struct{ line, reason string }{{strings.Replace(line, `"schema_version":1`, `"schema_version":9`, 1), "schema"}, {`{"schema_version":1,"body":"SECRET"`, "invalid"}, {strings.Replace(line, `2026-11-07T00:00:00Z`, `SECRET`, 1), "invalid"}, {strings.Replace(line, `"0.012"`, `"Infinity"`, 1), "invalid"}, {strings.Replace(line, `"0.012"`, `"secret"`, 1), "invalid"}, {strings.Repeat("X", domain.MaxLine+1), "invalid"}}
	for _, c := range cases {
		event, reason := decode([]byte(c.line))
		if reason != c.reason || event != (domain.Event{}) {
			t.Fatalf("unsafe decoder result: reason=%s", reason)
		}
	}
	event, reason := decode([]byte(strings.Replace(line, `"GET"`, `"SECRET"`, 1)))
	if reason != "" || event.Method != "OTHER" {
		t.Fatal("unknown method not sanitized", reason)
	}
}

// edgeLine has every field of the compiled edge log format, with an empty site_id.
const edgeLine = `{"schema_version":1,"site_id":"","request_id":"0123456789abcdef0123456789abcdef","time":"2026-11-07T01:00:00+01:00","method":"GET","path_pattern":"/","route":"default","config_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","target_id":"","upstream_outcome":"none","rate_req":"","rate_conn":"","status":200,"bytes_sent":0,"request_time":"0.000"}`

func TestDecodeTreatsEmptyAndManagementSiteAsUnattributed(t *testing.T) {
	at := time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)
	for _, site := range []string{`""`, `"management"`} {
		line := strings.Replace(edgeLine, `"site_id":""`, `"site_id":`+site, 1)
		event, reason := decode([]byte(line))
		if reason != "unattributed" || event != (domain.Event{Time: at}) {
			t.Fatalf("site_id %s: reason=%q event=%+v, want unattributed with only the line's UTC time", site, reason, event)
		}
	}
}

func TestDecodeRejectsMalformedLines(t *testing.T) {
	management := strings.Replace(edgeLine, `"site_id":""`, `"site_id":"management"`, 1)
	cases := []struct{ name, line, reason string }{
		{"site_id Management", strings.Replace(edgeLine, `"site_id":""`, `"site_id":"Management"`, 1), "invalid"},
		{"site_id -", strings.Replace(edgeLine, `"site_id":""`, `"site_id":"-"`, 1), "invalid"},
		{"site_id space", strings.Replace(edgeLine, `"site_id":""`, `"site_id":" "`, 1), "invalid"},
		{"invalid JSON", strings.TrimSuffix(edgeLine, "}"), "invalid"},
		{"schema_version 2", strings.Replace(edgeLine, `"schema_version":1`, `"schema_version":2`, 1), "schema"},
		{"no site_id key", strings.Replace(edgeLine, `"site_id":"",`, ``, 1), "invalid"},
		{"site_id null", strings.Replace(edgeLine, `"site_id":""`, `"site_id":null`, 1), "invalid"},
		{"empty site_id with bad request_id", strings.Replace(edgeLine, `"request_id":"0123456789abcdef0123456789abcdef"`, `"request_id":"0123"`, 1), "invalid"},
		{"management with bad config_id", strings.Replace(management, `"config_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`, `"config_id":"0123"`, 1), "invalid"},
	}
	for _, c := range cases {
		event, reason := decode([]byte(c.line))
		if reason != c.reason || event != (domain.Event{}) {
			t.Errorf("%s: reason=%q event=%+v, want reason %q and no event", c.name, reason, event, c.reason)
		}
	}
}
