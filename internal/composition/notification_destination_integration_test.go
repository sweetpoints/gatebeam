//go:build integration

package composition

import (
	"context"
	"encoding/json"
	"fmt"
	"gatebeam/internal/integration/ingressaccess"
	"gatebeam/internal/integration/notificationaccess"
	"gatebeam/internal/modules/identity"
	"gatebeam/internal/modules/identity/infrastructure/credential"
	authHTTP "gatebeam/internal/modules/identity/transport/http"
	"gatebeam/internal/modules/ingress"
	ingressapp "gatebeam/internal/modules/ingress/application"
	ingressdomain "gatebeam/internal/modules/ingress/domain"
	"gatebeam/internal/modules/notification"
	app "gatebeam/internal/modules/notification/application"
	"gatebeam/internal/modules/notification/application/delivery"
	"gatebeam/internal/modules/notification/domain"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/secrets"
	"gatebeam/internal/platform/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// channelFixture drives the production API handler and the production worker
// delivery assembly against one database. Senders record the destination and
// secret they are handed and never leave the process.
type channelFixture struct {
	pool          *pgxpool.Pool
	worker        *secrets.Store
	workerFile    string
	deliveries    *delivery.Service
	sent          *sentSecrets
	owner, second *channelAdmin
	sites         *ingressapp.Service
}

type channelAdmin struct {
	f                     *channelFixture
	handler               http.Handler
	id, sid, cookie, csrf string
	seed                  string
}

// sentSecrets is the sender for every channel kind. It records each channel's
// id, kind, host and port, and the secret it is handed.
type sentSecrets struct {
	mu   sync.Mutex
	list []sentSecret
}
type sentSecret struct {
	channelID, kind, host string
	port                  int
	secret                string
}

func (s *sentSecrets) Send(_ context.Context, c domain.Channel, secret []byte, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, sentSecret{c.ID, c.Kind, c.Host, c.Port, string(secret)})
	return nil
}
func (s *sentSecrets) all() []sentSecret {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sentSecret{}, s.list...)
}

// smtpReceived lists the secrets handed to the SMTP sender for smtpHost:port.
func (s *sentSecrets) smtpReceived(port int) []string {
	var out []string
	for _, v := range s.all() {
		if v.kind == "smtp" && v.host == smtpHost && v.port == port {
			out = append(out, v.secret)
		}
	}
	return out
}

// newIdentity creates a role identity file and opens it.
func newIdentity(t *testing.T) (string, *secrets.Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identity")
	if e := secrets.EnsureIdentity(path); e != nil {
		t.Fatal(e)
	}
	s, e := secrets.New(path)
	if e != nil {
		t.Fatal(e)
	}
	return path, s
}

func newChannelFixture(t *testing.T) *channelFixture {
	t.Helper()
	p := testkit.Postgres(t)
	_, api := newIdentity(t)
	workerFile, worker := newIdentity(t)
	handler, e := newAPIHandlerWithPKI(p, api, nil, bootstrap.Config{NotificationRecipient: worker.Recipient()}, authHTTP.Config{Origin: "http://localhost"})
	if e != nil {
		t.Fatal(e)
	}
	catalog := &ingressaccess.Catalog{}
	access := identity.NewAccess(p, catalog)
	sites := ingress.New(p, ingressaccess.Authorizer{Identity: access})
	catalog.Ingress = sites
	security := &notificationaccess.Security{Access: access, Ingress: sites, Background: true}
	_, deliveries, e := notification.NewWorker(p, security, workerFile, worker.Recipient())
	if e != nil {
		t.Fatal(e)
	}
	f := &channelFixture{pool: p, worker: worker, workerFile: workerFile, deliveries: deliveries, sent: &sentSecrets{}, sites: sites}
	deliveries.Senders = map[string]app.Sender{"smtp": f.sent, "telegram": f.sent}
	f.owner = f.admin(t, api, handler, "first-admin")
	f.second = f.admin(t, api, handler, "second-admin")
	return f
}

func (f *channelFixture) admin(t *testing.T, api *secrets.Store, handler http.Handler, name string) *channelAdmin {
	t.Helper()
	ids := credential.New()
	uid, _ := ids.NewID()
	sid, _ := ids.NewID()
	cookie, _ := ids.Random()
	csrf, _ := ids.Random()
	key, e := totp.Generate(totp.GenerateOpts{Issuer: "gatebeam", AccountName: name})
	if e != nil {
		t.Fatal(e)
	}
	cipher, e := api.Seal("identity/totp/"+uid, []byte(key.Secret()))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(t.Context(), `INSERT INTO identity_accounts(id,name,state,auth_version,last_step,seed,invite_expires,locked_until,role) VALUES($1,$1,'active',1,-1,$2,'0001-01-01','0001-01-01','admin')`, uid, cipher); e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(t.Context(), `INSERT INTO identity_sessions(id,account_id,token_hash,csrf_hash,auth_version,expires) VALUES($1,$2,$3,$4,1,now()+interval '1 hour')`, sid, uid, ids.Digest(cookie), ids.Digest(csrf)); e != nil {
		t.Fatal(e)
	}
	return &channelAdmin{f: f, handler: handler, id: uid, sid: sid, cookie: cookie, csrf: csrf, seed: key.Secret()}
}

// proof returns a TOTP code the next write accepts.
func (a *channelAdmin) proof(t *testing.T) string {
	t.Helper()
	if _, e := a.f.pool.Exec(t.Context(), `UPDATE identity_accounts SET last_step=-1 WHERE id=$1`, a.id); e != nil {
		t.Fatal(e)
	}
	code, e := totp.GenerateCode(a.seed, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return code
}

func (a *channelAdmin) request(t *testing.T, method, path string, value any) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(value)
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://localhost")
	req.Header.Set("X-CSRF-Token", a.csrf)
	req.AddCookie(&http.Cookie{Name: "gatebeam-dev", Value: a.cookie})
	res := httptest.NewRecorder()
	a.handler.ServeHTTP(res, req)
	return res
}

// save sends PUT /alert-channels; an empty secret is left out of the body.
func (a *channelAdmin) save(t *testing.T, channel map[string]any, expected int64, secret string) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"channel": channel, "expected_revision": expected, "totp": a.proof(t)}
	if secret != "" {
		body["secret"] = secret
	}
	return a.request(t, "PUT", "/alert-channels", body)
}

func (a *channelAdmin) create(t *testing.T, channel map[string]any, secret string) app.Channel {
	t.Helper()
	res := a.save(t, channel, 0, secret)
	if res.Code != 200 {
		t.Fatal("create channel", res.Code, res.Body.String())
	}
	var out app.Channel
	if e := json.Unmarshal(res.Body.Bytes(), &out); e != nil || out.ID == "" || out.OwnerID != a.id {
		t.Fatal("create response", res.Body.String(), e)
	}
	return out
}

// queueTest queues a channel test through the API.
func (a *channelAdmin) queueTest(t *testing.T, id string) {
	t.Helper()
	if res := a.request(t, "POST", "/alert-channels/"+id+"/test", map[string]string{"totp": a.proof(t)}); res.Code != 202 {
		t.Fatal("queue channel test", res.Code, res.Body.String())
	}
}

func (a *channelAdmin) site(t *testing.T, name string) string {
	t.Helper()
	actor := ingressapp.ActorRef{UserID: a.id, CredentialKind: "session", CredentialID: a.sid, AuthVersion: 1}
	site, e := a.f.sites.CreateSite(t.Context(), actor, ingressapp.CreateSite{Name: name, Config: ingressdomain.SiteConfig{Enabled: true, Domains: []string{name + ".example.test"}}})
	if e != nil {
		t.Fatal(e)
	}
	return site.ID
}

type storedChannel struct {
	owner    string
	revision int64
	metadata string
	secret   string
}

func (f *channelFixture) stored(t *testing.T, id string) storedChannel {
	t.Helper()
	var s storedChannel
	if e := f.pool.QueryRow(t.Context(), `SELECT owner_id,revision,metadata::text,encode(secret,'hex') FROM notification_channels WHERE id=$1`, id).Scan(&s.owner, &s.revision, &s.metadata, &s.secret); e != nil {
		t.Fatal(e)
	}
	return s
}

func (f *channelFixture) updates(t *testing.T) int {
	t.Helper()
	var n int
	if e := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit WHERE action='notification.channel.updated'`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// open opens a stored channel secret with the worker identity under label.
func (f *channelFixture) open(t *testing.T, id, label string) (string, error) {
	t.Helper()
	var cipher []byte
	if e := f.pool.QueryRow(t.Context(), `SELECT secret FROM notification_channels WHERE id=$1`, id).Scan(&cipher); e != nil {
		t.Fatal(e)
	}
	plain, e := f.worker.Open(label, cipher)
	return string(plain), e
}

func (f *channelFixture) step(t *testing.T) {
	t.Helper()
	if e := f.deliveries.Step(t.Context()); e != nil {
		t.Fatal(e)
	}
}

// deliveryStatuses lists the status of every delivery queued for a channel, in
// alphabetical order.
func (f *channelFixture) deliveryStatuses(t *testing.T, id string) []string {
	t.Helper()
	rows, e := f.pool.Query(t.Context(), `SELECT status FROM notification_deliveries WHERE channel_id=$1 ORDER BY status`, id)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if e = rows.Scan(&s); e != nil {
			t.Fatal(e)
		}
		out = append(out, s)
	}
	return out
}

// smtpHost is the host of every SMTP channel the tests save; ports tell their
// destinations apart.
const smtpHost = "mail.example.test"

func smtpChannelBody(port int) map[string]any {
	return map[string]any{"kind": "smtp", "enabled": true, "system": true, "recipient": "ops@example.test", "host": smtpHost, "port": port, "tls_mode": "implicit", "username": "alerts", "from": "notify@example.test"}
}

func telegramChannelBody(recipient string) map[string]any {
	return map[string]any{"kind": "telegram", "enabled": true, "system": true, "recipient": recipient}
}

func withID(body map[string]any, id string) map[string]any {
	out := maps.Clone(body)
	out["id"] = id
	return out
}

func TestChannelDestinationChangeWithoutSecretIsRejectedForEveryAdministrator(t *testing.T) {
	f := newChannelFixture(t)
	body := smtpChannelBody(2525)
	created := f.owner.create(t, body, "smtp-password-one")
	telegramBody := telegramChannelBody("123456")
	telegram := f.owner.create(t, telegramBody, "123:telegram-token-one")
	cases := map[string]struct {
		id     string
		change func(map[string]any) map[string]any
	}{
		"kind":     {created.ID, func(c map[string]any) map[string]any { c["kind"] = "telegram"; return c }},
		"host":     {created.ID, func(c map[string]any) map[string]any { c["host"] = "mail2.example.test"; return c }},
		"port":     {created.ID, func(c map[string]any) map[string]any { c["port"] = 2526; return c }},
		"tls_mode": {created.ID, func(c map[string]any) map[string]any { c["tls_mode"] = "starttls"; return c }},
		"username": {created.ID, func(c map[string]any) map[string]any { c["username"] = "alerts-two"; return c }},
		"telegram kind": {telegram.ID, func(map[string]any) map[string]any {
			return withID(smtpChannelBody(2525), telegram.ID)
		}},
	}
	for _, actor := range []*channelAdmin{f.owner, f.second} {
		for name, tc := range cases {
			start := body
			if tc.id == telegram.ID {
				start = telegramBody
			}
			before, updates := f.stored(t, tc.id), f.updates(t)
			res := actor.save(t, tc.change(withID(start, tc.id)), before.revision, "")
			if res.Code != 400 || !strings.Contains(res.Body.String(), `"invalid_request"`) {
				t.Errorf("%s change without a secret by %s: %d %s", name, actor.id, res.Code, res.Body.String())
			}
			if after := f.stored(t, tc.id); after != before {
				t.Errorf("%s change without a secret altered the stored channel", name)
			}
			if f.updates(t) != updates {
				t.Errorf("%s change without a secret wrote an audit event", name)
			}
		}
	}
}

func TestChannelDestinationChangeWithNewSecretSealsItForTheNewDestination(t *testing.T) {
	f := newChannelFixture(t)
	for i, actor := range []*channelAdmin{f.owner, f.second} {
		firstPort, nextPort := 2600+2*i, 2601+2*i
		oldSecret, newSecret := fmt.Sprintf("smtp-password-%d-old", i), fmt.Sprintf("smtp-password-%d-new", i)
		created := f.owner.create(t, smtpChannelBody(firstPort), oldSecret)
		before := f.stored(t, created.ID)
		res := actor.save(t, withID(smtpChannelBody(nextPort), created.ID), created.Revision, newSecret)
		if res.Code != 200 {
			t.Fatal("destination change with a new secret", res.Code, res.Body.String())
		}
		after := f.stored(t, created.ID)
		if after.owner != f.owner.id || after.revision != created.Revision+1 {
			t.Fatalf("owner or revision changed: %+v", after)
		}
		if after.secret == before.secret {
			t.Fatal("previous ciphertext kept for the new destination")
		}
		var stored domain.Channel
		if e := json.Unmarshal([]byte(after.metadata), &stored); e != nil {
			t.Fatal(e)
		}
		if plain, e := f.open(t, created.ID, stored.Destination().SecretLabel(created.ID)); e != nil || plain != newSecret {
			t.Fatal("worker cannot open the new secret for the new destination", e)
		}
		previous := stored
		previous.Port = firstPort
		if _, e := f.open(t, created.ID, previous.Destination().SecretLabel(created.ID)); e == nil {
			t.Fatal("new secret opens for the previous destination")
		}
		f.owner.queueTest(t, created.ID)
		f.step(t)
		if got := f.sent.smtpReceived(nextPort); len(got) != 1 || got[0] != newSecret {
			t.Fatalf("new destination received %q", got)
		}
		if got := f.sent.smtpReceived(firstPort); len(got) != 0 {
			t.Fatalf("previous destination received %q", got)
		}
	}
}

// keepsSecret saves body without a secret as actor and asserts that the write
// succeeds, advances the revision and keeps the owner and the ciphertext.
func (f *channelFixture) keepsSecret(t *testing.T, actor *channelAdmin, body map[string]any) {
	t.Helper()
	before := f.stored(t, body["id"].(string))
	res := actor.save(t, body, before.revision, "")
	if res.Code != 200 {
		t.Fatal("edit without a secret", res.Code, res.Body.String())
	}
	after := f.stored(t, body["id"].(string))
	if after.revision != before.revision+1 || after.owner != before.owner || after.secret != before.secret {
		t.Fatalf("edit without a secret: revision %d->%d, owner %s->%s, ciphertext kept %v", before.revision, after.revision, before.owner, after.owner, after.secret == before.secret)
	}
}

func TestMetadataEditsByAnotherAdministratorKeepTheChannelSecret(t *testing.T) {
	f := newChannelFixture(t)
	first, second := f.owner.site(t, "first"), f.owner.site(t, "second")
	body := smtpChannelBody(2525)
	body["system"], body["site_ids"] = false, []string{first}
	created := f.owner.create(t, body, "smtp-password-kept")
	body = withID(body, created.ID)
	for _, edit := range []func(map[string]any){
		func(c map[string]any) { c["recipient"] = "team@example.test" },
		func(c map[string]any) { c["from"] = "alerts@example.test" },
		func(c map[string]any) { c["site_ids"] = []string{second} },
		func(c map[string]any) { c["system"], c["site_ids"] = true, []string{} },
		func(c map[string]any) { c["system"], c["site_ids"] = false, []string{first, second} },
		func(c map[string]any) { c["enabled"] = false },
		func(c map[string]any) { c["enabled"] = true },
	} {
		edit(body)
		f.keepsSecret(t, f.second, body)
	}
	if stored := f.stored(t, created.ID); stored.owner != f.owner.id {
		t.Fatal("owner changed", stored.owner)
	}
	f.second.queueTest(t, created.ID)
	f.step(t)
	if got := f.sent.smtpReceived(2525); len(got) != 1 || got[0] != "smtp-password-kept" {
		t.Fatalf("destination received %q", got)
	}
}

func TestTelegramChannelEditsIgnoreSMTPFields(t *testing.T) {
	f := newChannelFixture(t)
	documented := telegramChannelBody("123456")
	console := maps.Clone(documented)
	maps.Copy(console, map[string]any{"host": "", "port": 587, "tls_mode": "starttls", "username": "", "from": ""})

	// A channel stored in the documented shape, edited in the console shape.
	created := f.owner.create(t, documented, "123:telegram-token-a")
	edit := withID(console, created.ID)
	edit["enabled"] = false
	f.keepsSecret(t, f.second, edit)

	// A channel stored in the console shape, edited in the documented shape.
	created = f.owner.create(t, console, "123:telegram-token-b")
	edit = withID(documented, created.ID)
	edit["enabled"] = false
	f.keepsSecret(t, f.second, edit)
	edit["recipient"] = "654321"
	f.keepsSecret(t, f.second, edit)

	// SMTP fields on a Telegram channel are accepted; a later change of kind
	// still needs a new secret, from any administrator.
	created = f.owner.create(t, documented, "123:telegram-token-c")
	edit = withID(documented, created.ID)
	edit["host"], edit["port"] = smtpHost, 2525
	f.keepsSecret(t, f.second, edit)
	edit["kind"], edit["tls_mode"], edit["from"] = "smtp", "implicit", "notify@example.test"
	for _, actor := range []*channelAdmin{f.second, f.owner} {
		before := f.stored(t, created.ID)
		if res := actor.save(t, edit, before.revision, ""); res.Code != 400 {
			t.Fatal("kind change without a secret", res.Code, res.Body.String())
		}
		if f.stored(t, created.ID) != before {
			t.Fatal("rejected kind change altered the stored channel")
		}
	}
}

// setMetadata changes stored channel metadata in place, keeping the stored
// ciphertext.
func (f *channelFixture) setMetadata(t *testing.T, id string, change map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(change)
	if _, e := f.pool.Exec(t.Context(), `UPDATE notification_channels SET metadata=metadata||$2::jsonb WHERE id=$1`, id, raw); e != nil {
		t.Fatal(e)
	}
}

func TestDeliveryOpensSecretOnlyForItsStoredDestination(t *testing.T) {
	f := newChannelFixture(t)

	smtp := f.owner.create(t, smtpChannelBody(2525), "smtp-password-first")
	f.owner.queueTest(t, smtp.ID)
	f.step(t)
	if got := f.sent.smtpReceived(2525); len(got) != 1 || got[0] != "smtp-password-first" {
		t.Fatalf("fixture: destination received %q", got)
	}
	f.setMetadata(t, smtp.ID, map[string]any{"port": 2526})
	f.owner.queueTest(t, smtp.ID)
	f.step(t)

	telegram := f.owner.create(t, telegramChannelBody("123456"), "123:telegram-token-stored")
	moved := smtpChannelBody(2526)
	delete(moved, "enabled")
	delete(moved, "system")
	f.setMetadata(t, telegram.ID, moved)
	f.owner.queueTest(t, telegram.ID)
	f.step(t)

	source := f.owner.create(t, smtpChannelBody(2527), "smtp-password-third")
	copied := uuid.NewString()
	if _, e := f.pool.Exec(t.Context(), `INSERT INTO notification_channels(id,owner_id,revision,enabled,metadata,secret) SELECT $2,owner_id,1,enabled,metadata,secret FROM notification_channels WHERE id=$1`, source.ID, copied); e != nil {
		t.Fatal(e)
	}
	f.owner.queueTest(t, copied)
	f.step(t)

	if got := f.sent.all(); len(got) != 1 || got[0].channelID != smtp.ID {
		t.Fatalf("senders were handed %+v", got)
	}
	for id, want := range map[string]string{smtp.ID: "pending,sent", telegram.ID: "pending", copied: "pending"} {
		if got := strings.Join(f.deliveryStatuses(t, id), ","); got != want {
			t.Errorf("deliveries of %s: %s, want %s", id, got, want)
		}
	}
}
