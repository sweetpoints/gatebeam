//go:build integration

package composition

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"gatebeam/internal/modules/notification/domain"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/secrets"
	deploymentfixture "gatebeam/tests/fixtures/deployment"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"maps"
	"slices"
	"strings"
	"testing"
)

// workerRole is a worker-mode configuration for the fixture's notification
// identity, sealing to recipients, with runtime protocol 1 so the role-history
// gate checks every stored ciphertext.
func (f *channelFixture) workerRole(t *testing.T, identityFile string, recipients ...string) bootstrap.Config {
	t.Helper()
	provider, p := newIdentity(t)
	if len(recipients) == 0 {
		recipients = []string{f.worker.Recipient()}
	}
	return bootstrap.Config{Mode: "worker", RuntimeProtocol: 1, CertificateProviderIdentityFile: provider, NotificationIdentityFile: identityFile, EncryptionRecipients: secrets.RolePolicy{"provider": {p.Recipient()}, "notification": recipients}}
}

// legacyRow stores a channel whose secret is sealed under the legacy label
// that earlier releases wrote.
func (f *channelFixture) legacyRow(t *testing.T, body map[string]any, secret string) string {
	t.Helper()
	id := uuid.NewString()
	metadata := withID(body, id)
	metadata["owner_id"], metadata["revision"] = f.owner.id, 1
	raw, _ := json.Marshal(metadata)
	cipher, e := f.worker.Seal(domain.LegacySecretLabel(id), []byte(secret))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(t.Context(), `INSERT INTO notification_channels(id,owner_id,revision,enabled,metadata,secret) VALUES($1,$2,1,true,$3,$4)`, id, f.owner.id, raw, cipher); e != nil {
		t.Fatal(e)
	}
	return id
}

// ciphertexts reads every stored channel secret by row key.
func (f *channelFixture) ciphertexts(t *testing.T) map[string]string {
	t.Helper()
	rows, e := f.pool.Query(t.Context(), `SELECT id,secret FROM notification_channels`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var cipher []byte
		if e = rows.Scan(&id, &cipher); e != nil {
			t.Fatal(e)
		}
		out[id] = string(cipher)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// rewrapPool connects with only the notification rewrap maintenance login's
// privileges.
func (f *channelFixture) rewrapPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	role := deploymentfixture.ApplyRoles(t, f.pool, suffix)["fixture_notification_rewrap"]
	schema := f.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if _, e := f.pool.Exec(t.Context(), "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	cfg := f.pool.Config().Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, e := c.Exec(ctx, "SET ROLE "+pgx.Identifier{role}.Sanitize())
		return e
	}
	p, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.Close)
	return p
}

func sortedIDs(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func legacyReport(t *testing.T, out map[string]any) (int, []string) {
	t.Helper()
	n, ok := out["notification_legacy"].(int)
	ids, idsOK := out["notification_legacy_ids"].([]string)
	if !ok || !idsOK || ids == nil {
		t.Fatalf("verify-role output: %#v", out)
	}
	return n, ids
}

func TestLegacyLabelSecretsAreReportedAndBoundToTheirDestination(t *testing.T) {
	f := newChannelFixture(t)
	first := f.legacyRow(t, smtpChannelBody(2525), "smtp-password-first")
	second := f.legacyRow(t, telegramChannelBody("123456"), "123:telegram-token")
	bound := f.owner.create(t, smtpChannelBody(2525), "smtp-password-bound")
	cfg := f.workerRole(t, f.workerFile)

	// Verification and the worker gate accept both label forms.
	if e := verifyRoleHistory(t.Context(), cfg, f.pool); e != nil {
		t.Fatal("worker gate", e)
	}
	out, e := maintainRoleSecrets(t.Context(), f.pool, cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	if n, ids := legacyReport(t, out); out["notification"] != 3 || n != 2 || !slices.Equal(ids, sortedIDs(first, second)) {
		t.Fatalf("verify-role output: %#v", out)
	}

	// Delivery does not use a secret under the legacy label.
	f.owner.queueTest(t, first)
	f.owner.queueTest(t, second)
	f.step(t)
	if got := f.sent.all(); len(got) != 0 {
		t.Fatalf("legacy-label secret delivered: %+v", got)
	}
	for _, id := range []string{first, second} {
		if got := f.deliveryStatuses(t, id); !slices.Equal(got, []string{"pending"}) {
			t.Fatal("delivery recorded", got)
		}
	}

	// Binding changes nothing while any row opens under neither label.
	unreadable := uuid.NewString()
	if _, e = f.pool.Exec(t.Context(), `INSERT INTO notification_channels(id,owner_id,revision,enabled,metadata,secret) VALUES($1,$2,1,false,'{}','\x00')`, unreadable, f.owner.id); e != nil {
		t.Fatal(e)
	}
	before := f.ciphertexts(t)
	if _, e = bindNotificationSecrets(t.Context(), f.rewrapPool(t), cfg); e == nil || !strings.Contains(e.Error(), unreadable) {
		t.Fatal("binding with an unreadable row", e)
	}
	if after := f.ciphertexts(t); !maps.Equal(before, after) {
		t.Fatal("failed binding changed stored ciphertext")
	}
	if _, e = f.pool.Exec(t.Context(), `DELETE FROM notification_channels WHERE id=$1`, unreadable); e != nil {
		t.Fatal(e)
	}

	// Binding needs the notification identity.
	other, otherStore := newIdentity(t)
	if _, e = bindNotificationSecrets(t.Context(), f.rewrapPool(t), f.workerRole(t, other, otherStore.Recipient(), f.worker.Recipient())); e == nil {
		t.Fatal("binding without the notification identity")
	}

	// Binding with the rewrap maintenance login reseals legacy-label rows only.
	rewrap := f.rewrapPool(t)
	before = f.ciphertexts(t)
	if n, e := bindNotificationSecrets(t.Context(), rewrap, cfg); e != nil || n["notification_bound"] != 2 {
		t.Fatal("binding", n, e)
	}
	after := f.ciphertexts(t)
	if after[bound.ID] != before[bound.ID] || after[first] == before[first] || after[second] == before[second] {
		t.Fatal("binding resealed the wrong rows")
	}
	out, e = maintainRoleSecrets(t.Context(), f.pool, cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	if n, ids := legacyReport(t, out); out["notification"] != 3 || n != 0 || len(ids) != 0 {
		t.Fatalf("verify-role output after binding: %#v", out)
	}
	f.owner.queueTest(t, first)
	f.owner.queueTest(t, second)
	f.step(t)
	if got := f.sent.smtpReceived(2525); len(got) != 1 || got[0] != "smtp-password-first" {
		t.Fatalf("bound secret delivered as %q", got)
	}
	if !slices.Contains(f.sent.all(), sentSecret{channelID: second, kind: "telegram", secret: "123:telegram-token"}) {
		t.Fatalf("bound Telegram secret not delivered: %+v", f.sent.all())
	}

	// A second run changes nothing.
	if n, e := bindNotificationSecrets(t.Context(), rewrap, cfg); e != nil || n["notification_bound"] != 0 {
		t.Fatal("second binding", n, e)
	}
	if !maps.Equal(after, f.ciphertexts(t)) {
		t.Fatal("second binding changed stored ciphertext")
	}
}

func TestRoleRewrapKeepsEachChannelSecretLabelForm(t *testing.T) {
	f := newChannelFixture(t)
	bound := f.owner.create(t, smtpChannelBody(2525), "smtp-password-bound")
	legacy := f.legacyRow(t, telegramChannelBody("123456"), "123:telegram-token")
	replicaFile, replica := newIdentity(t)
	recipients := []string{f.worker.Recipient(), replica.Recipient()}
	if out, e := maintainRoleSecrets(t.Context(), f.pool, f.workerRole(t, f.workerFile, recipients...), false); e != nil || out["notification"] != 2 {
		t.Fatal("rewrap", out, e)
	}
	out, e := maintainRoleSecrets(t.Context(), f.pool, f.workerRole(t, replicaFile, recipients...), true)
	if e != nil {
		t.Fatal("replica verification", e)
	}
	if n, ids := legacyReport(t, out); out["notification"] != 2 || n != 1 || !slices.Equal(ids, []string{legacy}) {
		t.Fatalf("replica verify-role output: %#v", out)
	}
	var stored domain.Channel
	if e = json.Unmarshal([]byte(f.stored(t, bound.ID).metadata), &stored); e != nil {
		t.Fatal(e)
	}
	ciphers := f.ciphertexts(t)
	if plain, e := replica.Open(stored.Destination().SecretLabel(bound.ID), []byte(ciphers[bound.ID])); e != nil || string(plain) != "smtp-password-bound" {
		t.Fatal("replica cannot open the bound row under its destination", e)
	}
	if _, e = replica.Open(domain.LegacySecretLabel(bound.ID), []byte(ciphers[bound.ID])); e == nil {
		t.Fatal("bound row resealed under the legacy label")
	}
	if _, e = replica.Open(domain.LegacySecretLabel(legacy), []byte(ciphers[legacy])); e != nil {
		t.Fatal("legacy-label row changed form", e)
	}
	f.owner.queueTest(t, bound.ID)
	f.step(t)
	if got := f.sent.smtpReceived(2525); len(got) != 1 || got[0] != "smtp-password-bound" {
		t.Fatalf("bound channel delivered %q", got)
	}

	// With every row bound, rewrap and verification report none under the
	// legacy label.
	if _, e = bindNotificationSecrets(t.Context(), f.pool, f.workerRole(t, f.workerFile, recipients...)); e != nil {
		t.Fatal(e)
	}
	if _, e = maintainRoleSecrets(t.Context(), f.pool, f.workerRole(t, f.workerFile, recipients...), false); e != nil {
		t.Fatal(e)
	}
	out, e = maintainRoleSecrets(t.Context(), f.pool, f.workerRole(t, replicaFile, recipients...), true)
	if e != nil {
		t.Fatal(e)
	}
	if n, ids := legacyReport(t, out); n != 0 || len(ids) != 0 {
		t.Fatalf("verify-role output with every row bound: %#v", out)
	}
}

func TestStoredDestinationChangedWithoutNewSecretFailsRoleMaintenanceUntilReentered(t *testing.T) {
	f := newChannelFixture(t)
	const firstPort, secondPort, otherPort, movedPort = 2525, 2526, 2527, 2528
	legacy := f.legacyRow(t, telegramChannelBody("123456"), "123:telegram-token")
	untouched := f.owner.create(t, telegramChannelBody("654321"), "123:telegram-token-bound")
	first := f.owner.create(t, smtpChannelBody(firstPort), "smtp-password-first")
	second := f.owner.create(t, smtpChannelBody(secondPort), "smtp-password-second")
	f.setMetadata(t, first.ID, map[string]any{"port": otherPort})
	f.setMetadata(t, second.ID, map[string]any{"port": movedPort})
	cfg := f.workerRole(t, f.workerFile)
	named := strings.Join(sortedIDs(first.ID, second.ID), ", ")
	before := f.ciphertexts(t)
	checkError := func(operation string, e error) {
		t.Helper()
		if e == nil {
			t.Fatalf("%s succeeded", operation)
		}
		message := e.Error()
		if !strings.Contains(message, named) || strings.Contains(message, legacy) || strings.Contains(message, untouched.ID) {
			t.Fatalf("%s error names the wrong channels: %s", operation, message)
		}
		for _, secret := range []string{"smtp-password", "telegram-token", "notification/channel"} {
			if strings.Contains(message, secret) {
				t.Fatalf("%s error carries secret material: %s", operation, message)
			}
		}
		for _, cipher := range before {
			if strings.Contains(message, cipher) || strings.Contains(message, hex.EncodeToString([]byte(cipher))) {
				t.Fatalf("%s error carries ciphertext: %s", operation, message)
			}
		}
	}
	_, e := maintainRoleSecrets(t.Context(), f.pool, cfg, true)
	checkError("verify-role", e)
	if e = verifyRoleHistory(t.Context(), cfg, f.pool); e == nil || strings.Contains(e.Error(), first.ID) || strings.Contains(e.Error(), second.ID) {
		t.Fatal("worker gate passed or named channels:", e)
	}
	_, e = maintainRoleSecrets(t.Context(), f.pool, cfg, false)
	checkError("rewrap-role", e)
	_, e = bindNotificationSecrets(t.Context(), f.pool, cfg)
	checkError("bind-notification-secrets", e)
	if !maps.Equal(before, f.ciphertexts(t)) {
		t.Fatal("failed maintenance changed stored ciphertext")
	}
	if _, e = f.open(t, legacy, domain.LegacySecretLabel(legacy)); e != nil {
		t.Fatal("legacy-label row changed form", e)
	}

	// Recovery with the intended destination restored in the same request.
	if res := f.owner.save(t, withID(smtpChannelBody(firstPort), first.ID), f.stored(t, first.ID).revision, "smtp-password-first-new"); res.Code != 200 {
		t.Fatal("recovery with restored destination", res.Code, res.Body.String())
	}
	f.owner.queueTest(t, first.ID)
	f.step(t)
	if got := f.sent.smtpReceived(firstPort); len(got) != 1 || got[0] != "smtp-password-first-new" {
		t.Fatalf("restored destination received %q", got)
	}
	if got := f.sent.smtpReceived(otherPort); len(got) != 0 {
		t.Fatalf("changed destination received %q", got)
	}

	// Recovery at a stored destination confirmed as intended.
	if res := f.owner.save(t, withID(smtpChannelBody(movedPort), second.ID), f.stored(t, second.ID).revision, "smtp-password-second-new"); res.Code != 200 {
		t.Fatal("recovery at confirmed destination", res.Code, res.Body.String())
	}
	f.owner.queueTest(t, second.ID)
	f.step(t)
	if got := f.sent.smtpReceived(movedPort); len(got) != 1 || got[0] != "smtp-password-second-new" {
		t.Fatalf("confirmed destination received %q", got)
	}

	out, e := maintainRoleSecrets(t.Context(), f.pool, cfg, true)
	if e != nil {
		t.Fatal("verify-role after recovery", e)
	}
	if n, ids := legacyReport(t, out); n != 1 || !slices.Equal(ids, []string{legacy}) {
		t.Fatalf("verify-role output after recovery: %#v", out)
	}
	if e = verifyRoleHistory(t.Context(), cfg, f.pool); e != nil {
		t.Fatal("worker gate after recovery", e)
	}
	if _, e = maintainRoleSecrets(t.Context(), f.pool, cfg, false); e != nil {
		t.Fatal("rewrap-role after recovery", e)
	}
	if out, e := bindNotificationSecrets(t.Context(), f.pool, cfg); e != nil || out["notification_bound"] != 1 {
		t.Fatal("bind-notification-secrets after recovery", out, e)
	}
	if got := f.sent.smtpReceived(secondPort); len(got) != 0 {
		t.Fatalf("previous destination received %q", got)
	}
}
