package domain_test

import (
	"gatebeam/internal/modules/notification/domain"
	"gatebeam/internal/platform/secrets"
	"path/filepath"
	"strings"
	"testing"
)

func smtpChannel() domain.Channel {
	return domain.Channel{ID: "c1", OwnerID: "u1", Kind: "smtp", Enabled: true, System: true, Recipient: "ops@example.test", Host: "mail.example.test", Port: 465, TLSMode: "implicit", Username: "alerts", From: "notify@example.test"}
}

func TestSecretLabelBindsChannelKeyAndEveryDestinationField(t *testing.T) {
	base := smtpChannel()
	label := base.Destination().SecretLabel("c1")
	if label == "" {
		t.Fatal("empty label")
	}
	if base.Destination().SecretLabel("c2") == label {
		t.Error("label does not bind the channel key")
	}
	for field, change := range map[string]func(*domain.Channel){
		"kind":     func(c *domain.Channel) { c.Kind = "telegram" },
		"host":     func(c *domain.Channel) { c.Host = "mail2.example.test" },
		"port":     func(c *domain.Channel) { c.Port = 587 },
		"tls_mode": func(c *domain.Channel) { c.TLSMode = "starttls" },
		"username": func(c *domain.Channel) { c.Username = "alerts2" },
	} {
		changed := base
		change(&changed)
		if changed.Destination() == base.Destination() {
			t.Errorf("%s change keeps the destination", field)
		}
		if changed.Destination().SecretLabel("c1") == label {
			t.Errorf("%s change keeps the label", field)
		}
	}
	for field, change := range map[string]func(*domain.Channel){
		"enabled":   func(c *domain.Channel) { c.Enabled = false },
		"recipient": func(c *domain.Channel) { c.Recipient = "other@example.test" },
		"from":      func(c *domain.Channel) { c.From = "other@example.test" },
		"scope":     func(c *domain.Channel) { c.System, c.SiteIDs = false, []string{"s1"} },
		"owner":     func(c *domain.Channel) { c.OwnerID = "u2" },
		"revision":  func(c *domain.Channel) { c.Revision = 9 },
	} {
		changed := base
		change(&changed)
		if changed.Destination() != base.Destination() || changed.Destination().SecretLabel("c1") != label {
			t.Errorf("%s change alters the destination", field)
		}
	}
}

func TestSecretLabelKeepsFieldBoundaries(t *testing.T) {
	type input struct {
		id string
		d  domain.Destination
	}
	for _, pair := range [][2]input{
		{{"c1", domain.Destination{Kind: "smtp", Host: "mail1", Port: 25}}, {"c1", domain.Destination{Kind: "smtp", Host: "mail", Port: 125}}},
		{{"c1", domain.Destination{Kind: "smtp", TLSMode: "implicit", Username: "ops"}}, {"c1", domain.Destination{Kind: "smtp", TLSMode: "implici", Username: "tops"}}},
		{{"c1", domain.Destination{Kind: "smtp"}}, {"c1s", domain.Destination{Kind: "mtp"}}},
		{{"c1", domain.Destination{Kind: "smtp", Host: "a,1:b"}}, {"c1", domain.Destination{Kind: "smtp", Host: "a", Port: 1, TLSMode: "b"}}},
	} {
		if pair[0].d.SecretLabel(pair[0].id) == pair[1].d.SecretLabel(pair[1].id) {
			t.Errorf("shared label: %+v %+v", pair[0], pair[1])
		}
	}
}

func TestTelegramDestinationIgnoresSMTPFields(t *testing.T) {
	documented := domain.Channel{ID: "c1", Kind: "telegram", System: true, Recipient: "123456"}
	console := documented
	console.Port, console.TLSMode = 587, "starttls"
	edited := documented
	edited.Host, edited.Port, edited.Username = "mail.example.test", 25, "alerts"
	for _, c := range []domain.Channel{console, edited} {
		if c.Destination() != documented.Destination() || c.Destination().SecretLabel("c1") != documented.Destination().SecretLabel("c1") {
			t.Errorf("SMTP-only fields change a Telegram destination: %+v", c)
		}
	}
	smtp := edited
	smtp.Kind, smtp.TLSMode, smtp.From = "smtp", "implicit", "notify@example.test"
	if smtp.Destination() == edited.Destination() {
		t.Error("kind change keeps the destination")
	}
}

func TestSecretLabelFormDiffersFromLegacyLabel(t *testing.T) {
	if got := domain.LegacySecretLabel("c1"); got != "notification/channel/c1" {
		t.Fatal(got)
	}
	for _, c := range []domain.Channel{smtpChannel(), {Kind: "telegram"}} {
		if label := c.Destination().SecretLabel("c1"); strings.HasPrefix(label, "notification/channel/") {
			t.Errorf("label shares the legacy form: %q", label)
		}
	}
}

func TestLongestValidChannelSecretSeals(t *testing.T) {
	c := smtpChannel()
	c.ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
	c.Port, c.TLSMode = 65535, "starttls"
	c.Host = strings.Repeat(`"\<&`, 80)
	c.Username = strings.Repeat(`"\<é`, 64)
	if c.Validate() != nil || len(c.Username) != 320 {
		t.Fatal("fixture is not a valid channel at maximum field lengths")
	}
	path := filepath.Join(t.TempDir(), "identity")
	if e := secrets.EnsureIdentity(path); e != nil {
		t.Fatal(e)
	}
	store, e := secrets.New(path)
	if e != nil {
		t.Fatal(e)
	}
	label := c.Destination().SecretLabel(c.ID)
	cipher, e := store.Seal(label, []byte("secret"))
	if e != nil {
		t.Fatal("seal failed", len(label))
	}
	if plain, e := store.Open(label, cipher); e != nil || string(plain) != "secret" {
		t.Fatal("open failed", e)
	}
}
