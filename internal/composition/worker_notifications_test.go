package composition

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"gatebeam/internal/modules/notification/domain"
	"gatebeam/internal/modules/notification/infrastructure/smtp"
	"gatebeam/internal/platform/bootstrap"
	"gatebeam/internal/platform/secrets"
)

// oneAnswer answers every lookup with one address and records whether a
// dial was asked for; every dial fails.
type oneAnswer struct {
	answer netip.Addr
	dialed bool
}

func (a *oneAnswer) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{a.answer}, nil
}

func (a *oneAnswer) DialContext(context.Context, string, string) (net.Conn, error) {
	a.dialed = true
	return nil, errors.New("no server")
}

func notificationWorkerConfig(t *testing.T) bootstrap.Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "notification.agekey")
	if err := secrets.EnsureIdentity(file); err != nil {
		t.Fatal(err)
	}
	store, err := secrets.New(file)
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap.Config{Mode: "worker", ManagementAPIAddress: "10.0.0.5:9443", ProtectedNetworks: []string{"10.1.2.0/24"}, NotificationIdentityFile: file, NotificationRecipient: store.Recipient()}
}

func TestNotificationWorkerSMTPRefusesTheWorkersProtectedNetworks(t *testing.T) {
	_, deliveries, err := notificationServices(notificationWorkerConfig(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sender, ok := deliveries.Senders["smtp"].(smtp.Sender)
	if !ok || sender.Resolver != nil || sender.Dialer != nil {
		t.Fatalf("SMTP sender %#v is not the production sender", deliveries.Senders["smtp"])
	}
	c := domain.Channel{Host: "mail.example.test", Port: 587, TLSMode: "implicit", From: "sender@example.test", Recipient: "receiver@example.test"}
	for _, tc := range []struct {
		answer string
		dial   bool
	}{
		{"10.1.2.3", false},   // protected_networks
		{"10.0.0.5", false},   // management API address
		{"172.31.0.3", false}, // node-local network
		{"192.0.2.25", true},
	} {
		network := &oneAnswer{answer: netip.MustParseAddr(tc.answer)}
		seamed := sender
		seamed.Resolver, seamed.Dialer = network, network
		if err := seamed.Send(context.Background(), c, []byte("secret"), "message"); err != domain.ErrDelivery || network.dialed != tc.dial {
			t.Errorf("answer %s: err %v, dialled %t, want %t", tc.answer, err, network.dialed, tc.dial)
		}
	}
}

func TestNotificationWorkerDoesNotStartWithAnInvalidProtectedNetwork(t *testing.T) {
	cfg := notificationWorkerConfig(t)
	cfg.ProtectedNetworks = []string{"not a network"}
	if _, _, err := notificationServices(cfg, nil, nil); err == nil {
		t.Fatal("notification services built with an invalid protected network")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := runNotificationWorker(ctx, cfg, nil); err == nil {
		t.Fatal("notification worker ran with an invalid protected network")
	}
}
