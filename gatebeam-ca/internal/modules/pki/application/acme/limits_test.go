package acme_test

import (
	app "gatebeam-ca/internal/modules/pki/application/acme"
	"testing"
)

func TestDeadOrderRetentionCoversTheOrderWindow(t *testing.T) {
	if app.DeadOrderRetention < app.OrderWindow {
		t.Fatalf("dead orders are kept for %s, less than the order window of %s", app.DeadOrderRetention, app.OrderWindow)
	}
}
