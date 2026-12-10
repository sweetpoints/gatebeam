package composition

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gatebeam/internal/platform/tlsidentity"
)

func TestManagementTLSReturnsNonRetryableRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err := loadManagementTLS(ctx, tlsidentity.Config{ClientNames: []string{"gateway.test"}})
	if !errors.Is(err, tlsidentity.ErrUnavailable) || errors.Is(err, tlsidentity.ErrStartupCRLUnavailable) ||
		!strings.HasPrefix(err.Error(), "revocation configuration: ") {
		t.Fatalf("expected a revocation configuration refusal, got %v", err)
	}
}
