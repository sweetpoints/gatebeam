package composition

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"gatebeam/internal/platform/lifecycle"
	"gatebeam/internal/platform/postgres"
)

func TestManagementStatusReportsLastRetriedStartupClassUntilFirstReadinessCheck(t *testing.T) {
	for _, mode := range []string{"api", "worker"} {
		t.Run(mode, func(t *testing.T) {
			state := lifecycle.New(nil)
			ctx, cancel := context.WithCancel(lifecycle.WithState(t.Context(), state))
			defer cancel()
			const detail = "management_startup_failure"
			const private = "fixture-error-text"
			check := func(at, want string) {
				t.Helper()
				w := httptest.NewRecorder()
				healthHandler(state).ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
				var snapshot lifecycle.Snapshot
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil {
					t.Fatalf("%s: invalid /status response", at)
				}
				got, present := snapshot.Details[detail]
				if got != want || present != (want != "") {
					t.Errorf("%s: startup class = %q (present=%t), want %q", at, got, present, want)
				}
				if strings.Contains(w.Body.String(), private) {
					t.Errorf("%s: /status contains startup error text", at)
				}
			}
			db, publication := "", ""
			if mode == "api" {
				db, publication = "database_unavailable", "management_tls_publication_unavailable"
			}
			attempt := 0
			terminal := errors.New("fixture terminal result")
			err := retryStartup(ctx, mode, state, func() error {
				attempt++
				switch attempt {
				case 1:
					check("first attempt", "")
					return fmt.Errorf("%s: %w", private, postgres.ErrUnavailable)
				case 2:
					check("second attempt", db)
					return fmt.Errorf("%s: %w", private, ErrManagementUnavailable)
				case 3:
					check("third attempt", publication)
					if mode == "api" {
						probeCtx, stopProbe := context.WithCancel(ctx)
						observeReadiness(probeCtx, lifecycle.Management, func(context.Context) error {
							check("during first readiness check", publication)
							return errors.New("fixture readiness result")
						})
						stopProbe()
						check("after first readiness check", "")
					}
					return postgres.ErrUnavailable
				default:
					check("after another retry", "")
					return terminal
				}
			})
			if err != terminal || attempt != 4 {
				t.Fatalf("startup attempts = %d, result = %v", attempt, err)
			}
		})
	}
}
