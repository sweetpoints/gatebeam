package postgres

import (
	"context"
	"encoding/json"
	"gatebeam/internal/platform/outbox"
	platform "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"time"
)

// capacityResource is the resource of the node's capacity alert, a
// LogPipelineChanged alert with fingerprint "capacity". Each node has its own,
// and a batch commit resolves none of them.
func capacityResource(node string) string { return "local-log-volume/" + node }

// CapacityFailure writes a LogIngestFailed event with the fixed capacity
// reason for this node, at most one per node and minute of at. It changes no
// alert; CapacityAlert sets the node's capacity alert.
func (s *Store) CapacityFailure(ctx context.Context, p *pgxpool.Pool, at time.Time) error {
	resource := capacityResource(s.nodeID)
	id := "observability/capacity/" + s.nodeID + "/" + at.UTC().Truncate(time.Minute).Format(time.RFC3339)
	payload, _ := json.Marshal(struct {
		Reason string `json:"reason"`
	}{"capacity"})
	event := outbox.Event{ID: id, Type: "LogIngestFailed", Schema: 1, AggregateID: resource, Version: 1, Payload: payload}
	return platform.NewRunner(p).Within(ctx, func(sc transaction.Scope) error {
		return outbox.New().AppendWithin(sc, event)
	})
}

// CapacityAlert fires this node's capacity alert when firing is true, and
// otherwise resolves it if it is firing. An alert already in the requested
// state records no transition, and a resolve records none for an alert that
// never fired.
func (s *Store) CapacityAlert(ctx context.Context, p *pgxpool.Pool, firing bool) error {
	resource := capacityResource(s.nodeID)
	return platform.NewRunner(p).Within(ctx, func(sc transaction.Scope) error {
		if firing {
			return alertOutcome(sc, "LogPipelineChanged", resource, "capacity", "firing", 0)
		}
		var fired bool
		if e := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM observability_alert_outcomes WHERE kind='LogPipelineChanged' AND resource_id=$1 AND fingerprint='capacity' AND state='firing')`, resource).Scan(&fired)
		}); e != nil || !fired {
			return e
		}
		return alertOutcome(sc, "LogPipelineChanged", resource, "capacity", "resolved", 0)
	})
}
