package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	platform "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
)

func (s *Store) ListWithin(sc transaction.Scope, a query.ActorRef, limit, offset int) (out []query.Input, err error) {
	raw, _ := json.Marshal(a)
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `SELECT id::text,state,actor,filter,objects,watermark,scan_bytes,expires_at,error,'[]'::jsonb,coalesce(lease::text,''),coverage,truncated FROM observability_queries WHERE actor=$1 AND expires_at>clock_timestamp() ORDER BY created_at DESC,id LIMIT $2 OFFSET $3`, raw, limit, offset)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			in, _, e := scanInput(rows)
			if e != nil {
				return e
			}
			in.Objects = nil
			out = append(out, in)
		}
		return rows.Err()
	})
	return
}

// CancelWithin cancels job id when it is active, then evicts as
// evictFinished does. The job, and each of its node parts, keeps its lease,
// so that while a lease lasts eviction passes over the job and the lease
// monitor of its running execution reads the cancel. CompleteWithin refuses
// the late result of a cancelled job's execution. StoppedWithin clears a
// lease once the execution that holds it has stopped.
func (s *Store) CancelWithin(sc transaction.Scope, id string) error {
	return platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, finishedLock); e != nil {
			return e
		}
		var account string
		e := tx.QueryRow(ctx, `UPDATE observability_queries SET state='cancelled',result='[]',error='' WHERE id=$1 AND state IN `+activeStates+` RETURNING coalesce(actor->>'UserID','')`, id).Scan(&account)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		return evictFinished(ctx, tx, account)
	})
}

// heldKeys selects the key of each spool object that a local query may still
// read. A query without node parts holds its frozen objects while it is
// queued, running or coordinating and before it expires. A query with node
// parts holds an object only while the query is coordinating, before it
// expires and younger than partWindow, within which a part can still be
// claimed or completed, and the part whose objects include it is queued or
// running. An object on a node that has no part in the query is not held.
const heldKeys = `SELECT obj->>'Key' FROM observability_queries q,jsonb_array_elements(q.objects) obj WHERE q.filter->>'source'='local' AND q.state IN ('queued','running','coordinating') AND q.expires_at>clock_timestamp() AND NOT EXISTS(SELECT 1 FROM observability_query_parts p WHERE p.query_id=q.id)
UNION ALL SELECT obj->>'Key' FROM observability_queries q JOIN observability_query_parts p ON p.query_id=q.id,jsonb_array_elements(p.objects) obj WHERE q.filter->>'source'='local' AND q.state='coordinating' AND q.expires_at>clock_timestamp() AND q.created_at>clock_timestamp()-` + partWindow + ` AND p.state IN ('queued','running')`

// CleanupWithin serializes local snapshot admission with unlink. It returns
// domain.ErrQueryBusy, without running effect, while a local query may still
// read one of the batch's objects, as heldKeys defines it.
func (s *Store) CleanupWithin(sc transaction.Scope, b domain.Batch, effect func() error) error {
	applied := false
	err := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('observability_manifest_lifecycle',0))`); e != nil {
			return e
		}
		var busy bool
		keys := []string{}
		for _, o := range b.Objects {
			keys = append(keys, o.Key)
		}
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM (`+heldKeys+`) held(key) WHERE key=ANY($1))`, keys).Scan(&busy); e != nil {
			return e
		}
		if busy {
			return domain.ErrQueryBusy
		}
		if e := effect(); e != nil {
			return e
		}
		v, e := tx.Exec(ctx, `UPDATE observability_batches SET local_cleaned=true WHERE id=$1 AND NOT local_cleaned AND EXISTS(SELECT 1 FROM observability_manifests WHERE batch_id=$1 AND state='committed')`, b.ID)
		if e == nil {
			applied = v.RowsAffected() == 1
		}
		return e
	})
	if err != nil || !applied {
		return err
	}
	return alertOutcome(sc, "ArchivePipelineChanged", "local-log-volume", "pipeline", "resolved", 0)
}
