package postgres

import (
	"context"
	"errors"
	query "gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	platform "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
)

// activeStates and finishedStates are the SQL lists of the states of an
// active and of a finished log-query job.
const (
	activeStates   = `('queued','running','coordinating')`
	finishedStates = `('succeeded','failed','cancelled')`
)

// finishedLock serializes the transactions that make a log-query job
// finished, or record that a cancelled job's execution has stopped, and the
// eviction that follows, so that concurrent ones cannot leave more finished
// jobs stored than evictFinished allows. A transaction takes it before it
// locks or changes any observability_queries row. A transaction that takes it
// makes at most one job finished.
const finishedLock = `SELECT pg_advisory_xact_lock(hashtextextended('observability_finished_queries',0))`

// cancelledRunning is the SQL condition, on observability_queries row q, of
// a cancelled job whose execution may still be running: the job, or one of
// its node parts, is running under a lease that has not ended.
const cancelledRunning = `(q.state='cancelled' AND (coalesce(q.lease_until>clock_timestamp(),false) OR EXISTS(SELECT 1 FROM observability_query_parts p WHERE p.query_id=q.id AND p.state='running' AND p.lease_until>clock_timestamp())))`

// evictFinished deletes stored finished jobs, one at a time, while more than
// domain.MaxFinishedQueries unexpired finished jobs are stored. account owns
// the job that has just finished or, when StoppedWithin calls it, the
// cancelled job whose execution has just stopped. Each deletion takes the
// oldest job, by creation time, of the account that holds the most unexpired
// finished jobs.
// When account is among those that hold the most, its own oldest job goes;
// when only other accounts tie for the most, the oldest job among theirs
// goes. A cancelled job whose execution may still be running, as
// cancelledRunning defines it, is passed over for the next job in that
// order, so that its row can still stop the execution and let the
// Coordinator read the refusal of its completion as a cancel. Deleting a job
// deletes its node parts with it. The caller holds finishedLock.
func evictFinished(ctx context.Context, tx pgx.Tx, account string) error {
	for {
		evicted, e := tx.Exec(ctx, `WITH finished AS (
SELECT q.id,q.created_at,coalesce(q.actor->>'UserID','') AS account,`+cancelledRunning+` AS running,
 count(*) OVER (PARTITION BY coalesce(q.actor->>'UserID','')) AS held,count(*) OVER () AS stored
FROM observability_queries q WHERE q.state IN `+finishedStates+` AND q.expires_at>clock_timestamp())
DELETE FROM observability_queries WHERE id=(SELECT id FROM finished WHERE stored>$2 AND NOT running ORDER BY held DESC,account=$1 DESC,created_at,id LIMIT 1)`, account, domain.MaxFinishedQueries)
		if e != nil {
			return e
		}
		if evicted.RowsAffected() == 0 {
			return nil
		}
	}
}

// StoppedWithin records that the execution of in, a claimed job or node
// part, has stopped, when its job has been cancelled: it clears the lease of
// the claimed job or part, then evicts as evictFinished does. For any other
// job it changes nothing.
func (s *Store) StoppedWithin(sc transaction.Scope, in query.Input) error {
	return platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, finishedLock); e != nil {
			return e
		}
		var account string
		var e error
		if in.Target.NodeID != "" {
			e = tx.QueryRow(ctx, `WITH stopped AS (UPDATE observability_query_parts p SET lease=NULL,lease_until=NULL WHERE p.query_id=$1 AND p.node_id=$2 AND p.node_epoch=$3 AND p.lease=$4 AND p.state='running' AND EXISTS(SELECT 1 FROM observability_queries q WHERE q.id=p.query_id AND q.state='cancelled') RETURNING p.query_id)
SELECT coalesce(q.actor->>'UserID','') FROM stopped JOIN observability_queries q ON q.id=stopped.query_id`, in.Job.ID, in.Target.NodeID, int64(in.Target.Epoch), in.Token).Scan(&account)
		} else {
			e = tx.QueryRow(ctx, `UPDATE observability_queries SET lease=NULL,lease_until=NULL WHERE id=$1 AND lease=$2 AND state='cancelled' RETURNING coalesce(actor->>'UserID','')`, in.Job.ID, in.Token).Scan(&account)
		}
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		return evictFinished(ctx, tx, account)
	})
}
