package postgres

import (
	"context"
	"encoding/json"
	"errors"
	query "gatebeam/internal/modules/observability/application/query"
	"gatebeam/internal/modules/observability/domain"
	platform "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"time"
)

// PendingWithin returns the node's oldest batch that is not locally cleaned
// and has no manifest yet.
func (s *Store) PendingWithin(sc transaction.Scope) (b domain.Batch, found bool, err error) {
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		var raw []byte
		e := tx.QueryRow(ctx, `SELECT b.id,b.objects,b.node_id FROM observability_batches b WHERE NOT b.local_cleaned AND b.node_id=$1 AND NOT EXISTS(SELECT 1 FROM observability_manifests m WHERE m.batch_id=b.id) ORDER BY b.committed_at,b.id LIMIT 1`, s.nodeID).Scan(&b.ID, &raw, &b.NodeID)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		return json.Unmarshal(raw, &b.Objects)
	})
	return
}

// CleanableWithin returns up to limit of the node's batches, oldest first,
// that have a committed manifest, are not locally cleaned and have no object
// that a local query may still read (heldKeys). CleanupWithin checks the last
// condition again under the lifecycle lock.
func (s *Store) CleanableWithin(sc transaction.Scope, limit int) (out []domain.Batch, err error) {
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `WITH held(key) AS (`+heldKeys+`) SELECT b.id,b.objects,b.node_id FROM observability_batches b WHERE NOT b.local_cleaned AND b.node_id=$1 AND EXISTS(SELECT 1 FROM observability_manifests m WHERE m.batch_id=b.id AND m.state='committed') AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(b.objects) o JOIN held ON held.key=o->>'Key') ORDER BY b.committed_at,b.id LIMIT $2`, s.nodeID, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var b domain.Batch
			var raw []byte
			if e = rows.Scan(&b.ID, &raw, &b.NodeID); e != nil {
				return e
			}
			if e = json.Unmarshal(raw, &b.Objects); e != nil {
				return e
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return
}
func (s *Store) CommitManifestWithin(sc transaction.Scope, m domain.Manifest) error {
	err := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		var raw []byte
		if e := tx.QueryRow(ctx, `SELECT objects FROM observability_batches WHERE id=$1 AND node_id=$2 FOR UPDATE`, m.BatchID, s.nodeID).Scan(&raw); e != nil {
			return e
		}
		var want []domain.Object
		if e := json.Unmarshal(raw, &want); e != nil {
			return e
		}
		a, _ := json.Marshal(want)
		b, _ := json.Marshal(m.Objects)
		if string(a) != string(b) {
			return domain.ErrSourceChanged
		}
		var seq int64
		e := tx.QueryRow(ctx, `INSERT INTO observability_manifests(batch_id,node_id) VALUES($1,$2) ON CONFLICT(batch_id) DO UPDATE SET batch_id=excluded.batch_id RETURNING sequence`, m.BatchID, s.nodeID).Scan(&seq)
		if e != nil {
			return e
		}
		for _, o := range m.Objects {
			if !domain.ValidObject(o) {
				return domain.ErrInvalid
			}
			r, _ := json.Marshal(o)
			_, e = tx.Exec(ctx, `INSERT INTO observability_archive_objects(object_key,manifest_sequence,site_id,min_time,max_time,bytes,metadata,node_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, o.Key, seq, o.SiteID, o.MinTime, o.MaxTime, o.Bytes, r, s.nodeID)
			if e != nil {
				return e
			}
		}
		_, e = tx.Exec(ctx, `INSERT INTO outbox(event_id,event_type,schema_version,aggregate_id,aggregate_version,payload) VALUES($1,'ArchiveCommitted',1,$2,1,'{}') ON CONFLICT DO NOTHING`, "archive/"+m.BatchID, m.BatchID)
		if e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}
func (s *Store) CleanedWithin(sc transaction.Scope, id string) error {
	applied := false
	err := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		result, e := tx.Exec(ctx, `UPDATE observability_batches SET local_cleaned=true WHERE id=$1 AND node_id=$2 AND NOT local_cleaned AND EXISTS(SELECT 1 FROM observability_manifests WHERE batch_id=$1 AND state='committed')`, id, s.nodeID)
		if e != nil {
			return e
		}
		applied = result.RowsAffected() == 1
		return nil
	})
	if err != nil || !applied {
		return err
	}
	return alertOutcome(sc, "ArchivePipelineChanged", "local-log-volume", "pipeline", "resolved", 0)
}

// SubmitWithin admits a job for a, or returns domain.ErrCapacity when a's
// account, a.UserID, already has domain.MaxAccountActiveQueries active or
// domain.MaxAccountRetainedQueries stored jobs, when all accounts together
// have domain.MaxActiveQueries active jobs, or when the filter reaches more
// than domain.MaxQueryObjects objects or domain.MaxScanBytes bytes
// (domain.ValidateObjects). It counts after deleting expired jobs, and it
// counts every stored job of the account, whichever credential submitted it.
func (s *Store) SubmitWithin(sc transaction.Scope, a query.ActorRef, f query.Filter) (j query.Job, err error) {
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		// Shared lifecycle lock freezes deletion while this snapshot is inserted.
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('observability_manifest_lifecycle',0))`); e != nil {
			return e
		}
		// Serial admission keeps concurrent submitters within every limit.
		if _, e := tx.Exec(ctx, `LOCK TABLE observability_queries IN SHARE ROW EXCLUSIVE MODE`); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `DELETE FROM observability_queries WHERE expires_at<clock_timestamp()`); e != nil {
			return e
		}
		var active, accountActive, accountRetained int
		if e := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN `+activeStates+`),count(*) FILTER (WHERE state IN `+activeStates+` AND actor->>'UserID'=$1),count(*) FILTER (WHERE actor->>'UserID'=$1) FROM observability_queries`, a.UserID).Scan(&active, &accountActive, &accountRetained); e != nil {
			return e
		}
		if active >= domain.MaxActiveQueries || accountActive >= domain.MaxAccountActiveQueries || accountRetained >= domain.MaxAccountRetainedQueries {
			return domain.ErrCapacity
		}
		if e := tx.QueryRow(ctx, `SELECT coalesce(max(sequence),0) FROM observability_manifests WHERE state='committed'`).Scan(&j.Watermark); e != nil {
			return e
		}
		selection := `SELECT o.metadata FROM observability_archive_objects o JOIN observability_manifests m ON m.sequence=o.manifest_sequence WHERE m.state='committed' AND m.sequence<=$1 AND o.site_id=ANY($2) AND o.min_time<$4 AND o.max_time>=$3 ORDER BY o.object_key LIMIT 4097`
		if f.Source == "local" {
			selection = `SELECT obj FROM observability_batches b, jsonb_array_elements(b.objects) obj WHERE NOT b.local_cleaned AND obj->>'SiteID'=ANY($2) AND (obj->>'MinTime')::timestamptz<$4 AND (obj->>'MaxTime')::timestamptz>=$3 AND $1::bigint>=0 ORDER BY obj->>'Key' LIMIT 4097`
		}
		rows, e := tx.Query(ctx, selection, j.Watermark, f.SiteIDs, f.From, f.To)
		if e != nil {
			return e
		}
		objects := []domain.Object{}
		for rows.Next() {
			var raw []byte
			if e = rows.Scan(&raw); e != nil {
				rows.Close()
				return e
			}
			var o domain.Object
			if e = json.Unmarshal(raw, &o); e != nil {
				rows.Close()
				return e
			}
			objects = append(objects, o)
			j.ScanBytes += o.Bytes
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return e
		}
		if e = domain.ValidateObjects(f, objects); e != nil {
			return e
		}
		j.Coverage = "archived_only"
		if f.Source == "local" {
			j.Coverage = "local_only"
		}
		j.ManifestObjects = len(objects)
		j.ID = uuid.NewString()
		j.State = "queued"
		j.ExpiresAt = time.Now().Add(10 * time.Minute)
		ar, _ := json.Marshal(a)
		fr, _ := json.Marshal(f)
		ob, _ := json.Marshal(objects)
		_, e = tx.Exec(ctx, `INSERT INTO observability_queries(id,state,actor,filter,objects,watermark,scan_bytes,expires_at) VALUES($1,'queued',$2,$3,$4,$5,$6,$7)`, j.ID, ar, fr, ob, j.Watermark, j.ScanBytes, j.ExpiresAt)
		return e
	})
	return
}
func scanInput(row pgx.Row) (in query.Input, result []domain.QueryRow, err error) {
	var a, f, o, r []byte
	err = row.Scan(&in.Job.ID, &in.Job.State, &a, &f, &o, &in.Job.Watermark, &in.Job.ScanBytes, &in.Job.ExpiresAt, &in.Job.Error, &r, &in.Token, &in.Job.Coverage, &in.Job.Truncated)
	if err != nil {
		return
	}
	for _, v := range []struct {
		b   []byte
		out any
	}{{a, &in.Actor}, {f, &in.Filter}, {o, &in.Objects}} {
		if err = json.Unmarshal(v.b, v.out); err != nil {
			return
		}
	}
	defaultCoverage(&in.Job, in.Filter.Source)
	in.Job.ManifestObjects = len(in.Objects)
	if len(r) > 0 {
		err = json.Unmarshal(r, &result)
	}
	return
}

// defaultCoverage gives a job stored without coverage the coverage of its source.
func defaultCoverage(j *query.Job, source string) {
	if j.Coverage == "" {
		j.Coverage = "archived_only"
		if source == "local" {
			j.Coverage = "local_only"
		}
	}
}

const queryCols = `id::text,state,actor,filter,objects,watermark,scan_bytes,expires_at,error,result,coalesce(lease::text,''),coverage,truncated`

// arrayLengthSQL returns the SQL expression for the length of jsonb column
// c: 0 when c is NULL, JSON null or any other non-array.
func arrayLengthSQL(c string) string {
	return `coalesce(jsonb_path_query_first(` + c + `,'strict $.size()','{}',true)::int,0)`
}

// jobCols lists the observability_queries columns of a query.Job, in the
// order of the Scan targets that jobFields returns.
const jobCols = `id::text,state,watermark,scan_bytes,expires_at,error,coverage,truncated`

// jobFields returns the Scan targets in j for jobCols.
func jobFields(j *query.Job) []any {
	return []any{&j.ID, &j.State, &j.Watermark, &j.ScanBytes, &j.ExpiresAt, &j.Error, &j.Coverage, &j.Truncated}
}

func (s *Store) JobWithin(sc transaction.Scope, id string) (in query.Input, err error) {
	if _, e := uuid.Parse(id); e != nil {
		return in, domain.ErrInvalid
	}
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		var a, f []byte
		e := tx.QueryRow(ctx, `SELECT `+jobCols+`,actor,filter,`+arrayLengthSQL("objects")+` FROM observability_queries WHERE id=$1`, id).
			Scan(append(jobFields(&in.Job), &a, &f, &in.Job.ManifestObjects)...)
		if errors.Is(e, pgx.ErrNoRows) {
			return domain.ErrDenied
		}
		if e != nil {
			return e
		}
		if e = json.Unmarshal(a, &in.Actor); e != nil {
			return e
		}
		if e = json.Unmarshal(f, &in.Filter); e != nil {
			return e
		}
		defaultCoverage(&in.Job, in.Filter.Source)
		return nil
	})
	return
}
func (s *Store) ResultWithin(sc transaction.Scope, id string, offset, limit int) (r query.Result, err error) {
	if _, e := uuid.Parse(id); e != nil || offset < 0 || limit < 1 {
		return r, domain.ErrInvalid
	}
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		var source string
		var rows []byte
		// One statement reads the job's fields with the rows, so both come
		// from the same version of the job. PostgreSQL cuts the rows out of
		// the stored result, so only they are sent.
		e := tx.QueryRow(ctx, `SELECT `+jobCols+`,coalesce(filter->>'source',''),`+arrayLengthSQL("result")+`,jsonb_path_query_array(result,'$[$from to $to]',jsonb_build_object('from',$2::int,'to',$3::int)) FROM observability_queries WHERE id=$1`, id, offset, offset+limit-1).
			Scan(append(jobFields(&r.Job), &source, &r.Count, &rows)...)
		if errors.Is(e, pgx.ErrNoRows) {
			return domain.ErrDenied
		}
		if e != nil {
			return e
		}
		defaultCoverage(&r.Job, source)
		// Lax jsonpath slicing wraps a result that is not an array into one,
		// so only an array result, which is one with a length, has rows.
		if r.Count > 0 {
			return json.Unmarshal(rows, &r.Rows)
		}
		return nil
	})
	return
}

func (s *Store) FetchWithin(sc transaction.Scope, id string) (in query.Input, rows []domain.QueryRow, err error) {
	if _, e := uuid.Parse(id); e != nil {
		return in, nil, domain.ErrInvalid
	}
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		var e error
		in, rows, e = scanInput(tx.QueryRow(ctx, `SELECT `+queryCols+` FROM observability_queries WHERE id=$1`, id))
		if errors.Is(e, pgx.ErrNoRows) {
			return domain.ErrDenied
		}
		return e
	})
	return
}
func (s *Store) ClaimWithin(sc transaction.Scope) (in query.Input, found bool, err error) {
	if s.nodeID != "legacy" && s.nodeEpoch > 0 {
		in, found, err = s.claimLocalWithin(sc)
		if err != nil || found {
			return
		}
	}
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `DELETE FROM observability_queries WHERE expires_at<clock_timestamp()`); e != nil {
			return e
		}
		token := uuid.NewString()
		var e error
		in, _, e = scanInput(tx.QueryRow(ctx, `UPDATE observability_queries SET state='running',lease=$1,lease_until=clock_timestamp()+interval '75 seconds' WHERE id=(SELECT id FROM observability_queries WHERE (coalesce(filter->>'source','')<>'local' OR $2='legacy') AND expires_at>clock_timestamp()+interval '75 seconds' AND (state='queued' OR state='running' AND lease_until<clock_timestamp()) ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING `+queryCols, token, s.nodeID))
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		found = e == nil
		return e
	})
	return
}
func (s *Store) CompleteWithin(sc transaction.Scope, in query.Input, rows []domain.QueryRow, code string) error {
	if in.Target.NodeID != "" {
		return s.completeLocalWithin(sc, in, rows, code)
	}
	alertState := ""
	err := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if len(rows) > domain.MaxQueryRows {
			return domain.ErrCapacity
		}
		raw, e := json.Marshal(rows)
		if e != nil || len(raw) > 8<<20 {
			return domain.ErrCapacity
		}
		state := "succeeded"
		if code != "" {
			if code != "query_failed" && code != "denied" && code != "capacity" && code != "timeout" && code != "busy" {
				return domain.ErrInvalid
			}
			state = "failed"
			raw = []byte(`[]`)
			if code == "busy" {
				state = "queued"
				code = ""
			}
		}
		if state != "queued" {
			if _, e = tx.Exec(ctx, finishedLock); e != nil {
				return e
			}
		}
		var account string
		e = tx.QueryRow(ctx, `UPDATE observability_queries SET state=$3,result=$4,error=$5,lease=NULL,lease_until=NULL WHERE id=$1 AND lease=$2 AND state='running' AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() RETURNING coalesce(actor->>'UserID','')`, in.Job.ID, in.Token, state, raw, code).Scan(&account)
		if errors.Is(e, pgx.ErrNoRows) {
			return domain.ErrIncomplete
		}
		if e != nil {
			return e
		}
		if state == "queued" {
			return nil
		}
		if e = evictFinished(ctx, tx, account); e != nil || code == "denied" {
			return e
		}
		alertState = "resolved"
		if code != "" {
			alertState = "firing"
		}
		return nil
	})
	if err != nil || alertState == "" {
		return err
	}
	return alertOutcome(sc, "QueryPipelineChanged", "local-log-volume", "pipeline", alertState, 0)
}

func (s *Store) BeginDeleteWithin(sc transaction.Scope, id string) (objects []domain.Object, err error) {
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('observability_manifest_lifecycle',0))`); e != nil {
			return e
		}
		var seq int64
		var state string
		if e := tx.QueryRow(ctx, `SELECT sequence,state FROM observability_manifests WHERE batch_id=$1 FOR UPDATE`, id).Scan(&seq, &state); e != nil {
			return e
		}
		if state == "deleted" {
			return nil
		}
		var cleaned bool
		if e := tx.QueryRow(ctx, `SELECT local_cleaned FROM observability_batches WHERE id=$1`, id).Scan(&cleaned); e != nil {
			return e
		}
		if !cleaned {
			return domain.ErrIncomplete
		}
		var busy bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM observability_queries q, jsonb_array_elements(q.objects) obj JOIN observability_archive_objects o ON o.object_key=obj->>'Key' WHERE o.manifest_sequence=$1 AND q.state IN ('queued','running','coordinating') AND q.expires_at>clock_timestamp())`, seq).Scan(&busy); e != nil {
			return e
		}
		if busy {
			return domain.ErrIncomplete
		}
		rows, e := tx.Query(ctx, `SELECT metadata FROM observability_archive_objects WHERE manifest_sequence=$1 ORDER BY object_key`, seq)
		if e != nil {
			return e
		}
		for rows.Next() {
			var raw []byte
			var o domain.Object
			if e = rows.Scan(&raw); e != nil {
				rows.Close()
				return e
			}
			if e = json.Unmarshal(raw, &o); e != nil {
				rows.Close()
				return e
			}
			objects = append(objects, o)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `UPDATE observability_manifests SET state='deleting' WHERE sequence=$1`, seq)
		return e
	})
	return
}
func (s *Store) FinishDeleteWithin(sc transaction.Scope, id string) error {
	return platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `UPDATE observability_manifests SET state='deleted' WHERE batch_id=$1 AND state='deleting'`, id)
		return e
	})
}

func (s *Store) SpoolReferences(sc transaction.Scope) (refs map[string]bool, err error) {
	refs = map[string]bool{}
	err = platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `SELECT o->>'Key' FROM observability_batches b,jsonb_array_elements(b.objects) o WHERE NOT local_cleaned AND b.node_id=$1 LIMIT 16385`, s.nodeID)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if e = rows.Scan(&key); e != nil {
				return e
			}
			refs[key] = true
			if len(refs) > 16384 {
				return domain.ErrCapacity
			}
		}
		return rows.Err()
	})
	return
}
