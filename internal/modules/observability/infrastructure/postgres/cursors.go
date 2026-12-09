package postgres

import (
	"context"
	"gatebeam/internal/modules/observability/domain"
	platform "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
)

// CursorsWithin returns the committed offset and fingerprint of each of
// segments that is this store's node's and has an unretired cursor, keyed by
// segment ID. Unlike CursorWithin, it creates no cursor and takes no row or
// advisory lock.
func (s *Store) CursorsWithin(sc transaction.Scope, segments []domain.Segment) (map[string]domain.Cursor, error) {
	ids := []string{}
	for _, seg := range segments {
		if sourceNode(seg.NodeID) == s.nodeID {
			ids = append(ids, seg.ID)
		}
	}
	out := map[string]domain.Cursor{}
	if len(ids) == 0 {
		return out, nil
	}
	err := platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `SELECT physical_id,source_offset,fingerprint FROM observability_segments WHERE node_id=$1 AND physical_id=ANY($2) AND NOT retired`, s.nodeID, ids)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var c domain.Cursor
			if e = rows.Scan(&id, &c.Offset, &c.Fingerprint); e != nil {
				return e
			}
			out[id] = c
		}
		return rows.Err()
	})
	return out, err
}
