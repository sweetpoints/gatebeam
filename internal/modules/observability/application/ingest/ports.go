package ingest

import (
	"context"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
)

type Segment = domain.Segment
type Batch = domain.Batch
type Source interface {
	Read(context.Context, Segment, domain.Cursor) (domain.Read, error)
}
type Spool interface {
	Persist(context.Context, string, []domain.Event) ([]domain.Object, error)
}
type Store interface {
	CursorWithin(transaction.Scope, Segment) (domain.Cursor, error)
	CommitWithin(transaction.Scope, Segment, Batch) error
	// CursorsWithin returns the committed offset and fingerprint of each of
	// the segments that has an unretired cursor, keyed by segment ID. It
	// creates no cursor and takes no row or advisory lock.
	CursorsWithin(transaction.Scope, []Segment) (map[string]domain.Cursor, error)
}
