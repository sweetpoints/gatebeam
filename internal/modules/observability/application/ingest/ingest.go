package ingest

import (
	"context"
	"errors"
	"fmt"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
	"time"
)

type Ingestor struct {
	tx     transaction.Runner
	store  Store
	source Source
	spool  Spool
}

func New(tx transaction.Runner, store Store, source Source, spool Spool) *Ingestor {
	return &Ingestor{tx, store, source, spool}
}
func (i *Ingestor) Ingest(ctx context.Context, segment Segment) (out Batch, err error) {
	if locker, ok := i.spool.(interface {
		WithLock(context.Context, func() error) error
	}); ok {
		err = locker.WithLock(ctx, func() error { out, err = i.ingest(ctx, segment); return err })
		return
	}
	return i.ingest(ctx, segment)
}

// Unread returns segments, in their order, without those whose committed
// offset equals their size under the same fingerprint: a fully read closed
// segment waiting for retirement, or an active log with nothing new.
func (i *Ingestor) Unread(ctx context.Context, segments []Segment) ([]Segment, error) {
	if len(segments) == 0 {
		return segments, nil
	}
	var cursors map[string]domain.Cursor
	if e := i.tx.Within(ctx, func(sc transaction.Scope) error {
		var e error
		cursors, e = i.store.CursorsWithin(sc, segments)
		return e
	}); e != nil {
		return nil, e
	}
	out := make([]Segment, 0, len(segments))
	for _, seg := range segments {
		if c, ok := cursors[seg.ID]; ok && c.Offset == seg.Size && c.Fingerprint == seg.Fingerprint {
			continue
		}
		out = append(out, seg)
	}
	return out, nil
}
func (i *Ingestor) ingest(ctx context.Context, segment Segment) (Batch, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var cursor domain.Cursor
	if e := i.tx.Within(ctx, func(sc transaction.Scope) error { var e error; cursor, e = i.store.CursorWithin(sc, segment); return e }); e != nil {
		if errors.Is(e, domain.ErrIncomplete) {
			return Batch{}, nil
		}
		return Batch{}, e
	}
	if segment.Offset != 0 && segment.Offset != cursor.Offset {
		return Batch{}, domain.ErrSourceChanged
	}
	r, e := i.source.Read(ctx, segment, cursor)
	if e != nil {
		return Batch{}, e
	}
	if r.End == cursor.Offset {
		return Batch{}, nil
	}
	if cursor.SegmentID != "" {
		segment.ID = cursor.SegmentID
	}
	id := fmt.Sprintf("%s-%d-%d", segment.ID, cursor.Offset, r.End)
	objects, e := i.spool.Persist(ctx, id, r.Events)
	if e != nil {
		return Batch{}, e
	}
	batch := Batch{NodeID: segment.NodeID, ID: id, SegmentID: segment.ID, SourceChecksum: r.Checksum, Anchor: r.Anchor, Start: cursor.Offset, End: r.End, Dropping: r.Dropping, Invalid: r.Invalid, Schema: r.Schema, Oversize: r.Oversize, Objects: objects, Buckets: domain.Aggregate(r.Events)}

	batch.LagKnown = segment.Size <= r.End
	if newest := r.NewestTime(); segment.Size > r.End && !newest.IsZero() {
		batch.LagKnown = true
		batch.LagSeconds = max(0, int64(time.Since(newest).Seconds()))
	}
	e = i.tx.Within(ctx, func(sc transaction.Scope) error { return i.store.CommitWithin(sc, segment, batch) })
	return batch, e
}
