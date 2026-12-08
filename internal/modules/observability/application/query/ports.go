package query

import (
	"context"
	"gatebeam/internal/modules/observability/application/stats"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
	"time"
)

type ActorRef = stats.ActorRef
type Filter = domain.QueryFilter
type Job struct {
	Coverage         string
	ManifestObjects  int
	ID, State, Error string
	ScanBytes        int64
	Watermark        int64
	ExpiresAt        time.Time
	Truncated        bool
}
type LocalNode struct {
	NodeID string
	Epoch  uint64
}
type NodeTargets interface {
	TargetsWithin(transaction.Scope) ([]LocalNode, error)
}
type Input struct {
	Target  LocalNode
	Job     Job
	Actor   ActorRef
	Filter  Filter
	Objects []domain.Object
	Token   string
}
type Page struct {
	Job    Job
	Rows   []domain.QueryRow
	Cursor string
}

// Result is one read of a job's stored result.
type Result struct {
	// Job is the job as the read saw it, apart from ManifestObjects, which
	// the read leaves at zero.
	Job Job
	// Rows holds the requested rows in stored order.
	Rows []domain.QueryRow
	// Count is the number of rows the stored result holds.
	Count int
}
type Security interface {
	RequireWithin(transaction.Scope, ActorRef, []string) error
}
type Jobs interface {
	SubmitWithin(transaction.Scope, ActorRef, Filter) (Job, error)
	FetchWithin(transaction.Scope, string) (Input, []domain.QueryRow, error)
	// JobWithin reads a job's fields, actor and filter. It returns neither the
	// stored result nor the manifest object list: Objects stays nil, and
	// Job.ManifestObjects is the length of the list. An unknown job is
	// domain.ErrDenied.
	JobWithin(transaction.Scope, string) (Input, error)
	// ResultWithin reads at most limit rows of a job's stored result,
	// starting at row offset. A result that is not stored yet, or that
	// is stored as JSON null, holds no rows. An unknown job is
	// domain.ErrDenied.
	ResultWithin(sc transaction.Scope, id string, offset, limit int) (Result, error)
	ClaimWithin(transaction.Scope) (Input, bool, error)
	CompleteWithin(transaction.Scope, Input, []domain.QueryRow, string) error
}
type Engine interface {
	Execute(context.Context, Filter, []domain.Object) ([]domain.QueryRow, error)
}
