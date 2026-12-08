package postgres

import (
	"context"
	"errors"
	"gatebeam-ca/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"sync"
	"time"
)

var ErrInvalidScope = errors.New("invalid or expired transaction scope")

type scope struct {
	ctx    context.Context
	tx     pgx.Tx
	mu     sync.Mutex
	active bool
}

func (s *scope) Context() context.Context { return s.ctx }

type Runner struct{ pool *pgxpool.Pool }

// endTimeout bounds the commit or the rollback that ends a transaction. Each
// runs on a context of its own, created just before it.
const endTimeout = 5 * time.Second

func NewRunner(p *pgxpool.Pool) *Runner { return &Runner{p} }

// Within runs fn in one transaction. Begin and fn's adapter calls use ctx. Once
// fn has returned nil, the commit does not depend on ctx's cancellation or
// deadline: cancelling ctx, or its deadline passing, cannot stop it, and
// endTimeout bounds it instead.
func (r *Runner) Within(ctx context.Context, fn func(transaction.Scope) error) error {
	tx, e := r.pool.Begin(ctx)
	if e != nil {
		return e
	}
	s := &scope{ctx: ctx, tx: tx, active: true}
	defer func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
		c, cancel := context.WithTimeout(context.Background(), endTimeout)
		defer cancel()
		_ = tx.Rollback(c)
	}()
	if e = fn(s); e != nil {
		return e
	}
	s.mu.Lock()
	s.active = false
	s.mu.Unlock()
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
	defer cancel()
	return tx.Commit(c)
}

// Use validates the opaque scope and holds it exclusively during an adapter call.
// Callers must not retain tx or use Scope concurrently; no pool fallback exists.
func Use(sc transaction.Scope, fn func(context.Context, pgx.Tx) error) error {
	s, ok := sc.(*scope)
	if !ok || s == nil {
		return ErrInvalidScope
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.ctx.Err() != nil {
		return ErrInvalidScope
	}
	return fn(s.ctx, s.tx)
}
