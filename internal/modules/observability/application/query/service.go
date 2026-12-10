package query

import (
	"context"
	"errors"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
	"strconv"
	"sync/atomic"
	"time"
)

type Service struct {
	nodes    NodeTargets
	tx       transaction.Runner
	security Security
	jobs     Jobs
}

func New(tx transaction.Runner, s Security, j Jobs) *Service {
	return &Service{tx: tx, security: s, jobs: j}
}
func (s *Service) Submit(ctx context.Context, a ActorRef, f Filter) (Job, error) {
	if e := f.Validate(); e != nil {
		return Job{}, e
	}
	ctx, c := context.WithTimeout(ctx, 5*time.Second)
	defer c()
	var j Job
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		if e := s.security.RequireWithin(sc, a, f.SiteIDs); e != nil {
			return e
		}
		var targets []LocalNode
		if f.Source == "local" && s.nodes != nil {
			var e error
			targets, e = s.nodes.TargetsWithin(sc)
			if e != nil {
				return e
			}
			if len(targets) == 0 || len(targets) > MaxLocalNodes {
				return domain.ErrIncomplete
			}
		}
		var e error
		j, e = s.jobs.SubmitWithin(sc, a, f)
		if e != nil {
			return e
		}
		if len(targets) > 0 {
			repository, ok := s.jobs.(interface {
				PrepareLocalWithin(transaction.Scope, Job, []LocalNode) (Job, error)
			})
			if !ok {
				return domain.ErrIncomplete
			}
			j, e = repository.PrepareLocalWithin(sc, j, targets)
		}
		return e
	})
	return j, e
}

// Fetch returns a job with the page of at most 100 stored rows that starts at
// cursor, and the next page's cursor while rows remain. In one transaction it
// authorizes the caller, then reads that page of the stored result.
func (s *Service) Fetch(ctx context.Context, a ActorRef, id, cursor string) (Page, error) {
	offset := 0
	var e error
	if cursor != "" {
		offset, e = strconv.Atoi(cursor)
		if e != nil || offset < 0 || offset > domain.MaxQueryRows || offset%100 != 0 {
			return Page{}, domain.ErrInvalid
		}
	}
	ctx, c := context.WithTimeout(ctx, 5*time.Second)
	defer c()
	var out Page
	e = s.tx.Within(ctx, func(sc transaction.Scope) error {
		in, e := s.readableWithin(sc, a, id)
		if e != nil {
			return e
		}
		if in.Job.ExpiresAt.Before(time.Now()) {
			return domain.ErrIncomplete
		}
		r, e := s.jobs.ResultWithin(sc, id, offset, 100)
		if e != nil {
			return e
		}
		if offset > r.Count {
			return domain.ErrInvalid
		}
		out.Job = r.Job
		out.Job.ManifestObjects = in.Job.ManifestObjects
		out.Rows = r.Rows
		if end := offset + len(r.Rows); end < r.Count {
			out.Cursor = strconv.Itoa(end)
		}
		return nil
	})
	if e != nil {
		return Page{}, e
	}
	return out, nil
}

// Download returns every stored row of a succeeded job, in stored order, and
// an empty slice when it has none. It authorizes the caller as Fetch does,
// in the same transaction as its one read of the stored result. A job that
// has not succeeded, or has expired, at the checks or at the read is
// ErrIncomplete; a job gone by the read is ErrDenied.
func (s *Service) Download(ctx context.Context, a ActorRef, id string) ([]domain.QueryRow, error) {
	ctx, c := context.WithTimeout(ctx, 5*time.Second)
	defer c()
	var rows []domain.QueryRow
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		in, e := s.readableWithin(sc, a, id)
		if e != nil {
			return e
		}
		if !downloadable(in.Job) {
			return domain.ErrIncomplete
		}
		r, e := s.jobs.ResultWithin(sc, id, 0, domain.MaxQueryRows)
		if e != nil {
			return e
		}
		if !downloadable(r.Job) {
			return domain.ErrIncomplete
		}
		rows = r.Rows
		return nil
	})
	if e != nil {
		return nil, e
	}
	if rows == nil {
		rows = []domain.QueryRow{}
	}
	return rows, nil
}
func downloadable(j Job) bool { return j.State == "succeeded" && !j.ExpiresAt.Before(time.Now()) }

// readableWithin reads job id for a without its stored result. The job must
// belong to a exactly, and a must currently have view access to every site
// of its filter. For a coordinating job, when the jobs store has
// ExpireLocalWithin, it runs it for id alone, which finishes the job if it is
// due, and reads the job again.
func (s *Service) readableWithin(sc transaction.Scope, a ActorRef, id string) (Input, error) {
	in, e := s.jobs.JobWithin(sc, id)
	if e != nil {
		return Input{}, e
	}
	if in.Actor != a {
		return Input{}, domain.ErrDenied
	}
	if e = s.security.RequireWithin(sc, a, in.Filter.SiteIDs); e != nil {
		return Input{}, e
	}
	if expirer, ok := s.jobs.(interface {
		ExpireLocalWithin(transaction.Scope, string) error
	}); ok && in.Job.State == "coordinating" {
		if e = expirer.ExpireLocalWithin(sc, id); e != nil {
			return Input{}, e
		}
		return s.jobs.JobWithin(sc, id)
	}
	return in, nil
}

// Coordinator is assembled only in worker. No engine or cloud credential enters
// the API Service. Every lease execution rechecks the original live credential.
type Coordinator struct {
	service *Service
	engine  Engine
}

func NewCoordinator(s *Service, e Engine) *Coordinator { return &Coordinator{s, e} }
func (c *Coordinator) Step(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	s := c.service
	if expirer, ok := s.jobs.(interface {
		ExpireNextLocalWithin(transaction.Scope) (bool, error)
	}); ok {
		// At most domain.MaxActiveQueries jobs are active, so this many
		// transactions reach every due job.
		for range domain.MaxActiveQueries {
			var finished bool
			err := s.tx.Within(ctx, func(sc transaction.Scope) (err error) {
				finished, err = expirer.ExpireNextLocalWithin(sc)
				return err
			})
			if err != nil {
				return err
			}
			if !finished {
				break
			}
		}
	}
	var in Input
	var found bool
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		var e error
		in, found, e = s.jobs.ClaimWithin(sc)
		return e
	})
	if e != nil || !found {
		return e
	}
	e = s.tx.Within(ctx, func(sc transaction.Scope) error { return s.security.RequireWithin(sc, in.Actor, in.Filter.SiteIDs) })
	// finish runs f in a fresh bounded context that is not cancelled with ctx.
	finish := func(f func(transaction.Scope) error) error {
		bounded, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		return s.tx.Within(bounded, f)
	}
	var rows []domain.QueryRow
	code := ""
	if e != nil {
		code = "denied"
	} else {
		execute, cancelExecute := context.WithCancel(ctx)
		stopped := make(chan struct{})
		var cancelled atomic.Bool
		go func() {
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stopped:
					return
				case <-execute.Done():
					return
				case <-tick.C:
					check, done := context.WithTimeout(execute, time.Second)
					_ = s.tx.Within(check, func(sc transaction.Scope) error {
						if monitor, ok := s.jobs.(interface {
							LeaseCurrentWithin(transaction.Scope, Input) (bool, error)
						}); ok && in.Target.NodeID != "" {
							current, err := monitor.LeaseCurrentWithin(sc, in)
							if err == nil && !current {
								cancelled.Store(true)
								cancelExecute()
							}
							return err
						}
						fresh, _, err := s.jobs.FetchWithin(sc, in.Job.ID)
						if err == nil && (fresh.Job.State != "running" || fresh.Token != in.Token) {
							cancelled.Store(true)
							cancelExecute()
						}
						return err
					})
					done()
				}
			}
		}()
		rows, e = c.engine.Execute(execute, in.Filter, in.Objects)
		close(stopped)
		cancelExecute()
		if cancelled.Load() {
			return finish(func(sc transaction.Scope) error { return s.stoppedWithin(sc, in) })
		}
		if e != nil {
			code = "query_failed"
			if errors.Is(e, domain.ErrCapacity) {
				code = "capacity"
			}
			if errors.Is(e, domain.ErrQueryTimeout) {
				code = "timeout"
			}
			if errors.Is(e, domain.ErrQueryBusy) {
				code = "busy"
			}
			rows = nil
		}
	}
	return finish(func(sc transaction.Scope) error {
		err := s.jobs.CompleteWithin(sc, in, rows, code)
		if errors.Is(err, domain.ErrIncomplete) {
			fresh, _, readErr := s.jobs.FetchWithin(sc, in.Job.ID)
			if readErr == nil && fresh.Job.State == "cancelled" {
				return s.stoppedWithin(sc, in)
			}
		}
		return err
	})
}

// stoppedWithin records, when the jobs store has StoppedWithin, that the
// Coordinator no longer runs the claimed job in, which has been cancelled:
// either the engine has returned from the interrupted execution, or the
// job's completion was refused because of the cancel. The store ignores the
// call unless in still holds the lease it was claimed with and its job has
// been cancelled.
func (s *Service) stoppedWithin(sc transaction.Scope, in Input) error {
	if stopper, ok := s.jobs.(interface {
		StoppedWithin(transaction.Scope, Input) error
	}); ok {
		return stopper.StoppedWithin(sc, in)
	}
	return nil
}

func (s *Service) SetNodes(nodes NodeTargets) { s.nodes = nodes }
