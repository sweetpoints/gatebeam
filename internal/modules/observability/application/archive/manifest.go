// Package archive coordinates immutable upload, manifest commit and local cleanup.
package archive

import (
	"context"
	"errors"
	"gatebeam/internal/modules/observability/domain"
	"gatebeam/internal/platform/transaction"
)

type Store interface {
	Upload(context.Context, domain.Batch) (domain.Manifest, error)
	Cleanup(domain.Object) error
	Delete(context.Context, domain.Object) error
}

// Manifests is the archive state of one node's spool batches.
type Manifests interface {
	// PendingWithin returns the oldest batch that has no manifest yet.
	PendingWithin(transaction.Scope) (domain.Batch, bool, error)
	CommitManifestWithin(transaction.Scope, domain.Manifest) error
	CleanedWithin(transaction.Scope, string) error
	// CleanableWithin returns up to the given number of batches, oldest
	// first, that have a committed manifest, are not locally cleaned and
	// whose local objects may be removed now.
	CleanableWithin(transaction.Scope, int) ([]domain.Batch, error)
}

// cleanupsPerStep bounds how many batches with a committed manifest one Step
// lists through CleanableWithin and tries to clean after it has handled the
// pending batch, if any.
const cleanupsPerStep = 16

type Service struct {
	tx        transaction.Runner
	manifests Manifests
	store     Store
}

func New(tx transaction.Runner, m Manifests, s Store) *Service { return &Service{tx, m, s} }

// Step uploads the batch that PendingWithin returns, if any, commits its
// manifest and tries to clean its local objects. Then, whether or not it
// uploaded a batch, it tries to clean the batches that CleanableWithin
// returns, up to cleanupsPerStep of them. A cleanup that CleanupWithin holds
// back with domain.ErrQueryBusy is not an error; CleanableWithin can list the
// batch in a later Step once its objects may be removed. Step returns the
// first error. An error from PendingWithin, the upload, the manifest commit or
// one cleanup does not stop the cleanups that follow.
func (s *Service) Step(ctx context.Context) error {
	err := s.archive(ctx)
	var batches []domain.Batch
	e := s.tx.Within(ctx, func(sc transaction.Scope) error {
		var e error
		batches, e = s.manifests.CleanableWithin(sc, cleanupsPerStep)
		return e
	})
	if err == nil {
		err = e
	}
	for _, b := range batches {
		if e := s.clean(ctx, b); err == nil {
			err = e
		}
	}
	return err
}

func (s *Service) archive(ctx context.Context) error {
	var b domain.Batch
	var found bool
	e := s.tx.Within(ctx, func(sc transaction.Scope) error { var e error; b, found, e = s.manifests.PendingWithin(sc); return e })
	if e != nil || !found {
		return e
	}
	m, e := s.store.Upload(ctx, b)
	if e != nil {
		return e
	}
	if e = s.tx.Within(ctx, func(sc transaction.Scope) error { return s.manifests.CommitManifestWithin(sc, m) }); e != nil {
		return e
	}
	return s.clean(ctx, b)
}

// clean removes the local objects of a batch whose manifest is committed and
// marks it cleaned. A cleanup held back with domain.ErrQueryBusy returns nil.
func (s *Service) clean(ctx context.Context, b domain.Batch) error {
	if m, ok := s.manifests.(interface {
		CleanupWithin(transaction.Scope, domain.Batch, func() error) error
	}); ok {
		err := s.tx.Within(ctx, func(sc transaction.Scope) error {
			return m.CleanupWithin(sc, b, func() error {
				for _, o := range b.Objects {
					if e := s.store.Cleanup(o); e != nil {
						return e
					}
				}
				return nil
			})
		})
		if errors.Is(err, domain.ErrQueryBusy) {
			return nil
		}
		return err
	}
	for _, o := range b.Objects {
		if e := s.store.Cleanup(o); e != nil {
			return e
		}
	}
	return s.tx.Within(ctx, func(sc transaction.Scope) error { return s.manifests.CleanedWithin(sc, b.ID) })
}

type Deletion interface {
	BeginDeleteWithin(transaction.Scope, string) ([]domain.Object, error)
	FinishDeleteWithin(transaction.Scope, string) error
}

// Delete coordinates the manifest lifecycle. Existing queued/running snapshot
// readers must finish or expire before any referenced object can be removed.
func (s *Service) Delete(ctx context.Context, id string) error {
	d, ok := s.manifests.(Deletion)
	if !ok {
		return domain.ErrInvalid
	}
	var objects []domain.Object
	e := s.tx.Within(ctx, func(sc transaction.Scope) error { var e error; objects, e = d.BeginDeleteWithin(sc, id); return e })
	if e != nil {
		return e
	}
	for _, o := range objects {
		if e = s.store.Delete(ctx, o); e != nil {
			return e
		}
	}
	return s.tx.Within(ctx, func(sc transaction.Scope) error { return d.FinishDeleteWithin(sc, id) })
}
