package postgres

import (
	"context"
	"errors"
	"gatebeam/internal/modules/deployment/application/upgrade"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Serialize changes to restrictions with admission checks across deploy executors.
const imageRestrictionLock int64 = 0x4742494d47504f4c

func checkImageRestrictions(ctx context.Context, tx pgx.Tx, digests []string) error {
	var prohibited bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM (
				SELECT DISTINCT ON (digest, advisory) blocked
				FROM deployment_image_restrictions WHERE digest = ANY($1::text[])
				ORDER BY digest, advisory, revision DESC
			) AS current_restrictions WHERE blocked
		)`, digests).Scan(&prohibited)
	if err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	if prohibited {
		return upgrade.ErrImageRestricted
	}
	return nil
}

// WithImageAdmission prevents a restriction from committing between the
// policy check and a controlled request being dispatched. Already dispatched
// operations remain subject to the existing provider reconciliation rules.
func (s UpgradeStore) WithImageAdmission(ctx context.Context, images map[string]string, action func() error) error {
	digests, err := upgrade.ImageDigests(images)
	if err != nil {
		return err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	defer tx.Rollback(ctx)
	if err = RequireImageAdmission(ctx, tx, digests); err != nil {
		return err
	}
	if err = action(); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		// The dispatch may have been accepted before the database failed.
		return errors.Join(upgrade.ErrPaused, upgrade.ErrConflict)
	}
	return nil
}

// RequireImageAdmission must run before other reads in the transaction. The
// policy read needs a fresh snapshot after waiting for a restriction writer.
func RequireImageAdmission(ctx context.Context, tx pgx.Tx, digests []string) error {
	if _, err := tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"); err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", imageRestrictionLock); err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	return checkImageRestrictions(ctx, tx, digests)
}

func (s UpgradeStore) RecordImageRestriction(ctx context.Context, r upgrade.ImageRestriction) error {
	if !r.Valid() {
		return upgrade.ErrInvalid
	}
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", imageRestrictionLock); err != nil {
		return upgrade.ErrImageRestrictionsUnavailable
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO deployment_image_restrictions(id, digest, advisory, blocked, evidence, revision)
		SELECT $1, $2, $3, $4, $5, COALESCE(previous.revision, 0) + 1
		FROM (SELECT 1) AS input
		LEFT JOIN LATERAL (
			SELECT revision, blocked FROM deployment_image_restrictions
			WHERE digest = $2 AND advisory = $3
			ORDER BY revision DESC LIMIT 1
		) AS previous ON true
		WHERE COALESCE(previous.blocked, false) <> $4
	`, uuid.NewString(), r.Digest, r.Advisory, r.Action == "block", r.Evidence)
	if err != nil || tag.RowsAffected() != 1 {
		return upgrade.ErrConflict
	}
	if err = tx.Commit(ctx); err != nil {
		return upgrade.ErrConflict
	}
	return nil
}
