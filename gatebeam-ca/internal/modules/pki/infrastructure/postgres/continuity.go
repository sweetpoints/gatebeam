package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gatebeam-ca/internal/modules/pki/domain"
	platform "gatebeam-ca/internal/platform/postgres"
	"gatebeam-ca/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
)

var ErrContinuity = errors.New("CA revocation continuity unavailable or database state has regressed")

const continuityEncoding = "gatebeam-ca-revocations-v1\n"

func NewWithContinuity(path string) (*Store, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrContinuity
	}
	return &Store{continuity: path}, nil
}

// InitializeContinuity is an explicit adoption of the current, trusted DB.
// It must never replace a previous checkpoint.
func (s *Store) InitializeContinuity(sc transaction.Scope) error {
	if s.continuity == "" {
		return ErrContinuity
	}
	if err := leafFence(sc, true); err != nil {
		return err
	}
	return platform.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		marker, err := continuityMarker(ctx, tx)
		if err != nil {
			return err
		}
		return s.persistContinuity(marker, false)
	})
}

func (s *Store) CheckContinuity(sc transaction.Scope) error {
	if s.continuity == "" {
		return nil
	}
	if err := leafFence(sc, false); err != nil {
		return err
	}
	return platform.Use(sc, s.checkContinuity)
}

// Exact membership prevents adopting a divergent history with the same count.
// Include the database and schema identity to distinguish unrelated databases.
func continuityMarker(ctx context.Context, tx pgx.Tx) (string, error) {
	var databaseOID, schemaOID uint32
	err := tx.QueryRow(ctx, `SELECT d.oid, n.oid FROM pg_database d, pg_namespace n
		WHERE d.datname = current_database() AND n.nspname = current_schema()`).Scan(&databaseOID, &schemaOID)
	if err != nil {
		return "", err
	}
	rows, err := tx.Query(ctx, `SELECT issuer_id, serial, reason, revoked_at
		FROM pki_revocations ORDER BY issuer_id COLLATE "C", serial COLLATE "C"`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	digest := sha256.New()
	fmt.Fprintf(digest, "%s%d:%d\n", continuityEncoding, databaseOID, schemaOID)
	for rows.Next() {
		var issuer domain.IssuerID
		var r domain.Revocation
		if err := rows.Scan(&issuer, &r.Serial, &r.Reason, &r.At); err != nil {
			return "", err
		}
		fmt.Fprintf(digest, "%s:%s:%d:%d\n", issuer, r.Serial, r.Reason, r.At.UnixMicro())
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return continuityEncoding + hex.EncodeToString(digest.Sum(nil)) + "\n", nil
}

func (s *Store) checkContinuity(ctx context.Context, tx pgx.Tx) error {
	if s.continuity == "" {
		return nil
	}
	info, err := os.Lstat(s.continuity)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(continuityEncoding)+sha256.Size*2+1) {
		return ErrContinuity
	}
	file, err := os.Open(s.continuity)
	if err != nil {
		return ErrContinuity
	}
	raw, err := io.ReadAll(io.LimitReader(file, info.Size()+1))
	_ = file.Close()
	if err != nil || !strings.HasPrefix(string(raw), continuityEncoding) {
		return ErrContinuity
	}
	want, err := continuityMarker(ctx, tx)
	if err != nil {
		return err
	}
	if string(raw) != want {
		return ErrContinuity
	}
	return nil
}

func (s *Store) persistContinuity(marker string, replace bool) error {
	dir := filepath.Dir(s.continuity)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrContinuity
	}
	file, err := os.CreateTemp(dir, ".revocation-continuity-")
	if err != nil {
		return ErrContinuity
	}
	name := file.Name()
	defer os.Remove(name)
	_, err = io.WriteString(file, marker)
	if err == nil {
		err = file.Sync()
	}
	if errors.Join(err, file.Close()) != nil {
		return ErrContinuity
	}
	if replace {
		err = os.Rename(name, s.continuity)
	} else {
		err = os.Link(name, s.continuity)
	}
	if err != nil {
		return ErrContinuity
	}
	parent, err := os.Open(dir)
	if err != nil {
		return ErrContinuity
	}
	if errors.Join(parent.Sync(), parent.Close()) != nil {
		return ErrContinuity
	}
	return nil
}
