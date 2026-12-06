package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gatebeam/internal/modules/notification/domain"
	pg "gatebeam/internal/platform/postgres"
	"gatebeam/internal/platform/transaction"
	"github.com/jackc/pgx/v5"
	"slices"
	"strings"
)

type roleCipher interface {
	Open(string, []byte) ([]byte, error)
	Seal(string, []byte) ([]byte, error)
}

// ErrUnreadableSecrets marks a pass in which some stored channel secret opened
// under neither label, or a binding pass in which some legacy-label secret's
// stored destination did not decode. The returned error adds the keys of those
// rows.
var ErrUnreadableSecrets = errors.New("notification channel secrets do not open for their stored destination with this identity")

// RoleSecrets reports the stored channel secrets one role identity opened.
type RoleSecrets struct {
	// Count is every stored channel secret checked.
	Count int
	// Legacy holds the row keys, sorted, of secrets that open only under the
	// legacy label, not under their destination.
	Legacy []string
}

// secretsPass is one pass over every stored channel secret.
type secretsPass int

const (
	verifySecrets secretsPass = iota // read-only
	rewrapSecrets                    // reseal every row in its own label form
	bindSecrets                      // reseal legacy-label rows for their destination
)

// reseal returns the label this pass reseals a row under, "" to leave the row
// as it is, and false when the pass cannot accept the row. opened is the label
// the row opened under ("" for none) and bound its destination label ("" when
// the stored metadata does not decode).
func (p secretsPass) reseal(opened, bound string) (string, bool) {
	switch {
	case opened == "":
		return "", false
	case p == rewrapSecrets:
		return opened, true
	case p == bindSecrets && opened != bound:
		return bound, bound != ""
	}
	return "", true
}

// RewrapRoleWithin changes only encryption representation under owner row locks.
// The original key holder must successfully open every row before commit. Each
// row keeps its label form.
func (r *Store) RewrapRoleWithin(sc transaction.Scope, secret roleCipher) (int, error) {
	_, n, e := r.roleSecretsWithin(sc, secret, rewrapSecrets)
	return n, e
}

// VerifyRoleWithin opens every stored channel secret in a read-only
// transaction.
func (r *Store) VerifyRoleWithin(sc transaction.Scope, secret roleCipher) (RoleSecrets, error) {
	out, _, e := r.roleSecretsWithin(sc, secret, verifySecrets)
	return out, e
}

// BindRoleWithin reseals every secret stored under the legacy label under the
// label of its stored destination, and returns how many it resealed. Rows
// already bound to their destination are left unchanged.
func (r *Store) BindRoleWithin(sc transaction.Scope, secret roleCipher) (int, error) {
	_, n, e := r.roleSecretsWithin(sc, secret, bindSecrets)
	return n, e
}

// roleSecretsWithin opens every stored channel secret under the label of its
// stored destination, or else under the legacy label, and reseals the rows the
// pass asks for. If any row opens under neither, it changes nothing and its
// error names every such row by key; errors never carry secret material or
// labels.
func (*Store) roleSecretsWithin(sc transaction.Scope, secret roleCipher, pass secretsPass) (out RoleSecrets, resealed int, err error) {
	err = pg.Use(sc, func(ctx context.Context, tx pgx.Tx) error {
		querySQL := `SELECT id,metadata,secret FROM notification_channels WHERE octet_length(secret)>0 ORDER BY id LIMIT 4097`
		if pass == verifySecrets {
			if _, e := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); e != nil {
				return e
			}
		} else {
			querySQL += ` FOR UPDATE`
		}
		type record struct {
			id               string
			metadata, cipher []byte
		}
		var records []record
		rows, e := tx.Query(ctx, querySQL)
		if e != nil {
			return e
		}
		for rows.Next() {
			var r record
			if e = rows.Scan(&r.id, &r.metadata, &r.cipher); e != nil {
				rows.Close()
				return e
			}
			records = append(records, r)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		if len(records) > 4096 {
			return errors.New("role rewrap row limit exceeded")
		}
		out.Legacy = []string{}
		var unreadable []string
		for _, r := range records {
			bound := ""
			var c domain.Channel
			if json.Unmarshal(r.metadata, &c) == nil {
				bound = c.Destination().SecretLabel(r.id)
			}
			opened, plain := openStored(secret, r.cipher, bound, domain.LegacySecretLabel(r.id))
			label, ok := pass.reseal(opened, bound)
			if !ok {
				clear(plain)
				unreadable = append(unreadable, r.id)
				continue
			}
			out.Count++
			if opened != bound {
				out.Legacy = append(out.Legacy, r.id)
			}
			if label == "" || len(unreadable) > 0 {
				clear(plain)
				continue
			}
			cipher, e := secret.Seal(label, plain)
			clear(plain)
			if e != nil {
				return e
			}
			if _, e = tx.Exec(ctx, `UPDATE notification_channels SET secret=$2 WHERE id=$1`, r.id, cipher); e != nil {
				return e
			}
			resealed++
		}
		if len(unreadable) > 0 {
			slices.Sort(unreadable)
			return fmt.Errorf("%w: %s", ErrUnreadableSecrets, strings.Join(unreadable, ", "))
		}
		slices.Sort(out.Legacy)
		return nil
	})
	if err != nil {
		return RoleSecrets{}, 0, err
	}
	return
}

// openStored opens cipher under the first label that opens it, skipping empty
// labels, and returns that label, or "" when none does.
func openStored(secret roleCipher, cipher []byte, labels ...string) (string, []byte) {
	for _, label := range labels {
		if label == "" {
			continue
		}
		if plain, e := secret.Open(label, cipher); e == nil {
			return label, plain
		}
	}
	return "", nil
}
