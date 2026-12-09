package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckCARole verifies permissions required by certificate issuance, including
// DELETE on pki_orders, which new-order uses to delete dead orders, and those
// that storing each issuer's signed CRL needs.
func CheckCARole(ctx context.Context, p *pgxpool.Pool) error {
	var ok bool
	e := p.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege(current_user,'pki_restore_quarantine','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_issuers','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_issuers','INSERT')
 AND pg_catalog.has_column_privilege(current_user,'pki_issuers','key_fingerprint','UPDATE')
 AND pg_catalog.has_table_privilege(current_user,'pki_serial_reservations','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'pki_orders','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_orders','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'pki_orders','DELETE')
 AND pg_catalog.has_table_privilege(current_user,'pki_certificates','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_certificates','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'pki_revocations','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_revocations','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'pki_status_certificates','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_status_certificates','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'pki_crl_versions','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_crl_versions','INSERT')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','number','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','crl','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','crl_number','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','crl_this_update','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','crl_next_update','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_crl_versions','crl_revocations','UPDATE')
 AND pg_catalog.has_table_privilege(current_user,'pki_revocation_counts','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_root_crl_state','SELECT')
 AND pg_catalog.has_table_privilege(current_user,'pki_root_crl_state','INSERT')
 AND pg_catalog.has_column_privilege(current_user,'pki_root_crl_state','number','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_root_crl_state','der','UPDATE')
 AND pg_catalog.has_column_privilege(current_user,'pki_root_crl_state','revoked_serials','UPDATE')`).Scan(&ok)
	if e != nil || !ok {
		return errors.New("CA database login lacks required issuance permissions")
	}
	return nil
}
