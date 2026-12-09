//go:build integration

package backup_test

import (
	"context"
	"fmt"
	"gatebeam/internal/integration/recovery"
	"gatebeam/internal/modules/backup/application"
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"
)

// TestRestoreKeepsTheIssuerCRLCounterAndRecountsItsRevocations restores a
// schema 31 snapshot, from before stored CRLs, and a current one with a
// stored CRL. Each holds an issuer CRL counter and a revoked certificate.
func TestRestoreKeepsTheIssuerCRLCounterAndRecountsItsRevocations(t *testing.T) {
	for _, version := range []int64{31, recovery.CurrentSchema} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s, key, p := fixtureAt(t, version)
			ctx := t.Context()
			for _, sql := range []string{
				`INSERT INTO pki_issuers(id,fingerprint,certificate_der,not_before,not_after) VALUES('historical-issuer','owned-fingerprint','public-der',clock_timestamp()-interval '1 day',clock_timestamp()+interval '1 year')`,
				`INSERT INTO pki_principals VALUES('principal','{localhost}','clientAuth','client','infinity',false)`,
				`INSERT INTO pki_grants(id,principal_id) VALUES('grant','principal')`,
				`INSERT INTO pki_accounts(id,principal_id,directory,thumbprint,public_key,status) VALUES('account','principal','client','thumb','key','valid')`,
				`INSERT INTO pki_serial_reservations(issuer_id,serial) VALUES('historical-issuer',repeat('1',40))`,
				`INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision) VALUES('revoked','account','client','{localhost}','clientAuth','valid','infinity','[]',1)`,
				`INSERT INTO pki_certificates(order_id,issuer_id,serial,der,chain,not_before,not_after) VALUES('revoked','historical-issuer',repeat('1',40),'der','chain',clock_timestamp()-interval '1 day',clock_timestamp()+interval '1 day')`,
				`INSERT INTO pki_revocations(issuer_id,serial,reason,revoked_at) VALUES('historical-issuer',repeat('1',40),1,clock_timestamp())`,
				`INSERT INTO pki_crl_versions(issuer_id,number) VALUES('historical-issuer',7)`,
			} {
				if _, e := p.Exec(ctx, sql); e != nil {
					t.Fatal(sql, e)
				}
			}
			if version == recovery.CurrentSchema {
				if _, e := p.Exec(ctx, `UPDATE pki_crl_versions SET number=8,crl='stored',crl_number=8,crl_this_update=clock_timestamp(),crl_next_update=clock_timestamp()+interval '1 hour',crl_revocations=1 WHERE issuer_id='historical-issuer'`); e != nil {
					t.Fatal(e)
				}
			}
			artifact := create(t, s)
			d := &recovery.Destination{Admin: p, Directory: t.TempDir(), Identity: key}
			r := application.Restorer{Decoder: recovery.Decoder{}, Destination: d}
			report, e := r.Verify(ctx, artifact.Path, key)
			if e != nil {
				t.Fatal(e)
			}
			if e = r.Restore(ctx, report, application.Conservative); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _, _ = p.Exec(context.Background(), `DROP DATABASE `+d.Database+` WITH (FORCE)`) })
			cfg := p.Config().Copy()
			cfg.ConnConfig.Database = d.Database
			delete(cfg.ConnConfig.RuntimeParams, "search_path")
			out, e := pgxpool.NewWithConfig(ctx, cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer out.Close()
			var number int64
			var stored []byte
			if e = out.QueryRow(ctx, `SELECT number,crl FROM pki_crl_versions WHERE issuer_id='historical-issuer'`).Scan(&number, &stored); e != nil {
				t.Fatal(e)
			}
			want, wantStored := int64(7), ""
			if version == recovery.CurrentSchema {
				want, wantStored = 8, "stored"
			}
			if number != want || string(stored) != wantStored {
				t.Fatalf("restored CRL counter %d with stored CRL %q, want %d and %q", number, stored, want, wantStored)
			}
			var counted, rows int64
			if e = out.QueryRow(ctx, `SELECT COALESCE((SELECT revocations FROM pki_revocation_counts WHERE issuer_id='historical-issuer'),0),(SELECT count(*) FROM pki_revocations WHERE issuer_id='historical-issuer')`).Scan(&counted, &rows); e != nil {
				t.Fatal(e)
			}
			if rows < 1 || counted != rows {
				t.Fatalf("restored revocation count %d for %d revocation rows, want the row count", counted, rows)
			}
		})
	}
}
