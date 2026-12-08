-- +goose Up
-- Each issuer's current signed CRL is stored once per issuer beside its CRL
-- number counter, with the issuer's revocation count it was signed at.
-- Service.CRL in internal/modules/pki/application/status says when a CRL is
-- signed again. pki_revocation_counts holds each issuer's count of
-- pki_revocations rows. The trigger below keeps it for every insert, whichever
-- login or path writes the row, so revocation writers need no privilege on it.
ALTER TABLE pki_crl_versions
 ADD COLUMN crl bytea,
 ADD COLUMN crl_number bigint,
 ADD COLUMN crl_this_update timestamptz,
 ADD COLUMN crl_next_update timestamptz,
 ADD COLUMN crl_revocations bigint,
 ADD CONSTRAINT pki_crl_versions_stored CHECK(
  (crl IS NULL AND crl_number IS NULL AND crl_this_update IS NULL AND crl_next_update IS NULL AND crl_revocations IS NULL)
  OR (crl IS NOT NULL AND crl_number>0 AND crl_this_update<crl_next_update AND crl_revocations>=0));
CREATE TABLE pki_revocation_counts (
 issuer_id text PRIMARY KEY,
 revocations bigint NOT NULL CHECK(revocations>0)
);
INSERT INTO pki_revocation_counts(issuer_id,revocations) SELECT issuer_id,count(*) FROM pki_revocations GROUP BY issuer_id;
-- +goose StatementBegin
DO $migration$
DECLARE ns text := current_schema();
BEGIN
 EXECUTE format($ddl$
 CREATE FUNCTION %I.pki_count_revocation() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
 BEGIN
  INSERT INTO %I.pki_revocation_counts AS c(issuer_id,revocations) VALUES(NEW.issuer_id,1)
  ON CONFLICT(issuer_id) DO UPDATE SET revocations=c.revocations+1;
  RETURN NULL;
 END;
 $body$
 $ddl$,ns,ns);
END $migration$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION pki_count_revocation() FROM PUBLIC;
CREATE TRIGGER pki_revocations_counted AFTER INSERT ON pki_revocations FOR EACH ROW EXECUTE FUNCTION pki_count_revocation();
-- +goose Down
DROP TRIGGER pki_revocations_counted ON pki_revocations;
DROP FUNCTION pki_count_revocation();
DROP TABLE pki_revocation_counts;
ALTER TABLE pki_crl_versions DROP CONSTRAINT pki_crl_versions_stored, DROP COLUMN crl, DROP COLUMN crl_number, DROP COLUMN crl_this_update, DROP COLUMN crl_next_update, DROP COLUMN crl_revocations;
