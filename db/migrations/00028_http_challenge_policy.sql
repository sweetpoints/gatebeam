-- +goose Up
-- A restricted shared endpoint publisher is restricted to challenges already
-- authorized by the standard internal ACME service. Parsed SQL bodies bind
-- relation OIDs at creation; caller search_path cannot replace authority tables.
-- +goose StatementBegin
DO $migration$
DECLARE ns text := current_schema();
BEGIN
 EXECUTE format($ddl$
 CREATE OR REPLACE FUNCTION %I.internal_http_challenge_authorized(t text,k text) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog
 BEGIN ATOMIC
 RETURN EXISTS(SELECT 1 FROM %I.pki_orders o JOIN %I.pki_accounts a ON a.id=o.account_id,
 jsonb_array_elements(o.challenges) c WHERE c->>'Token'=t AND k=t||'.'||a.thumbprint);
 END
 $ddl$,ns,ns,ns);
END $migration$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION internal_http_challenge_authorized(text,text) FROM PUBLIC;
ALTER TABLE certificates_http_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificates_http_challenges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS http_challenges_read ON certificates_http_challenges;
CREATE POLICY http_challenges_read ON certificates_http_challenges FOR SELECT USING(true);
DROP POLICY IF EXISTS http_challenges_insert ON certificates_http_challenges;
CREATE POLICY http_challenges_insert ON certificates_http_challenges FOR INSERT WITH CHECK(
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'UPDATE') OR internal_http_challenge_authorized(token,key_authorization));
DROP POLICY IF EXISTS http_challenges_update ON certificates_http_challenges;
CREATE POLICY http_challenges_update ON certificates_http_challenges FOR UPDATE USING(
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'UPDATE') OR internal_http_challenge_authorized(token,key_authorization)) WITH CHECK(
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'UPDATE') OR internal_http_challenge_authorized(token,key_authorization));
DROP POLICY IF EXISTS http_challenges_delete ON certificates_http_challenges;
CREATE POLICY http_challenges_delete ON certificates_http_challenges FOR DELETE USING(
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'UPDATE') OR internal_http_challenge_authorized(token,key_authorization));
-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'HTTP challenge policies are forward-only'; END $$;
-- +goose StatementEnd
