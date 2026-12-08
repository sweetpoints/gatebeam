GRANT USAGE ON SCHEMA __fixture_schema__ TO fixture_ca_issuer, fixture_ca_operator;
GRANT SELECT ON pki_issuers TO fixture_ca_operator;
GRANT SELECT, INSERT ON pki_issuers TO fixture_ca_issuer;
GRANT INSERT ON pki_serial_reservations TO fixture_ca_issuer;
-- Both roles also need USAGE on the deployment schema; grant it using its actual
-- configured name. Neither role receives issuer mutation or private key access.

-- P2 authority split: API writes enrollment policy; CA can only bind accounts
-- to existing policy and consume EAB. Shared advisory principal locks require
-- no UPDATE privilege on principal rows.
GRANT SELECT,INSERT ON pki_principals,pki_grants TO fixture_ca_operator;
GRANT UPDATE(disabled) ON pki_principals TO fixture_ca_operator;
GRANT SELECT,INSERT ON pki_eab TO fixture_ca_operator;
GRANT UPDATE(consumed) ON pki_eab TO fixture_ca_operator;
GRANT SELECT ON pki_accounts TO fixture_ca_operator;
GRANT SELECT ON pki_principals,pki_grants,pki_eab TO fixture_ca_issuer;
GRANT UPDATE(consumed) ON pki_eab TO fixture_ca_issuer;
GRANT SELECT,INSERT ON pki_accounts TO fixture_ca_issuer;
GRANT UPDATE(thumbprint,public_key,status,contacts,revision) ON pki_accounts TO fixture_ca_issuer;
GRANT SELECT,INSERT,DELETE ON pki_nonces TO fixture_ca_issuer;

-- P3: only CA can append certificate DER and advance authorized orders.
GRANT SELECT,INSERT ON pki_orders,pki_certificates TO fixture_ca_issuer;
GRANT UPDATE(status,challenges,revision) ON pki_orders TO fixture_ca_issuer;
-- New-order deletes dead orders; the foreign key from pki_certificates keeps
-- every issued order.
GRANT DELETE ON pki_orders TO fixture_ca_issuer;
GRANT SELECT(order_id,issuer_id,serial,not_before,not_after) ON pki_certificates TO fixture_ca_operator;

-- P4: immutable revocation authority is synchronously writable by API and CA.
GRANT SELECT,INSERT ON pki_revocations TO fixture_ca_operator,fixture_ca_issuer;
GRANT SELECT(id,account_id,names,purpose) ON pki_orders TO fixture_ca_operator;
GRANT SELECT,INSERT ON pki_status_certificates,pki_crl_versions TO fixture_ca_issuer;
GRANT UPDATE(number) ON pki_crl_versions TO fixture_ca_issuer;

GRANT SELECT,INSERT ON pki_root_crl_state TO fixture_ca_issuer;
GRANT UPDATE(number,der,revoked_serials) ON pki_root_crl_state TO fixture_ca_issuer;

-- All issuer users read quarantine; none may erase it or admit an unsafe issuer.
GRANT SELECT ON pki_restore_quarantine TO fixture_ca_issuer,fixture_ca_operator;

-- Derived public status; issuer metadata refresh cannot alter DER or signing state.
GRANT UPDATE(key_fingerprint) ON pki_issuers TO fixture_ca_issuer;
GRANT SELECT ON pki_eab_envelopes TO fixture_ca_issuer;
GRANT INSERT ON audit TO fixture_ca_operator;
