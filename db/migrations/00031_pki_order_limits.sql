-- +goose Up
-- The ACME issuance limits count a principal's orders by creation time and its
-- unexpired pending or ready orders, and its certificates by notAfter. New-order
-- deletes dead orders, oldest creation time first; valid orders are never
-- deleted, so the pki_orders_unissued_created index leaves them out.
CREATE INDEX pki_orders_account_created ON pki_orders(account_id,created_at);
CREATE INDEX pki_orders_account_live ON pki_orders(account_id,expires) WHERE status IN ('pending','ready');
CREATE INDEX pki_orders_unissued_created ON pki_orders(created_at) WHERE status<>'valid';
CREATE INDEX pki_certificates_not_after ON pki_certificates(not_after);
-- +goose Down
DROP INDEX pki_certificates_not_after,pki_orders_unissued_created,pki_orders_account_live,pki_orders_account_created;
