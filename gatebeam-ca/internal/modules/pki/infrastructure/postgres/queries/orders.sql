-- name: InsertOrder :exec
INSERT INTO pki_orders(id,account_id,directory,names,purpose,status,expires,challenges,revision,created_at)
VALUES(sqlc.arg(id),sqlc.arg(account_id),sqlc.arg(directory),sqlc.arg(names),sqlc.arg(purpose),sqlc.arg(status),sqlc.arg(expires),sqlc.arg(challenges),sqlc.arg(revision),COALESCE(sqlc.narg(created_at)::timestamptz,clock_timestamp()));
-- name: ReadOrder :one
SELECT * FROM pki_orders WHERE id=$1 AND account_id=$2 FOR UPDATE;
-- name: SaveOrder :execrows
UPDATE pki_orders SET status=$2,challenges=$3,revision=revision+1 WHERE id=$1 AND revision=$4;
-- name: ListOrders :many
SELECT id FROM pki_orders WHERE account_id=$1 AND id>$2 ORDER BY id LIMIT 100;
-- name: InsertCertificate :exec
INSERT INTO pki_certificates(order_id,issuer_id,serial,der,chain,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6,$7);
-- name: ReadCertificate :one
SELECT * FROM pki_certificates WHERE order_id=$1;
-- name: CountPrincipalOrders :one
SELECT count(*) FILTER (WHERE o.created_at>sqlc.arg(created_after))::int AS created,
 count(*) FILTER (WHERE o.status IN ('pending','ready') AND o.expires>sqlc.arg(pending_after))::int AS pending
FROM pki_orders o JOIN pki_accounts a ON a.id=o.account_id
WHERE a.principal_id=sqlc.arg(principal_id) AND (o.created_at>sqlc.arg(created_after) OR (o.status IN ('pending','ready') AND o.expires>sqlc.arg(pending_after)));
-- name: CountPrincipalCertificates :one
SELECT count(*)::int FROM pki_certificates c JOIN pki_orders o ON o.id=c.order_id JOIN pki_accounts a ON a.id=o.account_id
WHERE a.principal_id=sqlc.arg(principal_id) AND c.not_after>=sqlc.arg(not_after);
-- name: PruneDeadOrders :exec
-- The lock key includes the schema: a new-order skips its batch while
-- another new-order in the same schema holds the lock, and deployments in
-- other schemas of the database never skip a batch because of each other.
WITH prune_guard AS MATERIALIZED (SELECT pg_try_advisory_xact_lock(hashtextextended('gatebeam-ca/pki/order-cleanup/'||current_schema(),0)) AS locked),
dead AS MATERIALIZED (
 SELECT o.id FROM pki_orders o,prune_guard
 WHERE locked AND o.status<>'valid' AND o.created_at<sqlc.arg(created_before) AND (o.status='invalid' OR o.expires<=sqlc.arg(expired_by))
  AND NOT EXISTS(SELECT 1 FROM pki_certificates c WHERE c.order_id=o.id)
 ORDER BY o.created_at LIMIT sqlc.arg(batch) FOR UPDATE OF o SKIP LOCKED)
DELETE FROM pki_orders WHERE id IN (SELECT id FROM dead);
