# Gatebeam CA

A Go service for private X.509 certificates in the root Gatebeam Go workspace. Run the build and test examples below from this module directory. It serves independent
serverAuth and clientAuth ACME v2 directories with External Account Binding
(EAB) and HTTP-01. Relying parties read OCSP and CRLs over a separate internal
HTTP listener. Source derived from the PKI module at Gatebeam revision
`95c38401b43005fbad14fcda924ac79dbae739e7`.

- [ACME v2 and EAB (RFC 8555)](https://www.rfc-editor.org/rfc/rfc8555)
- [X.509 certificate and CRL profile (RFC 5280)](https://www.rfc-editor.org/rfc/rfc5280)
- [OCSP (RFC 6960)](https://www.rfc-editor.org/rfc/rfc6960)

## Build and provision

Build with Go 1.27 or later and provision a dedicated PostgreSQL 18 database.
Run schema migrations as the schema owner. The DSN file contains one PostgreSQL connection
string and is readable only by the migration operator. Use the same schema in
`search_path` for each database login.

```sh
go build -o bin/gatebeam-ca ./cmd/gatebeam-ca
bin/gatebeam-ca migrate -database-file /secure/ca-owner.dsn
```

The CA serving process and operator commands may use the same CA database
login. The DBA grants the privileges required by the operations it will
perform. Audit rows record the authenticated operator login for enrollment,
EAB issuance, principal disabling and revocation.

The serving login needs DELETE on `pki_orders`: new-order deletes dead orders
with it, and `serve` refuses to start without it. Grant no DELETE on
certificates, serial reservations or revocations.

## Prepare issuer and start

Run the ceremony on the offline machine with two new absolute output paths
whose parent directories exist:

```sh
gatebeam-ca bootstrap \
  -offline /offline/root-v1 -online /transfer/online-v1 \
  -root-name 'Private Root' -issuer-name 'Private Issuer' \
  -status-origin http://ca.internal.example:8081
```

Keep the root private key offline. Transfer only the online directory to the
serving host. The online directory contains the issuer and delegated root OCSP
signing material, the age identity, and the initially signed root CRL. Use
`gatebeam-ca import -h` for offline import of pre-provisioned issuer material.

Provision a TLS server certificate and key for the hostname in `origin` before
starting the ACME listener. The certificate may chain to a separate trust root
configured with `tls_trust_file`. If omitted, the CA uses `root_file` to verify
its HTTPS identity. Distribute that HTTPS trust anchor to ACME clients and
distribute the leaf-issuing trust root to mTLS peers. Use the documented PEM
paths and protect private files with OS permissions. The service re-reads its
TLS identity from disk when clients connect. The operator must provision and
renew this transport identity and publish fresh, offline-signed root CRLs.
Keep the public status origin stable so URLs in issued certificates remain valid.

Adapt [the serving configuration](examples/serve.json) to your private IPs,
DNS, and exact certificate names. Allow the CA to reach HTTP-01 responders
on TCP 80 within the explicitly configured validation networks. Block any
management or metadata networks in the deny list. Start the service:

```sh
gatebeam-ca serve -config /etc/gatebeam-ca/serve.json
```

Provision a dedicated service account and use the
[systemd service example](../deploy/pki/gatebeam-ca.service.example) on the CA
host. Install the prebuilt CA binary or run the separately published
`gatebeam-ca` image with the same configuration and CA-owned database.
Grant the gateway only network access to the private protocol listeners.

## Preserve revocation continuity

Put `revocation_continuity_file` in a private 0700 state directory outside
PostgreSQL backup and restore storage. The systemd example creates
`/var/lib/gatebeam-ca`; when running the image, mount that directory separately
as writable state owned by the CA service user. Keep the checkpoint through
container replacements. Set the same path for serving and operator revocation.
Run initialization once as the CA OS user after migrations, against the fresh
or independently validated current CA database:

```sh
gatebeam-ca initialize-continuity -database-file /secure/ca-runtime.dsn \
  -continuity-file /var/lib/gatebeam-ca/revocations
```

A missing, mismatched or rolled-back checkpoint prevents online status signing
and issuance. Initialization cannot replace an existing checkpoint. The
checkpoint is durably advanced before committing a revocation. From then on,
cancelling the request or command that asked for the revocation does not stop
its commit: for example a client disconnect, Ctrl-C or SIGTERM to
`gatebeam-ca revoke`, or an expired caller timeout. The commit runs under a
timeout of its own. A crash during a revocation, an interrupted checkpoint
write, or a commit that fails or stays unconfirmed must be investigated before
the CA is restarted.

Restore copied database data into an isolated database without pointing the
live CA at it. If authoritative revocation continuity cannot be established,
quarantine the restore before activating any replacement authority:

```sh
gatebeam-ca quarantine-restore -database-file /secure/isolated-recovery.dsn \
  -restored-database ca_recovery
```

Quarantine permanently disables restored enrollment and issuer authority.
Establish fresh authority and fresh continuity state before activation. The
Gatebeam control-plane backup excludes the separate CA database and cannot
restore this state.

## Enroll and revoke

Set up [the administrator configuration](examples/admin.json) with the public
recipient from `recipient.txt`, the same exact-name policies, and the
operator's own PostgreSQL DSN file. Run these commands in a trusted
administration environment with access to that role.

```sh
gatebeam-ca authorize -config admin.json -directory server \
  -names backend.internal.example -expires "$GRANT_EXPIRY_RFC3339"
gatebeam-ca issue-eab -config admin.json -grant "$GRANT_ID" -output ./eab.json
gatebeam-ca inspect -config admin.json
gatebeam-ca revoke -config admin.json -issuer "$ISSUER_ID" -serial "$SERIAL" -reason 1
```

Set the grant expiry to a future RFC 3339 timestamp that covers the intended
issuance and renewal period. EAB is one-time and valid for up to 15 minutes.
Load the returned KID and base64url HMAC with the ACME client's EAB options and
retain its account key for automatic renewal under the enrollment. Use
`/acme/server/directory` or `/acme/client/directory` under `origin`, matching the
grant. `disable` denies further use by a principal. Revoke existing leaf
certificates separately to publish their status through OCSP and CRLs.

All ACME accounts of one principal share its issuance limits. In any 3 hours
the principal creates at most 300 orders, whatever became of them, and it holds
at most 300 unexpired pending or ready orders. Finalize issues a certificate
only while the principal holds fewer than 140 certificates, revoked ones
included, whose notAfter plus one hour falls in the current second or later. A
new-order or finalize over a limit gets HTTP 429, without a `Retry-After`
header, with the ACME problem type `urn:ietf:params:acme:error:rateLimited`, and
stores no order, certificate or serial reservation. Revocation is never limited.
The limits are fixed in the CA and no configuration changes them.

A dead order issued no certificate and is invalid, or expired while pending or
ready. The CA keeps it for 7 days after its creation. After that, a new-order
that creates an order deletes it: each such new-order deletes up to 128 dead
orders, and skips this while another new-order's deletion has not yet
committed. Valid orders, certificates, serial reservations and revocations are
kept permanently. Watch the CA database size, and `disable` a principal that
issues more than it needs.

## Verification

```sh
go test ./...
go vet ./...
GATEBEAM_CA_TEST_DATABASE_URL="$DISPOSABLE_POSTGRES_URL" \
  GATEBEAM_TEST_OPENSSL="$(command -v openssl)" \
  go test -tags integration ./... -count=1
```

Use a disposable PostgreSQL instance with a test login allowed to create
schemas and roles. The integration suite exercises standalone listeners with
restricted logins, Lego EAB registration, X.509 signing, and OCSP/CRL checks.
