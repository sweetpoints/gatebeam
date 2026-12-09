# Local log producer and site statistics

The worker consumes the edge's controlled log volume and writes a separate local
Parquet spool. Run the worker with read access to the edge's UID 101 log files
(same UID in separate containers). The archival worker also receives controlled
log-volume write access for the retirement lifecycle described below. Do not mount the edge release directory or any CA private key.
`log_directory` and `log_spool_directory` are process configuration, never API
parameters. Defaults are `/var/lib/gatebeam/logs` and `/var/lib/gatebeam/spool`.
The example worker configuration lists both explicitly. Provision these volumes
and permissions before starting the process.

The owning log loop runs independently of health/DNS and certificate preparation.
It schedules only the fixed rotation job, at most once a minute: `deployment.rotate_logs`,
or in runtime protocol 1 `deployment.node.rotate_logs.v1` for its own node and epoch.
The edge retains its existing process/UID boundary and executes rename + USR1.
A zero-byte `.closed` marker is fsynced only after the master and workers have
released the renamed descriptors. Unmarked segments remain readable, but an
incomplete tail is retained for a later read. Copytruncate is prohibited. O1 never deletes sources; O2 performs only the
archive-confirmed retirement described below. Source device/inode, initial fingerprint, committed offset and a
trailing fingerprint detect replacement, shortening and changed cursor content;
these checks assume a trusted append-only Nginx volume, not an adversarial writer.

Each operation reads at most 1 MiB and emits at most 1,024 accepted rows, with a
16 KiB line limit. Oversized records are drained across bounded batches with a
persisted discard state and counted once. A partial live record never advances
the cursor. The log volume has two budgets: 1 GiB of access-log bytes and
2,048 volume entries, `.closed` markers and the node stamp included. The spool allows 16,384 entries and reserves 16 MiB beneath its
1 GiB budget before writing; it also reserves up to 4,097 directory/file entries for a batch. Spool enumeration reads at most 64 entries per page, shares entry/byte budgets across subdirectories, checks cancellation between reads, and rejects directory nesting below the site/date/hour layout. Use a filesystem quota on the separate spool volume
as the physical backstop. These application limits do not cap Nginx's source
writes: archive/retention cleanup uses the O2 lifecycle below, and source volume provisioning
must keep source exhaustion from consuming the rest of the host.

Over the byte budget the node raises its capacity alert and keeps reading,
scheduling rotation and retiring archive-confirmed segments. It drops nothing;
beyond the budget only the physical log disk and its alerts bound the volume.
Over the entry budget, reading and rotation scheduling stop until the volume
is back under it; retirement keeps running over both budgets. A spool without
room for a batch fails that batch, whose records stay unread for a later
pass. The capacity alert is one `LogPipelineChanged` alert per node,
with fingerprint `capacity`. It fires when that node goes over either log
budget or a batch fails for lack of spool room. It resolves on a pass that
finds that node under both log budgets, unless a batch has failed for lack of
spool room since the worker started and none has committed since; a batch
commit does not resolve it by itself. Meanwhile
`LogIngestFailed` with the fixed `capacity` reason is written at most once a
minute. The byte budget alone leaves `local-logs` ready. `local-logs` is not
ready over the entry budget, while that spool condition holds, and after a pass
that fails before or while it ingests its batch, for example when the volume
cannot be opened or listed. Over either log budget, drain cutoff capture
(`POST /logs/cutoff`) answers 503, so a rolling upgrade's log-flush step fails
until the node is back under both. Reading takes, in turn, the segments not yet
read up to their size under an unchanged fingerprint, and skips the others.
Collection never silently deletes unarchived data.

Parquet uses Snappy, schema version 1, and site/UTC-date/hour partitions. Files
are fsynced before publication, parent directories are fsynced before return,
and the same batch/object key cannot overwrite different existing content.
`observability_batches.objects` contains each object's relative key, schema,
row count, byte size, checksum and time range. Only these committed receipts
are eligible inputs for O2. A crash can leave unreferenced spool objects or
`.pending-*` files; they consume the spool budget and are not falsely marked
archived. No object is removed before O2 verifies archive ownership and retention.

The source schema contains only native generated request ID, site ID, compiler
logical configuration hash (SHA-256 of the immutable snapshot version, distinct from native runtime generation), fixed route index (`-1` for the implicit root location,
`default` for a response before location selection), configured `path_pattern`,
target ID, whitelisted method, time, bounded status/bytes/duration, fixed upstream
outcome and native limit statuses. `path_pattern` is a configuration label,
never the actual request path. Request bodies, headers, cookies, query strings,
client addresses and raw upstream strings are not retained. HTTP `error_log`
remains suppressed. The ingestion allowlist also protects against older log
producers containing extra fields. Operators must not put secrets into static
route configuration labels.

Rejected syntax, unsupported schema and oversized lines produce counts and a
body-free `LogRecordsRejected` outbox event in the same transaction as the batch,
statistics and source cursor. A line whose `site_id` is `""` or `management`,
and that passes every other check of an accepted line, is unattributed:
ingestion reads it without counting it as rejected, adds it to no statistics
or spool object, and takes its time as an ingestion-lag observation (O1 in
`docs/operations/notifications.md`). A line with any other `site_id` value
that is not a site ID is rejected. No raw quarantine payload is written. Fixed
`LogIngestFailed` outbox events and rate-limited process diagnostics expose
operational failures; a database outage can prevent the durable event itself,
so stderr remains the fallback and never contains raw errors or log records.
O3 owns incident handling and external delivery.

`composition.NewStatistics` supplies the owner `stats.Service.Query` for O5.
It reloads the current credential and current site/group grants under the
identity then ingress watermarks, and reads statistics in that same Scope.
Callers supply 1–100 site IDs, aligned minute endpoints spanning at most 24 hours,
and optional configuration hash/fixed route/method/status-class filters. The configuration hash is part of the bucket route identity, so reused route indices from different published configurations stay separate. More than 4,096 returned
buckets fails with capacity rather than returning a misleading partial range.
Counts, duration sum and a mergeable 12-bucket histogram are persisted separately;
P50/P95 are bucket upper-bound approximations of the merged population. The
response includes the latest ingestion timestamp. There is no Prometheus or exporter. O5 owns the management HTTP adapter and UI.

Apply the embedded goose schema migrations, then have the DBA assign the
reader and worker object privileges to their process logins. Identity/ingress authorization read permissions
and the existing fixed job enqueue permission are separate owner grants; the
observability roles confer no signing, CA or certificate secret capability.

## Deployments without archive credentials

A worker without `archive_credentials_file` never uploads, so archive-confirmed
retirement and spool reconciliation never run on its node: read closed segments
stay on the log volume and committed objects stay in the spool. Such a node
reaches its limits as follows:

- Log bytes: once its access-log files add up to more than 1 GiB, the node
  raises its capacity alert and keeps reading and rotating, as any node does.
  The log disk and its alerts are then the only bound.
- Log entries: once the volume holds more than 2,048 entries, the node stops
  reading and scheduling rotation, and `local-logs` is not ready until the
  cleanup below.
- Spool: once the spool no longer has the room it reserves for one batch within
  its 16,384 entries or its 1 GiB, every batch fails, and `local-logs` is not
  ready until the cleanup below.

Such deployments suit short-term use only. Configure archive credentials for a
node that keeps running.

The manual cleanup below applies to a node-stamped volume. Run it on that
node's host, with the database owner's connection:

1. Stop the node's worker, so it no longer reads the log volume, writes the
   spool or schedules rotation on that node. With the `environment_file`,
   `storage_prefix` and `compose_file` of the node's inventory entry:
   `docker compose --env-file <environment_file> -p <storage_prefix> -f <compose_file> stop background-jobs`.
2. In `<storage root>/edge-logs`, read `NodeID` and `VolumeID` from
   `.gatebeam-node.json`. List every closed segment, an `access.*.log` with a
   `.closed` marker, with its device and inode, its size and its fingerprint:
   the SHA-256 of its first line, or of its first 256 bytes when that line is
   longer.

   ```sh
   files=$(for f in access.*.log; do
     [ -e "$f.closed" ] || continue
     printf '{"name":"%s","dev_ino":"%s","size":%s,"fingerprint":"%s"}\n' "$f" \
       "$(stat -c %d:%i "$f")" "$(stat -c %s "$f")" \
       "$(head -c 256 "$f" | head -n 1 | sha256sum | cut -d ' ' -f 1)"
   done | paste -s -d , -)
   ```

3. Release the cursor rows of the fully read ones. Save the statement below as
   `release.sql` and run
   `psql -qAt -v ON_ERROR_STOP=1 -v node=<NodeID> -v volume=<VolumeID> -v files="[$files]" -f release.sql`.
   It marks a row retired only when the file's committed offset equals its
   size and its fingerprint is unchanged, and prints the names of those files.

   ```sql
   UPDATE observability_segments s
   SET retired = true, retirement_size = f.size, source_name = f.name, updated_at = clock_timestamp()
   FROM jsonb_to_recordset(:'files'::jsonb) AS f(name text, dev_ino text, size bigint, fingerprint text)
   WHERE s.node_id = :'node' AND NOT s.retired
     AND s.physical_id = encode(sha256(convert_to(:'node' || '/' || :'volume' || '/' || encode(sha256(convert_to(f.dev_ino, 'UTF8')), 'hex'), 'UTF8')), 'hex')
     AND s.source_offset = f.size AND s.fingerprint = f.fingerprint
   RETURNING f.name;
   ```

4. Remove each printed file and its `.closed` marker, and no other file. A
   file that later reuses one of their inodes starts with a fresh cursor.
5. Mark the node's not yet locally cleaned batches of retired segments as
   locally cleaned, and list their spool objects. A batch with an object that
   an unfinished local history query lists is left as it is. Save the
   statements below as `clean.sql` and run
   `psql -1 -qAt -v ON_ERROR_STOP=1 -v node=<NodeID> -f clean.sql`.

   ```sql
   LOCK TABLE observability_queries IN SHARE ROW EXCLUSIVE MODE;
   WITH cleaned AS (
     UPDATE observability_batches b SET local_cleaned = true
     FROM observability_segments s
     WHERE s.id = b.segment_id AND s.retired AND b.node_id = :'node' AND NOT b.local_cleaned
       AND NOT EXISTS (
         SELECT 1 FROM observability_queries q, jsonb_array_elements(q.objects) AS qo, jsonb_array_elements(b.objects) AS bo
         WHERE q.filter->>'source' = 'local' AND q.state IN ('queued', 'running', 'coordinating')
           AND q.expires_at > clock_timestamp() AND qo->>'Key' = bo->>'Key')
     RETURNING b.objects)
   SELECT o->>'Key' FROM cleaned, jsonb_array_elements(cleaned.objects) AS o ORDER BY 1;
   ```

6. Remove each listed key under `<storage root>/log-spool`.
7. Start the worker:
   `docker compose --env-file <environment_file> -p <storage_prefix> -f <compose_file> start background-jobs`.
8. Count the batches that step 5 left. Save the statement below as `left.sql`
   and run `psql -qAt -v ON_ERROR_STOP=1 -v node=<NodeID> -f left.sql`. While
   it prints a number above 0, run steps 5 and 6 again once the local history
   queries that list their objects have finished; the worker can keep running.

   ```sql
   SELECT count(*) FROM observability_batches b JOIN observability_segments s ON s.id = b.segment_id
   WHERE s.retired AND b.node_id = :'node' AND NOT b.local_cleaned;
   ```

Once the volume is under its log byte and log entry budgets and the spool has
room for a batch, the worker reads again and resolves the capacity alert.

The cleanup never removes the node stamp or the active `access.log`, never
removes a segment that is not fully read, and truncates no file. It loses the
removed segments and the Parquet records of the removed spool objects, which
exist nowhere else; the per-minute statistics in the database remain. The
objects of batches read from the segments it keeps stay in the spool. It
changes `retired`, `retirement_size`, `source_name` and `updated_at` of the
released `observability_segments` rows and `local_cleaned` of the node's
batches of retired segments, and leaves every other row as it is. Local
history queries list only objects of batches that are not locally cleaned,
and step 5 leaves each batch with an object that an unfinished local history
query lists, so no local history query reaches a removed object. Adding
archive credentials to a cleaned node needs no further step: the archive step
skips locally cleaned batches, whose records never reach the archive, and
uploads the others.

## Archive and historical query operation

O2 extends this owner with `composition.NewHistory` (`Submit`/`Fetch`) for O5.
API receives only current authorization and metadata adapters. It has no DuckDB,
query socket or R2 credentials. The ordinary worker independently polls durable
query jobs and archives committed batches. The query-worker has no database
credential or write permission; only the worker and query-worker mount the
private UID-101 `/run/query/query.sock`. Requests are bounded standard HTTP/JSON
with a typed filter and frozen object list, never SQL or process arguments.

Compose's `edge` profile includes the production query-worker assembly. Build
a fresh static binary with `scripts/build-edge.sh` before image builds. Provision
the spool and socket volumes for UID 101. The edge log volume is shared writable
with worker specifically for archive-confirmed retirement; edge releases and
private keys are not mounted in query-worker. Query uses its own read-only R2
credential file, while worker receives a separate bucket-scoped archival
read/write/delete credential file. Copy the example configuration structure
without checking actual credentials into Git. Keep the R2 bucket private.

An archive operation uploads to `pending/`, reads back SHA-256, copies to its
immutable `logs/` key, reads back SHA-256 again, and removes the staging object.
Only then does its transaction publish the manifest and `ArchiveCommitted`
outbox event. Retry verifies an existing final object and never overwrites a
mismatching digest. Local Parquet removal follows the committed manifest;
restarting between these steps is idempotent. Deletion uses the owner's
`archive.Service.Delete`: it locks the manifest, refuses while a live queued or
running snapshot references it, excludes it from new queries before remote
deletes, then marks it deleted. Retry of a deleting manifest is safe. Configure
retention through this lifecycle; do not attach an independent R2 lifecycle rule
that removes live manifest objects.

Closed sources require the supervisor `.closed` proof, fully read offset and
all batches archived. The owner writes a durable retirement intent before
unlink, checks the exact closed inode/fingerprint/size, fsyncs the directory,
then retires its logical identity. Crash recovery completes the intent; inode
reuse gets a fresh incarnation and cannot resume the retired cursor. Active,
unread or unarchived sources are retained. No copytruncate is supported.
Reader discovery's entry and byte limits do not stop retirement, which lists
the whole volume in bounded pages and applies neither limit.
Spool reconciliation takes the same process-shared lock as persist plus cursor
commit, scans a bounded number of entries and removes only unreferenced local
Parquet/pending files. Crash orphans count against capacity until reconciled.

Default limits: one executor; per job, 60-second execution, 2 GiB of known
manifest bytes, 4,096 objects and 10,000 output rows. Each account, across all
of its sessions and API tokens, holds at most 8 active jobs (queued, running or
coordinating) and 16 retained jobs (unexpired, in any state). Jobs of a session
or token that is no longer current keep counting toward these limits. A
cancelled job stops counting as active. At most 64 jobs are active in total, so
8 accounts with 8 active jobs each fill this bound. A submission over any of
these limits gets 413 `query_limit`, as one over the object or scan limit does.

Each job expires 10 minutes after submission, so results are kept for up to
10 minutes. Finished jobs (succeeded, failed or cancelled) are kept in a store
of 64 that never refuses a submission: when a job finishes and more than 64
finished jobs are stored, the oldest finished job of the account that holds the
most finished jobs, counting the one that just finished, is deleted together
with its node part results. If the finishing account is among those that hold
the most, its own oldest job goes; if several other accounts tie, the oldest
finished job among theirs goes. A cancelled job whose execution may still be
running, because it or one of its running node parts holds a lease that has not
ended, is passed over, and the next finished job in that order is deleted
instead; apart from jobs passed over this way, at most 64 finished jobs are
stored. An evicted job leaves its owner's list, and its fetch and download get
403 `forbidden`, as those of an expired job whose row is gone do. Stored
results are therefore bounded by 64 finished jobs, the cancelled jobs passed
over and whatever the at most 64 active jobs hold, node-mode part results
included.

Filters require 1–100 current authorized sites and a time range of at most
31 days; optional fixed route index, method, configuration hash and exact HTTP
status are allowlisted. Over-limit queries fail; results never claim truncated
history. Pages have 100 rows. Fetch rechecks the same current credential and
current site membership on every page, including cached results. Object lists
and cloud URLs are not returned by the API application.

The query container is limited to 512 MiB, one CPU, 64 PIDs and a 1 GiB tmpfs;
DuckDB uses 320 MiB memory, one thread and a 900 MiB spill limit. Credentials go
only through a private stdin pipe; SQL, raw CLI errors and credentials never
enter argv, result rows, audit or diagnostics. Cancellation kills the complete
CLI process group, reaps it, removes its private temporary directory and frees
the single execution slot. Fixed errors expose failure without stderr contents.

`sh scripts/check-logs.sh query` creates bounded owned RustFS and PostgreSQL 18
fixtures and uses real pinned DuckDB v2.0.0/httpfs and Snappy Parquet. The
installer checks CLI release SHA-256 and extension SHA-256, then lets DuckDB
verify the extension's upstream signature and matching ABI. Extension download
occurs only at build/test setup. The signed core extension comes from DuckDB's
[documented official backup repository](https://duckdb.org/docs/preview/extensions/installing_extensions#backup-repositories).
The runtime disables extension auto-install/load and community extensions.
R2 endpoint/region configuration follows the [Cloudflare AWS SDK v2 example](https://developers.cloudflare.com/r2/examples/aws/aws-sdk-go/).
Actual R2 tenant credentials, production volume pressure and cloud-network
throughput remain separate explicitly authorized operational acceptance.


Capacity acceptance requires successful child `getrusage` plus numeric cgroup v2 memory peak/limit, memory event OOM and OOM-kill counters, anonymous/file memory, PID peak/limit and CPU usage metrics. Missing, unreadable or malformed required metrics fail the gate. These are all required measurements; none is silently treated as zero or omitted. `check-capacity.sh` runs the permanent per-metric negative controls before the real populated measurements.
