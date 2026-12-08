#!/bin/sh
# Run real-PostgreSQL integration batches.
#   scripts/check-db.sh [PACKAGE ...] [go test flags]
#   scripts/check-db.sh --multinode-binary BINARY SCENARIO ...
#   scripts/check-db.sh --start-shared
#   scripts/check-db.sh --stop-shared [--force]
# A batch owns a fresh fixture container unless the shared fixture is running.
# Started once with --start-shared, that server serves batches from every
# checkout and worktree on this machine until --stop-shared removes it; each
# batch gets a database of its own on it. Before removing a running server,
# on any image pin, --stop-shared asks it for its batch-named databases
# (gatebeam_<epoch>_<pid>_<8 hex>) and its client connections other than the
# query's own. While either exists, it removes nothing, lists each such
# database with its client connections and, when its name gives a past
# creation time, its age, prints the count of other client connections, and
# exits 1. It also removes nothing and exits 1 when the query fails, takes
# over 15 seconds, or answers in a form it does not read. A batch that has
# found the server running but not yet created its database, or that finds it
# running after the query, is not seen. --force skips the query, and a stopped
# server is removed without the query.
# Multinode runs and GATEBEAM_TEST_DB=owned always use an owned fixture.
# Some packages need fixtures beyond PostgreSQL and run in acceptance only
# through another stage script. Before running a package here, find its stage
# in scripts/acceptance_stages.py (./internal/composition: in full through
# scripts/check-backup.sh, TestWebBrowser alone through scripts/check-web.sh).
# For a pull request's local evidence, scripts/check-touched.py runs the
# stages, other than contracts, that test the Go packages a branch touches;
# Evidence quotes the head SHA from its summary.
set -eu
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo 'Docker required' >&2; exit 127; }
command -v python3 >/dev/null || exit 127
bounded() { python3 scripts/bounded-command.py "$@"; }
case "${GATEBEAM_TEST_DB:-}" in
 ''|owned) ;;
 *) echo 'GATEBEAM_TEST_DB must be owned or unset' >&2; exit 2 ;;
esac
image=postgres:18.6@sha256:979bccfde35445db618c65107d27d08c6c21339d8dc3ad4c830c6633947be0e4
shared=gatebeam-test-db
# Every message that points to --stop-shared ends with this.
force_hint='scripts/check-db.sh --stop-shared --force removes it regardless'
# A signal stops the script after the current command; cleanup runs once,
# from the EXIT trap, and the exit status reports the signal.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Prints running, outdated (labelled, running another image pin, possibly for
# another checkout), stopped (labelled, not running), foreign (same name, not
# labelled by this script), absent, or unknown when Docker does not answer.
shared_state() {
 if found=$(bounded 5 docker container inspect --format '{{.State.Running}} {{index .Config.Labels "gatebeam.test-db"}} {{.Config.Image}}' "$shared" 2>/dev/null); then
  case "$found" in
   "true shared $image") echo running ;;
   "true shared "*) echo outdated ;;
   *" shared "*) echo stopped ;;
   *) echo foreign ;;
  esac
 elif listed=$(bounded 5 docker ps -aq --filter "name=^$shared\$" 2>/dev/null) && [ -z "$listed" ]; then
  echo absent
 else
  echo unknown
 fi
}
# Readiness is owned CI service preparation. Include Docker exec startup in
# that budget; a slow client must not exhaust every3s probe before it runs.
# TCP readiness excludes the entrypoint's temporary Unix-socket-only server.
ready() {
 python3 scripts/aggregate-command.py 80 sh -c '
  for i in $(seq 1 20); do
   if python3 scripts/aggregate-command.py 3 docker exec "$1" pg_isready -h 127.0.0.1 -U postgres -d gatebeam >/dev/null 2>&1; then exit 0; fi
   sleep 1
  done
  exit 1
 ' -- "$1"
}
digits() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }
cannot_tell() {
 echo "Could not tell whether a batch uses the shared test database $shared; nothing was changed. $force_hint" >&2
 exit 1
}
# On the shared server, a batch creates its database after its readiness check
# and before go test compiles anything, and drops it from its EXIT trap, so
# between the two its database, not a connection, marks it. The pattern matches
# the names that batches give their databases below (database="gatebeam_...).
refuse_while_shared_in_use() {
 in_use_sql="SELECT 'database', d.datname, count(a.pid) FROM pg_database d
  LEFT JOIN pg_stat_activity a ON a.datid = d.oid AND a.backend_type = 'client backend'
  WHERE d.datname ~ '^gatebeam_[0-9]+_[0-9]+_[0-9a-f]{8}\$' GROUP BY d.datname
  UNION ALL SELECT 'clients', '', count(*) FROM pg_stat_activity
  WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()"
 answer=$(bounded 15 docker exec "$shared" psql -U postgres -d gatebeam -v ON_ERROR_STOP=1 -qAt -c "$in_use_sql") || cannot_tell
 now=$(date +%s)
 listing=
 clients=
 # The answer is read only when each line is database|gatebeam_<epoch>_...|<n>
 # or clients||<n>, with digits for each <epoch> and <n>, and exactly one
 # clients line. Any other answer, an empty one included, removes nothing.
 while IFS='|' read -r kind datname count; do
  digits "$count" || cannot_tell
  case "$kind" in
   database)
    epoch=${datname#gatebeam_}
    epoch=${epoch%%_*}
    case "$datname" in "gatebeam_${epoch}_"?*) ;; *) cannot_tell ;; esac
    digits "$epoch" || cannot_tell
    # Leading zeros would make sh arithmetic read the field as octal, and
    # past ten digits it can overflow.
    while [ "${epoch#0}" != "$epoch" ]; do epoch=${epoch#0}; done
    created='its name gives no past creation time'
    if [ "${#epoch}" -le 10 ] && [ "${epoch:-0}" -le "$now" ]; then
     age=$((now - ${epoch:-0}))
     created=$(printf 'created %dh%02dm ago' $((age / 3600)) $((age % 3600 / 60)))
    fi
    listing="$listing Batch database $datname: $created, client connections: $count
" ;;
   clients)
    [ -z "$datname" ] && [ -z "$clients" ] || cannot_tell
    clients=$count ;;
   *) cannot_tell ;;
  esac
 done <<EOF
$answer
EOF
 [ -n "$clients" ] || cannot_tell
 if [ -n "$listing" ] || [ "$clients" != 0 ]; then
  printf '%s\n%s%s\n%s\n' "Shared test database $shared may be in use; nothing was changed." "$listing" " Client connections other than this check's: $clients" "A batch database without connections may belong to a batch that is still running, or be left over from a batch that ended without dropping it. Run scripts/check-db.sh --stop-shared again once the server has no batch database and no other client; $force_hint" >&2
  exit 1
 fi
}
case "${1:-}" in
 --start-shared)
  case "$(shared_state)" in
   running) echo "Shared test database $shared is already running" >&2; exit 0 ;;
   outdated) echo "Shared test database $shared runs another image pin and may be serving another checkout; leaving it alone. Once no batch uses it, run scripts/check-db.sh --stop-shared, which refuses while the server may be in use; $force_hint" >&2; exit 1 ;;
   foreign) echo "A container named $shared exists without the gatebeam.test-db=shared label; leaving it alone" >&2; exit 1 ;;
   unknown) echo "Docker did not say whether $shared exists; nothing was changed" >&2; exit 1 ;;
   stopped) bounded 15 docker rm -fv "$shared" >/dev/null ;;
  esac
  # It stands in for several owned fixtures at once: same image and
  # disk-backed volume, room for their connections and WAL, and no CPU cap
  # (capped at two CPUs, ten concurrent batches ran 30% slower than owned).
  python3 scripts/aggregate-command.py 90 docker run -d --name "$shared" --label gatebeam.test-db=shared --memory 2g --pids-limit 512 --log-opt max-size=1m --log-opt max-file=1 --mount type=volume,destination=/var/lib/postgresql -e POSTGRES_PASSWORD=test-only -e POSTGRES_DB=gatebeam -p 127.0.0.1::5432 "$image" -c max_connections=400 -c max_wal_size=256MB -c min_wal_size=32MB -c checkpoint_timeout=30s >/dev/null
  # Until it is ready, any exit removes it, so batches never find a
  # labelled server that cannot serve them.
  trap 'bounded 15 docker rm -fv "$shared" >/dev/null 2>&1 || :' EXIT
  if ! ready "$shared"; then
   echo 'PostgreSQL readiness deadline' >&2
   exit 1
  fi
  trap - EXIT
  echo "Shared test database $shared is ready; check-db.sh batches in every checkout now use it. Stop it with scripts/check-db.sh --stop-shared, which refuses while it may be in use; $force_hint" >&2
  exit 0 ;;
 --stop-shared)
  state=$(shared_state)
  case "$state" in
   absent) echo "No shared test database to stop" >&2; exit 0 ;;
   foreign) echo "A container named $shared exists without the gatebeam.test-db=shared label; leaving it alone" >&2; exit 1 ;;
   unknown) echo "Docker did not say whether $shared exists; nothing was changed" >&2; exit 1 ;;
  esac
  # A stopped server serves no batch.
  if [ "$state" != stopped ] && [ "${2:-}" != --force ]; then refuse_while_shared_in_use; fi
  bounded 15 docker rm -fv "$shared" >/dev/null
  echo "Stopped the shared test database $shared" >&2
  exit 0 ;;
esac
owned=1
# Multinode labs require an owned fixture: they reserve a fixed lab subnet and
# check the owned fixture's name.
if [ "${1:-}" != --multinode-binary ] && [ "${GATEBEAM_TEST_DB:-}" != owned ]; then
 case "$(shared_state)" in
  running) owned=0 ;;
  outdated|stopped) echo "Shared test database $shared is stopped or runs another image pin; using an owned fixture. Once no batch uses it, recreate it with scripts/check-db.sh --stop-shared && scripts/check-db.sh --start-shared; --stop-shared refuses while a running server may be in use, and $force_hint" >&2 ;;
  unknown) echo "Docker did not say whether the shared test database $shared runs; using an owned fixture" >&2 ;;
 esac
fi
if [ "$owned" = 0 ]; then
 # The shared fixture outlives this batch, so nothing here removes it. Its log
 # tail mixes other batches' output, so it is not classified on failure.
 name=$shared
 echo "Using the shared test database $name, with a database of this batch's own (GATEBEAM_TEST_DB=owned forces an owned fixture)" >&2
else
 name="gatebeam-f2-$(date +%s)-$$"
 cleanup() {
  code=$?
  if [ "$code" -ne 0 ]; then
   # Preserve fixed classifications before removing the owned fixture. Never
   # print server SQL, connection strings, container environment, or raw logs.
   bounded 5 docker inspect --format 'fixture_database status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' "$name" >&2 || :
   bounded 5 docker logs --tail 300 "$name" 2>&1 | python3 scripts/db-fixture-diagnostics.py >&2 || :
  fi
  bounded 15 docker rm -fv "$name" >/dev/null 2>&1 || :
 }
 trap cleanup EXIT
 # DDL-heavy migrations can exhaust a 256MiB tmpfs and PANIC the fixture.
 # Use a fresh anonymous disk volume; rm -v removes only this owned container
 # and its anonymous volumes. Keep durability and CPU/memory/pid limits intact.
 python3 scripts/aggregate-command.py 90 docker run -d --name "$name" --memory 512m --cpus 1 --pids-limit 128 --log-opt max-size=1m --log-opt max-file=1 --mount type=volume,destination=/var/lib/postgresql -e POSTGRES_PASSWORD=test-only -e POSTGRES_DB=gatebeam -p 127.0.0.1::5432 "$image" -c max_wal_size=64MB -c min_wal_size=32MB -c checkpoint_timeout=30s >/dev/null
fi
if ! ready "$name"; then
 echo 'PostgreSQL readiness deadline' >&2
 exit 1
fi
database=gatebeam
if [ "$owned" = 0 ]; then
 # Schemas alone do not isolate batches on one server: advisory locks (the
 # migration lock among them), LISTEN/NOTIFY channels and extensions are per
 # database. A database per batch keeps them as isolated as owned fixtures.
 # The random part keeps names unique across PID namespaces sharing Docker.
 database="gatebeam_$(date +%s)_$$_$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
 drop_database() {
  bounded 15 docker exec "$name" psql -U postgres -d gatebeam -qAtc "DROP DATABASE IF EXISTS $database WITH (FORCE)" >/dev/null 2>&1 || :
 }
 trap drop_database EXIT
 python3 scripts/aggregate-command.py 30 docker exec "$name" psql -U postgres -d gatebeam -v ON_ERROR_STOP=1 -qAtc "CREATE DATABASE $database" >/dev/null
fi
port=$(python3 scripts/aggregate-command.py 5 docker port "$name" 5432/tcp | sed 's/127.0.0.1://')
export GATEBEAM_TEST_DB_CONTAINER="$name"
export GATEBEAM_TEST_DATABASE_URL="postgres://postgres:test-only@127.0.0.1:$port/$database?sslmode=disable"
export GATEBEAM_CA_TEST_DATABASE_URL="$GATEBEAM_TEST_DATABASE_URL"
python3 scripts/aggregate-command.py 5 docker exec "$name" psql -U postgres -d gatebeam -Atc 'show server_version'
if [ "$#" = 0 ]; then set -- ./internal/platform/jobs/... ./internal/platform/audit/...; fi
if [ "${1:-}" = --multinode-binary ]; then
 [ "$#" -ge 3 ] || exit 2
 binary=$2
 shift 2
 workdir=$PWD
 (
  cd tests/integration/multinode
  for scenario in "$@"; do
   if [ "${GATEBEAM_GO_TRACE:-0}" = 1 ]; then
    set -- go tool test2json -t "$binary" -test.v=test2json
   else
    set -- "$binary" -test.v
   fi
   python3 "$workdir/scripts/aggregate-command.py" 315 "$@" -test.timeout=300s -test.run "^$scenario$"
  done
 )
 exit 0
fi
# Every call is a real database integration batch. Whole-package time includes
# fresh migrations, durable fixture IO and multiple independently bounded cases.
# Keep one finite batch policy rather than selecting budgets by package names.
package_timeout=300s
command_budget=315
if [ "${GATEBEAM_GO_TRACE:-0}" = 1 ]; then
 python3 scripts/aggregate-command.py "$command_budget" go test -json -tags integration -count=1 -p 2 -timeout "$package_timeout" "$@"
else
 python3 scripts/aggregate-command.py "$command_budget" go test -tags integration -count=1 -p 2 -timeout "$package_timeout" "$@"
fi
