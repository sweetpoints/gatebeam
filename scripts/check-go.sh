#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
gatebeam_go_parallelism=${GATEBEAM_GO_PARALLELISM:-2}
case "$gatebeam_go_parallelism" in 2|4) ;; *) echo 'Go gate parallelism must be 2 or 4' >&2;exit 2;; esac
# Verification requires Python 3 on macOS/Linux for wall-clock deadlines.
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required for bounded verification" >&2; exit 127; }

# Each step below prints "START <step> <UTC time>[ <detail>]" before it runs
# and "passed: <step>" or "failed: <step> (exit <status>)" after it, or prints
# only "not reached: <step>" when an earlier failure stops it. A failed bounded
# command test stops every later step, and a failed Docker probe stops go test,
# for the reasons given there; no other failure stops a step. Once the steps
# start, the script exits with the status of the first step that failed, or 0.
# scripts/check-touched.py reads these lines; its GO_STEPS lists the steps.
first_failure=0
stopped=
# begin STEP [DETAIL]: print the START line and return 0, or, once a failure
# has set stopped, print the not reached line and return 1.
begin() {
  status=0
  if [ -n "$stopped" ]; then
    echo "not reached: $1"
    return 1
  fi
  echo "START $1 $(date -u +%FT%TZ)${2:+ $2}"
}
# end STEP: print the result that $status gives, and keep the first failure.
end() {
  if [ "$status" = 0 ]; then
    echo "passed: $1"
  else
    echo "failed: $1 (exit $status)"
    [ "$first_failure" != 0 ] || first_failure=$status
  fi
}

if begin gofmt; then
  # gofmt -l fails on a file it cannot parse, and gofmt -d exits 1 when it
  # prints a difference.
  unformatted=
  files=$(find cmd internal db tests/architecture gatebeam-ca -name '*.go' -type f) &&
    unformatted=$(gofmt -l $files) || status=$?
  if [ -n "$unformatted" ]; then
    echo 'Go files need gofmt' >&2
    gofmt -d $files >&2 || :
    [ "$status" != 0 ] || status=1
  fi
  end gofmt
fi
if begin 'bounded command tests'; then
  python3 tests/architecture/test_bounded_command.py || status=$?
  end 'bounded command tests'
fi
# The later steps run under scripts/bounded-command.py, whose deadline these tests check.
[ "$status" = 0 ] || stopped=1
set --
[ "${GATEBEAM_GO_TRACE:-0}" != 1 ] || set -- -x
# Type-check integration-tagged fixtures here too, before expensive runtime groups.
# Vet does not execute tests or start their services.
if begin 'go vet'; then
  python3 scripts/aggregate-command.py 120 go vet "$@" -tags integration -p 2 ./... ./gatebeam-ca/... || status=$?
  end 'go vet'
fi
if begin 'Docker probe'; then
  python3 scripts/bounded-command.py 10 docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || {
    echo 'Docker daemon not reachable: go test ./... starts containers for tests/integration/edge. Start Docker and rerun.' >&2
    status=69
  }
  end 'Docker probe'
fi
# go test ./... starts Docker containers for tests/integration/edge. Skip it,
# with one message rather than one failure per test, when the daemon is down.
# scripts/check-architecture.sh starts no container and still runs.
[ "${GATEBEAM_GO_TRACE:-0}" != 1 ] || set -- -x -json
if [ "$status" != 0 ]; then
  echo 'not reached: go test'
elif begin 'go test' "parallelism=$gatebeam_go_parallelism"; then
  python3 scripts/aggregate-command.py 120 go test "$@" ./... ./gatebeam-ca/... -count=1 -p "$gatebeam_go_parallelism" -timeout 90s || status=$?
  end 'go test'
fi
if begin 'architecture checks'; then
  scripts/check-architecture.sh || status=$?
  end 'architecture checks'
fi
exit "$first_failure"
