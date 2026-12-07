"""Pick a stage log's Go test result lines for the acceptance job log, and its failure lines for scripts/check-touched.py.

The section keeps at most MAX_LINES log lines and MAX_BYTES of them, counted
as UTF-8 with one newline each, besides its header and footer. Package result
lines win the room first, then --- SKIP: lines, then top-level --- PASS: and
--- FAIL: lines; the kept lines print in log order. The patterns read plain
`go test` text, so JSON lines from GATEBEAM_GO_TRACE=1 runs never match.
"""
import re

MAX_LINES = 300
MAX_BYTES = 32 * 1024

PACKAGE_RESULT = re.compile(r'(?:ok|FAIL)\s')
SKIP = re.compile(r'\s*--- SKIP:')
TOP_LEVEL_RESULT = re.compile(r'--- (?:PASS|FAIL):')
# A top-level --- FAIL: line or a FAIL package result line.
FAILURE = re.compile(r'--- FAIL:|FAIL\s')
PANIC = re.compile(r'panic:')


def stage_tests_section(stage, log_text):
    """Return the STAGE TESTS section for one stage's log text."""
    lines = log_text.splitlines()
    no_test_files = 0
    packages, skips, results = [], [], []
    for index, line in enumerate(lines):
        if line.startswith('?') and line.endswith('[no test files]'):
            no_test_files += 1
        elif PACKAGE_RESULT.match(line) or line.endswith('[no tests to run]'):
            packages.append(index)
        elif SKIP.match(line):
            skips.append(index)
        elif TOP_LEVEL_RESULT.match(line):
            results.append(index)
    candidates = packages + skips + results
    kept, size = [], 0
    for index in candidates:
        cost = len(lines[index].encode()) + 1
        if len(kept) == MAX_LINES or size + cost > MAX_BYTES:
            break
        kept.append(index)
        size += cost
    return '\n'.join([
        'STAGE TESTS ' + stage,
        *(lines[index] for index in sorted(kept)),
        f'[no test files] packages: {no_test_files}; lines dropped: {len(candidates) - len(kept)}',
    ])


def failed_tests(log_text):
    """The log's top-level --- FAIL: lines, its FAIL package result lines and the
    first line that starts with panic:, in log order."""
    found, panicked = [], False
    for line in log_text.splitlines():
        if FAILURE.match(line):
            found.append(line)
        elif PANIC.match(line) and not panicked:
            found.append(line)
            panicked = True
    return found
