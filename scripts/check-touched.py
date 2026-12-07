#!/usr/bin/env python3
"""Run the acceptance stages that test the Go packages a branch touches, and record the commit they ran on.

Usage: python3 scripts/check-touched.py [--base REF] [--stage NAME]...

REF defaults to origin/main. A touched package is a directory that a /...
pattern can reach (no part named testdata or vendor, or starting with . or _),
that holds a .go file whose name does not start with . or _, tests included,
at the merge base of REF and HEAD or in the working tree, and that holds a
file that differs between that merge base and the working tree: committed,
uncommitted, deleted, or untracked and not ignored by git.
Importers of a touched package are not added. A changed file in no Go package
directory is listed as not mapped: one under web/ or deploy/, for example, or
the go.mod of a module whose root holds no .go file.

Each touched package is listed with the runs recorded in
scripts/acceptance_stages.py that test it: their stage, build tags, and -run
or -test.run filter, or for the dual-node stage its default suite. Each of its
test functions that no recorded run selects and ALLOWLIST does not list is a
warning only.

The script then runs each needed stage once, as a whole-suite run of
scripts/check-system.py runs it (CI's runtime shards add --suite to the
dual-node stage): the row command unchanged, under the same budget, in the
environment that scripts/check-system.sh full and scripts/check-system.py
set, with one log per
stage in .work/touched/, which is also GATEBEAM_ACCEPTANCE_REPORT_DIR.
scripts/check-go.sh runs first. Next, when a needed stage uses the
gatebeam-*:local images, fixed-images runs, then the dual-node stage if it is
needed, before scripts/check-pki.sh rebuilds the binary that stage checks
against the image manifest. The other stages follow in row order. contracts
never runs: scripts/check-go.sh runs its tests.

With --stage NAME, given once for each stage, the run holds only the named
stages of that plan, in the same order. A NAME that is no stage of
scripts/acceptance_stages.py, or a stage the plan does not hold, contracts
included, is a usage error, and so is a stage that uses the gatebeam-*:local
images unless fixed-images is named too.

Before any stage starts, it checks the tools and settings that
prerequisites() lists for each stage of the run, and skips a stage that lacks
one. A stage that uses the gatebeam-*:local images also needs a passing
fixed-images run in the same run. A failed stage does not stop the run.

.work/touched/summary.json, also printed, records HEAD, the base and merge
base, whether the checkout was clean both before and after the run, the
touched packages, the --stage names in plan order or null, and each stage's
command, exit code, duration, log and failed_tests, or why it was skipped.
failed_tests holds the lines of the stage's log that failed_tests() in
scripts/acceptance_log.py picks. For go-and-architecture, steps holds each
step of scripts/check-go.sh with its result, as go_steps() reads it from the
log. When go-and-architecture is in the run and contracts is needed, an entry
for contracts follows and says why contracts did not run: contracts_reason()
gives the cases. A run that starts or ends on a dirty checkout, or that ends
on another HEAD than it started on, is not evidence for HEAD. After the
summary, when a stage other than contracts failed or was skipped, a FAILURES
block gives, for each such stage, why it was skipped, or its exit code, the
steps of scripts/check-go.sh that did not pass and its first FAILURE_LINES
failed_tests lines.

Exit status: 0 when every stage of the run other than contracts ran and
passed; 1 when one failed or was skipped; 2 on a usage error or a git command
that fails before any stage runs.
"""
import argparse
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import time

from acceptance_budget import aggregate
from acceptance_log import failed_tests, stage_tests_section
from acceptance_phases import DUAL_NODE_STAGE
from acceptance_stages import ALLOWLIST, STAGES, builds, runs, stage_calls
from git_changes import GitError, changed_paths, git
from go_test_selection import (Unevaluable, build_constraint, ignored_file, pattern_matches, pattern_skips, resolve,
                               selected, test_functions)

ROOT = Path(__file__).resolve().parents[1]
OUT = Path('.work') / 'touched'
GO_STAGE = 'go-and-architecture'
CONTRACTS = 'contracts'
IMAGE_BUILD = 'fixed-images'
# The stages whose tests run the gatebeam-*:local images that fixed-images builds.
IMAGE_STAGES = frozenset({'archive-query', 'compose-runtime', DUAL_NODE_STAGE, 'browser-operations',
                          'capacity-100k', 'capacity-1m', 'capacity-4096', 'capacity-near2gib'})
# The stages whose scripts look up the pinned nginx image with `docker image
# inspect`, which does not pull it: scripts/check-edge.sh and scripts/check-web.sh.
NGINX_STAGES = frozenset({'native-edge-supervisor', 'browser-ingress', 'browser-pki', 'browser-operations'})
NGINX_IMAGE = re.compile(r'ghcr\.io/nginx/nginx-unprivileged@sha256:[0-9a-f]{64}')
NOT_EVIDENCE = 'not evidence for HEAD: the checkout was dirty or HEAD moved during the run'
# The steps of scripts/check-go.sh, in order, as its step lines name them.
GO_STEPS = ('gofmt', 'bounded command tests', 'go vet', 'Docker probe', 'go test', 'architecture checks')
# The steps of scripts/check-go.sh that run what contracts runs: go test of
# ./tests/e2e, within go test ./..., and scripts/check-architecture.sh.
CONTRACTS_STEPS = ('go test', 'architecture checks')
STEP_START = re.compile(r'START (.+?) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ(?: |$)')
STEP_END = re.compile(r'(passed|failed): (.+?)(?: \(exit (\d+)\))?$')
# The failed_tests lines that the FAILURES block prints for one stage.
FAILURE_LINES = 20


def go_steps(log_text):
    """Each step in GO_STEPS with its result in LOG_TEXT, a log of scripts/check-go.sh.

    The result is passed or failed, the latter with the exit status, when the
    step printed the line that ends it; unfinished when it printed its START
    line and no such line, as when the stage's budget runs out; and not reached
    when it printed no START line."""
    started, ended = set(), {}
    for line in log_text.splitlines():
        start, end = STEP_START.match(line), STEP_END.match(line)
        if start:
            started.add(start.group(1))
        elif end:
            ended[end.group(2)] = end
    steps = []
    for name in GO_STEPS:
        if name in ended:
            step = {'step': name, 'result': ended[name].group(1)}
            if ended[name].group(3) is not None:
                step['exit_code'] = int(ended[name].group(3))
        else:
            step = {'step': name, 'result': 'unfinished' if name in started else 'not reached'}
        steps.append(step)
    return steps


def contracts_reason(go):
    """Why contracts does not run, given GO, the summary entry of go-and-architecture.

    When go-and-architecture was skipped: the reason it was skipped. When it
    passed: covered by scripts/check-go.sh. When it failed: not run, and either
    that each step in CONTRACTS_STEPS ended, passed or failed, or which of them
    did not."""
    if 'skipped' in go:
        return go['skipped']
    if go['exit_code'] == 0:
        return 'covered by scripts/check-go.sh'
    not_ended = [step['step'] for step in go['steps']
                 if step['step'] in CONTRACTS_STEPS and step['result'] not in ('passed', 'failed')]
    if not not_ended:
        return 'not run: scripts/check-go.sh failed; its %s steps ended' % ' and '.join(CONTRACTS_STEPS)
    return 'not run: scripts/check-go.sh failed before %s ended' % ' and '.join(not_ended)


def failures(entries):
    """The FAILURES block for the summary entries ENTRIES of the stages that failed or were skipped."""
    lines = ['FAILURES']
    for entry in entries:
        if 'skipped' in entry:
            lines.append('%s: skipped: %s' % (entry['name'], entry['skipped']))
            continue
        lines.append('%s: exit %d' % (entry['name'], entry['exit_code']))
        for step in entry.get('steps', []):
            if step['result'] == 'failed':
                lines.append('  failed: %s (exit %d)' % (step['step'], step['exit_code']))
            elif step['result'] != 'passed':
                lines.append('  %s: %s' % (step['result'], step['step']))
        lines += ['  ' + line for line in entry['failed_tests'][:FAILURE_LINES]]
        if len(entry['failed_tests']) > FAILURE_LINES:
            lines.append('  %d more in failed_tests' % (len(entry['failed_tests']) - FAILURE_LINES))
    return '\n'.join(lines)


def go_file(name):
    """Whether the go command reads a file of this name: a .go file not starting with . or _."""
    return name.endswith('.go') and not ignored_file(name)


def holds_go_file(root, directory):
    path = Path(root, directory)
    return path.is_dir() and any(go_file(entry.name) and entry.is_file() for entry in path.iterdir())


def touched(root, merge_base):
    """(touched package directories, changed paths in no Go package directory), both sorted.

    A directory that a /... pattern leaves out, such as testdata, is no package directory here."""
    tree = git(root, 'ls-tree', '-r', '-z', '--name-only', '--full-tree', merge_base).decode()
    at_base = {posixpath.dirname(path) for path in tree.split('\0') if path and go_file(posixpath.basename(path))}
    packages, unmapped = set(), []
    for path in changed_paths(root, merge_base):
        directory = posixpath.dirname(path)
        if not pattern_skips(directory) and (directory in at_base or holds_go_file(root, directory)):
            packages.add(directory)
        else:
            unmapped.append(path)
    return sorted(packages), unmapped


def module_roots(root):
    """The directories that hold a go.mod, tracked or untracked, '.' for the root."""
    listed = git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', 'go.mod', '*/go.mod')
    return sorted({posixpath.dirname(path) or '.' for path in listed.decode().split('\0') if path})


def stage_runs(directory, roots):
    """(stage name, 'stage (-tags T, -run F)') for each recorded run that tests the package in DIRECTORY, in row order."""
    found = []
    for stage in STAGES:
        stage_builds = builds(stage)
        for run in runs(stage):
            packages, tags, pattern = resolve(run, stage_builds)
            if not any(pattern_matches(package, directory, roots) for package in packages):
                continue
            details = ['-tags ' + ','.join(tags)] if tags else []
            if stage.suites is not None:
                # One run per scenario of the default suite; name the suite instead.
                details.append('the scenarios of --suite all')
            elif pattern:
                details.append(('-test.run ' if run.binary else '-run ') + pattern)
            entry = (stage.name, stage.name + (' (%s)' % ', '.join(details) if details else ''))
            if entry not in found:
                found.append(entry)
    return found


def unselected(root, directory, roots, calls):
    """(test functions in DIRECTORY that no run among CALLS selects and ALLOWLIST does not list,
    build constraints there that build tags alone cannot decide)."""
    path = Path(root, directory)
    names = sorted(entry.name for entry in path.iterdir()
                   if entry.name.endswith('_test.go') and not ignored_file(entry.name) and entry.is_file()) if path.is_dir() else []
    missing, problems = [], []
    for name in names:
        relative = posixpath.join(directory, name)
        source = (path / name).read_text(errors='replace')
        try:
            constraint = build_constraint(source, relative)
        except Unevaluable as error:
            problems.append(str(error))
            continue
        functions = test_functions(source)
        chosen = set().union(*(selected(stage, directory, constraint, functions, roots) for stage in calls))
        missing += ['%s %s' % (relative, function) for function in functions
                    if function not in chosen and (directory, function) not in ALLOWLIST]
    return missing, problems


def plan(needed):
    """The stages to run, in order, for the stage names NEEDED; and whether contracts is needed."""
    needed = set(needed)
    if needed:
        needed.add(GO_STAGE)
    if needed & IMAGE_STAGES:
        needed.add(IMAGE_BUILD)
    first = [name for name in (GO_STAGE, IMAGE_BUILD, DUAL_NODE_STAGE) if name in needed]
    rest = [stage.name for stage in STAGES if stage.name in needed and stage.name not in first and stage.name != CONTRACTS]
    return first + rest, CONTRACTS in needed


def prerequisites(name):
    """The tools and settings that stage NAME needs, as check() names them."""
    needs = ['go', 'docker', 'Docker daemon']
    if name == IMAGE_BUILD:
        # scripts/build-system.sh builds the images with buildx.
        needs.append('docker buildx')
    if name in NGINX_STAGES:
        needs.append('nginx image')
    if name == 'standard-ca-rotation-restart':
        needs.append('GATEBEAM_TEST_OPENSSL')
    if name == 'backup-recovery':
        needs.append('openssl')
    if name in ('backup-recovery', 'archive-query', 'browser-operations'):
        # Their scripts poll the S3 fixture with curl.
        needs.append('curl')
    if name == DUAL_NODE_STAGE:
        needs.append('rg')
    if name.startswith('browser-'):
        # Playwright itself comes from the stage's own pnpm install.
        needs += ['pnpm', 'browser']
    return needs


def pinned_nginx_image():
    """The nginx image that scripts/check-edge.sh pins."""
    found = NGINX_IMAGE.search((ROOT / 'scripts/check-edge.sh').read_text())
    if found is None:
        raise ValueError('scripts/check-edge.sh pins no nginx image')
    return found.group(0)


def browser_found(env):
    """Whether a browser for GATEBEAM_BROWSER_CHANNEL appears installed.

    For chrome, Google Chrome at its standard macOS or Linux path; for
    chromium, any chromium build in the Playwright browser cache. Other
    channels are not checked."""
    channel = env['GATEBEAM_BROWSER_CHANNEL']
    if channel == 'chrome':
        return any(os.access(path, os.X_OK) for path in (
            '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/opt/google/chrome/chrome'))
    if channel == 'chromium':
        default = '~/Library/Caches/ms-playwright' if sys.platform == 'darwin' else '~/.cache/ms-playwright'
        browsers = Path(os.path.expanduser(env.get('PLAYWRIGHT_BROWSERS_PATH') or default))
        return browsers.is_dir() and any(entry.name.startswith('chromium') for entry in browsers.iterdir())
    return True


def succeeds(command, env):
    try:
        return subprocess.run(command, env=env, capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def check(requirement, env):
    """None when REQUIREMENT holds under ENV, else what is missing."""
    path = env.get('PATH', '')
    if requirement in ('go', 'docker', 'rg', 'pnpm', 'curl'):
        return None if shutil.which(requirement, path=path) else '%s on PATH' % requirement
    if requirement == 'Docker daemon':
        return None if succeeds(['docker', 'version', '--format', '{{.Server.Version}}'], env) else 'a reachable Docker daemon'
    if requirement == 'docker buildx':
        return None if succeeds(['docker', 'buildx', 'version'], env) else 'docker buildx'
    if requirement == 'nginx image':
        image = pinned_nginx_image()
        return None if succeeds(['docker', 'image', 'inspect', image], env) else 'the image %s, pulled' % image
    if requirement == 'GATEBEAM_TEST_OPENSSL':
        value = env.get('GATEBEAM_TEST_OPENSSL', '')
        return None if value and os.access(value, os.X_OK) else 'GATEBEAM_TEST_OPENSSL naming an OpenSSL 3 executable'
    if requirement == 'openssl':
        value = env.get('GATEBEAM_TEST_OPENSSL', '')
        found = os.access(value, os.X_OK) if value else shutil.which('openssl', path=path)
        return None if found else 'GATEBEAM_TEST_OPENSSL, or openssl on PATH'
    if requirement == 'browser':
        channel = env['GATEBEAM_BROWSER_CHANNEL']
        return None if browser_found(env) else 'the %s browser for GATEBEAM_BROWSER_CHANNEL' % channel
    raise ValueError('unknown requirement %r' % requirement)


def stage_environment(base, report_dir):
    """BASE with the settings every stage of a full run gets, and REPORT_DIR as its report directory."""
    env = dict(base)
    # What scripts/check-system.sh full sets before it runs scripts/check-system.py,
    env['GATEBEAM_BROWSER_CHANNEL'] = env.get('GATEBEAM_BROWSER_CHANNEL') or 'chrome'
    env['PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS'] = 'false'
    # and what scripts/check-system.py sets for every stage. test_check_touched.py
    # checks these against a run of scripts/check-system.py.
    env['GATEBEAM_TEST_QUERY_IMAGE'] = 'gatebeam-query:local'
    env['GATEBEAM_COMPOSE_EXACT_IMAGES'] = '1'
    env['GATEBEAM_ACCEPTANCE_REPORT_DIR'] = str(report_dir)
    env['GATEBEAM_TEST_DB'] = 'owned'
    return env


def bounded_command(budget, command):
    """The command line that runs stage COMMAND under BUDGET seconds, as scripts/check-system.py runs it."""
    return ['python3', 'scripts/bounded-command.py', str(budget), 'sh', *command]


def run_stage(root, budget, command, log_path, env):
    """Run stage COMMAND under BUDGET with its output in LOG_PATH; return its exit code."""
    with open(log_path, 'wb') as log:
        return subprocess.call(bounded_command(budget, command), cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)


def head_and_status(root):
    return git(root, 'rev-parse', 'HEAD').decode().strip(), bool(git(root, 'status', '--porcelain').strip())


def main(argv=None, root=ROOT, environ=None, run=run_stage, probe=check):
    parser = argparse.ArgumentParser(prog='check-touched.py', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base', metavar='REF', default='origin/main')
    parser.add_argument('--stage', metavar='NAME', action='append',
                        help='run only this stage of the plan; give once for each stage')
    args = parser.parse_args(argv)
    by_name = {stage.name: stage for stage in STAGES}
    for name in args.stage or ():
        if name not in by_name:
            print('check-touched.py: unknown stage %s' % name, file=sys.stderr)
            return 2
    root = Path(root)
    try:
        head, dirty = head_and_status(root)
        if not args.base or args.base.startswith('-'):
            raise GitError('invalid base %r' % args.base)
        try:
            base = git(root, 'rev-parse', '--verify', '--quiet', args.base + '^{commit}').decode().strip()
        except GitError:
            raise GitError('base %s does not name a commit' % args.base) from None
        merge_base = git(root, 'merge-base', base, head).decode().strip()
        packages, unmapped = touched(root, merge_base)
        roots = module_roots(root)
    except GitError as error:
        print('check-touched.py: %s' % error, file=sys.stderr)
        return 2

    calls = [stage_calls(stage) for stage in STAGES]
    reports, needed = [], set()
    for directory in packages:
        entries = stage_runs(directory, roots)
        missing, problems = unselected(root, directory, roots, calls)
        needed.update(name for name, _ in entries)
        reports.append({'package': directory or '.', 'stages': [text for _, text in entries],
                        'selected_by_no_stage': missing, 'undecidable_build_constraints': problems})
    order, contracts_needed = plan(needed)
    if args.stage:
        unplanned = [name for name in args.stage if name not in order]
        for name in unplanned:
            print('check-touched.py: stage %s is not in the plan, which holds %s' % (name, ', '.join(order) or 'no stage'),
                  file=sys.stderr)
        unbuilt = [name for name in args.stage if name in IMAGE_STAGES and IMAGE_BUILD not in args.stage]
        for name in unbuilt:
            print('check-touched.py: stage %s needs a passing %s run in the same run: add --stage %s'
                  % (name, IMAGE_BUILD, IMAGE_BUILD), file=sys.stderr)
        if unplanned or unbuilt:
            return 2
        planned, order = order, [name for name in order if name in args.stage]
    out = root / OUT
    out.mkdir(parents=True, exist_ok=True)
    for old in [out / 'summary.json', *out.glob('*.log')]:
        old.unlink(missing_ok=True)
    env = stage_environment(environ if environ is not None else os.environ, out)
    results = {}
    for need in {need for name in order for need in prerequisites(name)}:
        results[need] = probe(need, env)
    lacking = {name: [results[need] for need in prerequisites(name) if results[need]] for name in order}

    print('Touched packages against %s (merge base %s); importers are not included:' % (args.base, merge_base[:12]))
    for report in reports:
        print('  %s: %s' % (report['package'], ', '.join(report['stages']) or 'no stage'))
        for line in report['selected_by_no_stage']:
            print('    warning: selected by no stage: %s' % line)
        for line in report['undecidable_build_constraints']:
            print('    warning: build constraint that build tags alone cannot decide: %s' % line)
    for path in unmapped:
        print('  not mapped: %s' % path)
    if args.stage:
        print('Stages: %s, selected by --stage from the plan: %s' % (', '.join(order), ', '.join(planned)), flush=True)
    else:
        print('Stages: %s' % (', '.join(order) or 'none'), flush=True)

    summary = {
        'head': head, 'base': {'ref': args.base, 'commit': base, 'merge_base': merge_base},
        'clean': not dirty, 'evidence_for_head': False,
        'importers_included': False, 'packages': reports, 'not_mapped': unmapped,
        'selected_stages': order if args.stage else None, 'stages': [], 'exit_code': None,
    }
    path = out / 'summary.json'

    def save():
        path.write_text(json.dumps(summary, indent=2) + '\n')

    save()
    passed = set()
    for name in order:
        stage = by_name[name]
        entry = {'name': name, 'command': list(stage.command)}
        if lacking[name]:
            entry['skipped'] = 'missing prerequisite: ' + '; '.join(lacking[name])
        elif name in IMAGE_STAGES and IMAGE_BUILD not in passed:
            entry['skipped'] = 'missing prerequisite: a passing %s run' % IMAGE_BUILD
        else:
            budget = aggregate(stage.budget)
            log_path = out / (name + '.log')
            print('RUN %s budget=%gs base_budget=%ss' % (name, budget, stage.budget), flush=True)
            start = time.monotonic()
            code = run(root, budget, list(stage.command), log_path, env)
            entry.update(exit_code=code, seconds=round(time.monotonic() - start, 3), log=str(log_path))
            print('%s %s elapsed=%.3fs log=%s' % ('PASS' if code == 0 else 'FAIL', name, entry['seconds'], log_path))
            log_text = log_path.read_text(errors='replace')
            entry['failed_tests'] = failed_tests(log_text)
            if name == GO_STAGE:
                entry['steps'] = go_steps(log_text)
            print(stage_tests_section(name, log_text), flush=True)
            if code == 0:
                passed.add(name)
        entries = [entry]
        if name == GO_STAGE and contracts_needed:
            entries.append({'name': CONTRACTS, 'command': list(by_name[CONTRACTS].command), 'skipped': contracts_reason(entry)})
        for item in entries:
            if 'skipped' in item:
                print('SKIP %s: %s' % (item['name'], item['skipped']), flush=True)
            summary['stages'].append(item)
        save()

    head_after, dirty_after = head_and_status(root)
    summary['clean'] = not (dirty or dirty_after)
    summary['evidence_for_head'] = summary['clean'] and head_after == head
    if not summary['evidence_for_head']:
        summary['note'] = NOT_EVIDENCE
    failed = [entry for entry in summary['stages']
              if entry.get('exit_code', 0) != 0 or ('skipped' in entry and entry['name'] != CONTRACTS)]
    summary['exit_code'] = 1 if failed else 0
    save()
    print(json.dumps(summary, indent=2))
    print('Summary: %s' % path)
    if failed:
        print(failures(failed))
    return summary['exit_code']


if __name__ == '__main__':
    sys.exit(main())
