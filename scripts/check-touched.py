#!/usr/bin/env python3
"""Run the workflow and tooling contract tests and the checks that a branch's changed files map
to, and record the commit they ran on.

Usage: python3 scripts/check-touched.py [--base REF] [--stage NAME]...
       python3 scripts/check-touched.py --carry

REF defaults to origin/main. A changed file is one that differs between the
merge base of REF and HEAD and the working tree: committed, uncommitted,
deleted, or untracked and not ignored by git. A touched package is a
directory that a /... pattern can reach (no part named testdata or vendor, or
starting with . or _), that holds a .go file whose name does not start with .
or _, tests included, at that merge base or in the working tree, and that
holds a changed file. Importers of a touched package are not added.

A changed file under scripts/, or one whose name ends in .md, maps to unit
test files, which are the scripts/test_*.py files that the working tree holds
and that git tracks or does not ignore. A changed scripts/test_*.py file that
the working tree holds maps to itself; a deleted one maps to none. Any other
changed file under scripts/ maps to scripts/test_<module>.py, where <module>
is its file name without the extension and with each - replaced by _, and to
each unit test file that imports <module> or names the file name, not as part
of a longer name; a deleted file also maps to each one whose text at the
merge base did. Every changed file whose name ends in .md, in any directory,
maps to scripts/test_check_doc_pointers.py, one of whose tests runs
scripts/check-doc-pointers.py on this repository. A changed file under
scripts/ that maps to no unit test file, such as a deleted scripts/test_*.py
file, is listed as no unit test, a warning only about this Python mapping.

A changed file named by a command argument in scripts/acceptance_stages.py
maps to that stage, excluding contracts. A changed non-Markdown file under
web/ maps to the browser stages, except web/tests/<suite>.spec.ts for a
recorded browser suite, which maps only to browser-<suite>. A file can map
through both its path and its Go package. Files reached through a stage
script or read by a test do not gain a stage mapping from that reference.

Each touched package is listed with the runs recorded in
scripts/acceptance_stages.py that test it: their stage, build tags, and -run
or -test.run filter, or for the dual-node stage its default suite. Each of its
test functions that no recorded run selects and ALLOWLIST does not list is a
warning only.

The script first runs the unit test files that the changed files map to, as
the entry script-unit-tests: one command for each file,
python3 -m unittest discover -v -s scripts -p <file name>, in the environment
the script started in, each after a line `$ <command>` in
.work/touched/script-unit-tests.log.

Next, workflow-tooling-contracts runs the commands of the Check workflow
and tooling contracts step in .github/actions/native-acceptance/action.yml
in the caller's environment. The commands share a log, and each runs even
if an earlier command fails. The Python discovery includes the unit test
files run by script-unit-tests.

It then runs each needed acceptance stage once, as a whole-suite run of
scripts/check-system.py runs it (CI's runtime shards add --suite to the
dual-node stage): the row command unchanged, under the same budget, in the
environment that scripts/check-system.sh full and scripts/check-system.py
set, with one log per
stage in .work/touched/, which is also GATEBEAM_ACCEPTANCE_REPORT_DIR.
Of these, scripts/check-go.sh runs first. Next, when a needed stage uses the
gatebeam-*:local images, fixed-images runs, then the dual-node stage if it is
needed, before scripts/check-pki.sh rebuilds the binary that stage checks
against the image manifest. The other stages follow in row order. contracts
never runs: scripts/check-go.sh runs its tests. Below, the stages of the run
include script-unit-tests and workflow-tooling-contracts.

With --stage NAME, given once for each stage, the run holds only the named
stages of that plan, in the same order. A NAME that is none of
script-unit-tests, workflow-tooling-contracts and the stages of
scripts/acceptance_stages.py, or a stage the plan does not hold, contracts
included, is a usage error, and so is a stage
that uses the gatebeam-*:local images unless fixed-images is named too.

Before any stage starts, it checks the tools and settings that
prerequisites() lists for each stage of the run, none for script-unit-tests,
and skips a stage that lacks one. A stage that uses the gatebeam-*:local
images also needs a passing fixed-images run in the same run. A failed stage
does not stop the run.

.work/touched/summary.json, also printed, records HEAD and its tree as the
run starts, the base and merge base, whether the checkout was clean both
before and after the run, the touched packages, the changed files that map to
unit test files, with those files, the changed files listed as no unit test
and as not mapped, the changed files in uncovered_files,
the --stage names in plan order or null, and each stage's command, exit code,
duration, log and failed_tests, or why it was skipped. For
script-unit-tests and workflow-tooling-contracts, command lists the commands,
the exit code is the first nonzero exit status among them or 0, and
failed_tests holds the lines of the log that start with FAIL: or ERROR:.
For stages of scripts/acceptance_stages.py, failed_tests holds
the lines of the stage's log that failed_tests() in
scripts/acceptance_log.py picks. For go-and-architecture, steps holds each
step of scripts/check-go.sh with its result, as go_steps() reads it from the
log. When go-and-architecture is in the run and contracts is needed, an entry
for contracts follows and says why contracts did not run: contracts_reason()
gives the cases.

A file is uncovered when no stage it maps to ran, including on a
--stage run or when prerequisites are missing. A run that fails still
counts as a run. A unit test mapping counts when script-unit-tests or
workflow-tooling-contracts runs, a contracts mapping counts when
go-and-architecture runs, and a Node test file named by
workflow-tooling-contracts counts when that entry runs. A file outside
scripts/ with no Go package, unit test or stage mapping is also listed as not
mapped. An uncovered file with a mapping is printed as not covered by this
run; one with none is printed as only covered by the required checks.

A run that starts or ends on a dirty checkout, or that ends
on another HEAD than it started on, is not evidence for HEAD. After the
summary, when a stage other than contracts failed or was skipped, a FAILURES
block gives, for each such stage, why it was skipped, or its exit code, the
steps of scripts/check-go.sh that did not pass and its first FAILURE_LINES
failed_tests lines.

With --carry, which takes no other option, the script runs nothing. When
.work/touched/summary.json records a run that was evidence for its head, the
checkout is clean, and the tree of HEAD is the summary's tree, as after an
amend that changes only the commit message, it sets the summary's head to
HEAD, writes the summary and prints it. The summary's carried_from names the
commit the run ran on: the first carry that moves the summary's head sets
carried_from to the head it replaces, and later carries leave it as it is. A
carry on a summary whose head is HEAD already sets nothing and prints the
summary unchanged. The run's result stays in its exit_code. Otherwise it
prints why it cannot carry: no readable summary, a run that was not evidence
for its head, a dirty checkout, or another tree.

Exit status: 0 when every stage of the run other than contracts ran and
passed; 1 when one failed or was skipped; 2 on a usage error or a git command
that fails before any stage runs. With --carry: 0 when it prints the summary,
1 when it cannot carry, and 2 on a usage error or a git command that fails.
"""
import argparse
import ast
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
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
# The summary entry that runs the unit tests of changed files, named unlike any stage of acceptance_stages.py.
SCRIPT_TESTS = 'script-unit-tests'
TOOLING_CONTRACTS = 'workflow-tooling-contracts'
NODE_TESTS = ('scripts/test_install_pnpm.mjs', 'scripts/test_install_pnpm_native.mjs',
              'scripts/test_install_playwright.mjs')
TOOLING_COMMANDS = (
    ('python3', '-m', 'unittest', 'discover', '-s', 'scripts', '-p', 'test_*.py'),
    ('node', '--test', *NODE_TESTS),
)
# The unit test file, one of whose tests runs scripts/check-doc-pointers.py on this repository.
DOC_POINTER_TESTS = 'scripts/test_check_doc_pointers.py'
UNITTEST_FAILURE = re.compile(r'(?:FAIL|ERROR): ')
# The lines of a unit test log printed after its run: each command, and the totals unittest prints.
UNITTEST_RESULT = re.compile(r'\$ |Ran \d+ tests? in |OK\b|FAILED \(')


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


def touched(root, merge_base, paths=None):
    """(touched package directories, changed paths in no Go package directory), both sorted.

    PATHS are the changed paths, by default those that changed_paths() gives for MERGE_BASE.
    A directory that a /... pattern leaves out, such as testdata, is no package directory here."""
    tree = git(root, 'ls-tree', '-r', '-z', '--name-only', '--full-tree', merge_base).decode()
    at_base = {posixpath.dirname(path) for path in tree.split('\0') if path and go_file(posixpath.basename(path))}
    packages, unmapped = set(), []
    for path in changed_paths(root, merge_base) if paths is None else paths:
        directory = posixpath.dirname(path)
        if not pattern_skips(directory) and (directory in at_base or holds_go_file(root, directory)):
            packages.add(directory)
        else:
            unmapped.append(path)
    return sorted(packages), unmapped


def in_scripts(path):
    """Whether repo path PATH is under scripts/."""
    return path.startswith('scripts/')


def is_unit_test(path):
    """Whether repo path PATH has the form scripts/test_*.py."""
    name = posixpath.basename(path)
    return posixpath.dirname(path) == 'scripts' and name.startswith('test_') and name.endswith('.py')


def module_name(path):
    """The module name of repo path PATH: its file name without the extension, with - replaced by _."""
    return posixpath.splitext(posixpath.basename(path))[0].replace('-', '_')


def imported_modules(source):
    """The first part of each module name that an absolute import statement in SOURCE, Python code, names; none when it does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split('.')[0])
    return names


def names_file(source, imported, path):
    """Whether a test file with SOURCE, whose import statements name IMPORTED, imports the module of repo path PATH
    or holds its file name, not as part of a longer name."""
    name = re.compile(r'(?<![\w.-])%s(?![\w-]|\.\w)' % re.escape(posixpath.basename(path)))
    return module_name(path) in imported or name.search(source) is not None


def unit_tests(root, merge_base, changed):
    """{path: the unit test files it maps to, sorted} for each path in CHANGED that is under scripts/ or ends in .md,
    as the module docstring describes; MERGE_BASE holds the test files' text before a deleted path was deleted."""
    listed = git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', 'scripts/test_*.py')
    tests = sorted({path for path in listed.decode().split('\0') if is_unit_test(path) and Path(root, path).is_file()})
    sources = {test: Path(root, test).read_text(errors='replace') for test in tests}
    imports = {test: imported_modules(source) for test, source in sources.items()}
    at_base = {}

    def base_source(test):
        if test not in at_base:
            try:
                source = git(root, 'cat-file', '-p', '%s:%s' % (merge_base, test)).decode(errors='replace')
            except GitError:
                source = ''
            at_base[test] = (source, imported_modules(source))
        return at_base[test]

    mapping = {}
    for path in changed:
        if not in_scripts(path) and not path.endswith('.md'):
            continue
        found = set()
        if path.endswith('.md') and DOC_POINTER_TESTS in sources:
            found.add(DOC_POINTER_TESTS)
        if is_unit_test(path):
            if path in sources:
                found.add(path)
        elif in_scripts(path):
            own = 'scripts/test_%s.py' % module_name(path)
            if own in sources:
                found.add(own)
            deleted = not Path(root, path).exists()
            found.update(test for test in tests if names_file(sources[test], imports[test], path)
                         or (deleted and names_file(*base_source(test), path)))
        mapping[path] = sorted(found)
    return mapping


def unit_test_commands(tests):
    """For each file of TESTS, the command python3 -m unittest discover -v -s scripts -p <its file name>."""
    return [['python3', '-m', 'unittest', 'discover', '-v', '-s', 'scripts', '-p', posixpath.basename(test)]
            for test in tests]


def run_unit_tests(root, commands, log_path, env):
    """Run each of COMMANDS in ROOT, in turn, under ENV, writing a line `$ <command>` and then its output to
    LOG_PATH; return the first nonzero exit status, or 0."""
    status = 0
    with open(log_path, 'wb') as log:
        for command in commands:
            log.write(('$ %s\n' % shlex.join(command)).encode())
            log.flush()
            code = subprocess.call(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
            status = status or code
    return status


def print_result(name, code, seconds, log_path):
    """Print the line that ends the run of stage NAME."""
    print('%s %s elapsed=%.3fs log=%s' % ('PASS' if code == 0 else 'FAIL', name, seconds, log_path))


def unit_test_entry(name, root, commands, log_path, env):
    """Run COMMANDS with run_unit_tests(), print the run as a stage's, and return its summary entry."""
    print('RUN %s' % name, flush=True)
    start = time.monotonic()
    code = run_unit_tests(root, commands, log_path, env)
    entry = {'name': name, 'command': commands, 'exit_code': code,
             'seconds': round(time.monotonic() - start, 3), 'log': str(log_path)}
    print_result(name, code, entry['seconds'], log_path)
    lines = log_path.read_text(errors='replace').splitlines()
    entry['failed_tests'] = [line for line in lines if UNITTEST_FAILURE.match(line)]
    print('\n'.join(line for line in lines if UNITTEST_RESULT.match(line)), flush=True)
    return entry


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


def file_stages(path):
    """Stages whose command names PATH, plus the browser stages that cover a web file."""
    names = {stage.name for stage in STAGES if stage.name != CONTRACTS
             and any(arg.removeprefix('./') == path for arg in stage.command)}
    if path.startswith('web/') and not path.endswith('.md'):
        browser = {stage.name for stage in STAGES if stage.name.startswith('browser-')}
        suites = {'web/tests/%s.spec.ts' % name.removeprefix('browser-'): name for name in browser}
        names.update({suites[path]} if path in suites else browser)
    return names


def prerequisites(name):
    """The tools and settings that stage NAME needs, as check() names them; none for SCRIPT_TESTS."""
    if name == SCRIPT_TESTS:
        return []
    if name == TOOLING_CONTRACTS:
        return ['python3', 'node']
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
    if requirement in ('go', 'docker', 'pnpm', 'curl', 'python3', 'node'):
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


def head_tree(root):
    return git(root, 'rev-parse', 'HEAD^{tree}').decode().strip()


def carry(root):
    """Move the summary in ROOT to HEAD as the module docstring's --carry describes; return the exit status."""
    path = root / OUT / 'summary.json'
    try:
        head, dirty = head_and_status(root)
        tree = head_tree(root)
    except GitError as error:
        print('check-touched.py: %s' % error, file=sys.stderr)
        return 2
    reason = None
    try:
        summary = json.loads(path.read_text())
    except (OSError, ValueError):
        reason = 'no readable summary at %s' % path
    else:
        if not summary.get('evidence_for_head'):
            reason = 'the summary is not evidence for its head %s' % summary.get('head')
        elif dirty:
            reason = 'the checkout is dirty'
        elif summary.get('tree') != tree:
            reason = "the tree of HEAD, %s, is not the summary's tree, %s" % (tree, summary.get('tree'))
    if reason:
        print('check-touched.py: cannot carry: %s' % reason, file=sys.stderr)
        return 1
    if summary['head'] != head:
        summary.setdefault('carried_from', summary['head'])
        summary['head'] = head
        path.write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
    print('Summary: %s' % path)
    return 0


def main(argv=None, root=ROOT, environ=None, run=run_stage, probe=check):
    parser = argparse.ArgumentParser(prog='check-touched.py', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base', metavar='REF', help='default: origin/main')
    parser.add_argument('--stage', metavar='NAME', action='append',
                        help='run only this stage of the plan; give once for each stage')
    parser.add_argument('--carry', action='store_true',
                        help='run nothing; move an evidence summary to HEAD when the checkout is clean '
                             'and HEAD has the tree it ran on')
    args = parser.parse_args(argv)
    root = Path(root)
    if args.carry:
        if args.base is not None or args.stage:
            print('check-touched.py: --carry takes no other option', file=sys.stderr)
            return 2
        return carry(root)
    if args.base is None:
        args.base = 'origin/main'
    by_name = {stage.name: stage for stage in STAGES}
    for name in args.stage or ():
        if name not in by_name and name not in (SCRIPT_TESTS, TOOLING_CONTRACTS):
            print('check-touched.py: unknown stage %s' % name, file=sys.stderr)
            return 2
    try:
        head, dirty = head_and_status(root)
        tree = head_tree(root)
        if not args.base or args.base.startswith('-'):
            raise GitError('invalid base %r' % args.base)
        try:
            base = git(root, 'rev-parse', '--verify', '--quiet', args.base + '^{commit}').decode().strip()
        except GitError:
            raise GitError('base %s does not name a commit' % args.base) from None
        merge_base = git(root, 'merge-base', base, head).decode().strip()
        changed = changed_paths(root, merge_base)
        packages, unmapped = touched(root, merge_base, changed)
        mapped = unit_tests(root, merge_base, changed)
        roots = module_roots(root)
    except GitError as error:
        print('check-touched.py: %s' % error, file=sys.stderr)
        return 2

    calls = [stage_calls(stage) for stage in STAGES]
    reports, package_stages = [], {}
    for directory in packages:
        entries = stage_runs(directory, roots)
        missing, problems = unselected(root, directory, roots, calls)
        package_stages[directory] = {name for name, _ in entries}
        reports.append({'package': directory or '.', 'stages': [text for _, text in entries],
                        'selected_by_no_stage': missing, 'undecidable_build_constraints': problems})
    stages_by_file = {path: file_stages(path) | package_stages.get(posixpath.dirname(path), set())
                      for path in changed}
    order, contracts_needed = plan(set().union(*stages_by_file.values()))
    unit = [{'path': path, 'tests': tests} for path, tests in sorted(mapped.items()) if tests]
    no_unit_test = [path for path, tests in sorted(mapped.items()) if not tests and in_scripts(path)]
    not_mapped = [path for path in unmapped if not in_scripts(path) and not mapped.get(path) and not stages_by_file[path]]
    commands = unit_test_commands(sorted({test for entry in unit for test in entry['tests']}))
    unit_commands = {TOOLING_CONTRACTS: [list(command) for command in TOOLING_COMMANDS]}
    if commands:
        unit_commands = {SCRIPT_TESTS: commands, **unit_commands}
    order = list(unit_commands) + order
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
    caller_env = dict(environ if environ is not None else os.environ)
    env = stage_environment(caller_env, out)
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
    for path in not_mapped:
        print('  not mapped: %s' % path)
    if unit or no_unit_test:
        print('Unit tests of changed files under scripts/ and changed .md files:')
        for entry in unit:
            print('  %s: %s' % (entry['path'], ', '.join(entry['tests'])))
        for path in no_unit_test:
            print('  no unit test: %s' % path)
    if args.stage:
        print('Stages: %s, selected by --stage from the plan: %s' % (', '.join(order), ', '.join(planned)), flush=True)
    else:
        print('Stages: %s' % (', '.join(order) or 'none'), flush=True)

    summary = {
        'head': head, 'tree': tree, 'base': {'ref': args.base, 'commit': base, 'merge_base': merge_base},
        'clean': not dirty, 'evidence_for_head': False,
        'importers_included': False, 'packages': reports, 'not_mapped': not_mapped,
        'unit_tests': unit, 'no_unit_test': no_unit_test, 'uncovered_files': None,
        'selected_stages': order if args.stage else None, 'stages': [], 'exit_code': None,
    }
    path = out / 'summary.json'

    def save():
        path.write_text(json.dumps(summary, indent=2) + '\n')

    save()
    passed = set()
    for name in order:
        command = unit_commands[name] if name in unit_commands else list(by_name[name].command)
        entry = {'name': name, 'command': command}
        if lacking[name]:
            entry['skipped'] = 'missing prerequisite: ' + '; '.join(lacking[name])
        elif name in IMAGE_STAGES and IMAGE_BUILD not in passed:
            entry['skipped'] = 'missing prerequisite: a passing %s run' % IMAGE_BUILD
        elif name in unit_commands:
            entry = unit_test_entry(name, root, command, out / (name + '.log'), caller_env)
        else:
            stage = by_name[name]
            budget = aggregate(stage.budget)
            log_path = out / (name + '.log')
            print('RUN %s budget=%gs base_budget=%ss' % (name, budget, stage.budget), flush=True)
            start = time.monotonic()
            code = run(root, budget, command, log_path, env)
            entry.update(exit_code=code, seconds=round(time.monotonic() - start, 3), log=str(log_path))
            print_result(name, code, entry['seconds'], log_path)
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

    ran = {entry['name'] for entry in summary['stages'] if 'exit_code' in entry}
    summary['uncovered_files'] = []
    for file, stages in stages_by_file.items():
        if CONTRACTS in stages:
            stages = stages | {GO_STAGE}
        if mapped.get(file):
            stages = stages | {SCRIPT_TESTS, TOOLING_CONTRACTS}
        if file in NODE_TESTS:
            stages = stages | {TOOLING_CONTRACTS}
        if not stages & ran:
            summary['uncovered_files'].append(file)
            label = 'not covered by this run' if stages else 'only the required checks cover'
            print('  %s: %s' % (label, file))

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
