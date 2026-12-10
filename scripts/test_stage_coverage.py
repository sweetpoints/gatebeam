"""Some recorded run of an acceptance stage selects every tracked Go test
function that ALLOWLIST does not list, outside files the go command ignores by
name; and the stage records in scripts/acceptance_stages.py match what the
stage scripts run."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

import acceptance_phases
from acceptance_stages import ALLOWLIST, MULTINODE_SUITES, STAGES, builds, runs, stage_calls
import ci
from go_test_selection import (Build, Run, Unevaluable, build_constraint, filter_matches, ignored_file,
                               parse_binary_run, parse_go_test, pattern_matches, resolve, satisfies,
                               selected, test_functions)

ROOT = Path(__file__).resolve().parents[1]

# Stand-ins on PATH while a stage command runs. The python3 wrapper runs the
# command that aggregate-command.py or bounded-command.py would bound, or exits
# 0 when that command is not on PATH, such as web/node_modules/.bin/vue-tsc. It
# answers acceptance_budget.py, runs -c snippets for real, skips the helpers
# listed here, none of which runs go, and fails on any other helper.
PYTHON3 = r'''#!/bin/sh
case "${1:-}" in
 */aggregate-command.py) shift; [ "${1:-}" != --test-package ] || shift; [ "${1:-}" != --label ] || shift 2; shift ;;
 */bounded-command.py) shift; [ "${1:-}" != --label ] || shift 2; shift ;;
 scripts/acceptance_budget.py) echo 90; exit 0 ;;
 -c) exec "$REAL_PYTHON" "$@" ;;
 -|scripts/check-multinode-inputs.py|scripts/ci-test-inputs.py|scripts/db-fixture-diagnostics.py) exit 0 ;;
 scripts/install-duckdb.py|scripts/product_version.py|tests/architecture/test_bounded_command.py) exit 0 ;;
 *) echo "python3 stand-in: $1 is not modelled" >&2; exit 97 ;;
esac
command -v "$1" >/dev/null 2>&1 || exit 0
exec "$@"
'''
# go records each go test call; go test -c leaves a test binary stand-in at -o.
GO = r'''#!REAL_PYTHON
import json, os, shutil, sys
args = sys.argv[1:]
if args[:1] == ['env']:
    print({'GOARCH': 'amd64', 'GOHOSTOS': os.environ['FAKE_GOHOSTOS'], 'GOHOSTARCH': os.environ['FAKE_GOHOSTARCH']}[args[1]])
elif args[:2] == ['tool', 'test2json']:
    rest = args[args.index('-t') + 1:]
    os.execv(rest[0], rest)
elif args[:1] == ['test']:
    with open(os.environ['TRACE_LOG'], 'a') as log:
        log.write(json.dumps({'go_test': args[1:]}) + '\n')
    if '-c' in args:
        output = os.path.join(os.getcwd(), args[args.index('-o') + 1])
        os.makedirs(os.path.dirname(output), exist_ok=True)
        shutil.copy(os.environ['BINARY_STANDIN'], output)
'''
# A test binary stand-in records its own path and arguments.
BINARY = r'''#!REAL_PYTHON
import json, os, sys
if sys.argv[1:2] == ['-test.list']:
    print(os.environ['FAKE_TEST_LIST'])
with open(os.environ['TRACE_LOG'], 'a') as log:
    log.write(json.dumps({'binary': os.path.realpath(sys.argv[0]), 'args': sys.argv[1:]}) + '\n')
'''
# docker answers the queries the stage scripts make. For `docker run` with an
# entrypoint bind-mounted from the host, it runs that file with the arguments
# after the image, which the stage scripts put right after --entrypoint.
DOCKER = r'''#!REAL_PYTHON
import os, sys
args = sys.argv[1:]
if args[:2] == ['image', 'inspect']:
    print('amd64' if 'Architecture' in ' '.join(args) else '[]')
elif args[:1] == ['port']:
    print('127.0.0.1:5432')
elif args[:1] == ['run'] and '--entrypoint' in args:
    entrypoint = args.index('--entrypoint') + 1
    mounts = [dict(part.split('=', 1) for part in value.split(',') if '=' in part)
              for flag, value in zip(args, args[1:]) if flag == '--mount']
    source = next((mount['src'] for mount in mounts if mount.get('dst') == args[entrypoint]), None)
    if source is None:
        sys.exit('docker stand-in: no bind mount for entrypoint ' + args[entrypoint])
    os.execv(source, [source] + args[entrypoint + 2:])
elif args[:1] == ['run']:
    print('0' * 64)
'''
# Tools whose output no stage script reads to pick its Go test calls.
QUIET = '#!/bin/sh\nexit 0\n'

# Two environments that between them take both sides of every branch the stage
# scripts make on GATEBEAM_CI_BUILD_INPUT, GATEBEAM_GO_TRACE and the host platform.
# The first runs on linux on the image architecture, as the CI jobs do.
VARIANTS = (
    {'name': 'local build inputs, plain output, linux/amd64 host', 'host': ('linux', 'amd64'), 'env': {}},
    {'name': 'CI build inputs, traced output, darwin/arm64 host', 'host': ('darwin', 'arm64'),
     'env': {'GATEBEAM_CI_BUILD_INPUT': '1', 'GATEBEAM_GO_TRACE': '1'}},
)


class Trace:
    """Runs stage commands in a copy of scripts/ with stand-in tools, and returns their Go test calls."""

    def __init__(self, directory):
        self.root = Path(directory).resolve()
        shutil.copytree(ROOT / 'scripts', self.root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'))
        # check-go.sh lists Go files here; check-db.sh runs the dual-node binary from here.
        for name in ('cmd', 'internal', 'db', 'tests/architecture', 'gatebeam-ca', 'tests/integration/multinode'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.bin = self.root / 'standins'
        self.bin.mkdir()
        tools = {'python3': PYTHON3, 'go': GO, 'docker': DOCKER, 'binary-standin': BINARY}
        tools.update({name: QUIET for name in ('gofmt', 'pnpm', 'curl', 'git', 'openssl')})
        tools['rg'] = '#!/bin/sh\necho unexpected rg invocation >&2\nexit 98\n'
        for name, text in tools.items():
            path = self.bin / name
            path.write_text(text.replace('#!REAL_PYTHON', '#!' + sys.executable))
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def run(self, command, variant):
        """Run COMMAND as scripts/check-system.py runs a stage; return its (builds, runs)."""
        log = self.root / 'trace.jsonl'
        log.write_text('')
        env = {
            'PATH': '%s:/usr/bin:/bin' % self.bin, 'HOME': str(self.root), 'REAL_PYTHON': sys.executable,
            'FAKE_TEST_LIST': '\n'.join(MULTINODE_SUITES['all']),
            'TRACE_LOG': str(log), 'BINARY_STANDIN': str(self.bin / 'binary-standin'),
            'FAKE_GOHOSTOS': variant['host'][0], 'FAKE_GOHOSTARCH': variant['host'][1],
            # What the jobs of acceptance.yml, scripts/check-system.sh and
            # scripts/check-system.py set for every stage.
            'GATEBEAM_TEST_QUERY_IMAGE': 'gatebeam-query:local', 'GATEBEAM_COMPOSE_EXACT_IMAGES': '1',
            'GATEBEAM_ACCEPTANCE_REPORT_DIR': str(self.root / '.work/system-acceptance'),
            'GATEBEAM_TEST_DB': 'owned', 'GATEBEAM_TEST_OPENSSL': str(self.bin / 'openssl'),
            'GATEBEAM_BROWSER_CHANNEL': 'chromium', 'PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS': 'false',
            'GATEBEAM_TARGET_ARCH': 'amd64',
        }
        env.update(variant['env'])
        result = subprocess.run(['sh', *command], cwd=self.root, env=env, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError('%s exited %d under %s:\n%s' % (' '.join(command), result.returncode, variant['name'], result.stderr[-4000:]))
        found_builds, found_runs = [], []
        for line in log.read_text().splitlines():
            entry = json.loads(line)
            if 'go_test' in entry:
                call = parse_go_test(entry['go_test'])
                if isinstance(call, Build):
                    found_builds.append(call._replace(output=self.relative(call.output)))
                else:
                    found_runs.append(call)
            else:
                call = parse_binary_run(self.relative(entry['binary']), entry['args'])
                if call is not None:
                    found_runs.append(call)
        return found_builds, found_runs

    def relative(self, path):
        return os.path.relpath(os.path.realpath(path), self.root) if os.path.isabs(path) else path


def resolved(found_runs, found_builds):
    return {resolve(run, found_builds) for run in found_runs}


class StageRecordsMatchScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.trace = Trace(cls.directory.name)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def check(self, stage, command, recorded_runs):
        """The runs equal the records on the first variant, and on every variant once
        each binary run takes its build's package and tags; the builds of all
        variants together equal the recorded builds."""
        traced_builds = set()
        for number, variant in enumerate(VARIANTS):
            found_builds, found_runs = self.trace.run(command, variant)
            traced_builds.update(found_builds)
            if number == 0:
                self.assertEqual(set(found_runs), set(recorded_runs), 'runs of %s under %s' % (' '.join(command), variant['name']))
            self.assertEqual(resolved(found_runs, found_builds), resolved(recorded_runs, builds(stage)),
                             'runs of %s under %s (packages, tags, filter)' % (' '.join(command), variant['name']))
        self.assertEqual(traced_builds, set(builds(stage)), 'go test -c builds of %s' % ' '.join(command))

    def test_each_stage_records_the_calls_its_command_makes(self):
        for stage in STAGES:
            with self.subTest(stage=stage.name):
                self.check(stage, list(stage.command), runs(stage))

    def test_each_dual_node_suite_records_its_scenarios(self):
        stage = next(stage for stage in STAGES if stage.suites is not None)
        for suite in stage.suites:
            with self.subTest(suite=suite):
                self.check(stage, list(stage.command) + ['--suite', suite], runs(stage, suite))

    def test_dual_node_requires_exact_list_entry_before_check_db(self):
        scenario, = MULTINODE_SUITES['runtime']
        stage = next(stage for stage in STAGES if stage.suites is not None)
        command = [*stage.command, '--suite', 'runtime']
        with tempfile.TemporaryDirectory() as directory:
            trace = Trace(directory)
            marker = trace.root / 'check-db-called'
            (trace.root / 'scripts/check-db.sh').write_text('touch check-db-called\n')
            for listing, status in [(scenario + 'Suffix', 1), (scenario, 0)]:
                with self.subTest(listing=listing):
                    variant = {**VARIANTS[0], 'env': {'FAKE_TEST_LIST': listing}}
                    if status:
                        with self.assertRaisesRegex(AssertionError, r'exited 1 under'):
                            trace.run(command, variant)
                    else:
                        trace.run(command, variant)
                    self.assertEqual(marker.exists(), status == 0)

    def test_stage_names_match_ci_stages(self):
        self.assertEqual([stage.name for stage in STAGES], list(ci.STAGES))
        self.assertEqual([stage.name for stage in STAGES if stage.suites is not None], [acceptance_phases.DUAL_NODE_STAGE])
        self.assertLessEqual(set(acceptance_phases.MULTINODE_SHARDS.values()), set(MULTINODE_SUITES))


def git_files(*patterns):
    listed = subprocess.run(['git', 'ls-files', '-z', *patterns], cwd=ROOT, check=True, capture_output=True, text=True)
    return [name for name in listed.stdout.split('\0') if name]


def acceptance_calls():
    """The calls of every stage as acceptance runs it: the dual-node stage runs the suites its CI shards pass."""
    for stage in STAGES:
        suites = sorted(set(acceptance_phases.MULTINODE_SHARDS.values())) if stage.suites is not None else [None]
        for suite in suites:
            yield stage_calls(stage, suite)


class EveryTestFunctionIsSelected(unittest.TestCase):
    def test_every_tracked_test_function_is_selected_or_allowlisted(self):
        roots = [os.path.dirname(name) or '.' for name in git_files('go.mod', '*/go.mod')]
        calls = list(acceptance_calls())
        files = git_files('*_test.go')
        self.assertTrue(files)
        unevaluable, unselected, selected_allowlisted, seen = [], [], [], set()
        for name in files:
            if ignored_file(name):
                continue
            source = (ROOT / name).read_text()
            try:
                constraint = build_constraint(source, name)
            except Unevaluable as error:
                unevaluable.append(str(error))
                continue
            directory = os.path.dirname(name)
            functions = test_functions(source)
            chosen = set().union(*(selected(stage, directory, constraint, functions, roots) for stage in calls))
            for function in functions:
                seen.add((directory, function))
                if function in chosen and (directory, function) in ALLOWLIST:
                    selected_allowlisted.append('%s %s' % (name, function))
                elif function not in chosen and (directory, function) not in ALLOWLIST:
                    unselected.append('%s %s' % (name, function))
        problems = (
            [('build constraint that build tags alone cannot decide', line) for line in unevaluable]
            + [('selected by no stage; a function that only another test starts goes on ALLOWLIST in '
                'scripts/acceptance_stages.py, with its reason', line) for line in unselected]
            + [('on ALLOWLIST but selected by a stage', line) for line in selected_allowlisted]
            + [('on ALLOWLIST but no tracked test function', '%s %s' % key) for key in sorted(set(ALLOWLIST) - seen)]
            + [('on ALLOWLIST without a reason', '%s %s' % key) for key, reason in ALLOWLIST.items() if not reason.strip()]
        )
        self.assertEqual(problems, [], '\n' + '\n'.join('%s: %s' % (line, why) for why, line in problems))


class SelectionRule(unittest.TestCase):
    def test_build_constraints(self):
        self.assertTrue(satisfies('integration && native', ('integration', 'native')))
        self.assertFalse(satisfies('integration && native', ('integration',)))
        self.assertTrue(satisfies('integration || capacity', ('capacity',)))
        self.assertFalse(satisfies('integration || capacity', ()))
        self.assertTrue(satisfies('!native', ()))
        self.assertFalse(satisfies('!native', ('native',)))
        self.assertTrue(satisfies('integration && !(native || capacity)', ('integration',)))
        self.assertFalse(satisfies('integration && !(native || capacity)', ('integration', 'capacity')))
        self.assertTrue(satisfies(None, ()))
        self.assertEqual(build_constraint('// Package x.\n//go:build integration\n\npackage x\n', 'x/a_test.go'), 'integration')
        self.assertIsNone(build_constraint('package x\n\n//go:build native\n', 'x/a_test.go'))
        self.assertIsNone(build_constraint('package linux\n', 'x/linux_test.go'))
        for source, path in [('//go:build linux\n\npackage x\n', 'x/a_test.go'),
                             ('//go:build integration && cgo\n\npackage x\n', 'x/a_test.go'),
                             ('//go:build go1.22\n\npackage x\n', 'x/a_test.go'),
                             ('//go:build integration && amd64.v2\n\npackage x\n', 'x/a_test.go'),
                             ('//go:build integration &&\n\npackage x\n', 'x/a_test.go'),
                             ('package x\n', 'x/a_linux_test.go'),
                             ('package x\n', 'x/a_linux_arm64_test.go'),
                             ('package x\n', 'x/a_arm64_test.go'),
                             ('// +build integration\n\npackage x\n', 'x/a_test.go')]:
            with self.subTest(source=source, path=path):
                with self.assertRaises(Unevaluable) as raised:
                    build_constraint(source, path)
                self.assertIn(path, str(raised.exception))

    def test_filters(self):
        self.assertTrue(filter_matches(None, 'TestAnything'))
        self.assertTrue(filter_matches('TestI4|TestEdgeStarts', 'TestEdgeStartsWithoutControlServices'))
        self.assertTrue(filter_matches('TestNative', 'TestNativeSeedOfflineFixture'))
        self.assertFalse(filter_matches('TestNative', 'TestOfflineBootKeepsCRL'))
        self.assertTrue(filter_matches('^TestWebBrowser$', 'TestWebBrowser'))
        self.assertFalse(filter_matches('^TestWebBrowser$', 'TestWebBrowserLogin'))
        self.assertFalse(filter_matches('^TestA$|^TestB$', 'TestAB'))
        self.assertTrue(filter_matches('^TestA$|^TestB$', 'TestB'))
        self.assertTrue(filter_matches('TestParent/child', 'TestParent'))
        self.assertTrue(filter_matches('^Test[/x]$', 'Test/'))
        self.assertTrue(filter_matches('TestA/x|TestB', 'TestB'))
        self.assertTrue(filter_matches('TestA/x|TestB', 'TestA'))
        self.assertFalse(filter_matches('TestA/x|TestB', 'TestC'))
        self.assertTrue(filter_matches('^Test(A|B)$', 'TestB'))
        self.assertTrue(filter_matches('^Test[(]A$|^TestB$', 'TestB'))
        for pattern in ('^Test[[:upper:]]$', 'Test\\pL'):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                filter_matches(pattern, 'TestX')

    def test_package_patterns(self):
        roots = ['.', 'gatebeam-ca']
        self.assertTrue(pattern_matches('./...', 'internal/a', roots))
        self.assertFalse(pattern_matches('./...', 'gatebeam-ca/internal/a', roots))
        self.assertTrue(pattern_matches('./gatebeam-ca/...', 'gatebeam-ca/internal/a', roots))
        self.assertTrue(pattern_matches('./internal/a/...', 'internal/a', roots))
        self.assertFalse(pattern_matches('./internal/a/...', 'internal/ab', roots))
        self.assertFalse(pattern_matches('./internal/...', 'internal/a/testdata/b', roots))
        self.assertFalse(pattern_matches('./internal/...', 'internal/_old', roots))
        self.assertFalse(pattern_matches('./...', 'internal/vendor/a', roots))
        self.assertTrue(pattern_matches('./...', '', roots))
        self.assertTrue(pattern_matches('./tests/e2e', 'tests/e2e', roots))
        self.assertFalse(pattern_matches('./tests/e2e', 'tests/e2e/sub', roots))

    def test_files_the_go_command_ignores(self):
        self.assertTrue(ignored_file('internal/x/_old_test.go'))
        self.assertTrue(ignored_file('internal/x/.draft_test.go'))
        self.assertFalse(ignored_file('internal/x/a_test.go'))

    def test_test_functions(self):
        source = ('func TestA(t *testing.T) {}\nfunc Testable(t *testing.T) {}\nfunc TestMain(m *testing.M) {}\n'
                  'func Test(t *testing.T) {}\nfunc TestB_c(tt *testing.T) {}\nfunc helperTest(t *testing.T) {}\n'
                  'func TestUnnamed(*testing.T) {}\nfunc BenchmarkA(b *testing.B) {}\n')
        self.assertEqual(test_functions(source), ['TestA', 'Test', 'TestB_c', 'TestUnnamed'])

    def test_a_built_binary_selects_only_through_a_later_run(self):
        build = parse_go_test(['-c', '-p', '2', '-tags', 'native', '-o', '.work/x.test', './internal/x'])
        self.assertEqual(build, Build('./internal/x', ('native',), '.work/x.test'))
        self.assertIsNone(parse_binary_run('.work/x.test', ['-test.list', '^Test']))
        later = parse_binary_run('.work/x.test', ['-test.v', '-test.timeout=60s', '-test.run', 'TestNative'])
        names = ['TestNativeBoot', 'TestOther']
        self.assertEqual(selected([build], 'internal/x', 'native', names, ['.']), set())
        self.assertEqual(selected([build, later], 'internal/x', 'native', names, ['.']), {'TestNativeBoot'})
        self.assertEqual(selected([build, later], 'internal/x', 'integration', names, ['.']), set())
        self.assertEqual(selected([build, later], 'internal/y', 'native', names, ['.']), set())

    def test_go_test_arguments(self):
        self.assertEqual(parse_go_test(['-x', '-json', './...', './gatebeam-ca/...', '-count=1', '-p', '2', '-timeout', '90s']),
                         Run(('./...', './gatebeam-ca/...')))
        self.assertEqual(parse_go_test(['-json', '-tags', 'integration', '-count=1', '-p', '2', '-timeout', '300s',
                                        './tests/integration/edge', '-run', 'TestI4', '-v']),
                         Run(('./tests/integration/edge',), ('integration',), 'TestI4'))
        self.assertEqual(parse_go_test(['-c', '-tags', 'native,integration', '-o', 'out', './x']),
                         Build('./x', ('integration', 'native'), 'out'))
        self.assertEqual(parse_binary_run('b', ['-test.v=test2json', '-test.timeout=300s', '-test.run', '^TestX$']),
                         Run(filter='^TestX$', binary='b'))
        with self.assertRaises(ValueError):
            parse_go_test(['-skip', 'TestX', './x'])
        with self.assertRaises(ValueError):
            parse_binary_run('b', ['-test.skip', 'TestX'])


if __name__ == '__main__':
    unittest.main()
