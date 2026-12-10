"""check-touched.py finds the Go packages a branch touches, the stages that run them and the test
functions no stage selects, and the unit tests that its changed scripts and docs map to; runs those
unit tests and then those stages in order; records the commit and tree it ran on, each stage's
failed tests and the steps of scripts/check-go.sh; and moves its summary to a commit with the same tree."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from acceptance_budget import aggregate
from acceptance_phases import DUAL_NODE_STAGE

SCRIPT = Path(__file__).resolve().with_name('check-touched.py')
SPEC = importlib.util.spec_from_file_location('check_touched', SCRIPT)
touched_script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(touched_script)

ROOTS = ['.', 'gatebeam-ca']
RUNTIME = 'internal/modules/deployment/application/runtime'
SUPERVISOR_FILTER = 'TestNative|TestOfflineOCSPNativeColdRestart|TestOfflineLogRotationPreservesUnarchivedData'

# A scripts/check-go.sh log in which every step passed.
GO_PASSED = ''.join('START %s 2026-01-02T03:04:05Z\npassed: %s\n' % (step, step) for step in (
    'gofmt', 'bounded command tests', 'go vet', 'Docker probe', 'go test', 'architecture checks'))
# A scripts/check-go.sh log in which go test failed in one test and every other step passed.
GO_FAILED_IN_ONE_TEST = '''START gofmt 2026-01-02T03:04:05Z
passed: gofmt
START bounded command tests 2026-01-02T03:04:06Z
passed: bounded command tests
START go vet 2026-01-02T03:04:07Z
passed: go vet
START Docker probe 2026-01-02T03:05:00Z
passed: Docker probe
START go test 2026-01-02T03:05:01Z parallelism=2
=== RUN   TestAlpha
=== RUN   TestAlpha/empty
    alpha_test.go:12: want 1, got 2
    --- FAIL: TestAlpha/empty (0.00s)
--- FAIL: TestAlpha (0.01s)
FAIL
FAIL\tgatebeam/internal/alpha\t0.020s
ok  \tgatebeam/internal/beta\t0.010s
failed: go test (exit 1)
START architecture checks 2026-01-02T03:06:00Z
passed: architecture checks
'''
# A scripts/check-go.sh log in which the Docker probe failed, so that go test did not run.
GO_WITHOUT_DOCKER = '''START gofmt 2026-01-02T03:04:05Z
passed: gofmt
START bounded command tests 2026-01-02T03:04:06Z
passed: bounded command tests
START go vet 2026-01-02T03:04:07Z
passed: go vet
START Docker probe 2026-01-02T03:05:00Z
Docker daemon not reachable: go test ./... starts containers for tests/integration/edge. Start Docker and rerun.
failed: Docker probe (exit 69)
not reached: go test
START architecture checks 2026-01-02T03:05:11Z
passed: architecture checks
'''
# A scripts/check-go.sh log that ends during go test, as when the stage's budget runs out.
GO_ENDED_DURING_GO_TEST = '''START gofmt 2026-01-02T03:04:05Z
passed: gofmt
START bounded command tests 2026-01-02T03:04:06Z
passed: bounded command tests
START go vet 2026-01-02T03:04:07Z
passed: go vet
START Docker probe 2026-01-02T03:05:00Z
passed: Docker probe
START go test 2026-01-02T03:05:01Z parallelism=2
ok  \tgatebeam/internal/beta\t0.010s
bounded command exceeded deadline
'''


# A scripts/test_*.py module with one passing test.
PASSING = 'import unittest\n\n\nclass Checks(unittest.TestCase):\n    def test_passes(self):\n        pass\n'
UNITTEST = ['python3', '-m', 'unittest', 'discover', '-v', '-s', 'scripts', '-p']


def passed_steps(*names):
    return [{'step': name, 'result': 'passed'} for name in names]


class Repository:
    """A git repository in a temporary directory, on branch work."""

    def __init__(self, directory):
        self.root = Path(directory)
        self.git('init', '-q', '-b', 'work')
        self.git('config', 'user.email', 'test@example.com')
        self.git('config', 'user.name', 'test')
        self.git('config', 'commit.gpgsign', 'false')

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, relative, text='package x\n'):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)
        return self.git('rev-parse', 'HEAD')


class TouchedPackages(unittest.TestCase):
    def test_touched_packages_count_committed_uncommitted_deleted_and_untracked_files(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Repository(directory)
            for relative in ('go.mod', 'internal/a/a.go', 'internal/b/b_test.go', 'internal/gone/g.go',
                             'internal/c/c.go', 'internal/a/testdata/in.json', 'web/x.ts', 'docs/readme.md'):
                repo.write(relative)
            base = repo.commit('base')
            repo.git('branch', 'base')
            # A change on the base branch after the fork is not the branch's.
            repo.git('checkout', '-q', 'base')
            repo.write('internal/c/c.go', 'package c\n\nvar later = 1\n')
            repo.commit('later on base')
            repo.git('checkout', '-q', 'work')
            repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
            repo.commit('committed change')
            repo.write('internal/b/b_test.go', 'package b\n\nvar uncommitted = 1\n')
            (repo.root / 'internal/gone/g.go').unlink()
            repo.write('internal/new/n.go')
            repo.write('internal/_old/o.go')
            repo.write('internal/a/testdata/in.json', '{}\n')
            repo.write('web/x.ts', 'export {}\n')
            merge_base = repo.git('merge-base', 'base', 'HEAD')
            self.assertEqual(merge_base, base)
            packages, unmapped = touched_script.touched(repo.root, merge_base)
        self.assertEqual(packages, ['internal/a', 'internal/b', 'internal/gone', 'internal/new'])
        self.assertEqual(unmapped, ['internal/_old/o.go', 'internal/a/testdata/in.json', 'web/x.ts'])


class Mapping(unittest.TestCase):
    def test_each_package_lists_the_runs_that_test_it_with_tags_and_filters(self):
        composition = touched_script.stage_runs('internal/composition', ROOTS)
        self.assertIn(('go-and-architecture', 'go-and-architecture'), composition)
        self.assertIn(('backup-recovery', 'backup-recovery (-tags integration)'), composition)
        self.assertIn(('browser-auth', 'browser-auth (-tags integration, -run ^TestWebBrowser$)'), composition)
        self.assertEqual(len(composition), len(set(composition)))
        runtime = touched_script.stage_runs(RUNTIME, ROOTS)
        self.assertIn(('native-edge-supervisor', 'native-edge-supervisor'), runtime)
        self.assertIn(('native-edge-supervisor', 'native-edge-supervisor (-tags native, -test.run %s)' % SUPERVISOR_FILTER),
                      runtime)
        self.assertIn((DUAL_NODE_STAGE, '%s (-tags integration, the scenarios of --suite all)' % DUAL_NODE_STAGE),
                      touched_script.stage_runs('tests/integration/multinode', ROOTS))
        self.assertEqual(touched_script.stage_runs('gatebeam-ca/internal/x', ROOTS)[0],
                         ('go-and-architecture', 'go-and-architecture'))
        self.assertEqual(touched_script.stage_runs('internal/a/testdata', ROOTS), [])


class Coverage(unittest.TestCase):
    def test_functions_no_stage_selects_are_listed_unless_allowlisted(self):
        calls = [touched_script.stage_calls(stage) for stage in touched_script.STAGES]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / RUNTIME
            runtime.mkdir(parents=True)
            (runtime / 'native_test.go').write_text(
                '//go:build native\n\npackage runtime\n\nfunc TestNativeBoot(t *testing.T) {}\n'
                'func TestOtherNative(t *testing.T) {}\n')
            (runtime / 'plain_test.go').write_text('package runtime\n\nfunc TestPlain(t *testing.T) {}\n')
            (runtime / 'linux_only_test.go').write_text('//go:build linux\n\npackage runtime\n')
            (runtime / '_draft_test.go').write_text('//go:build native\n\npackage runtime\n\nfunc TestDraft(t *testing.T) {}\n')
            composition = root / 'internal/composition'
            composition.mkdir(parents=True)
            (composition / 'edge_test.go').write_text(
                '//go:build integration && native\n\npackage composition\n\nfunc TestWebFaultEdge(t *testing.T) {}\n')
            missing, problems = touched_script.unselected(root, RUNTIME, ROOTS, calls)
            allowlisted, _ = touched_script.unselected(root, 'internal/composition', ROOTS, calls)
            deleted = touched_script.unselected(root, 'internal/gone', ROOTS, calls)
        self.assertEqual(missing, [RUNTIME + '/native_test.go TestOtherNative'])
        self.assertEqual(len(problems), 1)
        self.assertIn(RUNTIME + '/linux_only_test.go', problems[0])
        self.assertEqual(allowlisted, [])
        self.assertEqual(deleted, ([], []))


class Plan(unittest.TestCase):
    def test_check_go_runs_first_then_fixed_images_then_the_dual_node_stage_then_row_order(self):
        self.assertEqual(touched_script.plan(set()), ([], False))
        self.assertEqual(touched_script.plan({'core-transactions'}), (['go-and-architecture', 'core-transactions'], False))
        self.assertEqual(touched_script.plan({'go-and-architecture', 'contracts'}), (['go-and-architecture'], True))
        self.assertEqual(
            touched_script.plan({'browser-auth', 'archive-query', 'standard-ca-rotation-restart', DUAL_NODE_STAGE}),
            (['go-and-architecture', 'fixed-images', DUAL_NODE_STAGE, 'standard-ca-rotation-restart', 'archive-query',
              'browser-auth'], False))

    def test_the_script_unit_tests_entry_is_named_unlike_any_stage(self):
        self.assertNotIn(touched_script.SCRIPT_TESTS, {stage.name for stage in touched_script.STAGES})

    def test_prerequisites_name_what_each_stage_needs(self):
        self.assertEqual(touched_script.prerequisites('core-transactions'), ['go', 'docker', 'Docker daemon'])
        self.assertIn('docker buildx', touched_script.prerequisites('fixed-images'))
        self.assertIn('GATEBEAM_TEST_OPENSSL', touched_script.prerequisites('standard-ca-rotation-restart'))
        self.assertIn('nginx image', touched_script.prerequisites('native-edge-supervisor'))
        self.assertIn('curl', touched_script.prerequisites('archive-query'))
        operations = touched_script.prerequisites('browser-operations')
        self.assertTrue({'nginx image', 'curl', 'pnpm', 'browser'} <= set(operations))
        with tempfile.TemporaryDirectory() as directory:
            openssl = Path(directory, 'openssl')
            openssl.write_text('#!/bin/sh\n')
            openssl.chmod(openssl.stat().st_mode | stat.S_IXUSR)
            self.assertEqual(touched_script.check('go', {'PATH': directory}), 'go on PATH')
            self.assertIsNotNone(touched_script.check('GATEBEAM_TEST_OPENSSL', {'PATH': directory}))
            self.assertIsNone(touched_script.check('GATEBEAM_TEST_OPENSSL', {'PATH': '', 'GATEBEAM_TEST_OPENSSL': str(openssl)}))
            self.assertIsNone(touched_script.check('openssl', {'PATH': directory}))
            self.assertIsNotNone(touched_script.check('openssl', {'PATH': ''}))

    def test_no_stage_requires_ripgrep(self):
        for stage in touched_script.STAGES:
            with self.subTest(stage=stage.name):
                self.assertNotIn('rg', touched_script.prerequisites(stage.name))

    def test_check_edge_and_check_web_pin_the_same_nginx_image(self):
        image = touched_script.pinned_nginx_image()
        web = (touched_script.ROOT / 'scripts/check-web.sh').read_text()
        self.assertEqual(set(touched_script.NGINX_IMAGE.findall(web)), {image})

    def test_stages_get_the_command_and_environment_check_system_gives_them(self):
        """A run of scripts/check-system.py, stopped after its first stage, against bounded_command and stage_environment."""
        # What scripts/check-system.sh full exports before it runs scripts/check-system.py.
        base = {'PATH': os.environ['PATH'], 'GATEBEAM_BROWSER_CHANNEL': 'chromium',
                'PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS': 'false'}
        captured = []

        def stage(command, **options):
            captured.append((command, options['env']))
            return 1

        def source(command, **options):
            return 'a' * 40 + '\n' if command[-1] == 'HEAD' else ''

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            script = root / 'scripts/check-system.py'
            script.parent.mkdir()
            script.write_text((touched_script.ROOT / 'scripts/check-system.py').read_text())
            with mock.patch.dict(os.environ, base, clear=True), mock.patch('subprocess.call', side_effect=stage), \
                    mock.patch('subprocess.check_output', side_effect=source), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit):
                    runpy.run_path(str(script), run_name='__main__')
        first = touched_script.STAGES[0]
        self.assertEqual(captured, [(touched_script.bounded_command(aggregate(first.budget), list(first.command)),
                                     touched_script.stage_environment(base, root / '.work/system-acceptance'))])

    def test_stages_run_in_the_environment_of_a_full_run(self):
        env = touched_script.stage_environment({'GATEBEAM_BROWSER_CHANNEL': '', 'KEEP': '1'}, Path('/r'))
        self.assertEqual(env['GATEBEAM_BROWSER_CHANNEL'], 'chrome')
        self.assertEqual(env['KEEP'], '1')
        self.assertEqual((env['GATEBEAM_TEST_DB'], env['GATEBEAM_COMPOSE_EXACT_IMAGES'], env['GATEBEAM_ACCEPTANCE_REPORT_DIR'],
                          env['GATEBEAM_TEST_QUERY_IMAGE'], env['PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS']),
                         ('owned', '1', '/r', 'gatebeam-query:local', 'false'))
        self.assertEqual(touched_script.stage_environment({'GATEBEAM_BROWSER_CHANNEL': 'chromium'}, Path('/r'))
                         ['GATEBEAM_BROWSER_CHANNEL'], 'chromium')


class Run(unittest.TestCase):
    """main() on a temporary repository, with stand-ins for running a stage and checking a prerequisite."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.repo = Repository(self.directory.name)
        self.repo.write('.gitignore', '/.work/\n__pycache__/\n')
        self.repo.write('go.mod', 'module gatebeam\n')
        self.repo.write('internal/a/a.go')
        self.base = self.repo.commit('base')
        self.repo.git('branch', 'base')
        self.calls = []

    def tearDown(self):
        self.directory.cleanup()

    def main(self, codes=None, missing=None, during=None, argv=('--base', 'base'), logs=None, environ=None):
        """Run main() in ENVIRON, by default only PATH; each stage exits with its status in CODES, 0 by
        default, and writes its log from LOGS, by default GO_PASSED for go-and-architecture and one
        passing package otherwise. The exit code is main()'s return value, or the status of a
        SystemExit that main() raises."""
        codes, missing, logs = codes or {}, missing or {}, logs or {}
        self.probed = []

        def probe(need, env):
            self.probed.append(need)
            return missing.get(need)

        def run(root, budget, command, log_path, env):
            name = next(stage.name for stage in touched_script.STAGES if list(stage.command) == command)
            self.calls.append(name)
            log_path.write_text(logs.get(name, GO_PASSED if name == 'go-and-architecture' else 'ok  \tgatebeam/x\t0.1s\n'))
            if during:
                during()
            return codes.get(name, 0)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            try:
                code = touched_script.main(list(argv), root=self.repo.root,
                                           environ=environ or {'PATH': os.environ['PATH']}, run=run, probe=probe)
            except SystemExit as exit:
                code = exit.code
        summary_path = self.repo.root / '.work/touched/summary.json'
        summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
        return code, summary, output.getvalue()

    def stages(self, summary):
        return {entry['name']: entry for entry in summary['stages']}

    def test_a_clean_run_records_the_commit_and_every_stage(self):
        self.repo.write('tests/integration/logquery/q.go')
        head = self.repo.commit('touch logquery')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, ['go-and-architecture', 'fixed-images', 'archive-query'])
        self.assertEqual(summary['head'], head)
        self.assertEqual(len(summary['head']), 40)
        self.assertEqual(summary.get('tree'), self.repo.git('rev-parse', 'HEAD^{tree}'))
        self.assertEqual(summary['base'], {'ref': 'base', 'commit': self.base, 'merge_base': self.base})
        self.assertTrue(summary['clean'])
        self.assertTrue(summary['evidence_for_head'])
        self.assertFalse(summary['importers_included'])
        self.assertEqual([package['package'] for package in summary['packages']], ['tests/integration/logquery'])
        archive = self.stages(summary)['archive-query']
        self.assertEqual(archive['command'], ['scripts/check-logs.sh'])
        self.assertEqual(archive['exit_code'], 0)
        self.assertTrue(archive['log'].endswith('.work/touched/archive-query.log'))
        self.assertIn('seconds', archive)
        self.assertEqual(json.loads(output[output.index('\n{') + 1:output.rindex('}') + 1]), summary)
        self.assertEqual(sorted(self.probed), sorted(set(self.probed)))
        self.assertNotIn('FAILURES', output)

    def test_contracts_is_skipped_as_covered_by_check_go(self):
        self.repo.write('tests/e2e/e.go')
        self.repo.commit('touch e2e')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, ['go-and-architecture'])
        self.assertEqual(self.stages(summary)['contracts']['skipped'], 'covered by scripts/check-go.sh')
        self.assertIn('SKIP contracts: covered by scripts/check-go.sh', output)

    def test_a_failing_check_go_does_not_stop_the_run(self):
        self.repo.write('tests/integration/logquery/q.go')
        head = self.repo.commit('touch logquery')
        code, summary, _ = self.main(codes={'go-and-architecture': 1}, logs={'go-and-architecture': GO_FAILED_IN_ONE_TEST})
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, ['go-and-architecture', 'fixed-images', 'archive-query'])
        stages = self.stages(summary)
        self.assertEqual(stages['go-and-architecture']['exit_code'], 1)
        self.assertEqual(stages['fixed-images']['exit_code'], 0)
        self.assertEqual(stages['archive-query']['exit_code'], 0)
        self.assertEqual(summary['exit_code'], 1)
        self.assertEqual(summary['head'], head)
        self.assertTrue(summary['evidence_for_head'])

    def test_a_failed_check_go_records_its_failed_tests_and_steps(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        _, summary, _ = self.main(codes={'go-and-architecture': 1}, logs={'go-and-architecture': GO_FAILED_IN_ONE_TEST})
        go = self.stages(summary)['go-and-architecture']
        self.assertEqual(go.get('failed_tests'), ['--- FAIL: TestAlpha (0.01s)', 'FAIL\tgatebeam/internal/alpha\t0.020s'])
        self.assertEqual(go.get('steps'), [
            *passed_steps('gofmt', 'bounded command tests', 'go vet', 'Docker probe'),
            {'step': 'go test', 'result': 'failed', 'exit_code': 1},
            *passed_steps('architecture checks'),
        ])
        self.assertEqual(self.stages(summary)['archive-query'].get('failed_tests'), [])
        self.assertNotIn('steps', self.stages(summary)['archive-query'])

    def test_failed_tests_are_the_top_level_failures_the_failed_packages_and_the_first_panic(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        log = '\n'.join([
            '=== RUN   TestQuery',
            '    --- FAIL: TestQuery/range (0.01s)',
            '--- FAIL: TestQuery (0.02s)',
            'FAIL',
            'FAIL\tgatebeam/internal/query\t0.050s',
            '--- FAIL: TestIndex (0.00s)',
            'panic: index out of range [3] with length 3 [recovered]',
            '\tpanic: index out of range [3] with length 3',
            'goroutine 7 [running]:',
            'FAIL\tgatebeam/internal/index\t0.030s',
            'panic: a second panic',
            '{"Action":"output","Test":"TestOther","Output":"--- FAIL: TestOther (0.00s)\\n"}',
            'ok  \tgatebeam/internal/archive\t0.020s',
        ])
        _, summary, _ = self.main(codes={'archive-query': 1}, logs={'archive-query': log})
        self.assertEqual(self.stages(summary)['archive-query'].get('failed_tests'), [
            '--- FAIL: TestQuery (0.02s)',
            'FAIL\tgatebeam/internal/query\t0.050s',
            '--- FAIL: TestIndex (0.00s)',
            'panic: index out of range [3] with length 3 [recovered]',
            'FAIL\tgatebeam/internal/index\t0.030s',
        ])

    def test_contracts_records_a_failed_check_go_that_ended_the_steps_with_its_tests(self):
        self.repo.write('tests/e2e/e.go')
        self.repo.commit('touch e2e')
        code, summary, output = self.main(codes={'go-and-architecture': 1}, logs={'go-and-architecture': GO_FAILED_IN_ONE_TEST})
        self.assertEqual(code, 1)
        reason = 'not run: scripts/check-go.sh failed; its go test and architecture checks steps ended'
        self.assertEqual(self.stages(summary)['contracts']['skipped'], reason)
        self.assertIn('SKIP contracts: ' + reason, output)

    def test_contracts_records_a_check_go_that_failed_before_the_steps_with_its_tests_ended(self):
        self.repo.write('tests/e2e/e.go')
        self.repo.commit('touch e2e')
        for log, code, steps, reason in (
                (GO_WITHOUT_DOCKER, 69, [
                    *passed_steps('gofmt', 'bounded command tests', 'go vet'),
                    {'step': 'Docker probe', 'result': 'failed', 'exit_code': 69},
                    {'step': 'go test', 'result': 'not reached'},
                    *passed_steps('architecture checks')],
                 'not run: scripts/check-go.sh failed before go test ended'),
                (GO_ENDED_DURING_GO_TEST, 124, [
                    *passed_steps('gofmt', 'bounded command tests', 'go vet', 'Docker probe'),
                    {'step': 'go test', 'result': 'unfinished'},
                    {'step': 'architecture checks', 'result': 'not reached'}],
                 'not run: scripts/check-go.sh failed before go test and architecture checks ended')):
            with self.subTest(code=code):
                result, summary, _ = self.main(codes={'go-and-architecture': code}, logs={'go-and-architecture': log})
                self.assertEqual(result, 1)
                stages = self.stages(summary)
                self.assertEqual(stages['contracts']['skipped'], reason)
                self.assertEqual(stages['go-and-architecture'].get('steps'), steps)

    def test_failures_are_listed_after_the_summary(self):
        self.repo.write('tests/integration/edge/e.go')
        self.repo.commit('touch edge')
        packages = ''.join('FAIL\tgatebeam/internal/p%02d\t0.1s\n' % number for number in range(22))
        code, _, output = self.main(
            codes={'go-and-architecture': 1, 'public-client-process-faults': 1},
            missing={'nginx image': 'the image nginx, pulled'},
            logs={'go-and-architecture': GO_FAILED_IN_ONE_TEST, 'public-client-process-faults': packages})
        self.assertEqual(code, 1)
        self.assertIn('\nFAILURES\n', output)
        self.assertLess(output.rindex('}'), output.rindex('\nFAILURES\n'))
        self.assertEqual(output[output.rindex('\nFAILURES\n') + 1:].splitlines(), [
            'FAILURES',
            'go-and-architecture: exit 1',
            '  failed: go test (exit 1)',
            '  --- FAIL: TestAlpha (0.01s)',
            '  FAIL\tgatebeam/internal/alpha\t0.020s',
            'public-client-process-faults: exit 1',
            *('  FAIL\tgatebeam/internal/p%02d\t0.1s' % number for number in range(20)),
            '  2 more in failed_tests',
            'native-edge-supervisor: skipped: missing prerequisite: the image nginx, pulled',
        ])

    def test_the_stage_option_runs_only_the_named_stages_of_the_plan(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        code, summary, _ = self.main(argv=('--base', 'base', '--stage', 'archive-query', '--stage', 'fixed-images'))
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, ['fixed-images', 'archive-query'])
        self.assertEqual([entry['name'] for entry in summary['stages']], ['fixed-images', 'archive-query'])
        self.assertEqual(self.stages(summary)['archive-query']['command'], ['scripts/check-logs.sh'])
        self.assertEqual(summary.get('selected_stages'), ['fixed-images', 'archive-query'])
        self.assertTrue(summary['evidence_for_head'])

    def test_without_the_stage_option_the_run_takes_the_whole_plan(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        _, summary, _ = self.main()
        self.assertEqual(self.calls, ['go-and-architecture', 'fixed-images', 'archive-query'])
        self.assertIn('selected_stages', summary)
        self.assertIsNone(summary['selected_stages'])

    def test_a_stage_that_uses_the_local_images_without_fixed_images_is_a_usage_error(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code, summary, _ = self.main(argv=('--base', 'base', '--stage', 'go-and-architecture', '--stage', 'archive-query'))
        self.assertEqual(code, 2)
        self.assertIn('stage archive-query needs a passing fixed-images run in the same run: add --stage fixed-images',
                      errors.getvalue())
        self.assertIsNone(summary)
        self.assertEqual(self.calls, [])

    def test_an_unknown_or_unplanned_stage_is_a_usage_error(self):
        self.repo.write('tests/e2e/e.go')
        self.repo.commit('touch e2e')
        for name, message in (('no-such-stage', 'unknown stage no-such-stage'),
                              ('core-transactions', 'stage core-transactions is not in the plan'),
                              ('contracts', 'stage contracts is not in the plan')):
            with self.subTest(name=name), contextlib.redirect_stderr(io.StringIO()) as errors:
                code, summary, _ = self.main(argv=('--base', 'base', '--stage', 'go-and-architecture', '--stage', name))
                self.assertEqual(code, 2)
                self.assertIn(message, errors.getvalue())
                self.assertIsNone(summary)
        self.assertEqual(self.calls, [])

    def test_a_later_failure_does_not_stop_the_run(self):
        self.repo.write('tests/integration/edge/e.go')
        self.repo.commit('touch edge')
        code, summary, _ = self.main(codes={'public-client-process-faults': 1})
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, ['go-and-architecture', 'public-client-process-faults', 'native-edge-supervisor'])
        self.assertEqual(self.stages(summary)['public-client-process-faults']['exit_code'], 1)

    def test_image_stages_need_a_passing_fixed_images_run(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        code, summary, _ = self.main(codes={'fixed-images': 1})
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, ['go-and-architecture', 'fixed-images'])
        self.assertEqual(self.stages(summary)['archive-query']['skipped'], 'missing prerequisite: a passing fixed-images run')

    def test_a_stage_missing_a_prerequisite_is_skipped_and_named(self):
        self.repo.write('tests/integration/logquery/q.go')
        self.repo.commit('touch logquery')
        code, summary, _ = self.main(missing={'docker buildx': 'docker buildx'})
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, ['go-and-architecture'])
        self.assertEqual(self.stages(summary)['fixed-images']['skipped'], 'missing prerequisite: docker buildx')
        self.assertEqual(self.stages(summary)['archive-query']['skipped'], 'missing prerequisite: a passing fixed-images run')

    def test_a_dirty_checkout_is_not_evidence_for_head(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar uncommitted = 1\n')
        code, summary, _ = self.main()
        self.assertEqual(code, 0)
        self.assertFalse(summary['clean'])
        self.assertFalse(summary['evidence_for_head'])
        self.assertIn('not evidence for HEAD', summary['note'])

    def test_a_run_during_which_head_moves_is_not_evidence_for_head(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar committed = 1\n')
        self.repo.commit('change a')

        def commit_again():
            if len(self.calls) == 1:
                self.repo.git('commit', '-q', '--allow-empty', '-m', 'during the run')

        _, summary, _ = self.main(during=commit_again)
        self.assertTrue(summary['clean'])
        self.assertFalse(summary['evidence_for_head'])

    def test_the_summary_records_the_tree_of_head_as_the_run_starts(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar committed = 1\n')
        self.repo.commit('change a')
        tree = self.repo.git('rev-parse', 'HEAD^{tree}')

        def commit_again():
            self.repo.write('internal/a/a.go', 'package a\n\nvar during = 1\n')
            self.repo.commit('during the run')

        _, summary, _ = self.main(during=commit_again)
        self.assertNotEqual(self.repo.git('rev-parse', 'HEAD^{tree}'), tree)
        self.assertEqual(summary.get('tree'), tree)

    def test_files_outside_go_packages_are_listed_as_not_mapped(self):
        self.repo.write('web/x.ts', 'export {}\n')
        self.repo.commit('touch web')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(summary['not_mapped'], ['web/x.ts'])
        self.assertIn('not mapped: web/x.ts', output)

    def test_an_unknown_base_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code, summary, _ = self.main(argv=('--base', 'no-such-ref'))
        self.assertEqual(code, 2)
        self.assertIsNone(summary)
        self.assertIn('base no-such-ref does not name a commit', errors.getvalue())

    def test_changed_scripts_and_markdown_map_to_unit_tests(self):
        self.repo.write('scripts/alpha_tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_alpha_tool.py', 'import alpha_tool\n' + PASSING)
        self.repo.write('scripts/test_imports_alpha.py', 'from alpha_tool import VALUE\n' + PASSING)
        self.repo.write('scripts/beta-run.sh', 'true\n')
        self.repo.write('scripts/test_reads_beta.py', "SCRIPT = 'scripts/beta-run.sh'\n" + PASSING)
        self.repo.write('scripts/old_helper.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_old_helper_user.py', 'import old_helper\n' + PASSING)
        self.repo.write('scripts/lonely.sh', 'true\n')
        self.repo.write('scripts/test_check_doc_pointers.py', PASSING)
        self.repo.write('scripts/test_unrelated.py', "NAMES = ['scripts/xbeta-run.sh', 'scripts/beta-run.sh.orig']\n" + PASSING)
        self.repo.write('scripts/gamma-check.sh', 'true\n')
        self.repo.write('scripts/test_gamma_check.py', PASSING)
        self.repo.write('scripts/test_retired.py', PASSING)
        self.repo.commit('scripts')
        self.repo.git('branch', '-f', 'base')
        self.repo.write('scripts/alpha_tool.py', 'VALUE = 2\n')
        self.repo.write('scripts/beta-run.sh', 'false\n')
        self.repo.write('scripts/gamma-check.sh', 'false\n')
        (self.repo.root / 'scripts/old_helper.py').unlink()
        self.repo.write('scripts/test_old_helper_user.py', PASSING)
        self.repo.write('scripts/lonely.sh', 'false\n')
        (self.repo.root / 'scripts/test_retired.py').unlink()
        self.repo.write('docs/guide.md', '# Guide\n')
        self.repo.commit('change scripts and docs')
        self.repo.write('web/notes.md', '# Notes\n')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(summary.get('unit_tests'), [
            {'path': 'docs/guide.md', 'tests': ['scripts/test_check_doc_pointers.py']},
            {'path': 'scripts/alpha_tool.py', 'tests': ['scripts/test_alpha_tool.py', 'scripts/test_imports_alpha.py']},
            {'path': 'scripts/beta-run.sh', 'tests': ['scripts/test_reads_beta.py']},
            {'path': 'scripts/gamma-check.sh', 'tests': ['scripts/test_gamma_check.py']},
            {'path': 'scripts/old_helper.py', 'tests': ['scripts/test_old_helper_user.py']},
            {'path': 'scripts/test_old_helper_user.py', 'tests': ['scripts/test_old_helper_user.py']},
            {'path': 'web/notes.md', 'tests': ['scripts/test_check_doc_pointers.py']},
        ])
        self.assertEqual(summary.get('no_unit_test'), ['scripts/lonely.sh', 'scripts/test_retired.py'])
        self.assertEqual(summary['not_mapped'], [])
        self.assertIn('no unit test: scripts/lonely.sh', output)
        self.assertIn('no unit test: scripts/test_retired.py', output)
        self.assertNotIn('not mapped', output)
        self.assertEqual([entry['command'] for entry in summary['stages']], [[UNITTEST + [name] for name in (
            'test_alpha_tool.py', 'test_check_doc_pointers.py', 'test_gamma_check.py', 'test_imports_alpha.py',
            'test_old_helper_user.py', 'test_reads_beta.py')]])
        self.assertEqual(self.calls, [])

    def test_an_untracked_script_maps_to_untracked_unit_tests_that_git_does_not_ignore(self):
        (self.repo.root / '.git/info').mkdir(exist_ok=True)
        (self.repo.root / '.git/info/exclude').write_text('/scripts/test_ignored_user.py\n')
        self.repo.write('scripts/new_tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_new_tool.py', 'import new_tool\n' + PASSING)
        self.repo.write('scripts/test_ignored_user.py', 'import new_tool\n' + PASSING)
        code, summary, _ = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(summary.get('unit_tests'), [
            {'path': 'scripts/new_tool.py', 'tests': ['scripts/test_new_tool.py']},
            {'path': 'scripts/test_new_tool.py', 'tests': ['scripts/test_new_tool.py']},
        ])
        self.assertEqual([entry['command'] for entry in summary['stages']], [[UNITTEST + ['test_new_tool.py']]])
        self.assertIn('test_passes (', (self.repo.root / '.work/touched/script-unit-tests.log').read_text())

    def test_a_script_the_working_tree_holds_does_not_map_through_the_text_of_unit_tests_at_the_merge_base(self):
        self.repo.write('scripts/delta-run.sh', 'true\n')
        self.repo.write('scripts/test_reads_delta.py', "SCRIPT = 'scripts/delta-run.sh'\n" + PASSING)
        self.repo.commit('scripts')
        self.repo.git('branch', '-f', 'base')
        self.repo.write('scripts/delta-run.sh', 'false\n')
        self.repo.write('scripts/test_reads_delta.py', PASSING)
        self.repo.commit('the test no longer names the script')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(summary.get('unit_tests'), [
            {'path': 'scripts/test_reads_delta.py', 'tests': ['scripts/test_reads_delta.py']},
        ])
        self.assertEqual(summary.get('no_unit_test'), ['scripts/delta-run.sh'])
        self.assertIn('no unit test: scripts/delta-run.sh', output)

    def test_an_md_file_that_maps_to_no_unit_test_is_listed_as_no_unit_test_only_under_scripts(self):
        self.repo.write('scripts/README.md', '# Scripts\n')
        self.repo.write('docs/guide.md', '# Guide\n')
        self.repo.commit('markdown, with no scripts/test_check_doc_pointers.py')
        code, summary, output = self.main()
        self.assertEqual(code, 0)
        self.assertEqual(summary.get('unit_tests'), [])
        self.assertEqual(summary.get('no_unit_test'), ['scripts/README.md'])
        self.assertEqual(summary['not_mapped'], ['docs/guide.md'])
        self.assertIn('no unit test: scripts/README.md', output)
        self.assertIn('not mapped: docs/guide.md', output)
        self.assertNotIn('no unit test: docs/guide.md', output)
        self.assertNotIn('not mapped: scripts/README.md', output)

    def test_script_unit_tests_run_before_the_go_stages_and_record_their_run(self):
        self.repo.write('scripts/tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_tool.py', 'import unittest\n\nimport tool\n\n\nclass Checks(unittest.TestCase):\n'
                                                '    def test_value(self):\n        self.assertEqual(tool.VALUE, 1)\n')
        self.repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
        self.repo.commit('add tool, change a')
        log = self.repo.root / '.work/touched/script-unit-tests.log'
        seen = []
        code, summary, output = self.main(during=lambda: seen.append(log.exists()))
        self.assertEqual(code, 0)
        self.assertEqual([entry['name'] for entry in summary['stages']], ['script-unit-tests', 'go-and-architecture'])
        self.assertEqual(seen, [True])
        entry = summary['stages'][0]
        self.assertEqual(entry['command'], [UNITTEST + ['test_tool.py']])
        self.assertEqual(entry['exit_code'], 0)
        self.assertEqual(entry['failed_tests'], [])
        self.assertTrue(entry['log'].endswith('.work/touched/script-unit-tests.log'))
        self.assertIn('seconds', entry)
        self.assertIn('test_value (', log.read_text())
        self.assertIn('Stages: script-unit-tests, go-and-architecture', output)
        self.assertTrue(summary['evidence_for_head'])

    def test_failed_script_unit_tests_fail_the_run_and_are_listed_in_failures(self):
        self.repo.write('scripts/tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_tool.py', 'import unittest\n\n\nclass Checks(unittest.TestCase):\n'
                                                '    def test_fails(self):\n        self.assertEqual(1, 2)\n\n'
                                                '    def test_raises(self):\n        raise ValueError\n\n'
                                                '    def test_passes(self):\n        pass\n')
        self.repo.write('scripts/test_uses_tool.py', 'import tool\n' + PASSING)
        self.repo.commit('add tool')
        code, summary, output = self.main()
        self.assertEqual(code, 1)
        self.assertEqual(summary['exit_code'], 1)
        entry = self.stages(summary)['script-unit-tests']
        self.assertEqual(entry['command'], [UNITTEST + ['test_tool.py'], UNITTEST + ['test_uses_tool.py']])
        self.assertIn('test_passes (test_uses_tool.Checks', (self.repo.root / '.work/touched/script-unit-tests.log').read_text())
        self.assertEqual(entry['exit_code'], 1)
        failed = entry['failed_tests']
        self.assertEqual(len(failed), 2, failed)
        self.assertTrue(failed[0].startswith('ERROR: test_raises (test_tool.Checks'), failed)
        self.assertTrue(failed[1].startswith('FAIL: test_fails (test_tool.Checks'), failed)
        self.assertEqual(output[output.rindex('\nFAILURES\n') + 1:].splitlines(),
                         ['FAILURES', 'script-unit-tests: exit 1', '  ' + failed[0], '  ' + failed[1]])

    def test_script_unit_tests_run_in_the_environment_the_script_started_in(self):
        self.repo.write('scripts/tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_tool.py', 'import os\nimport unittest\n\n\nclass Checks(unittest.TestCase):\n'
                                                '    def test_environment(self):\n'
                                                "        self.assertEqual(os.environ.get('SAMPLE_SETTING'), 'kept')\n"
                                                "        self.assertNotIn('GATEBEAM_ACCEPTANCE_REPORT_DIR', os.environ)\n")
        self.repo.commit('add tool')
        code, summary, _ = self.main(environ={'PATH': os.environ['PATH'], 'SAMPLE_SETTING': 'kept'})
        entry = self.stages(summary).get('script-unit-tests')
        self.assertIsNotNone(entry, summary['stages'])
        log = Path(entry['log']).read_text()
        self.assertIn('test_environment (', log)
        self.assertEqual(entry['exit_code'], 0, log)
        self.assertEqual(code, 0)

    def test_a_run_of_only_script_unit_tests_checks_no_prerequisite(self):
        self.repo.write('scripts/tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_tool.py', PASSING)
        self.repo.commit('add tool')
        code, summary, _ = self.main()
        self.assertEqual([entry['name'] for entry in summary['stages']], ['script-unit-tests'])
        self.assertEqual(self.probed, [])
        self.assertEqual(code, 0)

    def test_the_stage_option_can_name_script_unit_tests(self):
        self.repo.write('scripts/tool.py', 'VALUE = 1\n')
        self.repo.write('scripts/test_tool.py', PASSING)
        self.repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
        self.repo.commit('add tool, change a')
        with contextlib.redirect_stderr(io.StringIO()):
            code, summary, _ = self.main(argv=('--base', 'base', '--stage', 'script-unit-tests'))
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [])
        self.assertEqual([entry['name'] for entry in summary['stages']], ['script-unit-tests'])
        self.assertEqual(summary['selected_stages'], ['script-unit-tests'])

    def test_carry_moves_the_summary_to_a_commit_with_the_same_tree_and_keeps_the_commit_it_ran_on(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
        first = self.repo.commit('change a')
        _, ran, _ = self.main()
        self.repo.git('commit', '-q', '--amend', '-m', 'change a, reworded')
        second = self.repo.git('rev-parse', 'HEAD')
        self.assertNotEqual(first, second)
        with contextlib.redirect_stderr(io.StringIO()):
            code, carried, output = self.main(argv=('--carry',))
        self.assertEqual(code, 0)
        self.assertEqual(carried, dict(ran, head=second, carried_from=first))
        self.assertEqual(json.loads(output[output.index('{'):output.rindex('}') + 1]), carried)
        self.repo.git('commit', '-q', '--amend', '-m', 'change a, reworded again')
        third = self.repo.git('rev-parse', 'HEAD')
        with contextlib.redirect_stderr(io.StringIO()):
            code, carried, _ = self.main(argv=('--carry',))
        self.assertEqual(code, 0)
        self.assertEqual(carried, dict(ran, head=third, carried_from=first))
        self.assertEqual(self.calls, ['go-and-architecture'])

    def test_carry_prints_a_summary_whose_head_is_head_unchanged(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
        self.repo.commit('change a')
        _, ran, _ = self.main()
        summary_path = self.repo.root / '.work/touched/summary.json'
        before = summary_path.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()):
            code, _, output = self.main(argv=('--carry',))
        self.assertEqual(code, 0)
        self.assertEqual(summary_path.read_bytes(), before)
        self.assertEqual(json.loads(output[output.index('{'):output.rindex('}') + 1]), ran)

    def test_carry_refuses_without_a_summary_that_is_evidence_a_clean_checkout_and_the_same_tree(self):
        self.repo.write('internal/a/a.go', 'package a\n\nvar changed = 1\n')
        self.repo.commit('change a')
        summary_path = self.repo.root / '.work/touched/summary.json'

        def refused(reason):
            before = summary_path.read_bytes() if summary_path.exists() else None
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                code, _, _ = self.main(argv=('--carry',))
            self.assertEqual(code, 1)
            self.assertIn('check-touched.py: cannot carry: ' + reason, errors.getvalue())
            self.assertEqual(summary_path.read_bytes() if summary_path.exists() else None, before)

        refused('no readable summary at ')
        self.repo.write('internal/a/a.go', 'package a\n\nvar uncommitted = 1\n')
        self.main()
        refused('the summary is not evidence for its head ')
        self.repo.git('checkout', '--', 'internal/a/a.go')
        self.main()
        self.repo.write('internal/a/a.go', 'package a\n\nvar uncommitted = 2\n')
        refused('the checkout is dirty')
        self.repo.git('checkout', '--', 'internal/a/a.go')
        self.repo.write('internal/a/a.go', 'package a\n\nvar amended = 1\n')
        self.repo.git('commit', '-q', '-a', '--amend', '-m', 'change a again')
        refused('the tree of HEAD, ')

    def test_carry_takes_no_other_option(self):
        for argv in (('--carry', '--base', 'base'), ('--carry', '--stage', 'go-and-architecture')):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as errors:
                code, summary, _ = self.main(argv=argv)
                self.assertEqual(code, 2)
                self.assertIn('check-touched.py: --carry takes no other option', errors.getvalue())
                self.assertIsNone(summary)


if __name__ == '__main__':
    unittest.main()
