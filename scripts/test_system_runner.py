"""The diagnostic run must collect every stage without authorizing publication."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from collections import Counter

from acceptance_phases import DUAL_NODE_STAGE, MULTINODE_SHARDS, SHARDS
from ci import STAGES

SCRIPT = Path(__file__).with_name('check-system.py')


class SystemRunnerTests(unittest.TestCase):
    def execute(self, keep_going, failed_stage, execution="native", route_evidence=True, group="full", stage_logs=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'scripts/check-system.py'
            script.parent.mkdir()
            script.write_text(SCRIPT.read_text())
            calls = []
            self.stage_environments = []

            def stage(command, **options):
                calls.append(command)
                options['stdout'].write((stage_logs or {}).get(len(calls), b''))
                self.stage_environments.append(options.get('env') or {})
                if command[-2:] == ['scripts/check-pki.sh','public-client'] and route_evidence:
                    output = root / '.work/system-acceptance/tls-performance.json'
                    output.write_text(json.dumps({'execution':'software-emulated-vm','policy':'software-functional-v1','performance_certification':'not-certified','routes':400,'verified':72,'elapsed_seconds':5.01,'budget_seconds':5,'target_met':False,'functional_verified':400,'functional_batches':50,'full_business_verified':False,'full_failed':True,'full_routes':[{'site_id':'site-'+str(i//8),'host':'host-'+str(i),'sni':'host-'+str(i),'route':'/','outcome':'verified' if i<72 else 'degraded','reason':'' if i<72 else 'verification_budget_exhausted'} for i in range(400)]}))
                return 23 if len(calls) == failed_stage else 0

            def source(command, **options):
                if command[0]=='docker':
                    from ci import ROLES
                    return json.dumps([{'RepoTags':['gatebeam-'+r+':local'],'Id':'sha256:'+str(i)*64,'Architecture':'amd64','Os':'linux'} for i,r in enumerate(ROLES,1)])
                return 'a' * 40 + '\n' if command[-1] == 'HEAD' else ''

            code = 0
            output = io.StringIO()
            with redirect_stdout(output), patch.dict(os.environ, {'GATEBEAM_ACCEPTANCE_KEEP_GOING': str(int(keep_going)), 'GATEBEAM_ACCEPTANCE_EXECUTION': execution,'GATEBEAM_ACCEPTANCE_GROUP':group,'GATEBEAM_CI_RUN_ID':'42','GATEBEAM_CI_RUN_ATTEMPT':'1','GATEBEAM_TARGET_ARCH':'amd64'}), patch(
                'subprocess.call', side_effect=stage
            ), patch('subprocess.check_output', side_effect=source):
                try:
                    runpy.run_path(str(script), run_name='__main__')
                except SystemExit as error:
                    code = error.code
            receipt = json.loads((root / '.work/system-acceptance/results.json').read_text())
            self.output = output.getvalue()
            return code, calls, receipt

    def section(self, stage):
        """The lines of one stage's STAGE TESTS section, header and footer included."""
        lines = self.output.splitlines()
        start = lines.index('STAGE TESTS ' + stage)
        end = next(i for i in range(start, len(lines)) if lines[i].startswith('[no test files] packages: '))
        return lines[start:end + 1]

    def test_diagnostic_failure_executes_all_twenty_but_remains_incomplete(self):
        code, calls, receipt = self.execute(True, 2)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 20)
        self.assertEqual([r['name'] for r in receipt['stages']], receipt['required_stages'])
        self.assertEqual(receipt['stages'][1]['exit_code'], 23)
        self.assertFalse(receipt['complete'])

    def test_emulated_receipt_records_each_effective_aggregate_budget(self):
        code, calls, receipt = self.execute(True, 2, 'software-emulated-vm')
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 20)
        self.assertEqual(receipt['execution'], 'software-emulated-vm')
        self.assertEqual(receipt['aggregate_budget_factor'], 12)
        for command, stage in zip(calls, receipt['stages']):
            self.assertEqual(stage['budget_seconds'], stage['base_budget_seconds'] * 12)
            self.assertEqual(float(command[2]), stage['budget_seconds'])
        self.assertFalse(receipt['complete'])

    def test_missing_route_measurement_fails_the_functional_gate(self):
        code, calls, receipt = self.execute(True, None, 'software-emulated-vm', route_evidence=False)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 20)
        self.assertEqual(receipt['stages'][4]['exit_code'], 1)
        self.assertFalse(receipt['complete'])

    def test_named_groups_cannot_claim_complete_twenty_or_rebuild_images(self):
        for group,count in [('core',3),('security',5),('runtime',2),('web',3),('data',6)]:
            code,calls,receipt=self.execute(True,None,'software-emulated-vm',group=group)
            self.assertEqual(code,0)
            self.assertEqual(len(calls),count)
            self.assertFalse(receipt['complete'])
            self.assertTrue(receipt['group_complete'])
            self.assertEqual(receipt['group'],group)
            self.assertEqual(receipt['ci_context']['run_id'],'42')
            self.assertEqual(len(receipt['required_stages']),20)
            self.assertNotIn('fixed-images',[stage['name'] for stage in receipt['stages']])
            self.assertFalse(any('scripts/build-system.sh' in call for call in calls))

    def test_native_matrix_executes_every_required_gate(self):
        coverage = Counter()
        for group in SHARDS:
            with self.subTest(group=group):
                code, calls, receipt = self.execute(True, None, group=group)
                self.assertEqual(code, 0)
                self.assertTrue(receipt['group_complete'])
                self.assertFalse(receipt['complete'])
                stages = [r['name'] for r in receipt['stages']]
                self.assertEqual(stages, receipt['group_stages'])
                self.assertEqual(set(stages), {'fixed-images', *SHARDS[group]})
                coverage.update(name for name in stages if name != 'fixed-images' or group == 'core')
                if group in MULTINODE_SHARDS:
                    self.assertEqual(calls[-1][-2:], ['--suite', MULTINODE_SHARDS[group]])
        required = Counter(STAGES)
        required[DUAL_NODE_STAGE] = len(MULTINODE_SHARDS)
        self.assertEqual(coverage, required)

    def test_normal_failure_still_stops_at_first_failed_stage(self):
        code, calls, receipt = self.execute(False, 2)
        self.assertEqual(code, 23)
        self.assertEqual(len(calls), 2)
        self.assertFalse(receipt['complete'])

    def test_all_stages_must_succeed_for_complete_receipt(self):
        for diagnostic in (False, True):
            code, calls, receipt = self.execute(diagnostic, None)
            self.assertEqual(code, 0)
            self.assertEqual(len(calls), 20)
            self.assertTrue(receipt['complete'])

    def test_emulated_success_is_functional_acceptance_without_native_performance_claim(self):
        code, _, receipt = self.execute(True, None, 'software-emulated-vm')
        self.assertEqual(code, 0)
        self.assertEqual(receipt['acceptance_policy'], 'software-functional-v1')
        self.assertEqual(receipt['performance_certification'], 'not-certified')

    def test_every_stage_uses_owned_test_databases_even_with_a_shared_one_configured(self):
        with patch.dict(os.environ, {'GATEBEAM_TEST_DB': ''}):
            code, calls, _ = self.execute(True, None)
        self.assertEqual(code, 0)
        self.assertEqual(len(self.stage_environments), len(calls))
        self.assertEqual({e.get('GATEBEAM_TEST_DB') for e in self.stage_environments}, {'owned'})

    def test_every_stage_prints_the_test_result_lines_of_its_log(self):
        log = '\n'.join([
            'START backup',
            '?   \tgatebeam/internal/a\t[no test files]',
            '=== RUN   TestRestore',
            '    restore_test.go:12: restoring',
            '    --- PASS: TestRestore/empty (0.00s)',
            '    --- SKIP: TestRestore/offline (0.00s)',
            '--- PASS: TestRestore (0.01s)',
            '--- SKIP: TestArchive (0.00s)',
            '--- FAIL: TestPrune (0.02s)',
            'FAIL',
            'FAIL\tgatebeam/internal/b\t0.031s',
            'ok  \tgatebeam/internal/c\t0.004s',
            'ok  \tgatebeam/internal/d\t0.002s [no tests to run]',
            '?   \tgatebeam/internal/e\t[no test files]',
            'PASS',
            'okay, done',
        ]).encode()
        backup = STAGES.index('backup-recovery') + 1
        code, calls, receipt = self.execute(True, backup, stage_logs={backup: log})
        self.assertNotEqual(code, 0)
        self.assertEqual(self.section('backup-recovery'), [
            'STAGE TESTS backup-recovery',
            '    --- SKIP: TestRestore/offline (0.00s)',
            '--- PASS: TestRestore (0.01s)',
            '--- SKIP: TestArchive (0.00s)',
            '--- FAIL: TestPrune (0.02s)',
            'FAIL\tgatebeam/internal/b\t0.031s',
            'ok  \tgatebeam/internal/c\t0.004s',
            'ok  \tgatebeam/internal/d\t0.002s [no tests to run]',
            '[no test files] packages: 2; lines dropped: 0',
        ])
        headers = [line[len('STAGE TESTS '):] for line in self.output.splitlines() if line.startswith('STAGE TESTS ')]
        self.assertEqual(headers, receipt['required_stages'])
        lines = self.output.splitlines()
        for name in headers:
            verdict = next(i for i, line in enumerate(lines) if line.split(' ')[1:2] == [name] and line.split(' ')[0] in ('PASS', 'FAIL'))
            self.assertEqual(lines[verdict + 1], 'STAGE TESTS ' + name)

    def test_a_test_binary_run_by_its_stage_shows_its_top_level_results(self):
        # A go test -c binary prints no ok line, so the section keeps only its
        # --- SKIP: and top-level --- PASS: and --- FAIL: lines.
        log = '\n'.join([
            'capacity step=TestCapacityPrepare test_watchdog=90s container_watchdog=100s',
            '=== RUN   TestCapacityPrepare',
            '--- PASS: TestCapacityPrepare (12.40s)',
            'PASS',
            'capacity step=TestLogQueryCapacity test_watchdog=90s container_watchdog=100s',
            '=== RUN   TestLogQueryCapacity',
            '    capacity_test.go:88: p95 too slow',
            '--- FAIL: TestLogQueryCapacity (30.02s)',
            'FAIL',
        ]).encode()
        capacity = STAGES.index('capacity-100k') + 1
        self.execute(True, None, stage_logs={capacity: log})
        self.assertEqual(self.section('capacity-100k'), [
            'STAGE TESTS capacity-100k',
            '--- PASS: TestCapacityPrepare (12.40s)',
            '--- FAIL: TestLogQueryCapacity (30.02s)',
            '[no test files] packages: 0; lines dropped: 0',
        ])

    def test_a_failing_stage_prints_its_section_before_the_run_stops(self):
        log = b'--- FAIL: TestCommit (0.10s)\nFAIL\tgatebeam/internal/platform\t0.2s\n'
        code, calls, _ = self.execute(False, 2, stage_logs={2: log})
        self.assertEqual(code, 23)
        self.assertEqual(self.section(STAGES[1]), [
            'STAGE TESTS ' + STAGES[1],
            '--- FAIL: TestCommit (0.10s)',
            'FAIL\tgatebeam/internal/platform\t0.2s',
            '[no test files] packages: 0; lines dropped: 0',
        ])

    def test_section_keeps_package_lines_then_skips_then_results_within_300_lines(self):
        results = ['--- PASS: TestResult%d (0.00s)' % i for i in range(100)]
        skips = ['--- SKIP: TestSkip%d (0.00s)' % i for i in range(100)]
        packages = ['ok  \tgatebeam/p%d\t0.001s' % i for i in range(250)]
        log = '\n'.join(results + skips + packages).encode()
        self.execute(True, None, stage_logs={1: log})
        section = self.section(STAGES[0])
        self.assertEqual(section[1:-1], skips[:50] + packages)
        self.assertEqual(section[-1], '[no test files] packages: 0; lines dropped: 150')

    def test_section_stops_before_32_kib_of_kept_lines(self):
        packages = ['ok  \tgatebeam/%s\t0.001s' % ('p%03d' % i).ljust(178, 'x') for i in range(200)]
        self.assertEqual({len(line) + 1 for line in packages}, {200})
        self.execute(True, None, stage_logs={1: '\n'.join(packages).encode()})
        section = self.section(STAGES[0])
        self.assertEqual(section[1:-1], packages[:163])
        self.assertEqual(section[-1], '[no test files] packages: 0; lines dropped: 37')


if __name__ == '__main__':
    unittest.main()
