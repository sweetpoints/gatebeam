"""Exercise the Go preparation paths without running real builds or Docker."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EDGE = './cmd/gatebeam'
ADMIN = './cmd/gatebeam-admin'
CA = './gatebeam-ca/cmd/gatebeam-ca'


class BuildPreparationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        scripts = self.root / 'scripts'
        shutil.copytree(ROOT / 'scripts', scripts, ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copy(ROOT / 'VERSION', self.root)
        (scripts / 'ci-test-inputs.py').write_text('print("prebuilt inputs")\n')
        tools = self.root / 'bin'
        tools.mkdir()
        for name, script in {
            'go': 'printf "%s %s %s go %s\\n" "$GOOS" "$GOARCH" "$CGO_ENABLED" "$*" >&2\n'
                  'if [ "$1" = list ]; then exit "$FETCH_STATUS"; fi\n',
            'git': 'echo 1234567\n',
            'docker': 'echo "docker stand-in reached" >&2\nexit 42\n',
        }.items():
            tool = tools / name
            tool.write_text('#!/bin/sh\n' + script)
            tool.chmod(0o755)
        self.env = {**os.environ, 'PATH': f'{tools}:{Path(sys.executable).parent}:/usr/bin:/bin',
                    'GATEBEAM_TARGET_ARCH': 'arm64', 'GATEBEAM_ACCEPTANCE_EXECUTION': 'native',
                    'GATEBEAM_CI_BUILD_INPUT': '', 'FETCH_STATUS': '0'}

    def run_build(self, script, **env):
        return subprocess.run(['sh', f'scripts/{script}.sh'], cwd=self.root,
                              env={**self.env, **env}, capture_output=True, text=True, timeout=10)

    def assert_go_steps(self, result, targets):
        go = [line for line in result.stderr.splitlines() if ' go ' in line]
        self.assertEqual([line.split()[4] for line in go], ['list'] + ['build'] * len(targets), go)
        self.assertEqual(go[0].split()[5:], ['-mod=readonly', '-deps', *targets])
        self.assertEqual([line.split()[-1] for line in go[1:]], targets)
        self.assertTrue(all(line.startswith('linux arm64 0 go ') for line in go))
        watchdogs = [line for line in result.stderr.splitlines() if line.startswith('Aggregate CI watchdog:')]
        self.assertEqual(watchdogs, [f'Aggregate CI watchdog: base={s}s effective={s}s execution=native'
                                    for s in [120, *([90] * len(targets))]])
        for label in ['Go module fetch', *(f'go build {target}' for target in targets)]:
            self.assertRegex(result.stderr, rf'{label}: elapsed=[0-9.]+s exit=0')

    def test_edge_fetches_dependencies_before_bounded_builds(self):
        result = self.run_build('build-edge')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_go_steps(result, [EDGE, ADMIN])

    def test_system_fetch_covers_ca_before_bounded_builds(self):
        result = self.run_build('build-system')
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn('docker stand-in reached', result.stderr)
        self.assert_go_steps(result, [EDGE, ADMIN, CA])

    def test_failed_fetch_stops_before_building(self):
        for script in ['build-edge', 'build-system']:
            with self.subTest(script=script):
                result = self.run_build(script, FETCH_STATUS='23')
                self.assertEqual(result.returncode, 23, result.stderr)
                self.assertIn(' go list ', result.stderr)
                self.assertNotIn(' go build ', result.stderr)
                self.assertRegex(result.stderr, r'Go module fetch: elapsed=[0-9.]+s exit=23')

    def test_prebuilt_edge_skips_fetch_and_system_fetches_only_ca(self):
        edge = self.run_build('build-edge', GATEBEAM_CI_BUILD_INPUT='archive')
        self.assertEqual(edge.returncode, 0, edge.stderr)
        self.assertEqual(edge.stdout.strip(), 'prebuilt inputs')
        self.assertNotIn('Aggregate CI watchdog:', edge.stderr)
        system = self.run_build('build-system', GATEBEAM_CI_BUILD_INPUT='archive')
        self.assertEqual(system.returncode, 42, system.stderr)
        self.assert_go_steps(system, [CA])


if __name__ == '__main__':
    unittest.main()
