"""check-go.sh prints a start and a result line for each step it runs and a not reached line for each step that an
earlier failure stops, and exits with the status of the first step that failed. It runs here without Go or Docker."""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('check_touched', ROOT / 'scripts/check-touched.py')
touched_script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(touched_script)

# The steps of scripts/check-go.sh, in order.
STEPS = ('gofmt', 'bounded command tests', 'go vet', 'Docker probe', 'go test', 'architecture checks')
# Stand-ins on PATH for the tools scripts/check-go.sh and scripts/check-architecture.sh call, so that
# they run without Go or Docker. The python3 stand-in runs the command that aggregate-command.py or
# bounded-command.py would bound.
PYTHON3 = r'''#!/bin/sh
case "${1:-}" in
 scripts/aggregate-command.py|scripts/bounded-command.py) shift 2; exec "$@" ;;
 tests/architecture/test_bounded_command.py) exec standin 'bounded command tests' ;;
 *) echo "python3 stand-in: ${1:-} is not modelled" >&2; exit 97 ;;
esac
'''
# go, docker, gofmt and standin record each call in STANDIN_CALLS and exit with the status that
# STANDIN_CODES gives the call, 0 by default. When STANDIN_CODES names gofmt, gofmt acts as gofmt
# does on an unformatted file: -l lists the file and exits 0, and -d prints a difference and exits 1.
STANDIN = r'''#!REAL_PYTHON
import json, os, sys
tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
if tool == 'standin':
    call = args[0]
elif tool == 'go' and args[0] == 'test':
    call = 'go test ' + next(arg for arg in args if arg.startswith('./'))
else:
    call = '%s %s' % (tool, args[0])
with open(os.environ['STANDIN_CALLS'], 'a') as calls:
    calls.write(call + '\n')
codes = json.loads(os.environ['STANDIN_CODES'])
if tool == 'gofmt' and 'gofmt' in codes:
    print('internal/a/a.go' if args[0] == '-l' else '-var  a = 1\n+var a = 1')
    sys.exit(0 if args[0] == '-l' else 1)
sys.exit(codes.get(call, 0))
'''
CALLS = ['gofmt -l', 'bounded command tests', 'go vet', 'docker version', 'go test ./...', 'go test ./tests/architecture',
         'go run']
STEP_LINE = re.compile(r'START |passed: |failed: |not reached: ')


def step_lines(results):
    """The step lines of scripts/check-go.sh, without START times, when each step ends as RESULTS
    gives it: an exit status, or None for not reached; 0 for a step RESULTS does not name."""
    lines = []
    for step in STEPS:
        status = results.get(step, 0)
        if status is None:
            lines.append('not reached: ' + step)
        else:
            lines += ['START ' + step, 'passed: ' + step if status == 0 else 'failed: %s (exit %d)' % (step, status)]
    return lines


class CheckGo(unittest.TestCase):
    """scripts/check-go.sh and scripts/check-architecture.sh, copied into a temporary directory, with
    stand-ins for their tools."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        (self.root / 'scripts').mkdir()
        for name in ('check-go.sh', 'check-architecture.sh'):
            shutil.copy(ROOT / 'scripts' / name, self.root / 'scripts' / name)
        # check-go.sh lists Go files here.
        for name in ('cmd', 'internal', 'db', 'tests/architecture', 'gatebeam-ca'):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.bin = self.root / 'standins'
        self.bin.mkdir()
        for name in ('python3', 'go', 'docker', 'gofmt', 'standin'):
            path = self.bin / name
            path.write_text(PYTHON3 if name == 'python3' else STANDIN.replace('#!REAL_PYTHON', '#!' + sys.executable))
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def tearDown(self):
        self.directory.cleanup()

    def check_go(self, codes=None):
        """Run scripts/check-go.sh; return its exit status, the calls it made, its step lines without
        START times, and its output."""
        calls = self.root / 'calls.txt'
        calls.write_text('')
        env = {'PATH': '%s:/usr/bin:/bin' % self.bin, 'STANDIN_CALLS': str(calls), 'STANDIN_CODES': json.dumps(codes or {})}
        result = subprocess.run(['sh', 'scripts/check-go.sh'], cwd=self.root, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=60)
        lines = [re.sub(r' \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ.*', '', line)
                 for line in result.stdout.splitlines() if STEP_LINE.match(line)]
        return result.returncode, calls.read_text().splitlines(), lines, result.stdout

    def test_each_step_prints_its_start_and_result_and_check_touched_reads_them(self):
        code, calls, lines, output = self.check_go()
        self.assertEqual(lines, step_lines({}))
        self.assertEqual(calls, CALLS)
        self.assertEqual(code, 0)
        self.assertRegex(output, r'(?m)^START go test \S+ parallelism=2$')
        self.assertEqual(touched_script.go_steps(output), [{'step': step, 'result': 'passed'} for step in STEPS])

    def test_a_failed_format_check_vet_test_or_architecture_check_stops_no_other_step(self):
        for codes, results, calls, status in (
                ({'gofmt': 1}, {'gofmt': 1}, ['gofmt -l', 'gofmt -d', *CALLS[1:]], 1),
                # gofmt -l exits 2 on a file it cannot parse.
                ({'gofmt -l': 2}, {'gofmt': 2}, CALLS, 2),
                ({'go vet': 3, 'go test ./...': 4}, {'go vet': 3, 'go test': 4}, CALLS, 3),
                ({'go test ./tests/architecture': 5}, {'architecture checks': 5}, CALLS[:-1], 5)):
            with self.subTest(codes=codes):
                code, found, lines, _ = self.check_go(codes)
                self.assertEqual(lines, step_lines(results))
                self.assertEqual(found, calls)
                self.assertEqual(code, status)

    def test_a_failed_bounded_command_test_stops_every_later_step(self):
        code, calls, lines, _ = self.check_go({'bounded command tests': 5})
        self.assertEqual(lines, step_lines({'bounded command tests': 5, 'go vet': None, 'Docker probe': None,
                                            'go test': None, 'architecture checks': None}))
        self.assertEqual(calls, CALLS[:2])
        self.assertEqual(code, 5)

    def test_a_failed_docker_probe_stops_only_go_test(self):
        for codes, results, status in (
                ({'docker version': 1}, {'Docker probe': 69, 'go test': None}, 69),
                ({'go vet': 3, 'docker version': 1}, {'go vet': 3, 'Docker probe': 69, 'go test': None}, 3)):
            with self.subTest(codes=codes):
                code, calls, lines, _ = self.check_go(codes)
                self.assertEqual(lines, step_lines(results))
                self.assertEqual(calls, [call for call in CALLS if call != 'go test ./...'])
                self.assertEqual(code, status)


if __name__ == '__main__':
    unittest.main()
