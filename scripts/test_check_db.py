"""check-db.sh reuses a running shared fixture only where sharing is safe, and never touches containers it does not own."""
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.search(r'postgres:\S+@sha256:[0-9a-f]{64}', (ROOT / 'scripts/check-db.sh').read_text()).group(0)
OTHER_IMAGE = 'postgres:17@sha256:' + '1' * 64
SHARED = 'gatebeam-test-db'
BATCH_DATABASE = re.compile(r'^gatebeam_\d+_\d+_[0-9a-f]{8}$')

# Stateful stand-in for the docker CLI. It refuses what PostgreSQL refuses, so a
# script that only works against a lenient fake fails here too.
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, re, sys
state_path, log_path = os.environ['FAKE_DOCKER_STATE'], os.environ['FAKE_DOCKER_LOG']
state = json.load(open(state_path))
args = sys.argv[1:]
with open(log_path, 'a') as log:
    log.write(json.dumps(args) + '\n')
def save():
    json.dump(state, open(state_path, 'w'))
def missing(name):
    print('Error: No such object: ' + name, file=sys.stderr)
    sys.exit(1)
if args[0] == 'container':
    args = args[1:]
cmd = args[0]
if cmd in ('inspect', 'ps') and os.environ.get('FAKE_DOCKER_QUERY') == 'timeout':
    print('bounded command exceeded deadline', file=sys.stderr)
    sys.exit(124)
if cmd == 'inspect':
    fmt, name = args[2], args[3]
    c = state.get(name) or missing(name)
    out = fmt
    for token, value in {
        '{{.State.Running}}': str(c['running']).lower(),
        '{{.State.Status}}': 'running' if c['running'] else 'exited',
        '{{.State.ExitCode}}': '0', '{{.State.OOMKilled}}': 'false',
        '{{.Config.Image}}': c['image'],
    }.items():
        out = out.replace(token, value)
    out = re.sub(r'\{\{index \.Config\.Labels "([^"]+)"\}\}', lambda m: c['labels'].get(m.group(1), ''), out)
    if '{{' in out:
        print('fake docker: unsupported format ' + fmt, file=sys.stderr)
        sys.exit(3)
    print(out)
elif cmd == 'ps':
    pattern = args[args.index('--filter') + 1].split('=', 1)[1]
    for name in state:
        if re.search(pattern, name):
            print('0' * 12)
elif cmd == 'run':
    rest, labels, name, i = args[1:], {}, None, 0
    valued = {'--name', '--memory', '--cpus', '--pids-limit', '--log-opt', '--mount', '-e', '-p', '--label'}
    while rest[i].startswith('-'):
        if rest[i] in valued:
            if rest[i] == '--name':
                name = rest[i + 1]
            if rest[i] == '--label':
                k, _, v = rest[i + 1].partition('=')
                labels[k] = v
            i += 2
        else:
            i += 1
    if name in state:
        print('docker: Error response from daemon: Conflict. The container name is already in use', file=sys.stderr)
        sys.exit(125)
    state[name] = {'running': True, 'labels': labels, 'image': rest[i], 'port': 40001,
                   'ready': os.environ.get('FAKE_DOCKER_READY', '1') == '1'}
    save()
    print('0' * 64)
elif cmd == 'exec':
    c = state.get(args[1]) or missing(args[1])
    if 'pg_isready' in args and not c.get('ready', True):
        sys.exit(2)
    target = args[args.index('-d') + 1] if '-d' in args else None
    dbs = c.setdefault('databases', [])
    for a in args:
        created = re.fullmatch(r'CREATE DATABASE (\w+)', a)
        dropped = re.fullmatch(r'DROP DATABASE IF EXISTS (\w+) WITH \(FORCE\)', a)
        if created:
            if created.group(1) in dbs:
                print('ERROR:  database "%s" already exists' % created.group(1), file=sys.stderr)
                sys.exit(1)
            dbs.append(created.group(1))
            c.setdefault('created', []).append(created.group(1))
        if dropped:
            if dropped.group(1) == target:
                print('ERROR:  cannot drop the currently open database', file=sys.stderr)
                sys.exit(1)
            if dropped.group(1) in dbs:
                dbs.remove(dropped.group(1))
    save()
    if 'psql' in args and not any(a.startswith(('CREATE ', 'DROP ')) for a in args):
        print('18.6')
elif cmd == 'port':
    c = state.get(args[1]) or missing(args[1])
    print('127.0.0.1:%d' % c['port'])
elif cmd == 'rm':
    for name in [a for a in args[1:] if not a.startswith('-')]:
        state.pop(name, None)
    save()
elif cmd == 'logs':
    pass
else:
    print('fake docker: unsupported command ' + cmd, file=sys.stderr)
    sys.exit(3)
'''

# Records the database environment that the test process actually receives.
FAKE_TEST_PROCESS = r'''#!/usr/bin/env python3
import json, os, sys, time
with open(os.environ['FAKE_GO_LOG'], 'a') as log:
    log.write(json.dumps({'argv': sys.argv[1:], 'url': os.environ.get('GATEBEAM_TEST_DATABASE_URL'),
        'ca_url': os.environ.get('GATEBEAM_CA_TEST_DATABASE_URL'),
        'container': os.environ.get('GATEBEAM_TEST_DB_CONTAINER')}) + '\n')
if os.environ.get('FAKE_GO_STARTED'):
    open(os.environ['FAKE_GO_STARTED'], 'w').close()
    time.sleep(60)
sys.exit(int(os.environ.get('FAKE_GO_EXIT', '0')))
'''


class CheckDbTests(unittest.TestCase):
    def stub_environment(self, td, containers, env):
        stubs = Path(td)
        for name, body in (('docker', FAKE_DOCKER), ('go', FAKE_TEST_PROCESS),
                           ('multinode-binary', FAKE_TEST_PROCESS), ('sleep', '#!/bin/sh\n')):
            (stubs / name).write_text(body)
            (stubs / name).chmod(0o755)
        (stubs / 'state.json').write_text(json.dumps(containers))
        environment = {**os.environ, 'PATH': td + ':' + os.environ['PATH'],
                       # A real docker reached by mistake cannot touch the daemon.
                       'DOCKER_HOST': 'unix:///nonexistent/gatebeam-fake-docker.sock',
                       'FAKE_DOCKER_STATE': str(stubs / 'state.json'), 'FAKE_DOCKER_LOG': str(stubs / 'docker.log'),
                       'FAKE_GO_LOG': str(stubs / 'go.log'), **(env or {})}
        for key in ('GATEBEAM_TEST_DB', 'GATEBEAM_TEST_DATABASE_URL', 'GATEBEAM_CA_TEST_DATABASE_URL', 'GATEBEAM_TEST_DB_CONTAINER'):
            if key not in (env or {}):
                environment.pop(key, None)
        for tool in ('docker', 'go', 'sleep'):
            self.assertEqual(shutil.which(tool, path=environment['PATH']), str(stubs / tool),
                             'the fake %s would not run; refusing to reach the real one' % tool)
        return environment

    def outcome(self, td):
        stubs = Path(td)
        read = lambda name: [json.loads(l) for l in (stubs / name).read_text().splitlines()] if (stubs / name).exists() else []
        return read('docker.log'), read('go.log'), json.loads((stubs / 'state.json').read_text())

    def run_check_db(self, containers, *args, env=None):
        with tempfile.TemporaryDirectory() as td:
            environment = self.stub_environment(td, containers, env)
            argv = [str(Path(td) / 'multinode-binary') if a == '<multinode-binary>' else a for a in args]
            result = subprocess.run(['sh', 'scripts/check-db.sh', *argv], cwd=ROOT, env=environment, capture_output=True, text=True)
            return (result, *self.outcome(td))

    def shared(self, image=IMAGE, running=True, labels=None, ready=True):
        return {SHARED: {'running': running, 'labels': {'gatebeam.test-db': 'shared'} if labels is None else labels,
                         'image': image, 'port': 40002, 'ready': ready}}

    def created(self, docker):
        return [c[c.index('--name') + 1] for c in docker if c[0] == 'run']

    def removed(self, docker):
        return [a for c in docker if c[0] == 'rm' for a in c[1:] if not a.startswith('-')]

    def assert_owned_fixture(self, result, docker, tests, state):
        self.assertEqual(result.returncode, 0, result.stderr)
        [name] = self.created(docker)
        self.assertTrue(name.startswith('gatebeam-f2-'))
        self.assertEqual(self.removed(docker), [name])
        self.assertTrue(tests)
        for run in tests:
            self.assertEqual(run['container'], name)
            self.assertIn('@127.0.0.1:40001/gatebeam?', run['url'])
            self.assertEqual(run['ca_url'], run['url'])
        self.assertNotIn(name, state)

    def assert_own_database_on_shared_server(self, tests, state):
        # Advisory locks (the migration lock among them) are per database, so
        # each batch needs its own database, not only its own schemas.
        [database] = state[SHARED]['created']
        self.assertRegex(database, BATCH_DATABASE)
        [run] = tests
        self.assertEqual(run['container'], SHARED)
        self.assertIn('@127.0.0.1:40002/' + database + '?', run['url'])
        self.assertEqual(run['ca_url'], run['url'])
        self.assertEqual(state[SHARED]['databases'], [])

    def without_shared(self, state):
        return {k: v for k, v in state.items() if k != SHARED}

    # Batches

    def test_without_a_shared_database_each_run_owns_and_removes_its_fixture(self):
        self.assert_owned_fixture(*self.run_check_db({}, './internal/platform/jobs/...'))

    def test_a_running_shared_database_is_reused_and_left_running(self):
        result, docker, tests, state = self.run_check_db(self.shared(), './internal/platform/jobs/...')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
        self.assert_own_database_on_shared_server(tests, state)
        self.assertTrue(state[SHARED]['running'])
        self.assertIn('shared test database', result.stderr)

    def test_failing_tests_on_the_shared_database_report_failure_and_keep_it(self):
        result, docker, tests, state = self.run_check_db(self.shared(), './internal/platform/jobs/...', env={'FAKE_GO_EXIT': '1'})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.removed(docker), [])
        self.assertTrue(state[SHARED]['running'])
        self.assert_own_database_on_shared_server(tests, state)

    def test_an_unready_shared_database_fails_the_batch_and_is_left_alone(self):
        result, docker, tests, state = self.run_check_db(self.shared(ready=False), './internal/platform/jobs/...')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('readiness deadline', result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker), tests), ([], [], []))
        self.assertEqual(state, self.shared(ready=False))

    def test_owned_mode_ignores_a_running_shared_database(self):
        result, docker, tests, state = self.run_check_db(self.shared(), './internal/platform/jobs/...', env={'GATEBEAM_TEST_DB': 'owned'})
        self.assert_owned_fixture(result, docker, tests, self.without_shared(state))
        self.assertEqual(state[SHARED], self.shared()[SHARED])

    def test_multinode_runs_always_own_their_fixture(self):
        result, docker, tests, state = self.run_check_db(self.shared(), '--multinode-binary', '<multinode-binary>', 'TestScenario')
        self.assert_owned_fixture(result, docker, tests, self.without_shared(state))
        self.assertEqual(state[SHARED], self.shared()[SHARED])

    def test_a_shared_database_on_another_image_pin_is_not_used(self):
        result, docker, tests, state = self.run_check_db(self.shared(image=OTHER_IMAGE), './internal/platform/jobs/...')
        self.assert_owned_fixture(result, docker, tests, self.without_shared(state))
        self.assertIn('--stop-shared', result.stderr)
        self.assertEqual(state[SHARED], self.shared(image=OTHER_IMAGE)[SHARED])

    def test_a_stopped_or_unlabelled_container_with_the_shared_name_is_not_used(self):
        for containers in (self.shared(running=False), self.shared(labels={})):
            result, docker, tests, state = self.run_check_db(containers, './internal/platform/jobs/...')
            self.assert_owned_fixture(result, docker, tests, self.without_shared(state))
            self.assertEqual(state[SHARED], containers[SHARED])

    def test_an_unanswered_shared_query_falls_back_to_an_owned_fixture_and_says_so(self):
        result, docker, tests, state = self.run_check_db(self.shared(), './internal/platform/jobs/...', env={'FAKE_DOCKER_QUERY': 'timeout'})
        self.assert_owned_fixture(result, docker, tests, self.without_shared(state))
        self.assertIn('did not say', result.stderr)

    def test_unknown_fixture_mode_is_rejected(self):
        result, docker, tests, _ = self.run_check_db({}, './internal/platform/jobs/...', env={'GATEBEAM_TEST_DB': 'shared-please'})
        self.assertEqual(result.returncode, 2)
        self.assertEqual((docker, tests), ([], []))

    def test_interrupting_a_batch_cleans_up_exactly_what_it_owns(self):
        # dash (sh on Linux CI) skips the EXIT trap when a signal kills it, so
        # the signal traps must exit for cleanup to run.
        shells = ['sh'] + (['dash'] if shutil.which('dash') else [])
        for shell in shells:
            for containers in ({}, self.shared()):
                with self.subTest(shell=shell, shared=bool(containers)), tempfile.TemporaryDirectory() as td:
                    started = Path(td) / 'started'
                    environment = self.stub_environment(td, containers, {'FAKE_GO_STARTED': str(started)})
                    process = subprocess.Popen([shell, 'scripts/check-db.sh', './internal/platform/jobs/...'], cwd=ROOT,
                                               env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                               text=True, start_new_session=True)
                    deadline = time.monotonic() + 30
                    while not started.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(started.exists(), 'the batch never reached its tests')
                    os.killpg(process.pid, signal.SIGINT)
                    _, stderr = process.communicate(timeout=30)
                    self.assertEqual(process.returncode, 130, stderr)
                    docker, _, state = self.outcome(td)
                    if containers:
                        self.assertEqual(self.removed(docker), [])
                        self.assertEqual(state[SHARED]['databases'], [])
                        self.assertEqual(len(state[SHARED]['created']), 1)
                    else:
                        [name] = self.created(docker)
                        self.assertEqual(self.removed(docker), [name])
                        self.assertEqual(state, {})

    # Shared fixture lifecycle

    def test_start_shared_creates_a_labelled_fixture_without_printing_credentials(self):
        result, docker, tests, state = self.run_check_db({}, '--start-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.created(docker), [SHARED])
        self.assertEqual(state[SHARED]['labels'], {'gatebeam.test-db': 'shared'})
        self.assertEqual(state[SHARED]['image'], IMAGE)
        [run] = [c for c in docker if c[0] == 'run']
        # Room for the pools of many concurrent batches, and no CPU cap: capped,
        # it ran ten concurrent batches 30% slower than owned fixtures.
        self.assertEqual(run[run.index('max_connections=400') - 1], '-c')
        self.assertNotIn('--cpus', run)
        self.assertEqual(tests, [])
        for secret in ('postgres://', 'test-only', 'PASSWORD'):
            self.assertNotIn(secret, result.stdout + result.stderr)

    def test_start_shared_removes_a_fixture_that_never_becomes_ready(self):
        result, docker, _, state = self.run_check_db({}, '--start-shared', env={'FAKE_DOCKER_READY': '0'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('readiness deadline', result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker)), ([SHARED], [SHARED]))
        self.assertEqual(state, {})

    def test_start_shared_leaves_a_running_fixture_alone(self):
        result, docker, _, state = self.run_check_db(self.shared(), '--start-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
        self.assertEqual(state, self.shared())

    def test_start_shared_replaces_its_own_stopped_fixture(self):
        result, docker, _, state = self.run_check_db(self.shared(running=False), '--start-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.removed(docker), self.created(docker)), ([SHARED], [SHARED]))
        self.assertTrue(state[SHARED]['running'])

    def test_start_shared_leaves_a_running_fixture_on_another_pin_to_its_users(self):
        # Another checkout with another image pin may be running batches on it.
        result, docker, _, state = self.run_check_db(self.shared(image=OTHER_IMAGE), '--start-shared')
        self.assertEqual(result.returncode, 1)
        self.assertIn('--stop-shared', result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
        self.assertEqual(state, self.shared(image=OTHER_IMAGE))

    def test_shared_fixture_commands_never_touch_a_foreign_container_with_the_same_name(self):
        foreign = self.shared(labels={})
        for mode in ('--start-shared', '--stop-shared'):
            result, docker, _, state = self.run_check_db(foreign, mode)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
            self.assertEqual(state, foreign)

    def test_shared_fixture_commands_change_nothing_when_docker_does_not_answer(self):
        for mode in ('--start-shared', '--stop-shared'):
            result, docker, _, state = self.run_check_db(self.shared(), mode, env={'FAKE_DOCKER_QUERY': 'timeout'})
            self.assertEqual(result.returncode, 1)
            self.assertIn('nothing was changed', result.stderr)
            self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
            self.assertEqual(state, self.shared())

    def test_stop_shared_removes_its_own_fixture_in_any_state(self):
        for containers in (self.shared(), self.shared(running=False), self.shared(image=OTHER_IMAGE)):
            result, docker, _, state = self.run_check_db(containers, '--stop-shared')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.removed(docker), [SHARED])
            self.assertEqual(state, {})

    def test_stop_shared_tolerates_its_absence(self):
        result, docker, _, _ = self.run_check_db({}, '--stop-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.removed(docker), [])


if __name__ == '__main__':
    unittest.main()
