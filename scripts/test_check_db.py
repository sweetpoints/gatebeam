"""check-db.sh reuses a running shared fixture only where sharing is safe, and never touches containers it does not own."""
import contextlib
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

# Stateful stand-in for the docker CLI. Like Docker, it refuses an inspect, exec
# or port call on a container it does not hold, a second container with the
# same name, and an exec on a stopped container; like PostgreSQL, it refuses a
# CREATE DATABASE of an existing database and a DROP DATABASE of the open one.
# It answers the in-use query of --stop-shared without checking its SQL.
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
    if not c['running']:
        print('Error response from daemon: container %s is not running' % args[1], file=sys.stderr)
        sys.exit(1)
    if 'pg_isready' in args and not c.get('ready', True):
        sys.exit(2)
    if any('pg_stat_activity' in a for a in args):
        # The in-use query of --stop-shared. Its rows: one per batch-named
        # database with the client connections to it ('connections', default
        # 0), then the client connections other than the query's own: those to
        # batch databases plus 'clients' (default 0). It prints them as psql
        # does: unaligned only under -A, without header and row count only
        # under -t. FAKE_DOCKER_PSQL=fail|timeout makes it exit as psql does
        # on a failed statement or as bounded-command.py does at its deadline;
        # =empty makes it print nothing, and =aligned ignore -A and -t.
        mode = os.environ.get('FAKE_DOCKER_PSQL')
        if mode == 'fail':
            print('ERROR:  canceling statement due to statement timeout', file=sys.stderr)
            sys.exit(1)
        if mode == 'timeout':
            print('bounded command exceeded deadline', file=sys.stderr)
            sys.exit(124)
        if mode == 'empty':
            sys.exit(0)
        options = set()
        for a in args[args.index('psql') + 1:]:
            if re.fullmatch(r'-[A-Za-z]+', a):
                options.update(a[1:])
        if mode == 'aligned':
            options -= {'A', 't'}
        connections = c.get('connections', {})
        batches = [d for d in c.get('databases', []) if re.fullmatch(BATCH_DATABASE_PATTERN, d)]
        rows = [('database', d, str(connections.get(d, 0))) for d in batches]
        rows.append(('clients', '', str(c.get('clients', 0) + sum(connections.get(d, 0) for d in batches))))
        header = [] if 't' in options else [('?column?', 'datname', 'count')]
        if 'A' in options:
            lines = ['|'.join(r) for r in header + rows]
        else:
            widths = [max(len(r[i]) for r in header + rows) for i in range(3)]
            lines = [' %s | %s | %s' % (r[0].ljust(widths[0]), r[1].ljust(widths[1]), r[2].rjust(widths[2])) for r in header + rows]
            if header:
                lines.insert(1, '-' + '-+-'.join('-' * w for w in widths) + '-')
        if header:
            lines.append('(%d row%s)' % (len(rows), '' if len(rows) == 1 else 's'))
        print('\n'.join(lines))
        sys.exit(0)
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
'''.replace('BATCH_DATABASE_PATTERN', repr(BATCH_DATABASE.pattern))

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

    def run_in(self, td, environment, *args):
        """Runs check-db.sh with the stubs in td. Returns its result with the docker
        calls, test runs and container state recorded so far."""
        result = subprocess.run(['sh', 'scripts/check-db.sh', *args], cwd=ROOT, env=environment, capture_output=True, text=True)
        return (result, *self.outcome(td))

    def run_check_db(self, containers, *args, env=None):
        with tempfile.TemporaryDirectory() as td:
            environment = self.stub_environment(td, containers, env)
            argv = [str(Path(td) / 'multinode-binary') if a == '<multinode-binary>' else a for a in args]
            return self.run_in(td, environment, *argv)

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

    @contextlib.contextmanager
    def batch_at_its_tests(self, td, containers, shell='sh'):
        """Returns a context manager. On entry, it starts a check-db.sh batch with the
        stubs in td, waits up to 30 seconds for the batch to reach its tests (the fake
        go has started), failing the test if it has not, and yields the batch's
        environment. On exit, it sends SIGINT to the batch's process group if the
        batch still runs, waits for it to exit and, unless the block raised, asserts
        that it exited 130."""
        started = Path(td) / 'started'
        environment = self.stub_environment(td, containers, {'FAKE_GO_STARTED': str(started)})
        batch = subprocess.Popen([shell, 'scripts/check-db.sh', './internal/platform/jobs/...'], cwd=ROOT,
                                 env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 30
            while not started.exists() and batch.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(started.exists(), 'the batch never reached its tests')
            yield environment
        finally:
            if batch.poll() is None:
                os.killpg(batch.pid, signal.SIGINT)
            _, stderr = batch.communicate(timeout=30)
        self.assertEqual(batch.returncode, 130, stderr)

    def batch_database(self, age):
        """Returns a name as check-db.sh gives a batch database created `age` seconds ago."""
        return 'gatebeam_%d_4242_0123abcd' % (int(time.time()) - age)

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
        self.assertIn('--stop-shared --force', result.stderr)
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
                    with self.batch_at_its_tests(td, containers, shell):
                        pass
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
        self.assertIn('--stop-shared --force', result.stderr)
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
        self.assertIn('--stop-shared --force', result.stderr)
        self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
        self.assertEqual(state, self.shared(image=OTHER_IMAGE))

    def test_shared_fixture_commands_never_touch_a_foreign_container_with_the_same_name(self):
        foreign = self.shared(labels={})
        for mode in (['--start-shared'], ['--stop-shared'], ['--stop-shared', '--force']):
            result, docker, _, state = self.run_check_db(foreign, *mode)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
            self.assertEqual(state, foreign)

    def test_shared_fixture_commands_change_nothing_when_docker_does_not_answer(self):
        for mode in (['--start-shared'], ['--stop-shared'], ['--stop-shared', '--force']):
            result, docker, _, state = self.run_check_db(self.shared(), *mode, env={'FAKE_DOCKER_QUERY': 'timeout'})
            self.assertEqual(result.returncode, 1)
            self.assertIn('nothing was changed', result.stderr)
            self.assertEqual((self.created(docker), self.removed(docker)), ([], []))
            self.assertEqual(state, self.shared())

    def test_stop_shared_removes_its_own_idle_fixture_running_stopped_or_on_another_pin(self):
        for containers in (self.shared(), self.shared(running=False), self.shared(image=OTHER_IMAGE)):
            result, docker, _, state = self.run_check_db(containers, '--stop-shared')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.removed(docker), [SHARED])
            self.assertEqual(state, {})

    def test_stop_shared_tolerates_its_absence(self):
        result, docker, _, _ = self.run_check_db({}, '--stop-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.removed(docker), [])

    def test_stop_shared_refuses_while_the_server_holds_a_batch_database(self):
        database = self.batch_database(2 * 3600 + 5 * 60 + 30)
        for image in (IMAGE, OTHER_IMAGE):
            for connections in (0, 3):
                with self.subTest(image=image, connections=connections):
                    containers = self.shared(image=image)
                    containers[SHARED].update(databases=[database], connections={database: connections})
                    result, docker, _, state = self.run_check_db(containers, '--stop-shared')
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(self.removed(docker), [])
                    self.assertEqual(state, containers)
                    self.assertIn('Batch database %s: created 2h05m ago, client connections: %d\n' % (database, connections),
                                  result.stderr)
                    self.assertIn('--stop-shared --force', result.stderr)

    def test_stop_shared_refuses_while_another_client_is_connected_and_removes_an_idle_server(self):
        for image in (IMAGE, OTHER_IMAGE):
            with self.subTest(image=image):
                containers = self.shared(image=image)
                containers[SHARED].update(clients=2)
                result, docker, _, state = self.run_check_db(containers, '--stop-shared')
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.removed(docker), [])
                self.assertEqual(state, containers)
                self.assertIn("Client connections other than this check's: 2\n", result.stderr)
                self.assertIn('--stop-shared --force', result.stderr)
                containers[SHARED].update(clients=0)
                result, docker, _, state = self.run_check_db(containers, '--stop-shared')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.removed(docker), [SHARED])
                self.assertEqual(state, {})

    def test_stop_shared_changes_nothing_when_it_cannot_tell_whether_the_server_is_in_use(self):
        for image in (IMAGE, OTHER_IMAGE):
            for psql in ('fail', 'timeout', 'empty', 'aligned'):
                with self.subTest(image=image, psql=psql):
                    containers = self.shared(image=image)
                    result, docker, _, state = self.run_check_db(containers, '--stop-shared', env={'FAKE_DOCKER_PSQL': psql})
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn('Could not tell whether a batch uses', result.stderr)
                    self.assertIn('--stop-shared --force', result.stderr)
                    self.assertEqual(self.removed(docker), [])
                    self.assertEqual(state, containers)

    def test_stop_shared_refuses_and_lists_batch_databases_with_a_zero_padded_future_or_overlong_epoch(self):
        padded = 'gatebeam_0%d_4242_0123abcd' % (int(time.time()) - (2 * 3600 + 5 * 60 + 30))
        future, overlong = 'gatebeam_9999999999_1_0123abcd', 'gatebeam_%s_1_0123abcd' % ('9' * 20)
        containers = self.shared()
        containers[SHARED].update(databases=[padded, future, overlong])
        result, docker, _, state = self.run_check_db(containers, '--stop-shared')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.removed(docker), [])
        self.assertEqual(state, containers)
        self.assertIn('Batch database %s: created 2h05m ago, client connections: 0\n' % padded, result.stderr)
        for database in (future, overlong):
            self.assertIn('Batch database %s: its name gives no past creation time, client connections: 0\n' % database,
                          result.stderr)
        self.assertIn('--stop-shared --force', result.stderr)

    def test_stop_shared_force_removes_a_server_in_use_without_querying_it(self):
        database = self.batch_database(60)
        for image in (IMAGE, OTHER_IMAGE):
            for usage in ({'databases': [database], 'connections': {database: 1}}, {'clients': 1}):
                with self.subTest(image=image, usage=usage):
                    containers = self.shared(image=image)
                    containers[SHARED].update(usage)
                    result, docker, _, state = self.run_check_db(containers, '--stop-shared', '--force')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual([c for c in docker if c[0] == 'exec'], [])
                    self.assertEqual(self.removed(docker), [SHARED])
                    self.assertEqual(state, {})

    def test_stop_shared_removes_a_stopped_server_without_querying_it(self):
        database = self.batch_database(60)
        containers = self.shared(running=False)
        containers[SHARED].update(databases=[database], connections={database: 1}, clients=1)
        result, docker, _, state = self.run_check_db(containers, '--stop-shared')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c for c in docker if c[0] == 'exec'], [])
        self.assertEqual(self.removed(docker), [SHARED])
        self.assertEqual(state, {})

    def test_stop_shared_refuses_while_a_batch_runs_its_tests_and_removes_the_server_once_the_batch_dropped_its_database(self):
        with tempfile.TemporaryDirectory() as td:
            with self.batch_at_its_tests(td, self.shared()) as environment:
                _, _, state = self.outcome(td)
                [database] = state[SHARED]['databases']
                result, docker, _, state = self.run_in(td, environment, '--stop-shared')
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('Batch database %s: created 0h00m ago, client connections: 0\n' % database, result.stderr)
                self.assertEqual(self.removed(docker), [])
                self.assertEqual((state[SHARED]['running'], state[SHARED]['databases']), (True, [database]))
            _, _, state = self.outcome(td)
            self.assertEqual(state[SHARED]['databases'], [])
            result, docker, _, state = self.run_in(td, environment, '--stop-shared')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.removed(docker), [SHARED])
            self.assertEqual(state, {})

    def test_the_usage_offers_force_to_stop_shared_and_not_to_start_shared(self):
        header = (ROOT / 'scripts/check-db.sh').read_text().split('\nset -eu\n')[0]
        self.assertIn('\n#   scripts/check-db.sh --start-shared\n#   scripts/check-db.sh --stop-shared [--force]\n', header)


if __name__ == '__main__':
    unittest.main()
