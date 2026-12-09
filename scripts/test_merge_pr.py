"""merge-pr.py merges a pull request with its full head SHA only when each of its checks passes, and otherwise
refuses at the first failed check, naming it, without merging."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name('merge-pr.py')
NUMBER = '12'
BRANCH = 'widgets/export'
SLUG = 'example-slug'
SUBJECT = 'Export widgets as CSV'
BODY = 'Widgets need a CSV export.\n\nThe export lists every widget.\n'
VIEW = ('pr', 'view', NUMBER, '--json', 'state,headRefOid,headRefName')
MERGED_VIEW = ('pr', 'view', NUMBER, '--json', 'mergeCommit')
MERGE_COMMIT = 'ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12'
RULES = ('api', 'repos/{owner}/{repo}/rules/branches/main')
# The required contexts that the rules answer names by default, each with its URL-encoded form.
CONTEXTS = {'Full acceptance / amd64': 'Full%20acceptance%20%2F%20amd64',
            'Full acceptance / arm64': 'Full%20acceptance%20%2F%20arm64'}

# Logs each request with its arguments, working directory and standard input, prints the answer that
# $FAKE_GH_ANSWERS holds for its arguments joined by spaces, as is when it is a string and as JSON
# otherwise, and fails any other request.
FAKE_GH = '''#!%s
import json, os, sys
key = ' '.join(sys.argv[1:])
stdin = sys.stdin.read()
with open(os.environ['FAKE_GH_LOG'], 'a') as log:
    log.write(json.dumps({'args': sys.argv[1:], 'cwd': os.path.realpath(os.getcwd()), 'stdin': stdin}) + '\\n')
with open(os.environ['FAKE_GH_ANSWERS']) as answers:
    answer = json.load(answers).get(key)
if answer is None:
    sys.stderr.write('fake gh: no answer for: %%s\\n' %% key)
    sys.exit(1)
sys.stdout.write(answer if isinstance(answer, str) else json.dumps(answer))
''' % sys.executable


def check_runs(head, context):
    """The check-runs request of CONTEXT on commit HEAD."""
    return ('api', 'repos/{owner}/{repo}/commits/%s/check-runs?check_name=%s&filter=latest'
            % (head, CONTEXTS[context]))


def check_run(status='completed', conclusion='success', started_at='2026-12-07T10:00:00Z'):
    """A check run in the form that the check-runs request lists it."""
    return {'name': 'a check', 'status': status, 'conclusion': conclusion, 'started_at': started_at}


def required_checks(*contexts):
    """A rules answer with a pull request rule and a required_status_checks rule that lists CONTEXTS."""
    return [{'type': 'pull_request', 'parameters': {'required_approving_review_count': 0}},
            {'type': 'required_status_checks',
             'parameters': {'strict_required_status_checks_policy': True,
                            'required_status_checks': [{'context': context, 'integration_id': 15368}
                                                       for context in contexts]}}]


class MergePr(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(os.path.realpath(temp.name))
        self.stubs = self.temp / 'bin'
        self.stubs.mkdir()
        (self.stubs / 'gh').write_text(FAKE_GH)
        (self.stubs / 'gh').chmod(0o755)
        self.log = self.temp / 'gh.log'
        self.origin = self.temp / 'origin.git'
        self.git('init', '-q', '--bare', '-b', 'main', str(self.origin), cwd=self.temp)
        self.main = self.temp / 'main'
        self.main.mkdir()
        self.git('init', '-q', '-b', 'main')
        self.git('remote', 'add', 'origin', str(self.origin))
        self.commit(self.main, 'Add the widget', {'VERSION': '1.2.0\n', 'README.md': 'Widgets.\n'})
        self.git('push', '-q', '-u', 'origin', 'main')
        self.worktree = self.temp / 'worktree'
        self.git('worktree', 'add', '-q', '--no-track', '-b', BRANCH, str(self.worktree), 'origin/main')
        self.commit(self.worktree, 'Export widgets', {'export.txt': 'CSV\n'})
        self.git('push', '-q', 'origin', BRANCH, cwd=self.worktree)
        self.head = self.rev_parse('HEAD', cwd=self.worktree)

    def environment(self):
        # Keep out the caller's git configuration, any enclosing hook's repository and OUTWARD_ALLOW, which
        # drops scan hits; put the stub gh first on PATH.
        env = {key: value for key, value in os.environ.items()
               if not key.startswith('GIT_') and key != 'OUTWARD_ALLOW'}
        env.update(PATH='%s:%s' % (self.stubs, os.environ['PATH']), GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM='1', GIT_CEILING_DIRECTORIES=str(self.temp),
                   GIT_AUTHOR_NAME='Example', GIT_AUTHOR_EMAIL='example@example.invalid',
                   GIT_COMMITTER_NAME='Example', GIT_COMMITTER_EMAIL='example@example.invalid',
                   FAKE_GH_LOG=str(self.log), FAKE_GH_ANSWERS=str(self.temp / 'answers.json'))
        return env

    def git(self, *args, cwd=None):
        result = subprocess.run(['git', *args], cwd=cwd or self.main, env=self.environment(),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def rev_parse(self, revision, cwd=None):
        return self.git('rev-parse', revision, cwd=cwd).strip()

    def commit(self, root, message, files):
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git('add', '-A', cwd=root)
        self.git('commit', '-q', '-m', message, cwd=root)

    def push_elsewhere(self, branch, start, message, files):
        """Commit FILES on BRANCH from START in a clone of origin that the checkouts do not share, push it,
        and return the commit, which the checkouts then have only once they fetch it."""
        clone = self.temp / 'elsewhere'
        if not clone.exists():
            self.git('clone', '-q', str(self.origin), str(clone), cwd=self.temp)
        self.git('fetch', '-q', 'origin', cwd=clone)
        self.git('switch', '-q', '-C', branch, start, cwd=clone)
        self.commit(clone, message, files)
        self.git('push', '-q', 'origin', 'HEAD:refs/heads/%s' % branch, cwd=clone)
        return self.rev_parse('HEAD', cwd=clone)

    def bump_version(self, version):
        """Commit the VERSION file with the text VERSION on the branch, push it, and make it the head."""
        self.commit(self.worktree, 'Release %s' % version, {'VERSION': version + '\n'})
        self.git('push', '-q', 'origin', BRANCH, cwd=self.worktree)
        self.head = self.rev_parse('HEAD', cwd=self.worktree)

    def mark(self, terms=None):
        """Mark the branch with the embargo slug and, unless TERMS is None, write TERMS as its outward-terms.txt."""
        self.git('config', 'branch.%s.embargo' % BRANCH, SLUG)
        with open(self.main / '.git/info/exclude', 'a') as exclude:
            exclude.write('.scratch/\n')
        if terms is not None:
            path = self.main / '.scratch' / SLUG / 'outward-terms.txt'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(terms)

    def message(self, text=None):
        """The path of a message file outside the checkouts that holds TEXT, by default the subject, a blank
        line and the body."""
        path = self.temp / 'message.txt'
        path.write_text('%s\n\n%s' % (SUBJECT, BODY) if text is None else text)
        return str(path)

    def answers(self, state='OPEN', head=None, rules=None, runs=None):
        """gh answers for the requests of a merge of HEAD, by default the pushed head, whose required checks
        passed. STATE is the pull request's state, RULES replaces the rules answer, and RUNS maps a context
        to the check runs that its request answers."""
        head = head or self.head
        runs = runs or {}
        answers = {VIEW: {'state': state, 'headRefOid': head, 'headRefName': BRANCH},
                   RULES: required_checks(*CONTEXTS) if rules is None else rules}
        for context in CONTEXTS:
            found = runs.get(context, [check_run()])
            answers[check_runs(head, context)] = {'total_count': len(found), 'check_runs': found}
        answers[self.merge_request(head)] = 'Merged pull request #%s\n' % NUMBER
        answers[MERGED_VIEW] = {'mergeCommit': {'oid': MERGE_COMMIT}}
        return answers

    def check_requests(self):
        """The requests of steps 1 to 4 on the head: the pull request, the rules and each check-runs query."""
        return [VIEW, RULES, *(check_runs(self.head, context) for context in CONTEXTS)]

    def merge_request(self, head=None):
        return ('pr', 'merge', NUMBER, '--squash', '--match-head-commit', head or self.head,
                '--subject', SUBJECT, '--body-file', '-')

    def run_script(self, *args, answers=None, cwd=None, path=None):
        """(exit status, stdout, stderr, the gh requests as dicts of args, cwd and stdin). PATH, when given,
        replaces the search path that environment() sets."""
        (self.temp / 'answers.json').write_text(json.dumps({' '.join(key): value
                                                            for key, value in (answers or {}).items()}))
        env = self.environment()
        if path is not None:
            env['PATH'] = path
        found = shutil.which('gh', path=env['PATH'])
        self.assertIn(found and os.path.realpath(found), (str(self.stubs / 'gh'), None),
                      'the fake gh would not run; refusing to reach the real one')
        result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd or self.worktree, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
        requests = []
        if self.log.exists():
            requests = [json.loads(line) for line in self.log.read_text().splitlines()]
            self.log.unlink()
        return result.returncode, result.stdout, result.stderr, requests

    def assert_merged(self, result, head=None):
        """Assert that RESULT is exit 0, that it merges HEAD, by default the head, then reads the merge commit,
        and that it prints that commit."""
        status, out, err, requests = result
        self.assertEqual(status, 0, err)
        self.assertEqual([tuple(request['args']) for request in requests[-2:]], [self.merge_request(head), MERGED_VIEW])
        self.assertIn('merged #%s as %s' % (NUMBER, MERGE_COMMIT), out)

    def assert_refused(self, result, step, precondition, requests):
        """Assert that RESULT is exit 1 with a refusal at STEP naming PRECONDITION, after exactly REQUESTS."""
        status, out, err, made = result
        self.assertEqual(status, 1, (out, err))
        self.assertIn('merge-pr.py: refused at step %d (%s): ' % (step, precondition), err)
        self.assertEqual([tuple(request['args']) for request in made], list(requests))

    def test_merges_with_the_full_head_sha_when_every_check_passes(self):
        status, out, err, requests = self.run_script(NUMBER, '--message', self.message(), answers=self.answers())
        self.assertEqual(status, 0, err)
        self.assertRegex(self.head, r'^[0-9a-f]{40}$')
        self.assertEqual([tuple(request['args']) for request in requests],
                         [*self.check_requests(), self.merge_request(), MERGED_VIEW])
        self.assertEqual(requests[-2]['stdin'], BODY)
        self.assertEqual({request['cwd'] for request in requests}, {str(self.worktree)})
        self.assertIn('Merged pull request #12', out)
        self.assertTrue(out.endswith('merged #12 as %s\n' % MERGE_COMMIT), out)

    def test_a_merge_whose_commit_cannot_be_read_still_exits_0_with_a_note(self):
        gh_fails = 'fake gh: no answer for: pr view 12 --json mergeCommit'
        for case, merged_view, detail in (('gh fails', None, gh_fails),
                                          ('no merge commit', {'mergeCommit': None}, 'gh pr view gave no mergeCommit')):
            with self.subTest(case):
                answers = self.answers()
                if merged_view is None:
                    del answers[MERGED_VIEW]
                else:
                    answers[MERGED_VIEW] = merged_view
                status, out, err, requests = self.run_script(NUMBER, '--message', self.message(), answers=answers)
                self.assertEqual(status, 0, err)
                self.assertEqual([tuple(request['args']) for request in requests[-2:]],
                                 [self.merge_request(), MERGED_VIEW])
                self.assertNotIn('merged #12 as', out)
                self.assertIn('merge-pr.py: merged #12, but its merge commit could not be read: %s\n' % detail, err)

    def test_dry_run_runs_every_check_and_prints_the_merge_command_without_merging(self):
        status, out, err, requests = self.run_script(NUMBER, '--message', self.message(), '--dry-run',
                                                     answers=self.answers())
        self.assertEqual(status, 0, err)
        self.assertEqual(out, "gh pr merge 12 --squash --match-head-commit %s --subject 'Export widgets as CSV' "
                              "--body-file - <<'BODY'\n%sBODY\n" % (self.head, BODY))
        self.assertEqual([tuple(request['args']) for request in requests], self.check_requests())
        # A body with a line that reads BODY and no final newline still ends its here-document.
        message = self.message('%s\n\nBODY\nends here' % SUBJECT)
        status, out, err, requests = self.run_script(NUMBER, '--message', message, '--dry-run', answers=self.answers())
        self.assertEqual(status, 0, err)
        self.assertTrue(out.endswith("--body-file - <<'BODY_'\nBODY\nends here\nBODY_\n"), out)
        self.assertEqual([tuple(request['args']) for request in requests], self.check_requests())
        self.mark('widgetlock\n')
        message = self.message('%s\n\nBound widgetlock retries.\n' % SUBJECT)
        result = self.run_script(NUMBER, '--message', message, '--dry-run', answers=self.answers())
        self.assert_refused(result, 7, 'outward text', self.check_requests())
        self.assertNotIn('gh pr merge', result[1])

    def test_refuses_a_pull_request_that_is_not_open(self):
        for state in ('CLOSED', 'MERGED'):
            with self.subTest(state=state):
                result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers(state=state))
                self.assert_refused(result, 1, 'pull request open', [VIEW])
                self.assertIn('#12 is %s' % state, result[2])

    def test_refuses_when_the_local_branch_is_not_at_the_head(self):
        self.commit(self.worktree, 'Sort the export', {'export.txt': 'CSV, sorted\n'})
        result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers())
        self.assert_refused(result, 2, 'local branch at head', [VIEW])
        self.assertIn('%s is at %s, not at the head %s' % (BRANCH, self.rev_parse('HEAD', cwd=self.worktree),
                                                           self.head), result[2])

    def test_without_a_local_branch_it_fetches_the_head_and_merges(self):
        head = self.push_elsewhere('widgets/import', 'origin/main', 'Import widgets', {'import.txt': 'CSV\n'})
        self.assertNotIn(head, self.git('rev-list', '--all'))
        answers = self.answers(head=head)
        answers[VIEW]['headRefName'] = 'widgets/import'
        self.assert_merged(self.run_script(NUMBER, '--message', self.message(), answers=answers), head)

    def test_refuses_when_the_head_does_not_contain_the_fetched_origin_main(self):
        stale = self.rev_parse('origin/main')
        moved = self.push_elsewhere('main', 'origin/main', 'Add widget colours', {'colours.txt': 'Red\n'})
        self.assertNotEqual(stale, moved)
        result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers())
        self.assert_refused(result, 3, 'head contains origin/main', [VIEW])
        self.assertIn('origin/main %s is not an ancestor of the head %s' % (moved, self.head), result[2])
        self.assertIn('git rebase origin/main', result[2])
        self.assertEqual(self.rev_parse('origin/main'), moved)

    def test_refuses_when_main_requires_no_status_check(self):
        no_checks = required_checks()
        for rules in ([no_checks[0]], no_checks):
            with self.subTest(rules=rules):
                result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers(rules=rules))
                self.assert_refused(result, 4, 'required checks passed', [VIEW, RULES])
                self.assertIn('the rules of main require no status check', result[2])

    def test_refuses_a_required_check_that_is_missing_pending_or_failed(self):
        arm64 = 'Full acceptance / arm64'
        for runs, detail in (
                ([], 'has no check run'),
                ([check_run(status='queued', conclusion=None, started_at=None)], 'is queued, not completed'),
                ([check_run(status='in_progress', conclusion=None)], 'is in_progress, not completed'),
                ([check_run(conclusion='failure')], 'concluded failure, not success'),
                ([check_run(conclusion='cancelled')], 'concluded cancelled, not success')):
            with self.subTest(detail=detail):
                result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers(runs={arm64: runs}))
                self.assert_refused(result, 4, 'required checks passed', self.check_requests())
                self.assertIn('%s on %s %s' % (arm64, self.head, detail), result[2])
                self.assertNotIn('Full acceptance / amd64', result[2])

    def test_the_newest_run_of_a_required_check_decides(self):
        amd64 = 'Full acceptance / amd64'
        older, newer = '2026-12-07T09:00:00Z', '2026-12-07T11:00:00Z'
        # A queued run has no started_at yet, and counts as newer than any run that has one.
        for refused in ([check_run(started_at=older), check_run(conclusion='failure', started_at=newer)],
                        [check_run(started_at=older), check_run(status='queued', conclusion=None, started_at=None)]):
            with self.subTest(runs=refused):
                result = self.run_script(NUMBER, '--message', self.message(),
                                         answers=self.answers(runs={amd64: refused}))
                self.assert_refused(result, 4, 'required checks passed', self.check_requests())
        passed = [check_run(started_at=newer), check_run(conclusion='failure', started_at=older)]
        self.assert_merged(self.run_script(NUMBER, '--message', self.message(),
                                           answers=self.answers(runs={amd64: passed})))

    def test_a_changed_version_merges_only_with_release_naming_it(self):
        self.bump_version('1.3.0')
        for release, detail in (((), 'VERSION at the head is 1.3.0 and on origin/main 1.2.0; pass --release 1.3.0'),
                                (('--release', '1.2.1'), '--release 1.2.1 does not name VERSION 1.3.0 at the head')):
            with self.subTest(release=release):
                result = self.run_script(NUMBER, '--message', self.message(), *release, answers=self.answers())
                self.assert_refused(result, 5, 'VERSION', self.check_requests())
                self.assertIn(detail, result[2])
        self.assert_merged(self.run_script(NUMBER, '--message', self.message(), '--release', '1.3.0',
                                           answers=self.answers()))

    def test_release_is_refused_when_version_is_unchanged(self):
        result = self.run_script(NUMBER, '--message', self.message(), '--release', '1.2.0', answers=self.answers())
        self.assert_refused(result, 5, 'VERSION', self.check_requests())
        self.assertIn('--release 1.2.0 given, but VERSION at the head is 1.2.0, as on origin/main; merging '
                      'publishes no release', result[2])

    def test_refuses_a_message_that_is_not_a_squash_subject_and_body(self):
        for text, detail in (('', 'the subject, its first line, is empty'),
                             ('  \n\n%s' % BODY, 'the subject, its first line, is empty'),
                             ('%s (#12)\n\n%s' % (SUBJECT, BODY), 'the subject ends in (#12)'),
                             ('%s (#7) \n\n%s' % (SUBJECT, BODY), 'the subject ends in (#7)'),
                             ('%s\n%s' % (SUBJECT, BODY), 'the second line is not blank')):
            with self.subTest(text=text):
                result = self.run_script(NUMBER, '--message', self.message(text), answers=self.answers())
                self.assert_refused(result, 6, 'commit message', self.check_requests())
                self.assertIn(detail, result[2])

    def test_a_subject_only_message_merges_with_an_empty_body(self):
        for text in (SUBJECT, SUBJECT + '\n'):
            with self.subTest(text=text):
                result = self.run_script(NUMBER, '--message', self.message(text), answers=self.answers())
                self.assert_merged(result)
                self.assertEqual(result[3][-1]['stdin'], '')

    def test_on_a_marked_branch_it_refuses_a_message_that_the_outward_text_scan_blocks(self):
        self.mark('widgetlock\n')
        message = self.message('%s\n\nBound widgetlock retries.\n' % SUBJECT)
        result = self.run_script(NUMBER, '--message', message, answers=self.answers())
        self.assert_refused(result, 7, 'outward text', self.check_requests())
        self.assertIn('%s:3: layer2 widgetlock: Bound widgetlock retries.' % message, result[1])
        self.assertIn('scripts/check-outward-text.py --branch %s --text %s exited 1' % (BRANCH, message), result[2])

    def test_on_a_marked_branch_without_outward_terms_it_refuses(self):
        self.mark()
        message = self.message()
        result = self.run_script(NUMBER, '--message', message, answers=self.answers())
        self.assert_refused(result, 7, 'outward text', self.check_requests())
        self.assertIn('scripts/check-outward-text.py --branch %s --text %s exited 2' % (BRANCH, message), result[2])

    def test_on_a_marked_branch_it_merges_a_message_that_the_outward_text_scan_passes(self):
        # The scan lets a word of a private identifier through with a warning, which shows that it read the message
        # with the terms of the branch's mark.
        self.mark('newHolderTag\n')
        message = self.message('%s\n\nThe export names each holder.\n' % SUBJECT)
        result = self.run_script(NUMBER, '--message', message, answers=self.answers())
        self.assert_merged(result)
        self.assertIn('warning: %s:3: layer3 word "holder" from newHolderTag: ' % message, result[1])

    def test_on_an_unmarked_branch_it_merges_and_shows_the_not_marked_note(self):
        result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers())
        self.assert_merged(result)
        self.assertIn('check-outward-text: branch %s is not marked (branch.%s.embargo); nothing scanned'
                      % (BRANCH, BRANCH), result[2])

    def test_refuses_at_the_first_step_that_cannot_run_gh_or_git(self):
        alone = {}
        for tool, source in (('gh', self.stubs / 'gh'), ('git', shutil.which('git'))):
            directory = self.temp / ('only-' + tool)
            directory.mkdir()
            (directory / tool).symlink_to(source)
            alone[tool] = str(directory)
        # Step 1 asks gh for the pull request; step 2 asks git for the local branch.
        result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers(), path=alone['git'])
        self.assert_refused(result, 1, 'pull request open', [])
        self.assertIn('cannot run gh: ', result[2])
        result = self.run_script(NUMBER, '--message', self.message(), answers=self.answers(), path=alone['gh'])
        self.assert_refused(result, 2, 'local branch at head', [VIEW])
        self.assertIn('cannot run git: ', result[2])

    def test_a_merge_that_gh_refuses_exits_1(self):
        answers = self.answers()
        del answers[self.merge_request()]
        result = self.run_script(NUMBER, '--message', self.message(), answers=answers)
        self.assert_refused(result, 8, 'merge', [*self.check_requests(), self.merge_request()])
        self.assertIn('gh pr merge exited 1', result[2])


if __name__ == '__main__':
    unittest.main()
