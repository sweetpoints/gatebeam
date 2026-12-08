"""cleanup-merged.py removes a merged pull request's worktree and local branch only when the merge commit on the
fetched origin/main has the branch's tree, then fast-forwards main in the main checkout, and otherwise refuses at the
first failed check, naming it."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name('cleanup-merged.py')
REAL_GIT = shutil.which('git')
NUMBER = '12'
BRANCH = 'widgets/export'
VIEW = ('pr', 'view', NUMBER, '--json', 'state,headRefName,mergeCommit')

# Logs each request with its arguments and working directory, prints the answer that $FAKE_GH_ANSWERS holds
# for its arguments joined by spaces, and fails any other request.
FAKE_GH = '''#!%s
import json, os, sys
key = ' '.join(sys.argv[1:])
with open(os.environ['FAKE_GH_LOG'], 'a') as log:
    log.write(json.dumps({'args': sys.argv[1:], 'cwd': os.path.realpath(os.getcwd())}) + '\\n')
with open(os.environ['FAKE_GH_ANSWERS']) as answers:
    answer = json.load(answers).get(key)
if answer is None:
    sys.stderr.write('fake gh: no answer for: %%s\\n' %% key)
    sys.exit(1)
sys.stdout.write(json.dumps(answer))
''' % sys.executable

# Logs the arguments of each git command, joined by spaces, then runs the real git with them.
FAKE_GIT = '''#!/bin/sh
printf '%%s\\n' "$*" >> "$FAKE_GIT_LOG"
exec %s "$@"
''' % shlex.quote(REAL_GIT)


class CleanupMerged(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(os.path.realpath(temp.name))
        self.stubs = self.temp / 'bin'
        self.stubs.mkdir()
        for name, text in (('gh', FAKE_GH), ('git', FAKE_GIT)):
            (self.stubs / name).write_text(text)
            (self.stubs / name).chmod(0o755)
        self.origin = self.temp / 'origin.git'
        self.git('init', '-q', '--bare', '-b', 'main', str(self.origin), cwd=self.temp)
        self.main = self.temp / 'main'
        self.main.mkdir()
        self.git('init', '-q', '-b', 'main')
        self.git('remote', 'add', 'origin', str(self.origin))
        self.commit(self.main, 'Add the widget', {'README.md': 'Widgets.\n', '.gitignore': '.work/\n'})
        self.git('push', '-q', '-u', 'origin', 'main')
        self.worktree = self.temp / 'worktree'
        self.git('worktree', 'add', '-q', '--no-track', '-b', BRANCH, str(self.worktree), 'origin/main')
        self.commit(self.worktree, 'Export widgets', {'export.txt': 'CSV\n'})
        self.git('push', '-q', 'origin', BRANCH, cwd=self.worktree)

    def environment(self, stubs=False):
        # Keep the caller's git configuration and any enclosing hook's repository out; with STUBS, put the stub gh
        # and the logging git first on PATH.
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_CEILING_DIRECTORIES=str(self.temp),
                   GIT_AUTHOR_NAME='Example', GIT_AUTHOR_EMAIL='example@example.invalid',
                   GIT_COMMITTER_NAME='Example', GIT_COMMITTER_EMAIL='example@example.invalid')
        if stubs:
            env.update(PATH='%s:%s' % (self.stubs, os.environ['PATH']), FAKE_GH_LOG=str(self.temp / 'gh.log'),
                       FAKE_GH_ANSWERS=str(self.temp / 'answers.json'), FAKE_GIT_LOG=str(self.temp / 'git.log'))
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

    def github(self):
        """A clone of origin that the checkouts do not share, fetched, where the tests do what GitHub does."""
        clone = self.temp / 'github'
        if not clone.exists():
            self.git('clone', '-q', str(self.origin), str(clone), cwd=self.temp)
        self.git('fetch', '-q', 'origin', cwd=clone)
        return clone

    def merge_on_github(self):
        """Squash the pushed branch onto origin's main and delete the branch on origin, as GitHub does when it
        merges the pull request, and return the merge commit."""
        clone = self.github()
        merge = self.git('commit-tree', 'origin/%s^{tree}' % BRANCH, '-p', 'origin/main', '-m', 'Export widgets as CSV',
                         cwd=clone).strip()
        self.git('push', '-q', 'origin', '%s:refs/heads/main' % merge, ':refs/heads/%s' % BRANCH, cwd=clone)
        return merge

    def move_main_on(self):
        """Push a commit onto origin's main after the merge, and return it."""
        clone = self.github()
        self.git('switch', '-q', '-C', 'main', 'origin/main', cwd=clone)
        self.commit(clone, 'Add widget colours', {'colours.txt': 'Red\n'})
        self.git('push', '-q', 'origin', 'main', cwd=clone)
        return self.rev_parse('HEAD', cwd=clone)

    def answers(self, merge, state='MERGED'):
        return {VIEW: {'state': state, 'headRefName': BRANCH, 'mergeCommit': {'oid': merge} if merge else None}}

    def run_script(self, *args, answers=None, cwd=None, path=None):
        """(exit status, stdout, stderr, the gh requests as dicts of args and cwd, the git commands it ran). PATH,
        when given, replaces the search path that environment() sets."""
        (self.temp / 'answers.json').write_text(json.dumps({' '.join(key): value
                                                            for key, value in (answers or {}).items()}))
        env = self.environment(stubs=True)
        if path is not None:
            env['PATH'] = path
        found = {name: shutil.which(name, path=env['PATH']) for name in ('gh', 'git')}
        self.assertIn(found['gh'] and os.path.realpath(found['gh']), (str(self.stubs / 'gh'), None),
                      'the fake gh would not run; refusing to reach the real one')
        if path is None:
            self.assertEqual(found['git'], str(self.stubs / 'git'))
        result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd or self.main, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
        logs = []
        for name in ('gh.log', 'git.log'):
            path = self.temp / name
            logs.append(path.read_text().splitlines() if path.exists() else [])
            path.unlink(missing_ok=True)
        return (result.returncode, result.stdout, result.stderr,
                [json.loads(line) for line in logs[0]], logs[1])

    def branches(self):
        return self.git('branch', '--list', '--format=%(refname:short)').split()

    def worktrees(self):
        return [line.split(' ', 1)[1] for line in self.git('worktree', 'list', '--porcelain').splitlines()
                if line.startswith('worktree ')]

    def assert_refused(self, result, step, precondition, detail, requests=(VIEW,)):
        """Assert that RESULT is exit 1 with a refusal at STEP naming PRECONDITION, whose message holds DETAIL, after
        exactly REQUESTS, by default the pull request view alone, as its gh requests."""
        status, out, err, made, _ = result
        self.assertEqual(status, 1, (out, err))
        self.assertIn('cleanup-merged.py: refused at step %d (%s): ' % (step, precondition), err)
        self.assertIn(detail, err)
        self.assertEqual([tuple(request['args']) for request in made], list(requests))

    def assert_kept(self, main):
        """Assert that the worktree and the branch are still there and that main is still at MAIN."""
        self.assertTrue((self.worktree / 'export.txt').exists())
        self.assertIn(str(self.worktree), self.worktrees())
        self.assertIn(BRANCH, self.branches())
        self.assertEqual(self.rev_parse('main'), main)

    def test_removes_the_worktree_deletes_the_branch_and_fast_forwards_main(self):
        merge = self.merge_on_github()
        later = self.move_main_on()
        (self.worktree / '.work').mkdir()
        (self.worktree / '.work/summary.json').write_text('{}\n')
        status, out, err, requests, git_calls = self.run_script(NUMBER, answers=self.answers(merge))
        self.assertEqual(status, 0, err)
        self.assertEqual([tuple(request['args']) for request in requests], [VIEW])
        self.assertFalse(self.worktree.exists())
        self.assertEqual(self.worktrees(), [str(self.main)])
        self.assertEqual(self.branches(), ['main'])
        self.assertEqual(self.rev_parse('main'), later)
        self.assertEqual((self.main / 'colours.txt').read_text(), 'Red\n')
        self.assertEqual([call for call in git_calls if call.startswith('worktree remove')],
                         ['worktree remove %s' % self.worktree])

    def test_without_a_linked_worktree_it_deletes_the_branch_and_fast_forwards_main(self):
        merge = self.merge_on_github()
        self.git('worktree', 'remove', str(self.worktree))
        status, out, err, requests, git_calls = self.run_script(NUMBER, answers=self.answers(merge))
        self.assertEqual(status, 0, err)
        self.assertEqual(self.branches(), ['main'])
        self.assertEqual(self.rev_parse('main'), merge)
        self.assertEqual([call for call in git_calls if call.startswith('worktree remove')], [])
        self.assertIn('no linked worktree has %s' % BRANCH, out)

    def test_without_a_local_branch_it_only_fast_forwards_main(self):
        merge = self.merge_on_github()
        self.git('worktree', 'remove', str(self.worktree))
        self.git('branch', '-D', BRANCH)
        status, out, err, requests, git_calls = self.run_script(NUMBER, answers=self.answers(merge))
        self.assertEqual(status, 0, err)
        self.assertEqual(self.branches(), ['main'])
        self.assertEqual(self.rev_parse('main'), merge)
        self.assertEqual([call for call in git_calls if call.startswith(('worktree remove', 'branch -D'))], [])
        self.assertIn('no local branch %s' % BRANCH, out)

    def test_refuses_a_pull_request_that_is_not_merged(self):
        main = self.rev_parse('main')
        for state in ('OPEN', 'CLOSED'):
            with self.subTest(state=state):
                result = self.run_script(NUMBER, answers=self.answers(None, state=state))
                self.assert_refused(result, 1, 'pull request merged', '#12 is %s' % state)
                self.assert_kept(main)

    def test_refuses_a_merge_commit_that_is_not_on_origin_main(self):
        main = self.rev_parse('main')
        for merge in (self.rev_parse(BRANCH), 'f' * 40):
            with self.subTest(merge=merge):
                result = self.run_script(NUMBER, answers=self.answers(merge))
                self.assert_refused(result, 2, 'merge commit on origin/main',
                                    'the merge commit %s is not on origin/main' % merge)
                self.assert_kept(main)

    def test_refuses_a_branch_whose_tree_differs_from_the_merge_commit(self):
        merge = self.merge_on_github()
        self.commit(self.worktree, 'Sort the export', {'export.txt': 'CSV, sorted\n'})
        main = self.rev_parse('main')
        result = self.run_script(NUMBER, answers=self.answers(merge))
        self.assert_refused(result, 3, 'branch content on main',
                            'the tree of %s differs from the tree of the merge commit %s' % (BRANCH, merge))
        self.assert_kept(main)

    def test_refuses_a_branch_checked_out_in_the_main_checkout(self):
        merge = self.merge_on_github()
        self.git('worktree', 'remove', str(self.worktree))
        self.git('switch', '-q', BRANCH)
        result = self.run_script(NUMBER, answers=self.answers(merge))
        self.assert_refused(result, 4, 'branch not checked out in the main checkout',
                            '%s is checked out in the main checkout %s' % (BRANCH, self.main))
        self.assertIn(BRANCH, self.branches())

    def test_refuses_to_run_from_inside_the_worktree_it_would_remove(self):
        merge = self.merge_on_github()
        main = self.rev_parse('main')
        (self.worktree / 'docs').mkdir()
        for cwd in (self.worktree, self.worktree / 'docs'):
            with self.subTest(cwd=cwd):
                result = self.run_script(NUMBER, answers=self.answers(merge), cwd=cwd)
                self.assert_refused(result, 4, 'current directory outside the worktree',
                                    'the current directory is inside the worktree %s' % self.worktree)
                self.assert_kept(main)

    def assert_removal_stopped(self, name, text):
        """Merge the branch on GitHub, write TEXT to the worktree file NAME, run the cleanup, and assert that git
        worktree remove, run once and without --force, refused, and that the file, the worktree and the branch are
        still there."""
        merge = self.merge_on_github()
        main = self.rev_parse('main')
        (self.worktree / name).write_text(text)
        result = self.run_script(NUMBER, answers=self.answers(merge))
        self.assert_refused(result, 4, 'worktree removed', 'git worktree remove %s failed: ' % self.worktree)
        self.assertEqual([call for call in result[4] if call.startswith('worktree remove')],
                         ['worktree remove %s' % self.worktree])
        self.assertEqual((self.worktree / name).read_text(), text)
        self.assert_kept(main)

    def test_a_modified_tracked_file_stops_the_removal_which_never_forces(self):
        self.assert_removal_stopped('export.txt', 'CSV, edited\n')

    def test_an_untracked_file_that_git_does_not_ignore_stops_the_removal_which_never_forces(self):
        self.assert_removal_stopped('notes.txt', 'Draft\n')

    def test_refuses_to_fast_forward_when_the_main_checkout_is_not_on_main(self):
        merge = self.merge_on_github()
        main = self.rev_parse('main')
        self.git('switch', '-q', '-c', 'notes')
        for switch, checked_out in ((('switch', '-q', 'notes'), 'notes'), (('switch', '-q', '--detach'), 'no branch')):
            with self.subTest(checked_out=checked_out):
                self.git(*switch)
                result = self.run_script(NUMBER, answers=self.answers(merge))
                self.assert_refused(result, 6, 'main checked out in the main checkout',
                                    'the main checkout %s has %s checked out, not main' % (self.main, checked_out))
                self.assertEqual(self.rev_parse('main'), main)
                self.assertEqual(self.rev_parse('HEAD'), main)

    def test_a_main_that_cannot_fast_forward_exits_1(self):
        merge = self.merge_on_github()
        self.commit(self.main, 'Add local notes', {'notes.txt': 'Local\n'})
        local = self.rev_parse('main')
        result = self.run_script(NUMBER, answers=self.answers(merge))
        self.assert_refused(result, 6, 'main fast-forwarded', 'git pull --ff-only failed: ')
        self.assertEqual(self.rev_parse('main'), local)

    def test_refuses_at_the_first_step_that_cannot_run_gh_or_git(self):
        merge = self.merge_on_github()
        main = self.rev_parse('main')
        alone = {}
        for tool in ('gh', 'git'):
            directory = self.temp / ('only-' + tool)
            directory.mkdir()
            (directory / tool).symlink_to(self.stubs / tool)
            alone[tool] = str(directory)
        # Step 1 asks gh for the pull request; step 2 fetches origin with git.
        result = self.run_script(NUMBER, answers=self.answers(merge), path=alone['git'])
        self.assert_refused(result, 1, 'pull request merged', 'cannot run gh: ', requests=[])
        self.assert_kept(main)
        result = self.run_script(NUMBER, answers=self.answers(merge), path=alone['gh'])
        self.assert_refused(result, 2, 'merge commit on origin/main', 'cannot run git: ')
        self.assert_kept(main)


if __name__ == '__main__':
    unittest.main()
