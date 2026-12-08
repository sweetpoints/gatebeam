#!/usr/bin/env python3
"""Remove the worktree and the local branch of a merged pull request, then fast-forward main.

Usage: python3 scripts/cleanup-merged.py <n>

Run it after pull request <n> has merged; step 1 refuses otherwise. Run it
from the main checkout, or from any directory of the repository outside the
worktree it removes. It runs gh and git there, except in step 6, which runs
git in the main checkout: the parent of
`git rev-parse --path-format=absolute --git-common-dir`. It runs these steps
in order and stops at the first that fails:

  1  pull request merged: `gh pr view <n> --json state,headRefName,mergeCommit`
     gives the state MERGED. <branch> is its headRefName, <merge> the oid of
     its mergeCommit.
  2  merge commit on origin/main: `git fetch origin` succeeds, and <merge> is
     an ancestor of origin/main.
  3  branch content on main: the tree of the local branch <branch> is the
     tree of <merge>. The squash commit of a head that contains main has the
     head's tree, so a local branch at the merged head passes, however far
     main has moved on since the merge.
  4  the linked worktree that has <branch> checked out is removed:
     - branch not checked out in the main checkout: the first worktree that
       `git worktree list --porcelain` lists does not have <branch> checked
       out;
     - current directory outside the worktree: when a linked worktree has
       <branch> checked out, the working directory is not inside it;
     - worktree removed: then `git worktree remove <path>` succeeds. It runs
       without --force, so, for example, a modified tracked file or an
       untracked file that git does not ignore stops it.
     When no linked worktree has <branch> checked out, it removes nothing.
  5  branch deleted: `git branch -D <branch>` succeeds.
  6  main checked out in the main checkout: the main checkout has the branch
     main checked out; then main fast-forwarded: `git pull --ff-only` there
     succeeds.

When there is no local branch <branch>, it skips steps 3 to 5.

It prints a line when it removes the worktree or skips the removal, when it
deletes the branch or skips steps 3 to 5, and with the commit it
fast-forwards main to. A step also fails when gh or git cannot start, or
when a command that it runs fails in a way the step above does not name. A
failed step prints `cleanup-merged.py: refused at step <N> (<name>): <what
failed>` on stderr, where <name> is a name above.

Exit status: 0 when every step passed; 1 when a step failed; 2 on a usage
error.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

PROGRAM = 'cleanup-merged.py'

# Each step's number and the name of each check in it, as the docstring lists them.
MERGED = (1, 'pull request merged')
ON_MAIN = (2, 'merge commit on origin/main')
CONTENT = (3, 'branch content on main')
NOT_IN_MAIN_CHECKOUT = (4, 'branch not checked out in the main checkout')
OUTSIDE_WORKTREE = (4, 'current directory outside the worktree')
WORKTREE_REMOVED = (4, 'worktree removed')
BRANCH_DELETED = (5, 'branch deleted')
MAIN_CHECKED_OUT = (6, 'main checked out in the main checkout')
MAIN_FAST_FORWARDED = (6, 'main fast-forwarded')


class Refusal(Exception):
    """A failed STEP, one of the (number, name) pairs above, and DETAIL, what failed."""

    def __init__(self, step, detail):
        super().__init__('refused at step %d (%s): %s' % (*step, detail))


def git(*args, cwd=None):
    """The CompletedProcess of `git ARGS` run in CWD, by default the working directory, with text output captured;
    when git cannot start, one with exit status 127 whose stderr says why."""
    try:
        return subprocess.run(['git', *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as error:
        return subprocess.CompletedProcess(['git', *args], 127, '', 'cannot run git: %s' % error)


def gh_json(*args):
    """The JSON that `gh ARGS` prints, or None with what failed when gh cannot start, fails or prints no JSON."""
    try:
        result = subprocess.run(['gh', *args], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as error:
        return None, 'cannot run gh: %s' % error
    if result.returncode != 0:
        return None, result.stderr.strip()
    try:
        return json.loads(result.stdout), ''
    except ValueError as error:
        return None, 'gh printed no JSON: %s' % error


def worktrees():
    """(path, checked-out branch ref or None) for each worktree that `git worktree list --porcelain` lists,
    the main checkout first."""
    listed = git('worktree', 'list', '--porcelain')
    if listed.returncode != 0:
        raise Refusal(NOT_IN_MAIN_CHECKOUT, 'git worktree list failed: %s' % listed.stderr.strip())
    entries = []
    for block in listed.stdout.split('\n\n'):
        fields = dict(line.partition(' ')[::2] for line in block.splitlines() if line)
        if 'worktree' in fields:
            entries.append((fields['worktree'], fields.get('branch')))
    return entries


def merged_pull_request(number):
    """(branch, merge commit) of pull request NUMBER; refuse unless GitHub has merged it."""
    view, error = gh_json('pr', 'view', number, '--json', 'state,headRefName,mergeCommit')
    if view is None:
        raise Refusal(MERGED, error)
    if view.get('state') != 'MERGED':
        raise Refusal(MERGED, '#%s is %s' % (number, view.get('state')))
    return view['headRefName'], view['mergeCommit']['oid']


def require_on_main(merge):
    """Fetch origin, and refuse unless the MERGE commit is an ancestor of origin/main."""
    fetched = git('fetch', '-q', 'origin')
    if fetched.returncode != 0:
        raise Refusal(ON_MAIN, 'git fetch origin failed: %s' % fetched.stderr.strip())
    ancestor = git('merge-base', '--is-ancestor', merge, 'refs/remotes/origin/main')
    if ancestor.returncode != 0:
        detail = 'the merge commit %s is not on origin/main' % merge
        raise Refusal(ON_MAIN, detail + ('; ' + ancestor.stderr.strip() if ancestor.stderr.strip() else ''))


def require_same_tree(branch, merge):
    """Refuse unless the tree of BRANCH is the tree of the MERGE commit."""
    trees = [git('rev-parse', '--verify', '-q', '%s^{tree}' % revision).stdout.strip()
             for revision in ('refs/heads/%s' % branch, merge)]
    if trees[0] != trees[1]:
        raise Refusal(CONTENT, 'the tree of %s differs from the tree of the merge commit %s' % (branch, merge))


def remove_worktree(branch):
    """Remove the linked worktree that has BRANCH checked out, when there is one."""
    ref = 'refs/heads/%s' % branch
    listed = worktrees()
    main_checkout, main_branch = listed[0]
    if main_branch == ref:
        raise Refusal(NOT_IN_MAIN_CHECKOUT, '%s is checked out in the main checkout %s' % (branch, main_checkout))
    path = next((path for path, checked_out in listed[1:] if checked_out == ref), None)
    if path is None:
        print('no linked worktree has %s; nothing to remove' % branch)
        return
    if Path(os.path.realpath(os.getcwd())).is_relative_to(os.path.realpath(path)):
        raise Refusal(OUTSIDE_WORKTREE,
                      'the current directory is inside the worktree %s; run this from the main checkout' % path)
    removed = git('worktree', 'remove', path)
    if removed.returncode != 0:
        raise Refusal(WORKTREE_REMOVED, 'git worktree remove %s failed: %s' % (path, removed.stderr.strip()))
    print('removed worktree %s' % path)


def delete_branch(branch):
    """Delete BRANCH with git branch -D, which deletes it whether or not git counts it as merged."""
    deleted = git('branch', '-D', branch)
    if deleted.returncode != 0:
        raise Refusal(BRANCH_DELETED, 'git branch -D %s failed: %s' % (branch, deleted.stderr.strip()))
    print(deleted.stdout.strip())


def fast_forward_main():
    """In the main checkout, refuse unless main is checked out, then fast-forward it with git pull --ff-only."""
    common = git('rev-parse', '--path-format=absolute', '--git-common-dir')
    if common.returncode != 0:
        raise Refusal(MAIN_CHECKED_OUT, 'git rev-parse failed: %s' % common.stderr.strip())
    main_checkout = Path(common.stdout.strip()).parent
    checked_out = git('symbolic-ref', '--short', '-q', 'HEAD', cwd=main_checkout).stdout.strip()
    if checked_out != 'main':
        raise Refusal(MAIN_CHECKED_OUT, 'the main checkout %s has %s checked out, not main'
                      % (main_checkout, checked_out or 'no branch'))
    pulled = git('pull', '-q', '--ff-only', cwd=main_checkout)
    if pulled.returncode != 0:
        raise Refusal(MAIN_FAST_FORWARDED, 'git pull --ff-only failed: %s' % pulled.stderr.strip())
    print('fast-forwarded main in %s to %s'
          % (main_checkout, git('rev-parse', 'HEAD', cwd=main_checkout).stdout.strip()))


def cleanup(number):
    """Run the steps for pull request NUMBER; a Refusal names the step that failed."""
    branch, merge = merged_pull_request(number)
    require_on_main(merge)
    if git('rev-parse', '--verify', '-q', 'refs/heads/%s' % branch).returncode == 0:
        require_same_tree(branch, merge)
        remove_worktree(branch)
        delete_branch(branch)
    else:
        print('no local branch %s; nothing to remove or delete' % branch)
    fast_forward_main()


def main(argv=None):
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('number', type=int, help='the pull request number')
    args = parser.parse_args(argv)
    try:
        cleanup(str(args.number))
    except Refusal as refusal:
        print('%s: %s' % (PROGRAM, refusal), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
