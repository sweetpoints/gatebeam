#!/usr/bin/env python3
"""Merge a pull request by squash, with its full head SHA, once each merge check passes.

Usage: python3 scripts/merge-pr.py <n> --message FILE [--release VERSION]
           [--dry-run]

FILE is the reviewed commit message: the squash subject on its first line,
then a blank line and the body. Run it from any directory of a checkout of
the repository; it runs gh and git there, so that gh fills in {owner} and
{repo} from the checkout's remote. It runs these steps in order and stops at
the first that fails:

  1  pull request open: `gh pr view <n> --json state,headRefOid,headRefName`
     gives the state OPEN. <sha> is its headRefOid, <branch> its headRefName.
  2  local branch at head: when a local branch <branch> exists, its tip is
     <sha>.
  3  head contains origin/main: fetching main, into origin/main, and <sha>
     from origin succeeds, and origin/main is an ancestor of <sha>.
  4  required checks passed: the required_status_checks rules that
     `gh api repos/{owner}/{repo}/rules/branches/main` lists name at least
     one context, and for each context the check run with the newest
     started_at among those that
     `gh api 'repos/{owner}/{repo}/commits/<sha>/check-runs?check_name=<context>&filter=latest'`
     lists, with <context> URL-encoded, has the status completed and the
     conclusion success. A run without started_at, such as a queued one,
     counts as the newest. It does not wait for a check run that has not
     completed, and it does not read commit statuses.
  5  VERSION: the VERSION file at <sha> is the one on origin/main and
     --release is not given, or it differs and --release names it.
  6  commit message: the first line of FILE, stripped, is the subject; it is
     not empty and does not end in (#<number>). The second line, when FILE
     has one, is blank. The body is the text after the second line.
  7  outward text: `scripts/check-outward-text.py --branch <branch> --text
     FILE` exits 0. That script scans FILE only when
     `git config --get branch.<branch>.embargo` prints a value; otherwise it
     prints a `not marked` note and exits 0. Its output passes through.
  8  merge: `gh pr merge <n> --squash --match-head-commit <sha>
     --subject <subject> --body-file -`, with the body on standard input,
     exits 0. --match-head-commit makes GitHub refuse the merge when the head
     is no longer <sha>. Its output passes through.

After the merge it prints `merged #<n> as <commit>`, where <commit> is the
mergeCommit that `gh pr view <n> --json mergeCommit` gives: the commit for
the ticket's `**Fixed in:**` line. When that request fails or gives no
commit, it prints `merge-pr.py: merged #<n>, but its merge commit could not
be read: <what failed>` on stderr instead; the merge has happened, so the
exit status is still 0.

With --dry-run, step 8 prints that command instead, as a shell line whose
here-document holds the body, and merges nothing.

A step also fails when gh or git cannot start, or when a command that it
runs fails in a way the step above does not name. A failed step prints
`merge-pr.py: refused at step <N> (<name>): <what failed>` on stderr, where
<name> is the step's name above.

Exit status: 0 when every step passed; 1 when a step failed; 2 on a usage
error.
"""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from urllib.parse import quote

PROGRAM = 'merge-pr.py'
RULES = 'repos/{owner}/{repo}/rules/branches/main'
CHECK_RUNS = 'repos/{owner}/{repo}/commits/%s/check-runs?check_name=%s&filter=latest'
NUMBER_SUFFIX = re.compile(r'\(#\d+\)$')
OUTWARD_TEXT_SCRIPT = Path(__file__).resolve().with_name('check-outward-text.py')

# Each step's number and name, as the docstring lists them.
OPEN = (1, 'pull request open')
LOCAL_BRANCH = (2, 'local branch at head')
MAIN_IN_HEAD = (3, 'head contains origin/main')
CHECKS = (4, 'required checks passed')
VERSION = (5, 'VERSION')
MESSAGE = (6, 'commit message')
OUTWARD_TEXT = (7, 'outward text')
MERGE = (8, 'merge')


class Refusal(Exception):
    """A failed STEP, one of the (number, name) pairs above, and DETAIL, what failed."""

    def __init__(self, step, detail):
        super().__init__('refused at step %d (%s): %s' % (*step, detail))


def git(*args):
    """The CompletedProcess of `git ARGS`, with text output captured; when git cannot start, one with exit
    status 127 whose stderr says why."""
    try:
        return subprocess.run(['git', *args], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as error:
        return subprocess.CompletedProcess(['git', *args], 127, '', 'cannot run git: %s' % error)


def gh_json(*args):
    """The JSON that `gh ARGS` prints, or None with what failed when gh cannot start, fails or prints no JSON."""
    try:
        result = subprocess.run(['gh', *args], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as error:
        return None, 'cannot run gh: %s' % error
    if result.returncode != 0:
        return None, result.stderr.strip() or 'gh exited %d with no message' % result.returncode
    try:
        return json.loads(result.stdout), ''
    except ValueError as error:
        return None, 'gh printed no JSON: %s' % error


def require_local_branch_at(branch, sha):
    """Refuse when a local BRANCH exists and its tip is not SHA."""
    local = git('rev-parse', '--verify', '-q', 'refs/heads/%s^{commit}' % branch)
    tip = local.stdout.strip()
    if local.returncode == 0 and tip != sha:
        raise Refusal(LOCAL_BRANCH, '%s is at %s, not at the head %s' % (branch, tip, sha))
    if local.returncode not in (0, 1):
        raise Refusal(LOCAL_BRANCH, 'git rev-parse failed: %s' % local.stderr.strip())


def require_main_in(sha):
    """Fetch main and the commit SHA from origin, and refuse unless SHA contains origin/main."""
    fetched = git('fetch', '-q', '--no-tags', 'origin', '+refs/heads/main:refs/remotes/origin/main', sha)
    if fetched.returncode != 0:
        raise Refusal(MAIN_IN_HEAD, 'git fetch failed: %s' % fetched.stderr.strip())
    ancestor = git('merge-base', '--is-ancestor', 'refs/remotes/origin/main', sha)
    if ancestor.returncode == 1:
        main = git('rev-parse', 'refs/remotes/origin/main').stdout.strip()
        raise Refusal(MAIN_IN_HEAD,
                      'origin/main %s is not an ancestor of the head %s; run git rebase origin/main and '
                      'git push --force-with-lease, then wait for the required checks on the new head '
                      '(docs/agents/change-workflow.md, Merge)' % (main, sha))
    if ancestor.returncode != 0:
        raise Refusal(MAIN_IN_HEAD, 'git merge-base failed: %s' % ancestor.stderr.strip())


def required_contexts():
    """The context of each required status check that the rules of main name, in order, each once."""
    rules, error = gh_json('api', RULES)
    if rules is None:
        raise Refusal(CHECKS, error)
    contexts = []
    for rule in rules:
        if rule.get('type') == 'required_status_checks':
            for check in rule.get('parameters', {}).get('required_status_checks', []):
                if check['context'] not in contexts:
                    contexts.append(check['context'])
    return contexts


def newest(runs):
    """The run among RUNS with the newest started_at, where a run without one, not started yet, is the newest."""
    return max(runs, key=lambda run: (run.get('started_at') is None, run.get('started_at') or ''))


def require_checks_passed(sha):
    """Refuse unless the newest check run of each required check on the commit SHA completed with success."""
    contexts = required_contexts()
    if not contexts:
        raise Refusal(CHECKS, 'the rules of main require no status check')
    failed = []
    for context in contexts:
        answer, error = gh_json('api', CHECK_RUNS % (sha, quote(context, safe='')))
        if answer is None:
            raise Refusal(CHECKS, error)
        runs = answer.get('check_runs', [])
        if not runs:
            failed.append('%s on %s has no check run' % (context, sha))
            continue
        run = newest(runs)
        if run.get('status') != 'completed':
            failed.append('%s on %s is %s, not completed; this script does not wait'
                          % (context, sha, run.get('status')))
        elif run.get('conclusion') != 'success':
            failed.append('%s on %s concluded %s, not success' % (context, sha, run.get('conclusion')))
    if failed:
        raise Refusal(CHECKS, '; '.join(failed))


def version_at(revision):
    """The VERSION file at REVISION without its trailing newline."""
    shown = git('show', '%s:VERSION' % revision)
    if shown.returncode != 0:
        raise Refusal(VERSION, 'git show %s:VERSION failed: %s' % (revision, shown.stderr.strip()))
    return shown.stdout.removesuffix('\n')


def require_release_for_version(sha, release):
    """Refuse when VERSION at the commit SHA differs from origin/main unless RELEASE names it, and when RELEASE
    is given but VERSION does not change."""
    version, base = version_at(sha), version_at('refs/remotes/origin/main')
    if version == base:
        if release is not None:
            raise Refusal(VERSION, '--release %s given, but VERSION at the head is %s, as on origin/main; '
                          'merging publishes no release' % (release, version))
    elif release is None:
        raise Refusal(VERSION, 'VERSION at the head is %s and on origin/main %s; pass --release %s (AGENTS.md, Merging)'
                      % (version, base, version))
    elif release != version:
        raise Refusal(VERSION, '--release %s does not name VERSION %s at the head' % (release, version))


def squash_message(path):
    """(subject, body) of the message file at PATH: its first line, stripped, and the lines after the second."""
    try:
        with open(path, encoding='utf-8') as message:
            lines = message.read().split('\n')
    except (OSError, UnicodeDecodeError) as error:
        raise Refusal(MESSAGE, 'cannot read %s: %s' % (path, error))
    subject = lines[0].strip()
    if not subject:
        raise Refusal(MESSAGE, 'the subject, its first line, is empty')
    suffix = NUMBER_SUFFIX.search(subject)
    if suffix:
        raise Refusal(MESSAGE, 'the subject ends in %s' % suffix.group())
    if len(lines) > 1 and lines[1].strip():
        raise Refusal(MESSAGE, 'the second line is not blank; a blank line separates the subject from the body')
    return subject, '\n'.join(lines[2:])


def require_outward_text(branch, message):
    """Refuse unless scripts/check-outward-text.py passes the MESSAGE file on BRANCH; it scans the file only
    when BRANCH carries an embargo mark."""
    scan = ['scripts/check-outward-text.py', '--branch', branch, '--text', message]
    status = subprocess.run([sys.executable, str(OUTWARD_TEXT_SCRIPT), *scan[1:]],
                            stdin=subprocess.DEVNULL).returncode
    if status != 0:
        raise Refusal(OUTWARD_TEXT, '%s exited %d' % (' '.join(scan), status))


def merge(args):
    """Run the steps for the parsed ARGS; a Refusal names the step that failed."""
    number = str(args.number)
    view, error = gh_json('pr', 'view', number, '--json', 'state,headRefOid,headRefName')
    if view is None:
        raise Refusal(OPEN, error)
    if view.get('state') != 'OPEN':
        raise Refusal(OPEN, '#%s is %s' % (number, view.get('state')))
    sha, branch = view['headRefOid'], view['headRefName']
    require_local_branch_at(branch, sha)
    require_main_in(sha)
    require_checks_passed(sha)
    require_release_for_version(sha, args.release)
    subject, body = squash_message(args.message)
    require_outward_text(branch, args.message)
    command = ['gh', 'pr', 'merge', number, '--squash', '--match-head-commit', sha,
               '--subject', subject, '--body-file', '-']
    if args.dry_run:
        print(here_document(command, body), end='')
        return
    try:
        status = subprocess.run(command, input=body, text=True).returncode
    except OSError as error:
        raise Refusal(MERGE, 'cannot run gh: %s' % error)
    if status != 0:
        raise Refusal(MERGE, 'gh pr merge exited %d' % status)
    report_merge_commit(number)


def report_merge_commit(number):
    """Print the merge commit of the merged pull request NUMBER, or a note on stderr when gh cannot give it."""
    view, error = gh_json('pr', 'view', number, '--json', 'mergeCommit')
    commit = view.get('mergeCommit') if isinstance(view, dict) else None
    oid = commit.get('oid') if isinstance(commit, dict) else None
    if oid:
        print('merged #%s as %s' % (number, oid))
        return
    print('%s: merged #%s, but its merge commit could not be read: %s'
          % (PROGRAM, number, error or 'gh pr view gave no mergeCommit'), file=sys.stderr)


def here_document(command, body):
    """COMMAND as a shell line whose here-document feeds BODY to its standard input. The here-document ends
    in a marker line that no line of BODY matches, after a newline that it adds when BODY is not empty and
    does not end in one."""
    marker = 'BODY'
    while marker in body.split('\n'):
        marker += '_'
    if body and not body.endswith('\n'):
        body += '\n'
    return "%s <<'%s'\n%s%s\n" % (shlex.join(command), marker, body, marker)


def main(argv=None):
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('number', type=int, help='the pull request number')
    parser.add_argument('--message', required=True, metavar='FILE', help='the reviewed commit message')
    parser.add_argument('--release', metavar='VERSION', help='the VERSION at the head, when the merge changes it')
    parser.add_argument('--dry-run', action='store_true', help='run every check, then print the merge command')
    args = parser.parse_args(argv)
    try:
        merge(args)
    except Refusal as refusal:
        print('%s: %s' % (PROGRAM, refusal), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
