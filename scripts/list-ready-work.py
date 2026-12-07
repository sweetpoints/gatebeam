#!/usr/bin/env python3
"""List open GitHub issues labelled ready-for-agent that have no open blocker, and agent-ready .scratch/ tickets, ready or blocked.

Usage: python3 scripts/list-ready-work.py [--github | --local]

Run it from any directory of any checkout of the repository. It reads
.scratch/ in the main checkout, the parent of
`git rev-parse --path-format=absolute --git-common-dir`, and runs gh there.
--github or --local lists that source only.

It prints one line per candidate: the GitHub issues first, then the ready
local tickets, then the blocked ones, each local group by folder and then by
file name.

  #<n> <title>
      An open GitHub issue labelled ready-for-agent, in number order. Pull
      requests are left out, and so is an issue with an open blocker: one that
      GitHub's issue dependencies count (issue_dependencies_summary.blocked_by),
      or an open issue or pull request that its body names as #<n> on a
      `Blocked by` line. An issue is also left out when gh cannot look up an
      issue that its body names that way.

  <folder>/<NN> <title> (Blocked by: <entry>, ...)
      An agent-ready ticket .scratch/<folder>/issues/<NN>-<slug>.md, as
      docs/agents/issue-tracker.md, List agent-ready tickets, defines it.
      <NN> is the file name's leading digits, or the name without .md when it
      has none. <title> is the text of the header's first `# ` line, or the
      file name when there is none. The part in parentheses lists the entries
      of the header's `Blocked by` lines, and is left out when there are none.
      The rest of each such line, split at commas outside parentheses, gives
      one entry each:
        <NN> Fixed in <commit>  a ticket of the same folder whose header has a
                                `**Fixed in:** <commit>` line
        <NN> open: <status>     a ticket of the same folder without one, with
                                the value of its header's first `**Status:**`
                                line, or `no status` when it has none
        <NN> not found          a number that no ticket of the folder has
        <text>                  any other entry, as written
      An entry names a ticket when it is a number, alone or followed by a note
      in parentheses, which the line leaves out. Numbers compare as integers,
      so 1 and 01 name the same ticket. When two tickets of a folder have the
      same number, the first by file name counts.

  blocked <folder>/<NN> <title> (Blocked by: <entry>, ...)
      An agent-ready ticket with any entry other than `<NN> Fixed in <commit>`.

A `Blocked by` line is one that starts, after any whitespace, with
`Blocked by:` or `**Blocked by:`. Its rest follows the colon and the `**`
right after it, if there is one.

Exit status: 0 when every gh request succeeded; 1 when one failed. A failed
request for the issue list leaves out every GitHub issue, and stderr gets a
line for it. A failed lookup of an issue that a body names leaves out each
issue whose body names it, and stderr gets a line for each issue it leaves
out. The local tickets are listed either way. 2 on a usage error or when the
git command that finds the main checkout fails.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from git_changes import GitError, git

PROGRAM = 'list-ready-work.py'
READY_ISSUES = 'repos/{owner}/{repo}/issues?state=open&labels=ready-for-agent&per_page=100'
READY = re.compile(r'\*\*Status:\*\* ready-for-agent\s*')
STATUS = re.compile(r'\*\*Status:\*\*(.*)')
FIXED = re.compile(r'\*\*Fixed in:\*\*(.*)')
BLOCKED_BY = re.compile(r'(?:\*\*)?Blocked by:(?:\*\*)?(.*)')
TITLE = re.compile(r'# (.*)')
NAMED = re.compile(r'(\d+)(?:\s*\(.*\))?')
LEADING_NUMBER = re.compile(r'\d+')
ISSUE_REFERENCE = re.compile(r'(?<![\w/])#(\d+)\b')


class GhError(Exception):
    pass


def main_checkout():
    """The root of the main checkout of the repository that holds the working directory."""
    return Path(git('.', 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip()).parent


def gh(root, *args):
    """The JSON that `gh ARGS`, run in ROOT, prints."""
    try:
        result = subprocess.run(['gh', *args], cwd=root, capture_output=True, text=True)
    except OSError as error:
        raise GhError('gh %s: %s' % (' '.join(args), error))
    if result.returncode != 0:
        raise GhError('gh %s failed: %s' % (' '.join(args), result.stderr.strip()))
    try:
        return json.loads(result.stdout)
    except ValueError as error:
        raise GhError('gh %s printed no JSON: %s' % (' '.join(args), error))


def body_blockers(body):
    """The issue numbers that the `Blocked by:` lines of BODY name."""
    numbers = []
    for line in body.splitlines():
        match = BLOCKED_BY.match(line.strip())
        if match:
            numbers += [int(number) for number in ISSUE_REFERENCE.findall(match.group(1))]
    return numbers


def github_lines(root):
    """(lines, errors): a line for each open ready-for-agent issue without an open blocker, and a
    message for each issue left out because a lookup of an issue that its body names failed."""
    pages = gh(root, 'api', '--paginate', '--slurp', READY_ISSUES)
    issues = sorted((item for page in pages for item in page if 'pull_request' not in item),
                    key=lambda item: item['number'])
    lookups = {}

    def state(number):
        """The state gh gives for issue or pull request NUMBER, or the GhError of its lookup."""
        if number not in lookups:
            try:
                lookups[number] = gh(root, 'api', 'repos/{owner}/{repo}/issues/%d' % number).get('state')
            except GhError as error:
                lookups[number] = error
        return lookups[number]

    lines, errors = [], []
    for item in issues:
        if (item.get('issue_dependencies_summary') or {}).get('blocked_by', 0) > 0:
            continue
        blockers = [state(number) for number in body_blockers(item.get('body') or '')]
        failed = [blocker for blocker in blockers if isinstance(blocker, GhError)]
        if failed:
            errors.append('#%d left out: %s' % (item['number'], '; '.join(map(str, failed))))
        elif 'open' not in blockers:
            lines.append('#%d %s' % (item['number'], item['title']))
    return lines, errors


class Ticket:
    """What the header of the ticket file at PATH says: title, readiness, status, Fixed in and Blocked by entries."""

    def __init__(self, path):
        match = LEADING_NUMBER.match(path.name)
        self.number = match.group() if match else path.name[:-len('.md')]
        self.status, self.fixed, self.ready, self.blocked_by = None, None, False, []
        title = None
        with open(path, encoding='utf-8', errors='replace') as text:
            for line in text:
                line = line.rstrip('\n')
                if line.startswith('## '):
                    break
                if READY.fullmatch(line):
                    self.ready = True
                match = STATUS.match(line)
                if match and self.status is None:
                    self.status = match.group(1).strip()
                match = FIXED.match(line)
                if match and self.fixed is None:
                    self.fixed = match.group(1).strip()
                match = BLOCKED_BY.match(line.strip())
                if match:
                    self.blocked_by += entries(match.group(1))
                match = TITLE.match(line)
                if match and title is None:
                    title = match.group(1).strip()
        self.title = title or path.name


def entries(text):
    """TEXT split at commas outside parentheses, each part stripped, empty parts dropped."""
    parts, depth, current = [], 0, ''
    for character in text:
        if character == ',' and depth == 0:
            parts.append(current)
            current = ''
            continue
        depth += {'(': 1, ')': -1}.get(character, 0)
        depth = max(depth, 0)
        current += character
    parts.append(current)
    return [part.strip() for part in parts if part.strip()]


def resolve(entry, tickets):
    """(the entry as printed, whether it is resolved) for a Blocked by entry of one of TICKETS, a folder's tickets."""
    match = NAMED.fullmatch(entry)
    if not match:
        return entry, False
    ticket = next((ticket for ticket in tickets if ticket.number.isdigit()
                   and int(ticket.number) == int(match.group(1))), None)
    if ticket is None:
        return '%s not found' % match.group(1), False
    if ticket.fixed is not None:
        return ('%s Fixed in %s' % (ticket.number, ticket.fixed)).rstrip(), True
    return '%s open: %s' % (ticket.number, ticket.status or 'no status'), False


def local_lines(root):
    """(ready lines, blocked lines) for the agent-ready tickets under ROOT/.scratch."""
    ready, blocked = [], []
    for directory in sorted(path for path in (root / '.scratch').glob('*/issues') if path.is_dir()):
        tickets = [Ticket(path) for path in sorted(directory.glob('*.md')) if path.is_file()]
        for ticket in tickets:
            if not ticket.ready or ticket.fixed is not None:
                continue
            resolved = [resolve(entry, tickets) for entry in ticket.blocked_by]
            line = '%s/%s %s' % (directory.parent.name, ticket.number, ticket.title)
            if resolved:
                line += ' (Blocked by: %s)' % ', '.join(text for text, _ in resolved)
            if all(done for _, done in resolved):
                ready.append(line)
            else:
                blocked.append('blocked ' + line)
    return ready, blocked


def main(argv=None):
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--github', action='store_true', help='list GitHub issues only')
    source.add_argument('--local', action='store_true', help='list .scratch/ tickets only')
    args = parser.parse_args(argv)
    try:
        root = main_checkout()
    except GitError as error:
        print('%s: %s' % (PROGRAM, error), file=sys.stderr)
        return 2
    lines, errors = [], []
    if not args.local:
        try:
            found, failed = github_lines(root)
        except GhError as error:
            found, failed = [], [str(error)]
        lines += found
        errors += failed
    if not args.github:
        ready, blocked = local_lines(root)
        lines += ready + blocked
    for line in lines:
        print(line)
    for error in errors:
        print('%s: %s' % (PROGRAM, error), file=sys.stderr)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
