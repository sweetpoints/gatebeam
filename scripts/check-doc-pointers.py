#!/usr/bin/env python3
"""Check that each doc pointer names a heading or bold lead-in of the tracked markdown file it points to.

Usage: python3 scripts/check-doc-pointers.py

It checks the pointers in each .md file that git ls-files lists and that the
working tree holds, except one under web/ or under a directory named vendor
or node_modules. Outside fenced code blocks, it checks two forms of pointer:

  `docs/a.md`, **Label**   a backticked repo path to a .md file, followed by
                           one label or a chain of them, as in
                           `docs/a.md`, **Label**, **Label2**; each label
                           must be in that file
  **Label** below          a label in the same file, on a later line
  **Label** above          a label in the same file, on an earlier line

When below or above follows a label of the first form, as in
`docs/a.md`, **Label** below, the label is looked for only in that file,
on any line.

A label is in a file when, outside its fenced code blocks, a heading line
(# to ######) has that text, or a line starts with it in bold after any
indent and list marker, as in `- **Label.**`, `**Label**:`, `- **Label:**`
or `1. **Label** text`. Labels compare after trailing punctuation (.,:;!?) is
stripped. A pointer's file must be a .md file that git ls-files lists and
that the working tree holds; it may be under web/ or a vendored directory,
though the pointers in such a file are not checked.

It prints each label it does not find as `<file>:<line>: <pointer> not found
in <target>` and exits 1; otherwise it prints nothing and exits 0. It exits 2
when git cannot list the files.
"""
import argparse
from pathlib import Path
import posixpath
import re
import sys

from git_changes import GitError, git

ROOT = Path(__file__).resolve().parents[1]
# The directories whose markdown files are not read for pointers: web/ at the
# root, and any directory named in VENDORED.
SKIPPED_ROOT = 'web'
VENDORED = frozenset({'vendor', 'node_modules'})
FENCE = re.compile(r'\s*(`{3,}|~{3,})')
HEADING = re.compile(r' {0,3}#{1,6}\s+(.+?)(?:\s+#+)?\s*$')
LEAD_IN = re.compile(r'\s*(?:[-*+]\s+|\d+[.)]\s+)?\*\*(.+?)\*\*')
CROSS_FILE = re.compile(r'`([^`\s]+\.md)`((?:, \*\*[^*]+?\*\*)+)')
SAME_FILE = re.compile(r'\*\*([^*]+?)\*\* (below|above)\b')
LABEL = re.compile(r'\*\*([^*]+?)\*\*')


def normal(label):
    """LABEL without surrounding spaces and trailing punctuation."""
    return label.strip().rstrip('.,:;!?').rstrip()


def prose_lines(text):
    """(line number, line) for each line of TEXT outside fenced code blocks, numbered from 1."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        found = FENCE.match(line)
        if fence is None and found:
            fence = found.group(1)
        elif fence is not None:
            if found and found.group(1)[0] == fence[0] and len(found.group(1)) >= len(fence):
                fence = None
        else:
            yield number, line


def labels(text):
    """{label: [line numbers]} for the headings and bold lead-ins of TEXT, labels compared as normal() leaves them."""
    found = {}
    for number, line in prose_lines(text):
        match = HEADING.match(line) or LEAD_IN.match(line)
        if match:
            found.setdefault(normal(match.group(1)), []).append(number)
    return found


def pointers(text):
    """(line number, target or None for the same file, direction or None, label) for each pointer in TEXT."""
    for number, line in prose_lines(text):
        spans = []
        for match in CROSS_FILE.finditer(line):
            spans.append(match.span())
            for label in LABEL.findall(match.group(2)):
                yield number, posixpath.normpath(match.group(1)), None, label
        for match in SAME_FILE.finditer(line):
            if not any(start <= match.start() < end for start, end in spans):
                yield number, None, match.group(2), match.group(1)


def checked(path):
    """Whether the markdown file at repo path PATH is read for pointers."""
    directories = path.split('/')[:-1]
    return directories[:1] != [SKIPPED_ROOT] and not VENDORED.intersection(directories)


def unresolved(root):
    """The report line for each pointer label not found, in the tracked markdown files under ROOT that checked() admits."""
    listed = git(root, 'ls-files', '-z', '--', '*.md').decode().split('\0')
    tracked = {path for path in listed if path}
    texts, found = {}, {}

    def text_of(path):
        if path not in texts:
            try:
                texts[path] = (Path(root) / path).read_text(errors='replace') if path in tracked else None
            except OSError:
                texts[path] = None
        return texts[path]

    def labels_of(path):
        if path not in found:
            text = text_of(path)
            found[path] = labels(text) if text is not None else {}
        return found[path]

    reports = []
    for path in sorted(tracked):
        text = text_of(path)
        if not checked(path) or text is None:
            continue
        for number, target, direction, label in pointers(text):
            lines = labels_of(target or path).get(normal(label), [])
            if direction == 'below':
                lines = [line for line in lines if line > number]
            elif direction == 'above':
                lines = [line for line in lines if line < number]
            if not lines:
                pointer = '**%s**' % label + (' ' + direction if direction else '')
                reports.append('%s:%d: %s not found in %s' % (path, number, pointer, target or path))
    return reports


def main(argv=None, root=ROOT):
    parser = argparse.ArgumentParser(prog='check-doc-pointers.py', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args(argv)
    try:
        reports = unresolved(root)
    except GitError as error:
        print('check-doc-pointers.py: %s' % error, file=sys.stderr)
        return 2
    for line in reports:
        print(line)
    return 1 if reports else 0


if __name__ == '__main__':
    sys.exit(main())
