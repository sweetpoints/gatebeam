#!/usr/bin/env python3
"""Scan the public text of a branch marked as closing an embargoed flaw.

Usage: python3 scripts/check-outward-text.py [--branch NAME] [--base REF]
           [--range A..B] [--staged] [--message FILE] [--text FILE ...]
           [--force] [--quiet]

The scan runs only on a branch marked with
`git config branch.<branch>.embargo <feature-slug>`. The branch defaults to the
current one, or during a rebase to the branch being rebased. On any other
branch it scans nothing and exits 0; when --range, --staged, --message or
--text asked for a scan, it says so on stderr unless --quiet is given. --force
scans an unmarked branch with the public patterns of layer 1 alone.

What it reads (combine freely; with none of them, --range <base>..HEAD, where
--base defaults to origin/main):
  --range A..B    the message of each commit in A..B; for each non-merge
                  commit, the lines and the paths it adds, compared with its
                  first parent, so text a later commit removes is still read;
                  and the lines and paths `git diff A...B` adds that no such
                  commit adds, such as a merge's conflict resolution
  --staged        the lines and the paths the index adds
  --message FILE  a commit message file: every line above a scissors line
                  (core.commentChar, default #), comment lines included,
                  since `git commit -m` and -F keep them
  --text FILE     any other text, such as a pull request title and body
The branch name is always read. A path counts when a diff adds, copies or
renames it.

The slug and the layer 2 terms read every line and path whole, an added line
of code with its identifiers and test names included. The other layer 1
patterns read added lines of .md, .txt, .rst and .adoc files and of files
without an extension whole; key-value files (YAML, TOML, INI, systemd units,
env files) contribute their values; any other file contributes only its
comments and string literals, read with the whole file as context, so
identifiers such as `rows.Scan` stay quiet.

Layers:
  layer1  a .scratch/ path, a finding ID, a ticket reference, a scan name, a
          CWE id, or the branch's slug
  layer2  the terms in .scratch/<slug>/outward-terms.txt next to the git common
          directory: one per line, blank and # lines skipped; `re:` marks a
          Python regex, case-sensitive unless its flags say otherwise, as a
          leading `(?i)` does; any other line is a literal matched in any case
  layer3  warning only, against a base tree: A when --range is given, except
          for what --staged reads; otherwise --base, or HEAD when --base does
          not resolve
          - for --range and --staged, a string literal of six or more
            characters from a file under .scratch/<slug>/repro/ that the
            added text contains and the base tree does not
          - a word of a private identifier in a line or path that the scan
            reads, when `git grep -i -w` finds the word nowhere in the base
            tree's files for that text. Each identifier among the plain
            layer 2 terms that splits into two or more parts at underscores,
            digits and changes of case gives its parts of five or more
            letters, in lower case: `newHolderWidgetTag` gives `holder` and
            `widget`. A text contains a word when a run of its letters, or a
            part of that run split where the case changes, is the word in
            any case, so `HolderCount` contains `holder`. The files for a
            line or path that a diff adds are those under the
            internal/modules/<m>/ that holds its file, at any depth,
            otherwise those directly in the file's own directory. The files
            for a commit message, --message, --text and the branch name are
            those of every file that the scanned diffs add lines or paths
            to; when the scan reads no diff, of every file that the index
            changes or that HEAD changes since its merge base with --base;
            and the whole tree when there is no such file. Layer 3 reads the
            branch name only with --range or --text. The warning names the
            word and the first term that gives it.

Each hit prints once as `<source>:<line>: <layer> <pattern>: <excerpt>`. The
source is `commit <sha12>` for a commit message, `<sha12>:<path>` for what one
commit of --range adds, `<path>` for the rest of a diff, `branch` for the
branch name, and the file for --message and --text; a path hit is on line 0.
Warnings carry a `warning: ` prefix. OUTWARD_ALLOW=<regex> drops any hit whose
whole matched text the regex matches.

Exit status: 1 while a layer 1 or layer 2 hit remains; 2 on a usage error or
when a marked branch has no .scratch/<slug>/outward-terms.txt (it may hold only
comments); otherwise 0.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PUBLIC_PATTERNS = tuple(re.compile(pattern) for pattern in (
    r'\.scratch/',
    # Not after - or [, where F and a digit are a hex character class such as [a-fA-F0-9].
    r'(?<![-\[])\bF\d{1,3}\b',
    r'(?i)\btickets?[\s_-]*#?\d+',
    r'(?i)\bsecurity[- ]scan\b',
    r'\bscan-\d{4}-\d{2}-\d{2}\b',
    r'\bCWE-\d+\b',
))
SLUG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
# The comment characters git picks from when core.commentChar is auto.
AUTO_COMMENT = '#;@!$%^&|:'
HUNK = re.compile(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@')
OBJECT_HEADER = re.compile(rb'[0-9a-f]{40,64} (\w+) (\d+)')
MIN_LITERAL = 6
MAX_REPRO_BYTES = 4 << 20
MIN_WORD = 5
IDENTIFIER = re.compile(r'[A-Za-z0-9_]+')
LETTERS = re.compile(r'[A-Za-z]+')
# The parts of a run of letters, split where the case changes: Holder|Count, HTTP|Server.
CASE_PART = re.compile(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+')
GLOB_SPECIAL = re.compile(r'[*?\[\\]')
WHOLE_TREE = ':(top)'

PROSE_SUFFIXES = frozenset({'.md', '.txt', '.rst', '.adoc'})
VALUE_SUFFIXES = frozenset({'.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.env', '.properties',
                            '.service', '.timer', '.socket', '.example'})
# A leading list marker and key, which a key-value line does not publish as text.
VALUE_KEY = re.compile(r'\s*(?:-\s+)?(?:[\w.\-/"\']+\s*(?:=|:(?=\s|$)))?')
# Languages where # is an operator, selector or directive, not a comment.
NO_HASH_COMMENTS = frozenset({'.go', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.vue',
                              '.svelte', '.html', '.htm', '.css', '.scss', '.less', '.json', '.sql', '.c',
                              '.h', '.cc', '.cpp', '.hpp', '.rs', '.java', '.kt', '.swift', '.cs'})
# Languages where // is an operator or part of a path, not a comment.
NO_SLASH_COMMENTS = frozenset({'.py', '.sh', '.bash', '.zsh', '.rb', '.pl'})
DIFF_OPTIONS = ('--no-color', '--no-ext-diff', '--no-textconv', '--no-relative', '-U0',
                '--src-prefix=a/', '--dst-prefix=b/')
NAME_OPTIONS = ('--no-relative', '-z', '--name-only', '--diff-filter=ACR')
COMMIT_DIFF = ('diff-tree', '-r', '--root', '--no-commit-id')


class UsageError(Exception):
    pass


def git(*args, stdin=None):
    return subprocess.run(['git', *args], input=stdin, capture_output=True)


def git_value(*args):
    """Stripped stdout of a git query, or None when it fails or prints nothing."""
    result = git(*args)
    value = result.stdout.decode('utf-8', 'replace').strip()
    return value if result.returncode == 0 and value else None


def git_output(*args):
    result = git(*args)
    if result.returncode:
        detail = result.stderr.decode('utf-8', 'replace').strip()
        raise UsageError('git %s failed: %s' % (args[0], detail))
    return result.stdout


def resolves(revision, kind):
    return git('rev-parse', '--verify', '-q', '%s^{%s}' % (revision, kind)).returncode == 0


def read_file(path):
    try:
        return Path(path).read_bytes().decode('utf-8', 'replace')
    except OSError as error:
        raise UsageError('cannot read %s: %s' % (path, error.strerror))


def current_branch():
    """The checked-out branch, or during a rebase the branch being rebased."""
    branch = git_value('symbolic-ref', '--short', '-q', 'HEAD')
    if branch:
        return branch
    for state in ('rebase-merge', 'rebase-apply'):
        path = git_value('rev-parse', '--git-path', state + '/head-name')
        try:
            name = Path(path).read_text(encoding='utf-8', errors='replace').strip() if path else ''
        except OSError:
            continue
        if name.startswith('refs/heads/'):
            return name[len('refs/heads/'):]
    return None


# Prose extraction

def file_kind(path):
    suffix = Path(path).suffix.lower()
    if not suffix or suffix in PROSE_SUFFIXES:
        return 'prose'
    return 'value' if suffix in VALUE_SUFFIXES else 'code'


def closing(line, start, delimiter, escapes):
    at = start
    while True:
        end = line.find(delimiter, at)
        if end < 0 or not escapes:
            return end
        before = line[start:end]
        if (len(before) - len(before.rstrip('\\'))) % 2 == 0:
            return end
        at = end + 1


def lex(lines, suffix):
    """Yield each line's comments and string literals as (kind, text) pairs.

    Block comments, backtick strings and triple-quoted strings stay open
    across lines; a quoted string left open ends with its line.
    """
    hashes, slashes = suffix not in NO_HASH_COMMENTS, suffix not in NO_SLASH_COMMENTS
    dashes, raw_backticks = suffix == '.sql', suffix == '.go'
    state = None
    for line in lines:
        segments, i = [], 0
        while True:
            if state:
                kind, delimiter = state
                escapes = kind == 'string' and not (delimiter == '`' and raw_backticks)
                end = closing(line, i, delimiter, escapes)
                if end < 0:
                    segments.append((kind, line[i:]))
                    if delimiter in ('"', "'"):
                        state = None
                    break
                segments.append((kind, line[i:end]))
                i, state = end + len(delimiter), None
                continue
            if i >= len(line):
                break
            if slashes and line.startswith('//', i):
                segments.append(('comment', line[i + 2:]))
                break
            if (dashes and line.startswith('--', i)) or (
                    hashes and line[i] == '#' and (i == 0 or line[i - 1] in ' \t')):
                segments.append(('comment', line[i + (2 if line[i] == '-' else 1):]))
                break
            for opener, opened in (('/*', ('comment', '*/')), ('<!--', ('comment', '-->')),
                                   ('"""', ('string', '"""')), ("'''", ('string', "'''"))):
                if (slashes or opener != '/*') and line.startswith(opener, i):
                    state, i = opened, i + len(opener)
                    break
            else:
                if line[i] in '"\'`':
                    state = ('string', line[i])
                i += 1
        yield [(kind, text) for kind, text in segments if text.strip()]


def prose(path, added, content):
    """(line number, line, [text the public patterns read]) for each added
    line of path, given the file's post-image content when available."""
    kind = file_kind(path)
    if kind == 'prose':
        return [(number, text, [text]) for number, text in added]
    if kind == 'value':
        return [(number, text, [text[VALUE_KEY.match(text).end():]]) for number, text in added]
    suffix = Path(path).suffix.lower()
    if content is not None:
        lines = [line.removesuffix('\r') for line in content.split('\n')]
        if all(number <= len(lines) and lines[number - 1] == text.removesuffix('\r') for number, text in added):
            segments = list(lex(lines, suffix))
            return [(number, text, [part for _, part in segments[number - 1]]) for number, text in added]
    # Without the post-image, read each run of consecutive added lines alone.
    result, run = [], []
    for item in added + [(None, None)]:
        if run and (item[0] is None or item[0] != run[-1][0] + 1):
            segments = lex([text for _, text in run], suffix)
            result += [(number, text, [part for _, part in line]) for (number, text), line in zip(run, segments)]
            run = []
        if item[0] is not None:
            run.append(item)
    return result


# Sources
#
# A Record is a line or path the scan reads: its source, line number and whole
# line, the text the public patterns read, and the path of the file a diff
# adds it to, or None.

Record = collections.namedtuple('Record', 'source number line texts path')


def unquote(field):
    """Decode a C-style quoted path as git prints it."""
    escapes = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
    body, out, i = field[1:-1], bytearray(), 0
    while i < len(body):
        if body[i] == '\\' and i + 1 < len(body):
            if body[i + 1] in '01234567':
                out.append(int(body[i + 1:i + 4], 8) & 0xff)
                i += 4
            else:
                out.append(escapes.get(body[i + 1], ord(body[i + 1]) & 0xff))
                i += 2
        else:
            out += body[i].encode()
            i += 1
    return out.decode('utf-8', 'replace')


def added_lines(diff):
    """{path: [(line number, text)]} for the lines a unified diff adds."""
    files, path, number, in_hunk = {}, None, 0, False
    for raw in diff.split(b'\n'):
        line = raw.decode('utf-8', 'replace')
        if line.startswith('diff '):
            path, in_hunk = None, False
        elif not in_hunk and line.startswith('+++ '):
            name = line[4:].rstrip('\t')
            name = unquote(name) if name.startswith('"') else name
            path = name[2:] if name.startswith('b/') else None
        elif line.startswith('@@'):
            match = HUNK.match(line)
            number, in_hunk = (int(match.group(1)), True) if match else (0, False)
        elif in_hunk and path is not None:
            if line.startswith('+'):
                files.setdefault(path, []).append((number, line[1:]))
                number += 1
            elif line.startswith(' '):
                number += 1
    return files


def names(*args):
    """The paths a `git diff ... --name-only -z` style command prints."""
    return [name for name in git_output(*args).decode('utf-8', 'replace').split('\0') if name]


def read_blobs(revision, paths):
    """{path: text} of each path's blob at revision (':0' is the index)."""
    paths = [path for path in paths if '\n' not in path]
    request = ''.join('%s:%s\n' % (revision, path) for path in paths).encode()
    result = git('cat-file', '--batch', stdin=request)
    blobs, out, at = {}, result.stdout, 0
    if result.returncode:
        return blobs
    for path in paths:
        end = out.find(b'\n', at)
        if end < 0:
            break
        header, at = OBJECT_HEADER.fullmatch(out[at:end]), end + 1
        if header:
            size = int(header.group(2))
            if header.group(1) == b'blob':
                blobs[path] = out[at:at + size].decode('utf-8', 'replace')
            at += size + 1
    return blobs


def file_records(files, revision, prefix=''):
    blobs = read_blobs(revision, [path for path in files if file_kind(path) == 'code'])
    return [Record(prefix + path, number, line, texts, path) for path, added in files.items()
            for number, line, texts in prose(path, added, blobs.get(path))]


def path_records(paths, prefix=''):
    return [Record(prefix + path, 0, path, [path], path) for path in paths]


def range_records(start, end):
    """What each non-merge commit of start..end adds, then what the net diff
    adds beyond that."""
    commits = git_output('rev-list', '--no-merges', '--reverse', '%s..%s' % (start, end), '--').decode().split()
    records, seen_lines, seen_paths = [], set(), set()
    for commit in commits:
        prefix = commit[:12] + ':'
        files = added_lines(git_output(*COMMIT_DIFF, '-p', *DIFF_OPTIONS, commit, '--'))
        paths = names(*COMMIT_DIFF, *NAME_OPTIONS, commit, '--')
        seen_lines.update((path, text) for path, added in files.items() for _, text in added)
        seen_paths.update(paths)
        records += path_records(paths, prefix) + file_records(files, commit, prefix)
    net = '%s...%s' % (start, end)
    files = {}
    for path, added in added_lines(git_output('diff', *DIFF_OPTIONS, net, '--')).items():
        rest = [(number, text) for number, text in added if (path, text) not in seen_lines]
        if rest:
            files[path] = rest
    paths = [path for path in names('diff', *NAME_OPTIONS, net, '--') if path not in seen_paths]
    return records + path_records(paths) + file_records(files, end)


def commit_records(start, end):
    log = git_output('log', '-z', '--no-show-signature', '--no-color', '--format=%H%n%B', '%s..%s' % (start, end), '--')
    records = []
    for entry in log.decode('utf-8', 'replace').split('\0'):
        commit, _, body = entry.strip('\n').partition('\n')
        if commit:
            records += [Record('commit ' + commit[:12], number, line, [line], None)
                        for number, line in enumerate(body.split('\n'), 1)]
    return records


def scissors():
    """The scissors line of a commit message under core.commentChar."""
    comment = (git_value('config', '--get', 'core.commentString')
               or git_value('config', '--get', 'core.commentChar') or '#')
    choices = AUTO_COMMENT if comment == 'auto' else [comment]
    return re.compile(r'(?:%s) -+ >8 -+\s*' % '|'.join(re.escape(choice) for choice in choices))


def message_records(path):
    cut, records = scissors(), []
    for number, line in enumerate(read_file(path).split('\n'), 1):
        if cut.fullmatch(line):
            break
        records.append(Record(path, number, line, [line], None))
    return records


def text_records(path):
    return [Record(path, number, line, [line], None) for number, line in enumerate(read_file(path).split('\n'), 1)]


def split_range(revisions):
    start, separator, end = revisions.partition('..')
    if not separator or not start or not end or end.startswith('.') or '-' in (start[0], end[0]):
        raise UsageError('--range takes A..B, got %r' % revisions)
    for revision in (start, end):
        if not resolves(revision, 'commit'):
            raise UsageError('unknown revision %r in --range' % revision)
    return start, end


# Layers
#
# A rule is (layer, label, pattern, whole): whole rules read the whole line,
# the others only the text the public patterns read.

def load_terms(path):
    """The layer 2 rules of a terms file, and its plain (non-regex) terms."""
    text = read_file(path)
    terms, plain = [], []
    for number, raw in enumerate(text.split('\n'), 1):
        term = raw.strip()
        if not term or term.startswith('#'):
            continue
        regex = term.startswith('re:')
        try:
            pattern = re.compile(term[3:]) if regex else re.compile(re.escape(term), re.IGNORECASE)
        except re.error as error:
            raise UsageError('%s:%d: invalid regex: %s' % (path, number, error))
        terms.append(('layer2', term, pattern, True))
        if not regex:
            plain.append(term)
    return terms, plain


def private_directory(branch, slug):
    if not SLUG.fullmatch(slug):
        raise UsageError('branch.%s.embargo must name a feature slug, got %r' % (branch, slug))
    common = git_value('rev-parse', '--path-format=absolute', '--git-common-dir')
    if not common:
        raise UsageError('the embargo slug needs a git repository')
    private = Path(common).parent / '.scratch' / slug
    terms = private / 'outward-terms.txt'
    if not terms.is_file():
        missing = terms if private.is_dir() else private
        raise UsageError('branch %s is marked with embargo slug %r, but %s does not exist; write %s (it may '
                         'hold only comments), or correct branch.%s.embargo' % (branch, slug, missing, terms, branch))
    return private


def repro_literals(directory):
    literals = set()
    if not directory.is_dir():
        return literals
    for path in sorted(directory.rglob('*')):
        try:
            if not path.is_file() or path.stat().st_size > MAX_REPRO_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b'\0' in data[:8192]:
            continue
        for segments in lex(data.decode('utf-8', 'replace').split('\n'), path.suffix.lower()):
            literals.update(text for kind, text in segments if kind == 'string' and len(text) >= MIN_LITERAL)
    return literals


def excerpt(text, start, end, room=50):
    left, right = max(0, start - room), min(len(text), end + room)
    return ('...' if left else '') + text[left:right].strip().replace('\t', ' ') + ('...' if right < len(text) else '')


def hits(records, rules, allow):
    found = {}
    for record in records:
        for layer, label, pattern, whole in rules:
            for text in ([record.line] if whole else record.texts):
                for match in pattern.finditer(text):
                    if match.end() > match.start() and not (allow and allow.fullmatch(match.group(0))):
                        found['%s:%d: %s %s: %s' % (record.source, record.number, layer, label,
                                                    excerpt(text, match.start(), match.end()))] = None
    return list(found)


def copied_literals(literals, records, base, allow):
    """Warnings for repro literals in the added text that base does not have."""
    public, found = {}, {}
    for record in records:
        texts = record.texts
        for literal in sorted({literal for text in texts for literal in literals if literal in text}):
            if allow and allow.fullmatch(literal):
                continue
            if literal not in public:
                public[literal] = base is not None and git(
                    'grep', '-F', '-q', '-e', literal, base, '--', ':(top)').returncode == 0
            if not public[literal]:
                text = next(text for text in texts if literal in text)
                start = text.index(literal)
                found['warning: %s:%d: layer3 %s: %s' % (record.source, record.number, json.dumps(literal),
                                                         excerpt(text, start, start + len(literal)))] = None
    return list(found)


def term_words(terms):
    """{word: the first term that gives it} for the parts of five or more
    letters of each identifier in terms that splits into two or more parts."""
    words = {}
    for term in terms:
        for identifier in IDENTIFIER.findall(term):
            parts = CASE_PART.findall(identifier)
            if len(parts) > 1:
                for part in parts:
                    if len(part) >= MIN_WORD:
                        words.setdefault(part.lower(), term)
    return words


def line_words(text):
    """A match for each run of letters in text and, when the case changes
    inside the run, for each of its parts."""
    for run in LETTERS.finditer(text):
        yield run
        parts = list(CASE_PART.finditer(text, run.start(), run.end()))
        if len(parts) > 1:
            yield from parts


def module_pathspec(path):
    """The base files that a word on path is compared with: those under the
    internal/modules/<m>/ directory, at any depth, that holds path, otherwise
    those directly in path's own directory."""
    parts = path.split('/')[:-1]
    for i in range(len(parts) - 2):
        if parts[i:i + 2] == ['internal', 'modules']:
            return ':(top,literal)%s/' % '/'.join(parts[:i + 3])
    return ':(top,glob)%s*' % ''.join(GLOB_SPECIAL.sub(r'\\\g<0>', part) + '/' for part in parts)


def changed_paths(*args):
    """The paths a `git diff` command changes, or none when it fails."""
    result = git(*args, '--no-relative', '-z', '--name-only', '--')
    if result.returncode:
        return []
    return [name for name in result.stdout.decode('utf-8', 'replace').split('\0') if name]


def touched_pathspecs(added, base):
    """The module_pathspec() of each file that the scanned diffs add lines or
    paths to; when the scan reads no diff, of each file that the index changes
    or that HEAD changes since its merge base with base; otherwise the whole
    tree."""
    if added:
        paths = {record.path for _, records in added for record in records if record.path is not None}
    else:
        paths = set(changed_paths('diff', '--cached'))
        if base:
            paths.update(changed_paths('diff', '%s...HEAD' % base))
    return tuple(sorted({module_pathspec(path) for path in paths})) or (WHOLE_TREE,)


def new_words(words, groups, touched, allow):
    """Warnings for words of the private identifiers in the scanned text that
    `git grep -i -w` finds nowhere in the base tree: in the module_pathspec()
    of a line or path a diff adds, otherwise in the touched pathspecs.

    groups is [(base, records)].
    """
    used, found = {}, {}
    for base, records in groups:
        for record in records:
            pathspecs = (module_pathspec(record.path),) if record.path is not None else touched
            seen = set()
            for match in line_words(record.line):
                word = match.group(0).lower()
                if word not in words or word in seen or (allow and allow.fullmatch(match.group(0))):
                    continue
                seen.add(word)
                key = (word, base, pathspecs)
                if key not in used:
                    used[key] = base is not None and git(
                        'grep', '-q', '-F', '-i', '-w', '-e', word, base, '--', *pathspecs).returncode == 0
                if not used[key]:
                    found['warning: %s:%d: layer3 word %s from %s: %s' % (
                        record.source, record.number, json.dumps(word), words[word],
                        excerpt(record.line, match.start(), match.end()))] = None
    return list(found)


def check(args):
    branch = args.branch or current_branch()
    slug = git_value('config', '--get', 'branch.%s.embargo' % branch) if branch else None
    if not slug and not args.force:
        if not args.quiet and (args.revisions or args.staged or args.message or args.text):
            print('check-outward-text: %s; nothing scanned' % (
                'branch %s is not marked (branch.%s.embargo)' % (branch, branch) if branch
                else 'no branch is checked out'), file=sys.stderr)
        return 0
    private = private_directory(branch, slug) if slug else None
    try:
        allow = re.compile(os.environ['OUTWARD_ALLOW']) if os.environ.get('OUTWARD_ALLOW') else None
    except re.error as error:
        raise UsageError('OUTWARD_ALLOW is not a valid regex: %s' % error)
    if not (args.revisions or args.staged or args.message or args.text):
        args.revisions = '%s..HEAD' % args.base

    rules, plain = [('layer1', pattern.pattern, pattern, False) for pattern in PUBLIC_PATTERNS], []
    if private:
        rules.append(('layer1', 'slug ' + slug, re.compile(re.escape(slug), re.IGNORECASE), True))
        terms, plain = load_terms(private / 'outward-terms.txt')
        rules += terms

    branch_records = [Record('branch', 1, branch, [branch], None)] if branch else []
    records, added = list(branch_records), []
    if args.revisions:
        start, end = split_range(args.revisions)
        scanned = commit_records(start, end) + range_records(start, end)
        records += scanned
        added.append((start, scanned))
    base = next((ref for ref in (args.base, 'HEAD') if resolves(ref, 'tree')), None)
    if args.staged:
        scanned = (path_records(names('diff', '--cached', *NAME_OPTIONS, '--'))
                   + file_records(added_lines(git_output('diff', *DIFF_OPTIONS, '--cached', '--')), ':0'))
        records += scanned
        added.append((base, scanned))
    pathless = message_records(args.message) if args.message else []
    for path in args.text:
        pathless += text_records(path)
    records += pathless

    blocking = hits(records, rules, allow)
    warnings = []
    literals = repro_literals(private / 'repro') if private else set()
    if literals:
        for diff_base, scanned in added:
            warnings += copied_literals(literals, scanned, diff_base, allow)
    words = term_words(plain)
    if words:
        branch_words = branch_records if args.revisions or args.text else []
        groups = added + [(start if args.revisions else base, branch_words + pathless)]
        warnings += new_words(words, groups, touched_pathspecs(added, base), allow)
    for line in blocking + warnings:
        print(line)
    if blocking:
        sys.stdout.flush()
        print('outward text: %d blocking hit(s) on branch %s; reword them, or rerun with '
              'OUTWARD_ALLOW=<regex> for a reviewed false positive' % (len(blocking), branch or 'HEAD'),
              file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--branch', help='branch whose embargo mark engages the scan (default: current)')
    parser.add_argument('--base', default='origin/main', help='base of the default range (default: origin/main)')
    parser.add_argument('--range', dest='revisions', metavar='A..B', help='commits and added lines to scan')
    parser.add_argument('--staged', action='store_true', help='scan the lines and paths the index adds')
    parser.add_argument('--message', metavar='FILE', help='scan a commit message file')
    parser.add_argument('--text', metavar='FILE', action='append', default=[], help='scan a text file (repeatable)')
    parser.add_argument('--force', action='store_true', help='scan an unmarked branch with layer 1')
    parser.add_argument('--quiet', action='store_true', help='say nothing when the branch is not marked')
    args = parser.parse_args(argv)
    try:
        return check(args)
    except UsageError as error:
        print('check-outward-text: %s' % error, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
