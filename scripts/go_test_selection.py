"""How a Go test run selects test functions, the rule scripts/test_stage_coverage.py checks.

A run selects a test function when it tests the function's package, its build
tags satisfy the build constraint of the function's file, and its -run or
-test.run filter, if it has one, matches the function's name. A run is a
`go test` run, or a run of a binary built with `go test -c`, which takes its
package and tags from that build. A `go test -c` build selects nothing by
itself, and neither does a -test.list run.
"""
import os
import re
from typing import NamedTuple, Optional, Tuple


class Build(NamedTuple):
    """A `go test -c` build. It selects nothing until a Run names its output."""
    package: str
    tags: Tuple[str, ...]
    output: str


class Run(NamedTuple):
    """A `go test` run of packages, or a run of the binary that a Build wrote to its output."""
    packages: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    filter: Optional[str] = None
    binary: Optional[str] = None


class Unevaluable(ValueError):
    """A build constraint that build tags alone cannot decide."""


# The GOOS and GOARCH values go/build knows, and the terms the go command sets
# from the target platform, cgo setting, compiler, Go version or GOEXPERIMENT
# rather than from -tags. A GOARCH feature term such as amd64.v2 starts with a
# GOARCH and a dot.
GOOS = frozenset('aix android darwin dragonfly freebsd hurd illumos ios js linux nacl netbsd '
                 'openbsd plan9 solaris wasip1 windows zos'.split())
GOARCH = frozenset('386 amd64 amd64p32 arm armbe arm64 arm64be loong64 mips mipsle mips64 mips64le '
                   'mips64p32 mips64p32le ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 '
                   'wasm'.split())
TOOLCHAIN_TERMS = frozenset({'cgo', 'gc', 'gccgo', 'unix'})
TOOLCHAIN_TERM = re.compile(r'go1\.\d+$|goexperiment\.')

GO_TEST_VALUE_FLAGS = frozenset({'-p', '-timeout', '-tags', '-run', '-o', '-count', '-parallel'})
GO_TEST_BOOL_FLAGS = frozenset({'-c', '-v', '-json', '-x'})
BINARY_VALUE_FLAGS = frozenset({'-test.run', '-test.timeout', '-test.parallel', '-test.list'})

TEST_FUNCTION = re.compile(r'^func\s+(Test\w*)\s*\(\s*(?:\w+\s+)?\*testing\.T\s*\)', re.M)
TOKEN = re.compile(r'\s*(\(|\)|!|&&|\|\||[A-Za-z0-9_.]+)')


def test_functions(source):
    """The names of the test functions defined in a _test.go file's source."""
    return [name for name in TEST_FUNCTION.findall(source) if name == 'Test' or not name[4].islower()]


def platform_file_name(path):
    """Whether a file name carries a _GOOS or _GOARCH suffix, as go/build reads it."""
    name = os.path.basename(path).split('.', 1)[0]
    if name.endswith('_test'):
        name = name[:-len('_test')]
    if '_' not in name:
        return False
    parts = name[name.index('_'):].split('_')
    return (len(parts) >= 2 and parts[-2] in GOOS and parts[-1] in GOARCH) or parts[-1] in GOOS or parts[-1] in GOARCH


def build_constraint(source, path):
    """The //go:build expression of the file at PATH, or None.

    Raises Unevaluable, naming PATH, when build tags alone cannot decide it."""
    if platform_file_name(path):
        raise Unevaluable('%s: its name ends in a GOOS or GOARCH' % path)
    expression = None
    for line in source.splitlines():
        line = line.strip()
        if line == 'package' or line.startswith('package '):
            break
        if line.startswith('//go:build '):
            expression = line[len('//go:build '):].strip()
        elif line.startswith('// +build') and expression is None:
            raise Unevaluable('%s: // +build line without //go:build' % path)
    if expression is not None:
        try:
            satisfies(expression, ())
        except Unevaluable as error:
            raise Unevaluable('%s: %s' % (path, error)) from None
    return expression


def satisfies(expression, tags):
    """Whether a //go:build expression holds with TAGS set; None always holds."""
    if expression is None:
        return True
    tokens, position = [], 0
    while position < len(expression.rstrip()):
        match = TOKEN.match(expression, position)
        if not match:
            raise Unevaluable('cannot parse build constraint %r' % expression)
        tokens.append(match.group(1))
        position = match.end()
    tags, index = frozenset(tags), 0

    def peek():
        return tokens[index] if index < len(tokens) else None

    def take(expected=None):
        nonlocal index
        token = peek()
        if token is None or (expected is not None and token != expected):
            raise Unevaluable('cannot parse build constraint %r' % expression)
        index += 1
        return token

    def either():
        value = both()
        while peek() == '||':
            take()
            value = both() or value
        return value

    def both():
        value = term()
        while peek() == '&&':
            take()
            value = term() and value
        return value

    def term():
        token = take()
        if token == '!':
            return not term()
        if token == '(':
            value = either()
            take(')')
            return value
        if token in ('&&', '||', ')'):
            raise Unevaluable('cannot parse build constraint %r' % expression)
        if (token in GOOS or token.split('.')[0] in GOARCH or token in TOOLCHAIN_TERMS
                or TOOLCHAIN_TERM.match(token)):
            raise Unevaluable('build constraint term %r depends on the platform or toolchain' % token)
        return token in tags

    value = either()
    if peek() is not None:
        raise Unevaluable('cannot parse build constraint %r' % expression)
    return value


def split_top_level(pattern, separator):
    """Split PATTERN at each SEPARATOR outside brackets and parentheses, as go test's splitRegexp does."""
    parts, brackets, parens, start, index = [], 0, 0, 0, 0
    while index < len(pattern):
        char = pattern[index]
        if char == '\\':
            index += 1
        elif char == '[':
            brackets += 1
        elif char == ']':
            brackets = max(brackets - 1, 0)
        elif char == '(' and brackets == 0:
            parens += 1
        elif char == ')' and brackets == 0:
            parens -= 1
        elif char == separator and brackets == 0 and parens == 0:
            parts.append(pattern[start:index])
            start = index + 1
        index += 1
    return parts + [pattern[start:]]


# RE2 syntax that Python's re reads differently or not at all: POSIX classes
# such as [:upper:], and the escapes \p, \P, \z, \C, \Q and \E. Other
# differences, such as x{,n}, go unnoticed.
RE2_ONLY = re.compile(r'\[:\^?\w+:\]|\\[pPzCQE]')


def filter_matches(pattern, name):
    """Whether a -run or -test.run pattern selects the top-level test NAME.

    Like go test, it splits PATTERN into alternatives at each | outside brackets
    and parentheses, and matches NAME against the part of an alternative before
    its first such slash. Raises ValueError on a POSIX class or a \\p, \\P, \\z,
    \\C, \\Q or \\E escape (RE2_ONLY); other RE2 differences go unnoticed."""
    if not pattern:
        return True
    if RE2_ONLY.search(pattern):
        raise ValueError('-run pattern %r uses RE2 syntax this model does not cover' % pattern)
    return any(re.search(split_top_level(alternative, '/')[0], name)
               for alternative in split_top_level(pattern, '|'))


def ignored_file(path):
    """Whether the go command ignores a file, as it does names starting with . or _."""
    return os.path.basename(path)[:1] in '._'


def module_of(directory, module_roots):
    """The deepest of MODULE_ROOTS, directories holding a go.mod, that contains DIRECTORY."""
    containing = [root for root in map(os.path.normpath, module_roots)
                  if root == '.' or directory == root or directory.startswith(root + os.sep)]
    return max(containing, key=lambda root: 0 if root == '.' else len(root), default=None)


def pattern_skips(directory):
    """Whether a /... pattern leaves out DIRECTORY by its path: a part named testdata or vendor, or starting with . or _."""
    return any(part in ('testdata', 'vendor') or part[:1] in '._' for part in directory.split(os.sep) if part not in ('', '.'))


def pattern_matches(pattern, directory, module_roots):
    """Whether a package pattern, relative to the repository root, names the package in DIRECTORY.

    Like the go command, a /... pattern leaves out directories named testdata or
    vendor or starting with . or _, and the directories of another module."""
    directory = os.path.normpath(directory)
    if not pattern.endswith('/...'):
        return os.path.normpath(pattern) == directory
    prefix = os.path.normpath(pattern[:-len('/...')])
    if prefix == '.':
        below = directory
    elif directory == prefix or directory.startswith(prefix + os.sep):
        below = directory[len(prefix):]
    else:
        return False
    if pattern_skips(below):
        return False
    return module_of(directory, module_roots) == module_of(prefix, module_roots)


def resolve(run, builds):
    """RUN's (packages, tags, filter); a binary run takes its package and tags from its build among BUILDS."""
    if run.binary is None:
        return run.packages, run.tags, run.filter
    matches = [build for build in builds if build.output == run.binary]
    if len(matches) != 1:
        raise ValueError('a run of %s matches %d go test -c builds' % (run.binary, len(matches)))
    return (matches[0].package,), matches[0].tags, run.filter


def selected(calls, directory, constraint, names, module_roots):
    """The NAMES, test functions of a file in DIRECTORY with build CONSTRAINT, that a Run among CALLS selects."""
    found_builds = [call for call in calls if isinstance(call, Build)]
    chosen = set()
    for run in (call for call in calls if isinstance(call, Run)):
        packages, tags, pattern = resolve(run, found_builds)
        if any(pattern_matches(package, directory, module_roots) for package in packages) and satisfies(constraint, tags):
            chosen.update(name for name in names if filter_matches(pattern, name))
    return chosen


def parse_flags(arguments, value_flags, bool_flags, what):
    """Split ARGUMENTS into ({flag: value}, positional arguments).

    It reads flags both before and after positional arguments, as go test does.

    Raises ValueError on a flag in neither VALUE_FLAGS nor BOOL_FLAGS."""
    flags, positional, index = {}, [], 0
    while index < len(arguments):
        flag, has_value, value = arguments[index].partition('=')
        if not flag.startswith('-'):
            positional.append(arguments[index])
        elif flag in bool_flags:
            flags[flag] = value if has_value else True
        elif flag in value_flags:
            if not has_value:
                index += 1
                value = arguments[index]
            flags[flag] = value
        else:
            raise ValueError('%s flag %r is not modelled' % (what, arguments[index]))
        index += 1
    return flags, positional


def parse_go_test(arguments):
    """The Run, or for -c the Build, that the arguments after `go test` make.

    Raises ValueError on a flag or call shape this model does not cover."""
    flags, packages = parse_flags(arguments, GO_TEST_VALUE_FLAGS, GO_TEST_BOOL_FLAGS, 'go test')
    tags = tuple(sorted(tag for tag in flags.get('-tags', '').split(',') if tag))
    if flags.get('-c'):
        if len(packages) != 1 or '-o' not in flags or '-run' in flags:
            raise ValueError('go test -c call %r is not modelled' % (arguments,))
        return Build(packages[0], tags, flags['-o'])
    return Run(tuple(packages), tags, flags.get('-run'))


def parse_binary_run(binary, arguments):
    """The Run of BINARY that a test binary's ARGUMENTS make, or None for a -test.list run.

    Raises ValueError on a flag or argument this model does not cover."""
    flags, positional = parse_flags(arguments, BINARY_VALUE_FLAGS, {'-test.v'}, 'test binary')
    if positional:
        raise ValueError('test binary arguments %r are not modelled' % (positional,))
    if '-test.list' in flags:
        return None
    return Run(filter=flags.get('-test.run'), binary=binary)
