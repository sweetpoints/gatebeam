#!/usr/bin/env python3
"""Write a `go build`/`go test` -overlay file and print its absolute path.

Usage: python3 scripts/go-test-overlay.py [--base REF] [--out DIR]
                                          [--add DEST=SRC ...] [--tree DIR ...] [PATH ...]

The overlay lets a branch's tests run against the production code of a base
commit, or a file kept outside the checkout, such as a private test or an
edited copy of production code (scripts/go-mutate.py), compile inside its
package, without changing any file in the checkout.

  --base REF with PATHs   each PATH is replaced by its content at REF; a PATH
                          absent at REF is overlaid with "" (Go treats it as
                          deleted).
  --base REF alone        the same for every file other than *_test.go that
                          differs between REF and the working tree, committed,
                          uncommitted or untracked, and lies in a directory
                          that holds non-test .go source at REF or in the
                          working tree. Files a package embeds with //go:embed
                          (db/migrations/*.sql) take their state at REF too.
  --add DEST=SRC          file SRC, anywhere, appears at checkout path DEST.
  --tree DIR              every .go file under DIR appears at the same relative
                          path in the checkout: DIR/internal/<package>/x_test.go
                          joins ./internal/<package>/.
  --out DIR               where overlay.json and the base copies (DIR/base/)
                          go. Default: `git rev-parse --git-path go-overlay`,
                          inside the git directory, one per worktree, never
                          matched by ./... and removed with the worktree.

On success the overlay file's path goes to stdout, and stderr gets one line
that lists the checkout paths the overlay gives their content at REF ("base
content"), marks as deleted, or fills from an --add or --tree file, and says
that every other file, _test.go files included, keeps its working-tree
content.

PATH and DEST are relative to the checkout root, or absolute inside it. SRC
and DIR are relative to the current directory. The checkout is the git
working tree containing the current directory. A .go DEST must land in a
directory that exists in the checkout, so a --tree mirrors checkout paths.
An --out inside the checkout must be ignored by git. Once every mapping has
succeeded, a run clears the previous run's overlay.json and DIR/base/ (the
whole default directory) and writes its own; a failed run leaves them as
they were.

Overlays change only what the go command compiles, embedded files included.
They do not reach files a test reads at run time, such as testdata, so
--tree skips every file that is not .go. A file embedded from a
subdirectory with no .go source is not in the --base default set: name it
as a PATH.

Examples:
  overlay=$(python3 scripts/go-test-overlay.py --base origin/main) &&
    go test -overlay "$overlay" -run '^TestName$' -v ./internal/<package>/
  overlay=$(python3 scripts/go-test-overlay.py --base origin/main) &&
    scripts/check-db.sh ./internal/platform/jobs/ -overlay "$overlay" -run '^TestName$' -v

The `&&` stops when the helper fails, where "$(...)" inside the go command
would run it without the overlay. The red run is done when, with -v, the
named test compiles against the base and fails at its own assertion; a build
failure, a skip or "no tests to run" shows nothing about the base.

-overlay reaches only the go command it is passed to. scripts/check-db.sh
passes it to its one go test; give it only packages its stage in
scripts/acceptance_stages.py runs (./internal/platform/... among them, not
./internal/composition, which runs through scripts/check-backup.sh). A stage
script that builds binaries before its tests takes the overlay as
GOFLAGS=-overlay="$overlay", which applies it to every go command the script
runs; GOFLAGS splits on spaces, so the path must contain none.

Exits 2 when a PATH, DEST or --out is not usable as described above, when a
PATH exists neither at REF nor in the checkout, when REF does not name a
tree, when a path is overlaid twice with different content, or when nothing
would be overlaid.
"""
import argparse
import json
import os
import posixpath
import shutil
import subprocess
import sys

import git_changes
from git_changes import GitError, changed_paths

PROGRAM = "go-test-overlay"
DEFAULT_OUT = "go-overlay"


class UsageError(Exception):
    pass


def run_git(root, *args):
    try:
        return subprocess.run(["git", *args], cwd=root, capture_output=True)
    except OSError as error:
        raise UsageError("git could not start: %s" % error) from error


def git(root, *args):
    try:
        return git_changes.git(root, *args)
    except GitError as error:
        raise UsageError(str(error)) from error


def checkout_root():
    """Return the checkout root spelled the way the go command will see it.

    Go names files from os.Getwd, which prefers $PWD when it denotes the
    current directory. Overlay keys only match when they use the same
    spelling, so a symlinked path such as macOS's /var -> /private/var is
    kept as the shell has it.
    """
    try:
        toplevel = git(".", "rev-parse", "--show-toplevel").decode().strip()
    except UsageError as error:
        raise UsageError("not inside a git checkout") from error
    real = os.path.realpath(toplevel)
    logical = os.environ.get("PWD", "")
    if os.path.isabs(logical):
        try:
            if os.path.samefile(logical, "."):
                up = os.path.relpath(real, os.path.realpath("."))
                candidate = os.path.normpath(os.path.join(logical, up))
                if os.path.samefile(candidate, real):
                    return candidate
        except OSError:
            pass
    return real


def inside(path, root):
    relative = os.path.relpath(path, root)
    if relative == "." or relative == ".." or relative.startswith(".." + os.sep):
        return None
    return relative


def checkout_relative(roots, path):
    """Map PATH (root-relative or absolute) to a path relative to the checkout."""
    candidate = path if os.path.isabs(path) else os.path.join(roots[0], path)
    candidate = os.path.normpath(candidate)
    for root in roots:
        relative = inside(candidate, root)
        if relative is not None:
            return relative
    # The path may spell the checkout through a symlink that neither root uses.
    relative = inside(os.path.realpath(candidate), roots[1])
    if relative is not None:
        return relative
    raise UsageError("%s is outside the checkout %s" % (path, roots[0]))


def resolve_tree(root, ref):
    if not ref or ref.startswith("-"):
        raise UsageError("invalid base %r" % ref)
    try:
        return git(root, "rev-parse", "--verify", "--quiet", ref + "^{tree}").decode().strip()
    except UsageError as error:
        raise UsageError("base %s does not name a commit or tree" % ref) from error


def tree_entries(root, tree):
    """Return {repo path: (mode, type, object id)} for every entry under TREE."""
    entries = {}
    for record in git(root, "ls-tree", "-r", "-z", "--full-tree", tree).split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        entries[path.decode()] = (mode, kind, oid)
    return entries


def go_source(name):
    """Whether the go command compiles NAME into its package outside tests."""
    return (name.endswith(".go") and not name.endswith("_test.go")
            and not name.startswith((".", "_")))


def holds_go_source(root, directory):
    """Whether checkout DIRECTORY (a repo path) holds non-test .go source."""
    path = os.path.join(root, *directory.split("/")) if directory else root
    try:
        names = os.listdir(path)
    except OSError:
        return False
    return any(go_source(name) and os.path.isfile(os.path.join(path, name)) for name in names)


def changed_inputs(root, tree, entries):
    """Non-test files of Go package directories that differ from TREE, or are untracked."""
    try:
        listed = changed_paths(root, tree)
    except GitError as error:
        raise UsageError(str(error)) from error
    at_base = {posixpath.dirname(path) for path, (_, kind, _) in entries.items()
               if kind == "blob" and go_source(posixpath.basename(path))}
    in_checkout = {}
    found = []
    for path in listed:
        if path.endswith("_test.go"):
            continue
        if path not in entries and not os.path.lexists(os.path.join(root, *path.split("/"))):
            continue
        directory = posixpath.dirname(path)
        if directory not in at_base:
            if directory not in in_checkout:
                in_checkout[directory] = holds_go_source(root, directory)
            if not in_checkout[directory]:
                continue
        found.append(path.replace("/", os.sep))
    return found


def ignored(root, relative):
    # The trailing slash lets directory-only patterns such as `/.work/`
    # match a directory that does not exist yet.
    result = run_git(root, "check-ignore", "-q", "--", relative.replace(os.sep, "/") + "/")
    return result.returncode == 0


def check_out(root, out):
    """Reject an --out whose base copies git would list or ./... would compile."""
    real = os.path.realpath(out)
    relative = os.path.relpath(real, os.path.realpath(root))
    if relative == ".." or relative.startswith(".." + os.sep):
        return
    git_dir = os.path.realpath(git(root, "rev-parse", "--absolute-git-dir").decode().strip())
    if real == git_dir or real.startswith(git_dir + os.sep):
        return
    if relative == "." or not ignored(root, relative):
        raise UsageError("--out %s is inside the checkout but not ignored by git; "
                         "leave --out unset or name an ignored directory" % out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="go-test-overlay.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", metavar="REF")
    parser.add_argument("--out", metavar="DIR")
    parser.add_argument("--add", metavar="DEST=SRC", action="append", default=[])
    parser.add_argument("--tree", metavar="DIR", action="append", default=[])
    parser.add_argument("paths", metavar="PATH", nargs="*")
    args = parser.parse_args(argv)
    if args.paths and args.base is None:
        parser.error("PATH arguments need --base REF")
    try:
        path, summary = write_overlay(args)
    except UsageError as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 2
    except OSError as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 1
    print(path)
    print(summary, file=sys.stderr)
    return 0


def describe(root, replace):
    """The stderr line naming each checkout path REPLACE overlays, by kind of replacement."""
    kinds = {"base content": [], "deleted": [], "from --add or --tree": []}
    for target, replacement in replace.items():
        if isinstance(replacement, bytes):
            kind = "base content"
        elif replacement == "":
            kind = "deleted"
        else:
            kind = "from --add or --tree"
        kinds[kind].append(os.path.relpath(target, root).replace(os.sep, "/"))
    listed = "; ".join("%s: %s" % (kind, ", ".join(sorted(paths)) or "none") for kind, paths in kinds.items())
    return "%s: %s; every other file, _test.go files included, keeps its working-tree content" % (PROGRAM, listed)


def write_overlay(args):
    root = checkout_root()
    roots = (root, os.path.realpath(root))
    if args.out:
        out = os.path.abspath(args.out)
        check_out(root, out)
    else:
        out = os.path.normpath(os.path.join(root, git(root, "rev-parse", "--git-path", DEFAULT_OUT).decode().strip()))
    # Checkout path -> replacement path, "" for deleted, or base content
    # (bytes) still to be written under --out.
    replace = {}

    def overlay(relative, replacement):
        target = os.path.join(root, relative)
        if os.path.isdir(target):
            raise UsageError("%s is a directory in the checkout" % relative)
        if replace.get(target, replacement) != replacement:
            raise UsageError("%s is overlaid more than once" % relative)
        replace[target] = replacement

    def require_directory(relative, origin):
        directory = os.path.dirname(relative)
        if relative.endswith(".go") and not os.path.isdir(os.path.join(root, directory)):
            raise UsageError("%s puts %s in %s, which is not a directory in the checkout"
                             % (origin, relative, directory))

    adds = []
    for spec in args.add:
        dest, separator, source = spec.partition("=")
        if not separator or not dest or not source:
            raise UsageError("--add expects DEST=SRC, got %r" % spec)
        if not os.path.isfile(source):
            raise UsageError("--add source %s is not a file" % source)
        relative = checkout_relative(roots, dest)
        require_directory(relative, "--add")
        adds.append((relative, os.path.abspath(source)))
    trees = []
    for directory in args.tree:
        if not os.path.isdir(directory):
            raise UsageError("--tree %s is not a directory" % directory)
        trees.append((directory, os.path.abspath(directory)))
    paths = [checkout_relative(roots, path) for path in args.paths]

    if args.base is not None:
        tree = resolve_tree(root, args.base)
        entries = tree_entries(root, tree)
        if not paths:
            paths = changed_inputs(root, tree, entries)
        directories = {posixpath.dirname(path) for path in entries}
        for path in list(directories):
            while path:
                path = posixpath.dirname(path)
                directories.add(path)
        for relative in paths:
            repo_path = relative.replace(os.sep, "/")
            entry = entries.get(repo_path)
            if entry is None:
                if repo_path in directories:
                    raise UsageError("%s is a directory at %s" % (relative, args.base))
                if not os.path.lexists(os.path.join(root, relative)):
                    raise UsageError("%s exists neither at %s nor in the checkout" % (relative, args.base))
                overlay(relative, "")
                continue
            mode, kind, oid = entry
            if kind != "blob" or not mode.startswith("100"):
                raise UsageError("%s is not a regular file at %s" % (relative, args.base))
            overlay(relative, git(root, "cat-file", "blob", oid))
    for given, directory in trees:
        origin = "--tree " + given
        for parent, _, files in sorted(os.walk(directory)):
            for name in sorted(files):
                source = os.path.join(parent, name)
                if name.endswith(".go") and os.path.isfile(source):
                    relative = os.path.relpath(source, directory)
                    require_directory(relative, origin)
                    overlay(relative, source)
    for relative, source in adds:
        overlay(relative, source)
    if not replace:
        raise UsageError("nothing to overlay")
    summary = describe(root, replace)

    # Every mapping succeeded: only now replace the previous run's files.
    if args.out:
        if os.path.lexists(os.path.join(out, "overlay.json")):
            os.remove(os.path.join(out, "overlay.json"))
        shutil.rmtree(os.path.join(out, "base"), ignore_errors=True)
    else:
        shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out, exist_ok=True)
    for target, replacement in replace.items():
        if isinstance(replacement, bytes):
            copy = os.path.join(out, "base", os.path.relpath(target, root))
            os.makedirs(os.path.dirname(copy), exist_ok=True)
            with open(copy, "wb") as handle:
                handle.write(replacement)
            replace[target] = copy
    path = os.path.join(out, "overlay.json")
    with open(path, "w") as handle:
        json.dump({"Replace": replace}, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return path, summary


if __name__ == "__main__":
    sys.exit(main())
