#!/usr/bin/env python3
"""Run Go tests against edited copies of production files, one edit at a time.

Usage: python3 scripts/go-mutate.py [--only NAME ...] EDITS

A test that calls a name the change adds to production code cannot compile
against the base, so it has no red run there. This script shows instead
whether the test catches an edit of the code it guards. EDITS is a UTF-8
JSON file that holds a list of edits:

  [{"name": "skip-check",
    "path": "internal/<package>/<file>.go",
    "old": "if !ready {",
    "new": "if false {",
    "run": "^TestName$"}]

For each edit, in file order, the script copies PATH from the working tree
with OLD replaced by NEW, overlays the copy at PATH as
`scripts/go-test-overlay.py --add PATH=<copy>` does, and runs, from the
checkout root,

  go test -count=1 -overlay <overlay.json> -run RUN -v ./<directory of PATH>

  --only NAME   run only the edit called NAME; repeat it to run several.

It prints one line per edit, with the edit's name:

  CAUGHT        go test ran the test binary, which failed. The line quotes
                the first "--- FAIL:" line or, when there is none, as after
                a timeout or an os.Exit, the first line that starts with
                "panic:", or else go test's FAIL line for the package.
  SURVIVED      go test exited 0. The line quotes its last line, which ends in
                "[no tests to run]" when RUN matches no test.
  BUILD FAILED  go test failed without running the test binary, for example
                on a compile or vet error. The line quotes the first line of
                go's output that does not start with "#", naming the copy by
                its path in the checkout.
  NOT APPLIED   PATH is not a file, or OLD does not occur in it exactly
                once. go test does not run.

A test that already fails can be CAUGHT under an edit it does not catch, so
first check that it passes on the working tree.

Each edit has exactly the fields above. name, path, old and run are
non-empty strings, new is a string, no string holds an unpaired surrogate,
and no two edits share a name. PATH is relative to the checkout root, or
absolute inside it. The checkout is the git working tree containing the
current directory. The script only reads the checkout's files. The edited
copies and the overlay file go in a new directory under Python's temporary
directory (tempfile.gettempdir(), which honours $TMPDIR), which must lie
outside the checkout, and the script removes that directory at the end.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PROGRAM = "go-mutate"
FIELDS = ("name", "path", "old", "new", "run")
# go test's result line for a package whose test binary ran and failed, as
# against "FAIL\t<package> [build failed]".
RAN_AND_FAILED = re.compile(r"FAIL\t\S+\t")


def load_overlay():
    # Leave no __pycache__ beside the scripts, which may be in the checkout.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("go_test_overlay", Path(__file__).with_name("go-test-overlay.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


overlay = load_overlay()


class UsageError(Exception):
    pass


class RunError(Exception):
    pass


def read_edits(path):
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as error:
        raise UsageError("cannot read %s: %s" % (path, error.strerror or error)) from error
    except UnicodeDecodeError as error:
        raise UsageError("%s is not UTF-8: %s" % (path, error)) from error
    try:
        edits = json.loads(text)
    except ValueError as error:
        raise UsageError("%s is not JSON: %s" % (path, error)) from error
    if not isinstance(edits, list):
        raise UsageError("%s must hold a list of edits" % path)
    if not edits:
        raise UsageError("%s holds no edits" % path)
    names = set()
    for number, edit in enumerate(edits, 1):
        if not isinstance(edit, dict):
            raise UsageError("edit %d is not an object" % number)
        for field in edit:
            if field not in FIELDS:
                raise UsageError("edit %d has unknown field %s" % (number, field))
        for field in FIELDS:
            if field not in edit:
                raise UsageError("edit %d needs %s" % (number, field))
            value = edit[field]
            if not isinstance(value, str):
                raise UsageError("edit %d: %s must be a string" % (number, field))
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as error:
                raise UsageError("edit %d: %s is not valid Unicode" % (number, field)) from error
            if field != "new" and not value:
                raise UsageError("edit %d: %s must be a non-empty string" % (number, field))
        if edit["name"] in names:
            raise UsageError("edit %d repeats the name %s" % (number, edit["name"]))
        names.add(edit["name"])
    return edits


def select(edits, only):
    names = {edit["name"] for edit in edits}
    for name in only:
        if name not in names:
            raise UsageError("--only %s names no edit" % name)
    return [edit for edit in edits if not only or edit["name"] in only]


def temporary_parent(root):
    """Return tempfile's temporary directory, which must lie outside the checkout ROOT."""
    parent = tempfile.gettempdir()
    relative = os.path.relpath(os.path.realpath(parent), os.path.realpath(root))
    if relative != ".." and not relative.startswith(".." + os.sep):
        raise UsageError("the temporary directory %s is inside the checkout; "
                         "set TMPDIR to a directory outside it" % parent)
    return parent


def first(lines, matches):
    return next((line.strip() for line in lines if matches(line)), None)


def classify(returncode, output):
    """Return (outcome, quoted line) for one go test run."""
    lines = [line for line in output.splitlines() if line.strip()]
    if returncode == 0:
        return "SURVIVED", lines[-1].strip() if lines else ""
    if any(RAN_AND_FAILED.match(line) for line in lines):
        return "CAUGHT", (first(lines, lambda line: line.lstrip().startswith("--- FAIL:"))
                          or first(lines, lambda line: line.startswith("panic:"))
                          or first(lines, RAN_AND_FAILED.match))
    return "BUILD FAILED", first(lines, lambda line: not line.startswith("#")) or ""


def run_edit(root, work, edit, relative):
    """Run one edit of checkout path RELATIVE and return (outcome, detail)."""
    shown = relative.replace(os.sep, "/")
    target = os.path.join(root, relative)
    if not os.path.isfile(target):
        return "NOT APPLIED", "%s is not a file" % shown
    with open(target, "rb") as handle:
        content = handle.read()
    old, new = edit["old"].encode("utf-8"), edit["new"].encode("utf-8")
    count = content.count(old)
    if count != 1:
        return "NOT APPLIED", "%s occurs %d times in %s" % (json.dumps(edit["old"]), count, shown)

    copy = os.path.join(work, "copy", relative)
    os.makedirs(os.path.dirname(copy), exist_ok=True)
    with open(copy, "wb") as handle:
        handle.write(content.replace(old, new))
    args = argparse.Namespace(base=None, out=os.path.join(work, "overlay"), add=["%s=%s" % (relative, copy)],
                              tree=[], paths=[])
    overlay_file, _ = overlay.write_overlay(args)
    directory = os.path.dirname(shown)
    package = "./" + directory if directory else "."
    # go names files after $PWD when it denotes its working directory, so
    # PWD=root makes go spell paths the way the overlay keys do.
    try:
        result = subprocess.run(
            ["go", "test", "-count=1", "-overlay", overlay_file, "-run", edit["run"], "-v", package],
            cwd=root, env=dict(os.environ, PWD=root), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace")
    except OSError as error:
        raise RunError("go could not start: %s" % error) from error
    outcome, detail = classify(result.returncode, result.stdout)
    # go names the copy by its own path, either absolute or relative to root.
    for spelling in (copy, os.path.relpath(copy, root)):
        detail = detail.replace(spelling, shown)
    return outcome, detail


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="go-mutate.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", metavar="NAME", action="append", default=[])
    parser.add_argument("edits", metavar="EDITS")
    args = parser.parse_args(argv)
    try:
        selected = select(read_edits(args.edits), args.only)
        root = overlay.checkout_root()
        roots = (root, os.path.realpath(root))
        relatives = [overlay.checkout_relative(roots, edit["path"]) for edit in selected]
        parent = temporary_parent(root)
    except (UsageError, overlay.UsageError) as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 2

    caught = True
    work = tempfile.mkdtemp(prefix="go-mutate-", dir=parent)
    try:
        for edit, relative in zip(selected, relatives):
            outcome, detail = run_edit(root, work, edit, relative)
            print("%-12s  %s: %s" % (outcome, edit["name"], detail), flush=True)
            caught = caught and outcome == "CAUGHT"
    except overlay.UsageError as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 2
    except (RunError, OSError) as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0 if caught else 1


if __name__ == "__main__":
    sys.exit(main())
