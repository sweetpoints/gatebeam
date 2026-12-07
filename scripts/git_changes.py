"""The git calls scripts/go-test-overlay.py, scripts/check-touched.py, scripts/check-doc-pointers.py and scripts/list-ready-work.py share."""
import subprocess


class GitError(Exception):
    """A git command that could not start or that failed; the message names it."""


def git(root, *args):
    """The output of `git ARGS` run in ROOT, as bytes."""
    try:
        result = subprocess.run(["git", *args], cwd=root, capture_output=True)
    except OSError as error:
        raise GitError("git could not start: %s" % error) from error
    if result.returncode != 0:
        detail = result.stderr.decode(errors="replace").strip()
        raise GitError("git %s failed: %s" % (args[0], detail))
    return result.stdout


def changed_paths(root, tree):
    """The repo paths that differ between TREE, a commit or tree, and the working tree, sorted.

    They include committed, uncommitted and deleted files, and untracked files
    that git does not ignore."""
    listed = git(root, "diff", "--name-only", "--no-renames", "--no-ext-diff",
                 "--ignore-submodules=all", "-z", tree, "--")
    listed += git(root, "ls-files", "-z", "--others", "--exclude-standard")
    return sorted({path.decode() for path in listed.split(b"\0") if path})
