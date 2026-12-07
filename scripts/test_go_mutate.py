"""go-mutate.py runs Go tests against edited copies of production files, reports which edits they catch, and leaves the checkout untouched."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_go_test_overlay import GO_ENV, GO_MOD, environment

SCRIPT = Path(__file__).resolve().with_name("go-mutate.py")

VALUE = '''package widget

// Value returns the sample value.
func Value() int { return 2 }
'''
STOP = '''package widget

import "os"

// Stop ends the process when done is true.
func Stop(done bool) {
	if done {
		os.Exit(1)
	}
}
'''
VALUE_TEST = '''package widget

import "testing"

func TestValue(t *testing.T) {
	if got := Value(); got != 2 {
		t.Fatalf("Value() = %d, want 2", got)
	}
}

func TestStop(t *testing.T) {
	Stop(false)
}
'''


def edit(name, old, new, run="^TestValue$", path="widget/widget.go"):
    return {"name": name, "path": path, "old": old, "new": new, "run": run}


RETURN_ONE = edit("return-one", "return 2", "return 1")
REWORD = edit("reword-comment", "the sample value", "a sample value")
OTHER_TEST = edit("other-test", "return 2", "return 1", run="^TestOther$")
STOP_ALWAYS = edit("stop-always", "if done {", "if !done {", run="^TestStop$", path="widget/stop.go")
UNDEFINED = edit("undefined-name", "return 2", "return missing")
ABSENT = edit("absent", "return 3", "return 1")


class GoMutateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(os.path.realpath(temporary.name))
        self.repo = self.scratch / "repo"
        self.tmp = self.scratch / "tmp"
        self.repo.mkdir()
        self.tmp.mkdir()
        self.git("init", "-q")
        self.write("go.mod", GO_MOD)
        self.write("widget/widget.go", VALUE)
        self.write("widget/stop.go", STOP)
        self.write("widget/widget_test.go", VALUE_TEST)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.before = self.snapshot()

    def git(self, *args):
        result = subprocess.run(["git", *args], cwd=self.repo, env=environment(self.repo),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def write(self, relative, text, root=None):
        path = (root or self.repo) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def edits(self, *entries):
        path = self.scratch / ("edits-%d.json" % len(list(self.scratch.glob("edits-*.json"))))
        path.write_text(json.dumps(list(entries)))
        return str(path)

    def snapshot(self):
        """Every path in the repository outside .git, with the inode and times of each file.

        Writing a file changes its times even when its content is put back.
        git itself writes under .git, so that directory is left out.
        """
        state = {}
        for parent, directories, names in os.walk(self.repo):
            if Path(parent) == self.repo:
                directories.remove(".git")
            for name in directories + names:
                path = Path(parent, name)
                stat = path.stat()
                state[path.relative_to(self.repo).as_posix()] = (
                    None if path.is_dir() else (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns))
        return state

    def run_script(self, *args, cwd=None, **extra):
        cwd = cwd or self.repo
        env = environment(cwd, TMPDIR=str(self.tmp), **GO_ENV)
        env.update(extra)
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd, env=env,
                              capture_output=True, text=True, timeout=600)

    def assertUntouched(self):
        self.assertEqual(self.git("status", "--porcelain", "--ignored"), "")
        self.assertEqual((self.repo / "widget/widget.go").read_text(), VALUE)
        self.assertEqual((self.repo / "widget/stop.go").read_text(), STOP)
        self.assertEqual(self.snapshot(), self.before)
        self.assertFalse((self.repo / ".git/go-overlay").exists())
        self.assertEqual(os.listdir(self.tmp), [])

    def stub_go(self, output=""):
        """A go command, first on PATH, that appends its arguments to go-ran, prints OUTPUT and exits 1."""
        bin_dir = self.scratch / "bin"
        printed = self.write("go-output", output, root=self.scratch)
        stub = self.write("go", "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %s\ncat %s\nexit 1\n"
                          % (self.scratch / "go-ran", printed), root=bin_dir)
        stub.chmod(0o755)
        return {"PATH": "%s%s%s" % (bin_dir, os.pathsep, os.environ.get("PATH", ""))}

    @unittest.skipIf(shutil.which("go") is None, "go is not installed")
    def test_reports_whether_the_test_catches_each_edit(self):
        result = self.run_script(self.edits(RETURN_ONE, REWORD, OTHER_TEST, STOP_ALWAYS, UNDEFINED, ABSENT))

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 6, result.stdout)
        caught, reworded, other, stopped, undefined, absent = lines
        self.assertRegex(caught, r"^CAUGHT        return-one: --- FAIL: TestValue \(")
        self.assertRegex(reworded, r"^SURVIVED      reword-comment: ok\s+example\.com/sample/widget\s")
        self.assertRegex(other, r"^SURVIVED      other-test: ok\s+example\.com/sample/widget\s.*\[no tests to run\]$")
        self.assertRegex(stopped, r"^CAUGHT        stop-always: FAIL\texample\.com/sample/widget\t")
        self.assertRegex(undefined, r"^BUILD FAILED  undefined-name: widget/widget\.go:4:\d+: undefined: missing$")
        self.assertEqual(absent, 'NOT APPLIED   absent: "return 3" occurs 0 times in widget/widget.go')
        self.assertUntouched()

    @unittest.skipIf(shutil.which("go") is None, "go is not installed")
    def test_only_runs_the_named_edits_from_anywhere_in_the_checkout(self):
        edits = self.edits(RETURN_ONE, REWORD, UNDEFINED)
        link = self.scratch / "link"
        link.symlink_to(self.repo, target_is_directory=True)

        # The overlay must name the file the way go test sees it, also
        # through a symlinked spelling of the checkout.
        for cwd in (self.repo, self.repo / "widget", link, link / "widget"):
            with self.subTest(cwd=cwd):
                result = self.run_script("--only", "return-one", edits, cwd=cwd)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"^CAUGHT        return-one: --- FAIL: TestValue \([^\n]*\n$")

        result = self.run_script("--only", "undefined-name", "--only", "reword-comment", edits)

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()],
                         ["SURVIVED      reword-comment", "BUILD FAILED  undefined-name"])
        self.assertUntouched()

    def test_edit_that_does_not_match_exactly_once_is_not_applied(self):
        result = self.run_script(self.edits(
            ABSENT,
            edit("twice", "Value", "Amount"),
            edit("no-file", "return 2", "return 1", path="widget/missing.go"),
        ), **self.stub_go())

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'NOT APPLIED   absent: "return 3" occurs 0 times in widget/widget.go',
            'NOT APPLIED   twice: "Value" occurs 2 times in widget/widget.go',
            "NOT APPLIED   no-file: widget/missing.go is not a file",
        ])
        self.assertFalse((self.scratch / "go-ran").exists())
        self.assertUntouched()

    def test_timed_out_run_quotes_its_panic(self):
        # go test's output for a test that runs past its -timeout.
        output = ("=== RUN   TestValue\npanic: test timed out after 10m0s\n\trunning tests:\n"
                  "\t\tTestValue (10m0s)\nFAIL\texample.com/sample/widget\t600.012s\nFAIL\n")

        result = self.run_script(self.edits(RETURN_ONE), **self.stub_go(output))

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "CAUGHT        return-one: panic: test timed out after 10m0s\n")
        self.assertRegex((self.scratch / "go-ran").read_text(),
                         r"^test -count=1 -overlay %s/go-mutate-[^/]+/overlay/overlay\.json "
                         r"-run \^TestValue\$ -v \./widget\n$" % re.escape(str(self.tmp)))
        self.assertUntouched()

    def test_go_that_cannot_start_exits_1(self):
        # A PATH with git and no go.
        bin_dir = self.scratch / "git-only"
        bin_dir.mkdir()
        (bin_dir / "git").symlink_to(shutil.which("git"))

        result = self.run_script(self.edits(RETURN_ONE), PATH=str(bin_dir))

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("go-mutate: go could not start: "), result.stderr)
        self.assertUntouched()

    def test_temporary_directory_inside_the_checkout_is_rejected(self):
        self.write(".git/info/exclude", "/ignored/\n")
        for directory in ("untracked", "ignored/tmp"):
            with self.subTest(directory=directory):
                inside = self.repo / directory
                inside.mkdir(parents=True)
                self.before = self.snapshot()

                result = self.run_script(self.edits(RETURN_ONE), TMPDIR=str(inside), **self.stub_go())

                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "go-mutate: the temporary directory %s is inside the checkout; "
                                 "set TMPDIR to a directory outside it\n" % inside)
                self.assertFalse((self.scratch / "go-ran").exists())
                self.assertEqual(os.listdir(inside), [])
                self.assertUntouched()

    def test_unusable_edits_file_or_only_name_is_rejected(self):
        outside = self.write("elsewhere.go", VALUE, root=self.scratch)
        not_json = self.write("not-json.json", "[{", root=self.scratch)
        not_utf8 = self.scratch / "not-utf8.json"
        not_utf8.write_bytes(b'[{"name": "\xff"}]')
        cases = [
            ([str(self.scratch / "missing.json")], "cannot read"),
            ([str(not_json)], "is not JSON"),
            ([str(not_utf8)], "is not UTF-8"),
            ([self.edits()], "holds no edits"),
            ([self.write("object.json", json.dumps(RETURN_ONE), root=self.scratch).as_posix()],
             "must hold a list of edits"),
            ([self.edits({key: value for key, value in RETURN_ONE.items() if key != "run"})],
             "edit 1 needs run"),
            ([self.edits(dict(RETURN_ONE, new=1))], "edit 1: new must be a string"),
            ([self.edits(dict(RETURN_ONE, old=""))], "edit 1: old must be a non-empty string"),
            ([self.edits(dict(RETURN_ONE, new="\ud800"))], "edit 1: new is not valid Unicode"),
            ([self.edits(dict(RETURN_ONE, rnu="^TestValue$"))], "edit 1 has unknown field rnu"),
            ([self.edits(RETURN_ONE, dict(REWORD, name="return-one"))], "edit 2 repeats the name return-one"),
            (["--only", "no-such-edit", self.edits(RETURN_ONE)], "--only no-such-edit names no edit"),
            ([self.edits(dict(RETURN_ONE, path=str(outside)))], "outside the checkout"),
        ]
        for args, message in cases:
            with self.subTest(message=message):
                result = self.run_script(*args, **self.stub_go())

                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.startswith("go-mutate: "), result.stderr)
                self.assertIn(message, result.stderr)
        self.assertFalse((self.scratch / "go-ran").exists())
        self.assertUntouched()


if __name__ == "__main__":
    unittest.main()
