"""go-test-overlay.py points Go at base-commit content, files outside the checkout and deletions, and leaves the checkout untouched."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from acceptance_stages import STAGES

SCRIPT = Path(__file__).resolve().with_name("go-test-overlay.py")

GO_MOD = "module example.com/sample\n\ngo 1.21\n"
VALUE_AT_BASE = "package widget\n\nfunc Value() int { return 1 }\n"
VALUE_ON_BRANCH = "package widget\n\nfunc Value() int { return 2 }\n"
VALUE_TEST = '''package widget

import "testing"

func TestValue(t *testing.T) {
	if got := Value(); got != 2 {
		t.Fatalf("Value() = %d, want 2", got)
	}
}
'''
PRIVATE_TEST = '''package widget

import "testing"

func TestPrivateValue(t *testing.T) {
	if got := Value(); got != 2 {
		t.Fatalf("private: Value() = %d, want 2", got)
	}
}
'''
EMBED_SOURCE = '''package widget

import (
	"embed"
	"io/fs"
	"strings"
)

//go:embed *.txt
var inputs embed.FS

// Inputs lists every embedded file as name=content.
func Inputs() string {
	var listed []string
	entries, _ := fs.ReadDir(inputs, ".")
	for _, entry := range entries {
		content, _ := inputs.ReadFile(entry.Name())
		listed = append(listed, entry.Name()+"="+strings.TrimSpace(string(content)))
	}
	return strings.Join(listed, ",")
}
'''
EMBED_TEST = '''package widget

import "testing"

func TestInputs(t *testing.T) {
	if got, want := Inputs(), "added.txt=added,data.txt=changed"; got != want {
		t.Fatalf("Inputs() = %s, want %s", got, want)
	}
}
'''
GO_ENV = {"GOENV": "off", "GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"}


def stage_packages(script):
    """Return the arguments that SCRIPT's stage row in scripts/acceptance_stages.py passes to it."""
    for stage in STAGES:
        if stage.command[0] == script:
            return list(stage.command[1:])
    raise AssertionError("no stage runs %s" % script)


def covers(pattern, package):
    package = package.rstrip("/")
    if pattern.endswith("/..."):
        prefix = pattern[:-len("/...")]
        return package == prefix or package.startswith(prefix + "/")
    return package == pattern.rstrip("/")


def environment(cwd, **extra):
    # A caller's git state (a hook's GIT_DIR or GIT_INDEX_FILE, a global
    # gitignore, commit signing) must not reach the temporary repository.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="sample", GIT_AUTHOR_EMAIL="sample@example.com",
        GIT_COMMITTER_NAME="sample", GIT_COMMITTER_EMAIL="sample@example.com",
        PWD=str(cwd), **extra)
    return env


class GoTestOverlayTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(os.path.realpath(temporary.name))
        self.repo = self.scratch / "repo"
        self.out = self.scratch / "out"
        self.repo.mkdir()
        self.git("init", "-q")
        self.write("go.mod", GO_MOD)
        self.write("widget/widget.go", VALUE_AT_BASE)
        self.write("widget/widget_test.go", VALUE_TEST)
        self.commit("base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args, cwd=None):
        result = subprocess.run(["git", *args], cwd=cwd or self.repo, env=environment(cwd or self.repo),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def write(self, relative, text, root=None):
        path = (root or self.repo) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def run_script(self, *args, cwd=None, pwd=None):
        cwd = cwd or self.repo
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd,
                              env=environment(pwd or cwd), capture_output=True, text=True, timeout=60)

    def replace(self, *args, **kwargs):
        result = self.run_script("--out", str(self.out), *args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.out / "overlay.json") + "\n")
        return json.loads((self.out / "overlay.json").read_text())["Replace"]

    def rejected(self, *args, **kwargs):
        result = self.run_script(*args, **kwargs)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        return result.stderr

    def checkout(self, relative):
        return str(self.repo / relative)

    def go_test(self, cwd, *flags, package="./widget"):
        return subprocess.run(["go", "test", "-count=1", *flags, package], cwd=cwd,
                              env=environment(cwd, **GO_ENV), capture_output=True, text=True, timeout=600)

    def test_help_examples_stop_when_the_helper_fails_and_name_staged_packages(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

        # Inside "$(...)" a failing helper leaves go to run without the overlay.
        self.assertNotIn('"$(python3 scripts/go-test-overlay.py', result.stdout)
        examples = re.findall(r"overlay=\$\(python3 scripts/go-test-overlay\.py [^)]*\) &&\n\s+(.+)", result.stdout)
        self.assertGreaterEqual(len(examples), 2, result.stdout)
        staged = stage_packages("scripts/check-db.sh")
        for example in examples:
            with self.subTest(example=example):
                self.assertIn('-overlay "$overlay"', example)
                words = example.split()
                if words[0] == "scripts/check-db.sh":
                    self.assertTrue(any(covers(pattern, words[1]) for pattern in staged), staged)

    def test_changed_file_maps_to_its_content_at_base(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        self.commit("change value")

        replace = self.replace("--base", self.base, "widget/widget.go")

        copy = str(self.out / "base/widget/widget.go")
        self.assertEqual(replace, {self.checkout("widget/widget.go"): copy})
        self.assertEqual(Path(copy).read_text(), VALUE_AT_BASE)
        self.assertEqual((self.repo / "widget/widget.go").read_text(), VALUE_ON_BRANCH)

    def test_file_new_since_base_maps_to_deleted(self):
        self.write("widget/extra.go", "package widget\n")
        self.commit("add extra")

        replace = self.replace("--base", self.base, self.checkout("widget/extra.go"))

        self.assertEqual(replace, {self.checkout("widget/extra.go"): ""})

    def test_stderr_names_each_overlaid_file_by_kind(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        self.write("widget/extra.go", "package widget\n")
        self.write("widget/value.go", "package widget\n")
        self.commit("branch work")
        source = self.write("private/extra_test.go", "package widget\n", root=self.scratch)
        tree = self.scratch / "example-slug"
        self.write("widget/mirrored_test.go", "package widget\n", root=tree)
        stdout = str(self.out / "overlay.json") + "\n"
        kept = "every other file, _test.go files included, keeps its working-tree content\n"

        result = self.run_script("--out", str(self.out), "--base", self.base,
                                 "--add", "widget/extra_test.go=" + str(source), "--tree", str(tree))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, stdout)
        self.assertEqual(result.stderr, "go-test-overlay: base content: widget/widget.go; "
                         "deleted: widget/extra.go, widget/value.go; "
                         "from --add or --tree: widget/extra_test.go, widget/mirrored_test.go; " + kept)

        result = self.run_script("--out", str(self.out), "--add", "widget/extra_test.go=" + str(source))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, stdout)
        self.assertEqual(result.stderr, "go-test-overlay: base content: none; deleted: none; "
                         "from --add or --tree: widget/extra_test.go; " + kept)

    def test_path_absent_at_base_and_in_the_checkout_is_rejected(self):
        stderr = self.rejected("--out", str(self.out), "--base", self.base, "widget/typo.go")

        self.assertIn("widget/typo.go exists neither at %s nor in the checkout" % self.base, stderr)
        self.assertFalse(self.out.exists())

    def test_rename_maps_the_old_path_to_base_and_the_new_path_to_deleted(self):
        self.git("config", "diff.renames", "copies")
        self.git("mv", "widget/widget.go", "widget/value.go")
        self.commit("rename")

        replace = self.replace("--base", self.base)

        copy = self.out / "base/widget/widget.go"
        self.assertEqual(replace, {
            self.checkout("widget/widget.go"): str(copy),
            self.checkout("widget/value.go"): "",
        })
        self.assertEqual(copy.read_text(), VALUE_AT_BASE)

    def test_invalid_base_is_rejected(self):
        for args in (["--base", "no-such-ref"], ["--base", "0" * 40], ["--base=-p"], ["--base", ""]):
            with self.subTest(args=args):
                stderr = self.rejected("--out", str(self.out), *args, "widget/widget.go")
                self.assertRegex(stderr, "does not name a commit or tree|invalid base")
                self.assertFalse(self.out.exists())

    def test_add_places_a_file_from_outside_at_a_checkout_path(self):
        source = self.write("private/value_extra_test.go", "package widget\n", root=self.scratch)
        embedded = self.write("private/data.txt", "sample\n", root=self.scratch)

        replace = self.replace("--add", "widget/value_extra_test.go=" + str(source),
                               "--add", "widget/data.txt=" + str(embedded))

        self.assertEqual(replace, {
            self.checkout("widget/value_extra_test.go"): str(source),
            self.checkout("widget/data.txt"): str(embedded),
        })

    def test_tree_places_every_go_file_at_its_relative_path(self):
        self.write("widget/inner/inner.go", "package inner\n")
        tree = self.scratch / "example-slug"
        first = self.write("widget/value_extra_test.go", "package widget\n", root=tree)
        second = self.write("widget/inner/inner_test.go", "package inner\n", root=tree)
        # A test reads these at run time, which an overlay does not reach.
        self.write("widget/testdata/case.json", "{}\n", root=tree)
        self.write("NOTES.md", "sample\n", root=tree)

        replace = self.replace("--tree", str(tree))

        self.assertEqual(replace, {
            self.checkout("widget/value_extra_test.go"): str(first),
            self.checkout("widget/inner/inner_test.go"): str(second),
        })

    def test_go_destination_needs_its_directory_in_the_checkout(self):
        tree = self.scratch / "example-slug"
        self.write("sample/widget/value_extra_test.go", "package widget\n", root=tree)
        source = self.write("private/value_extra_test.go", "package widget\n", root=self.scratch)
        for args, directory in (
            (["--tree", str(tree)], "sample/widget"),
            (["--add", "widget/missing/value_extra_test.go=" + str(source)], "widget/missing"),
        ):
            with self.subTest(args=args):
                stderr = self.rejected("--out", str(self.out), *args)
                self.assertIn("in %s, which is not a directory in the checkout" % directory, stderr)
                self.assertFalse(self.out.exists())

    def test_overlaid_more_than_once_is_rejected(self):
        first = self.write("private/one_test.go", "package widget\n", root=self.scratch)
        second = self.write("private/two_test.go", "package widget\n", root=self.scratch)
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        for args in (
            ["--add", "widget/extra_test.go=" + str(first), "--add", "widget/extra_test.go=" + str(second)],
            ["--base", self.base, "widget/widget.go", "--add", "widget/widget.go=" + str(first)],
        ):
            with self.subTest(args=args):
                stderr = self.rejected("--out", str(self.out), *args)
                self.assertIn("is overlaid more than once", stderr)
                self.assertFalse(self.out.exists())

    def test_base_alone_finds_every_changed_production_file(self):
        self.write("widget/uncommitted.go", "package widget\n")
        self.write("widget/removed.go", "package widget\n")
        self.write("widget/unchanged.go", "package widget\n")
        self.write(".gitignore", "ignored.go\n")
        self.commit("more base files")
        base = self.git("rev-parse", "HEAD").strip()
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        (self.repo / "widget/removed.go").unlink()
        self.write("widget/committed_new.go", "package widget\n")
        self.write("widget/widget_test.go", VALUE_TEST + "\n")
        self.write("notes.txt", "sample-literal-123\n")
        self.commit("branch work")
        self.write("widget/uncommitted.go", "package widget\n\nconst Sample = 1\n")
        self.write("widget/untracked.go", "package widget\n")
        self.write("widget/untracked_test.go", "package widget\n")
        self.write("widget/ignored.go", "package widget\n")
        status = self.git("status", "--porcelain", "--ignored")

        replace = self.replace("--base", base)

        copies = self.out / "base/widget"
        self.assertEqual(replace, {
            self.checkout("widget/widget.go"): str(copies / "widget.go"),
            self.checkout("widget/removed.go"): str(copies / "removed.go"),
            self.checkout("widget/uncommitted.go"): str(copies / "uncommitted.go"),
            self.checkout("widget/committed_new.go"): "",
            self.checkout("widget/untracked.go"): "",
        })
        self.assertEqual((copies / "widget.go").read_text(), VALUE_AT_BASE)
        self.assertEqual((copies / "uncommitted.go").read_text(), "package widget\n")
        self.assertEqual(self.git("status", "--porcelain", "--ignored"), status)

    def test_base_alone_finds_every_changed_input_of_a_go_package_directory(self):
        self.write("widget/data.txt", "base\n")
        self.write("widget/removed.sql", "-- base\n")
        self.write("widget/testdata/case.json", "{}\n")
        self.write("docs/notes.txt", "base\n")
        self.write("retired/retired.go", "package retired\n")
        self.write("retired/data.txt", "base\n")
        self.commit("more base files")
        base = self.git("rev-parse", "HEAD").strip()
        self.write("widget/data.txt", "branch\n")
        (self.repo / "widget/removed.sql").unlink()
        self.write("widget/added.sql", "-- branch\n")
        self.write("widget/testdata/case.json", "[]\n")
        self.write("widget/widget_test.go", VALUE_TEST + "\n")
        self.write("docs/notes.txt", "branch\n")
        (self.repo / "retired/retired.go").unlink()
        self.write("retired/data.txt", "branch\n")
        self.write("fresh/fresh.go", "package fresh\n")
        self.write("fresh/data.txt", "branch\n")
        self.commit("branch work")
        self.write("widget/untracked.txt", "branch\n")

        replace = self.replace("--base", base)

        copies = self.out / "base"
        self.assertEqual(replace, {
            self.checkout("widget/data.txt"): str(copies / "widget/data.txt"),
            self.checkout("widget/removed.sql"): str(copies / "widget/removed.sql"),
            self.checkout("widget/added.sql"): "",
            self.checkout("widget/untracked.txt"): "",
            self.checkout("retired/retired.go"): str(copies / "retired/retired.go"),
            self.checkout("retired/data.txt"): str(copies / "retired/data.txt"),
            self.checkout("fresh/fresh.go"): "",
            self.checkout("fresh/data.txt"): "",
        })
        self.assertEqual((copies / "widget/data.txt").read_text(), "base\n")
        self.assertEqual((copies / "retired/data.txt").read_text(), "base\n")

    def test_default_out_is_go_overlay_in_the_git_directory(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        out = Path(self.git("rev-parse", "--absolute-git-dir").strip()) / "go-overlay"

        first = self.run_script("--base", self.base, "widget/widget.go", "widget/widget_test.go")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, str(out / "overlay.json") + "\n")
        self.assertTrue((out / "base/widget/widget_test.go").exists())
        stale = self.write("leftover.txt", "sample\n", root=out)

        # A failed run leaves the last overlay as it was.
        failed = self.run_script("--base", self.base, "widget/typo.go")
        self.assertEqual(failed.returncode, 2, failed.stderr)
        self.assertTrue(stale.exists())

        # Each run clears the previous one's files before writing its own.
        second = self.run_script("--base", self.base, "widget/widget.go")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(second.stdout, first.stdout)
        replace = json.loads((out / "overlay.json").read_text())["Replace"]
        self.assertEqual(replace, {self.checkout("widget/widget.go"): str(out / "base/widget/widget.go")})
        self.assertEqual((out / "base/widget/widget.go").read_text(), VALUE_AT_BASE)
        self.assertEqual(sorted(path.name for path in out.rglob("*") if path.is_file()), ["overlay.json", "widget.go"])
        self.assertEqual(self.git("status", "--porcelain"), " M widget/widget.go\n")

    def test_explicit_out_replaces_only_its_overlay_and_base_copies(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        self.replace("--base", self.base, "widget/widget.go", "widget/widget_test.go")
        kept = self.write("notes.txt", "sample\n", root=self.out)

        replace = self.replace("--base", self.base, "widget/widget.go")

        self.assertEqual(replace, {self.checkout("widget/widget.go"): str(self.out / "base/widget/widget.go")})
        self.assertFalse((self.out / "base/widget/widget_test.go").exists())
        self.assertTrue(kept.exists())

    def test_default_out_belongs_to_the_worktree(self):
        worktree = self.scratch / "linked"
        self.git("worktree", "add", "-q", str(worktree))
        self.write("widget/widget.go", VALUE_ON_BRANCH, root=worktree)

        result = self.run_script("--base", self.base, cwd=worktree)

        self.assertEqual(result.returncode, 0, result.stderr)
        git_dir = Path(self.git("rev-parse", "--absolute-git-dir", cwd=worktree).strip())
        self.assertNotEqual(git_dir, self.repo / ".git")
        self.assertEqual(result.stdout, str(git_dir / "go-overlay/overlay.json") + "\n")
        replace = json.loads((git_dir / "go-overlay/overlay.json").read_text())["Replace"]
        self.assertEqual(list(replace), [str(worktree / "widget/widget.go")])
        self.assertFalse((self.repo / ".git/go-overlay").exists())

    def test_out_inside_the_checkout_must_be_ignored_by_git(self):
        self.write(".git/info/exclude", "/.work/\n")
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        for out in ("overlay-out", "widget/overlay-out", ".", str(self.repo / "widget")):
            with self.subTest(out=out):
                stderr = self.rejected("--out", out, "--base", self.base)
                self.assertIn("is inside the checkout but not ignored by git", stderr)
        self.assertEqual(self.git("status", "--porcelain"), " M widget/widget.go\n")
        for out in (".work/overlay", ".git/overlay-out", str(self.scratch / "elsewhere")):
            with self.subTest(out=out):
                result = self.run_script("--out", out, "--base", self.base)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(Path(self.repo, out, "base/widget/widget.go").exists())
        self.assertEqual(self.git("status", "--porcelain"), " M widget/widget.go\n")

    def test_runs_from_a_subdirectory_of_the_checkout(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        source = self.write("private/extra_test.go", "package widget\n", root=self.scratch)
        tree = self.scratch / "example-slug"
        mirrored = self.write("widget/mirrored_test.go", "package widget\n", root=tree)
        subdirectory = self.repo / "widget"

        # PATH and DEST stay relative to the checkout root; SRC and DIR to
        # the current directory.
        result = self.run_script("--base", self.base, "widget/widget.go",
                                 "--add", "widget/extra_test.go=../../private/extra_test.go",
                                 "--tree", "../../example-slug", cwd=subdirectory)

        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.repo / ".git/go-overlay"
        self.assertEqual(result.stdout, str(out / "overlay.json") + "\n")
        replace = json.loads((out / "overlay.json").read_text())["Replace"]
        self.assertEqual(replace, {
            self.checkout("widget/widget.go"): str(out / "base/widget/widget.go"),
            self.checkout("widget/extra_test.go"): str(source),
            self.checkout("widget/mirrored_test.go"): str(mirrored),
        })

    def test_paths_outside_the_checkout_are_rejected(self):
        source = self.write("elsewhere.go", "package widget\n", root=self.scratch)
        for args in (
            ["--base", self.base, "../elsewhere.go"],
            ["--base", self.base, str(source)],
            ["--add", "../elsewhere.go=" + str(source)],
            ["--add", str(source) + "=" + str(source)],
        ):
            with self.subTest(args=args):
                stderr = self.rejected("--out", str(self.out), *args)
                self.assertIn("outside the checkout", stderr)
                self.assertFalse((self.out / "overlay.json").exists())

    def test_nothing_to_overlay_is_rejected(self):
        result = self.run_script("--out", str(self.out), "--base", self.base)

        self.assertEqual(result.returncode, 2)
        self.assertIn("nothing to overlay", result.stderr)
        self.assertFalse(self.out.exists())

    def test_overlay_names_files_the_way_the_shell_reached_the_checkout(self):
        self.write("widget/extra.go", "package widget\n")
        link = self.scratch / "link"
        link.symlink_to(self.repo, target_is_directory=True)

        # The go command names files after $PWD when it denotes the working
        # directory, so the overlay keeps that spelling.
        replace = self.replace("--base", self.base, str(self.repo / "widget/extra.go"), cwd=link)
        self.assertEqual(replace, {str(link / "widget/extra.go"): ""})

        replace = self.replace("--base", self.base, "widget/extra.go", cwd=link, pwd=self.scratch)
        self.assertEqual(replace, {self.checkout("widget/extra.go"): ""})

    @unittest.skipIf(shutil.which("go") is None, "go is not installed")
    def test_go_test_runs_against_base_production_code(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        self.commit("change value")
        link = self.scratch / "link"
        link.symlink_to(self.repo, target_is_directory=True)

        # Also through a symlinked spelling of the checkout, as a shell under
        # macOS's /var -> /private/var has it.
        for cwd in (self.repo, link):
            with self.subTest(cwd=cwd):
                self.assertEqual(self.go_test(cwd).returncode, 0)
                overlay = self.run_script("--out", str(self.scratch / ("out-" + cwd.name)), "--base", self.base, cwd=cwd)
                self.assertEqual(overlay.returncode, 0, overlay.stderr)

                result = self.go_test(cwd, "-overlay", overlay.stdout.strip())

                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Value() = 1, want 2", result.stdout)
                passed = self.go_test(cwd)
                self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertEqual(self.git("status", "--porcelain"), "")

    @unittest.skipIf(shutil.which("go") is None, "go is not installed")
    def test_go_test_runs_a_private_tree_test_against_base_production_code(self):
        self.write("widget/widget.go", VALUE_ON_BRANCH)
        self.commit("change value")
        tree = self.scratch / "example-slug"
        self.write("widget/private_test.go", PRIVATE_TEST, root=tree)
        run = ("-run", "^TestPrivateValue$", "-v")

        branch = self.run_script("--out", str(self.scratch / "out-branch"), "--tree", str(tree))
        self.assertEqual(branch.returncode, 0, branch.stderr)
        passed = self.go_test(self.repo, "-overlay", branch.stdout.strip(), *run)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("--- PASS: TestPrivateValue", passed.stdout)

        base = self.run_script("--out", str(self.scratch / "out-base"), "--base", self.base, "--tree", str(tree))
        self.assertEqual(base.returncode, 0, base.stderr)
        failed = self.go_test(self.repo, "-overlay", base.stdout.strip(), *run)
        self.assertNotEqual(failed.returncode, 0, failed.stdout)
        self.assertIn("--- FAIL: TestPrivateValue", failed.stdout)
        self.assertIn("private: Value() = 1, want 2", failed.stdout)

        without = self.go_test(self.repo, *run)
        self.assertEqual(without.returncode, 0, without.stdout + without.stderr)
        self.assertNotIn("TestPrivateValue", without.stdout)
        self.assertEqual(self.git("status", "--porcelain"), "")

    @unittest.skipIf(shutil.which("go") is None, "go is not installed")
    def test_go_test_embeds_files_at_their_base_state(self):
        self.write("widget/inputs.go", EMBED_SOURCE)
        self.write("widget/inputs_test.go", EMBED_TEST)
        self.write("widget/data.txt", "base\n")
        self.write("widget/removed.txt", "removed\n")
        self.commit("embedded inputs")
        base = self.git("rev-parse", "HEAD").strip()
        self.write("widget/data.txt", "changed\n")
        (self.repo / "widget/removed.txt").unlink()
        self.commit("branch inputs")
        self.write("widget/added.txt", "added\n")
        run =("-run", "^TestInputs$", "-v")
        self.assertEqual(self.go_test(self.repo, *run).returncode, 0)

        overlay = self.run_script("--out", str(self.out), "--base", base)
        self.assertEqual(overlay.returncode, 0, overlay.stderr)
        result = self.go_test(self.repo, "-overlay", overlay.stdout.strip(), *run)

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Inputs() = data.txt=base,removed.txt=removed, want", result.stdout)
        passed = self.go_test(self.repo, *run)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)


if __name__ == "__main__":
    unittest.main()
