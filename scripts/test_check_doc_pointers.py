"""check-doc-pointers.py finds the pointers in the tracked markdown files whose label is no heading or bold lead-in of
the file they point to."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name('check-doc-pointers.py')
SPEC = importlib.util.spec_from_file_location('check_doc_pointers', SCRIPT)
pointers_script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pointers_script)

GUIDE = '''# Guide

## Setup

1. **First step.** Install it.

- **Run it.** Start it.
- **Stop it**: end it.
- **Clean up:** remove it.
- **Publish** a release.

**Deploy**: ship it.

```sh
## Not a heading
```
'''


class Repository:
    """A git repository in a temporary directory whose files are in the index."""

    def __init__(self, directory):
        self.root = Path(directory)
        self.git('init', '-q')

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, text=True).stdout

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.git('add', '-A')


class Check(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.repo = Repository(self.directory.name)
        self.repo.write('docs/guide.md', GUIDE)

    def tearDown(self):
        self.directory.cleanup()

    def run_check(self):
        """main() on the repository; return its exit code and the lines it printed."""
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = pointers_script.main([], root=self.repo.root)
        return code, output.getvalue().splitlines()

    def test_a_cross_file_pointer_resolves_to_a_heading_or_a_bold_lead_in(self):
        self.repo.write('notes.md', 'See `docs/guide.md`, **Setup**, and `docs/guide.md`, **First step**.\n'
                                    'Also `docs/guide.md`, **Run it**, `docs/guide.md`, **Stop it**,\n'
                                    '`docs/guide.md`, **Clean up**, `docs/guide.md`, **Publish**, `docs/guide.md`, **Deploy**,\n'
                                    'and `docs/guide.md`, **Guide**.\n')
        self.assertEqual(self.run_check(), (0, []))

    def test_a_heading_label_leaves_out_its_closing_hashes(self):
        self.repo.write('docs/guide.md', GUIDE + '\n## Teardown ##\n')
        self.repo.write('notes.md', 'See `docs/guide.md`, **Teardown**.\n')
        self.assertEqual(self.run_check(), (0, []))

    def test_each_label_of_a_chained_cross_file_pointer_must_exist(self):
        self.repo.write('notes.md', 'See `docs/guide.md`, **Setup**, **Run it**.\n')
        self.assertEqual(self.run_check(), (0, []))
        self.repo.write('notes.md', 'Intro.\n\nSee `docs/guide.md`, **Setup**, **Teardown**.\n')
        self.assertEqual(self.run_check(), (1, ['notes.md:3: **Teardown** not found in docs/guide.md']))

    def test_a_cross_file_pointer_to_a_missing_label_or_an_untracked_or_missing_file_is_reported(self):
        self.repo.write('notes.md', 'See `docs/guide.md`, **Install**.\nSee `docs/gone.md`, **Setup**.\nSee `draft.md`, **Setup**.\n')
        (self.repo.root / 'draft.md').write_text('## Setup\n')
        self.assertEqual(self.run_check(), (1, ['notes.md:1: **Install** not found in docs/guide.md',
                                                'notes.md:2: **Setup** not found in docs/gone.md',
                                                'notes.md:3: **Setup** not found in draft.md']))

    def test_text_that_is_neither_a_heading_nor_a_lead_in_does_not_resolve_a_label(self):
        self.repo.write('notes.md', 'See `docs/guide.md`, **Not a heading**.\n'
                                    'See `docs/guide.md`, **Install it**.\n')
        self.repo.write('docs/guide.md', GUIDE + '\nThen **Install it** by hand.\n')
        self.assertEqual(self.run_check(), (1, ['notes.md:1: **Not a heading** not found in docs/guide.md',
                                                'notes.md:2: **Install it** not found in docs/guide.md']))

    def test_a_same_file_pointer_resolves_below_or_above_it(self):
        self.repo.write('notes.md', '# Notes\n\nSee **Later** below.\n\n## Later\n\n- **Earlier.** Text.\n\n'
                                    'See **Earlier** above.\n')
        self.assertEqual(self.run_check(), (0, []))

    def test_a_same_file_pointer_to_a_label_on_the_other_side_or_nowhere_is_reported(self):
        self.repo.write('notes.md', '## Later\n\nSee **Later** below.\nSee **Earlier** above.\n\n- **Earlier.** Text.\n'
                                    'See **Nowhere** below.\n')
        self.assertEqual(self.run_check(), (1, ['notes.md:3: **Later** below not found in notes.md',
                                                'notes.md:4: **Earlier** above not found in notes.md',
                                                'notes.md:7: **Nowhere** below not found in notes.md']))

    def test_below_or_above_after_a_cross_file_label_does_not_make_it_a_same_file_pointer(self):
        self.repo.write('notes.md', 'See `docs/guide.md`, **Setup** below.\n'
                                    'See `docs/guide.md`, **Setup**, **Run it** above.\n')
        self.assertEqual(self.run_check(), (0, []))

    def test_a_pointer_may_name_a_file_in_the_web_or_vendored_trees(self):
        self.repo.write('web/README.md', '## Build\n')
        self.repo.write('tools/vendor/lib/README.md', '## Usage\n')
        self.repo.write('notes.md', 'See `web/README.md`, **Build**, and `tools/vendor/lib/README.md`, **Usage**.\n')
        self.assertEqual(self.run_check(), (0, []))

    def test_pointers_in_fenced_code_untracked_files_and_the_web_and_vendored_trees_are_not_checked(self):
        self.repo.write('notes.md', '```markdown\nSee `docs/guide.md`, **Install**.\n```\n')
        self.repo.write('web/README.md', 'See `docs/guide.md`, **Install**.\n')
        self.repo.write('tools/vendor/lib/README.md', 'See `docs/guide.md`, **Install**.\n')
        self.repo.write('ui/node_modules/lib/README.md', 'See `docs/guide.md`, **Install**.\n')
        (self.repo.root / 'draft.md').write_text('See `docs/guide.md`, **Install**.\n')
        self.assertEqual(self.run_check(), (0, []))


class RepositoryDocs(unittest.TestCase):
    def test_every_pointer_in_the_tracked_docs_resolves(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = pointers_script.main([])
        self.assertEqual(code, 0, output.getvalue())


if __name__ == '__main__':
    unittest.main()
