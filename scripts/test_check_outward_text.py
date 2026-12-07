"""check-outward-text.py and the .githooks block private text on a branch marked as closing an embargoed flaw, and stay silent elsewhere."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/check-outward-text.py'
HOOKS = ROOT / '.githooks'
SLUG = 'example-slug'
BRANCH = 'feature/widget'
FINDING = 'layer1 (?<![-\\[])\\bF\\d{1,3}\\b: '
BASE_FILES = {
    'base.go': 'package widget\n\nconst greeting = "present-in-base-literal"\n',
    'notes.py': 'def run():\n    """Run the widget.\n\n    It retries.\n    """\n    return 1\n',
}


def environment(**extra):
    # Keep the caller's git configuration and any enclosing hook's repository out.
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_') and key != 'OUTWARD_ALLOW'}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
               GIT_AUTHOR_NAME='Example', GIT_AUTHOR_EMAIL='example@example.invalid',
               GIT_COMMITTER_NAME='Example', GIT_COMMITTER_EMAIL='example@example.invalid', **extra)
    return env


class OutwardTextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / 'repo'
        self.repo.mkdir()
        self.git('init', '-q', '-b', 'main')
        self.write({'.git/info/exclude': '.scratch/\n.githooks/\nscripts/\n'})
        self.commit('Add the widget', BASE_FILES)
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
        self.git('switch', '-q', '-c', BRANCH)
        self.scratch = self.repo / '.scratch' / SLUG

    def git(self, *args, cwd=None, check=True, **env):
        result = subprocess.run(['git', *args], cwd=cwd or self.repo, env=environment(**env), capture_output=True, text=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def head(self):
        return self.git('rev-parse', 'HEAD').stdout.strip()

    def write(self, files, root=None):
        for name, text in files.items():
            path = (root or self.repo) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self, message, files=None, cwd=None):
        self.write(files or {}, cwd)
        self.git('add', '-A', cwd=cwd)
        self.git('commit', '-q', '--allow-empty', '-m', message, cwd=cwd)

    def mark(self, branch=BRANCH, cwd=None):
        """Mark the branch, with an outward-terms.txt that holds no terms unless a test wrote one."""
        self.git('config', 'branch.%s.embargo' % branch, SLUG, cwd=cwd)
        if not (self.scratch / 'outward-terms.txt').exists():
            self.private({'outward-terms.txt': '# no private terms\n'})

    def private(self, files):
        self.write(files, self.scratch)

    def extend_base(self, files):
        """Commit files and make that commit origin/main, the base of the default range."""
        self.commit('Add more widgets', files)
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')

    def check(self, *args, cwd=None, **env):
        result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd or self.repo,
                                env=environment(**env), capture_output=True, text=True)
        return result.returncode, result.stdout.splitlines(), result.stderr

    def file(self, name, text):
        path = Path(self.temp.name) / name
        path.write_text(text)
        return str(path)

    def assert_blocked(self, result, *expected):
        status, lines, stderr = result
        self.assertEqual(status, 1, (lines, stderr))
        for fragment in expected:
            self.assertTrue(any(fragment in line for line in lines), (fragment, lines))

    def assert_clean(self, result):
        status, lines, stderr = result
        self.assertEqual((status, lines), (0, []), stderr)

    # Engagement

    def test_an_unmarked_branch_is_not_scanned(self):
        self.commit('Tighten limits\n\nSee .scratch/notes/plan.md')
        self.assertEqual(self.check(), (0, [], ''))
        message = self.file('message', 'Fix F12, see .scratch/notes/plan.md\n')
        note = 'branch %s is not marked (branch.%s.embargo); nothing scanned' % (BRANCH, BRANCH)
        for args in (('--message', message), ('--staged',), ('--text', message), ('--range', 'main..HEAD')):
            with self.subTest(args=args):
                status, lines, stderr = self.check(*args)
                self.assertEqual((status, lines), (0, []))
                self.assertIn(note, stderr)
                self.assertEqual(self.check('--quiet', *args), (0, [], ''))

    def test_detached_head_and_a_missing_base_on_an_unmarked_branch_stay_silent(self):
        self.commit('Fix F12')
        message = self.file('message', 'Fix F12\n')
        self.git('switch', '-q', '--detach')
        self.assertEqual(self.check(), (0, [], ''))
        self.assertEqual(self.check('--quiet', '--message', message), (0, [], ''))
        status, lines, stderr = self.check('--message', message)
        self.assertEqual((status, lines), (0, []))
        self.assertIn('no branch is checked out; nothing scanned', stderr)
        self.install_hooks()
        status, output, committed = self.hook_commit('Fix F12', {'limit.go': 'package widget\n\n// Closes F12.\n'})
        self.assertEqual((status, committed), (0, True), output)
        self.assertNotIn('outward', output)
        self.git('switch', '-q', BRANCH)
        self.git('update-ref', '-d', 'refs/remotes/origin/main')
        self.assertEqual(self.check(), (0, [], ''))
        self.assertEqual(self.check('--quiet', '--range', 'main..HEAD'), (0, [], ''))
        status, output, committed = self.hook_commit('Fix F12', {'limit.go': 'package widget\n\n// Closes F13.\n'})
        self.assertEqual((status, committed), (0, True), output)
        self.assertNotIn('outward', output)
        self.assertEqual(self.pre_push('refs/heads/%s %s refs/heads/%s %s' % (BRANCH, self.head(), BRANCH, '0' * 40)),
                         (0, '', ''))

    def test_force_scans_an_unmarked_branch_with_public_patterns_only(self):
        text = self.file('pr.md', 'Fix F12\nBound widgetlock retries\n')
        for terms in (True, False):
            with self.subTest(terms=terms):
                if terms:
                    self.private({'outward-terms.txt': 'widgetlock\n'})
                else:
                    shutil.rmtree(self.repo / '.scratch')
                status, lines, stderr = self.check('--force', '--text', text)
                self.assertEqual(status, 1, stderr)
                self.assertEqual(len(lines), 1, lines)
                self.assertIn('pr.md:1: layer1 ', lines[0])

    def test_a_marked_branch_without_its_private_terms_exits_2(self):
        self.git('config', 'branch.%s.embargo' % BRANCH, SLUG)
        text = self.file('pr.md', 'Bound widget retries\n')
        for args in ((), ('--text', text)):
            with self.subTest(args=args):
                status, lines, stderr = self.check(*args)
                self.assertEqual((status, lines), (2, []))
                self.assertIn('%s does not exist' % Path('.scratch', SLUG), stderr)
        self.scratch.mkdir(parents=True)
        status, _, stderr = self.check()
        self.assertEqual(status, 2)
        self.assertIn('%s does not exist' % Path('.scratch', SLUG, 'outward-terms.txt'), stderr)
        # A mistyped slug does not fall back to layer 1 alone.
        self.private({'outward-terms.txt': 'widgetlock\n'})
        self.assertEqual(self.check()[0], 0)
        self.git('config', 'branch.%s.embargo' % BRANCH, 'example-slgu')
        status, _, stderr = self.check()
        self.assertEqual(status, 2)
        self.assertIn('%s does not exist' % Path('.scratch', 'example-slgu'), stderr)

    # Layer 1

    def test_a_scratch_path_in_a_commit_message_is_blocked(self):
        self.mark()
        self.commit('Tighten limits\n\nDetails in .scratch/notes/plan.md')
        status, lines, stderr = self.check()
        self.assert_blocked((status, lines, stderr), ':3: layer1 \\.scratch/: Details in .scratch/notes/plan.md')
        self.assertTrue(lines[0].startswith('commit '), lines)
        self.assertIn('OUTWARD_ALLOW', stderr)

    def test_a_finding_id_in_a_go_comment_is_blocked(self):
        self.mark()
        self.commit('Bound widget retries', {'limit.go': 'package widget\n\n// Closes F12 by bounding retries.\nfunc limit() {}\n'})
        self.assert_blocked(self.check(), 'limit.go:3: ' + FINDING + 'Closes F12 by bounding retries.')

    def test_a_hex_character_class_is_not_a_finding_id(self):
        self.mark()
        self.commit('Validate widget digests', {
            'digest.go': 'package widget\n\nvar digest = regexp.MustCompile("^[a-fA-F0-9]{64}$")\n'
                         '// Digits come from [A-F0-9] or [F0-F9].\n',
            'digest.md': 'A digest matches `[a-fA-F0-9]{64}`.\n',
        })
        self.assert_clean(self.check())

    def test_a_ticket_reference_in_pull_request_text_is_blocked(self):
        self.mark()
        text = self.file('pr.md', 'Bound widget retries\n\nFixes ticket #42.\n')
        self.assert_blocked(self.check('--text', text), 'pr.md:3: layer1 ')

    def test_the_slug_is_blocked(self):
        self.mark()
        self.commit('Bound widget retries', {'limit.go': 'package widget\n\nconst name = "example-slug-runner"\n'})
        self.assert_blocked(self.check(), 'limit.go:3: layer1 slug example-slug: const name = "example-slug-runner"')

    def test_a_branch_name_with_a_ticket_reference_is_blocked(self):
        for branch in ('fix/ticket7-widget', 'fix/ticket-7-widget'):
            with self.subTest(branch=branch):
                self.git('switch', '-q', '-c', branch, 'main')
                self.mark(branch)
                self.assert_blocked(self.check(), 'branch:1: layer1 ')

    def test_public_patterns_skip_identifiers_and_private_terms_read_whole_lines(self):
        self.mark()
        self.private({'outward-terms.txt': 'widgetflood\n'})
        self.commit('Read the widget count', {
            'count.go': 'package widget\n\nfunc count(rows Rows) (n int) {\n\tif err := rows.Scan(&n); err != nil {\n'
                        '\t\treturn keys.F12\n\t}\n\treturn n\n}\n',
            'limit_test.go': 'package widget\n\nfunc TestWidgetfloodStaysBounded(t *testing.T) {}\n',
            'guard.go': 'package widget\n\n// The widgetflood guard.\n',
            'cleanup.sh': '#!/bin/sh\ndocker rm -f example-slug-x\n',
        })
        commit = self.head()[:12]
        status, lines, _ = self.check()
        self.assertEqual(status, 1)
        self.assertEqual(sorted(lines), [
            '%s:cleanup.sh:2: layer1 slug example-slug: docker rm -f example-slug-x' % commit,
            '%s:guard.go:3: layer2 widgetflood: // The widgetflood guard.' % commit,
            '%s:limit_test.go:3: layer2 widgetflood: func TestWidgetfloodStaysBounded(t *testing.T) {}' % commit,
        ])

    def test_lines_inside_an_existing_multiline_string_are_read(self):
        self.mark()
        self.commit('Explain retries', {'notes.py': BASE_FILES['notes.py'].replace('    It retries.\n', '    It retries.\n    See F12.\n')})
        self.assert_blocked(self.check(), 'notes.py:5: layer1 ')

    def test_key_value_files_give_public_patterns_their_values_and_private_terms_whole_lines(self):
        self.mark()
        self.private({'outward-terms.txt': 'widgetflood\n'})
        self.commit('Configure the widget', {'config.yaml': 'ticket_7_limit: 5\nwidgetflood_limit: 3\nsteps:\n'
                                                            '  - name: Run ticket 7 checks\n'})
        commit = self.head()[:12]
        status, lines, _ = self.check()
        self.assertEqual(status, 1)
        self.assertEqual(lines, ['%s:config.yaml:2: layer2 widgetflood: widgetflood_limit: 3' % commit,
                                 '%s:config.yaml:4: layer1 (?i)\\btickets?[\\s_-]*#?\\d+: Run ticket 7 checks' % commit])

    # Sources

    def test_text_a_later_commit_removes_is_still_read(self):
        self.mark()
        self.commit('Bound widget retries', {'limit.go': 'package widget\n\n// Closes F12.\nfunc limit() {}\n'})
        added = self.head()[:12]
        self.commit('Trim a comment', {'limit.go': 'package widget\n\nfunc limit() {}\n'})
        status, lines, _ = self.check()
        self.assertEqual((status, lines), (1, ['%s:limit.go:3: %sCloses F12.' % (added, FINDING)]))

    def test_a_merge_resolution_is_read_once(self):
        self.mark()
        self.git('switch', '-q', '-c', 'feature/side')
        self.commit('Bound retries', {'retry.go': 'package widget\n\n// Bound retries; see CWE-400.\n'})
        side = self.head()[:12]
        self.git('switch', '-q', BRANCH)
        self.git('merge', '-q', '--no-ff', '--no-commit', 'feature/side')
        self.write({'retry.go': 'package widget\n\n// Bound retries; see CWE-400.\n// Closes F12.\n'})
        self.git('add', 'retry.go')
        self.git('commit', '-q', '-m', 'Merge the retry bound')
        status, lines, _ = self.check()
        self.assertEqual((status, sorted(lines)), (1, [
            '%s:retry.go:3: layer1 \\bCWE-\\d+\\b: Bound retries; see CWE-400.' % side,
            'retry.go:4: %sCloses F12.' % FINDING,
        ]))

    def test_added_copied_and_renamed_paths_are_read(self):
        self.mark()
        self.private({'outward-terms.txt': 'widgetflood\n'})
        self.write({'notes/ticket-42.txt': ''})
        self.git('mv', 'base.go', 'widgetflood.go')
        self.commit('Move the widget')
        commit = self.head()[:12]
        status, lines, _ = self.check()
        self.assertEqual((status, sorted(lines)), (1, [
            '%s:notes/ticket-42.txt:0: layer1 (?i)\\btickets?[\\s_-]*#?\\d+: notes/ticket-42.txt' % commit,
            '%s:widgetflood.go:0: layer2 widgetflood: widgetflood.go' % commit,
        ]))
        self.git('mv', 'notes.py', 'widgetflood_notes.py')
        self.write({'docs/F7.md': ''})
        self.git('add', 'docs/F7.md')
        status, lines, _ = self.check('--staged')
        self.assertEqual((status, sorted(lines)), (1, [
            'docs/F7.md:0: %sdocs/F7.md' % FINDING,
            'widgetflood_notes.py:0: layer2 widgetflood: widgetflood_notes.py',
        ]))

    # Layer 2

    def test_private_literal_and_regex_terms_are_blocked(self):
        self.mark()
        self.private({'outward-terms.txt': '# private terms\n\nwidgetlock\nre:sample-literal-\\d+\n'})
        self.commit('Bound WidgetLock retries', {'limit.go': 'package widget\n\n// matches sample-literal-123\n'})
        status, lines, _ = self.check()
        self.assert_blocked((status, lines, ''), ':1: layer2 widgetlock: Bound WidgetLock retries',
                            'limit.go:3: layer2 re:sample-literal-\\d+: // matches sample-literal-123')

    def test_private_terms_are_found_from_a_linked_worktree(self):
        self.private({'outward-terms.txt': 'widgetlock\n'})
        linked = Path(self.temp.name) / 'linked'
        self.git('worktree', 'add', '-q', '-b', 'feature/linked', str(linked), 'main')
        self.mark('feature/linked', cwd=linked)
        text = self.file('pr.md', 'Bound widgetlock retries\n')
        self.assert_blocked(self.check('--text', text, cwd=linked), 'pr.md:1: layer2 widgetlock')

    # Layer 3

    def test_a_copied_repro_literal_warns_without_blocking(self):
        self.mark()
        self.private({'repro/nested/limit_test.go': 'package widget\n\nconst probe = "sample-literal-123"\n'
                                                    'const known = "present-in-base-literal"\n'})
        files = {'limit_test.go': 'package widget\n\nvar fixture = "sample-literal-123"\nvar other = "present-in-base-literal"\n'}
        self.commit('Cover widget retries', files)
        status, lines, stderr = self.check()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(lines, ['warning: %s:limit_test.go:3: layer3 "sample-literal-123": sample-literal-123' % self.head()[:12]])
        # Staged changes are compared with the base tree too.
        self.write({'other_test.go': 'package widget\n\nvar again = "sample-literal-123"\n'})
        self.git('add', 'other_test.go')
        status, lines, _ = self.check('--staged')
        self.assertEqual((status, lines), (0, ['warning: other_test.go:3: layer3 "sample-literal-123": sample-literal-123']))

    def test_a_repro_literal_already_in_the_base_tree_does_not_warn(self):
        self.mark()
        self.private({'repro/limit_test.go': 'package widget\n\nconst known = "present-in-base-literal"\n'})
        self.commit('Cover widget greeting', {'greeting_test.go': 'package widget\n\nvar want = "present-in-base-literal"\n'})
        self.assert_clean(self.check())

    def test_a_word_of_a_private_identifier_warns_where_the_base_module_lacks_it(self):
        self.mark()
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        # "placeholder" and "holders" do not contain the word "holder".
        self.extend_base({'internal/modules/ledger/ledger.go': 'package ledger\n\n// Ledger rows for each widget.\n// A placeholder row.\n',
                          'internal/modules/registry/registry.go': 'package registry\n\n// Each holder registers once.\n'})
        self.commit('Count ledger rows', {'internal/modules/ledger/rows/holder_count.go':
                                          'package rows\n\n// Count each holder of a widget.\nfunc HolderCount() int { return 0 }\n'
                                          '// A placeholder for holders.\n'})
        source = '%s:internal/modules/ledger/rows/holder_count.go' % self.head()[:12]
        warning = 'warning: %s:%d: layer3 word "holder" from newHolderWidgetTag: %s'
        status, lines, stderr = self.check()
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % (source, 0, 'internal/modules/ledger/rows/holder_count.go'),
            warning % (source, 3, '// Count each holder of a widget.'),
            warning % (source, 4, 'func HolderCount() int { return 0 }'),
        ])), stderr)
        self.assert_clean(self.check(OUTWARD_ALLOW='(?i)holder'))

    def test_a_word_the_base_module_already_uses_does_not_warn(self):
        self.mark()
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.extend_base({'internal/modules/ledger/ledger.go': 'package ledger\n\n// One Holder per widget.\n'})
        self.commit('Count ledger rows', {'internal/modules/ledger/count.go':
                                          'package ledger\n\n// Count each holder.\nvar holderCount = 1\n'})
        self.assert_clean(self.check())

    def test_words_come_from_identifiers_of_two_or_more_parts_among_the_plain_terms(self):
        self.mark()
        self.private({'outward-terms.txt': 're:newHolderWidget\\d+\nGuardian\nlocker-keeper-tag\nward_warden_cap\ncapWardenTag\n'})
        self.commit('Guard the ledger', {'internal/modules/ledger/guard.go':
                                         'package ledger\n\n// A holder, guardian, locker keeper and warden.\n'})
        source = '%s:internal/modules/ledger/guard.go:3' % self.head()[:12]
        line = '// A holder, guardian, locker keeper and warden.'
        status, lines, _ = self.check()
        self.assertEqual((status, lines), (1, [
            '%s: layer2 Guardian: %s' % (source, line),
            'warning: %s: layer3 word "warden" from ward_warden_cap: %s' % (source, line),
        ]))

    def test_a_word_outside_a_module_is_compared_with_the_files_directly_in_its_directory(self):
        self.mark()
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.extend_base({'app/internal/modules/registry/registry.go': 'package registry\n\n// One holder per widget.\n',
                          'tools/registry/registry.go': 'package registry\n\n// Each holder registers once.\n'})
        added = 'package rows\n\n// Count each holder.\n'
        self.commit('Count rows', {'app/internal/modules/registry/store/rows.go': added,
                                   'tools/registry/rows.go': added,
                                   'tools/ledger/count.go': added,
                                   'tools/count.go': added,
                                   # A glob would match tools/registry/.
                                   'tools/[r]egistry/count.go': added,
                                   'NOTES.md': 'Count each holder.\n'})
        warning = 'warning: %s:%s:%d: layer3 word "holder" from newHolderWidgetTag: %s'
        head = self.head()[:12]
        status, lines, stderr = self.check()
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % (head, 'NOTES.md', 1, 'Count each holder.'),
            warning % (head, 'tools/[r]egistry/count.go', 3, '// Count each holder.'),
            warning % (head, 'tools/count.go', 3, '// Count each holder.'),
            warning % (head, 'tools/ledger/count.go', 3, '// Count each holder.'),
        ])), stderr)

    def test_message_text_and_branch_words_are_compared_with_the_whole_tree_when_the_change_touches_nothing(self):
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.git('switch', '-q', '-c', 'feature/holder-rows')
        self.mark('feature/holder-rows')
        text = self.file('pr.md', 'Count each holder\n')
        message = self.file('message', 'Count each holder\n')
        warning = 'warning: %s:1: layer3 word "holder" from newHolderWidgetTag: %s'
        status, lines, stderr = self.check('--text', text, '--message', message)
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % ('branch', 'feature/holder-rows'),
            warning % (message, 'Count each holder'),
            warning % (text, 'Count each holder'),
        ])), stderr)
        # The branch name is read for words only with --range or --text.
        self.assertEqual(self.check('--message', message), (0, [warning % (message, 'Count each holder')], ''))
        self.extend_base({'internal/modules/registry/registry.go': 'package registry\n\n// Each holder registers once.\n'})
        self.assert_clean(self.check('--text', text, '--message', message))

    def test_message_text_and_branch_words_are_compared_with_the_modules_the_change_touches(self):
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.extend_base({'internal/modules/ledger/ledger.go': 'package ledger\n\n// Widget rows.\n',
                          'internal/modules/registry/registry.go': 'package registry\n\n// Each holder registers once.\n'})
        self.git('switch', '-q', '-c', 'feature/holder-rows')
        self.mark('feature/holder-rows')
        text = self.file('pr.md', 'Count each holder\n')
        message = self.file('message', 'Count each holder\n')
        warning = 'warning: %s:1: layer3 word "holder" from newHolderWidgetTag: %s'
        self.write({'internal/modules/ledger/count.go': 'package ledger\n\n// Count rows.\n'})
        self.git('add', '-A')
        # Without a diff to scan, the index counts.
        self.assertEqual(self.check('--message', message), (0, [warning % (message, 'Count each holder')], ''))
        status, lines, stderr = self.check('--staged', '--text', text, '--message', message)
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % ('branch', 'feature/holder-rows'),
            warning % (message, 'Count each holder'),
            warning % (text, 'Count each holder'),
        ])), stderr)
        self.git('commit', '-q', '-m', 'Count rows')
        # Without a diff to scan, the commits since the base count too.
        status, lines, stderr = self.check('--branch', 'feature/holder-rows', '--text', text)
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % ('branch', 'feature/holder-rows'),
            warning % (text, 'Count each holder'),
        ])), stderr)
        self.write({'internal/modules/registry/rows.go': 'package registry\n\n// Count rows.\n'})
        self.git('add', '-A')
        self.assert_clean(self.check('--message', message))
        self.assert_clean(self.check('--staged', '--text', text, '--message', message))

    def test_words_in_commit_messages_and_identifiers_in_text_warn(self):
        self.mark()
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.extend_base({'internal/modules/ledger/ledger.go': 'package ledger\n\n// Widget rows.\n'})
        self.commit('Count each holder', {'internal/modules/ledger/count.go': 'package ledger\n\n// Count rows.\n'})
        text = self.file('pr.md', 'Adds `HolderCount`.\n')
        warning = 'warning: %s:1: layer3 word "holder" from newHolderWidgetTag: %s'
        status, lines, stderr = self.check('--range', 'origin/main..HEAD', '--text', text)
        self.assertEqual((status, sorted(lines)), (0, sorted([
            warning % ('commit ' + self.head()[:12], 'Count each holder'),
            warning % (text, 'Adds `HolderCount`.'),
        ])), stderr)

    def test_text_words_are_compared_with_the_start_of_the_range(self):
        self.mark()
        self.private({'outward-terms.txt': 'newHolderWidgetTag\n'})
        self.commit('Add the ledger', {'internal/modules/ledger/ledger.go': 'package ledger\n\n// Widget rows, one per holder.\n'})
        start = self.head()
        self.commit('Count rows', {'internal/modules/ledger/count.go': 'package ledger\n\n// Count each holder.\n'})
        text = self.file('pr.md', 'Count each holder\n')
        self.assert_clean(self.check('--range', start + '..HEAD', '--text', text))

    # Options

    def test_outward_allow_drops_a_hit_whose_whole_text_it_matches(self):
        self.mark()
        self.commit('Map the F12 key', {'keys.go': 'package widget\n\n// F12 toggles the panel.\n'})
        self.assertEqual(self.check()[0], 1)
        self.assert_clean(self.check(OUTWARD_ALLOW='F12'))
        self.assertEqual(self.check(OUTWARD_ALLOW='F1')[0], 1)

    def test_message_reads_comment_lines_above_the_scissors_line(self):
        self.mark()
        flagged = self.file('flagged', 'Bound widget retries\n\n# On branch: see .scratch/notes/plan.md\n')
        self.assert_blocked(self.check('--message', flagged), 'flagged:3: layer1 \\.scratch/')
        scissors = '%s ------------------------ >8 ------------------------\n'
        hash_cut = self.file('hash', 'Bound widget retries\n' + scissors % '#' + '+// F12\n')
        semicolon_cut = self.file('semicolon', 'Bound widget retries\n' + scissors % ';' + '+// F12\n')
        self.assert_clean(self.check('--message', hash_cut))
        self.assert_blocked(self.check('--message', semicolon_cut), 'semicolon:3: layer1 ')
        self.git('config', 'core.commentChar', 'auto')
        self.assert_clean(self.check('--message', semicolon_cut))
        self.git('config', 'core.commentChar', ';')
        self.assert_clean(self.check('--message', semicolon_cut))
        self.assert_blocked(self.check('--message', hash_cut), 'hash:3: layer1 ')

    def test_usage_errors_exit_2(self):
        self.mark()
        for args, env in ((('--range', 'main'), {}), (('--range', 'main..no-such-ref'), {}),
                          (('--text', '/nonexistent/pr.md'), {}), ((), {'OUTWARD_ALLOW': '('})):
            with self.subTest(args=args, env=env):
                self.assertEqual(self.check(*args, **env)[0], 2)

    # Hooks

    def install_hooks(self):
        shutil.copytree(HOOKS, self.repo / '.githooks')
        (self.repo / 'scripts').mkdir()
        shutil.copy2(SCRIPT, self.repo / 'scripts' / SCRIPT.name)
        self.git('config', 'core.hooksPath', '.githooks')

    def hook_commit(self, message, files):
        head = self.git('rev-parse', 'HEAD').stdout
        self.write(files)
        self.git('add', *files)
        result = self.git('commit', '-m', message, check=False)
        # Git sends a hook's stdout to its own stderr.
        return result.returncode, result.stdout + result.stderr, self.git('rev-parse', 'HEAD').stdout != head

    def pre_push(self, *lines):
        result = subprocess.run(['sh', '.githooks/pre-push', 'origin', 'example.invalid'], cwd=self.repo, env=environment(),
                                input=''.join(line + '\n' for line in lines), capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def add_remote(self):
        remote = Path(self.temp.name) / 'remote.git'
        self.git('init', '-q', '--bare', str(remote))
        self.git('remote', 'add', 'origin', str(remote))
        self.git('push', '-q', 'origin', 'main')

    def remote_branches(self):
        return sorted(line.split('\t')[1] for line in self.git('ls-remote', '--heads', 'origin').stdout.splitlines())

    def test_pre_commit_refuses_main_and_allows_a_branch(self):
        self.install_hooks()
        self.git('switch', '-q', 'main')
        status, output, committed = self.hook_commit('Add a widget note', {'a.txt': 'note\n'})
        self.assertFalse(committed)
        self.assertNotEqual(status, 0)
        self.assertIn('main takes changes only through a pull request', output)
        self.git('switch', '-q', BRANCH)
        status, output, committed = self.hook_commit('Add a widget note', {'a.txt': 'note\n'})
        self.assertEqual((status, committed), (0, True), output)
        self.assertNotIn('not marked', output)

    def test_pre_commit_blocks_private_text_staged_on_a_marked_branch(self):
        self.install_hooks()
        self.mark()
        status, output, committed = self.hook_commit('Bound widget retries', {'limit.go': 'package widget\n\n// Closes F12.\n'})
        self.assertFalse(committed)
        self.assertNotEqual(status, 0)
        self.assertIn('limit.go:3: layer1', output)

    def test_commit_msg_blocks_a_flagged_message_on_a_marked_branch(self):
        self.install_hooks()
        self.mark()
        status, output, committed = self.hook_commit('Fix ticket 12', {'a.txt': 'note\n'})
        self.assertFalse(committed)
        self.assertNotEqual(status, 0)
        self.assertIn('COMMIT_EDITMSG:1: layer1', output)
        # git commit -m keeps lines that start with #.
        status, output, committed = self.hook_commit('Bound widget retries\n\n# see ticket 12', {'a.txt': 'note\n'})
        self.assertFalse(committed)
        self.assertIn('COMMIT_EDITMSG:3: layer1', output)
        status, output, committed = self.hook_commit('Bound widget retries', {'a.txt': 'note\n'})
        self.assertEqual((status, committed), (0, True), output)

    def test_hooks_scan_a_rebase_of_a_marked_branch(self):
        self.commit('Bound widget retries', {'a.txt': 'note\n'})
        self.install_hooks()
        self.mark()
        # A reword that a hook refuses stops the rebase.
        result = self.git('rebase', '-i', 'main', check=False, GIT_SEQUENCE_EDITOR="sed -i.bak -e 's/^pick/reword/'",
                          GIT_EDITOR="echo 'Fix F12' >")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('COMMIT_EDITMSG:1: layer1', result.stdout + result.stderr)
        self.git('rebase', '--abort')
        self.assertEqual(self.git('log', '-1', '--format=%s').stdout.strip(), 'Bound widget retries')
        # A rebase stopped on a detached HEAD still scans new commits.
        self.assertNotEqual(self.git('rebase', '-x', 'false', 'main', check=False).returncode, 0)
        self.assertNotEqual(self.git('symbolic-ref', '-q', 'HEAD', check=False).returncode, 0)
        self.assert_blocked(self.check('--message', self.file('message', 'Fix F12\n')), 'message:1: layer1 ')
        status, output, committed = self.hook_commit('Fix F12', {'b.txt': 'note\n'})
        self.assertFalse(committed)
        self.assertIn('COMMIT_EDITMSG:1: layer1', output)
        status, output, committed = self.hook_commit('Bound widget retries', {'limit.go': 'package widget\n\n// Closes F12.\n'})
        self.assertFalse(committed)
        self.assertIn('limit.go:3: layer1', output)
        self.git('rebase', '--abort')

    def test_pre_push_scans_each_pushed_marked_branch(self):
        self.install_hooks()
        self.commit('Bound widget retries')
        clean = self.head()
        self.commit('Fix F12')
        flagged = self.head()
        zero = '0' * len(flagged)
        update = 'refs/heads/%s %s refs/heads/%s %s'
        self.assertEqual(self.pre_push(update % (BRANCH, flagged, BRANCH, zero))[0], 0)
        self.mark()
        status, stdout, _ = self.pre_push(update % (BRANCH, flagged, BRANCH, zero))
        self.assertEqual(status, 1)
        self.assertIn(':1: layer1 ', stdout)
        self.assertEqual(self.pre_push(update % (BRANCH, clean, BRANCH, zero))[0], 0)
        self.assertEqual(self.pre_push(update % (BRANCH, zero, BRANCH, flagged),
                                       'refs/tags/v1 %s refs/tags/v1 %s' % (flagged, zero))[0], 0)

    def test_pre_push_scans_a_push_of_the_checked_out_branch(self):
        self.commit('Fix F12')
        self.add_remote()
        self.install_hooks()
        self.mark()
        for spec in (('HEAD',), ('-u', 'HEAD'), ('@',), ('HEAD:refs/heads/published',)):
            with self.subTest(spec=spec):
                result = self.git('push', 'origin', *spec, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(':1: layer1 ', result.stdout + result.stderr)
        self.assertEqual(self.remote_branches(), ['refs/heads/main'])
        self.git('config', '--unset', 'branch.%s.embargo' % BRANCH)
        self.git('push', '-q', 'origin', 'HEAD')
        self.assertEqual(self.remote_branches(), ['refs/heads/%s' % BRANCH, 'refs/heads/main'])

    def test_pre_push_scans_the_published_branch_name(self):
        self.commit('Bound widget retries')
        self.add_remote()
        self.install_hooks()
        self.mark()
        result = self.git('push', 'origin', 'HEAD:refs/heads/fix/ticket-7-widget', check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('pushed-branch:1: layer1 ', result.stdout + result.stderr)
        self.git('push', '-q', 'origin', 'HEAD:refs/heads/widget-retries')
        self.git('push', '-q', 'origin', ':refs/heads/widget-retries')
        self.assertEqual(self.remote_branches(), ['refs/heads/main'])


if __name__ == '__main__':
    unittest.main()
