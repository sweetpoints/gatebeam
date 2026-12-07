"""list-ready-work.py lists the open ready-for-agent GitHub issues that have no open blocker and the agent-ready
local tickets, ready or blocked, reading the main checkout's .scratch from any of its worktrees."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name('list-ready-work.py')
LIST = ('api', '--paginate', '--slurp', 'repos/{owner}/{repo}/issues?state=open&labels=ready-for-agent&per_page=100')

# Logs each request with its working directory, prints the answer that $FAKE_GH_ANSWERS holds
# for its arguments joined by spaces, and fails any other request.
FAKE_GH = '''#!%s
import json, os, sys
key = ' '.join(sys.argv[1:])
with open(os.environ['FAKE_GH_LOG'], 'a') as log:
    log.write(json.dumps({'args': key, 'cwd': os.path.realpath(os.getcwd())}) + '\\n')
with open(os.environ['FAKE_GH_ANSWERS']) as answers:
    answer = json.load(answers).get(key)
if answer is None:
    sys.stderr.write('fake gh: no answer for: %%s\\n' %% key)
    sys.exit(1)
sys.stdout.write(json.dumps(answer))
''' % sys.executable


def issue(number, title, body='', blocked_by=None, pull_request=False):
    item = {'number': number, 'title': title, 'body': body, 'state': 'open'}
    if blocked_by is not None:
        # GitHub counts open blockers in blocked_by and closed ones too in total_blocked_by.
        item['issue_dependencies_summary'] = {'blocked_by': blocked_by, 'total_blocked_by': blocked_by + 1,
                                              'blocking': 0, 'total_blocking': 0}
    if pull_request:
        item['pull_request'] = {'url': 'https://example.invalid/pulls/%d' % number}
    return item


def ticket_text(title, *header, body=''):
    """A ticket file: the title, a blank line, the header lines, then a brief and BODY."""
    return '# %s\n\n%s\n\n## What to build\n\nThe change.\n%s' % (title, '\n'.join(header), body)


class ReadyWork(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(os.path.realpath(temp.name))
        self.stubs = self.temp / 'bin'
        self.stubs.mkdir()
        (self.stubs / 'gh').write_text(FAKE_GH)
        (self.stubs / 'gh').chmod(0o755)
        self.log = self.temp / 'gh.log'
        self.main = self.temp / 'main'
        self.main.mkdir()
        self.git('init', '-q', '-b', 'main')
        with open(self.main / '.git/info/exclude', 'a') as exclude:
            exclude.write('.scratch/\n')
        (self.main / 'docs').mkdir()
        (self.main / 'docs/readme.md').write_text('Widgets.\n')
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'Add the readme')
        self.worktree = self.temp / 'worktree'
        self.git('worktree', 'add', '-q', '-b', 'work', str(self.worktree))

    def environment(self):
        # Keep the caller's git configuration and any enclosing hook's repository out.
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        env.update(PATH='%s:%s' % (self.stubs, os.environ['PATH']), GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM='1', GIT_CEILING_DIRECTORIES=str(self.temp),
                   GIT_AUTHOR_NAME='Example', GIT_AUTHOR_EMAIL='example@example.invalid',
                   GIT_COMMITTER_NAME='Example', GIT_COMMITTER_EMAIL='example@example.invalid',
                   FAKE_GH_LOG=str(self.log), FAKE_GH_ANSWERS=str(self.temp / 'answers.json'))
        return env

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.main, env=self.environment(), check=True, capture_output=True)

    def write_ticket(self, folder, name, text, root=None):
        path = (root or self.main) / '.scratch' / folder / 'issues' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run_script(self, *args, answers=None, cwd=None):
        """(exit status, stdout, stderr, the gh requests as (arguments, working directory))."""
        (self.temp / 'answers.json').write_text(json.dumps({' '.join(key): value
                                                            for key, value in (answers or {}).items()}))
        env = self.environment()
        self.assertEqual(shutil.which('gh', path=env['PATH']), str(self.stubs / 'gh'),
                         'the fake gh would not run; refusing to reach the real one')
        result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd or self.worktree,
                                env=env, capture_output=True, text=True)
        requests = []
        if self.log.exists():
            requests = [(entry['args'], entry['cwd']) for entry in map(json.loads, self.log.read_text().splitlines())]
            self.log.unlink()
        return result.returncode, result.stdout, result.stderr, requests

    def test_local_tickets_follow_the_agent_ready_header_rule(self):
        self.write_ticket('widgets', '01-add-widget-export.md', ticket_text(
            'Add a widget export', '**Category:** enhancement', '**Status:** ready-for-agent   ',
            body='\nBlocked by: 03\n'))
        self.write_ticket('widgets', '02-rename-widget-store.md', ticket_text(
            'Rename the widget store', '**Status:** ready-for-agent', '**Fixed in:** 1a2b3c4d'))
        self.write_ticket('widgets', '03-pick-widget-colours.md', ticket_text(
            'Pick the widget colours', '**Status:** ready-for-human'))
        self.write_ticket('widgets', '04-sort-widget-list.md', ticket_text(
            'Sort the widget list', '**Status:** needs-triage',
            body='\n## Comments\n\n**Status:** ready-for-agent\n'))
        self.write_ticket('widgets', '05-trim-widget-names.md', ticket_text(
            'Trim widget names', '**Status:** ready-for-agent once the names settle'))
        self.write_ticket('widgets', 'notes.md', '**Status:** ready-for-agent\n')
        (self.main / '.scratch/route-map').mkdir()
        (self.main / '.scratch/route-map/map.md').write_text('# Route map\n')
        self.write_ticket('route-map', '01-which-widget-format.md', ticket_text(
            'Which widget format', '**Wayfinder type:** research', '**Wayfinder status:** claimed'))
        # A worktree's own .scratch is not the one the tickets live in.
        self.write_ticket('widgets', '06-copy-in-a-worktree.md', ticket_text(
            'A copy in a worktree', '**Status:** ready-for-agent'), root=self.worktree)

        status, out, err, requests = self.run_script('--local', cwd=self.worktree / 'docs')
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out, 'widgets/01 Add a widget export\nwidgets/notes notes.md\n')
        self.assertEqual(requests, [])

    def test_local_blocked_by_entries_resolve_against_tickets_of_the_same_folder(self):
        self.write_ticket('widgets', '01-add-widget-export.md', ticket_text(
            'Add a widget export', '**Status:** ready-for-agent', '**Fixed in:** 1a2b3c4d'))
        self.write_ticket('widgets', '02-pick-widget-colours.md', ticket_text(
            'Pick the widget colours', '**Status:** ready-for-human'))
        self.write_ticket('widgets', '03-sort-widget-list.md', ticket_text(
            'Sort the widget list', '**Status:** ready-for-agent', '**Blocked by:** 01'))
        self.write_ticket('widgets', '04-rename-widget-store.md', ticket_text(
            'Rename the widget store', '**Status:** ready-for-agent',
            'Blocked by: 1, 02 (waits on the naming, and the layout, decisions)'))
        self.write_ticket('widgets', '05-trim-widget-names.md', ticket_text(
            'Trim widget names', '**Status:** ready-for-agent',
            '**Blocked by:** each step waits for the next widget release'))
        self.write_ticket('widgets', '06-group-widgets.md', ticket_text(
            'Group widgets', '**Status:** ready-for-agent', 'Blocked by: 01', 'Blocked by: 07, 09'))
        self.write_ticket('widgets', '07-widget-notes.md', ticket_text('Widget notes', '**Category:** enhancement'))
        self.write_ticket('widgets', '08-label-widgets.md', ticket_text(
            'Label widgets', '**Status:** ready-for-agent', '\tBlocked by: 02'))
        self.write_ticket('gadgets', '01-paint-the-gadget.md', ticket_text(
            'Paint the gadget', '**Status:** ready-for-human'))
        self.write_ticket('gadgets', '02-ship-the-gadget.md', ticket_text(
            'Ship the gadget', '**Status:** ready-for-agent', 'Blocked by: 01'))

        status, out, err, requests = self.run_script('--local')
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out.splitlines(), [
            'widgets/03 Sort the widget list (Blocked by: 01 Fixed in 1a2b3c4d)',
            'blocked gadgets/02 Ship the gadget (Blocked by: 01 open: ready-for-human)',
            'blocked widgets/04 Rename the widget store (Blocked by: 01 Fixed in 1a2b3c4d, 02 open: ready-for-human)',
            'blocked widgets/05 Trim widget names (Blocked by: each step waits for the next widget release)',
            'blocked widgets/06 Group widgets (Blocked by: 01 Fixed in 1a2b3c4d, 07 open: no status, 09 not found)',
            'blocked widgets/08 Label widgets (Blocked by: 02 open: ready-for-human)',
        ])
        self.assertEqual(requests, [])

    def test_github_lists_open_ready_issues_without_an_open_blocker(self):
        self.write_ticket('widgets', '01-add-widget-export.md', ticket_text(
            'Add a widget export', '**Status:** ready-for-agent'))
        answers = {
            # GitHub gives the newest issues first.
            LIST: [
                [issue(16, 'Sort widgets by name', 'Mentions #21 outside a Blocked by line.')],
                [issue(15, 'Tag widgets', pull_request=True),
                 issue(14, 'Rename the widget store', 'The store moves.\n\n  **Blocked by:** #20, #21\n'),
                 issue(13, 'Paginate the widget list', 'Blocked by: #20\n\nThe list needs pages.'),
                 issue(12, 'Cache widget thumbnails', blocked_by=1),
                 issue(11, 'Export widgets as CSV', 'Widgets need a CSV export.', blocked_by=0)],
            ],
            ('api', 'repos/{owner}/{repo}/issues/20'): {'number': 20, 'state': 'closed'},
            ('api', 'repos/{owner}/{repo}/issues/21'): {'number': 21, 'state': 'open'},
        }

        status, out, err, requests = self.run_script('--github', answers=answers)
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out, '#11 Export widgets as CSV\n#13 Paginate the widget list\n#16 Sort widgets by name\n')
        self.assertCountEqual([args for args, _ in requests], [' '.join(key) for key in answers])
        self.assertEqual({cwd for _, cwd in requests}, {str(self.main)})

    def test_a_default_run_lists_github_issues_then_ready_then_blocked_local_tickets(self):
        self.write_ticket('widgets', '01-add-widget-export.md', ticket_text(
            'Add a widget export', '**Status:** ready-for-human'))
        self.write_ticket('widgets', '02-sort-widget-list.md', ticket_text(
            'Sort the widget list', '**Status:** ready-for-agent', 'Blocked by: 01'))
        self.write_ticket('widgets', '03-trim-widget-names.md', ticket_text(
            'Trim widget names', '**Status:** ready-for-agent'))
        answers = {LIST: [[issue(11, 'Export widgets as CSV')]]}

        status, out, err, requests = self.run_script(answers=answers)
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out.splitlines(), [
            '#11 Export widgets as CSV',
            'widgets/03 Trim widget names',
            'blocked widgets/02 Sort the widget list (Blocked by: 01 open: ready-for-human)',
        ])
        self.assertEqual([args for args, _ in requests], [' '.join(LIST)])

    def test_a_failed_blocker_lookup_leaves_out_only_the_issue_that_names_it_and_exits_1(self):
        answers = {
            LIST: [[issue(13, 'Archive old widgets', 'Blocked by: #20'),
                    issue(12, 'Count widgets', 'Blocked by: #99'),
                    issue(11, 'Export widgets as CSV')]],
            ('api', 'repos/{owner}/{repo}/issues/20'): {'number': 20, 'state': 'closed'},
        }

        status, out, err, requests = self.run_script('--github', answers=answers)
        self.assertEqual(status, 1)
        self.assertEqual(out, '#11 Export widgets as CSV\n#13 Archive old widgets\n')
        self.assertIn('list-ready-work.py: #12 left out: ', err)
        self.assertIn('fake gh: no answer for: api repos/{owner}/{repo}/issues/99', err)
        self.assertCountEqual([args for args, _ in requests],
                              [' '.join(LIST), 'api repos/{owner}/{repo}/issues/20', 'api repos/{owner}/{repo}/issues/99'])

    def test_a_failed_issue_list_request_still_lists_local_tickets_and_exits_1(self):
        self.write_ticket('widgets', '01-add-widget-export.md', ticket_text(
            'Add a widget export', '**Status:** ready-for-agent'))

        status, out, err, requests = self.run_script()
        self.assertEqual(status, 1)
        self.assertEqual(out, 'widgets/01 Add a widget export\n')
        self.assertIn('fake gh: no answer for: %s' % ' '.join(LIST), err)
        self.assertEqual([args for args, _ in requests], [' '.join(LIST)])

    def test_outside_a_repository_it_exits_2_without_asking_github(self):
        outside = self.temp / 'outside'
        outside.mkdir()
        status, out, err, requests = self.run_script(cwd=outside)
        self.assertEqual((status, out, requests), (2, '', []))
        self.assertIn('list-ready-work.py: ', err)


if __name__ == '__main__':
    unittest.main()
