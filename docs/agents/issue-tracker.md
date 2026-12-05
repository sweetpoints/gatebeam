# Issue tracker: Hybrid (GitHub + local markdown)

This repo is public on GitHub, so route every item before publishing it.

## Routing rule: decide before publishing

- **Local `.scratch/`**: the item is embargoed (see `AGENTS.md`, Public repo): it describes or reveals a security weakness whose fix is not yet released. That covers security scan or audit output, exploit scenarios or reproductions, authorization bypasses, denial-of-service or resource-exhaustion vectors (including a performance bug an untrusted or low-privilege client can trigger), credential-exposure paths, and a fix whose description makes the flaw obvious.
- **GitHub**: everything else: features, ordinary bugs, refactors, docs, tooling.
- **Unsure → `.scratch/`.** Moving a ticket to GitHub later is safe; un-publishing an issue from this public repo is not (it may already be cached or indexed).
- **Apply the rule before every write that reaches GitHub**, not only when work starts: issue, comment, title, map edit, pushed branch. Keep one feature's spec and tickets in one place, but when work on a GitHub feature or effort uncovers an embargoed flaw, open a separate `.scratch/<feature-slug>/` for it. The GitHub side gets only text that passes this rule read on its own, with no mention of the private record.
- **Already public.** When an issue, PR or comment already on GitHub itself reveals an embargoed flaw (typically an outside report), write nothing more to it until the fix is released: no comment, label, assignee, state change, edit or close. Copy what you need into `.scratch/<feature-slug>/` with its `#number`, and tell the user, who decides whether to delete it or move it to a private advisory.
- **Blocked by embargoed work.** A ticket bound for GitHub that cannot start until an embargoed fix lands stays in that flaw's `.scratch/<feature-slug>/issues/`, with a `Blocked by:` line naming the local ticket. Publish it, with text that passes this rule on its own, only after that fix merges.
- **An embargoed item publishes nothing, by-products included.** Its research notes go to `.scratch/<feature-slug>/research/<name>.md`, its prototypes to `.scratch/<feature-slug>/prototypes/<name>/`, and a rejected or wontfix request stays in its `.scratch/` file instead of `.out-of-scope/`. This overrides any skill step that commits, pushes or writes to a tracked directory.

## GitHub conventions

Use the `gh` CLI for all operations.

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh api --method POST 'repos/{owner}/{repo}/issues/<parent>/sub_issues' -F sub_issue_id=<child-db-id>` (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top of the child body.
- **Comment on an issue**: `gh issue comment <number> --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: `gh issue close <number> --comment "..."`

## Local markdown conventions

- `.scratch/` is the main checkout's copy (`AGENTS.md` gives its path from a worktree). Git does not share ignored files with worktrees, and removing a worktree deletes its ignored files, so keep the one copy rather than creating a second `.scratch/`.
- Before writing the first file, confirm `git check-ignore -q` succeeds for that `.scratch/` path; if it fails, stop and tell the user.
- One feature per directory: `.scratch/<feature-slug>/`
- The spec is `.scratch/<feature-slug>/spec.md`
- Implementation issues are one file per ticket at `.scratch/<feature-slug>/issues/<NN>-<slug>.md`, numbered from `01`, never a single combined tickets file
- A ticket's header holds its triage roles: one `**Category:**` line and one `**Status:**` line (see `triage-labels.md` for the role strings). Any other status inside the file uses its own label, such as `**Brief status:**`.
- **Close**: when a ticket's fix merges to `main`, add a `**Fixed in:** <commit>` header line under its `**Status:**` line. A ticket with `**Fixed in:**` is done: it counts as resolved for `Blocked by` and is never listed as open work.
- Comments and conversation history append to the bottom of the file under a `## Comments` heading

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr` equivalents:

- **Read a PR**: `gh pr view <number> --comments` and `gh pr diff <number>` for the diff.
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Apply the routing rule, then create a GitHub issue or a new file under `.scratch/<feature-slug>/` (creating the directory if needed).

## When a skill says "fetch the relevant ticket"

`#<n>` is a GitHub issue: read it as in **Read an issue** above. A path, or an `NN` number inside a feature folder, is a local file: read the file at that path.

## Wayfinding operations

Used by `/wayfinder`. The routing rule picks the form for a whole effort: a security effort uses the local form, any other effort the GitHub form. It still applies to every ticket and answer a GitHub-form effort writes. `/triage` leaves wayfinder maps and tickets out of its buckets: GitHub issues labelled `wayfinder:*`, and every file in a `.scratch/` folder that holds `map.md`.

### GitHub form

The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Labels**: setup does not create the `wayfinder:*` labels, and `gh` rejects a `--label` that does not exist without creating the issue. Before the first map, create any that are missing (`gh` reports an existing one and moves on): `for t in map research prototype grilling task; do gh label create "wayfinder:$t" --color 5319E7; done`.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh api --method POST 'repos/{owner}/{repo}/issues/<child>/dependencies/blocked_by' -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh api 'repos/{owner}/{repo}/issues/<n>' --jq .id`, _not_ the `#number` or `node_id`). GitHub reports `issue_dependencies_summary.blocked_by` (open blockers only, the live gate). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Frontier query**: list the map's open children (`gh issue list --state open`, scoped to the map's sub-issues / task list), drop any with an open blocker (`issue_dependencies_summary.blocked_by > 0`, or an open issue in the `Blocked by` line) or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.

### Local form

The **map** is a file with one **child** file per ticket.

- **Map**: `.scratch/<effort>/map.md` (the Notes / Decisions-so-far / Fog body). An effort gets a folder of its own, separate from any feature folder holding triage tickets.
- **Child ticket**: `.scratch/<effort>/issues/NN-<slug>.md`, numbered from `01`, with the question in the body. A `**Wayfinder type:**` line records the ticket type (`research`/`prototype`/`grilling`/`task`); a `**Wayfinder status:**` line records `claimed`/`resolved`. Wayfinder tickets carry no triage `**Status:**` line.
- **Blocking**: a `Blocked by: NN, NN` line near the top. A ticket is unblocked when every file it lists is `resolved`.
- **Frontier**: scan `.scratch/<effort>/issues/` for files that are open, unblocked, and unclaimed; first by number wins.
- **Claim**: set `**Wayfinder status:** claimed` and save before any work.
- **Resolve**: append the answer under an `## Answer` heading, set `**Wayfinder status:** resolved`, then append a context pointer (gist + link) to the map's Decisions-so-far in `map.md`.
