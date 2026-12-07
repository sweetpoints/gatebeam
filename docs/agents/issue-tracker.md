# Issue tracker: Hybrid (GitHub + local markdown)

This repo is public on GitHub, so route every item before publishing it.

## Routing rule: decide before publishing

- **Local `.scratch/`**: the item is embargoed (see `AGENTS.md`, Public repo): it describes or reveals a security weakness whose fix is not yet released. That covers security scan or audit output, exploit scenarios or reproductions, authorization bypasses, denial-of-service or resource-exhaustion vectors (including a performance bug an untrusted or low-privilege client can trigger), credential-exposure paths, and a fix whose description makes the flaw obvious.
- **GitHub**: everything else: features, ordinary bugs, refactors, docs, tooling.
- **Unsure → `.scratch/`.** Moving a ticket to GitHub later is safe; un-publishing an issue from this public repo is not (it may already be cached or indexed).
- **Apply the rule before every write that reaches GitHub**, not only when work starts: issue, comment, title, map edit, pushed branch. Keep one feature's spec and tickets in one place, but when work on a GitHub feature or effort uncovers an embargoed flaw, open a separate `.scratch/<feature-slug>/` for it. The GitHub side gets only text that passes this rule read on its own, with no mention of the private record. For a draft issue, comment or PR body that is not part of an embargoed change, `python3 scripts/check-outward-text.py --force --text <file>` flags the public patterns of its layer 1 (`PUBLIC_PATTERNS`), such as a `.scratch/` path or a `ticket 12` reference, in the file and in the current branch's name; it does not decide the routing.
- **Already public.** When an issue, PR or comment already on GitHub itself reveals an embargoed flaw (typically an outside report), write nothing more to it until the fix is released: no comment, label, assignee, state change, edit or close. Copy what you need into `.scratch/<feature-slug>/` with its `#number`, and tell the user, who decides whether to delete it or move it to a private advisory.
- **Blocked by embargoed work.** A ticket bound for GitHub that cannot start until an embargoed fix lands stays in that flaw's `.scratch/<feature-slug>/issues/`, with a `Blocked by:` line naming the local ticket. Publish it, with text that passes this rule on its own, only after that fix merges.
- **An embargoed item publishes nothing, by-products included.** Its research notes go to `.scratch/<feature-slug>/research/<name>.md`, its prototypes to `.scratch/<feature-slug>/prototypes/<name>/`, and a rejected or wontfix request stays in its `.scratch/` file instead of `.out-of-scope/`. This overrides any skill step that commits, pushes or writes to a tracked directory.

## Writing an issue

These apply to a GitHub issue and a `.scratch/` ticket alike, and to a comment that changes what an issue asks for. Hold their statements to `CODING_STANDARDS.md`, **Accuracy of public text**.

- Say what happens now, what should happen, the acceptance criteria and what is out of scope.
- A design decision that the issue records takes one line. The rules that carry it out are the implementer's to work out.
- Where the issue does state a rule, give it a concrete case as an acceptance criterion, one that the implementation must get right.
- Leave lists that the code can produce, such as every caller or every test that another test starts, to the implementation, or give the command that prints them.
- State each rule once and refer to it elsewhere.
- **Cite by name.** An issue outlives the lines it cites. Point at code and docs by path plus a name that survives edits: a section heading and step, a function, test, stage row, flag or variable. Give a line number only with the commit it was read at, as `path:N` at `<sha>`.

## Embargoed tickets: acceptance criteria and public text

How a ticket for an embargoed flaw is written and implemented so that its public change passes `AGENTS.md`, **Outward text**. The steps for the change itself are in `docs/agents/change-workflow.md`, **Embargoed flaw**.

- **The reproduction is private verification.**
  - It stays in `.scratch/<feature-slug>/repro/` and never joins the change. That directory mirrors checkout paths, as in `repro/internal/<package>/<name>_test.go`.
  - Run it red on the base and green on the fix by overlaying it into its package (`docs/agents/change-workflow.md`, **Red runs against the base**).
  - Its tests for flaws that the ticket does not close stay red, and they are not evidence.
  - A criterion in an existing ticket that asks to add the reproduction to the repository, changed or unchanged, means this private verification.
- **Public tests are specified by their guarantee**, in the words a public test would use. A criterion does not prescribe any of these:
  - hostile or victim roles;
  - client addresses;
  - load rates or timings;
  - counts or latencies in log or failure messages;
  - a fixture that stages the old failure;
  - a skip message that names another ticket.
- **Public-text limits.** When implementation starts, and before entering the worktree:
  - Add a `**Public-text limits:**` section to the ticket's Agent Brief. Give it one neutral line for each related ticket that has no `**Fixed in:**` line, saying what public text near this change must not describe. Add the literal values from the reproduction that must not be copied.
  - List the identifiers among them, one per line, in `.scratch/<feature-slug>/outward-terms.txt` (`re:` marks a regex). `scripts/check-outward-text.py` matches them anywhere in the change: names, paths, comments, strings, commit messages and the PR text it is given.
  - Reviewers of public text get this section, not the related tickets.
- **Spec review.** The Spec reviewer flags any public test, fixture or comment that exercises or describes behaviour the ticket lists as out of scope, even when a criterion asked for it.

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
  - A Claude Code session isolated by `EnterWorktree` can read that copy but cannot edit it, whatever the refusal message suggests.
  - Write to `.scratch/` before `EnterWorktree`, or after `ExitWorktree` with the worktree kept. Then re-enter it with `EnterWorktree` and its path.
- Before writing the first file, confirm `git check-ignore -q` succeeds for that `.scratch/` path; if it fails, stop and tell the user.
- One feature per directory: `.scratch/<feature-slug>/`
- The spec is `.scratch/<feature-slug>/spec.md`
- Implementation issues are one file per ticket at `.scratch/<feature-slug>/issues/<NN>-<slug>.md`, numbered from `01`, never a single combined tickets file
- A ticket's header, everything above its first `## ` heading, holds its triage roles: one `**Category:**` line and one `**Status:**` line (see `triage-labels.md` for the role strings). Any other status inside the file uses its own label, such as `**Brief status:**`.
- **Close**: once GitHub has merged the pull request that carries a ticket's fix, add a `**Fixed in:** <merge commit>` header line under the ticket's `**Status:**` line.
  - Get the merge commit from `gh pr view <n> --json mergeCommit --jq .mergeCommit.oid`.
  - A squash merge makes a new commit. So a local commit, a pushed branch or an open pull request is never the **Fixed in** commit; note those under `## Comments` instead.
  - A ticket with `**Fixed in:**` is done: it counts as resolved for `Blocked by` and is never listed as open work.
- **List agent-ready tickets**: a ticket is agent-ready when its header has the line `**Status:** ready-for-agent`, with only whitespace after it, and no `**Fixed in:**` line. Run from the main checkout's root, this prints each such ticket, followed by the last `Blocked by:` or `**Blocked by:**` line in its header, if there is one. Keep a ticket's `Blocked by` line in its header so that the command shows it.

  ```sh
  find .scratch -path '*/issues/*.md' -exec awk '/^## /{exit} /^\*\*Status:\*\* ready-for-agent[[:space:]]*$/{r=1} /^\*\*Fixed in:\*\*/{d=1} /^(\*\*)?Blocked by:/{b=$0} END{if(r&&!d) print FILENAME (b?"  "b:"")}' {} \;
  ```

  - The command does not check blockers. A local ticket that a `Blocked by` line lists counts as resolved once it has a `**Fixed in:**` line (**Close**).
  - Wayfinder tickets carry no `**Status:**` line, so the command never lists them.
  - On GitHub, use **List issues** with `--label ready-for-agent`, and drop an issue that has an open blocker, read as in **Blocking** under **Wayfinding operations**, **GitHub form**.
- Comments and conversation history append to the bottom of the file under a `## Comments` heading

## Security advisories

A published release ends the embargo on the flaws it fixes. Each flaw that some published release shipped gets one GitHub security advisory; a flaw introduced and fixed between two releases gets none.

- **Flaw**: its original ticket, the tickets split from it, and any ticket for the same bug in another copy or module. Find them by reading every ticket that names one of them, in either direction; a `**Related tickets:**` entry alone does not make two tickets one flaw.
- **Releases**: a published release is a `VERSION` that has a GHCR index. Its commit is the index's `org.opencontainers.image.revision` annotation (`docker buildx imagetools inspect --raw ghcr.io/sweetpoints/gatebeam-api:<VERSION>`): the head of the push that published it, which can be later than the commit that set `VERSION`. A fix is in a release when `git merge-base --is-ancestor <fix> <release commit>` succeeds.
- **When**: after each `Publish verified GHCR indexes` success on `main`, check every flaw without an `**Advisory:**` line, and draft one for a flaw whose every ticket has a `**Fixed in:**` commit in a published release. If the rest of its tickets are `wontfix` or still open, ask the user whether to draft now, wait or skip it.
- **Draft**: write the advisory JSON outside the repo, then `gh api --method POST 'repos/{owner}/{repo}/security-advisories' --input <file>`. A new advisory is a draft that only repository admins and the advisory's collaborators can see. No field names a scan, a finding ID, a ticket or a `.scratch/` path.
  - `summary`: the weakness and who can trigger it, in one line.
  - `description`: impact, who can trigger it, affected and patched versions, and the workaround (upgrading, or configuration that avoids it). Describe the weakness, not how to trigger it: no reproduction or request recipe.
  - `vulnerabilities`: one item per published image that ships the vulnerable code, `{"package": {"ecosystem": "other", "name": "ghcr.io/sweetpoints/gatebeam-<image>"}, "vulnerable_version_range": "< X.Y.Z", "patched_versions": "X.Y.Z"}`. `cmd/gatebeam` ships in `edge`, `api`, `worker` and `query`; `cmd/gatebeam-admin` in `edge`, `api` and `worker`; `gatebeam-ca/` in `ca`; `web/` in `api`; build-time code counts for the images built from its output (`deploy/edge/Dockerfile`, `deploy/query/Dockerfile`). Give each item its own range from the tickets whose code that image ships: `X.Y.Z` is the first published release containing those fixes, and the range is `>= A.B.C, < X.Y.Z` when the first affected release `A.B.C` is known. For a flaw only in `cmd/gatebeam-deploy` or `cmd/gatebeam-deploy-host`, which operators build themselves, ask the user how to list it.
  - Severity: a CVSS vector in `cvss_vector_string`, or `severity` (`critical`/`high`/`medium`/`low`) when no vector fits; the API accepts only one of the two. Add `cwe_ids` when a CWE fits.
- **Record**: add `**Advisory:** <GHSA id>` under the `**Fixed in:**` line of every ticket of the flaw, and give the user each new id, saying whether its **Publish** condition holds yet. On every later check, also list the drafts still unpublished (`gh api 'repos/{owner}/{repo}/security-advisories?state=draft'`).
- **Publish** only on the user's go-ahead, and only once every ticket whose flaw the advisory text would reveal has a `**Fixed in:**` commit in a published release: `gh api --method PATCH 'repos/{owner}/{repo}/security-advisories/<GHSA id>' -f state=published`. Publishing discloses the flaw for good: a published advisory stays editable, but only GitHub Support can delete it.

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

Before relying on a line number in a ticket, find the cited text at `HEAD` by the name beside it.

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
