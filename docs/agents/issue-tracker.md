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
- When a ticket's design waits on a decision still open in another ticket, record that ticket as its blocker: in a `.scratch/` ticket, with a `Blocked by:` line in its header that names it, as `Blocked by: NN` for a ticket of the same folder; on GitHub, as in `docs/agents/wayfinding.md`, **GitHub form**, **Blocking**.
- Where the issue does state a rule, give it a concrete case as an acceptance criterion, one that the implementation must get right.
- Leave lists that the code can produce, such as every caller or every test that another test starts, to the implementation, or give the command that prints them.
- State each rule once and refer to it elsewhere.
- **Cite by name.** An issue outlives the lines it cites. Point at code and docs by path plus a name that survives edits: a section heading and step, a function, test, stage row, flag or variable. Give a line number only with the commit it was read at, as `path:N` at `<sha>`.
- **Decisions for the owner.** A ticket that is `ready-for-human` because it waits on the owner's decisions has a `## Decisions for the owner` section, above any `## Comments`.
  - Each open decision is a numbered entry: the question, its options, and the recommended option with a one-line reason. Word the question so that a "yes" accepts the recommendation.
  - When the owner answers, write the answer under its entry.
  - The ticket moves to `ready-for-agent` only when every entry has an answer and the Agent Brief states what each answer asks for.

## A CI failure that a change cannot cause

This is the issue, or the comment on an existing one, that `docs/agents/change-workflow.md`, **Merge**, asks for when a required check fails in a test, or in a step where no test failed, that the change cannot affect. It records what the run shows and leaves the cause to triage.

- **Title:** the test, or the failing step when no test failed, and how it failed.
- **Body**, in this order:
  1. the URL and attempt of the failed job that ran the step, such as an `Acceptance / <arch> / <group>` job, not the `Full acceptance / <arch>` check that needs it, and the pull request and head commit it ran on;
  2. the step that failed and, when that step runs a stage of `scripts/check-system.py`, the stage, as `scripts/acceptance_stages.py` names it with what it runs;
  3. the failing output lines, verbatim, in a fenced block;
  4. why the change cannot cause it: what the diff changes, and that the test or its stage depends on none of it;
  5. what should happen, as the acceptance criterion: the test or step passes on a head whose diff changes nothing it depends on;
  6. out of scope: the pull request's own change.
- A comment on an existing issue gives items 1 to 4 for the new run.
- Quote a timeout or budget as the job's output prints it, such as the `RUN <stage> budget=… base_budget=…` line that `scripts/check-system.py` prints, not as a stage script writes it. `scripts/acceptance_budget.py` scales aggregate test budgets, such as a `go test -timeout`, by execution profile; the `Acceptance / <arch> / <group>` jobs behind the required checks run `native`.
- Write no guess about the cause.

## Embargoed tickets

How a ticket for an embargoed flaw is written and implemented so that its public change passes `AGENTS.md`, **Outward text**. The steps for the change itself are in `docs/agents/change-workflow.md`, **Embargoed flaw**.

- **The reproduction is private verification.**
  - It stays in `.scratch/<feature-slug>/repro/` and never joins the change. That directory mirrors checkout paths, as in `repro/internal/<package>/<name>_test.go`.
  - Run it red on the base and green on the fix by overlaying it into its package (`docs/agents/change-workflow.md`, **Red runs against the base**).
  - Its tests for flaws that the ticket does not close stay red, and they are not evidence.
  - A criterion in an existing ticket that asks to add the reproduction to the repository, changed or unchanged, means this private verification.
  - A public test for one of the ticket's criteria that this ticket's **Public-text limits** rule out, because it would describe a related ticket's flaw, moves here too. Run it red and green like the reproduction, and record in the ticket which criterion it covers, so that the criterion keeps a test.
- **Public tests are specified by their guarantee**, in the words a public test would use. A criterion does not prescribe any of these:
  - hostile or victim roles;
  - client addresses;
  - load rates or timings;
  - counts or latencies in log or failure messages;
  - a fixture that stages the old failure;
  - a skip message that names another ticket.
- **Public-text limits.** When implementation starts, and before entering the worktree:
  - Add a `**Public-text limits:**` section to the ticket's Agent Brief. Give it one neutral line for each related ticket that has no `**Fixed in:**` line, saying what public text near this change must not describe. Add the literal values from the reproduction that must not be copied. For example:

    ```markdown
    **Public-text limits:**
    - `03-widget-colour.md`: do not describe how a widget picks its colour.
    - Do not copy: `newHolderWidgetTag`, `HolderSampleRow`, `"sample-ledger-row-7"`.
    ```

  - List the identifiers among them, one per line, in `.scratch/<feature-slug>/outward-terms.txt` (`re:` marks a Python regex). `scripts/check-outward-text.py` matches them anywhere in the change: names, paths, comments, strings, commit messages and the PR text it is given. `python3 scripts/check-outward-text.py --help` gives how each line of the file matches and what each of its layers checks, such as the words of these identifiers that layer 3 warns on.
  - Reviewers of public text get this section, not the related tickets.
- **Spec review.** The Spec reviewer flags any public test, fixture or comment that exercises or describes behaviour the ticket lists as out of scope, even when a criterion asked for it.

## GitHub conventions

Use the `gh` CLI for all operations.

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh api --method POST 'repos/{owner}/{repo}/issues/<parent>/sub_issues' -F sub_issue_id=<child-db-id>` (database id, as in `docs/agents/wayfinding.md`, **GitHub form**, **Blocking**). Without sub-issues, put `Part of #<parent>` at the top of the child body.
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
  - Get the merge commit from the `merged #<n> as <commit>` line that `scripts/merge-pr.py` prints, or from `gh pr view <n> --json mergeCommit --jq .mergeCommit.oid`.
  - A squash merge makes a new commit. So a local commit, a pushed branch or an open pull request is never the **Fixed in** commit; note those under `## Comments` instead.
  - A ticket with `**Fixed in:**` is done: it counts as resolved for `Blocked by` and is never listed as open work.
- **List agent-ready tickets**: a ticket is agent-ready when its header has the line `**Status:** ready-for-agent`, with only whitespace after it, and no `**Fixed in:**` line. Run from the root of any checkout, this lists the open GitHub issues labelled `ready-for-agent` that have no open blocker, and the agent-ready tickets of the main checkout's `.scratch/`, ready or blocked.

  ```sh
  python3 scripts/list-ready-work.py
  ```

  - Its docstring gives the rules: what counts as an open blocker, the order and form of its lines, how each `Blocked by` entry resolves and when a ticket counts as blocked. `--github` or `--local` lists one source only.
  - Keep a ticket's `Blocked by` lines in its header, where the script reads them.
  - Local wayfinder tickets carry no `**Status:**` line, so the script never lists one.
- Comments and conversation history append to the bottom of the file under a `## Comments` heading

## Security advisories

The steps for drafting and publishing security advisories after a release are in `docs/agents/security-advisories.md`.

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

The operations `/wayfinder` uses, in GitHub and local form, are in `docs/agents/wayfinding.md`.

`/triage` leaves wayfinder maps and tickets out of its buckets: GitHub issues labelled `wayfinder:*`, and every file in a `.scratch/` folder that holds `map.md`.
