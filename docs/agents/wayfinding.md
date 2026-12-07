# Wayfinding operations

Used by `/wayfinder`. The routing rule (`docs/agents/issue-tracker.md`) picks the form for a whole effort: a security effort uses the local form, any other effort the GitHub form. It still applies to every ticket and answer a GitHub-form effort writes.

## GitHub form

The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see `docs/agents/issue-tracker.md`, **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Labels**: setup does not create the `wayfinder:*` labels, and `gh` rejects a `--label` that does not exist without creating the issue. Before the first map, create any that are missing (`gh` reports an existing one and moves on): `for t in map research prototype grilling task; do gh label create "wayfinder:$t" --color 5319E7; done`.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh api --method POST 'repos/{owner}/{repo}/issues/<child>/dependencies/blocked_by' -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh api 'repos/{owner}/{repo}/issues/<n>' --jq .id`, _not_ the `#number` or `node_id`). GitHub reports `issue_dependencies_summary.blocked_by` (open blockers only, the live gate). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Frontier query**: list the map's open children (`gh issue list --state open`, scoped to the map's sub-issues / task list), drop any with an open blocker (`issue_dependencies_summary.blocked_by > 0`, or an open issue in the `Blocked by` line) or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.

## Local form

The **map** is a file with one **child** file per ticket.

- **Map**: `.scratch/<effort>/map.md` (the Notes / Decisions-so-far / Fog body). An effort gets a folder of its own, separate from any feature folder holding triage tickets.
- **Child ticket**: `.scratch/<effort>/issues/NN-<slug>.md`, numbered from `01`, with the question in the body. A `**Wayfinder type:**` line records the ticket type (`research`/`prototype`/`grilling`/`task`); a `**Wayfinder status:**` line records `claimed`/`resolved`. Wayfinder tickets carry no triage `**Status:**` line.
- **Blocking**: a `Blocked by: NN, NN` line near the top. A ticket is unblocked when every file it lists is `resolved`.
- **Frontier**: scan `.scratch/<effort>/issues/` for files that are open, unblocked, and unclaimed; first by number wins.
- **Claim**: set `**Wayfinder status:** claimed` and save before any work.
- **Resolve**: append the answer under an `## Answer` heading, set `**Wayfinder status:** resolved`, then append a context pointer (gist + link) to the map's Decisions-so-far in `map.md`.
