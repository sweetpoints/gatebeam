# Change workflow

A change reaches `main` on its own branch, from its own worktree, through a pull request. The `main` ruleset merges a pull request only when `Full acceptance / amd64` and `Full acceptance / arm64` pass on its head, the head contains the current `main`, and every review thread is resolved. This repo merges by squash.

## Setup, once per clone

In the main checkout, run `git config core.hooksPath .githooks`; every worktree of the clone then uses the hooks. They:
- refuse a commit on `main`;
- on a branch marked as closing an embargoed flaw (see **Embargoed flaw** below), run `scripts/check-outward-text.py` on staged changes, commit messages, and the commits and branch name a push publishes.

## Start

- For a change that closes an embargoed flaw, do steps 1 and 2 of **Embargoed flaw** first.
- Before the first edit, make a worktree on a new `<area>/<topic>` branch from `origin/main`, for example `identity/...`, `docs/...` or `tooling/...`. Name the topic after what the change guarantees.
  - In Claude Code, call `EnterWorktree`, which branches from `origin/main`, then rename its branch with `git branch -m <area>/<topic>`.
  - Elsewhere, run `git fetch origin && git worktree add --no-track -b <area>/<topic> .worktrees/<topic> origin/main`.
- A Claude Code session isolated by `EnterWorktree` cannot edit the main checkout, and that includes `.scratch/`. See `docs/agents/issue-tracker.md`, **Local markdown conventions**.

## Review and local runs

Every change takes these steps in this order.

1. While developing, run single tests, such as `go test -run '^TestName$' ./internal/<package>/`, or the package's stage script with `-run` where it takes one (**Pick the right script** below).
2. Before the code review, draft the commit message and the PR body's Summary and Merge Danger, in files outside the checkout so that they are never committed. Review the uncommitted change: run `git add -N .` so that new files show in the diff, then give the code review the diff command `git diff $(git merge-base HEAD origin/main)`, because a `...HEAD` diff sees only commits. Give the drafts' paths to the Standards pass, apart from any spec. It reviews them with the diff against `CODING_STANDARDS.md`, **Accuracy of public text**.
3. After the review is settled, commit. Then, on that commit, run `scripts/check-touched.py`. It lists the Go packages the change touches, runs `scripts/check-go.sh` and the other stages that test them, except `contracts`, whose tests `scripts/check-go.sh` runs, and writes `.work/touched/summary.json`. When the summary lists no touched package and the change touches `go.mod` or `go.sum` or closes an embargoed flaw, also run `scripts/check-go.sh`. This run is the local evidence; the Evidence section quotes the `head` SHA from its summary. In this repo it takes the place of a skill's "full test suite once at the end" and comes after the review and the commit; the full suite runs in CI (**Pull request evidence**).
4. After that run, change the diff only for an upheld finding. Then rerun `scripts/check-touched.py` on the new commit. When the fix is a commit of its own, `--base <the commit before it>` runs only the stages of the packages the fix touches. Quote the `head` SHA of each summary. Edits to the PR body need no amend and no rerun.
5. Before you publish text written after the review, such as the Evidence section or a later `gh pr edit`, check it against `CODING_STANDARDS.md`, **Accuracy of public text**, and on an embargoed change also against **Public text of a change that closes an embargoed flaw**.

## Embargoed flaw

This section applies to a change that closes an embargoed flaw (`AGENTS.md`, **Outward text**).

1. In the main checkout, before entering the worktree, write the ticket's **Public-text limits** and `.scratch/<feature-slug>/outward-terms.txt` (`docs/agents/issue-tracker.md`, **Embargoed tickets**). `<feature-slug>` is the ticket's `.scratch/` folder.
2. Still there, pick the branch name and mark it: `git config branch.<area>/<topic>.embargo <feature-slug>`. The mark stays when `git branch -m` later gives the worktree's branch that name. The hooks scan the branch name too, so it carries the guarantee and leaves the feature slug out. The step is done when `git config --get branch.<area>/<topic>.embargo` prints the slug.
3. Before the first commit, draft the commit message and the whole PR body except the Evidence results, which wait for the run (**Review and local runs**, steps 2 and 3). The review also checks them, and the diff, against `CODING_STANDARDS.md`, **Public text of a change that closes an embargoed flaw**. The scan matches the private terms everywhere, names and paths included; what a name says is for the review.
4. After that review is settled, run the checks of **Review and local runs**, steps 3 and 4: `scripts/check-touched.py`, and `scripts/check-go.sh` when step 3 asks for it. The step is done when all of them pass and each summary marks its run as evidence for `HEAD`. The Evidence section quotes the `head` SHA from the summary.
5. Scan the PR body before you publish it, and the squash subject and body before you merge:
   - `scripts/check-outward-text.py --branch <branch> --text <file>` before `gh pr create`;
   - the same command on the squash subject and body before `gh pr merge`.

   Each scan is done when it exits 0 without a `not marked` note.

## Red runs against the base

To show that a new test fails on the base commit's code, overlay the base production files rather than checking them out:

```sh
overlay=$(python3 scripts/go-test-overlay.py --base origin/main) &&
  go test -overlay "$overlay" -run '^TestName$' -v ./internal/<package>/
```

- `--base` swaps in the base version of every changed file in a Go package directory except `_test.go` files, embedded files such as migrations included. Test files keep their working-tree version.
- The run is red when the `-v` output shows the named test compiling on the base and failing at its own assertion. A build failure or `no tests to run` is not red.
- `-overlay` reaches only the go command it is given. `scripts/check-db.sh` passes `go test` flags through. For a stage script that builds binaries first, export `GOFLAGS=-overlay=$overlay`. Docker images and files a test reads at run time still come from the working tree.
- `--add DEST=SRC` and `--tree DIR` compile a private test, such as a reproduction kept in `.scratch/`, into its package without writing it to the checkout. A `--tree` directory mirrors checkout paths, as in `repro/internal/<package>/<name>_test.go`.

## Pull request evidence

- **The full gate is CI.**
  - `.github/workflows/acceptance.yml` runs on every pull request, at its head commit.
  - Its shards together run every stage of `scripts/check-system.py` on amd64 and arm64, plus the `scripts/test_*.py` unit tests.
  - To confirm the merge rule: `gh api 'repos/{owner}/{repo}/rules/branches/main'`.
- **What the Evidence section says.**
  - It names the tests that guard the change, and the commands run locally on the packages it touches, on the head commit.
  - It quotes the `head` SHA from the summary of each `scripts/check-touched.py` run, a run the summary marks as evidence for `HEAD`.
  - It says that the full gate is the required checks.
  - It does not present a local `scripts/check-go.sh` or `scripts/check-db.sh` run as the gate.
- **Race runs are local.** CI has no race-detector stage, so a `-race` run is local evidence and names its package.
- **Pick the right script for a package.** `scripts/check-touched.py` lists the stages that run each Go package a branch touches, and runs them, except `contracts`; the Evidence section quotes the `head` SHA from its summary. Before running a single package with `scripts/check-db.sh`, find the stages that run it in `scripts/acceptance_stages.py`, which records each stage's Go test runs with their packages, build tags and filters. For example, the tests of `./internal/composition` that need only the `integration` tag run in full only through `scripts/check-backup.sh`, which starts the S3 fixture.

## Merge

```sh
gh pr merge <n> --squash --match-head-commit <sha> --subject "<title>" --body-file <file>
```

- `<sha>` is the full 40-character SHA from `gh pr view <n> --json headRefOid --jq .headRefOid`. A short SHA is rejected.
- The subject and body are the reviewed commit message, with no `(#n)` suffix.
- When `main` has moved since the head was pushed, run `git fetch origin`, `git rebase origin/main` and `git push --force-with-lease`. Then wait for `Full acceptance` on the new head and merge with its SHA.
- A pull request that changes `VERSION` publishes a release when it merges (`AGENTS.md`, **Merging**).

## After the merge

1. Leave the worktree. In Claude Code, call `ExitWorktree` and keep the worktree, so that `.scratch/` becomes writable.
2. Run `git fetch origin`, then record the ticket's `**Fixed in:**` line (`docs/agents/issue-tracker.md`, **Close**).
3. Run `git worktree remove <path>`, then `git branch -D <branch>`. Use `-D`: git counts a squash-merged branch as unmerged, so `-d` refuses to delete it.
4. In the main checkout, run `git pull --ff-only`.
