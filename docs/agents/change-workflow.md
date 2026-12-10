# Change workflow

A change reaches `main` on its own branch, from its own worktree, through a pull request. The `main` ruleset merges a pull request only when `Full acceptance / amd64` and `Full acceptance / arm64` pass on its head, the head contains the current `main`, and every review thread is resolved. Because the head must contain the current `main`, pull requests merge one at a time, and each merge sends the next one back through a rebase and `Full acceptance`; put changes that edit the same file in one pull request. This repo merges by squash.

## Setup, once per clone

In the main checkout, run `git config core.hooksPath .githooks`; every worktree of the clone then uses the hooks. They:
- refuse a commit on `main`;
- on a branch marked as closing an embargoed flaw (see **Embargoed flaw** below), run `scripts/check-outward-text.py` on staged changes, commit messages, and the commits and branch name a push publishes.

## Start

- For a change that closes an embargoed flaw, do steps 1 and 2 of **Embargoed flaw** first.
- Before the first edit, make a worktree on a new `<area>/<topic>` branch from `origin/main`, for example `identity/...`, `docs/...` or `tooling/...`. Name the topic after what the change guarantees.
  - In Claude Code, run `git fetch origin && git worktree add --no-track -b <area>/<topic> .claude/worktrees/<topic> origin/main` in the main checkout, then enter the worktree with `EnterWorktree` and its `path`.
  - Elsewhere, run `git fetch origin && git worktree add --no-track -b <area>/<topic> .worktrees/<topic> origin/main`.
- A Claude Code session isolated by `EnterWorktree` cannot edit the main checkout, and that includes `.scratch/`. See `docs/agents/issue-tracker.md`, **Local markdown conventions**.

## Review and local runs

Every change takes these steps in this order.

1. While developing, run single tests, such as `go test -run '^TestName$' ./internal/<package>/`, or the package's stage script with `-run` where it takes one (**Pick the right script for a package** below).
2. Before the code review, draft the commit message and the whole PR body, in files outside the checkout so that they are never committed. The PR body follows the template of the `pr` skill in mattpocock/skills, with Summary, Evidence and Merge Danger sections; the repo has no pull request template. Draft the Evidence section as **What the Evidence section says** asks, with any red run (**Red runs against the base**), leaving SHAs, counts and results as placeholders. Review the uncommitted change: run `git add -N .` so that new files show in the diff, then give the code review the diff command `git diff $(git merge-base HEAD origin/main)`, because a `...HEAD` diff sees only commits. Give the drafts' paths to the Standards pass, apart from any spec. It reviews them with the diff against `CODING_STANDARDS.md`, **Accuracy of public text**.
3. After the review is settled, commit. Then, on that commit, run `scripts/check-touched.py`. The script runs `script-unit-tests` when changed files map to Python unit tests, including the doc pointer check for changed Markdown. It then runs `workflow-tooling-contracts`, followed by the acceptance stages that changed files and touched Go packages map to. Its docstring describes the mappings, prerequisites and order, including how `scripts/check-go.sh` covers `contracts`. Name the files that only the required checks cover in Evidence, using `uncovered_files` in `.work/touched/summary.json`. A failed stage does not stop the run. Take what failed, and which steps of `scripts/check-go.sh` ran, from the summary or the `FAILURES` block printed after it. A run with `--stage` covers only entries it selects from the plan, which its summary lists in `selected_stages`, so it does not replace this run. When the summary lists no touched package and the change touches `go.mod` or `go.sum` or closes an embargoed flaw, also run `scripts/check-go.sh`. This run is the local evidence. In this repo it takes the place of a skill's "full test suite once at the end" and comes after the review and the commit. The full suite runs in CI (**Pull request evidence**).
4. After that run, change the diff only for an upheld finding. Then rerun `scripts/check-touched.py` on the new commit. When the fix is a commit of its own, `--base <the commit before it>` limits the mappings for `script-unit-tests` and the acceptance stages to the files the fix changes. `workflow-tooling-contracts` stays in the plan. An amend that changes only the commit message keeps the run. `scripts/check-touched.py --carry` moves the summary of a run that was evidence to the new `HEAD` when the checkout is clean and the tree is unchanged, and the summary's `carried_from` names the commit the run ran on, however many carries follow, as the script's docstring describes.
5. Before you publish text written after the review, such as the Evidence results or a later `gh pr edit`, check each SHA, count, test name and red or green claim against the output or summary of the run it cites, and rewrite a sentence that a later change made stale. Give each sentence the review did not see, with the diff, to a Standards pass against `CODING_STANDARDS.md`, **Accuracy of public text**, and on an embargoed change also against **Public text of a change that closes an embargoed flaw**. The step is done when each value matches its run and that pass upholds no finding.

## Embargoed flaw

This section applies to a change that closes an embargoed flaw (`AGENTS.md`, **Outward text**).

1. In the main checkout, before entering the worktree, write the ticket's **Public-text limits** and `.scratch/<feature-slug>/outward-terms.txt` (`docs/agents/issue-tracker.md`, **Embargoed tickets**). `<feature-slug>` is the ticket's `.scratch/` folder.
2. Still there, pick the branch name and mark it: `git config branch.<area>/<topic>.embargo <feature-slug>`. The mark stays when `git worktree add` later creates the branch (**Start** above). The hooks scan the branch name too, so it carries the guarantee and leaves the feature slug out. The step is done when `git config --get branch.<area>/<topic>.embargo` prints the slug.
3. The review of **Review and local runs**, step 2, also checks the drafts and the diff against `CODING_STANDARDS.md`, **Public text of a change that closes an embargoed flaw**. The scan matches the private terms everywhere, names and paths included; what a name says is for the review.
4. After that review, and any further review of the public text, is settled, run the checks of **Review and local runs**, steps 3 and 4: `scripts/check-touched.py`, and `scripts/check-go.sh` when step 3 asks for it. When one fails in a test as **What the Evidence section says** describes, rerun that script once; when the test fails again, investigate it instead of rerunning. The step is done only when all of them pass and each summary marks its run as evidence for `HEAD`.
5. Scan the PR body before you publish it: run `scripts/check-outward-text.py --branch <branch> --text <file>` before `gh pr create`. The scan is done when it exits 0 without a `not marked` note. `scripts/merge-pr.py` (**Merge** below) runs the same scan on the squash subject and body before it merges; run it with `--dry-run` first, and merge only when that run exits 0 without a `not marked` note.

## Red runs against the base

To show that a new test fails on the base commit's code, overlay the base production files rather than checking them out:

```sh
overlay=$(python3 scripts/go-test-overlay.py --base origin/main) &&
  go test -overlay "$overlay" -run '^TestName$' -v ./internal/<package>/
```

- `--base` swaps in the base version of every changed file in a Go package directory except `_test.go` files, embedded files such as migrations included. Test files keep their working-tree version. The helper's stderr line lists the files it overlays.
- The run is red when the `-v` output shows the named test compiling on the base and failing at its own assertion. A build failure or `no tests to run` is not red.
- A test that calls a name the change adds to production code cannot compile on the base. Show instead that it catches an edit of the code it guards, and quote the edit and its `FAIL` line. `scripts/go-mutate.py` runs `go test` against edited copies of production files, one edit at a time, through `--add` overlays. Write its edits file outside the checkout, run the test once unedited to see it pass, then run `python3 scripts/go-mutate.py [--only NAME] <edits file>`. For a test that only its stage script runs, pass that script an overlay from `--add <path>=<edited copy>`. `scripts/go-test-overlay.py` refuses `--add` on a path that `--base` also overlays.
- `-overlay` reaches only the go command it is given. `scripts/check-db.sh` passes `go test` flags through. For a stage script that builds binaries first, export `GOFLAGS=-overlay=$overlay`. Docker images and files a test reads at run time still come from the working tree.
- `--add DEST=SRC` and `--tree DIR` compile a file kept outside the checkout, such as a private test kept in `.scratch/` or an edited copy of a production file, into its package without writing it to the checkout. A `--tree` directory mirrors checkout paths, as in `repro/internal/<package>/<name>_test.go`.

A `scripts/test_*.py` test has no overlay. Run it by name, `python3 -m unittest discover -v -s scripts -p '<file name>' -k <name>`, whose `-v` output shows which tests ran. Do not run it while `scripts/check-touched.py` runs: the edits below dirty the checkout, and a dirty checkout is not evidence for `HEAD`.

- To run it on the base, run the new test before you edit the production files, or on the committed head after `git restore --source=origin/main -- <production files>`. In the second case, then run `git restore -- <production files>` and check that `git status --short` prints nothing.
- The run is red when the named test fails at its own assertion, or on an exception that the code under test raises and the change removes. These are not red: a failed import, a missing name that the change adds, a `setUpClass` or `setUpModule` error, or `NO TESTS RAN`.
- When the base has no drift for a new drift check to catch, show instead that it catches one edit: on the committed head, make the edit, run the test by name, and quote the edit and its `FAIL` line. Then restore the file and check that `git status --short` prints nothing.

## Pull request evidence

- **The full gate is CI.**
  - `.github/workflows/acceptance.yml` runs on every pull request, at its head commit.
  - Its shards together run every stage of `scripts/check-system.py` on amd64 and arm64, plus the `scripts/test_*.py` unit tests.
  - To confirm the merge rule: `gh api 'repos/{owner}/{repo}/rules/branches/main'`.
- **What the Evidence section says.**
  - It names the tests that guard the change, and the commands run locally on the packages it touches.
  - It quotes the commit that each `scripts/check-touched.py` run ran on, from a summary that marks the run as evidence for `HEAD` or, after a rebase as below, for the head before it: the summary's `carried_from` when `--carry` moved the summary, and its `head` otherwise. From its first draft, it names that commit in a sentence that a later rebase leaves true, such as "The local runs below ran on `<sha>`; `Full acceptance` runs on the pull request's head." A `--base` run on a fix commit (**Review and local runs**, step 4) names its own commit beside it.
  - After `git rebase origin/main`, when `git range-diff` shows every commit of the branch unchanged or changed only in its message, the Evidence keeps its runs, SHAs and wording instead of rerunning them on the new head: the sentence above still holds, so the body needs no edit. `Full acceptance` on the new head checks the rebased tree.
  - The counts it quotes are counts of the tests that guard the change, per test file or package, not of a whole suite that other changes grow.
  - When a local stage fails in a test that the change cannot affect (**Merge** says when it cannot) and that an open issue tracks, it cites the test as `TestName` (`./<package>`, #<n>), without the failure's cause. It names what did not run: the steps of the failed stage that did not run, such as the `scripts/check-go.sh` steps whose result in the summary's `steps` is `not reached`, and the stages that the summary marks skipped, other than `contracts`, which `scripts/check-touched.py` never runs. On a change that closes an embargoed flaw, rerun instead (**Embargoed flaw**, step 4).
  - It says that the full gate is the required checks.
  - It does not narrate the change's own review: the review is not evidence.
  - It does not present a local `scripts/check-go.sh` or `scripts/check-db.sh` run as the gate.
- **Race runs are local.** CI has no race-detector stage, so a `-race` run is local evidence and names its package.
- **Pick the right script for a package.** `scripts/check-touched.py` lists the stages that run each Go package a branch touches, and runs them, except `contracts`. To run only some stages of its plan, such as one to rerun, pass `--stage <name>` once for each instead of typing their commands; the script's docstring says which selections it refuses. Before running a single package with `scripts/check-db.sh`, find the stages that run it in `scripts/acceptance_stages.py`, which records each stage's Go test runs with their packages, build tags and filters. For example, the tests of `./internal/composition` that need only the `integration` tag run in full only through `scripts/check-backup.sh`, which starts the S3 fixture.

## Merge

```sh
python3 scripts/merge-pr.py <n> --message <file> [--release <version>] [--dry-run]
```

`<file>` holds the reviewed commit message (**Review and local runs**, step 2). The script squash-merges with the full head SHA in `--match-head-commit`. Its docstring lists what it checks first, such as that the required checks passed on a head that contains a freshly fetched `origin/main`; it stops at the first check that fails. `--dry-run` runs every check and prints the merge command instead of running it.

- When `main` has moved since the head was pushed, the script refuses. Run `git fetch origin`, `git rebase origin/main` and `git push --force-with-lease`. Then wait for `Full acceptance` on the new head and run the script again. Whether the Evidence keeps its runs is in **What the Evidence section says** above.
  - When the rebase stops on a conflict, resolve it, then run `go vet` on every package the branch changes before anything else, with `-tags` naming each build tag that the package's test files use. `go build` skips test files, so a test helper that both sides added still builds; `go vet` and `go test`, which type-check the test files, report it.
- When a required check fails in a test, or in a step where no test failed, that the change cannot affect, because the diff changes nothing the test or step depends on, such as a package the test imports, a file it reads, or a script, fixture, image or other test that its stage's command runs or builds:
  - Apply the routing rule (`docs/agents/issue-tracker.md`) to what you will write. Search issues in every state for the test name, `gh issue list --state all --search <TestName>`, and for the stable words of the first failing line that is not a test name, such as an error message without its durations, paths or addresses, in quotes, since an earlier issue may name a sibling test or none. Comment on a match, or else open a `bug` issue labelled `needs-triage`. Either way, write it as `docs/agents/issue-tracker.md`, **A CI failure that a change cannot cause**, describes.
  - Once the run has finished, run `gh run rerun <run-id> --failed` once. When the test fails again on the same head, investigate it instead of rerunning.
- A pull request that changes `VERSION` can publish a release (`AGENTS.md`, **Merging**). The script merges it only with `--release <version>`, where `<version>` is the new `VERSION`.

## After the merge

GitHub deletes a pull request's head branch when it merges the pull request, because the repository's `delete_branch_on_merge` setting is on, so the cleanup is local only.

1. Leave the worktree. In Claude Code, call `ExitWorktree` and keep the worktree, so that `.scratch/` becomes writable.
2. Run `git fetch origin`, then add `**Fixed in:** <merge commit>` under the ticket's `**Status:**` line (`docs/agents/issue-tracker.md`, **Close**).
3. From the main checkout, with `main` checked out there, run `python3 scripts/cleanup-merged.py <n>`. It removes the linked worktree that has the pull request's branch checked out, without `--force`, and deletes that local branch, when they exist; then it fast-forwards `main` with `git pull --ff-only`. Its docstring lists what it checks, such as that the merge commit on a freshly fetched `origin/main` has the local branch's tree; it stops at the first check that fails.
