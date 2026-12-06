# Coding standards

A code review's Standards pass reads this file. It holds the judgement calls a reviewer makes about a diff, and about the drafted commit message and PR body the review is given (`docs/agents/change-workflow.md`, **Review and local runs**). Anything a script can check belongs in a check instead.

## Accuracy of public text

These rules apply to every change: comments and docs in the diff, the commit message and the PR body. Each statement is exact: it says what the code does, no more and no less.

1. **Every path.** A statement holds on every path the code takes: each CI shard, each architecture, release images and each role. `.github/workflows/acceptance.yml` runs the shards of `scripts/acceptance_phases.py` as parallel jobs, so a stage in one shard has no order relative to a stage in another. Narrow a statement until it holds everywhere, or name the condition it needs.
2. **Every case.** A statement about what code covers names each case it covers, not only the main one.
3. **The step that does it.** A statement that something runs, builds, fails, comes first or fits a budget names the stage or script that does it, as that script, `scripts/acceptance_stages.py`, `scripts/check-system.py`, `.github/workflows/acceptance.yml` and `.github/actions/native-acceptance/action.yml` define it. Type-checks (`go vet`), builds and runs are three different claims.
4. **Embargoed changes.** On a change that closes an embargoed flaw, narrow or drop a statement instead of naming a condition (**Public text of a change that closes an embargoed flaw**, rule 2).

## Public text of a change that closes an embargoed flaw

These rules apply to the diff: test names and bodies, comments, fixtures, and failure, log and skip messages. They also apply to the commit message, the branch name and the PR body whenever the reviewer is given them. `AGENTS.md` (**Outward text**) defines the rule. `scripts/check-outward-text.py` checks its mechanical part. The review brief carries the ticket's **Public-text limits** (`docs/agents/issue-tracker.md`, **Embargoed tickets**).

1. **State the guarantee.** Names, comments and evidence say what now holds. They do not say how the old code failed, or what a hostile caller would try.
2. **Stay inside the guarantee.**
   - Nothing explains how code that this change does not fix fails, stalls or slows down.
   - A fixture brings about the condition the guarantee is about, through the interface the change touches. It does not reach into another component's internals to imitate that condition.
   - A fixture that the tests do not need to prove the guarantee does not ship.
   - If a fixture needs a comment that says too much, replace the fixture, not the comment.
3. **No calibration data.** Comments, failure messages and logs carry no counts, rates, latencies or tallies beyond what the assertion needs. Restating a constant that the code defines is not a disclosure. Tying a number to an outcome is: how many requests, how fast, what then fails.
4. **Neutral fixtures.** A fixture sets only the attributes the guarantee depends on, under neutral names. It has no hostile or victim roles, and no size, address or threshold that the test does not assert.
