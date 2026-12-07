# Coding standards

A code review's Standards pass reads this file. It holds the judgement calls a reviewer makes about a diff, and about the drafted commit message and PR body the review is given (`docs/agents/change-workflow.md`, **Review and local runs**). Anything a script can check belongs in a check instead.

## Accuracy of public text

These rules apply to every change: comments and docs in the diff, the commit message and the PR body. Each statement is exact: it says what the code does, no more and no less. A finding under these rules quotes the statement and gives replacement text that meets them.

1. **Every path.** A statement holds on every path the code takes: each CI shard and architecture, each execution profile that `scripts/acceptance_budget.py` accepts (`GATEBEAM_ACCEPTANCE_EXECUTION`), a local run such as `scripts/check-system.sh full` or `scripts/check-touched.py`, release images and each role. A path can change, for example, whether a stage runs, its order, command, budget and environment, and where its log ends up. `.github/workflows/acceptance.yml` runs the shards of `scripts/acceptance_phases.py` as parallel jobs, so a stage in one shard has no order relative to a stage in another. `scripts/check-system.py` picks a shard's stages, can change a stage's command, and prints the parts of a stage log that a CI job keeps. `scripts/acceptance_budget.py` scales aggregate budgets by execution profile. Narrow a statement until it holds everywhere, or name the condition it needs.
2. **Every case.** A statement about what code covers names each case it covers, not only the main one. When the cases form an open-ended set, such as failure triggers, prerequisites, flags or syntax, the statement names the function or table that holds the whole set, as in "the tools and settings that `prerequisites()` in `scripts/check-touched.py` lists", or says that its list is partial ("for example"). "Every" or "all" over such a set names that function or table.
3. **The step that does it.** A statement that something runs, builds, fails, comes first or fits a budget names the stage or script that does it, as that script, `scripts/acceptance_stages.py`, `scripts/check-system.py`, `scripts/acceptance_budget.py`, `.github/workflows/acceptance.yml` and `.github/actions/native-acceptance/action.yml` define it. Type-checks (`go vet`), builds and runs are three different claims.
4. **One place.** A detailed claim about how code behaves, such as a list of its cases, failure triggers, exit codes or prerequisites, is written once: in the docstring, help text or doc that ships with the code when the change has one, otherwise in the commit message. The commit message says what changes and why, and names that place instead of copying the claim. The PR body's Summary shows the change and does not restate the commit message. A detailed claim that appears in more than one of the shipped doc, the commit message and the PR body is a finding.
5. **Embargoed changes.** On a change that closes an embargoed flaw, narrow or drop a statement instead of naming a condition (**Public text of a change that closes an embargoed flaw**, rule 2).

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
