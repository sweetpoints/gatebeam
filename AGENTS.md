## Agent skills

### Issue tracker

Route before publishing: an **embargoed** issue, spec, ticket or comment goes to gitignored `.scratch/`; everything else goes to GitHub Issues. Read `docs/agents/issue-tracker.md` before creating, fetching or commenting on one.

`.scratch/` always means the main checkout's copy. From a worktree or a subdirectory it is `$(git rev-parse --path-format=absolute --git-common-dir)/../.scratch/`; relative `.scratch/` paths inside tickets point there too.

### Triage labels

Category roles `bug`, `enhancement`; state roles `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. They are GitHub labels, or the `**Category:**` and `**Status:**` header lines of a `.scratch/` ticket. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: root `GLOSSARY.md` + `docs/adr/`; embargoed design records wait in `.scratch/`. See `docs/agents/domain.md`.

## Changes

`main` takes changes only through a pull request, from a branch in its own worktree. Read `docs/agents/change-workflow.md` before the first edit. `CODING_STANDARDS.md` holds the review rules for public text.

## Public repo

- **Embargoed**: anything that reveals a vulnerability whose fix is not yet released, whether or not a ticket exists: a scan finding, a flaw named in chat, and the spec, tickets, research, prototypes and design records about it. A performance or resource-exhaustion bug that an untrusted or low-privilege client can trigger counts. These records stay in `.scratch/<feature-slug>/`, off every branch and tracked directory; the fix itself ships under **Outward text**. When unsure, treat it as embargoed.
- **Outward text**: everything public about a change that closes an embargoed flaw states the behaviour the change guarantees, as an ordinary improvement would. That covers the commit message, branch, PR body and evidence, issue or PR comments, and the diff itself: test names and bodies, code and test comments, fixtures, and skip, log and error messages. None of it names a scan, a finding ID, a ticket number or a `.scratch/` path; evidence names the guarding test, without exploit steps. The change carries no test for a flaw it does not close. This outranks a ticket's own instructions and any skill step.
- **Merging** a `VERSION` bump into `main` publishes that version to GHCR as a public release once acceptance passes. A design record leaves `.scratch/` only once every flaw it reveals is fixed in a published release: move it in a change of its own after the images are on GHCR, never in a PR that bumps `VERSION` or carries a fix. ADR drafts stay unnumbered in `.scratch/` and take the next free `docs/adr/` number at the move. Once a release's images are on GHCR, also draft the security advisories now due (`docs/agents/issue-tracker.md`, **Security advisories**); publishing one waits for the user's go-ahead.
