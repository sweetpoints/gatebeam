# Triage Labels

The skills speak in terms of two category roles (`bug`, `enhancement`) and five state roles; every triaged issue carries exactly one of each. Category roles keep their names. On GitHub both kinds are labels; in a `.scratch/` ticket the category is the `**Category:**` header line and the state is the `**Status:**` header line. This table maps the state roles:

| Label in mattpocock/skills | Label in our tracker | Meaning                                  |
| -------------------------- | -------------------- | ---------------------------------------- |
| `needs-triage`             | `needs-triage`       | Maintainer needs to evaluate this issue  |
| `needs-info`               | `needs-info`         | Waiting on reporter for more information |
| `ready-for-agent`          | `ready-for-agent`    | Fully specified, ready for an AFK agent  |
| `ready-for-human`          | `ready-for-human`    | Requires human implementation            |
| `wontfix`                  | `wontfix`            | Will not be actioned                     |

When a skill mentions a role (e.g. "apply the AFK-ready triage label"), use the corresponding label string from this table.

A ticket is also `ready-for-human` while it waits on the owner's decisions. It lists them as `docs/agents/issue-tracker.md`, **Decisions for the owner**, describes.
