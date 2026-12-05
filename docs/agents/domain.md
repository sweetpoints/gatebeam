# Domain Docs

## Before exploring, read these

- **`GLOSSARY.md`** at the repo root.
- **`docs/adr/`**: ADRs that touch the area you're about to work in.
- **Embargoed design records**: ADR drafts and glossary entries under `.scratch/*/` that touch the same area (see `AGENTS.md`, Public repo).

If any of these don't exist yet, **proceed silently**: `/domain-modeling` creates them lazily when a term or decision is resolved.

## Where new records go

A term or decision settled for ordinary work goes into `GLOSSARY.md` or a new ADR in `docs/adr/`, numbered after the highest there. One settled for embargoed work goes into that work's `.scratch/<feature-slug>/` as an unnumbered draft with a `**Reveals:** NN, NN` line naming the tickets whose flaws it describes. It moves once every ticket it names has a `**Fixed in:**` commit contained in a published release (see `AGENTS.md`, **Merging**).

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term exactly as `GLOSSARY.md` defines it, every time it recurs.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag ADR conflicts

If your output contradicts an existing ADR, surface it explicitly rather than silently overriding:

> _Contradicts ADR-NNNN (<title>), but worth reopening because…_
