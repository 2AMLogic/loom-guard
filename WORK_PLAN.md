# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-27T18:07:16Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

- **#71**: fix: carry a here-string's fd and judge a here-document on any fd *(held: champion merge-risk hold)*
- **#82**: fix: walk a function body with the stdin of its call *(held: champion merge-risk hold)*

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match

## Important

`loom:important`; taken before unlabelled work.

- **#112**: SSH options are parsed after the destination, so a flag in the remote command fires the pipe-to-shell rule *(held)*

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

_None._

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed
- **#91**: A download piped into a shell behind ssh does not fire the pipe-to-shell rule
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match
- **#146**: Record Loom's disk-wide find deny rule (loom#17847) for the Rust guard

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

_None._

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides), and PRs marked `*(draft: not queued)*` are drafts the Champion queue skips.

- **#71**: fix: carry a here-string's fd and judge a here-document on any fd — closes #67 *(held: champion merge-risk hold)*
- **#82**: fix: walk a function body with the stdin of its call — closes #75 *(held: champion merge-risk hold)*

## Proposed

Issues carrying `loom:curated`.

- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body *(curated)*
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#91**: A download piped into a shell behind ssh does not fire the pipe-to-shell rule *(curated)*
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match *(curated)*
- **#146**: Record Loom's disk-wide find deny rule (loom#17847) for the Rust guard *(curated)*
- **#164**: A function named like a launcher is not walked when the launcher is peeled *(curated)* *(held)*

## Proposed (Architect / Hermit)

- **#160**: Carry resolved rules through hit collection *(hermit)* *(held)*

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 2 |
| Very important | 1 |
| Important | 1 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 5 |
| Held, no other bucket | 1 |
| PRs awaiting review | 0 |
| Approved PRs awaiting merge | 2 |
| Curated | 6 |
| Architect / Hermit proposals | 1 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
