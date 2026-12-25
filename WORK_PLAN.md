# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-25T05:45:39Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

- **#133**: fix: ask for a force push of every branch (--mirror, --all, refspecs) *(held: champion merge-risk hold)*

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match

## Important

`loom:important`; taken before unlabelled work.

_None._

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

- **#126**: Primary-checkout rules fire on help requests such as gh pr checkout --help and git commit -h

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed
- **#91**: A download piped into a shell behind ssh does not fire the pipe-to-shell rule
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match
- **#129**: The --body @path rules fire on a comment that starts with an @mention

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#139**: fix: fire the gh @path rules on a file reference, not on a mention

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#133**: fix: ask for a force push of every branch (--mirror, --all, refspecs) — closes #128 *(held: champion merge-risk hold)*

## Proposed

Issues carrying `loom:curated`.

- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body *(curated)*
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#91**: A download piped into a shell behind ssh does not fire the pipe-to-shell rule *(curated)*
- **#126**: Primary-checkout rules fire on help requests such as gh pr checkout --help and git commit -h *(curated)*
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match *(curated)*
- **#129**: The --body @path rules fire on a comment that starts with an @mention *(curated)*

## Proposed (Architect / Hermit)

- **#134**: Remove the unread Rule.family column from the rule table *(hermit)* *(held)*
- **#135**: Remove the write-only Invocation.runtime_args field *(hermit)* *(held)*
- **#136**: Make the single-reading parse_program entry point test-only *(hermit)*
- **#138**: Replace walk::Target with its path: the raw field is never read *(hermit)*

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 1 |
| Very important | 1 |
| Important | 0 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 1 |
| In Progress (`loom:building`) | 5 |
| Held, no other bucket | 2 |
| PRs awaiting review | 1 |
| Approved PRs awaiting merge | 1 |
| Curated | 6 |
| Architect / Hermit proposals | 4 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
