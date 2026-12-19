# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-19T22:13:25Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

_None._

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

_None._

## Important

`loom:important`; taken before unlabelled work.

_None._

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
- **#102**: Deny raw git stash creation inside issue-<N> linked worktrees
- **#103**: Align ask:ssh-key-read and ask:printenv-secret with bash-guard parity corpus

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#105**: feat: record a raw stash create in an issue worktree with a deny

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#104**: fix: widen the .ssh read and printenv secret rules to bash parity — closes #103

## Proposed

Issues carrying `loom:curated`.

- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body *(curated)*
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#91**: A download piped into a shell behind ssh does not fire the pipe-to-shell rule *(curated)*
- **#102**: Deny raw git stash creation inside issue-<N> linked worktrees *(curated)*
- **#103**: Align ask:ssh-key-read and ask:printenv-secret with bash-guard parity corpus *(curated)*

## Proposed (Architect / Hermit)

_None._

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 0 |
| Very important | 0 |
| Important | 0 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 5 |
| Held, no other bucket | 1 |
| PRs awaiting review | 1 |
| Approved PRs awaiting merge | 1 |
| Curated | 5 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
