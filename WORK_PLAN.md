# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-31T01:15:13Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

_None._

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match

## Important

`loom:important`; taken before unlabelled work.

- **#164**: A function named like a launcher is not walked when the launcher is peeled *(held)*

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

_None._

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match
- **#146**: Record Loom's disk-wide find deny rule (loom#17847) for the Rust guard
- **#183**: Check commands that run inside an array subscript
- **#184**: Drop an empty unquoted variable from a cd command before judging where it lands
- **#195**: Standalone binary as the Repo Skills default: read Repo Skills config and offer a supported completed-verdict signal

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

_None._

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides), and PRs marked `*(draft: not queued)*` are drafts the Champion queue skips.

_None._

## Proposed

Issues carrying `loom:curated`.

- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match *(curated)*
- **#146**: Record Loom's disk-wide find deny rule (loom#17847) for the Rust guard *(curated)*
- **#164**: A function named like a launcher is not walked when the launcher is peeled *(curated)* *(held)*
- **#183**: Check commands that run inside an array subscript *(curated)*
- **#184**: Drop an empty unquoted variable from a cd command before judging where it lands *(curated)*
- **#195**: Standalone binary as the Repo Skills default: read Repo Skills config and offer a supported completed-verdict signal *(curated)*

## Proposed (Architect / Hermit)

- **#187**: Pass RepoProbe to the walker instead of three forwarding filesystem callbacks *(hermit)*
- **#189**: Narrow Stdin::join to its two-input contract *(hermit)*
- **#191**: Store Invocation's pipeline producers in one list instead of piped_from plus an overflow field *(hermit)*
- **#192**: Share one parity corpus TSV reader between the test and latency benchmark *(hermit)*
- **#201**: Remove the redundant cwd clone in the hook entry point *(hermit)*
- **#204**: Build normalized paths without a temporary component vector *(hermit)*

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 0 |
| Very important | 1 |
| Important | 1 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 6 |
| Held, no other bucket | 1 |
| PRs awaiting review | 0 |
| Approved PRs awaiting merge | 0 |
| Curated | 7 |
| Architect / Hermit proposals | 6 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
