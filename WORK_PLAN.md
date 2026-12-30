# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-30T00:56:30Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

- **#197**: feat: read Repo Skills config and version standalone verdicts *(held: champion merge-risk hold)*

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
- **#190**: `!(cmd)` with no space is allowed, so catastrophic-tier rules miss a negated subshell
- **#195**: Standalone binary as the Repo Skills default: read Repo Skills config and offer a supported completed-verdict signal
- **#200**: Repeated env -C chains directories: wrong verdicts and quadratic time in peel_env

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#193**: Judge a compact `!(cmd)` as a negated subshell
- **#202**: Apply only the last env -C against env's starting cwd

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides), and PRs marked `*(draft: not queued)*` are drafts the Champion queue skips.

- **#197**: feat: read Repo Skills config and version standalone verdicts — closes #195 *(held: champion merge-risk hold)*

## Proposed

Issues carrying `loom:curated`.

- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#128**: A force push of all branches (--all, --mirror) reaches the default branch without a catastrophic-tier match *(curated)*
- **#146**: Record Loom's disk-wide find deny rule (loom#17847) for the Rust guard *(curated)*
- **#164**: A function named like a launcher is not walked when the launcher is peeled *(curated)* *(held)*
- **#183**: Check commands that run inside an array subscript *(curated)*
- **#184**: Drop an empty unquoted variable from a cd command before judging where it lands *(curated)*
- **#190**: `!(cmd)` with no space is allowed, so catastrophic-tier rules miss a negated subshell *(curated)*
- **#195**: Standalone binary as the Repo Skills default: read Repo Skills config and offer a supported completed-verdict signal *(curated)*
- **#200**: Repeated env -C chains directories: wrong verdicts and quadratic time in peel_env *(curated)*

## Proposed (Architect / Hermit)

- **#160**: Carry resolved rules through hit collection *(hermit)* *(held)*
- **#187**: Pass RepoProbe to the walker instead of three forwarding filesystem callbacks *(hermit)*
- **#189**: Narrow Stdin::join to its two-input contract *(hermit)*
- **#191**: Store Invocation's pipeline producers in one list instead of piped_from plus an overflow field *(hermit)*
- **#192**: Share one parity corpus TSV reader between the test and latency benchmark *(hermit)*
- **#201**: Remove the redundant cwd clone in the hook entry point *(hermit)*

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 1 |
| Very important | 1 |
| Important | 1 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 8 |
| Held, no other bucket | 1 |
| PRs awaiting review | 2 |
| Approved PRs awaiting merge | 1 |
| Curated | 9 |
| Architect / Hermit proposals | 6 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
