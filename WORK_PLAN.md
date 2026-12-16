# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-16T05:20:31Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

- **#62**: fix: judge substitutions in a heredoc on an explicit nonzero fd *(held: champion merge-risk hold)*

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

- **#60**: Substitutions in an explicit-fd heredoc body (cmd 3<<EOF) are never judged
- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body
- **#69**: A redirection on a pipeline's group or subshell stage drops the piped stdin, so the body is never judged
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed
- **#80**: A shell inside an inline program (bash -c or eval) is walked without the command's stdin
- **#81**: A producer piped into a shell function does not reach the shell in its body
- **#83**: Nothing fails when tests/corpus/REPORT.md goes stale, so its agreement and gap counts drift silently
- **#84**: Nothing fails when the committed corpus REPORT.md drifts from the corpus
- **#85**: A remote program in ssh host '...' is walked without the command's stdin

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#86**: fix: fire the pipe-to-shell rule through a shell function
- **#87**: fix: walk an inline program with the stdin of its command

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#62**: fix: judge substitutions in a heredoc on an explicit nonzero fd — closes #60 *(held: champion merge-risk hold)*

## Proposed

Issues carrying `loom:curated`.

- **#60**: Substitutions in an explicit-fd heredoc body (cmd 3<<EOF) are never judged *(curated)*
- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body *(curated)*
- **#69**: A redirection on a pipeline's group or subshell stage drops the piped stdin, so the body is never judged *(curated)*
- **#75**: A shell function's body is walked without the caller's stdin, so a shell inside it is never fed *(curated)*
- **#80**: A shell inside an inline program (bash -c or eval) is walked without the command's stdin *(curated)*
- **#81**: A producer piped into a shell function does not reach the shell in its body *(curated)*
- **#83**: Nothing fails when tests/corpus/REPORT.md goes stale, so its agreement and gap counts drift silently *(curated)*
- **#84**: Nothing fails when the committed corpus REPORT.md drifts from the corpus *(curated)*
- **#85**: A remote program in ssh host '...' is walked without the command's stdin *(curated)*

## Proposed (Architect / Hermit)

_None._

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 1 |
| Very important | 0 |
| Important | 0 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 9 |
| Held, no other bucket | 0 |
| PRs awaiting review | 2 |
| Approved PRs awaiting merge | 1 |
| Curated | 9 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
