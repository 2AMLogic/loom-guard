# Work Plan

Backlog snapshot from current GitHub label state, maintained by the Guide role.

The body below is a snapshot of GitHub label state as of the last merged docs-maintenance PR — it may lag live labels until the next one merges. The `_Generated:` stamp at the top of the generated region dates the snapshot; `git log -1 -- WORK_PLAN.md` finds the merge that wrote it.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

<!-- guide:plan-body:start -->
_Generated: 2026-12-16T02:19:57Z (snapshot; compare against live labels)_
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
- **#63**: A named-fd heredoc duped onto stdin (`{f}<<'EOF' bash <&$f`) leaves the body unjudged
- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body
- **#69**: A redirection on a pipeline's group or subshell stage drops the piped stdin, so the body is never judged
- **#73**: An if, case, for or &&/|| chain as a pipeline stage drops the piped stdin, so its body is never judged
- **#76**: curl-pipe-shell does not fire through a compound pipeline stage, even a plain brace group

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#66**: fix: judge the body of a named-fd heredoc duped onto stdin
- **#71**: fix: carry a here-string's fd and judge a here-document on any fd *(held)*
- **#74**: fix: keep a pipeline's stdin through a redirected group or subshell

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#62**: fix: judge substitutions in a heredoc on an explicit nonzero fd — closes #60 *(held: champion merge-risk hold)*

## Proposed

Issues carrying `loom:curated`.

- **#60**: Substitutions in an explicit-fd heredoc body (cmd 3<<EOF) are never judged *(curated)*
- **#63**: A named-fd heredoc duped onto stdin (`{f}<<'EOF' bash <&$f`) leaves the body unjudged *(curated)*
- **#67**: A numbered here-string loses its fd, and a here-document on one skips its body *(curated)*
- **#69**: A redirection on a pipeline's group or subshell stage drops the piped stdin, so the body is never judged *(curated)*
- **#73**: An if, case, for or &&/|| chain as a pipeline stage drops the piped stdin, so its body is never judged *(curated)*
- **#76**: curl-pipe-shell does not fire through a compound pipeline stage, even a plain brace group *(curated)*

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
| In Progress (`loom:building`) | 6 |
| Held, no other bucket | 1 |
| PRs awaiting review | 3 |
| Approved PRs awaiting merge | 1 |
| Curated | 6 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->
