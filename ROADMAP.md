# Roadmap

loom-guard is the one destructive-command guard shared by Loom and Repo
Skills: a pure Rust crate and a small hook binary that parse an agent's
`PreToolUse` Bash call with a real shell parser and return allow, ask or deny
([`README.md`](README.md)). It is driving toward replacing the two hand-written
bash guards. They stay authoritative until the Rust guard has run in shadow
mode beside them and its recorded verdicts have been reviewed
([`README.md` §Status](README.md#status)). The standing constraints on the way
there are in [`CLAUDE.md`](CLAUDE.md): never deny on a guess, the parity corpus
is the spec, rule ids are stable, and p99 stays at or under 5 ms per Bash call.

Status as of 2026-12-21, `main` @ `c42ac41`. This file orders the work. It is
not the record: the rules and their modes are in [`README.md` §Rules](README.md#rules)
and `src/rules.rs`, the agreement with the bash guard is in
[`tests/corpus/REPORT.md`](tests/corpus/REPORT.md), and what shipped is in
[`CHANGELOG.md`](CHANGELOG.md). `WORK_PLAN.md` is a generated snapshot of the
tracker, not direction.

## Where it stands

- **Released.** `v0.1.0` and `v0.1.1` (both 2026-12-07) publish static Linux
  binaries for x86_64 and arm64 and an Apple-silicon macOS binary, with
  `SHA256SUMS` ([`README.md` §Install](README.md#install)). `v0.1.0` is
  described as "ready to run in shadow mode next to the bash guards"
  ([`CHANGELOG.md`](CHANGELOG.md)).
- **Unreleased.** `main` carries 21 changelog entries past `v0.1.1`, nearly
  all fixes to how the walker follows stdin, here-documents and `cd` into a
  nested shell. No issue schedules the next tag.
- **Rules.** The README table lists 62 rule ids. Seven are enforced, the
  catastrophic tier (six `deny`, one `ask`); the other 55 ship in `log` mode
  and record what they would have done. No rule has been promoted out of `log`
  since the first release.
- **Parity.** 4,296 of 4,598 judged corpus rows agree with the bash guard's
  expectation (93%). 166 rows are real gaps (164 missed, 2 enforced at the
  wrong strength) and 136 differ by design
  ([`tests/corpus/REPORT.md`](tests/corpus/REPORT.md)). The test fails below a
  60% floor (`AGREEMENT_FLOOR_PERCENT` in `tests/corpus.rs`) and fails when the
  committed report is stale (#83, #84, #111).
- **Latency.** The budget is p99 at or under 5 ms on a Linux fleet host
  ([`CLAUDE.md`](CLAUDE.md)). The only figure in the tree is 2.6 ms on an
  Apple-silicon workstation, quoted in the `v0.1.0` notes and "not recorded in
  the tree". CI runs the latency example as an informational step
  (`.github/workflows/ci.yml`); it does not fail a build.
- **Not ported.** The tmpfs and read-only-dirs families, and the masker, which
  the parser replaces ([`README.md` §Status](README.md#status)).
- **Shadow mode.** Nothing in this repository records that the shadow run has
  started, or what its verdicts show. That evidence lives with the callers
  ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).

## Now

One line of work is open: a shell must be judged on the input it really reads.
Three issues are claimed, each with a pull request. All three pull requests are
parked (see [Blocked and waiting](#blocked-and-waiting)).

- #67: a numbered here-string loses its fd, and a here-document on one skips
  its body (PR #71).
- #75: a function body is walked without the stdin of its call, so a shell
  inside it is never fed (PR #82).
- #91: a download piped into a shell behind `ssh` does not fire the
  pipe-to-shell rule (PR #94).

## Next

- #112: `ssh` options are parsed after the destination, so a flag in the
  remote command fires the pipe-to-shell rule falsely. It builds on PR #94, and
  its own body asks that the OpenSSH behaviour be confirmed from source before
  the acceptance criteria are used.
- #114: drop the unused `musl-tools` install from the native release jobs,
  once its decision is confirmed.

## Later

- **Promote rules out of `log`.** A promotion to `ask` or `deny` is a one-line
  change in `src/rules.rs`, and the pull request must cite the rule's verdict
  telemetry: fires, workarounds and sampled real catches
  ([`CLAUDE.md`](CLAUDE.md)). No candidate is named yet.
- **Retire the bash guards.** The stated end state
  ([`README.md`](README.md)); it follows the shadow-mode review, and the
  removal itself happens in the two caller repositories.

## Blocked and waiting

- **PRs #71, #82 and #94** each hit the review-cycle cap: five consecutive
  reviewed heads drew a blocking verdict, and the same descriptor-tracking area
  kept reopening. Each is held for a maintainer decision on the scope of the
  remaining work before another automatic fix cycle.
- **#112** waits on PR #94.
- **#114** carries a decision request. Option (a), remove `musl-tools` and its
  `CC` export, was auto-selected and is recorded on the issue as "not an
  operator ruling".
- **Recopying the corpus.** 60 rows carry a local `{{}}` split because Loom's
  own check lets their literal spelling through. Recopy and drop the local
  change when Loom encodes them at the source
  ([`tests/corpus/README.md`](tests/corpus/README.md)).
- **Rule promotion and bash-guard retirement** wait on reviewed shadow-mode
  verdicts ([`README.md` §Status](README.md#status)).

## Not planned

- **Denying on a guess.** An unparsed command or an unresolved write target is
  logged and allowed ([`CLAUDE.md`](CLAUDE.md)).
- **Weakening the catastrophic tier by configuration**
  ([`README.md` §Interface](README.md#interface)).
- **Telemetry, network, forge or config-store dependencies in the library.**
  The caller records the verdict ([`CLAUDE.md`](CLAUDE.md)).
- **Logic in shell.** The only shell is the one-line hook shims
  ([`CLAUDE.md`](CLAUDE.md)).
- **Renaming or reusing a rule id** ([`CLAUDE.md`](CLAUDE.md)).
- **Porting the masker.** The parser replaces it
  ([`README.md` §Status](README.md#status)).
- **Predicting where writes land under a sandbox.** Where a session is
  sandboxed, write confinement belongs to the OS
  ([`README.md` §Design](README.md#design),
  [loom#17182](https://github.com/2AMLogic/loom/issues/17182)).
- **Requiring 100% corpus agreement.** The bash guard is wrong on some rows
  and some differences are by design
  ([`tests/corpus/README.md`](tests/corpus/README.md)).
- **Closed as not planned:** #37 (a false deny on a contrived locale-dependent
  here-document shape), #38 (a fan-out cap for crafted eight-level nests;
  reopen if a real command exceeds the latency budget) and #72 (already fixed
  by an earlier change).

## Open direction questions

1. What ends the shadow period? The README says the bash guards stay
   authoritative until the Rust guard's recorded verdicts are reviewed, but no
   file or issue here states the exit criterion (how many verdicts, over how
   long, reviewed by whom) or where that review is tracked.
2. PRs #71, #82 and #94 are parked for a decision on scope. Should each be
   narrowed to its own issue and landed, or should stdin and descriptor
   tracking in `src/walk.rs` be redesigned once, with the three issues folded
   into that?
3. Of the 166 real corpus gaps, which must close before the bash guards can be
   retired? The largest areas are primary-checkout (40), heredoc-subst (39),
   rm-scope (26), write-confinement (17) and matching-precision (16); the only
   stated bar is the 60% floor, and no issue tracks any of them.
4. Are the tmpfs and read-only-dirs families to be ported later, or are they
   out for good? The README lists them as "not ported" without saying which.
5. Should the latency budget become a failing check on a Linux fleet host?
   `CLAUDE.md` says benchmarks guard it, but CI runs the latency example as
   informational only, and no Linux measurement is recorded in the tree.
