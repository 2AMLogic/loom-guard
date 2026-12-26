# Working in loom-guard

This repo owns the destructive-command guard that Loom and Repo Skills share.
The cross-cutting 2AM rules live in
[`2AMLogic/2am` `CLAUDE.md`](https://github.com/2AMLogic/2am/blob/main/CLAUDE.md);
these are the local ones.

## Rules

- **The crate is a pure library.** No telemetry, network, forge or config-store
  dependency in `loom-guard`'s library. It takes a command, a cwd and a
  resolved config, and returns a `Verdict`. Recording belongs to the caller
  (`loom-daemon`).
- **Rule ids are stable.** A rule's id is part of the telemetry contract.
  Never reuse or rename an id: add a new one and retire the old one.
- **Unknown means log and allow.** If the parser can't parse a command, or a
  write target can't be resolved, the verdict is `allow`, with `parse=failed` or
  `parse=unresolved` and the construct class recorded. Never deny on a guess.
- **Every rule ships in `log` mode, except the catastrophic tier.** The
  catastrophic tier ships at the bash guard's current mode (`deny`, or `ask`
  where bash asks) and no configuration weakens it. It is exactly: recursive
  `rm` of `/`, `~`/`$HOME`, a repository's primary checkout (or an ancestor of
  it) or its `.git`; `dd`/`mkfs` and similar onto a disk device; a force push to
  the default branch; and deleting a remote repository. Every other rule,
  including those whose id keeps the bash `catastrophic:` telemetry prefix,
  ships in `log`. Promoting a rule to `ask` or `deny`, or adding one to the
  catastrophic tier, is a one-line change to its entry in `src/rules.rs`, and
  the PR must cite its verdict telemetry (fires, workarounds, sampled real
  catches).
- **The corpus is the spec.** Every behaviour change adds or updates rows in
  `tests/corpus/`. Never commit a literal catastrophic command: build it at
  runtime, as the corpus does, so an agent reading the file doesn't trip a
  guard.
- **Latency budget:** p99 ≤ 5 ms per Bash call on a Linux fleet host,
  including process start. Benchmarks guard it.
- **Shell is for hooks only.** The only shell in this repo is the
  one-line hook shims that `exec` the binary. No logic goes in them.

## Building

Use a private `CARGO_TARGET_DIR` per worktree. On robb-studio, put it under
`/Volumes/Stripe/agent-targets/`. Merge commits only; see the 2am rules.

## Direction

Where this project is going, and what is next, is in [`ROADMAP.md`](ROADMAP.md).
Read it before proposing or planning work. `WORK_PLAN.md` is a generated
snapshot of the tracker, not direction.

<!-- BEGIN LOOM ORCHESTRATION -->
This repository uses [Loom](https://github.com/2AMLogic/loom) for AI-powered development orchestration — see the Loom repository for the full guide (roles, labels, worktrees, configuration). When installed, Loom also writes a locally-substituted copy of that guide to `.loom/CLAUDE.md`.

Work is coordinated through `loom:` labels on issues and pull requests, and the same roles run either under `loom-daemon` or by hand in an attended session — daemon mode is optional. Create the labels once with `.loom/scripts/sync-labels.sh` (an install ships `.github/labels.yml` but does not create the labels on the forge). A pull request ready for review carries `loom:review-requested`; Judge reviews it and applies `loom:pr` (approved) or `loom:changes-requested`; Doctor fixes a `loom:changes-requested` pull request and returns it to `loom:review-requested`. Only a `loom:pr` pull request gets merged, and always via this repo's merge script (`.loom/scripts/merge-pr.sh`) — never a raw forge merge command such as `gh pr merge`. Full state machine: `.loom/docs/label-state-machine.md`.
<!-- END LOOM ORCHESTRATION -->

<!-- BEGIN REPO-SKILLS -->
This repository has [Repo Skills](https://github.com/2AMLogic/repo) v0.29.20 installed —
general repository hygiene and environment commands invoked as `/repo:<command>`. Run
`/repo:help` for the command list, or see `.claude/skills/repo/SKILL.md` for the full
guide. Hygiene commands apply safe, reversible fixes by default and report each
change; run with `--ask` to review first, and `--prune` to allow irreversible
removals. Managed by `install.sh` — edit outside the markers only.
<!-- END REPO-SKILLS -->
