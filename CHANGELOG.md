# Changelog

All notable changes to loom-guard are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). The section for a version becomes
its GitHub Release notes, so a tag cannot be released without one.

## [Unreleased]

### Fixed

- A construct nested past the depth bound no longer hides the rest of the
  command. The guard now judges everything around it, so a catastrophic
  command after it is denied; before, only what preceded it was judged. A
  command inside the over-deep construct is still not judged: the guard
  allows the construct whole and records `nesting-depth` with `parse=failed`.

## [0.1.0] - 2026-12-07

First release: the Rust guard, ready to run in shadow mode next to the bash
guards ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).

### Added

- Guard engine: commands are parsed with `brush-parser` (loom ADR 0028), and
  every simple command that would run is walked, including substitutions,
  `bash -c` and `eval` payloads, wrapper commands and `cd` tracking. As
  shipped, the guard does not deny on a guess. A target it cannot resolve is
  matched only by `log`-mode rules (`rm-scope-unresolved-var`,
  `worktree-write-confinement-unresolved-var`). When parsing fails, the guard
  judges the longest run of whole lines that parses, and only catastrophic-tier
  matches there can deny. Every other match drops to `log`. The verdict records
  the parse status.
- 61 rules with stable ids. Only the catastrophic tier is enforced: removing
  `/`, the home directory, the repo root or `.git`; wiping a disk;
  force-pushing the default branch (an implicit push to it asks); deleting a
  repository. Every other rule runs in `log` mode and records what it would
  have done.
- Hook binary: reads Claude Code `PreToolUse` JSON, prints nothing on allow,
  always exits 0, and caps nesting depth so deep input cannot crash it.
- Parity corpus (4,097 judged rows, 91% agreement with the bash guard's
  expectations), with a report and a cold-start latency harness: p99 2.6 ms on
  an M3 Ultra (measured on #3; not recorded in the tree).
- Release workflow: a `v*` tag builds static musl binaries for x86_64 and
  arm64 Linux and a binary for Apple-silicon macOS, and publishes them as
  `loom-guard-<target>.tar.gz` with a `SHA256SUMS` file
  ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).
- README "Install": the download and verify steps an installer implements.
