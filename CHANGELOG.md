# Changelog

All notable changes to loom-guard are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). The section for a version becomes
its GitHub Release notes, so a tag cannot be released without one.

## [Unreleased]

## [0.1.1] - 2026-12-07

### Fixed

- A command after a block nested past the cap (200 levels) is judged again
  ([#5](https://github.com/2AMLogic/loom-guard/issues/5)). Before, only the
  text before the outermost too-deep construct was judged, and everything
  after it was allowed. Now the nesting scanner also splits the command into
  top-level segments, at newlines and at the control operators `;`, `&`, `|`,
  `&&`, `||`, `|&`, `;;` and `;&` met at nesting depth zero, outside quotes,
  escapes and comments (the `&` of `>&`, `<&` and `&>`, and the `|` of `>|`,
  are redirections and do not split). A segment that nests past the cap is cut where its outermost
  too-deep construct starts, keeping the text before it (`:` if none); every
  other segment, and every separator, is kept as written. The result is parsed
  and judged as one command, so a `cd` or an assignment before the deep block
  still applies after it. If that does not parse, it is parsed again with each
  over-deep segment replaced by `:` whole, and then the whole-line fallback
  runs. As before, the verdict records `parse=failed` and `nesting-depth`, and
  only catastrophic-tier rules enforce. Still allowed unjudged: commands
  inside the deep block or after it in the same segment, and everything after
  a block that is never closed.

### Changed

- The parity corpus is recopied from Loom commit `ea1dc14`, after
  [loom#17219](https://github.com/2AMLogic/loom/pull/17219) encoded
  catastrophic command words at the source
  ([#4](https://github.com/2AMLogic/loom-guard/issues/4)). It has 4,104 rows;
  agreement is 3,746 of 4,095 judged rows (91%), against 3,748 of 4,097 for
  the copy it replaces. 22 rows that Loom's own check still lets through are
  encoded here; `tests/corpus/README.md` lists them and both sha256 sums.

### Added

- Test `committed_corpus_holds_no_literal_catastrophic_spelling`: it fails if
  a line of the corpus, `REPORT.md` or the corpus README matches Loom's list
  of catastrophic spellings, or if a corpus row trips a catastrophic-tier rule
  when each `{{}}` is read as a space rather than nothing
  ([#4](https://github.com/2AMLogic/loom-guard/issues/4)).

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
