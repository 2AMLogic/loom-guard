# loom-guard

One destructive-command guard for [Loom](https://github.com/2AMLogic/loom) and
[Repo Skills](https://github.com/2AMLogic/repo): a Rust crate plus a small
binary that read an agent's `PreToolUse` Bash call and return allow, ask or
deny.

It replaces the two bash guards, Loom's vendored `guard-destructive-generic.sh`
(about 16,400 lines) and Repo Skills' canonical `guard-destructive.sh` (about
12,700 lines). Both are hand-written shell parsers written in shell, and their
edge cases fed a constant stream of fixes
([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).

## Design

- **A real shell parser.** Commands are parsed with
  [`brush-parser`](https://crates.io/crates/brush-parser), chosen by measurement
  in [loom ADR 0028](https://github.com/2AMLogic/loom/pull/17189). It agreed
  with `bash -n` on 3,064 of 3,076 corpus commands and misread none of the guard
  repros silently.
- **Unknown means log and allow.** A construct the guard can't resolve to
  concrete paths is recorded and allowed, never denied by guesswork: a headless
  agent can't answer an ask, and every false deny costs a run.
- **Rules earn enforcement.** Each rule has a stable id and a mode (`log`, `ask`
  or `deny`). Rules start in `log` and move up only when their recorded
  verdicts show real catches.
- **A pure library.** The crate returns a `Verdict` and records nothing. The
  caller records it: `loom-daemon` links the crate and writes a `guard.verdict`
  span to the step's trace journal. The standalone binary, used by Repo Skills
  without Loom, writes no telemetry.
- **Write confinement belongs to the OS.** Where a session runs under a sandbox
  ([loom#17182](https://github.com/2AMLogic/loom/issues/17182)), the guard
  stops predicting where writes land.

## Interface

- stdin: Claude Code `PreToolUse` JSON (`tool_input.command`, `cwd`).
- stdout: nothing (allow), or the `hookSpecificOutput` decision JSON. The exit
  code is always 0.
- Config: env override, then `.loom/config.json` `guards.<name>`, then the
  shipped default. The Repo Skills spellings (`REPO_GUARD_*`) are read too.

## Status

Under construction (loom#17177). The parity corpus lives in
`tests/corpus/`, and the bash guards stay authoritative until the Rust guard
matches or improves on every corpus row in shadow mode.

## License

MIT
