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

## Install

Each `v*` tag publishes the binary on its
[GitHub Release](https://github.com/2AMLogic/loom-guard/releases) as one
archive per target plus a `SHA256SUMS` file covering them all:

| Host | Target | Asset |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-musl` | `loom-guard-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 | `aarch64-unknown-linux-musl` | `loom-guard-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `aarch64-apple-darwin` | `loom-guard-aarch64-apple-darwin.tar.gz` |

The Linux binaries are static (musl), so they run on any distribution and
glibc. Each archive holds `loom-guard` and `LICENSE` at its top level.

To install by hand, or in an installer (Repo Skills' `install.sh
--guard-engine=rust` implements exactly these steps):

1. Map the host to a target: `uname -s` / `uname -m` of `Linux` / `x86_64` →
   `x86_64-unknown-linux-musl`; `Linux` / `aarch64` or `arm64` →
   `aarch64-unknown-linux-musl`; `Darwin` / `arm64` → `aarch64-apple-darwin`.
   Any other host has no release binary.
2. Download the archive and `SHA256SUMS` from the same release:

   ```sh
   version=0.1.0                      # the pinned release, without the v
   target=x86_64-unknown-linux-musl   # from step 1
   base=https://github.com/2AMLogic/loom-guard/releases/download/v$version
   curl -fsSLO "$base/loom-guard-$target.tar.gz"
   curl -fsSLO "$base/SHA256SUMS"
   ```

3. Verify the archive against its line in `SHA256SUMS`, and stop if it does
   not match or has no line:

   ```sh
   grep "  loom-guard-$target.tar.gz\$" SHA256SUMS | sha256sum -c -
   # macOS: ... | shasum -a 256 -c -
   ```

4. Extract the binary and install it executable:

   ```sh
   tar -xzf "loom-guard-$target.tar.gz" loom-guard
   install -m 0755 loom-guard <destination>/loom-guard
   ```

Pin one version and verify every download; never install from `latest`.

## Releasing

Add a `## [x.y.z]` section to [`CHANGELOG.md`](CHANGELOG.md), set the same
version in `Cargo.toml`, merge, then push the tag `vx.y.z`. The release
workflow refuses a tag that disagrees with `Cargo.toml` or has no changelog
section, and uses that section as the release notes.

## Status

Under construction (loom#17177). The parity corpus lives in
`tests/corpus/`, and the bash guards stay authoritative until the Rust guard
matches or improves on every corpus row in shadow mode.

## License

MIT
