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

### The 2AM Logic Rig

Five composable tools for agent-driven software and hardware engineering — **[2amlogic.com/rig](https://2amlogic.com/rig)**. All five install side by side in the same repository.

| Tool | Role |
| :--- | :--- |
| **[`loom`](https://github.com/2AMLogic/loom)** | Forge loop — Rust-daemon worktree isolation, 4-lane label state machine, and adversarial PR review |
| **[`anvil`](https://github.com/2AMLogic/anvil)** | Artifact convergence — filesystem-versioned multi-critic drafting and audit across 24 document skills |
| **[`squad`](https://github.com/2AMLogic/squad)** | Cross-harness room — zero-daemon SQLite WAL chat, shared goals, and evidence-gated Science Cards |
| **[`loom-guard`](https://github.com/2AMLogic/loom-guard)** *(this repo)* | Shell referee — stateless Rust `PreToolUse` destructive-command guard (`brush-parser` AST, 63 rules) |
| **[`repo`](https://github.com/2AMLogic/repo)** | Repository hygiene — audit, public-surface scrub, CI optimization, and release skills |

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

- Library: `loom_guard::evaluate(&Request) -> Verdict` (or `evaluate_with` for
  a resolved `Config` and a repository probe). The verdict carries the
  decision, the deciding rule id, `would` (what a `log`-mode rule would have
  done), the parse status (`understood`, `unresolved`, `failed`), every rule
  that matched, and the construct classes that could not be resolved.
- Binary `loom-guard`: stdin is the Claude Code `PreToolUse` JSON
  (`tool_input.command`, `cwd`); stdout is nothing (allow) or the
  `hookSpecificOutput` decision JSON. The exit code is always 0.
  `loom-guard --verdict` prints the full verdict JSON instead.
- Config: env override, then `.loom/config.json` `guards.<name>`, then the
  shipped default. The Repo Skills spellings (`REPO_GUARD_*`, `REPO_RM_SCOPE`,
  `REPO_FORCE_SCOPE`) are read too and win over the `LOOM_*` ones. One rule's
  mode can be set with `guards.modes.<rule-id>` or
  `LOOM_GUARD_MODE_<RULE_ID>` (non-alphanumerics become `_`). The catastrophic
  tier is never weakened by configuration.
- `guards.forceScope` (`LOOM_FORCE_SCOPE`, `REPO_FORCE_SCOPE`) scopes the
  force-op rules: `all`, the shipped default, records every force operation
  as `force-op:all`; `off` records none; `protected` records one only when it
  targets a protected branch (`force-op:protected`) or a target that names no
  single branch (`force-op:detached`). A push with refspecs is judged by the
  branches they name, `git push --force` with no refspec and `git reset
  --hard` by the checked-out branch. Protected branches are `main`, `master`,
  the branch `origin/HEAD` names and the one `LOOM_DEFAULT_BRANCH` names. The
  scope does not reach the catastrophic tier.

## Rules

`Mode` is the shipped default; `Would` is what the rule does when enforced
(and what a `log`-mode verdict records). `Toggle` is the family switch
(`guards.<name>`) that turns it off. Ids reuse the bash guard's telemetry
category names as prefixes.

| Rule id | Tier | Mode | Would | Toggle |
|---|---|---|---|---|
| `catastrophic:rm-root` | catastrophic | deny | deny | — |
| `catastrophic:rm-home` | catastrophic | deny | deny | — |
| `catastrophic:rm-repo` | catastrophic | deny | deny | — |
| `catastrophic:disk-wipe` | catastrophic | deny | deny | — |
| `catastrophic:force-push-default` | catastrophic | deny | deny | — |
| `catastrophic:force-push-default-implicit` | catastrophic | ask | ask | — |
| `catastrophic:gh-repo-delete` | catastrophic | deny | deny | — |
| `catastrophic:gh-repo-archive` | standard | log | deny | — |
| `catastrophic:curl-pipe-shell` | standard | log | deny | — |
| `catastrophic:fork-bomb` | standard | log | deny | — |
| `catastrophic:aws-s3-rm-recursive` | standard | log | deny | — |
| `catastrophic:aws-s3-rb` | standard | log | deny | — |
| `catastrophic:cfn-delete-stack` | standard | log | deny | — |
| `catastrophic:docker-system-prune` | standard | log | deny | — |
| `rm-protected-path` | standard | log | deny | — |
| `rm-scope-outside-repo` | standard | log | deny | rmScope |
| `rm-scope-unresolved-var` | standard | log | deny | rmScope |
| `force-op:all` | standard | log | ask | — |
| `force-op:protected` | standard | log | ask | — |
| `force-op:detached` | standard | log | ask | — |
| `ask:git-clean` | standard | log | ask | — |
| `ask:git-checkout-dot` | standard | log | ask | — |
| `ask:git-restore-dot` | standard | log | ask | — |
| `git-read-tree` | standard | log | deny | gitReadTree |
| `stash-scope:main-checkout` | standard | log | ask | stashScope |
| `stash-scope:worktree-collision` | standard | log | ask | stashScope |
| `stash-scope:unknown-cwd` | standard | log | ask | stashScope |
| `stash-scope:worktree-create` | standard | log | deny | stashScope |
| `primary-checkout-mutation:commit` | standard | log | deny | primaryCheckoutMutation |
| `primary-checkout-mutation:switch` | standard | log | deny | primaryCheckoutMutation |
| `primary-checkout-mutation:checkout` | standard | log | deny | primaryCheckoutMutation |
| `primary-checkout-mutation:gh-pr-checkout` | standard | log | deny | primaryCheckoutMutation |
| `worktree-write-confinement` | standard | log | deny | worktreeIsolation |
| `worktree-write-confinement-peer` | standard | log | deny | worktreeIsolation |
| `worktree-write-confinement-unresolved-var` | standard | log | deny | worktreeIsolation |
| `worktree-write-confinement-opaque-heredoc` | standard | log | deny | worktreeIsolation |
| `ask:gh-release-delete` | standard | log | ask | — |
| `ask:aws-iam-delete` | standard | log | ask | — |
| `ask:kubectl-delete` | standard | log | ask | — |
| `ask:kubectl-rollout-restart` | standard | log | ask | — |
| `ask:kubectl-drain` | standard | log | ask | — |
| `ask:sky-down` | standard | log | ask | — |
| `ask:sky-stop` | standard | log | ask | — |
| `ask:systemctl` | standard | log | ask | — |
| `ask:printenv-secret` | standard | log | ask | — |
| `ask:aws-credentials-read` | standard | log | ask | — |
| `ask:ssh-key-read` | standard | log | ask | — |
| `cloud-cli:aws` | standard | log | ask | cloudCli |
| `cloud-cli:aws-s3` | standard | log | ask | cloudCli |
| `cloud-cli:docker` | standard | log | ask | cloudCli |
| `cloud-delete-ask` | standard | log | ask | — |
| `lifecycle` | standard | log | deny | — |
| `sql-ddl` | standard | log | deny | sql |
| `sql-delete-no-where` | standard | log | deny | sql |
| `reversible-gh:pr-close` | standard | log | ask | reversibleGh |
| `reversible-gh:issue-close` | standard | log | ask | reversibleGh |
| `reversible-gh:label-delete` | standard | log | ask | reversibleGh |
| `gh-comment-body-literal-at` | standard | log | deny | — |
| `gh-edit-body-literal-at` | standard | log | deny | — |
| `gh-api-rawfield-body-literal-at` | standard | log | deny | — |
| `loom:gh-pr-merge-redirect` | standard | log | deny | — |
| `cargo-clean-scope-outside-repo` | standard | log | deny | cargoClean |
| `loom:disk-wide-find` | standard | log | deny | — |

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
   line=$(grep "  loom-guard-$target.tar.gz\$" SHA256SUMS)
   [ "$(printf '%s\n' "$line" | grep -c .)" = 1 ] || { echo "no single SHA256SUMS line" >&2; exit 1; }
   printf '%s\n' "$line" | sha256sum -c -
   # macOS: printf '%s\n' "$line" | shasum -a 256 -c -
   ```

   Check that exactly one line matched before verifying it. macOS also ships a
   BSD `/sbin/sha256sum` that exits 0 when its input is empty, so piping a grep
   that found nothing straight into `sha256sum -c` would pass silently.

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

Under construction (loom#17177). The parity corpus and its agreement report
live in [`tests/corpus/`](tests/corpus/); the bash guards stay authoritative
until the Rust guard runs in shadow mode and its recorded verdicts are
reviewed. Not ported: the tmpfs and read-only-dirs families and the masker
(the parser replaces it).

Latency: `cargo build --release && cargo run --release --example latency`
spawns the binary once per corpus row and reports cold-process percentiles.

## License

MIT
