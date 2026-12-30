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
| **[`loom-guard`](https://github.com/2AMLogic/loom-guard)** *(this repo)* | Shell referee — stateless Rust `PreToolUse` destructive-command guard (`brush-parser` AST, 62 rules) |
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
- The `loom-guard` hook reads Claude Code `PreToolUse` JSON from stdin. It
  exits 0 and writes the `hookSpecificOutput` decision JSON for ask or deny.
  Both an allow and a hook input or evaluation failure produce empty stdout.

### Completed verdicts for wrappers

Starting with v0.3.0, `loom-guard --verdict` implements the version 1
wrapper contract. For a Bash tool call, pass one UTF-8 JSON object on stdin.
Supply `tool_input.command` as a string and `cwd` as an absolute directory path.
Omitting `cwd` uses the process working directory. This request evaluates
`pwd` at the filesystem root.

```json
{"tool_input":{"command":"pwd"},"cwd":"/"}
```

After evaluation, exit 0 and exactly one JSON object on stdout signal
completion. The example above produces this result.

```json
{"schema_version":1,"decision":"allow","rule":null,"would":null,"parse":"understood","reason":null,"matches":[],"unresolved":[]}
```

The version 1 fields are required. Consumers may ignore additional fields.

| Field | Type and meaning |
|---|---|
| `schema_version` | Integer `1` identifies this wrapper and config contract. |
| `decision` | String `allow`, `ask` or `deny`. |
| `reason` | JSON null for allow. A string to show the user for ask or deny. |
| `parse` | String `understood` when parsing and resolution succeeded, `unresolved` when a construct or target could not be resolved, or `failed` when parsing failed or reached a parser limit. |
| `rule`, `would` | `rule` is the deciding or strongest logged rule id (string), or null for no match. `would` is `"ask"` or `"deny"` for a log-only match, otherwise null. |
| `matches`, `unresolved` | Arrays. Each match has a string `rule`, `tier` (`standard` or `catastrophic`), `mode` (`log`, `ask` or `deny`) and `action` (`ask` or `deny`). Unresolved entries are strings naming construct classes. |

Validate the exit status, the complete stdout and the fields above. Honor a
valid ask or deny even on a partial parse. Consume an allow only when
`parse` is `understood` **and** the configured Rust rules cover the policy
the wrapper needs to enforce. A log-mode match can return an understood allow
with `would: "ask"` or `would: "deny"`.

Use the wrapper's fallback for an unresolved or failed allow, an unsupported
policy, a timeout, a signal or a nonzero exit. Also fall back on empty,
malformed, truncated or multiple JSON results, a missing or unknown version,
or missing or invalid fields. Missing input, an invalid hook request, or
failure to start or finish evaluation makes `--verdict` exit unsuccessfully.
So does a `cwd` that is not an absolute path to a directory the process can
enter. `--verdict` resolves its symlinks and `..` before it reads config or
evaluates the command.
The command itself can have a shell syntax error and still yield a completed
verdict with `parse: "failed"`.

### Standalone config for Repo Skills and Loom

The hook and `--verdict` use the following precedence for each supported
`guards` key, highest first.

1. The process environment. The `REPO_*` spelling wins over `LOOM_*`.
2. `.repo/config.json` (linked Repo Skills install).
3. `.claude/skills/repo/config.json` (copy install).
4. `.loom-project/project.json` for `primaryCheckoutMutation` and `gitReadTree` only.
5. `.loom/config.json`, then the shipped default.

Paths are relative to the Git checkout containing the hook cwd. For each
path, a linked worktree uses its own file if it parses. Otherwise, when Git
metadata identifies a primary checkout for the same repository, it tries that
path there. A submodule uses files from its own checkout. A local file
shadows the primary copy at the same path even if it contains no guard keys.
Across paths, a missing key falls through and an explicit `false` wins.
An unrecognised family switch or `forceScope` value, such as `null` or a
number, also falls through. For `rmScope`, any string other than an opt-out
keeps it on. Missing, unreadable and invalid JSON files are skipped.
Outside a checkout, only environment and defaults apply.

The family toggles and force scope use these environment suffixes with
either the `REPO_` or `LOOM_` prefix.

| Key under `guards` | Environment suffix |
|---|---|
| `reversibleGh`, `cloudCli`, `sqlDdl` | `GUARD_REVERSIBLE_GH`, `GUARD_CLOUD`, `GUARD_SQL` |
| `gitReadTree`, `primaryCheckoutMutation` | `GUARD_GIT_READ_TREE`, `GUARD_PRIMARY_CHECKOUT_MUTATION` |
| `worktreeIsolation`, `stashScope`, `cargoCleanScope` | `GUARD_WORKTREE_ISOLATION`, `GUARD_STASH_SCOPE`, `GUARD_CARGO_CLEAN` |
| `rmScope`, `forceScope` | `RM_SCOPE`, `FORCE_SCOPE` |

Family switches accept JSON booleans and strings such as `"on"` and
`"off"`. `rmScope` also accepts `"repo"` and `"permissive"` (off).
Family enablement and enforcement are independent. For example, with
`{"guards":{"reversibleGh":true}}` in `.repo/config.json`, evaluating
`gh pr close 42` logs `would: "ask"`. Setting
`REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE=ask` makes the decision `ask`.

Set an individual rule's mode with `guards.modes.<rule-id>` in either Repo
Skills config or the legacy Loom config. Modes resolve per rule id. The
environment suffix is `GUARD_MODE_<RULE_ID>`, uppercase with non-alphanumerics
replaced by underscores. The catastrophic tier enforces at least its shipped
mode. Rust reads `gitReadTree` as a family switch. The Bash tier strings
`"ask"` and `"deny"` turn the family on but do not set the rule's mode. To
enforce either tier, also set `guards.modes.git-read-tree` to it.

`guards.forceScope` accepts the strings `all` (default), `off`, or `protected`. In
protected scope, pushes with refspecs use the branches they name. A force
push without a refspec and a hard reset use the checked-out branch. Protected
branches are `main`, `master`, the branch named by `origin/HEAD`, and the one
named by `LOOM_DEFAULT_BRANCH`. A wrapper using `REPO_DEFAULT_BRANCH` must
pass its chosen value as `LOOM_DEFAULT_BRANCH`. Detached or ambiguous
targets also match.
The reported rule ids are `force-op:all`, `force-op:protected` and
`force-op:detached`. This scope applies to the standard force-op rules.

**Keep Bash for policies that depend on these Repo Skills settings.** The
binary ignores `guards.positionalMaskAllowlist` (quoted argument masking),
`guards.rmAllowDirs` (directory exceptions), `guards.readOnlyFastPath` and
`guards.readOnlyFastPathExtra` (read-only shortcut), and
`guards.scratchRoot` and `guards.tmpfsScratch` (scratch policy), including
their project-config and environment forms where applicable. The binary
also uses the built-in `.loom/worktrees` location for managed worktrees and
ignores `worktree.root`. Engine selection,
decision logging and binary timeouts belong to the wrapper. The supported
settings and sources above are the standalone compatibility surface.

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
| `sql-ddl` | standard | log | deny | sqlDdl |
| `sql-delete-no-where` | standard | log | deny | sqlDdl |
| `reversible-gh:pr-close` | standard | log | ask | reversibleGh |
| `reversible-gh:issue-close` | standard | log | ask | reversibleGh |
| `reversible-gh:label-delete` | standard | log | ask | reversibleGh |
| `gh-comment-body-literal-at` | standard | log | deny | — |
| `gh-edit-body-literal-at` | standard | log | deny | — |
| `gh-api-rawfield-body-literal-at` | standard | log | deny | — |
| `loom:gh-pr-merge-redirect` | standard | log | deny | — |
| `cargo-clean-scope-outside-repo` | standard | log | deny | cargoCleanScope |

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
   version=0.3.0                      # the pinned release, without the v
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
