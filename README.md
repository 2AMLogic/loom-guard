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
