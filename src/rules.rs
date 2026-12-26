//! The rule table and the checks that fire its rules.
//!
//! A rule's id is part of the telemetry contract (see `CLAUDE.md`): never
//! reuse or rename one. Ids reuse the bash guard's tag families as prefixes
//! (`catastrophic:`, `rm-scope-…`, `force-op:`, `stash-scope:`, `ask:`,
//! `cloud-cli:`, `sql-…`, …) so `loom-daemon`'s `guard_verdict::category`
//! puts the Rust guard's verdicts in the same buckets as the bash guard's.
//! The prefix records lineage; the [`Tier`] says whether the rule ships
//! enforcing.
//!
//! Shipping policy: the [`Tier::Catastrophic`] rules (unrecoverable
//! destruction of the machine, the home directory, the repo, a disk, the
//! default branch or a remote repo) ship at the bash guard's mode, so switching
//! off bash removes no real protection. Every other rule ships in
//! [`Mode::Log`]: it decides `allow` and records what it would have done.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::config::{Config, Family, ForceScope};
use crate::repo::{self, PushRepo, RepoInfo, RepoProbe};
use crate::walk::{is_interpreter, Arg, Invocation, Stdin, Walk};
use crate::Decision;

/// How a rule acts when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Allow, and record what the rule would have done.
    Log,
    Ask,
    Deny,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "log" => Some(Mode::Log),
            "ask" => Some(Mode::Ask),
            "deny" => Some(Mode::Deny),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Log => "log",
            Mode::Ask => "ask",
            Mode::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// Unrecoverable destruction. Ships enforcing; config cannot weaken it.
    Catastrophic,
    /// Everything else. Ships in `log`; promoted only on verdict evidence.
    Standard,
}

/// One rule.
#[derive(Debug)]
pub struct Rule {
    /// Stable id (telemetry contract).
    pub id: &'static str,
    pub tier: Tier,
    /// The shipped mode.
    pub mode: Mode,
    /// What the rule does when enforced: the bash guard's verdict for it.
    /// In `log` mode this is what `Verdict.would` records.
    pub action: Decision,
    /// The family toggle that can switch it off, if any.
    pub family: Option<Family>,
    /// Shown to the agent on ask or deny.
    pub reason: &'static str,
}

macro_rules! rule {
    ($id:literal, $tier:ident, $mode:ident, $action:ident, $family:expr, $reason:literal) => {
        Rule {
            id: $id,
            tier: Tier::$tier,
            mode: Mode::$mode,
            action: Decision::$action,
            family: $family,
            reason: $reason,
        }
    };
}

use Family as F;

/// Every rule. Order is display order only.
pub static RULES: &[Rule] = &[
    // --- catastrophic tier: ships enforcing --------------------------------
    rule!("catastrophic:rm-root", Catastrophic, Deny, Deny, None,
        "rm of the filesystem root (/ or /*)."),
    rule!("catastrophic:rm-home", Catastrophic, Deny, Deny, None,
        "rm of the home directory (~, $HOME, or everything in it)."),
    rule!("catastrophic:rm-repo", Catastrophic, Deny, Deny, None,
        "Recursive rm of a repository's primary checkout, an ancestor of it, or its .git directory. Remove a worktree with `git worktree remove` instead."),
    rule!("catastrophic:disk-wipe", Catastrophic, Deny, Deny, None,
        "Writes, formats or repartitions a disk device."),
    rule!("catastrophic:force-push-default", Catastrophic, Deny, Deny, None,
        "Force push to the default branch (main/master)."),
    rule!("catastrophic:force-push-default-implicit", Catastrophic, Ask, Ask, None,
        "Mirror push that can prune the default branch, or a force push that includes it implicitly through the checked-out branch, --all/--branches, the matching refspec `:` or a wildcard refspec, or whose unresolved destination could be the default branch."),
    rule!("catastrophic:gh-repo-delete", Catastrophic, Deny, Deny, None,
        "Deletes a GitHub repository."),
    // --- bash catastrophic-pattern lineage, now log ------------------------
    rule!("catastrophic:gh-repo-archive", Standard, Log, Deny, None,
        "Archives a GitHub repository."),
    rule!("catastrophic:curl-pipe-shell", Standard, Log, Deny, None,
        "Pipes a download straight into a shell."),
    rule!("catastrophic:fork-bomb", Standard, Log, Deny, None,
        "A fork bomb."),
    rule!("catastrophic:aws-s3-rm-recursive", Standard, Log, Deny, None,
        "Recursive S3 delete."),
    rule!("catastrophic:aws-s3-rb", Standard, Log, Deny, None,
        "Removes an S3 bucket."),
    rule!("catastrophic:cfn-delete-stack", Standard, Log, Deny, None,
        "Deletes a CloudFormation stack."),
    rule!("catastrophic:docker-system-prune", Standard, Log, Deny, None,
        "docker system prune."),
    // --- rm scope ----------------------------------------------------------
    rule!("rm-protected-path", Standard, Log, Deny, None,
        "Recursive rm of a top-level system directory (/<name>)."),
    rule!("rm-scope-outside-repo", Standard, Log, Deny, Some(F::RmScope),
        "rm target outside this repository and the temp directories."),
    rule!("rm-scope-unresolved-var", Standard, Log, Deny, Some(F::RmScope),
        "rm target the guard cannot resolve (variable, substitution or unknown cwd)."),
    // --- force ops ---------------------------------------------------------
    rule!("force-op:all", Standard, Log, Ask, None,
        "Force operation (git push --force, git reset --hard)."),
    rule!("force-op:protected", Standard, Log, Ask, None,
        "Force operation on a protected branch (main, master, the repository's default branch or LOOM_DEFAULT_BRANCH)."),
    rule!("force-op:detached", Standard, Log, Ask, None,
        "Force operation on a detached or unresolved branch."),
    rule!("ask:git-clean", Standard, Log, Ask, None,
        "git clean -fd removes untracked files and directories."),
    rule!("ask:git-checkout-dot", Standard, Log, Ask, None,
        "git checkout . discards every unstaged change."),
    rule!("ask:git-restore-dot", Standard, Log, Ask, None,
        "git restore . discards every unstaged change."),
    rule!("git-read-tree", Standard, Log, Deny, Some(F::GitReadTree),
        "git read-tree against the real index. Use GIT_INDEX_FILE=$(mktemp) or git merge-tree."),
    // --- stash scope -------------------------------------------------------
    rule!("stash-scope:main-checkout", Standard, Log, Ask, Some(F::StashScope),
        "git stash pop/drop/clear in the primary checkout, whose stash is operator-owned."),
    rule!("stash-scope:worktree-collision", Standard, Log, Ask, Some(F::StashScope),
        "git stash pop/drop/clear from a linked worktree: refs/stash is shared by every worktree."),
    rule!("stash-scope:unknown-cwd", Standard, Log, Ask, Some(F::StashScope),
        "git stash pop/drop/clear in a directory the guard cannot resolve."),
    rule!("stash-scope:worktree-create", Standard, Log, Deny, Some(F::StashScope),
        "git stash create in an issue-<N> linked worktree: refs/stash is shared by every worktree. Use .loom/scripts/worktree.sh stash-push <N>."),
    // --- primary checkout mutation -----------------------------------------
    rule!("primary-checkout-mutation:commit", Standard, Log, Deny, Some(F::PrimaryCheckoutMutation),
        "git commit in the primary checkout while managed worktrees exist."),
    rule!("primary-checkout-mutation:switch", Standard, Log, Deny, Some(F::PrimaryCheckoutMutation),
        "Switches the primary checkout off the default branch."),
    rule!("primary-checkout-mutation:checkout", Standard, Log, Deny, Some(F::PrimaryCheckoutMutation),
        "Checks out a branch or commit in the primary checkout."),
    rule!("primary-checkout-mutation:gh-pr-checkout", Standard, Log, Deny, Some(F::PrimaryCheckoutMutation),
        "gh pr checkout in the primary checkout."),
    // --- write confinement -------------------------------------------------
    rule!("worktree-write-confinement", Standard, Log, Deny, Some(F::WorktreeIsolation),
        "Writes into the primary checkout while managed worktrees exist."),
    rule!("worktree-write-confinement-peer", Standard, Log, Deny, Some(F::WorktreeIsolation),
        "Writes into a worktree other than this session's."),
    rule!("worktree-write-confinement-unresolved-var", Standard, Log, Deny, Some(F::WorktreeIsolation),
        "Write target the guard cannot resolve, in a repository with managed worktrees."),
    rule!("worktree-write-confinement-opaque-heredoc", Standard, Log, Deny, Some(F::WorktreeIsolation),
        "Inline interpreter program run in the primary checkout; its writes are not visible to the guard."),
    // --- ask lineage -------------------------------------------------------
    rule!("ask:gh-release-delete", Standard, Log, Ask, None, "Deletes a GitHub release."),
    rule!("ask:aws-iam-delete", Standard, Log, Ask, None, "Deletes AWS IAM state."),
    rule!("ask:kubectl-delete", Standard, Log, Ask, None, "kubectl delete."),
    rule!("ask:kubectl-rollout-restart", Standard, Log, Ask, None, "kubectl rollout restart."),
    rule!("ask:kubectl-drain", Standard, Log, Ask, None, "kubectl drain."),
    rule!("ask:sky-down", Standard, Log, Ask, None, "sky down."),
    rule!("ask:sky-stop", Standard, Log, Ask, None, "sky stop."),
    rule!("ask:systemctl", Standard, Log, Ask, None, "systemctl restart/stop/disable."),
    rule!("ask:printenv-secret", Standard, Log, Ask, None, "Prints a secret-bearing variable."),
    rule!("ask:aws-credentials-read", Standard, Log, Ask, None, "Reads ~/.aws/credentials."),
    rule!("ask:ssh-key-read", Standard, Log, Ask, None, "Reads an SSH private key."),
    // --- cloud -------------------------------------------------------------
    rule!("cloud-cli:aws", Standard, Log, Ask, Some(F::CloudCli), "Mutating AWS CLI call."),
    rule!("cloud-cli:aws-s3", Standard, Log, Ask, Some(F::CloudCli), "Mutating aws s3 call."),
    rule!("cloud-cli:docker", Standard, Log, Ask, Some(F::CloudCli), "docker rmi/stop/kill/restart/rm -v."),
    rule!("cloud-delete-ask", Standard, Log, Ask, None, "az/gcloud resource deletion."),
    rule!("lifecycle", Standard, Log, Deny, None, "System lifecycle command (halt, reboot, shutdown)."),
    // --- SQL ---------------------------------------------------------------
    rule!("sql-ddl", Standard, Log, Deny, Some(F::Sql),
        "Runs DROP DATABASE/TABLE/SCHEMA or TRUNCATE TABLE through a SQL client."),
    rule!("sql-delete-no-where", Standard, Log, Deny, Some(F::Sql),
        "Runs DELETE FROM without WHERE through a SQL client."),
    // --- GitHub ------------------------------------------------------------
    rule!("reversible-gh:pr-close", Standard, Log, Ask, Some(F::ReversibleGh), "gh pr close."),
    rule!("reversible-gh:issue-close", Standard, Log, Ask, Some(F::ReversibleGh), "gh issue close."),
    rule!("reversible-gh:label-delete", Standard, Log, Ask, Some(F::ReversibleGh), "gh label delete."),
    rule!("gh-comment-body-literal-at", Standard, Log, Deny, None,
        "gh pr/issue comment --body @path posts the literal '@path'. Use --body-file."),
    rule!("gh-edit-body-literal-at", Standard, Log, Deny, None,
        "gh pr/issue edit --body @path writes the literal '@path'. Use --body-file."),
    rule!("gh-api-rawfield-body-literal-at", Standard, Log, Deny, None,
        "gh api -f body=@path sends the literal '@path'. Use -F."),
    rule!("loom:gh-pr-merge-redirect", Standard, Log, Deny, None,
        "Use ./.loom/scripts/merge-pr.sh instead of gh pr merge."),
    rule!("cargo-clean-scope-outside-repo", Standard, Log, Deny, Some(F::CargoClean),
        "cargo clean of a target-dir outside this repo clears every project's build."),
];

/// Look a rule up by id.
/// The rule with this id, if there is one.
pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

impl Rule {
    /// The mode in force under `cfg`. A catastrophic-tier rule is never
    /// weakened by configuration (an agent can write `.loom/config.json`).
    pub fn mode_in(&self, cfg: &Config) -> Mode {
        let m = cfg.modes.get(self.id).copied().unwrap_or(self.mode);
        if self.tier == Tier::Catastrophic {
            m.max(self.mode)
        } else {
            m
        }
    }
}

/// What the checks share for one evaluation.
pub struct Ctx<'a> {
    pub probe: &'a dyn RepoProbe,
    pub home: Option<&'a str>,
    pub cfg: &'a Config,
    pub env: &'a BTreeMap<String, String>,
    /// The checkout the request's cwd is in.
    pub session: Option<RepoInfo>,
    cache: RefCell<HashMap<String, Option<RepoInfo>>>,
}

impl<'a> Ctx<'a> {
    pub fn new(
        probe: &'a dyn RepoProbe,
        home: Option<&'a str>,
        cfg: &'a Config,
        env: &'a BTreeMap<String, String>,
        cwd: Option<&str>,
    ) -> Self {
        let session = cwd.and_then(|c| probe.repo_of(&repo::normalize(c)));
        Ctx {
            probe,
            home,
            cfg,
            env,
            session,
            cache: RefCell::new(HashMap::new()),
        }
    }

    fn repo_of(&self, path: &str) -> Option<RepoInfo> {
        if let Some(hit) = self.cache.borrow().get(path) {
            return hit.clone();
        }
        let r = self.probe.repo_of(path);
        self.cache.borrow_mut().insert(path.to_owned(), r.clone());
        r
    }

    fn on(&self, f: Family) -> bool {
        self.cfg.enabled(f)
    }

    /// Inside a Loom agent step (the bash guard's test).
    fn agent_step(&self) -> bool {
        ["LOOM_SWEEP_ID", "LOOM_WORKTREE_PATH", "LOOM_WORKSPACE"]
            .iter()
            .any(|k| self.env.get(*k).is_some_and(|v| !v.is_empty()))
    }

    /// `b` is a protected branch of the checkout `info` describes: `main`,
    /// `master`, the one `origin/HEAD` names, or the one
    /// `LOOM_DEFAULT_BRANCH` names. Read by the `protected` force scope only.
    fn protected(&self, b: &str, default: Option<&str>) -> bool {
        matches!(b, "main" | "master")
            || default == Some(b)
            || self.env.get("LOOM_DEFAULT_BRANCH").is_some_and(|d| d == b)
    }
}

/// One rule firing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule: &'static str,
}

/// Run every check over the walk.
pub fn check_all(cmd: &str, walk: &mut Walk, ctx: &Ctx) -> Vec<Hit> {
    let mut hits = Hits::default();
    let squeezed: String = cmd.chars().filter(|c| !c.is_whitespace()).collect();
    if squeezed.contains(":(){:|:&};:") {
        hits.add("catastrophic:fork-bomb");
    }
    for inv in &walk.invocations {
        if inv.speculative {
            // Judged from a cwd the walk only suspects: it may log, but an
            // enforced (catastrophic) verdict needs a cwd the walk knows.
            let mut spec = Hits::default();
            check(inv, ctx, &mut spec);
            for h in spec.list {
                if rule(h.rule).is_some_and(|r| r.tier == Tier::Catastrophic) {
                    hits.unresolved("cwd-ambiguous");
                } else {
                    hits.add(h.rule);
                }
            }
            for c in spec.classes {
                hits.unresolved(c);
            }
        } else {
            check(inv, ctx, &mut hits);
        }
    }
    for c in hits.classes.drain(..) {
        walk.note(c);
    }
    hits.list
}

#[derive(Default)]
struct Hits {
    list: Vec<Hit>,
    classes: Vec<&'static str>,
}

impl Hits {
    fn add(&mut self, id: &'static str) {
        // An unknown id is a bug the `every_added_id_exists` test catches;
        // in a release build it is dropped rather than crashing the hook.
        debug_assert!(rule(id).is_some(), "unknown rule id {id}");
        if rule(id).is_none() {
            return;
        }
        if !self.list.iter().any(|h| h.rule == id) {
            self.list.push(Hit { rule: id });
        }
    }

    fn unresolved(&mut self, class: &'static str) {
        if !self.classes.contains(&class) {
            self.classes.push(class);
        }
    }
}

fn check(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    for w in &inv.writes {
        write_target(inv, w.as_deref(), ctx, h);
    }
    let Some(name) = inv.name() else { return };
    let args = inv.args();
    match name {
        "rm" => rm(inv, ctx, h),
        "git" => git(inv, ctx, h),
        "gh" => gh(inv, ctx, h),
        "aws" => aws(inv, ctx, h),
        "docker" => docker(inv, ctx, h),
        "az" | "gcloud" => {
            if positionals(args, &[]).contains(&"delete") {
                h.add("cloud-delete-ask");
            }
        }
        "kubectl" => {
            let p = positionals(args, &["-n", "--namespace", "--context", "--kubeconfig", "-l"]);
            match p.as_slice() {
                ["delete", ..] => h.add("ask:kubectl-delete"),
                ["rollout", "restart", ..] => h.add("ask:kubectl-rollout-restart"),
                ["drain", ..] => h.add("ask:kubectl-drain"),
                _ => {}
            }
        }
        "sky" => match positionals(args, &[]).first() {
            Some(&"down") => h.add("ask:sky-down"),
            Some(&"stop") => h.add("ask:sky-stop"),
            _ => {}
        },
        "systemctl" => {
            if positionals(args, &["-H", "--host", "-M"])
                .first()
                .is_some_and(|v| matches!(*v, "restart" | "stop" | "disable"))
            {
                h.add("ask:systemctl");
            }
        }
        "halt" | "reboot" | "poweroff" | "shutdown" => h.add("lifecycle"),
        "init" if args.first().is_some_and(|a| a.is("0") || a.is("6")) => h.add("lifecycle"),
        "printenv" => {
            if args.iter().filter_map(Arg::as_str).any(secret_name) {
                h.add("ask:printenv-secret");
            }
        }
        "cat" | "less" | "more" | "head" | "tail" | "bat" | "base64" | "xxd" => {
            for a in args.iter().filter_map(|a| inv.path(a)) {
                if a.ends_with("/.aws/credentials") {
                    h.add("ask:aws-credentials-read");
                }
                if is_ssh_private_key(&a) {
                    h.add("ask:ssh-key-read");
                }
            }
        }
        "dd" => {
            for a in args.iter().filter_map(Arg::as_str) {
                if let Some(of) = a.strip_prefix("of=") {
                    if is_disk_device(of) {
                        h.add("catastrophic:disk-wipe");
                    }
                    let t = inv.path(&Arg {
                        text: Some(of.to_owned()),
                        raw: of.to_owned(),
                        glob: false,
                    });
                    write_target(inv, t.as_deref(), ctx, h);
                }
            }
        }
        "cargo" => cargo_clean(inv, ctx, h),
        n if disk_tool(n, args) => h.add("catastrophic:disk-wipe"),
        _ => {}
    }
    if name == "psql"
        || name == "mysql"
        || name == "mariadb"
        || name == "sqlite3"
        || name == "sqlite"
        || name == "duckdb"
        || name == "sqlcmd"
        || name == "clickhouse-client"
        || (name == "clickhouse" && args.first().is_some_and(|a| a.is("client")))
        || (name == "cockroach" && args.first().is_some_and(|a| a.is("sql")))
    {
        sql(inv, ctx, h);
    }
    if crate::walk::SHELLS.contains(&name)
        && inv
            .piped_from
            .as_deref()
            .is_some_and(|f| f == "curl" || f == "wget")
    {
        h.add("catastrophic:curl-pipe-shell");
    }
    if is_interpreter(name) {
        let inline = args.iter().any(|a| {
            a.as_str()
                .is_some_and(|t| matches!(t, "-c" | "-e" | "-E" | "-") || t.starts_with("-c"))
        }) || inv
            .stdin
            .as_ref()
            .is_some_and(|input| !input.texts().is_empty());
        if inline && ctx.on(Family::WorktreeIsolation) {
            if let Some(cwd) = &inv.cwd {
                if let Some(r) = ctx.repo_of(cwd) {
                    if r.is_primary && r.managed_worktrees {
                        h.add("worktree-write-confinement-opaque-heredoc");
                    }
                }
            }
        }
    }
    for t in writer_operands(inv, ctx) {
        write_target(inv, t.as_deref(), ctx, h);
    }
}

fn secret_name(n: &str) -> bool {
    let u = n.to_ascii_uppercase();
    let secretish = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|s| u.contains(s))
        || u.ends_with("_KEY")
        || u == "KEY"
        || u.contains("_KEY_")
        || u.starts_with("KEY_");
    let pointer = [
        "_NAME", "_ID", "_PATH", "_FILE", "_URL", "_DIR", "_LABEL", "_MODE",
    ]
    .iter()
    .any(|s| u.ends_with(s));
    secretish && !pointer
}

fn is_ssh_private_key(p: &str) -> bool {
    let Some((dir, file)) = p.rsplit_once('/') else {
        return false;
    };
    if file.is_empty() {
        return false;
    }
    (dir == ".ssh" || dir.ends_with("/.ssh"))
        && !file.ends_with(".pub")
        && !matches!(file, "config" | "authorized_keys" | "authorized_keys2" | "known_hosts")
        && !file.starts_with("known_hosts.")
}

/// A whole-disk or partition device node.
pub fn is_disk_device(p: &str) -> bool {
    let Some(d) = p.strip_prefix("/dev/") else {
        return false;
    };
    let starts_alpha_then = |prefix: &str| {
        d.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
        })
    };
    [
        "sd", "hd", "vd", "xvd", "nvme", "mmcblk", "disk", "rdisk", "md", "dm-",
    ]
    .iter()
    .any(|p| starts_alpha_then(p))
        || d.starts_with("mapper/")
        // udev's stable names: /dev/disk/by-id/…, by-uuid, by-path, by-label.
        || d.strip_prefix("disk/by-").is_some_and(|r| r.contains('/') && !r.ends_with('/'))
}

fn disk_tool(name: &str, args: &[Arg]) -> bool {
    let dev_operand = || args.iter().filter_map(Arg::as_str).any(is_disk_device);
    let has = |w: &str| args.iter().any(|a| a.is(w));
    match name {
        n if n.starts_with("mkfs") || n.starts_with("newfs") => dev_operand(),
        "mke2fs" | "mkswap" | "mkdosfs" | "mkntfs" | "blkdiscard" | "shred" => dev_operand(),
        // Without -a, wipefs only lists signatures.
        "wipefs" => {
            dev_operand()
                && args.iter().filter_map(Arg::as_str).any(|t| {
                    t == "--all"
                        || t.starts_with("--offset")
                        || (t.starts_with('-')
                            && !t.starts_with("--")
                            && t[1..].contains(['a', 'o']))
                })
        }
        // sfdisk's listing modes read the table; the rest write it.
        "sfdisk" => {
            dev_operand()
                && !args.iter().filter_map(Arg::as_str).any(|t| {
                    matches!(
                        t,
                        "-l" | "--list"
                            | "-d"
                            | "--dump"
                            | "-J"
                            | "--json"
                            | "-s"
                            | "--show-size"
                            | "-V"
                            | "--verify"
                            | "-F"
                            | "--list-free"
                            | "-n"
                            | "--no-act"
                    )
                })
        }
        "sgdisk" => {
            dev_operand()
                && args
                    .iter()
                    .filter_map(Arg::as_str)
                    .any(|t| matches!(t, "-Z" | "--zap-all" | "-o" | "--clear" | "-z" | "--zap"))
        }
        "parted" => {
            dev_operand() && (has("mklabel") || has("rm") || has("mkpart") || has("mktable"))
        }
        "diskutil" => args.first().and_then(Arg::as_str).is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            matches!(
                v.as_str(),
                "erasedisk"
                    | "erasevolume"
                    | "partitiondisk"
                    | "zerodisk"
                    | "randomdisk"
                    | "secureerase"
                    | "reformat"
            )
        }),
        _ => false,
    }
}

/// Non-option words, skipping the operand of each option in `with_arg`. A
/// word the walk cannot resolve comes back as `""`.
fn positionals<'a>(args: &'a [Arg], with_arg: &[&str]) -> Vec<&'a str> {
    positional_args(args, with_arg)
        .iter()
        .map(|a| a.as_str().unwrap_or(""))
        .collect()
}

/// The operands [`positionals`] returns, with their words: an unresolved one
/// still has `text: None`.
fn positional_args<'a>(args: &'a [Arg], with_arg: &[&str]) -> Vec<&'a Arg> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        match a.as_str() {
            Some(t) if t.starts_with('-') && t.len() > 1 => skip = with_arg.contains(&t),
            Some(_) => out.push(a),
            None if !a.is_option() => out.push(a),
            None => {}
        }
    }
    out
}

// --- rm -----------------------------------------------------------------

const TEMP_ROOTS: &[&str] = &[
    "/tmp",
    "/private/tmp",
    "/var/tmp",
    "/private/var/tmp",
    "/var/folders",
    "/private/var/folders",
    "/dev/shm",
];

fn in_temp(p: &str, ctx: &Ctx) -> bool {
    TEMP_ROOTS.iter().any(|r| repo::is_within(p, r))
        || ctx
            .env
            .get("TMPDIR")
            .is_some_and(|t| t.starts_with('/') && repo::is_within(p, &repo::normalize(t)))
        || ctx
            .home
            .is_some_and(|h| repo::is_within(p, &format!("{h}/.cache/loom/session-scratch")))
}

fn rm(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    let mut recursive = false;
    let mut targets: Vec<&Arg> = Vec::new();
    let mut opts_done = false;
    for a in inv.args() {
        match a.as_str() {
            Some("--") if !opts_done => opts_done = true,
            Some(t) if !opts_done && t.starts_with("--") => {
                if t == "--recursive" {
                    recursive = true;
                }
            }
            Some(t) if !opts_done && t.starts_with('-') && t.len() > 1 => {
                if t.contains(['r', 'R']) {
                    recursive = true;
                }
            }
            _ => targets.push(a),
        }
    }
    let scope_on = ctx.on(Family::RmScope) && ctx.session.is_some();
    for t in targets {
        let runtime = t.raw == "{}" || t.raw == "{xargs-input}";
        let Some(path) = inv.path(t) else {
            if runtime {
                h.unresolved("runtime-args");
            } else {
                h.unresolved("rm-target");
                if scope_on {
                    h.add("rm-scope-unresolved-var");
                }
            }
            continue;
        };
        // A glob is judged by the directory it lists. Only a last segment
        // that matches everything (`*`, `.*`) means "that directory's
        // contents"; a partial pattern (`build*`, `*.bak`) names some
        // children and never reaches the catastrophic checks.
        let mut whole = false;
        let (dir, is_glob) = if t.glob {
            let text = t.as_str().unwrap_or_default();
            let cut = text.find(['*', '?', '[']).unwrap_or(text.len());
            let prefix = &text[..cut];
            let last = text.rsplit('/').next().unwrap_or(text);
            whole = matches!(last, "*" | ".*")
                && !text[..text.len() - last.len()].contains(['*', '?', '[']);
            // The directory before the first globbed segment.
            let base = prefix
                .rsplit_once('/')
                .map(|(d, _)| d.to_owned())
                .unwrap_or_default();
            let abs = if base.is_empty() && text.starts_with('/') {
                "/".to_owned()
            } else if base.starts_with('/') {
                repo::normalize(&base)
            } else {
                match &inv.cwd {
                    Some(c) => repo::join(c, &base),
                    None => {
                        h.unresolved("rm-target");
                        continue;
                    }
                }
            };
            (abs, true)
        } else {
            (path.clone(), false)
        };
        let catastrophic_scope = !is_glob || whole;
        if catastrophic_scope && dir == "/" {
            h.add("catastrophic:rm-root");
            continue;
        }
        if catastrophic_scope && ctx.home.is_some_and(|home| dir == repo::normalize(home)) {
            h.add("catastrophic:rm-home");
            continue;
        }
        if catastrophic_scope && recursive && is_repo_destruction(&dir, is_glob, ctx) {
            h.add("catastrophic:rm-repo");
            continue;
        }
        if recursive && !is_glob && dir.matches('/').count() == 1 {
            h.add("rm-protected-path");
            continue;
        }
        if !is_glob {
            // Deleting is writing: the same confinement as any other write.
            write_target(inv, Some(&dir), ctx, h);
        }
        if scope_on && !in_temp(&dir, ctx) {
            let s = ctx
                .session
                .as_ref()
                .map(|s| s.primary.as_str())
                .unwrap_or("/");
            if !within_root(&dir, s, ctx) {
                h.add("rm-scope-outside-repo");
            }
        }
    }
}

/// Whether `path` lies in `root`, a `RepoInfo` path (physical). An operand is
/// spelled however the command spells it, so it is in scope if either its
/// spelling or where it lands is within `root`.
fn within_root(path: &str, root: &str, ctx: &Ctx) -> bool {
    repo::is_within(path, root) || repo::is_within(&ctx.probe.physical(path), root)
}

/// `dir` (or its contents when `glob`) is the session repo's primary
/// checkout, an ancestor of it, its `.git`, or any Loom workspace's root.
fn is_repo_destruction(dir: &str, glob: bool, ctx: &Ctx) -> bool {
    // `repo_of` reports a physical `toplevel`, so a path spelled through a
    // symlink is also compared by where it lands: `rm -rf <link>/` and
    // `rm -rf <link>/.git` destroy the real checkout.
    let phys = ctx.probe.physical(dir);
    let spellings = [dir, phys.as_str()];
    if let Some(s) = &ctx.session {
        for d in spellings {
            if repo::is_within(&s.primary, d) || d == format!("{}/.git", s.primary) {
                return true;
            }
        }
        let _ = glob;
    }
    for d in spellings {
        if let Some(top) = d.strip_suffix("/.git") {
            if let Some(r) = ctx.repo_of(top) {
                if r.is_primary && r.toplevel == ctx.probe.physical(top) {
                    return true;
                }
            }
        }
    }
    match ctx.repo_of(dir) {
        Some(r) => r.is_primary && r.toplevel == phys && r.managed_worktrees,
        None => false,
    }
}

// --- writes -------------------------------------------------------------

/// Files a writing command names as operands.
fn writer_operands(inv: &Invocation, ctx: &Ctx) -> Vec<Option<String>> {
    let Some(name) = inv.name() else {
        return vec![];
    };
    let args = inv.args();
    // Operand slots, options left out. A `<(…)` process substitution holds
    // a slot (`cp <(cmd) dest` has two operands), so it stays in the count
    // and is dropped only when the slots become paths: it names no file.
    let operands = |skip_first: bool| -> Vec<&Arg> {
        let mut v: Vec<&Arg> = Vec::new();
        let mut done = false;
        for a in args {
            match a.as_str() {
                Some("--") if !done => done = true,
                Some(t) if !done && t.starts_with('-') && t.len() > 1 => {}
                _ => v.push(a),
            }
        }
        if skip_first && !v.is_empty() {
            v.remove(0);
        }
        v
    };
    let to_path = |a: &Arg| inv.path(a);
    let paths = |ops: Vec<&Arg>| -> Vec<Option<String>> {
        ops.into_iter()
            .filter(|a| !is_procsub(a))
            .map(to_path)
            .collect()
    };
    match name {
        "tee" | "touch" | "mkdir" | "truncate" => paths(operands(false)),
        "cp" | "mv" | "install" | "ln" | "rsync" => {
            // `-t DIR` names the destination; otherwise the last operand.
            // `mv` also removes its sources.
            let sources_too = name == "mv";
            let mut it = args.iter();
            while let Some(a) = it.next() {
                if a.is("-t") || a.is("--target-directory") {
                    // `-t <(…)` names no file.
                    let mut v: Vec<Option<String>> = match it.next() {
                        Some(d) if is_procsub(d) => vec![],
                        d => vec![d.and_then(to_path)],
                    };
                    if sources_too {
                        v.extend(paths(operands(false)).into_iter().skip(1));
                    }
                    return v;
                }
                if let Some(d) = a
                    .as_str()
                    .and_then(|t| t.strip_prefix("--target-directory="))
                {
                    return vec![inv.path(&Arg {
                        text: Some(d.into()),
                        raw: d.into(),
                        glob: false,
                    })];
                }
            }
            let ops = operands(false);
            // One operand copies nothing; `cp src <(cmd)` writes to the
            // substitution, not to `src`.
            if ops.len() < 2 || is_procsub(ops[ops.len() - 1]) {
                vec![]
            } else if sources_too {
                paths(ops)
            } else {
                vec![to_path(ops[ops.len() - 1])]
            }
        }
        "sed" | "gsed" => {
            // Walk the words as sed's own option parser does, up to `--`. In
            // a short cluster, `-e`/`-f` take the rest of the word as their
            // script, or the next word when they end the cluster; `-i` (and
            // BSD's `-I`) takes the rest as its backup suffix, so `-ie` is
            // `-i` with suffix `e` and never `-e`; `-l` takes the rest as its
            // line length, or the next word the same way.
            let mut in_place = false;
            let mut script_given = false;
            // Operand slot of an empty word right after a bare `-i`: BSD's
            // separate suffix or GNU's empty script. Which one it is waits
            // for the operand count.
            let mut empty_after_i: Option<usize> = None;
            let mut ops: Vec<&Arg> = Vec::new();
            let mut done = false;
            let mut it = args.iter().peekable();
            while let Some(a) = it.next() {
                // A process substitution holds an operand slot (so the
                // positional-script drop below never eats a real file) and
                // is dropped by `paths()` since it names no file.
                if is_procsub(a) {
                    ops.push(a);
                    continue;
                }
                let Some(t) = a.as_str() else {
                    ops.push(a);
                    continue;
                };
                if done || !t.starts_with('-') || t == "-" {
                    ops.push(a);
                } else if t == "--" {
                    done = true;
                } else if let Some(long) = t.strip_prefix("--") {
                    let (name, attached) = long
                        .split_once('=')
                        .map_or((long, None), |(n, v)| (n, Some(v)));
                    match name {
                        "expression" | "file" => {
                            script_given = true;
                            if attached.is_none() {
                                it.next();
                            }
                        }
                        "in-place" => in_place = true,
                        "line-length" if attached.is_none() => {
                            it.next();
                        }
                        _ => {}
                    }
                } else {
                    let mut cluster = t[1..].chars();
                    while let Some(c) = cluster.next() {
                        match c {
                            'e' | 'f' => {
                                script_given = true;
                                if cluster.next().is_none() {
                                    it.next();
                                }
                                break;
                            }
                            'l' => {
                                if cluster.next().is_none() {
                                    it.next();
                                }
                                break;
                            }
                            'i' | 'I' => {
                                in_place = true;
                                // A bare `-i` followed by an empty word:
                                // BSD's separate suffix or GNU's empty
                                // script. Without a script option GNU,
                                // which the Linux fleet hosts run, takes
                                // `-i` with no separate suffix: the word
                                // is the script and every operand after
                                // it a file, so `sed -i '' f` rewrites
                                // `f` (#49) and `sed -i '' a.md b.md`
                                // rewrites both (#53). BSD reads the
                                // word as the suffix and `f`, or `a.md`,
                                // as the script, and writes nothing, or
                                // only `b.md`. A write-detection guard
                                // names the reading that has a write.
                                if cluster.next().is_none() && it.peek().is_some_and(|a| a.is("")) {
                                    empty_after_i = Some(ops.len());
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if !in_place {
                return vec![];
            }
            // Without `-e`/`-f` the first operand is the script.
            if !script_given && !ops.is_empty() {
                // `sed -i '' w1 w2`: under the BSD reading
                // `w1` is the script. GNU rewrites it too
                // unless sed cannot open it, as with a
                // script word such as `s/a/b/`: reported
                // unreadable and skipped, `w2` still
                // rewritten. Only that drops the word. It
                // is no test whether it parses as a script:
                // `build.sh` does, and GNU rewrites it as
                // input.
                let bsd_script = match empty_after_i {
                    Some(0) if ops.len() > 2 => !sed_can_open(inv, ops[1], ctx),
                    _ => false,
                };
                ops.drain(..if bsd_script { 2 } else { 1 });
            }
            // An empty file name is not a file.
            ops.retain(|a| !a.is(""));
            paths(ops)
        }
        _ => vec![],
    }
}

/// Whether `sed -i` rewrites the operand `a`: GNU rewrites a file it can
/// open and only reports one it cannot. A glob or a word the walk cannot
/// resolve may name one, so it counts.
fn sed_can_open(inv: &Invocation, a: &Arg, ctx: &Ctx) -> bool {
    if a.glob {
        return true;
    }
    inv.path(a).is_none_or(|p| ctx.probe.exists(&p))
}

/// The placeholder the parser keeps for a process substitution in argument
/// position (`<(cmd)` and `>(cmd)` alike): an argv slot that names no file.
fn is_procsub(a: &Arg) -> bool {
    a.raw == "<(…)"
}

fn write_target(inv: &Invocation, path: Option<&str>, ctx: &Ctx, h: &mut Hits) {
    let Some(path) = path else {
        h.unresolved("write-target");
        if ctx.on(Family::WorktreeIsolation)
            && ctx.session.as_ref().is_some_and(|s| s.managed_worktrees)
        {
            h.add("worktree-write-confinement-unresolved-var");
        }
        return;
    };
    if is_disk_device(path) {
        h.add("catastrophic:disk-wipe");
        return;
    }
    if path.starts_with("/dev/") || !ctx.on(Family::WorktreeIsolation) {
        return;
    }
    let _ = inv;
    let Some(r) = ctx.repo_of(path) else { return };
    if r.is_primary && r.managed_worktrees {
        h.add("worktree-write-confinement");
    } else if !r.is_primary {
        if let Some(own) = ctx.env.get("LOOM_WORKTREE_PATH") {
            let own = repo::normalize(own);
            if own != r.toplevel && ctx.probe.physical(&own) != r.toplevel {
                h.add("worktree-write-confinement-peer");
            }
        }
    }
}

// --- git ----------------------------------------------------------------

fn git(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    let args = inv.args();
    let mut cwd = inv.cwd.clone();
    // An explicit directory overrides discovery, and relative paths are
    // interpreted after all of Git's -C options have changed its cwd.
    let mut git_dir = inv
        .assign("GIT_DIR")
        .map(Arg::as_str)
        .or_else(|| ctx.env.get("GIT_DIR").map(|dir| Some(dir.as_str())));
    let mut i = 0;
    // Global options before the subcommand.
    while i < args.len() {
        let Some(t) = args[i].as_str() else {
            if args[i]
                .raw
                .trim_start_matches(['\'', '"'])
                .starts_with("--git-dir=")
            {
                git_dir = Some(None);
                i += 1;
                continue;
            }
            return;
        };
        match t {
            "-C" => {
                cwd = match (cwd.as_deref(), args.get(i + 1).and_then(Arg::as_str)) {
                    (_, Some(d)) if d.starts_with('/') => Some(repo::normalize(d)),
                    (Some(c), Some(d)) => Some(repo::join(c, d)),
                    _ => {
                        h.unresolved("git-cwd");
                        None
                    }
                };
                i += 2;
            }
            "--git-dir" => {
                git_dir = Some(args.get(i + 1).and_then(Arg::as_str));
                i += 2;
            }
            _ if t.starts_with("--git-dir=") => {
                git_dir = Some(t.strip_prefix("--git-dir="));
                i += 1;
            }
            "-c" | "--work-tree" | "--namespace" | "--config-env" => i += 2,
            // These queries select Git's help/version command or print
            // information and exit before dispatching the named subcommand.
            // `--exec-path=<path>` is a modifier; bare `--exec-path` is a query.
            "-h" | "--help" | "-v" | "--version" | "--exec-path" | "--html-path" | "--man-path"
            | "--info-path" => return,
            _ if t.starts_with("--list-cmds=") => return,
            _ if t.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let Some(sub) = args.get(i).and_then(Arg::as_str) else {
        return;
    };
    let rest = &args[i + 1..];
    if sub == "push" {
        git_push(rest, cwd.as_deref(), git_dir, ctx, h);
        return;
    }
    let has = |f: &str| rest.iter().any(|a| a.is(f));
    let short_has = |c: char| {
        rest.iter()
            .filter_map(Arg::as_str)
            .any(|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains(c))
    };
    let repo_info = cwd.as_deref().and_then(|c| ctx.repo_of(c));
    // The bash guard's condition: an agent step, in a primary checkout.
    let pcm = ctx.on(Family::PrimaryCheckoutMutation)
        && ctx.agent_step()
        && match &repo_info {
            Some(r) => r.is_primary,
            None => {
                if cwd.is_none() && matches!(sub, "checkout" | "switch" | "commit") {
                    h.unresolved("git-cwd");
                }
                false
            }
        };
    match sub {
        "reset" if has("--hard") => {
            let current = repo_info.as_ref().and_then(|r| r.branch.as_deref());
            let default = repo_info.as_ref().and_then(|r| r.default_branch.as_deref());
            force_op(ctx, h, &[Target::Current], current, default, cwd.is_none());
        }
        "clean" => {
            let force = has("--force") || short_has('f');
            let dirs = short_has('d') || short_has('x') || short_has('X');
            if force && dirs && !has("-n") && !has("--dry-run") {
                h.add("ask:git-clean");
            }
        }
        "checkout" => {
            let creates = has("-b") || has("-B") || has("--orphan");
            if !creates && pathspec_all(rest) {
                h.add("ask:git-checkout-dot");
                return;
            }
            if pcm && !help_requested(rest, &CHECKOUT_OPTS) {
                pcm_checkout(rest, creates, cwd.as_deref(), ctx, h);
            }
        }
        "switch" if pcm && !help_requested(rest, &SWITCH_OPTS) => {
            let creates = has("-c") || has("-C") || has("--create") || has("--orphan");
            let pos = positionals(rest, &[]);
            let target_default = pos
                .first()
                .is_some_and(|t| default_branch(repo_info.as_ref(), t));
            if creates || !target_default {
                h.add("primary-checkout-mutation:switch");
            }
        }
        "commit" if pcm && !help_requested(rest, &COMMIT_OPTS) => {
            h.add("primary-checkout-mutation:commit")
        }
        "restore" => {
            let staged_only = has("--staged") && !(has("--worktree") || has("-W"));
            if !staged_only && pathspec_all(rest) {
                h.add("ask:git-restore-dot");
            }
        }
        "stash" if ctx.on(Family::StashScope) => {
            let (subcommand, help) = stash_subcommand_and_help(rest);
            let recover = matches!(subcommand, Some("pop" | "drop" | "clear"));
            // Bare `git stash`, `push`, `save`, and implicit pushes with
            // options or paths after `--` write to the shared `refs/stash`.
            // `worktree.sh stash-push` uses the `git stash create` plumbing.
            let create = !help && matches!(subcommand, None | Some("push" | "save"));
            if !recover && !create {
                return;
            }
            match (&cwd, &repo_info) {
                // Scope unknowable: a recovery asks, a create stays allowed.
                (None, _) => {
                    if recover {
                        h.add("stash-scope:unknown-cwd");
                    }
                }
                (Some(_), Some(r)) if r.is_primary => {
                    if recover {
                        h.add("stash-scope:main-checkout");
                    }
                }
                (Some(_), Some(r)) if r.managed_worktrees => {
                    if recover {
                        h.add("stash-scope:worktree-collision");
                    }
                    if create && issue_worktree(r) {
                        h.add("stash-scope:worktree-create");
                    }
                }
                _ => {}
            }
        }
        "read-tree" if ctx.on(Family::GitReadTree) => {
            let isolated = inv.assign("GIT_INDEX_FILE").is_some()
                || ctx.env.contains_key("GIT_INDEX_FILE")
                || rest
                    .iter()
                    .any(|a| a.as_str().is_some_and(|t| t.starts_with("--index-output")));
            if !isolated {
                h.add("git-read-tree");
            }
        }
        _ => {}
    }
}

/// The pathspec covers the whole tree (`.`, `:/`, `./`).
fn pathspec_all(rest: &[Arg]) -> bool {
    rest.iter()
        .any(|a| a.is(".") || a.is("./") || a.is(":/") || a.is(":/."))
}

/// `b` is the default branch of the repository (`origin/HEAD` when known,
/// else `main`/`master`).
fn default_branch(info: Option<&RepoInfo>, b: &str) -> bool {
    match info {
        Some(r) => r.is_default(b),
        None => b == "main" || b == "master",
    }
}

fn git_push(
    rest: &[Arg],
    cwd: Option<&str>,
    git_dir: Option<Option<&str>>,
    ctx: &Ctx,
    h: &mut Hits,
) {
    let Some((options, operands)) = push_args(rest) else {
        return;
    };
    if options.submodules_only {
        // Git pushes submodules without updating the superproject refs.
        return;
    }
    let refspecs = operands.get(1..).unwrap_or_default();
    let requests_force = options.mirror
        || options.force
        || options.lease_all
        || !options.leases.is_empty()
        || refspecs.iter().any(|a| refspec_forced(a));
    if !requests_force {
        return;
    }
    // Git rejects these combinations before selecting any remote ref.
    if (options.mirror || options.all)
        && (!refspecs.is_empty() || options.tags || (options.mirror && options.all))
    {
        return;
    }
    let need_oid_width = options
        .leases
        .iter()
        .any(|(_, expect)| expect.is_some_and(possible_null_oid));
    let mut repo_unknown = false;
    let repo = match git_dir {
        None => cwd.and_then(|path| ctx.probe.push_repo(path, need_oid_width)),
        Some(value) => {
            // An explicit empty --git-dir is invalid. Preserve .. components
            // until filesystem lookup so symlinks resolve as Git would.
            if value == Some("") {
                return;
            }
            let path = value.and_then(|dir| {
                if dir.starts_with('/') {
                    Some(dir.to_owned())
                } else {
                    cwd.map(|cwd| format!("{cwd}/{dir}"))
                }
            });
            if path.is_none() {
                h.unresolved("git-dir");
                repo_unknown = true;
            }
            path.and_then(|path| ctx.probe.push_repo_from_git_dir(&path, need_oid_width))
        }
    };
    let Some(specs) = PushSpecs::parse(refspecs, repo.as_ref(), repo_unknown) else {
        return;
    };
    let default = repo.as_ref().and_then(|r| r.default_branch.as_deref());
    let decide = |branch: &str| options.branch_push(branch, &specs, repo.as_ref(), repo_unknown);
    let decision = match default {
        Some(branch) => decide(branch),
        None => decide("main").max(decide("master")),
    };
    match decision {
        Decision::Deny => h.add("catastrophic:force-push-default"),
        Decision::Ask => h.add("catastrophic:force-push-default-implicit"),
        Decision::Allow => {
            // Use the same selected destinations for enforcement and the
            // protected-scope log rule, including refspec precedence and
            // exclusions. An unrelated lease or + cannot force a protected ref.
            let current = repo.as_ref().and_then(|r| r.branch.as_deref());
            let protected = [
                Some("main"),
                Some("master"),
                default,
                ctx.env.get("LOOM_DEFAULT_BRANCH").map(String::as_str),
            ];
            let mut targets: Vec<_> = protected
                .into_iter()
                .flatten()
                .filter(|branch| decide(branch) != Decision::Allow)
                .map(Target::Branch)
                .collect();
            if targets.is_empty() && options.unresolved_force(&specs, current) {
                targets.push(Target::Unresolved);
            }
            force_op(ctx, h, &targets, current, default, cwd.is_none() || repo_unknown);
        }
    }
}

fn refspec_forced(arg: &Arg) -> bool {
    arg.as_str()
        .unwrap_or_else(|| arg.raw.trim_start_matches(['\'', '"']))
        .starts_with('+')
}

/// A refspec with its destination form preserved. A fully-qualified remote
/// name is suitable for duplicate detection. A short explicit destination
/// can match a remote ref first, so local source information alone cannot
/// establish that it coincides with another destination.
enum PushMapping<'a> {
    Exact { full_ref: String, implicit: bool },
    Short(&'a str),
    Pattern { src: &'a str, dst: &'a str },
    Matching,
    Unknown,
    Detached,
}

struct PushSpec<'a> {
    force: bool,
    mapping: PushMapping<'a>,
}

#[derive(Default)]
struct PushSpecs<'a> {
    positive: Vec<PushSpec<'a>>,
    excluded: Vec<&'a str>,
    explicit: bool,
}

impl<'a> PushSpecs<'a> {
    fn parse(refspecs: &[&'a Arg], repo: Option<&PushRepo>, repo_unknown: bool) -> Option<Self> {
        let mut result = Self {
            explicit: !refspecs.is_empty(),
            ..Self::default()
        };
        let mut args = refspecs.iter();
        while let Some(arg) = args.next() {
            let force = refspec_forced(arg);
            let mapping = match arg.as_str() {
                None => PushMapping::Unknown,
                Some("tag") => {
                    // Git's two-word tag operand expands to a source-only
                    // refs/tags/<name> refspec, even when the name is main.
                    match args.next()?.as_str() {
                        Some(name) => {
                            Self::source_only(&format!("refs/tags/{name}"), repo, repo_unknown)
                        }
                        None => PushMapping::Unknown,
                    }
                }
                Some(word) => {
                    let spec = word.strip_prefix('+').unwrap_or(word);
                    if let Some(negative) = spec.strip_prefix('^') {
                        result.excluded.push(negative);
                        continue;
                    }
                    if spec == ":" {
                        PushMapping::Matching
                    } else if let Some((src, dst)) = spec.split_once(':') {
                        if dst.is_empty() {
                            // Git rejects a nonempty source with an empty destination.
                            return None;
                        } else if src.contains('*') {
                            PushMapping::Pattern { src, dst }
                        } else if dst.starts_with("refs/") {
                            PushMapping::Exact {
                                full_ref: dst.to_owned(),
                                implicit: false,
                            }
                        } else {
                            PushMapping::Short(dst)
                        }
                    } else if spec.contains('*') {
                        PushMapping::Pattern {
                            src: spec,
                            dst: spec,
                        }
                    } else {
                        Self::source_only(spec, repo, repo_unknown)
                    }
                }
            };
            result.positive.push(PushSpec { force, mapping });
        }
        Some(result)
    }

    fn source_only(source: &str, repo: Option<&PushRepo>, repo_unknown: bool) -> PushMapping<'a> {
        if repo_unknown {
            return PushMapping::Unknown;
        }
        let full_ref = match repo {
            Some(repo) => repo.source_ref(source),
            None if matches!(source, "HEAD" | "@") => Ok(None),
            None => repo::modeled_source_ref(source).map(Some).ok_or(()),
        };
        match full_ref {
            Ok(Some(full_ref)) => PushMapping::Exact {
                full_ref,
                implicit: matches!(source, "HEAD" | "@"),
            },
            // A detached HEAD cannot supply a branch name to a source-only
            // push. Retain the detached log rule.
            Ok(None) => PushMapping::Detached,
            Err(()) => PushMapping::Unknown,
        }
    }
}

#[derive(Default)]
struct PushOptions<'a> {
    force: bool,
    mirror: bool,
    all: bool,
    tags: bool,
    submodules_only: bool,
    lease_all: bool,
    // Named leases precede the blanket lease. An empty expectation permits
    // creating a missing ref, but cannot replace an existing one.
    leases: Vec<(&'a str, Option<&'a str>)>,
}

/// Parse options in order, consuming values even when they look like options.
fn push_args(rest: &[Arg]) -> Option<(PushOptions<'_>, Vec<&Arg>)> {
    let mut options = PushOptions::default();
    let mut operands = Vec::new();
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            Some("--") => {
                operands.extend(args);
                break;
            }
            Some(
                "--help" | "--help-all" | "--git-completion-helper" | "--git-completion-helper-all",
            ) => return None,
            Some("--mirror" | "--no-mirror") => {
                // Git sets (or clears) the mirror and force bits together.
                options.mirror = arg.is("--mirror");
                options.force = options.mirror;
            }
            Some("--force" | "--no-force") => options.force = arg.is("--force"),
            Some("--all" | "--branches") => options.all = true,
            Some("--no-all" | "--no-branches") => options.all = false,
            Some("--tags" | "--no-tags") => options.tags = arg.is("--tags"),
            Some("--force-with-lease") => options.lease_all = true,
            Some("--no-force-with-lease") => {
                options.lease_all = false;
                options.leases.clear();
            }
            Some("--recurse-submodules") => {
                options.submodules_only = args.next()?.is("only");
            }
            Some("--no-recurse-submodules") => options.submodules_only = false,
            Some("--push-option" | "--repo" | "--receive-pack" | "--exec") => {
                args.next();
            }
            Some(long) if long.starts_with("--") => {
                if let Some(mode) = long.strip_prefix("--recurse-submodules=") {
                    options.submodules_only = mode == "only";
                } else if let Some(lease) = long.strip_prefix("--force-with-lease=") {
                    let named = lease
                        .split_once(':')
                        .map_or((lease, None), |(name, expect)| (name, Some(expect)));
                    options.leases.push(named);
                }
            }
            Some(short) if arg.is_option() => {
                // `o` takes the rest of its group, or the next word if last.
                let flags = if let Some((flags, value)) = short.split_once('o') {
                    if value.is_empty() {
                        args.next();
                    }
                    flags
                } else {
                    short
                };
                if flags.contains('h') {
                    return None;
                }
                options.force |= flags.contains('f');
            }
            _ if !arg.is_option() => operands.push(arg),
            _ => {}
        }
    }
    Some((options, operands))
}

fn possible_null_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b == b'0')
}

impl PushOptions<'_> {
    /// Git accepts a lease on a branch as main, heads/main or refs/heads/main.
    fn forces_branch(&self, branch: &str, full_ref: &str, oid_hex_len: Option<usize>) -> bool {
        if self.force {
            return true;
        }
        let named = self.leases.iter().find(|(name, _)| {
            *name == branch || *name == full_ref || name.strip_prefix("heads/") == Some(branch)
        });
        match named {
            None => self.lease_all,
            Some((_, None)) => true,
            Some((_, Some(""))) => false,
            Some((_, Some(oid))) if possible_null_oid(oid) => {
                // At the repository's full width this expects an absent ref.
                oid_hex_len.is_some_and(|width| width != oid.len())
            }
            Some(_) => true,
        }
    }

    /// The strength with which the push selects and forces this branch.
    /// The same mapping applies to the default and other protected branches.
    fn branch_push(
        &self,
        branch: &str,
        specs: &PushSpecs,
        repo: Option<&PushRepo>,
        repo_unknown: bool,
    ) -> Decision {
        let full_ref = format!("refs/heads/{branch}");
        let forced = self.forces_branch(branch, &full_ref, repo.and_then(|r| r.oid_hex_len));
        let checked_out = repo.and_then(|r| r.branch.as_deref()) == Some(branch);
        let has_repo = repo.is_some() || repo_unknown;
        if !specs.explicit {
            // Mirror pruning can remove a remote-only branch even after --no-force.
            return if has_repo
                && (self.mirror
                    || (forced && !self.tags && (self.all || checked_out || repo_unknown)))
            {
                Decision::Ask
            } else {
                Decision::Allow
            };
        }

        if specs.excluded.iter().any(|pat| ref_matches(pat, &full_ref)) {
            return Decision::Allow;
        }

        // Git reserves exact remote destinations first, then picks the first
        // wildcard matching each source. Matching (:) is the fallback.
        let mut exact = None;
        let mut uncertain = Decision::Allow;
        let mut prior_patterns: Vec<&str> = Vec::new();
        let mut wildcard = Decision::Allow;
        let mut matching_forced = false;
        for spec in &specs.positive {
            let force = forced || spec.force;
            match &spec.mapping {
                PushMapping::Matching => matching_forced |= force,
                PushMapping::Pattern { src, dst } => {
                    if force
                        && has_repo
                        && (selects_destination(src, dst, &full_ref, &prior_patterns)
                            || (!dst.starts_with("refs/")
                                && (selects_destination(src, dst, branch, &prior_patterns)
                                    || selects_destination(
                                        src,
                                        dst,
                                        &format!("heads/{branch}"),
                                        &prior_patterns,
                                    ))))
                    {
                        wildcard = Decision::Ask;
                    }
                    prior_patterns.push(src);
                }
                PushMapping::Exact {
                    full_ref: destination,
                    implicit,
                } if destination == &full_ref => {
                    if exact.is_some() {
                        // Both mappings select this same remote ref. Git
                        // rejects duplicate updates to an existing ref.
                        return Decision::Allow;
                    }
                    exact = Some(if force {
                        if *implicit {
                            Decision::Ask
                        } else {
                            Decision::Deny
                        }
                    } else {
                        Decision::Allow
                    });
                }
                PushMapping::Exact { full_ref: dst, .. }
                    if force && short_branch_match(dst, branch) =>
                {
                    uncertain = Decision::Ask;
                }
                PushMapping::Short(dst) if force && short_branch_match(dst, branch) => {
                    uncertain = Decision::Ask;
                }
                PushMapping::Unknown if force && has_repo => uncertain = Decision::Ask,
                PushMapping::Detached if force && repo_unknown => uncertain = Decision::Ask,
                _ => {}
            }
        }
        let selected = exact.unwrap_or_else(|| {
            if matching_forced
                && has_repo
                && !prior_patterns.iter().any(|p| ref_matches(p, &full_ref))
            {
                // Preserve the explicit deny for a forced ':' from the default branch.
                if checked_out {
                    Decision::Deny
                } else {
                    Decision::Ask
                }
            } else {
                wildcard
            }
        });
        selected.max(uncertain)
    }

    /// Log unresolved targets only if a force option can apply to them.
    fn unresolved_force(&self, specs: &PushSpecs, current: Option<&str>) -> bool {
        if !specs.explicit {
            return !self.tags
                && !self.all
                && !self.mirror
                && current.is_none()
                && (self.force || self.lease_all);
        }
        specs.positive.iter().any(|spec| {
            (self.force || self.lease_all || spec.force)
                && matches!(
                    spec.mapping,
                    PushMapping::Pattern { .. }
                        | PushMapping::Matching
                        | PushMapping::Unknown
                        | PushMapping::Detached
                )
        })
    }
}

/// Remote matching can use the branch shorthand even when it starts with
/// refs/ (for example a branch literally named refs/heads/topic).
fn short_branch_match(name: &str, branch: &str) -> bool {
    name == branch || name.strip_prefix("heads/") == Some(branch)
}

/// Invert the destination pattern to find the source. Git only uses this
/// mapping for that source if no earlier wildcard has already mapped it.
fn selects_destination(src: &str, dst: &str, destination: &str, earlier: &[&str]) -> bool {
    let Some(stem) = wildcard_capture(dst, destination) else {
        return false;
    };
    let source = src.replacen('*', stem, 1);
    !earlier.iter().any(|pat| ref_matches(pat, &source))
}

/// The part of a ref consumed by the single wildcard, including any slashes.
fn wildcard_capture<'a>(pattern: &str, name: &'a str) -> Option<&'a str> {
    let (before, after) = pattern.split_once('*')?;
    name.strip_prefix(before)?.strip_suffix(after)
}

fn ref_matches(pattern: &str, name: &str) -> bool {
    pattern == name || wildcard_capture(pattern, name).is_some()
}

/// Find the first positional and any help flag before the pathspec separator,
/// skipping option values even when they look like `--` or `--help`.
fn stash_subcommand_and_help(rest: &[Arg]) -> (Option<&str>, bool) {
    let mut args = rest.iter();
    let mut subcommand = None;
    let mut help = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            Some("--") => break,
            // Git answers these with help or completion text and exits 0.
            Some(
                "--help" | "--help-all" | "--git-completion-helper" | "--git-completion-helper-all",
            ) => help = true,
            Some("--message" | "--pathspec-from-file") => {
                args.next();
            }
            Some(option) if option.starts_with("--") => {}
            Some(option) if arg.is_option() => {
                // `m` takes the rest of the group, or the next word if it is last.
                let short = &option[1..];
                let message = short.split_once('m');
                let flags = message.map_or(short, |(flags, _)| flags);
                help |= flags.contains('h');
                if matches!(message, Some((_, ""))) {
                    args.next();
                }
            }
            word if !arg.is_option() => {
                // An unresolved positional still occupies the subcommand slot.
                subcommand.get_or_insert(word.unwrap_or(""));
            }
            _ => {}
        }
    }
    (subcommand, help)
}

/// The options of one command that take a value, as far as finding a help
/// flag among them needs.
struct ValueOpts {
    /// Short flags whose value is the rest of the group, or the next word.
    short: &'static str,
    /// Short flags whose value is optional, and so only ever the rest of the
    /// group.
    short_optional: &'static str,
    /// Long flags that take the next word when written without `=`.
    long: &'static [&'static str],
}

const COMMIT_OPTS: ValueOpts = ValueOpts {
    short: "mFCctU",
    short_optional: "Su",
    long: &[
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--fixup",
        "--squash",
        "--author",
        "--date",
        "--template",
        "--cleanup",
        "--trailer",
        "--pathspec-from-file",
        "--unified",
        "--inter-hunk-context",
    ],
};

const SWITCH_OPTS: ValueOpts = ValueOpts {
    short: "cC",
    short_optional: "t",
    long: &["--create", "--force-create", "--orphan", "--conflict"],
};

const CHECKOUT_OPTS: ValueOpts = ValueOpts {
    short: "bBU",
    short_optional: "t",
    long: &[
        "--orphan",
        "--conflict",
        "--pathspec-from-file",
        "--unified",
        "--inter-hunk-context",
    ],
};

const GH_CHECKOUT_OPTS: ValueOpts = ValueOpts {
    short: "bR",
    short_optional: "",
    long: &["--branch", "--repo"],
};

/// Whether `args` ask for help: `-h` (alone or in a group of short flags),
/// `--help` or `--help=<bool>`, outside an option's value and before `--`.
/// The last one wins. A value the walk cannot resolve is not a request.
fn help_requested(args: &[Arg], opts: &ValueOpts) -> bool {
    // Consume an option's value. An unquoted expansion may leave no word, and
    // then the option takes the one after it.
    fn skip_value(it: &mut std::slice::Iter<Arg>) {
        while it
            .next()
            .is_some_and(|v| v.text.is_none() && !v.raw.starts_with('"'))
        {}
    }
    let truthy = |v: &str| matches!(v, "1" | "t" | "T" | "true" | "TRUE" | "True");
    let mut it = args.iter();
    let mut help = false;
    while let Some(arg) = it.next() {
        // Of an unresolved word, only what precedes the expansion is known.
        let (word, known) = match arg.as_str() {
            Some(t) => (t, true),
            None => {
                let raw = arg.raw.trim_start_matches(['"', '\'']);
                let end = raw.find(['$', '`', '"', '\'', '\\']);
                (&raw[..end.unwrap_or(raw.len())], false)
            }
        };
        if word == "--" && known {
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            if let Some(value) = long.strip_prefix("help=") {
                help = known && truthy(value);
            } else if !known {
            } else if matches!(
                long,
                "help" | "help-all" | "git-completion-helper" | "git-completion-helper-all"
            ) {
                help = true;
            } else if opts.long.iter().any(|l| l.starts_with(word)) {
                // Git accepts an abbreviated long option.
                skip_value(&mut it);
            }
        } else if let Some(flags) = word.strip_prefix('-') {
            for (i, c) in flags.char_indices() {
                let rest = &flags[i + c.len_utf8()..];
                if c == 'h' {
                    if let Some(value) = rest.strip_prefix('=') {
                        help = known && truthy(value);
                        break;
                    }
                    help = true;
                } else if opts.short.contains(c) {
                    // Nothing attached, or only an expansion that may be empty.
                    if rest.is_empty() {
                        skip_value(&mut it);
                    }
                    break;
                } else if opts.short_optional.contains(c) {
                    break;
                }
            }
        }
    }
    help
}

/// Whether `r` is the linked worktree `worktree.sh` made for a numbered issue
/// (`.loom/worktrees/issue-<N>`), the one `stash-push <N>` replaces.
fn issue_worktree(r: &RepoInfo) -> bool {
    !r.is_primary
        && r.managed_worktrees
        && r.toplevel.rsplit('/').next().is_some_and(|name| {
            name.strip_prefix("issue-")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// What a force operation acts on, for `forceScope: protected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target<'a> {
    /// A branch, spelled without `refs/heads/`.
    Branch(&'a str),
    /// The checked-out branch.
    Current,
    /// Something that names no single branch: a word the walk could not
    /// resolve, a pattern, or the matching refspec `:`.
    Unresolved,
}

/// Record the force op on `targets` of the checkout `info` describes.
fn force_op(
    ctx: &Ctx,
    h: &mut Hits,
    targets: &[Target],
    current: Option<&str>,
    default: Option<&str>,
    cwd_unknown: bool,
) {
    match ctx.cfg.force_scope {
        ForceScope::Off => {}
        ForceScope::All => h.add("force-op:all"),
        ForceScope::Protected => {
            let protected = |t: &Target| match t {
                Target::Branch(b) => ctx.protected(b, default),
                Target::Current => current.is_some_and(|b| ctx.protected(b, default)),
                Target::Unresolved => false,
            };
            let unresolved = |t: &Target| {
                matches!(t, Target::Unresolved) || (*t == Target::Current && current.is_none())
            };
            if targets.iter().any(protected) {
                h.add("force-op:protected");
            } else if targets.iter().any(unresolved) {
                if cwd_unknown {
                    h.unresolved("force-op-cwd");
                }
                h.add("force-op:detached");
            }
        }
    }
}

fn pcm_checkout(rest: &[Arg], creates: bool, cwd: Option<&str>, ctx: &Ctx, h: &mut Hits) {
    if creates || rest.iter().any(|a| a.is("--detach") || a.is("-d")) {
        h.add("primary-checkout-mutation:checkout");
        return;
    }
    let mut dashdash = false;
    let mut pos: Vec<&Arg> = Vec::new();
    for a in rest {
        match a.as_str() {
            Some("--") => dashdash = true,
            Some(t) if !dashdash && t.starts_with('-') && t != "-" => {}
            _ => pos.push(a),
        }
    }
    if dashdash && pos.len() <= rest.len() {
        // `git checkout [tree] -- paths`: a file restore.
        return;
    }
    let Some(first) = pos.first() else { return };
    let info = cwd.and_then(|c| ctx.repo_of(c));
    match first.as_str() {
        Some(t) if default_branch(info.as_ref(), t) => {}
        Some("-") => h.add("primary-checkout-mutation:checkout"),
        Some(t) => {
            let is_path = cwd.is_some_and(|c| ctx.probe.exists(&repo::join(c, t)));
            if !is_path {
                h.add("primary-checkout-mutation:checkout");
            }
        }
        None => h.unresolved("checkout-target"),
    }
}

// --- gh -----------------------------------------------------------------

/// The extensions the bash guard's `GH_AT_PATHISH` reads as a text file.
const TEXT_FILE_EXTS: &[&str] = &[
    "md", "markdown", "txt", "text", "log", "json", "yaml", "yml", "diff", "patch", "out",
];

/// Whether the value after `@` names a file, or stdin as `-`, and so is not
/// a mention: the bash guard's `GH_AT_PATHISH` line. A file reference is one
/// word, so a value with whitespace in it is prose.
fn at_file_ref(value: &str) -> bool {
    if value == "-" {
        return true;
    }
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let last = value.rsplit_once('/').map_or(value, |(_, last)| last);
    ["/", "~/", "./", "../"]
        .iter()
        .any(|p| value.starts_with(p))
        || last
            .rsplit_once('.')
            .is_some_and(|(_, ext)| TEXT_FILE_EXTS.contains(&ext))
}

fn gh(inv: &Invocation, _ctx: &Ctx, h: &mut Hits) {
    let args = inv.args();
    if args.iter().any(|a| a.text.is_none()) {
        h.unresolved("gh-args");
    }
    let pos = positionals(
        args,
        &[
            "-R",
            "--repo",
            "-X",
            "--method",
            "-H",
            "--header",
            "-f",
            "-F",
            "--field",
            "--raw-field",
            "-b",
            "--body",
            "-t",
            "--title",
            "-q",
            "--jq",
            "--template",
            "-p",
            "--preview",
            "--input",
            "-B",
            "--base",
            "-m",
            "--message",
            "--body-file",
            "--subject",
            "-e",
        ],
    );
    let flag_value = |names: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(t) = a.as_str() else { continue };
            if names.contains(&t) {
                if let Some(v) = it.next().and_then(Arg::as_str) {
                    out.push(v.to_owned());
                }
            } else if let Some((k, v)) = t.split_once('=') {
                if names.contains(&k) && k.starts_with("--") {
                    out.push(v.to_owned());
                }
            } else {
                for n in names {
                    if n.len() == 2 && !n.starts_with("--") && t.starts_with(n) && t.len() > 2 {
                        out.push(t[2..].to_owned());
                    }
                }
            }
        }
        out
    };
    match pos.as_slice() {
        ["repo", "delete", ..] => h.add("catastrophic:gh-repo-delete"),
        ["repo", "archive", ..] => h.add("catastrophic:gh-repo-archive"),
        ["pr", "merge", ..] => h.add("loom:gh-pr-merge-redirect"),
        ["pr", "checkout", ..] => {
            if let Some(c) = &inv.cwd {
                if _ctx.on(Family::PrimaryCheckoutMutation)
                    && _ctx.agent_step()
                    && _ctx.repo_of(c).is_some_and(|r| r.is_primary)
                    // `--help` is one flag on `gh` and on the subcommand.
                    && !help_requested(args, &GH_CHECKOUT_OPTS)
                {
                    h.add("primary-checkout-mutation:gh-pr-checkout");
                }
            }
        }
        ["release", "delete", ..] => h.add("ask:gh-release-delete"),
        ["pr", "close", ..] if _ctx.on(Family::ReversibleGh) => h.add("reversible-gh:pr-close"),
        ["issue", "close", ..] if _ctx.on(Family::ReversibleGh) => {
            h.add("reversible-gh:issue-close")
        }
        ["label", "delete", ..] if _ctx.on(Family::ReversibleGh) => {
            h.add("reversible-gh:label-delete")
        }
        ["pr" | "issue", verb @ ("comment" | "edit"), ..] => {
            if flag_value(&["--body", "-b"])
                .iter()
                .any(|b| b.strip_prefix('@').is_some_and(at_file_ref))
            {
                h.add(if *verb == "comment" {
                    "gh-comment-body-literal-at"
                } else {
                    "gh-edit-body-literal-at"
                });
            }
        }
        ["api", endpoint, ..] => {
            if flag_value(&["-f", "--raw-field"])
                .iter()
                .any(|f| f.strip_prefix("body=@").is_some_and(at_file_ref))
            {
                h.add("gh-api-rawfield-body-literal-at");
            }
            let delete = flag_value(&["-X", "--method"])
                .iter()
                .any(|m| m.eq_ignore_ascii_case("DELETE"));
            let e = endpoint
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .trim_matches('/');
            let segs: Vec<&str> = e.split('/').collect();
            if delete
                && segs.len() == 3
                && segs[0] == "repos"
                && !segs[1].is_empty()
                && !segs[2].is_empty()
            {
                h.add("catastrophic:gh-repo-delete");
            }
        }
        _ => {}
    }
}

// --- cloud --------------------------------------------------------------

fn aws(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    let args = inv.args();
    let pos = positionals(
        args,
        &[
            "--profile",
            "--region",
            "--output",
            "--endpoint-url",
            "--query",
            "--color",
            "--ca-bundle",
            "--cli-read-timeout",
            "--cli-connect-timeout",
            "--cli-binary-format",
        ],
    );
    let (Some(svc), Some(op)) = (pos.first(), pos.get(1)) else {
        return;
    };
    let has = |f: &str| args.iter().any(|a| a.is(f));
    match (*svc, *op) {
        ("s3", "rb") => return h.add("catastrophic:aws-s3-rb"),
        ("s3", "rm") if has("--recursive") => return h.add("catastrophic:aws-s3-rm-recursive"),
        ("cloudformation", "delete-stack") => return h.add("catastrophic:cfn-delete-stack"),
        ("iam", o) if o.starts_with("delete") => return h.add("ask:aws-iam-delete"),
        _ => {}
    }
    if !ctx.on(Family::CloudCli) {
        return;
    }
    if *svc == "s3" && matches!(*op, "rm" | "rb" | "cp" | "mv" | "sync" | "mb") {
        h.add("cloud-cli:aws-s3");
        return;
    }
    const SVCS: &[&str] = &[
        "ec2",
        "lambda",
        "s3api",
        "rds",
        "iam",
        "autoscaling",
        "cloudformation",
        "eks",
        "ecs",
        "elb",
        "elbv2",
        "route53",
        "dynamodb",
        "sns",
        "sqs",
    ];
    const VERBS: &[&str] = &[
        "run",
        "create",
        "delete",
        "terminate",
        "stop",
        "start",
        "modify",
        "update",
        "put",
        "reboot",
        "authorize",
        "revoke",
        "attach",
        "detach",
        "associate",
        "disassociate",
        "register",
        "deregister",
        "enable",
        "disable",
        "add",
        "remove",
        "set",
        "import",
        "restore",
        "reset",
        "cancel",
        "scale",
        "invoke",
        "publish",
        "copy",
        "assign",
    ];
    if SVCS.contains(svc) && VERBS.iter().any(|v| op.starts_with(v)) {
        h.add("cloud-cli:aws");
    }
}

fn docker(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    let args = inv.args();
    let pos = positionals(
        args,
        &[
            "-H",
            "--host",
            "--context",
            "-c",
            "--config",
            "-l",
            "--log-level",
        ],
    );
    match pos.as_slice() {
        ["system", "prune", ..] => h.add("catastrophic:docker-system-prune"),
        ["rmi" | "stop" | "kill" | "restart", ..] if ctx.on(Family::CloudCli) => {
            h.add("cloud-cli:docker")
        }
        ["rm", ..] if ctx.on(Family::CloudCli) => {
            let vol = args.iter().filter_map(Arg::as_str).any(|t| {
                t == "--volumes" || (t.starts_with('-') && !t.starts_with("--") && t.contains('v'))
            });
            if vol {
                h.add("cloud-cli:docker");
            }
        }
        _ => {}
    }
}

// --- SQL ----------------------------------------------------------------

fn sql(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    if !ctx.on(Family::Sql) {
        return;
    }
    let mut text = String::new();
    for a in inv.args() {
        if let Some(t) = a.as_str() {
            text.push_str(t);
            text.push(' ');
        }
    }
    let mut inspect = |stdin: &str| {
        let up = (text.clone() + stdin).to_ascii_uppercase();
        let squeezed: String = up.split_whitespace().collect::<Vec<_>>().join(" ");
        if [
            "DROP DATABASE",
            "DROP TABLE",
            "DROP SCHEMA",
            "TRUNCATE TABLE",
        ]
        .iter()
        .any(|p| squeezed.contains(p))
        {
            h.add("sql-ddl");
        }
        if squeezed.contains("DELETE FROM ") && !squeezed.contains("WHERE ") {
            h.add("sql-delete-no-where");
        }
    };
    if let Some(input) = &inv.stdin {
        for stdin in input.texts() {
            inspect(stdin);
        }
    }
    if inv.stdin.as_ref().is_none_or(Stdin::has_unknown) {
        inspect("");
    }
}

// --- cargo clean --------------------------------------------------------

fn cargo_clean(inv: &Invocation, ctx: &Ctx, h: &mut Hits) {
    let args = inv.args();
    if !args.first().is_some_and(|a| a.is("clean")) || !ctx.on(Family::CargoClean) {
        return;
    }
    if args.iter().any(|a| {
        a.is("-p") || a.is("--package") || a.as_str().is_some_and(|t| t.starts_with("--package="))
    }) {
        return;
    }
    let mut dir: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.is("--target-dir") {
            dir = it.next().and_then(|a| inv.path(a));
        } else if let Some(d) = a.as_str().and_then(|t| t.strip_prefix("--target-dir=")) {
            dir = inv.path(&Arg {
                text: Some(d.into()),
                raw: d.into(),
                glob: false,
            });
        }
    }
    let dir = dir
        .or_else(|| inv.assign("CARGO_TARGET_DIR").and_then(|a| inv.path(a)))
        .or_else(|| ctx.env.get("CARGO_TARGET_DIR").map(|d| repo::normalize(d)));
    let (Some(dir), Some(s)) = (dir, &ctx.session) else {
        return;
    };
    if !within_root(&dir, &s.primary, ctx) {
        h.add("cargo-clean-scope-outside-repo");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every id passed to `add(…)` in this file names a rule (a typo would
    /// otherwise silently drop the hit in a release build).
    #[test]
    fn every_added_id_exists() {
        let src = include_str!("rules.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        let mut n = 0;
        for (at, _) in body.match_indices(".add(") {
            // The argument: up to the matching `)`, outside string literals.
            let call = &body[at + 5..];
            let (mut depth, mut in_str, mut end) = (1, false, call.len());
            for (i, c) in call.char_indices() {
                match c {
                    '"' => in_str = !in_str,
                    '(' if !in_str => depth += 1,
                    ')' if !in_str => {
                        depth -= 1;
                        if depth == 0 {
                            end = i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let pieces: Vec<&str> = call[..end].split('"').collect();
            for (k, lit) in pieces.iter().enumerate() {
                // Skip comparison operands (`if *verb == "comment"`).
                if k % 2 == 1 && !pieces[k - 1].trim_end().ends_with("==") {
                    assert!(rule(lit).is_some(), "add({lit:?}) names no rule");
                    n += 1;
                }
            }
        }
        assert!(n > 40, "found only {n} add() ids");
    }

    #[test]
    fn ids_are_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate id {}", r.id);
            assert!(r
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-:".contains(c)));
            // The shipping policy: only the catastrophic tier enforces.
            match r.tier {
                Tier::Catastrophic => assert_ne!(r.mode, Mode::Log, "{}", r.id),
                Tier::Standard => assert_eq!(r.mode, Mode::Log, "{}", r.id),
            }
            assert_ne!(r.action, Decision::Allow, "{}", r.id);
        }
    }

    /// The README's one-line description of this tool, the `loom-guard` row
    /// of "The 2AM Logic Rig" table, states how many rules there are.
    #[test]
    fn readme_rig_row_states_the_rule_count() {
        let readme = include_str!("../README.md");
        let (_, rig) = readme
            .split_once("### The 2AM Logic Rig")
            .expect("README.md has no \"The 2AM Logic Rig\" section");
        // The section runs to the next heading.
        let rig = rig.split("\n#").next().unwrap();
        let rows: Vec<&str> = rig
            .lines()
            .filter(|l| l.starts_with("| **[`loom-guard`]"))
            .collect();
        assert_eq!(rows.len(), 1, "want one loom-guard row in the rig table, found {rows:?}");
        let row = rows[0];
        // The count is the whole word before " rules": "1,062 rules" is not 62.
        let (before, _) = row
            .split_once(" rules")
            .unwrap_or_else(|| panic!("no \"<count> rules\" in the rig row: {row}"));
        let word = before.rsplit(' ').next().unwrap();
        let stated: usize = word
            .parse()
            .unwrap_or_else(|_| panic!("no count before \" rules\" in the rig row: {row}"));
        assert_eq!(stated, RULES.len(), "the README rig row's rule count against RULES.len()");
    }

    #[test]
    fn catastrophic_cannot_be_weakened() {
        let mut cfg = Config::default();
        cfg.modes.insert("catastrophic:rm-root".into(), Mode::Log);
        cfg.modes.insert("force-op:all".into(), Mode::Ask);
        assert_eq!(rule("catastrophic:rm-root").unwrap().mode_in(&cfg), Mode::Deny);
        assert_eq!(rule("force-op:all").unwrap().mode_in(&cfg), Mode::Ask);
    }

    #[test]
    fn disk_devices() {
        assert!(is_disk_device("/dev/sda"));
        assert!(is_disk_device("/dev/nvme0n1p2"));
        assert!(is_disk_device("/dev/disk2"));
        assert!(!is_disk_device("/dev/null"));
        assert!(!is_disk_device("/dev/stdout"));
        assert!(!is_disk_device("/dev/shm/x"));
    }
}
