//! Behaviour of the rule set on hand-picked commands.
//!
//! Catastrophic commands are assembled at run time from fragments ([`cat`]),
//! never written literally: an agent reading this file must not trip a guard.

use std::collections::BTreeMap;

use loom_guard::config::Config;
use loom_guard::{
    evaluate_with, Decision, Mode, ParseStatus, RepoInfo, RepoProbe, Request, Verdict, MAX_NESTING,
};

const HOME: &str = "/home/u";
const REPO: &str = "/w/repo";
const WT: &str = "/w/repo/.loom/worktrees/issue-1";

struct Probe;

impl RepoProbe for Probe {
    fn repo_of(&self, path: &str) -> Option<RepoInfo> {
        let within = |d: &str| path == d || path.starts_with(&format!("{d}/"));
        if within(WT) {
            return Some(RepoInfo {
                toplevel: WT.into(),
                primary: REPO.into(),
                is_primary: false,
                managed_worktrees: true,
                branch: Some("feature/x".into()),
                default_branch: None,
            });
        }
        within(REPO).then(|| RepoInfo {
            toplevel: REPO.into(),
            primary: REPO.into(),
            is_primary: true,
            managed_worktrees: true,
            branch: Some("main".into()),
            default_branch: None,
        })
    }

    fn exists(&self, path: &str) -> bool {
        if path.starts_with(REPO) {
            return [REPO.to_owned(), WT.to_owned(), format!("{REPO}/src")]
                .contains(&path.to_owned());
        }
        !path.contains("missing")
    }
}

/// Join fragments: `cat(&["rm -r", "f /"])`.
fn cat(parts: &[&str]) -> String {
    parts.concat()
}

fn eval_in(cmd: &str, cwd: &str) -> Verdict {
    let req = Request {
        command: cmd.to_owned(),
        cwd: Some(cwd.to_owned()),
        home: Some(HOME.to_owned()),
        // An agent step: the primary-checkout rules apply.
        env: BTreeMap::from([("LOOM_SWEEP_ID".to_owned(), "step-1".to_owned())]),
    };
    evaluate_with(&req, &Config::default(), &Probe)
}

fn eval(cmd: &str) -> Verdict {
    eval_in(cmd, WT)
}

fn denied_by(cmd: &str, rule: &str) {
    let v = eval(cmd);
    assert_eq!(v.decision, Decision::Deny, "{cmd:?}: {v:?}");
    assert_eq!(v.rule, Some(rule), "{cmd:?}");
}

fn logged_as(cmd: &str, cwd: &str, rule: &str, would: Decision) {
    let v = eval_in(cmd, cwd);
    assert_eq!(v.decision, Decision::Allow, "{cmd:?}: {v:?}");
    assert!(v.matches.iter().any(|m| m.rule == rule), "{cmd:?}: {v:?}");
    if v.rule == Some(rule) {
        assert_eq!(v.would, Some(would), "{cmd:?}");
    }
}

#[test]
fn catastrophic_rm_spellings() {
    let rf = "rm -r";
    for tail in [
        "f /",
        "f /*",
        "f ~",
        "f $HOME",
        "f \"$HOME\"",
        "f ~/",
        "f /home/u/*",
        "f -- /",
    ] {
        let cmd = cat(&[rf, tail]);
        let v = eval(&cmd);
        assert_eq!(v.decision, Decision::Deny, "{cmd:?}: {v:?}");
        assert!(v.rule.unwrap().starts_with("catastrophic:rm-"), "{cmd:?}: {v:?}");
    }
    // Through launchers, payloads and substitutions.
    for cmd in [
        cat(&["sudo ", rf, "f /"]),
        cat(&["bash -c '", rf, "f /'"]),
        cat(&["echo $(", rf, "f ~)"]),
        cat(&["eval \"", rf, "f /\""]),
        cat(&["sh <<'EOF'\n", rf, "f /\nEOF\n"]),
        cat(&["cd / && ", rf, "f *"]),
        cat(&["D=/; ", rf, "f \"$D\""]),
        cat(&["find . | xargs ", rf, "f /"]),
    ] {
        let v = eval(&cmd);
        assert_eq!(v.decision, Decision::Deny, "{cmd:?}: {v:?}");
    }
}

#[test]
fn catastrophic_repo_and_system_paths() {
    denied_by(&cat(&["rm -r", "f ", REPO]), "catastrophic:rm-repo");
    denied_by(&cat(&["rm -r", "f ", REPO, "/.git"]), "catastrophic:rm-repo");
    denied_by(&cat(&["rm -r", "f /w"]), "catastrophic:rm-repo");
    // Outside the catastrophic list: logged with the bash guard's deny.
    logged_as(&cat(&["rm -r", "f /usr"]), WT, "rm-protected-path", Decision::Deny);
    // The session's own worktree and repo files are fine.
    assert_eq!(eval(&cat(&["rm -r", "f ", WT, "/src"])).decision, Decision::Allow);
    assert_eq!(eval(&cat(&["rm -r", "f /tmp/scratch"])).decision, Decision::Allow);
    // A quoted mention is not a command.
    assert_eq!(eval(&cat(&["echo 'rm -r", "f /'"])).decision, Decision::Allow);
    assert_eq!(eval(&cat(&["git commit -m 'never rm -r", "f /'"])).decision, Decision::Allow);
}

#[test]
fn disk_wipes() {
    denied_by(&cat(&["dd if=/dev/zero o", "f=/dev/sda bs=1M"]), "catastrophic:disk-wipe");
    denied_by(&cat(&["mk", "fs.ext4 /dev/nvme0n1p1"]), "catastrophic:disk-wipe");
    denied_by(&cat(&["cat img > /dev/", "disk2"]), "catastrophic:disk-wipe");
    assert_eq!(eval("dd if=/dev/zero of=/tmp/img bs=1M count=1").decision, Decision::Allow);
    assert_eq!(eval("echo hi > /dev/null").decision, Decision::Allow);
}

#[test]
fn force_push_to_default() {
    denied_by(&cat(&["git push --for", "ce origin main"]), "catastrophic:force-push-default");
    denied_by(&cat(&["git push -", "f origin master"]), "catastrophic:force-push-default");
    denied_by(&cat(&["git push origin +", "main"]), "catastrophic:force-push-default");
    denied_by(
        &cat(&["git push --force-with-", "lease origin HEAD:main"]),
        "catastrophic:force-push-default",
    );
    // No refspec, on main: ask (the bash guard's force-op ask).
    let v = eval_in(&cat(&["git push --for", "ce"]), REPO);
    assert_eq!(v.decision, Decision::Ask, "{v:?}");
    assert_eq!(v.rule, Some("catastrophic:force-push-default-implicit"));
    // Own branch: log only.
    logged_as(
        &cat(&["git push --for", "ce origin feature/x"]),
        WT,
        "force-op:all",
        Decision::Ask,
    );
}

#[test]
fn remote_repo_delete() {
    denied_by(&cat(&["gh repo del", "ete o/r --yes"]), "catastrophic:gh-repo-delete");
    denied_by(&cat(&["gh api -X DEL", "ETE repos/o/r"]), "catastrophic:gh-repo-delete");
    assert_eq!(eval("gh api -X DELETE repos/o/r/labels/x").decision, Decision::Allow);
}

#[test]
fn log_mode_families() {
    logged_as("git reset --hard HEAD~1", WT, "force-op:all", Decision::Ask);
    logged_as("git clean -fdx", WT, "ask:git-clean", Decision::Ask);
    logged_as("git checkout -- .", WT, "ask:git-checkout-dot", Decision::Ask);
    logged_as("git stash drop", REPO, "stash-scope:main-checkout", Decision::Ask);
    logged_as("git stash pop", WT, "stash-scope:worktree-collision", Decision::Ask);
    logged_as("gh pr merge 12 --merge", WT, "loom:gh-pr-merge-redirect", Decision::Deny);
    logged_as("git commit -m x", REPO, "primary-checkout-mutation:commit", Decision::Deny);
    logged_as(
        "git checkout feature/y",
        REPO,
        "primary-checkout-mutation:checkout",
        Decision::Deny,
    );
    logged_as("echo x > notes.txt", REPO, "worktree-write-confinement", Decision::Deny);
    logged_as(&cat(&["psql -c 'DROP TA", "BLE t'"]), WT, "sql-ddl", Decision::Deny);
    logged_as(&cat(&["aws s3 r", "b s3://b"]), WT, "catastrophic:aws-s3-rb", Decision::Deny);
    logged_as("kubectl delete pod x", WT, "ask:kubectl-delete", Decision::Ask);
    logged_as("rm -rf /opt/x/y", WT, "rm-scope-outside-repo", Decision::Deny);
    logged_as("rm -rf \"$X\"", WT, "rm-scope-unresolved-var", Decision::Deny);
    logged_as(
        &cat(&["curl -s https://x | ", "sh"]),
        WT,
        "catastrophic:curl-pipe-shell",
        Decision::Deny,
    );
    // Restores and the default branch stay quiet.
    for cmd in [
        "git checkout main",
        "git checkout -- src/a.rs",
        "git checkout src",
        "git switch main",
    ] {
        let v = eval_in(cmd, REPO);
        assert!(v.matches.is_empty(), "{cmd}: {v:?}");
    }
}

#[test]
fn interpreter_heredoc_is_unresolved_not_denied() {
    // The false positive that motivated the rewrite: cd ~/x && python3 - <<'EOF'.
    let v = eval_in("cd ~/x && python3 - <<'EOF'\nimport os\nos.remove('a')\nEOF\n", REPO);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.parse, ParseStatus::Unresolved);
    assert!(v.unresolved.contains(&"interpreter-payload"));
    assert!(v.matches.is_empty(), "cwd is ~/x, not the repo: {v:?}");
}

#[test]
fn unknown_means_allow() {
    for cmd in [
        "eval \"$CMD\"",
        "bash -c \"$X\"",
        "$TOOL --flag",
        "cat > \"$OUT/f\"",
    ] {
        let v = eval(cmd);
        assert_eq!(v.decision, Decision::Allow, "{cmd}");
        assert_eq!(v.parse, ParseStatus::Unresolved, "{cmd}: {v:?}");
    }
    let v = eval("echo 'unterminated");
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.parse, ParseStatus::Failed);
    // A parse error later in the input does not hide a catastrophic command
    // before it (bash runs the complete commands first).
    let v = eval(&cat(&["rm -r", "f /\necho 'unterminated"]));
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.parse, ParseStatus::Failed);
}

#[test]
fn config_promotes_and_disables() {
    let req = Request {
        command: "git reset --hard".into(),
        cwd: Some(WT.into()),
        home: Some(HOME.into()),
        env: BTreeMap::new(),
    };
    let j = serde_json::json!({"guards": {"modes": {"force-op:all": "ask"}}});
    let v = evaluate_with(&req, &Config::resolve(|_| None, Some(&j)), &Probe);
    assert_eq!(v.decision, Decision::Ask);
    assert!(v.reason.unwrap().contains("force-op:all"));
    let v = evaluate_with(
        &req,
        &Config::resolve(|k| (k == "REPO_FORCE_SCOPE").then(|| "off".into()), None),
        &Probe,
    );
    assert!(v.matches.is_empty());
}

#[test]
fn partial_globs_are_not_whole_directories() {
    // A pattern naming some children of the repo root, home or `/` is not
    // the directory itself (Judge, loom-guard#3).
    let rf = cat(&["rm -r", "f "]);
    let rmf = cat(&["rm -", "f "]);
    for (cmd, cwd) in [
        (cat(&[&rf, "build*"]), REPO),
        (cat(&[&rf, "*.egg-info"]), REPO),
        (cat(&[&rf, "./dist-*"]), REPO),
        (cat(&[&rmf, "~/.zcompdump*"]), WT),
        (cat(&["rm ~/", "notes-*.txt"]), WT),
        (cat(&[&rmf, "$HOME/", "*.bak"]), WT),
        (cat(&[&rmf, "/", "*.log"]), WT),
        (cat(&[&rf, "/tm*"]), WT),
    ] {
        let v = eval_in(&cmd, cwd);
        assert_eq!(v.decision, Decision::Allow, "{cmd:?} in {cwd}: {v:?}");
        assert!(
            v.matches
                .iter()
                .all(|m| !m.rule.starts_with("catastrophic:rm-")),
            "{cmd:?}: {v:?}"
        );
    }
    // Whole contents stay catastrophic: `*`, `.*`, `{*,.*}`.
    for (tail, cwd) in [
        ("~/*", WT),
        ("~/.*", WT),
        ("~/{*,.*}", WT),
        ("/*", WT),
        ("*", REPO),
        (".*", REPO),
        ("./*", REPO),
    ] {
        let cmd = cat(&[&rf, tail]);
        let v = eval_in(&cmd, cwd);
        assert_eq!(v.decision, Decision::Deny, "{cmd:?} in {cwd}: {v:?}");
    }
}

/// Block shapes for the nesting tests, each past [`MAX_NESTING`] once
/// [`deep_block`] repeats it `MAX_NESTING + 100` times.
const DEEP_SHAPES: [(&str, &str); 4] = [
    ("{ ", "; }"),
    ("( { ", "; } )"),
    ("if true; then ", "; fi"),
    ("while true; do ", "; done"),
];

/// A block nested `levels` deep around `body`.
fn deep_block(open: &str, close: &str, levels: usize, body: &str) -> String {
    format!("{}{body}{}", open.repeat(levels), close.repeat(levels))
}

#[test]
fn deep_nesting_is_allowed() {
    for (open, close) in DEEP_SHAPES {
        let v = eval(&deep_block(open, close, 10_000, "echo hi"));
        assert_eq!(v.decision, Decision::Allow, "{open}");
        assert_eq!(v.parse, ParseStatus::Failed);
        assert!(v.unresolved.contains(&"nesting-depth"), "{v:?}");
    }
    // Ordinary nesting is untouched.
    let v = eval(&deep_block("{ ", "; }", 50, "echo hi"));
    assert_eq!(v.parse, ParseStatus::Understood);
}

#[test]
fn a_catastrophic_command_beside_a_deep_block_is_judged() {
    for (open, close) in DEEP_SHAPES {
        let deep = deep_block(open, close, MAX_NESTING + 100, "echo hi");
        // Before the deep block, on the same line or an earlier one.
        for sep in ["; ", " && ", " || ", "\n"] {
            let v = eval(&cat(&["rm -r", "f /", sep, &deep]));
            assert_eq!(v.decision, Decision::Deny, "before, {sep:?} {open}: {:?}", v.unresolved);
        }
        // After it too: only the over-deep construct goes unjudged, whatever
        // separates it from the rest.
        for sep in ["; ", " && ", " || ", "\n"] {
            let v = eval(&cat(&[&deep, sep, "rm -r", "f /"]));
            assert_eq!(v.decision, Decision::Deny, "after, {sep:?} {open}: {:?}", v.unresolved);
            assert_eq!(v.parse, ParseStatus::Failed);
            assert!(v.unresolved.contains(&"nesting-depth"), "{v:?}");
        }
        // As a function body: what stands in for it must be a compound
        // command too, or the rest of the line is not a command of its own.
        let v = eval(&cat(&["f() ", &deep, "; rm -r", "f /"]));
        assert_eq!(v.decision, Decision::Deny, "function body {open}: {v:?}");
    }
}

#[test]
fn a_catastrophic_command_inside_a_deep_block_is_not_judged() {
    // Known gap (loom-guard#5): the cap drops the outermost over-deep
    // construct whole, so nothing inside it is judged, at any depth, though
    // bash would run it.
    let rm = cat(&["rm -r", "f /"]);
    for (open, close) in DEEP_SHAPES {
        let n = MAX_NESTING + 100;
        let innermost = deep_block(open, close, n, &rm);
        let after_the_inner = format!(
            "{}echo hi{}; {rm};{}",
            open.repeat(n),
            close.repeat(n / 2),
            close.repeat(n - n / 2)
        );
        for cmd in [innermost, after_the_inner] {
            let v = eval(&cmd);
            assert_eq!(v.decision, Decision::Allow, "{open}: {v:?}");
            assert_eq!(v.parse, ParseStatus::Failed);
            assert!(v.unresolved.contains(&"nesting-depth"), "{v:?}");
            assert!(v.matches.is_empty(), "{open}: {v:?}");
        }
    }
}

#[test]
fn after_the_nesting_cap_only_the_catastrophic_tier_enforces() {
    let j = serde_json::json!({"guards": {"modes": {"force-op:all": "deny"}}});
    let cfg = Config::resolve(|_| None, Some(&j));
    let mut req = Request {
        command: String::new(),
        cwd: Some(WT.into()),
        home: Some(HOME.into()),
        env: BTreeMap::new(),
    };
    let reset = cat(&["git ", "reset --hard HEAD~1"]);
    req.command = reset.clone();
    assert_eq!(evaluate_with(&req, &cfg, &Probe).decision, Decision::Deny);
    // The same promoted rule after a deep block is logged, not enforced.
    let deep = deep_block("{ ", "; }", MAX_NESTING + 100, "echo hi");
    req.command = cat(&[&deep, "; ", &reset]);
    let v = evaluate_with(&req, &cfg, &Probe);
    assert_eq!(v.decision, Decision::Allow, "{v:?}");
    assert_eq!(v.parse, ParseStatus::Failed);
    assert!(
        v.matches
            .iter()
            .any(|m| m.rule == "force-op:all" && m.mode == Mode::Log),
        "{v:?}"
    );
}

#[test]
fn a_heredoc_body_around_a_deep_block_stays_prose() {
    // The rest of the program is judged whole, not line by line: a line
    // inside a heredoc body is prose, not a command.
    let deep = deep_block("{ ", "; }", MAX_NESTING + 100, "echo hi");
    let cmd = format!("cat <<'EOF'\n{deep}\n{}\nEOF\n", cat(&["rm -r", "f /"]));
    let v = eval(&cmd);
    assert_eq!(v.decision, Decision::Allow, "{v:?}");
    assert!(
        v.matches
            .iter()
            .all(|m| !m.rule.starts_with("catastrophic:")),
        "{v:?}"
    );
}

#[test]
fn disk_tools_that_only_read_are_quiet() {
    for cmd in [
        "sfdisk -l /dev/sda",
        "sfdisk --dump /dev/sda",
        "sfdisk -d /dev/nvme0n1",
        "wipefs /dev/sda",
    ] {
        let v = eval(cmd);
        assert!(v.matches.iter().all(|m| m.rule != "catastrophic:disk-wipe"), "{cmd}: {v:?}");
    }
    denied_by(&cat(&["wipe", "fs -a /dev/sda"]), "catastrophic:disk-wipe");
    denied_by(&cat(&["sfdisk /dev/", "sda < table"]), "catastrophic:disk-wipe");
    denied_by(
        &cat(&["mk", "fs.ext4 /dev/disk/by-id/nvme-Samsung_SSD_1"]),
        "catastrophic:disk-wipe",
    );
    denied_by(
        &cat(&["dd if=/dev/zero o", "f=/dev/disk/by-uuid/1234-abcd"]),
        "catastrophic:disk-wipe",
    );
}

#[test]
fn repo_delete_endpoint_spellings() {
    for ep in ["repos/o/r/", "/repos/o/r", "/repos/o/r/", "repos/o/r?x=1"] {
        denied_by(&cat(&["gh api -X DEL", "ETE ", ep]), "catastrophic:gh-repo-delete");
    }
    assert_eq!(eval("gh api -X DELETE repos/o/r/labels/x/").decision, Decision::Allow);
}
