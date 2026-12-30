//! Exercise the default hook and the opt-in standalone verdict protocol.
//!
//! Catastrophic commands are assembled from fragments, never written
//! literally.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn run_hook(command: &str) -> (i32, String) {
    run_mode(command, &[])
}

fn run_mode(command: &str, args: &[&str]) -> (i32, String) {
    run_as("/", &[], &[], command, args)
}

/// The binary as Claude Code runs it: from `cwd`, with `env` added and the
/// variables in `unset` removed from its environment.
fn run_as(
    cwd: &str,
    env: &[(&str, &str)],
    unset: &[&str],
    command: &str,
    args: &[&str],
) -> (i32, String) {
    let input = serde_json::json!({
        "tool_input": {"command": command},
        "cwd": cwd,
    })
    .to_string();
    let mut cmd = binary();
    cmd.args(args).envs(env.iter().copied());
    for k in unset {
        cmd.env_remove(k);
    }
    run_input(&mut cmd, &input)
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_loom-guard"))
}

fn run_input(cmd: &mut Command, input: &str) -> (i32, String) {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn loom-guard");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn arithmetic_commands_preserve_later_segments() {
    let rf = ["rm -r", "f /"].concat();
    let count = loom_guard::MAX_OPENERS + 1;
    let deep = format!("{}:{}", "{ ".repeat(count), "; }".repeat(count));
    for head in ["((1 << 2))", "for ((i = 1 << 2; i < 9; i++)); do :; done"] {
        let cmd = format!("{head}\n{deep}\n{rf}");
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0, "{head}");
        assert!(stdout.contains("\"deny\""), "{head}: {stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0, "{head}");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{head}: {stdout}");
        assert_eq!(v["rule"], "catastrophic:rm-root", "{head}: {stdout}");
        assert_eq!(v["parse"], "failed", "{head}: {stdout}");
    }
}

#[test]
fn deep_nesting_exits_zero_with_no_output() {
    for (open, close) in [
        ("{ ", "; }"),
        ("( { ", "; } )"),
        ("while true; do ", "; done"),
        ("if true; then ", "; fi"),
    ] {
        let deep = format!("{}echo hi{}", open.repeat(10_000), close.repeat(10_000));
        let (code, stdout) = run_hook(&deep);
        assert_eq!(code, 0, "{open}");
        assert!(stdout.is_empty(), "{open}: {stdout}");

        // A catastrophic command before the deep block is still denied.
        let cmd = [&["rm -r", "f / ; "].concat(), deep.as_str()].concat();
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0, "{open}");
        assert!(stdout.contains("\"deny\""), "{open}: {stdout}");
    }
}

/// The Judge's repro on #10: an apostrophe in a heredoc body used to open a
/// quote in the nesting scanner that swallowed the rest, so a 100,000-level
/// block after it was never counted and the parser overflowed its stack
/// (SIGABRT). Both modes must exit 0, and the command after the block is
/// still judged.
#[test]
fn deep_block_after_an_apostrophe_heredoc_exits_zero() {
    let rf = ["rm -r", "f /"].concat();
    let deep = format!("{}true{}", "{ ".repeat(100_000), "; }".repeat(100_000));
    let heredoc = "cat <<'EOF'\nit's\nEOF\n";
    let cmd = [heredoc, deep.as_str(), "; ", rf.as_str()].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""), "{stdout}");
    let (code, stdout) = run_mode(&cmd, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "deny", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");

    // A heredoc that never ends hides the depth from the scanner entirely.
    // The opener budget still keeps the block away from the parser: allowed,
    // exit 0, in both modes.
    let endless = ["cat <<'EOF'\n", deep.as_str(), "; ", rf.as_str()].concat();
    let (code, stdout) = run_hook(&endless);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    let (code, stdout) = run_mode(&endless, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "allow", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");
    // An arithmetic shift is not a heredoc (loom-guard#11): the block on the
    // line after it is counted and cut, and the command after that is judged.
    let shift = ["echo $((1<<2))\n", deep.as_str(), "; ", rf.as_str()].concat();
    let (code, stdout) = run_hook(&shift);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""), "{stdout}");
    let (code, stdout) = run_mode(&shift, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "deny", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");
}

/// loom-guard#11: a bracket inside a double-quoted string is text, not
/// nesting. A run of more than 200 of them used to keep the scanner's depth
/// raised after the closing quote, so a catastrophic command after it was
/// allowed unjudged.
#[test]
fn quoted_bracket_run_does_not_hide_a_catastrophic_command() {
    let rf = ["rm -r", "f /"].concat();
    for run in ["(".repeat(300), "{".repeat(300), "( {".repeat(300)] {
        let cmd = ["echo \"", run.as_str(), "\"; ", rf.as_str()].concat();
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0);
        assert!(stdout.contains("\"deny\""), "{stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{stdout}");
        assert_eq!(v["parse"], "understood", "{stdout}");
    }
}

/// loom-guard#13: a here-document left open is no error for bash, which
/// warns and runs the commands around it. The binary used to allow them
/// unjudged with `parse=failed`.
#[test]
fn open_heredoc_does_not_hide_a_catastrophic_command() {
    let rf = ["rm -r", "f /"].concat();
    for cmd in [
        ["<<E; ", rf.as_str()].concat(),
        ["echo a; <<E && ", rf.as_str()].concat(),
        [rf.as_str(), " <<'EOF'"].concat(),
    ] {
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0);
        assert!(stdout.contains("\"deny\""), "{stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{stdout}");
        assert_eq!(v["parse"], "failed", "{stdout}");
    }
    // The body, read to the end of the input, is prose.
    let cmd = ["cat <<'EOF' > /tmp/f; echo done\n", rf.as_str(), "\n"].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
}

/// loom-guard#16: a delimiter holding quoted whitespace or a quote is the word
/// after quote removal. The scanner read it cut at the blank, so the document
/// never closed and the binary allowed the commands after it unjudged.
#[test]
fn quoted_heredoc_delimiter_does_not_hide_a_catastrophic_command() {
    let rf = ["rm -r", "f /"].concat();
    for cmd in [
        ["cat <<'E F'; ", rf.as_str()].concat(),
        ["cat <<\"E F\" && ", rf.as_str()].concat(),
        ["cat <<E\\ F || ", rf.as_str()].concat(),
        ["cat <<'E'\\''F' | ", rf.as_str()].concat(),
    ] {
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0);
        assert!(stdout.contains("\"deny\""), "{stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{stdout}");
        assert_eq!(v["parse"], "failed", "{stdout}");
    }
    // Closed at a line holding the whole delimiter: the body is prose, and
    // what follows that line is judged as code.
    let cmd = ["cat <<E'F G'\n", rf.as_str(), "\nEF G\n"].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    let cmd = ["cat <<E'F G'\nbody\nEF G\n", rf.as_str()].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""), "{stdout}");
    let (code, stdout) = run_mode(&cmd, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "deny", "{stdout}");
    assert_eq!(v["parse"], "understood", "{stdout}");
}

/// loom-guard#18: an ANSI-C quoted delimiter (`<<$'E F'`) wants `E F` in bash,
/// not `$E F`. A closed document used to hide every command after `E F` with
/// `parse=failed`, while a body line `$E F` closed the body prematurely.
#[test]
fn ansi_c_heredoc_delimiter_does_not_hide_a_catastrophic_command() {
    let rf = ["rm -r", "f /"].concat();
    for cmd in [
        ["cat <<$'E F'\nbody\nE F\n", rf.as_str()].concat(),
        ["cat <<$'E\\'F'\nbody\nE'F\n", rf.as_str()].concat(),
        ["cat <<$\"E F\"\nbody\nE F\n", rf.as_str()].concat(),
        ["bash -c \"cat <<\\$'E F'\nbody\nE F\n", rf.as_str(), "\""].concat(),
    ] {
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0, "{cmd:?}");
        assert!(stdout.contains("\"deny\""), "{cmd:?}: {stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0, "{cmd:?}");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{cmd:?}: {stdout}");
        assert_eq!(v["parse"], "understood", "{cmd:?}: {stdout}");
    }
    // Mirror row: `$E F` does not close the document; what follows is prose.
    let cmd = ["cat <<$'E F'\nbody\n$E F\n", rf.as_str()].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    let (code, stdout) = run_mode(&cmd, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "allow", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");
    // Open document stays judged.
    let cmd = ["cat <<$'E F'; ", rf.as_str()].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""), "{stdout}");
    let (code, stdout) = run_mode(&cmd, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "deny", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");
}

#[test]
fn non_ascii_unicode_heredoc_delimiter_does_not_hide_a_catastrophic_command() {
    let rf = ["rm -r", "f /"].concat();
    let u_e9 = ["\\", "u00e9"].concat();
    let u_e9_upper = ["\\", "u00E9"].concat();
    let u_grin = ["\\", "U0001f600"].concat();
    let u_grin_upper = ["\\", "U0001F600"].concat();
    for cmd in [
        ["cat <<$'", &u_e9, "'\nbody\n", &u_e9_upper, "\n", &rf].concat(),
        ["cat <<$'", &u_e9, "'\nbody\né\n", &rf].concat(),
        ["cat <<$'", &u_grin, "'\nbody\n", &u_grin_upper, "\n", &rf].concat(),
        ["cat <<$'", &u_grin, "'\nbody\n😀\n", &rf].concat(),
        [
            "bash -c \"cat <<\\$'",
            &u_e9,
            "'\nbody\n",
            &u_e9_upper,
            "\n",
            &rf,
            "\"",
        ]
        .concat(),
    ] {
        let (code, stdout) = run_hook(&cmd);
        assert_eq!(code, 0, "{cmd:?}");
        assert!(stdout.contains("\"deny\""), "{cmd:?}: {stdout}");
        let (code, stdout) = run_mode(&cmd, &["--verdict"]);
        assert_eq!(code, 0, "{cmd:?}");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
        assert_eq!(v["decision"], "deny", "{cmd:?}: {stdout}");
        assert_eq!(v["parse"], "unresolved", "{cmd:?}: {stdout}");
        assert!(
            v["unresolved"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "heredoc-locale-delim")
                    && !a.iter().any(|x| x == "parse-error")),
            "{cmd:?}: {stdout}"
        );
    }
    let cmd = ["cat <<$'", &u_e9, "'\nbody\n", &u_e9, "\n", &rf].concat();
    let (code, stdout) = run_hook(&cmd);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    let (code, stdout) = run_mode(&cmd, &["--verdict"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("verdict json");
    assert_eq!(v["decision"], "allow", "{stdout}");
    assert_eq!(v["parse"], "failed", "{stdout}");
    assert!(
        v["unresolved"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == "heredoc-locale-delim")
                && a.iter().any(|x| x == "parse-error")),
        "{stdout}"
    );
}

/// loom-guard#23: bash fails a `cd` to a path that is not a directory the
/// process can enter, and keeps the cwd, so a write after `;` lands where the
/// session started. The binary adopted the operand as the cwd whenever it
/// existed and judged the write from `/dev/null`: allowed, in a primary
/// checkout with `worktree-write-confinement` at deny.
#[test]
fn cd_to_a_path_that_cannot_be_entered_keeps_the_cwd() {
    let fx = std::env::temp_dir().join(format!("loom-guard-cd-{}", std::process::id()));
    let repo = fx.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join(".loom/worktrees/issue-1")).unwrap();
    std::fs::write(repo.join("file"), "x").unwrap();
    let cwd = repo.to_string_lossy().into_owned();
    let env = [
        ("LOOM_SWEEP_ID", "step-builder-1-1"),
        ("LOOM_GUARD_MODE_WORKTREE_WRITE_CONFINEMENT", "deny"),
    ];
    let verdict = |command: &str| {
        let (code, stdout) = run_as(&cwd, &env, &[], command, &["--verdict"]);
        assert_eq!(code, 0, "{command}");
        serde_json::from_str::<serde_json::Value>(&stdout).expect("verdict json")
    };
    // The cwd is the primary checkout: the write lands there.
    for command in [
        "cd /dev/null; echo hi > out.log",
        "( cd /dev/null; echo hi > out.log )",
        "{ cd /dev/null && true; }; echo x > out.txt",
        "cd /dev/null && true; echo x > out.txt",
        "cd /dev/null || echo x > out.txt",
        "cd /dev/null && true || echo x > out.txt",
        "{ cd /dev/null && true; } || echo x > out.txt",
        "( cd /dev/null ) || echo x > out.txt",
        "true && cd /dev/null; echo x > out.txt",
        "pushd /dev/null; echo x > out.txt",
        "f() { cd /dev/null; }; f || echo x > out.txt",
        "eval 'cd /dev/null' || echo x > out.txt",
        "cd file; echo x > out.txt",
        format!("cd {cwd}/file; echo x > out.txt").as_str(),
        format!("cd {cwd}; echo x > out.txt").as_str(),
    ] {
        let v = verdict(command);
        assert_eq!(v["decision"], "deny", "{command}: {v}");
        assert_eq!(v["rule"], "worktree-write-confinement", "{command}: {v}");
        assert_eq!(v["parse"], "understood", "{command}: {v}");
        let (code, stdout) = run_as(&cwd, &env, &[], command, &[]);
        assert_eq!(code, 0, "{command}");
        assert!(stdout.contains("\"deny\""), "{command}: {stdout}");
    }
    // Nothing runs after a failed cd, whatever it is the last command of.
    for command in [
        "cd /dev/null && echo x > out.txt",
        "( cd /dev/null && echo x > out.txt )",
        "( cd /dev/null ) && echo x > out.txt",
        "{ cd /dev/null && true; } && echo x > out.txt",
        "f() { cd /dev/null; }; f && echo x > out.txt",
        "eval 'cd /dev/null' && echo x > out.txt",
    ] {
        let v = verdict(command);
        assert_eq!(v["decision"], "allow", "{command}: {v}");
        assert!(v["matches"].as_array().is_none_or(Vec::is_empty), "{command}: {v}");
        assert_eq!(v["parse"], "understood", "{command}: {v}");
    }
    // An operand that is missing is still unresolved.
    let v = verdict("cd /nonexistent-xyz; echo hi > out.log");
    assert_eq!(v["decision"], "allow", "{v}");
    assert_eq!(v["parse"], "unresolved", "{v}");
    std::fs::remove_dir_all(&fx).unwrap();
}

/// loom-guard#127: the binary carries `LOOM_DEFAULT_BRANCH` to the `protected`
/// force scope, which judges a force push by the branch it names. From a
/// worktree, a push naming that branch is recorded; the same push without the
/// variable, and one naming another branch, are not.
#[test]
fn a_force_push_naming_the_configured_default_branch_is_recorded() {
    let fx = std::env::temp_dir().join(format!("loom-guard-default-branch-{}", std::process::id()));
    let repo = fx.join("repo");
    std::fs::create_dir_all(repo.join(".git/refs")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/feature/x\n").unwrap();
    let cwd = repo.to_string_lossy().into_owned();
    let env = [
        ("LOOM_FORCE_SCOPE", "protected"),
        ("LOOM_DEFAULT_BRANCH", "develop"),
    ];
    let verdict = |env: &[(&str, &str)], unset: &[&str], command: &str| {
        let (code, stdout) = run_as(&cwd, env, unset, command, &["--verdict"]);
        assert_eq!(code, 0, "{command}");
        serde_json::from_str::<serde_json::Value>(&stdout).expect("verdict json")
    };
    let push = ["git push --for", "ce origin develop"].concat();
    let v = verdict(&env, &["REPO_FORCE_SCOPE"], &push);
    assert_eq!(v["decision"], "allow", "{v}");
    assert_eq!(v["rule"], "force-op:protected", "{v}");
    assert_eq!(v["would"], "ask", "{v}");
    assert_eq!(v["parse"], "understood", "{v}");
    // Without the variable the same push is a working-branch push.
    let v = verdict(&env[..1], &["REPO_FORCE_SCOPE", "LOOM_DEFAULT_BRANCH"], &push);
    assert_eq!(v["decision"], "allow", "{v}");
    assert!(v["matches"].as_array().is_none_or(Vec::is_empty), "{v}");
    // The variable protects its branch, not the worktree's own.
    let other = ["git push --for", "ce origin feature/x"].concat();
    let v = verdict(&env, &["REPO_FORCE_SCOPE"], &other);
    assert!(v["matches"].as_array().is_none_or(Vec::is_empty), "{v}");
    // Hook mode: a log-mode rule decides nothing, so exit 0 with no output.
    let (code, stdout) = run_as(&cwd, &env, &["REPO_FORCE_SCOPE"], &push, &[]);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    std::fs::remove_dir_all(&fx).unwrap();
}

#[test]
fn missing_or_malformed_input_has_no_completed_verdict() {
    for input in [
        "",
        "not json",
        "{}",
        r#"{"tool_input":{}}"#,
        r#"{"tool_input":{"command":3}}"#,
        r#"{"cwd":42,"tool_input":{"command":"pwd"}}"#,
        r#"{"cwd":"relative","tool_input":{"command":"pwd"}}"#,
    ] {
        assert_eq!(run_input(&mut binary(), input), (0, String::new()), "{input:?}");
        let (status, stdout) = run_input(binary().arg("--verdict"), input);
        assert_ne!(status, 0, "{input:?}");
        assert!(stdout.is_empty(), "{input:?}: {stdout}");
    }
}

fn standalone_verdict(cwd: &Path, command: &str, env: &[(&str, &str)]) -> serde_json::Value {
    let input = serde_json::json!({"cwd": cwd, "tool_input": {"command": command}});
    let (status, stdout) = run_input(
        binary()
            .env_clear()
            .envs(env.iter().copied())
            .arg("--verdict"),
        &input.to_string(),
    );
    assert_eq!(status, 0, "{command}: {stdout}");
    serde_json::from_str(&stdout).expect("one JSON verdict")
}

#[test]
fn standalone_completion_contract() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("corpus/standalone-verdicts.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let v = standalone_verdict(
            Path::new("/"),
            case["command"].as_str().unwrap(),
            &[
                ("REPO_GUARD_REVERSIBLE_GH", "true"),
                ("REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE", "ask"),
                ("REPO_GUARD_MODE_GIT_READ_TREE", "deny"),
            ],
        );
        assert_eq!(v["schema_version"], 1, "{v}");
        assert_eq!(v["decision"], case["decision"], "{v}");
        assert_eq!(v["parse"], case["parse"], "{v}");
        let reason = v.get("reason").expect("required even when null");
        if v["decision"] == "allow" {
            assert!(reason.is_null(), "{v}");
        } else {
            assert!(reason.is_string(), "{v}");
        }
    }
}

const LINKED: &str = ".repo/config.json";
const COPY: &str = ".claude/skills/repo/config.json";
const PROJECT: &str = ".loom-project/project.json";
const LOOM: &str = ".loom/config.json";

fn write_guards(repo: &Path, file: &str, guards: serde_json::Value) {
    let path = repo.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::json!({"guards": guards}).to_string()).unwrap();
}

fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(cwd)
        .args([
            "-c",
            "user.name=loom-guard test",
            "-c",
            "user.email=test@example.com",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn standalone_config_precedence() {
    use serde_json::json;
    let root = std::env::temp_dir().join(format!("loom-guard-config-{}", std::process::id()));
    let ask = ("REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE", "ask");
    let command = "gh pr close 42";

    // Each location alone, including the project file's limited set of keys.
    for (index, path) in [LINKED, COPY, PROJECT, LOOM].into_iter().enumerate() {
        let repo = root.join(index.to_string());
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_guards(&repo, path, json!({"reversibleGh": true, "gitReadTree": false}));
        let v = standalone_verdict(&repo, command, &[ask]);
        if path == PROJECT {
            assert_eq!(v["matches"], json!([]), "{path}: {v}");
        } else {
            assert_eq!(v["decision"], "ask", "{path}: {v}");
            assert_eq!(v["rule"], "reversible-gh:pr-close", "{path}: {v}");
            let logged = standalone_verdict(&repo, command, &[]);
            assert_eq!(logged["decision"], "allow", "{path}: {logged}");
            assert_eq!(logged["would"], "ask", "{path}: {logged}");
        }
        let read_tree = standalone_verdict(&repo, "git read-tree HEAD", &[]);
        assert_eq!(read_tree["matches"], json!([]), "{path}: {read_tree}");
    }

    let repo = root.join("conflicts");
    let nested = repo.join("src");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    write_guards(
        &repo,
        LOOM,
        json!({
            "reversibleGh": true, "gitReadTree": true,
            "modes": {"reversible-gh:pr-close": "deny", "git-read-tree": "ask"}
        }),
    );
    write_guards(&repo, PROJECT, json!({"gitReadTree": false, "primaryCheckoutMutation": false}));
    write_guards(&repo, COPY, json!({"reversibleGh": true}));
    write_guards(&repo, LINKED, json!({"modes": {"reversible-gh:pr-close": "ask"}}));
    let check = |cmd, env: &[(&str, &str)]| standalone_verdict(&nested, cmd, env);
    assert_eq!(check(command, &[])["decision"], "ask");
    write_guards(&repo, COPY, json!({"reversibleGh": false}));
    assert_eq!(check(command, &[ask])["matches"], json!([]));
    assert_eq!(check("git read-tree HEAD", &[])["matches"], json!([]));
    let step = [("LOOM_SWEEP_ID", "step-builder-1-1")];
    assert_eq!(check("git commit -m x", &step)["matches"], json!([]));

    write_guards(
        &repo,
        LINKED,
        json!({
            "reversibleGh": true, "gitReadTree": true, "primaryCheckoutMutation": true,
            "modes": {"reversible-gh:pr-close": "ask", "catastrophic:rm-root": "log"}
        }),
    );
    assert_eq!(check(command, &[])["decision"], "ask");
    assert_eq!(check("git read-tree HEAD", &[])["decision"], "ask");
    assert_eq!(check("git commit -m x", &step)["rule"], "primary-checkout-mutation:commit");
    let env = [
        ("REPO_GUARD_REVERSIBLE_GH", "false"),
        ("LOOM_GUARD_REVERSIBLE_GH", "true"),
        ask,
    ];
    assert_eq!(check(command, &env)["matches"], json!([]));
    let wipe = ["rm -r", "f /"].concat();
    assert_eq!(check(&wipe, &[])["decision"], "deny");

    // The default hook uses the process cwd when the payload omits it.
    let (status, stdout) = run_input(
        binary().current_dir(&nested).env_clear(),
        &json!({"tool_input": {"command": command}}).to_string(),
    );
    assert_eq!(status, 0);
    let hook: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(hook["hookSpecificOutput"]["permissionDecision"], "ask");

    // A value that is not a recognised setting does not shadow a lower source.
    write_guards(&repo, COPY, json!({}));
    write_guards(&repo, LOOM, json!({"reversibleGh": true, "forceScope": "off"}));
    for junk in [
        json!(null),
        json!(7),
        json!("nonsense"),
        json!([false]),
        json!({}),
    ] {
        write_guards(&repo, LINKED, json!({"reversibleGh": junk, "forceScope": junk}));
        let v = check("gh pr close 42", &[ask]);
        assert_eq!(v["decision"], "ask", "{junk}: {v}");
        let v = check("git push --force origin topic", &[]);
        assert_eq!(v["matches"], json!([]), "{junk}: {v}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn standalone_worktree_config_falls_back_to_primary() {
    use serde_json::json;
    let root = std::env::temp_dir().join(format!("loom-guard-config-wt-{}", std::process::id()));
    let primary = root.join("primary");
    let worktree = root.join("topic");
    fs::create_dir_all(&primary).unwrap();
    git(&primary, &["init", "--quiet"]);
    git(&primary, &["commit", "--quiet", "--allow-empty", "-m", "Initial commit"]);
    git(&primary, &["worktree", "add", "--quiet", "--detach", "../topic"]);

    let check = || {
        standalone_verdict(
            &worktree,
            "gh pr close 42",
            &[("REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE", "ask")],
        )
    };
    write_guards(&primary, LOOM, json!({"reversibleGh": true}));
    assert_eq!(check()["decision"], "ask");
    write_guards(&worktree, LOOM, json!({}));
    assert_eq!(check()["matches"], json!([]));
    write_guards(&primary, LINKED, json!({"reversibleGh": true}));
    assert_eq!(check()["decision"], "ask");
    write_guards(&worktree, LINKED, json!({"reversibleGh": false}));
    assert_eq!(check()["matches"], json!([]));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn standalone_submodule_config_stays_local() {
    use serde_json::json;
    let root =
        std::env::temp_dir().join(format!("loom-guard-config-submodule-{}", std::process::id()));
    let source = root.join("source");
    let superproject = root.join("superproject");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&superproject).unwrap();
    git(&source, &["init", "--quiet"]);
    write_guards(&source, LOOM, json!({"reversibleGh": false}));
    git(&source, &["add", LOOM]);
    git(&source, &["commit", "--quiet", "-m", "Set guard policy"]);
    git(&superproject, &["init", "--quiet"]);
    git(
        &superproject,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "--quiet",
            "../source",
            "module",
        ],
    );

    let cases: serde_json::Value =
        serde_json::from_str(include_str!("corpus/standalone-submodule.json")).unwrap();
    let submodule = superproject.join("module");
    for case in cases.as_array().unwrap() {
        if !case["superproject_guards"].is_null() {
            write_guards(&superproject, LINKED, case["superproject_guards"].clone());
        }
        let v = standalone_verdict(
            &submodule,
            case["command"].as_str().unwrap(),
            &[("REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE", "ask")],
        );
        assert_eq!(v["decision"], case["decision"], "{case}: {v}");
        assert_eq!(v["parse"], "understood", "{case}: {v}");
        assert_eq!(v["matches"], json!([]), "{case}: {v}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// A symlink followed by `..` names the directory the kernel reaches, and that
/// directory's policy applies. A `cwd` that is no directory has no verdict.
#[cfg(unix)]
#[test]
fn standalone_verdict_resolves_the_cwd() {
    use serde_json::json;
    let root = std::env::temp_dir().join(format!("loom-guard-cwd-{}", std::process::id()));
    let repo = root.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    let other = root.join("other");
    fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(repo.join("src"), other.join("link")).unwrap();
    write_guards(&repo, LINKED, json!({"reversibleGh": true}));
    let ask = [("REPO_GUARD_MODE_REVERSIBLE_GH_PR_CLOSE", "ask")];
    for cwd in [repo.clone(), other.join("link/..")] {
        let v = standalone_verdict(&cwd, "gh pr close 42", &ask);
        assert_eq!(v["decision"], "ask", "{cwd:?}: {v}");
    }

    let file = root.join("file");
    fs::write(&file, "").unwrap();
    for cwd in [file, root.join("missing")] {
        let input = json!({"cwd": cwd, "tool_input": {"command": "pwd"}}).to_string();
        let (status, stdout) = run_input(binary().arg("--verdict"), &input);
        assert_ne!(status, 0, "{cwd:?}");
        assert!(stdout.is_empty(), "{cwd:?}: {stdout}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// The documented `gitReadTree` migration: a higher tier's Bash tier string
/// wins over a lower tier's `false`, and the rule mode sets enforcement.
#[test]
fn standalone_read_tree_tier_strings_enable_the_family() {
    use serde_json::json;
    let repo = std::env::temp_dir().join(format!("loom-guard-read-tree-{}", std::process::id()));
    fs::create_dir_all(repo.join(".git")).unwrap();
    write_guards(&repo, LOOM, json!({"gitReadTree": false}));
    for tier in ["ask", "deny"] {
        write_guards(&repo, LINKED, json!({"gitReadTree": tier, "modes": {"git-read-tree": tier}}));
        let v = standalone_verdict(&repo, "git read-tree HEAD", &[]);
        assert_eq!(v["decision"], tier, "{v}");
        assert_eq!(v["rule"], "git-read-tree", "{v}");
    }
    fs::remove_dir_all(repo).unwrap();
}

/// `loom-guard#190`: the Bash running a command starts with the options an
/// inherited `BASHOPTS` names, and so does a child Bash. With extglob on, a
/// compact `!(…)` is a glob, so no rule may be read from its text.
#[test]
fn inherited_bashopts_extglob_leaves_compact_negation_unresolved() {
    let delete = ["gh repo del", "ete o/r --yes"].concat();
    let compact = format!("!({delete})");
    let on = [("BASHOPTS", "checkwinsize:extglob")];
    let off = [("BASHOPTS", "checkwinsize")];
    for command in [
        compact.clone(),
        format!("bash -c '{compact}'"),
        format!("echo \"$({compact})\""),
    ] {
        let v = standalone_verdict(Path::new("/"), &command, &on);
        assert_eq!(v["decision"], "allow", "{command}: {v}");
        assert_eq!(v["parse"], "unresolved", "{command}: {v}");
        assert_eq!(v["matches"], serde_json::json!([]), "{command}: {v}");
        for env in [&off[..], &[]] {
            let v = standalone_verdict(Path::new("/"), &command, env);
            assert_eq!(v["decision"], "deny", "{command} {env:?}: {v}");
            assert_eq!(v["rule"], "catastrophic:gh-repo-delete", "{command}: {v}");
        }
    }
    // Turning the option off, or a child that does not import it, restores
    // the negation reading.
    for command in [
        format!("shopt -u extglob\n{compact}"),
        format!("env -u BASHOPTS bash -c '{compact}'"),
    ] {
        let v = standalone_verdict(Path::new("/"), &command, &on);
        assert_eq!(v["decision"], "deny", "{command}: {v}");
    }
}
