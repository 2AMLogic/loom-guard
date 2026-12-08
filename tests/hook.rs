//! The binary as Claude Code runs it: whatever the input, exit 0.
//!
//! Catastrophic commands are assembled from fragments, never written
//! literally.

use std::io::Write;
use std::process::{Command, Stdio};

fn run_hook(command: &str) -> (i32, String) {
    run_mode(command, &[])
}

fn run_mode(command: &str, args: &[&str]) -> (i32, String) {
    let input = serde_json::json!({
        "tool_input": {"command": command},
        "cwd": "/",
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_loom-guard"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loom-guard");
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

#[test]
fn malformed_input_exits_zero() {
    for input in ["", "not json", "{}", "{\"tool_input\":{}}"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_loom-guard"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{input:?}");
        assert!(out.stdout.is_empty(), "{input:?}");
    }
}
