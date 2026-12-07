//! The binary as Claude Code runs it: whatever the input, exit 0.
//!
//! Catastrophic commands are assembled from fragments, never written
//! literally.

use std::io::Write;
use std::process::{Command, Stdio};

fn run_hook(command: &str) -> (i32, String) {
    let input = serde_json::json!({
        "tool_input": {"command": command},
        "cwd": "/",
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_loom-guard"))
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

        // A catastrophic command before the deep block is still denied, and
        // so is one after it.
        let rm = ["rm -r", "f /"].concat();
        for cmd in [
            [rm.as_str(), " ; ", deep.as_str()].concat(),
            [deep.as_str(), " ; ", rm.as_str()].concat(),
        ] {
            let (code, stdout) = run_hook(&cmd);
            assert_eq!(code, 0, "{open}");
            assert!(stdout.contains("\"deny\""), "{open}: {stdout}");
        }
    }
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
