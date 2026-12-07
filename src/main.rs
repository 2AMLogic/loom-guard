//! `loom-guard`: Claude Code `PreToolUse` hook entry point.
//!
//! Reads the hook JSON on stdin, prints nothing for allow or the
//! `hookSpecificOutput` decision JSON for ask/deny, and always exits 0.
//! Malformed input is allowed: the guard never blocks on its own failure.

use std::io::Read;

use loom_guard::{evaluate, Decision, Request};
use serde_json::{json, Value};

fn main() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        return;
    }
    let Ok(hook) = serde_json::from_str::<Value>(&input) else {
        return;
    };
    let Some(command) = hook.pointer("/tool_input/command").and_then(Value::as_str) else {
        return;
    };
    let req = Request {
        command: command.to_owned(),
        cwd: hook.get("cwd").and_then(Value::as_str).map(str::to_owned),
    };
    let verdict = evaluate(&req);
    let decision = match verdict.decision {
        Decision::Allow => return,
        Decision::Ask => "ask",
        Decision::Deny => "deny",
    };
    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": verdict.reason.unwrap_or_default(),
        }
    });
    println!("{out}");
}
