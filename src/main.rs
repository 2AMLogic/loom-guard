//! `loom-guard`: Claude Code `PreToolUse` hook entry point.
//!
//! Reads the hook JSON on stdin, prints nothing for allow or the
//! `hookSpecificOutput` decision JSON for ask/deny, and always exits 0.
//! Malformed input is allowed: the guard never blocks on its own failure.
//!
//! `loom-guard --verdict` prints the full verdict JSON instead (for the
//! corpus runner and debugging); it still exits 0.
//!
//! Configuration: the process environment, then `.loom/config.json` in the
//! checkout the cwd is in (falling back to its primary checkout).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use loom_guard::config::{load_config_json, Config};
use loom_guard::{evaluate_with, Decision, FsProbe, RepoProbe, Request, REQUEST_ENV};
use serde_json::{json, Value};

/// Stack for the evaluation thread. The nesting bound keeps recursion far
/// below this; the headroom covers what the bound's scan undercounts.
const STACK_BYTES: usize = 256 << 20;

fn main() {
    // The hook must exit 0 whatever happens: a panic in evaluation is an
    // allow, printed as nothing.
    std::panic::set_hook(Box::new(|_| {}));
    let _ = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(run)
        .map(|t| t.join());
}

fn run() {
    let verdict_mode = std::env::args().nth(1).is_some_and(|a| a == "--verdict");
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
    let cwd = hook
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        });
    let mut env = BTreeMap::new();
    for k in REQUEST_ENV {
        if let Ok(v) = std::env::var(k) {
            env.insert((*k).to_owned(), v);
        }
    }
    let req = Request {
        command: command.to_owned(),
        cwd: cwd.clone(),
        home: std::env::var("HOME").ok(),
        env,
    };
    let probe = FsProbe;
    let json = cwd.as_deref().and_then(|c| {
        let info = probe.repo_of(&loom_guard::repo::normalize(c))?;
        load_config_json(Path::new(&info.toplevel))
            .or_else(|| load_config_json(Path::new(&info.primary)))
    });
    let cfg = Config::resolve(|k| std::env::var(k).ok(), json.as_ref());
    let verdict = evaluate_with(&req, &cfg, &probe);
    if verdict_mode {
        if let Ok(s) = serde_json::to_string(&verdict) {
            println!("{s}");
        }
        return;
    }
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
