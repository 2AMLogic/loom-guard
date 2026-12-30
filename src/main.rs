//! `loom-guard`: Claude Code `PreToolUse` hook entry point.
//!
//! Reads the hook JSON on stdin, prints nothing for allow or the
//! `hookSpecificOutput` decision JSON for ask/deny, and always exits 0.
//! Malformed input is allowed: the guard never blocks on its own failure.
//!
//! `loom-guard --verdict` prints one versioned verdict after evaluation.
//! It exits unsuccessfully when it cannot return a verdict.
//!
//! Configuration: process environment and per-key checkout settings (see README).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use loom_guard::config::Config;
use loom_guard::{evaluate_with, Decision, FsProbe, RepoProbe, Request, Verdict, REQUEST_ENV};
use serde::Serialize;
use serde_json::{json, Value};

/// Stack for the evaluation thread. The nesting bound keeps recursion far
/// below this; the headroom covers what the bound's scan undercounts.
const STACK_BYTES: usize = 256 << 20;

/// The wrapper protocol is versioned independently of the library's Verdict.
#[derive(Serialize)]
struct CompletedVerdict {
    schema_version: u8,
    #[serde(flatten)]
    verdict: Verdict,
}

fn main() -> ExitCode {
    let verdict_mode = std::env::args_os().nth(1).is_some_and(|a| a == "--verdict");
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || run(verdict_mode))
        .map(|t| t.join());
    if verdict_mode && !matches!(result, Ok(Ok(Some(())))) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run(verdict_mode: bool) -> Option<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).ok()?;
    let hook: Value = serde_json::from_str(&input).ok()?;
    let command = hook.pointer("/tool_input/command")?.as_str()?;
    let cwd = match hook.get("cwd") {
        Some(Value::String(s)) if !verdict_mode || Path::new(s).is_absolute() => Some(s.clone()),
        Some(_) if verdict_mode => return None,
        _ => std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
    };
    // A completed verdict vouches for the policy of the directory the command
    // runs in, so select it by the path the kernel resolves, not the spelling.
    let cwd = if verdict_mode {
        Some(physical_dir(&cwd?)?)
    } else {
        cwd
    };
    let mut env = BTreeMap::new();
    for k in REQUEST_ENV {
        if let Ok(v) = std::env::var(k) {
            env.insert((*k).to_owned(), v);
        }
    }
    let req = Request {
        command: command.to_owned(),
        cwd,
        home: std::env::var("HOME").ok(),
        env,
    };
    let probe = FsProbe;
    let env_var = |k: &str| std::env::var(k).ok();
    let cfg = match req
        .cwd
        .as_deref()
        .and_then(|c| probe.repo_of(&loom_guard::repo::normalize(c)))
    {
        Some(repo) => {
            Config::for_checkout(env_var, Path::new(&repo.toplevel), Path::new(&repo.primary))
        }
        None => Config::resolve(env_var, None),
    };
    let verdict = evaluate_with(&req, &cfg, &probe);
    if verdict_mode {
        let out = CompletedVerdict {
            schema_version: 1,
            verdict,
        };
        println!("{}", serde_json::to_string(&out).ok()?);
        return Some(());
    }
    let decision = match verdict.decision {
        Decision::Allow => return Some(()),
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
    Some(())
}

/// `path` with symlinks and `..` resolved as the kernel resolves them, if it
/// names a directory this process can enter.
fn physical_dir(path: &str) -> Option<String> {
    let real = std::fs::canonicalize(path)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
    FsProbe.enterable(&real).then_some(real)
}
