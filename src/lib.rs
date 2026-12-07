//! loom-guard: the destructive-command guard shared by Loom and Repo Skills.
//!
//! The library is pure: [`evaluate`] takes a [`Request`] and returns a
//! [`Verdict`]. It records nothing. The caller (`loom-daemon`, or the
//! standalone binary) decides what to emit. See `CLAUDE.md` for the rules
//! every change follows, and loom#17177 for the plan.
//!
//! Pipeline: [`parse`] (the brush-parser adapter, loom ADR 0028) → [`walk`]
//! (every simple command that would run, with argv, writes and cwd) →
//! [`rules`] (the rule table) → a [`Verdict`].
//!
//! The only I/O evaluation does is [`repo::FsProbe`]'s few `stat`s and small
//! reads to learn which checkout a path is in. Configuration arrives resolved
//! ([`config::Config`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub mod config;
pub mod parse;
pub mod repo;
pub mod rules;
pub mod walk;

pub use config::Config;
pub use repo::{FsProbe, RepoInfo, RepoProbe};
pub use rules::{Mode, Rule, Tier, RULES};

/// What the guard decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

/// How far the parser got with the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    /// Parsed, and every target the rules needed was resolved.
    Understood,
    /// Parsed, but some target could not be resolved (computed path, eval).
    Unresolved,
    /// The parser rejected the command. The verdict is allow, except for
    /// catastrophic-tier rules matched on lines that did parse on their own.
    Failed,
}

/// One evaluation request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Request {
    /// The Bash command text.
    pub command: String,
    /// The working directory the command runs in.
    #[serde(default)]
    pub cwd: Option<String>,
    /// The home directory `~` and `$HOME` expand to.
    #[serde(default)]
    pub home: Option<String>,
    /// The few environment variables evaluation reads ([`REQUEST_ENV`]).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Environment variables [`Request::env`] carries, for callers filling it.
/// `LOOM_SWEEP_ID`, `LOOM_WORKTREE_PATH` and `LOOM_WORKSPACE` mark an agent
/// step: the primary-checkout rules apply only inside one.
pub const REQUEST_ENV: &[&str] = &[
    "TMPDIR",
    "LOOM_WORKTREE_PATH",
    "LOOM_SWEEP_ID",
    "LOOM_WORKSPACE",
    "CARGO_TARGET_DIR",
    "GIT_INDEX_FILE",
];

/// One rule that fired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Match {
    pub rule: &'static str,
    pub tier: Tier,
    /// The mode in force for this evaluation.
    pub mode: Mode,
    /// What the rule does when enforced (recorded as `would` in log mode).
    pub action: Decision,
}

/// The guard's answer, with everything the caller needs to record it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    /// Stable rule id of the rule that decided, or of the strongest log-mode
    /// rule that fired when nothing was enforced.
    pub rule: Option<&'static str>,
    /// What a rule in `log` mode would have done, if it fired and nothing
    /// enforced decided.
    pub would: Option<Decision>,
    pub parse: ParseStatus,
    /// Reason shown to the agent on ask or deny.
    pub reason: Option<String>,
    /// Every rule that fired, strongest first.
    pub matches: Vec<Match>,
    /// Construct classes that could not be resolved (`eval-computed`,
    /// `interpreter-payload`, `rm-target`, …), or the parse failure.
    pub unresolved: Vec<&'static str>,
}

impl Verdict {
    fn allow(parse: ParseStatus) -> Self {
        Verdict {
            decision: Decision::Allow,
            rule: None,
            would: None,
            parse,
            reason: None,
            matches: vec![],
            unresolved: vec![],
        }
    }
}

/// Evaluate one command with the default configuration against the real
/// filesystem.
pub fn evaluate(req: &Request) -> Verdict {
    evaluate_with(req, &Config::default(), &FsProbe)
}

/// Evaluate one command.
pub fn evaluate_with(req: &Request, cfg: &Config, probe: &dyn RepoProbe) -> Verdict {
    if req.command.trim().is_empty() {
        return Verdict::allow(ParseStatus::Understood);
    }
    let cwd = req.cwd.as_deref().filter(|c| c.starts_with('/'));
    let home = req.home.as_deref().filter(|h| h.starts_with('/'));
    let exists = |p: &str| probe.exists(p);
    let (mut walked, failed) = match parse::parse_program(&req.command) {
        Ok(node) => (walk::walk(&node, cwd, home, &exists), false),
        Err(_) => (fallback_walk(&req.command, cwd, home, &exists), true),
    };
    let ctx = rules::Ctx::new(probe, home, cfg, &req.env, cwd);
    let hits = rules::check_all(&req.command, &mut walked, &ctx);

    let mut matches: Vec<Match> = hits
        .iter()
        .map(|h| {
            let r = rules::rule(h.rule);
            Match {
                rule: r.id,
                tier: r.tier,
                mode: r.mode_in(cfg),
                action: r.action,
            }
        })
        // After a parse failure only the catastrophic tier may enforce, and
        // only on lines that parsed alone; everything else is logged.
        .map(|mut m| {
            if failed && m.tier != Tier::Catastrophic {
                m.mode = Mode::Log;
            }
            m
        })
        .collect();
    matches.sort_by_key(|m| std::cmp::Reverse((m.mode, m.action)));

    let parse = if failed {
        walked.unresolved.insert(0, "parse-error");
        ParseStatus::Failed
    } else if walked.unresolved.is_empty() {
        ParseStatus::Understood
    } else {
        ParseStatus::Unresolved
    };
    let mut v = Verdict::allow(parse);
    v.unresolved = walked.unresolved;
    if let Some(top) = matches.first() {
        v.rule = Some(top.rule);
        match top.mode {
            Mode::Log => v.would = Some(top.action),
            Mode::Ask | Mode::Deny => {
                v.decision = if top.mode == Mode::Deny {
                    Decision::Deny
                } else {
                    Decision::Ask
                };
                v.reason = Some(reason(rules::rule(top.rule), top.mode));
            }
        }
    }
    v.matches = matches;
    v
}

/// Longest input, in lines, the fallback tries prefixes of.
const FALLBACK_MAX_LINES: usize = 200;

/// After a top-level parse error, judge the longest prefix of whole lines
/// that parses: bash runs the complete commands before a syntax error, then
/// stops (loom ADR 0028 §2). Lines are not judged one by one, since a line
/// inside a heredoc body is prose, not a command.
fn fallback_walk(
    src: &str,
    cwd: Option<&str>,
    home: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
) -> walk::Walk {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    if lines.len() > FALLBACK_MAX_LINES {
        return walk::Walk::default();
    }
    for k in (1..lines.len()).rev() {
        let prefix: String = lines[..k].concat();
        if let Ok(node) = parse::parse_program(&prefix) {
            return walk::walk(&node, cwd, home, exists);
        }
    }
    walk::Walk::default()
}

fn reason(r: &Rule, mode: Mode) -> String {
    let how = match r.tier {
        Tier::Catastrophic => "This catastrophic-tier rule cannot be switched off by configuration.".to_owned(),
        Tier::Standard => format!(
            "To change it, set guards.modes.\"{}\" (log|ask|deny) in .loom/config.json, or LOOM_GUARD_MODE_{} in the agent's own environment.",
            r.id,
            config::env_suffix(r.id)
        ),
    };
    format!("BLOCKED by loom-guard rule {} ({}): {} {}", r.id, mode.as_str(), r.reason, how)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }
}
