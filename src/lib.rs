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
    // Nesting past the bound would overflow the parser's stack, so each
    // over-deep construct is replaced by a stand-in. The verdict is then
    // marked like a parse error: only the catastrophic tier may enforce.
    let capped = replace_deep(&req.command);
    let src = capped.as_deref().unwrap_or(&req.command);
    let (mut walked, failed) = match parse::parse_program(src) {
        Ok(node) => (walk::walk(&node, cwd, home, &exists), false),
        Err(_) => (fallback_walk(src, cwd, home, &exists), true),
    };
    if capped.is_some() {
        walked.note("nesting-depth");
    }
    let failed = failed || capped.is_some();
    let ctx = rules::Ctx::new(probe, home, cfg, &req.env, cwd);
    let hits = rules::check_all(&req.command, &mut walked, &ctx);

    let mut matches: Vec<Match> = hits
        .iter()
        .filter_map(|h| rules::rule(h.rule))
        .map(|r| Match {
            rule: r.id,
            tier: r.tier,
            mode: r.mode_in(cfg),
            action: r.action,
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
                v.reason = rules::rule(top.rule).map(|r| reason(r, top.mode));
            }
        }
    }
    v.matches = matches;
    v
}

/// Deepest nesting of compound commands judged. Real commands stay far
/// below it; past it, recursion in the parser could overflow the stack.
pub const MAX_NESTING: usize = 200;

/// What [`replace_deep`] puts in place of a construct nested past
/// [`MAX_NESTING`] starting at byte `start`: a brace group where it stood as
/// a command, or the word `true` where it sat inside one. A simple command
/// would not do in command position: it is not what the construct was, and
/// `f() { … }; x` would become the invalid `f() true; x`.
fn stand_in(src: &str, start: usize) -> &'static str {
    let b = src.as_bytes();
    let before = start.checked_sub(1).and_then(|p| b.get(p));
    let at_command = b[start] != b'"'
        && matches!(before, None | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|'));
    if at_command {
        "{ true; }"
    } else {
        "true"
    }
}

/// A cheap scan for nesting deeper than [`MAX_NESTING`]: `{`, `(`, `if`,
/// `while`, `until`, `for`, `case`, `select` open; `}`, `)`, `fi`, `done`,
/// `esac` close. Quotes, escapes and comments are skipped. It errs high
/// (a `case` arm's `)` lowers it, never below zero).
///
/// Returns the program with every construct that gets too deep replaced by
/// its [`stand_in`], or `None` when none does. A replaced construct is the
/// outermost one that goes past the bound: from the `{`, `(` or keyword that
/// opens it (or the quote holding it) to its close, or to the end of the text
/// when it never closes. Everything around it is kept verbatim, so the rest
/// of the program is judged as one piece, with its heredocs and `cd`s intact:
/// judging it segment by segment would read a heredoc body as commands.
///
/// A command *inside* a replaced construct is not judged (loom-guard#5).
/// The scan knows only bracket depth: it cannot cut complete commands out
/// of a construct without reading a heredoc body or a `case` pattern as
/// one, so the construct is allowed whole, and only the catastrophic tier
/// enforces on what remains.
fn replace_deep(src: &str) -> Option<String> {
    let b = src.as_bytes();
    let mut out = String::new();
    // Start of the text still to be copied verbatim.
    let mut kept_from = 0;
    let mut depth: usize = 0;
    // Where the construct open at depth 0 started.
    let mut start_at_zero = 0;
    let mut i = 0;
    let mut word_start = true;
    // Inside a construct being replaced; it runs to its close or the end.
    let mut skipping = false;
    let mut tripped = false;
    // Replaces the construct that starts at `start`, copying the text kept
    // before it.
    let begin = |out: &mut String, from: usize, start: usize| {
        out.push_str(&src[from..start]);
        out.push_str(stand_in(src, start));
    };
    while i < b.len() {
        if skipping {
            if depth == 0 {
                kept_from = i;
                skipping = false;
            }
        } else if depth > MAX_NESTING {
            begin(&mut out, kept_from, start_at_zero);
            skipping = true;
            tripped = true;
        }
        let c = b[i];
        match c {
            b'\\' => {
                i += 2;
                word_start = false;
                continue;
            }
            b'\'' => {
                i += 1;
                while i < b.len() && b[i] != b'\'' {
                    i += 1;
                }
            }
            b'"' => {
                // `"$( { … } )"` nests code inside quotes: count brackets
                // there too (keywords only matter at word starts outside).
                let quote = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    match b[i] {
                        b'\\' => i += 1,
                        b'{' | b'(' => {
                            if depth == 0 {
                                start_at_zero = quote;
                            }
                            depth += 1;
                        }
                        b'}' | b')' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    // Checked here too: the depth can be back under the
                    // bound by the time the quote closes.
                    if !skipping && depth > MAX_NESTING {
                        begin(&mut out, kept_from, start_at_zero);
                        skipping = true;
                        tripped = true;
                    }
                    i += 1;
                }
            }
            b'#' if word_start => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'{' | b'(' => {
                if depth == 0 {
                    start_at_zero = i;
                }
                depth += 1;
            }
            b'}' | b')' => depth = depth.saturating_sub(1),
            _ if word_start && c.is_ascii_alphabetic() => {
                let end = b[i..]
                    .iter()
                    .position(|x| !x.is_ascii_alphanumeric() && *x != b'_')
                    .map_or(b.len(), |n| i + n);
                match &src[i..end] {
                    "if" | "while" | "until" | "for" | "case" | "select" => {
                        if depth == 0 {
                            start_at_zero = i;
                        }
                        depth += 1;
                    }
                    "fi" | "done" | "esac" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                i = end;
                word_start = false;
                continue;
            }
            _ => {}
        }
        word_start = matches!(
            c,
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'!'
        );
        i += 1;
    }
    if tripped && !skipping {
        out.push_str(&src[kept_from..]);
    }
    tripped.then_some(out)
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

    /// A block nested `levels` deep around `body`.
    fn deep(open: &str, close: &str, levels: usize, body: &str) -> String {
        format!("{}{body}{}", open.repeat(levels), close.repeat(levels))
    }

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }

    #[test]
    fn replace_deep_leaves_shallow_programs_alone() {
        for src in [
            "",
            "echo hi",
            "echo '{ ('",
            "# { comment",
            "echo \"((()))\"",
            "case $x in a) echo '(' ;; esac",
        ] {
            assert_eq!(replace_deep(src), None, "{src:?}");
        }
        let at_bound = deep("{ ", "; }", MAX_NESTING, "echo hi");
        assert_eq!(replace_deep(&at_bound), None);
    }

    #[test]
    fn replace_deep_swaps_each_over_deep_construct_for_a_stand_in() {
        let n = MAX_NESTING + 1;
        let brace = deep("{ ", "; }", n, "echo hi");
        let if_block = deep("if true; then ", "; fi", n, "echo hi");
        for (src, want) in [
            (format!("echo a; {brace} && echo b"), "echo a; { true; } && echo b"),
            (format!("{brace}; echo b"), "{ true; }; echo b"),
            (format!("echo a && {brace}"), "echo a && { true; }"),
            // Never closed: the construct runs to the end of the text.
            (format!("echo a; {}", "{ ".repeat(n)), "echo a; { true; }"),
            (format!("{brace}; echo a; {brace}"), "{ true; }; echo a; { true; }"),
            (format!("echo a; {if_block} ; echo b"), "echo a; { true; } ; echo b"),
            // A function body must stay a compound command.
            (format!("f() {brace}; echo b"), "f() { true; }; echo b"),
            // Inside a word: `$(` … `)`, `<(` … `)`, a double-quoted string.
            (format!("echo $({brace}) ; echo b"), "echo $true ; echo b"),
            (format!("cat <({brace}); echo b"), "cat <true; echo b"),
            (format!("echo \"$( {brace} )\"; echo b"), "echo true; echo b"),
            // Inside it: dropped with the construct.
            (deep("{ ", "; }", n, "echo a; echo b"), "{ true; }"),
        ] {
            assert_eq!(replace_deep(&src).as_deref(), Some(want), "{src:?}");
        }
    }
}
