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
    /// The parser rejected the command, or it nests past [`MAX_NESTING`].
    /// The verdict is allow, except for catastrophic-tier rules matched on
    /// the lines that did parse on their own, or, past the nesting cap, on
    /// the text outside the over-deep blocks (`without_deep_segments`).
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
    let (mut walked, failed) = match without_deep_segments(&req.command) {
        // Nesting past the bound would overflow the parser's stack. Each
        // top-level segment under the bound is still judged; only the text
        // from where a segment gets too deep to that segment's end is dropped
        // (see `without_deep_segments`). As after a parse error, only the
        // catastrophic tier may enforce.
        Some(rest) => {
            // A head that does not parse where it stands (`! ` before the
            // block) is dropped too, before falling back to whole lines.
            let parsed = parse::parse_program(&rest).or_else(|_| {
                let bare = without_deep_segments_with(&req.command, false).unwrap_or_default();
                parse::parse_program(&bare)
            });
            let mut w = match parsed {
                Ok(node) => walk::walk(&node, cwd, home, &exists),
                Err(_) => fallback_walk(&rest, cwd, home, &exists),
            };
            w.note("nesting-depth");
            (w, true)
        }
        None => match parse::parse_program(&req.command) {
            Ok(node) => (walk::walk(&node, cwd, home, &exists), false),
            Err(_) => (fallback_walk(&req.command, cwd, home, &exists), true),
        },
    };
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

/// One top-level segment of a command, as [`scan`] splits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    /// Byte range of the segment, separators excluded.
    start: usize,
    end: usize,
    /// Byte offset where the outermost construct that gets too deep starts,
    /// if this segment nests past [`MAX_NESTING`].
    cut: Option<usize>,
}

/// A cheap scan for nesting deeper than [`MAX_NESTING`], which also splits
/// the command into top-level segments. `{`, `(`, `if`, `while`, `until`,
/// `for`, `case`, `select` open; `}`, `)`, `fi`, `done`, `esac` close.
/// Quotes, escapes and comments are skipped. Depth errs high (a `case` arm's
/// `)` lowers it, never below zero). A segment ends at a newline or a control
/// operator (`;`, `&`, `|`, and the two-character `&&`, `||`, `|&`, `;;`,
/// `;&`) met at depth zero; the `&` of `>&`, `<&` and `&>` and the `|` of
/// `>|` are redirections, not separators.
fn scan(src: &str) -> Vec<Segment> {
    let b = src.as_bytes();
    let mut segments = Vec::new();
    let mut seg = Segment {
        start: 0,
        end: 0,
        cut: None,
    };
    let mut depth: usize = 0;
    let mut start_at_zero = 0;
    let mut i = 0;
    let mut word_start = true;
    let over = |depth: usize, start_at_zero: usize, seg: &mut Segment| {
        if depth > MAX_NESTING && seg.cut.is_none() {
            seg.cut = Some(start_at_zero);
        }
    };
    while i < b.len() {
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
                    over(depth, start_at_zero, &mut seg);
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
            b'\n' | b';' | b'&' | b'|' if depth == 0 => {
                let prev = i.checked_sub(1).map(|p| b[p]);
                let next = b.get(i + 1).copied();
                let redirection = match c {
                    b'&' => matches!(prev, Some(b'>' | b'<')) || next == Some(b'>'),
                    b'|' => prev == Some(b'>'),
                    _ => false,
                };
                if !redirection {
                    seg.end = i;
                    segments.push(seg);
                    let width = match (c, next) {
                        (b'&', Some(b'&'))
                        | (b'|', Some(b'|' | b'&'))
                        | (b';', Some(b';' | b'&')) => 2,
                        _ => 1,
                    };
                    i += width;
                    seg = Segment {
                        start: i,
                        end: i,
                        cut: None,
                    };
                    word_start = true;
                    continue;
                }
            }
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
                over(depth, start_at_zero, &mut seg);
                i = end;
                word_start = false;
                continue;
            }
            _ => {}
        }
        over(depth, start_at_zero, &mut seg);
        word_start = matches!(
            c,
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'!'
        );
        i += 1;
    }
    seg.end = b.len().max(seg.start);
    segments.push(seg);
    segments
}

/// `None` when no top-level segment nests past [`MAX_NESTING`]. Otherwise
/// the command with each over-deep segment cut short where its outermost
/// too-deep construct starts (trailing blanks and `;&|` trimmed; `:` if
/// nothing is left), and every other segment, separator and byte kept as
/// written. So a command before, after or beside the deep block, joined by
/// `;`, `&&`, `||`, `&`, `|` or a newline, is still judged, with the `cd`s
/// and assignments around it. Text inside the deep block, and anything that
/// follows it in the same segment, is not judged: the block is allowed
/// unjudged, as "unknown means log and allow" asks. A block that is never
/// closed runs to the end of the command, so everything after it is inside
/// it.
fn without_deep_segments(src: &str) -> Option<String> {
    without_deep_segments_with(src, true)
}

/// [`without_deep_segments`]; with `keep_head` false, an over-deep segment
/// is replaced by `:` whole.
fn without_deep_segments_with(src: &str, keep_head: bool) -> Option<String> {
    let segments = scan(src);
    if segments.iter().all(|s| s.cut.is_none()) {
        return None;
    }
    let mut out = String::with_capacity(src.len());
    let mut at = 0;
    for s in segments {
        let Some(cut) = s.cut else { continue };
        out.push_str(&src[at..s.start]);
        let head = src[s.start..cut]
            .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'));
        out.push_str(if !keep_head || head.trim().is_empty() {
            ":"
        } else {
            head
        });
        at = s.end;
    }
    out.push_str(&src[at..]);
    Some(out)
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
    fn scan_splits_at_top_level_operators_only() {
        let src = "a 2>&1 >| b &>c; d && e || f | g |& h & i\nj ;; k { l; m; }";
        let parts: Vec<&str> = scan(src).iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(
            parts,
            [
                "a 2>&1 >| b &>c",
                " d ",
                " e ",
                " f ",
                " g ",
                " h ",
                " i",
                "j ",
                " k { l; m; }"
            ]
        );
        assert!(scan(src).iter().all(|s| s.cut.is_none()));
        // Separators inside quotes or a comment do not split.
        let src = "echo 'a;b' \"c && d\" # e; f";
        assert_eq!(scan(src).len(), 1);
    }

    #[test]
    fn only_the_over_deep_segment_is_cut() {
        let deep = format!("x {}y{}", "{ ".repeat(MAX_NESTING + 1), "; }".repeat(MAX_NESTING + 1));
        let src = format!("a; {deep} && b");
        let segs = scan(&src);
        assert_eq!(segs.iter().filter(|s| s.cut.is_some()).count(), 1);
        assert_eq!(without_deep_segments(&src).as_deref(), Some("a; x&& b"));
        assert_eq!(without_deep_segments_with(&src, false).as_deref(), Some("a;:&& b"));
        assert_eq!(without_deep_segments("a; b"), None);
    }

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }
}
