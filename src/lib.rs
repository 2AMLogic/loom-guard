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
//! reads to learn which checkout a path is in and whether a directory can be
//! entered. Configuration arrives resolved ([`config::Config`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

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
    /// The parser rejected the command, or it nests past [`MAX_NESTING`] or
    /// holds more than [`MAX_OPENERS`] openers.
    /// The verdict is allow, except for catastrophic-tier rules matched on
    /// the lines that did parse on their own, on the whole command when a
    /// here-document is left open (bash runs it, warning), or, past the
    /// nesting cap, on the text outside the over-deep blocks
    /// (`without_deep_segments`).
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
/// `LOOM_DEFAULT_BRANCH` names a branch `force-op:protected` protects.
/// `SHELL` is the executable `su -p` starts.
/// `BASHOPTS` holds the options the Bash running the command starts with.
pub const REQUEST_ENV: &[&str] = &[
    "TMPDIR",
    "LOOM_WORKTREE_PATH",
    "LOOM_SWEEP_ID",
    "LOOM_WORKSPACE",
    "CARGO_TARGET_DIR",
    "GIT_INDEX_FILE",
    "LOOM_DEFAULT_BRANCH",
    "SHELL",
    "BASHOPTS",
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
    let inherited = walk::Inherited {
        shell: req.env.get("SHELL").map(String::as_str),
        bashopts: req.env.get("BASHOPTS").map(String::as_str),
    };
    let exists = |p: &str| probe.exists(p);
    let enterable = |p: &str| probe.enterable(p);
    let physical = |p: &str| probe.physical(p);
    let (mut walked, failed) = match normalize_heredoc_delimiters_all(&req.command) {
        NormalizedHeredocs::Single(norm) => {
            walk_normalized(&norm, cwd, home, inherited, &exists, &enterable, &physical)
        }
        NormalizedHeredocs::Ambiguous(candidates) => {
            let mut merged = walk::Walk::default();
            let mut all_failed = true;
            for cand in &candidates {
                let (w, f) =
                    walk_normalized(cand, cwd, home, inherited, &exists, &enterable, &physical);
                all_failed &= f;
                merged.extend(w);
            }
            merged.note("heredoc-locale-delim");
            (merged, all_failed)
        }
    };
    let ctx = rules::Ctx::new(probe, home, cfg, &req.env, cwd);
    let hits = rules::check_all(&req.command, &mut walked, &ctx);
    let ambiguous_heredoc = walked.unresolved.contains(&"heredoc-locale-delim");

    let mut matches: Vec<Match> = hits
        .iter()
        .filter_map(|h| rules::rule(h.rule))
        .map(|r| Match {
            rule: r.id,
            tier: r.tier,
            mode: r.mode_in(cfg),
            action: r.action,
        })
        .map(|mut m| {
            if (failed || ambiguous_heredoc) && m.tier != Tier::Catastrophic {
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

/// Most openers ([`openers`]: brackets and compound-command keywords, counted
/// blind to quotes, comments and heredocs) in the text handed to the parser.
/// Nothing nests deeper than it has openers, so this bounds the parser's
/// recursion even where [`scan`] reads the quoting differently from the
/// parser (a heredoc body holding an apostrophe, say).
pub const MAX_OPENERS: usize = 20_000;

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

/// What [`scan`] is inside, innermost last; empty while it reads unquoted code.
#[derive(Debug, Clone, Copy)]
enum Frame {
    /// `"…"`, opened at its quote: a bare bracket there is text, and only
    /// `$(`, `` ` ``, `${` and `$((` are syntax.
    Double(usize),
    /// `'…'`: nothing in it is syntax.
    Single,
    /// `$'…'`: ANSI-C quoting; `\` escapes the next byte, `'` closes it.
    AnsiC,
    /// `${…}`: its `}` closes it, and `<<` inside it is not a heredoc.
    /// `quoted` is true when opened inside `"…"` (where `'` is literal).
    Param { start: usize, quoted: bool },
    /// Arithmetic expansion or command. Both read `<<` as a shift. Only the
    /// command parser recurses through the expression's grouping parentheses.
    Arith {
        start: usize,
        parens: usize,
        command: bool,
    },
    /// `$(…)` or `` `…` ``: code, ended by the `)` or `` ` `` that takes depth
    /// below `level`.
    Sub { level: usize, backtick: bool },
}

impl Frame {
    /// The byte its construct opens at; 0 for a frame that is never the
    /// outermost.
    fn start(self) -> usize {
        match self {
            Frame::Double(at) | Frame::Param { start: at, .. } | Frame::Arith { start: at, .. } => {
                at
            }
            _ => 0,
        }
    }
}

/// The locale a non-ASCII `\u`/`\U` escape in `$'…'` is decoded under. In a
/// UTF-8 locale bash emits the scalar's UTF-8 bytes; in `C`/`POSIX` it leaves
/// the escape as literal, uppercased `\uXXXX`/`\UXXXXXXXX` text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnicodeLocale {
    Utf8,
    Posix,
}

/// Which spelling of a locale-dependent here-document delimiter a scan closes
/// documents on.
///
/// - `Utf8`: every document ends on the UTF-8 spelling, as in a UTF-8 locale.
/// - `Posix`: every document ends on the `C`/`POSIX` spelling.
/// - `Either`: models a script that changes `LC_ALL` between documents. Each
///   batch of documents opened on one line is read under one locale, so the
///   first locale-dependent document in a batch fixes the spelling for the
///   rest of that batch; batches on later lines choose independently. Without
///   the per-batch rule it would close one batch on a mix no locale produces
///   and judge prose as commands (never deny on a guess).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnicodeDelimMode {
    Utf8,
    Posix,
    Either,
}

/// A here-document opened on the current line, awaiting its body: its
/// delimiter under each locale and the rewrites that make `brush-parser` see
/// that delimiter.
struct PendingHereDoc {
    utf8_delim: Vec<u8>,
    posix_delim: Option<Vec<u8>>,
    strip: bool,
    in_backtick: bool,
    utf8_rewrites: Vec<(usize, usize, Vec<u8>)>,
    posix_rewrites: Vec<(usize, usize, Vec<u8>)>,
}

struct ScanResult {
    segments: Vec<Segment>,
    left_open: Vec<Vec<u8>>,
    rewrites: Vec<(usize, usize, Vec<u8>)>,
    unterminated_heredoc: bool,
    ambiguous_unicode_delim: bool,
}

/// Whether [`scan`] is reading code: unquoted, or inside a substitution.
fn in_code(stack: &[Frame]) -> bool {
    matches!(stack.last(), None | Some(Frame::Sub { .. }))
}

/// Skips any consecutive `\<NL>` line continuations starting at `at`.
fn skip_line_continuations(b: &[u8], mut at: usize) -> usize {
    while b.get(at) == Some(&b'\\') && b.get(at + 1) == Some(&b'\n') {
        at += 2;
    }
    at
}

/// For a possible arithmetic command, the close of the inner `(` must be
/// immediately followed by another `)`. Otherwise both openers are subshells.
/// Remember the answer for nested parentheses as we pass them, including
/// unmatched ones, so a run of ambiguous openers needs only one lookahead.
fn arithmetic_pair(b: &[u8], inner: usize, pairs: &mut HashMap<usize, bool>) -> bool {
    if let Some(&paired) = pairs.get(&inner) {
        return paired;
    }
    // Each entry holds the opener and its closing byte. An ANSI-C string
    // uses its '$' as the opener, to distinguish its escapes from plain ''.
    let mut stack = vec![(inner, b')')];
    let mut at = inner + 1;
    while let (Some(&c), Some(&(open, close))) = (b.get(at), stack.last()) {
        if c == close {
            stack.pop();
            if close == b')' {
                let paired = b.get(at + 1) == Some(&b')');
                if open == inner {
                    return paired;
                }
                pairs.insert(open, paired);
            }
        } else if c == b'\\' && (close != b'\'' || b[open] == b'$') {
            at += 1;
        } else if close != b'\'' {
            let quoted = matches!(close, b'"' | b'`');
            match c {
                b'$' => match b.get(at + 1) {
                    Some(b'{') => {
                        stack.push((at + 1, b'}'));
                        at += 1;
                    }
                    Some(b'(') => {
                        stack.push((at + 1, b')'));
                        at += 1;
                    }
                    Some(b'\'') if !quoted => {
                        stack.push((at, b'\''));
                        at += 1;
                    }
                    _ => {}
                },
                b'(' if close == b')' => stack.push((at, b')')),
                b'\'' | b'"' if !quoted => stack.push((at, c)),
                b'`' => stack.push((at, c)),
                _ => {}
            }
        }
        at += 1;
    }
    for (open, close) in stack {
        if close == b')' {
            pairs.insert(open, false);
        }
    }
    false
}

/// Opens one nesting level inside a quote or arithmetic. The level belongs to
/// the construct it sits in, so that is where the cut of an over-deep segment
/// starts and the head kept parses on its own.
fn open(depth: &mut usize, start_at_zero: &mut usize, stack: &mut Vec<Frame>, frame: Frame) {
    if *depth == 0 {
        *start_at_zero = stack.first().map_or(0, |f| f.start());
    }
    *depth += 1;
    stack.push(frame);
}

/// A cheap scan for nesting deeper than [`MAX_NESTING`], which also splits
/// the command into top-level segments. `{`, `(`, `if`, `while`, `until`,
/// `for`, `case`, `select` open; `}`, `)`, `fi`, `done`, `esac` close.
/// Quotes, escapes, comments and heredoc bodies (from the newline after a
/// `<<WORD` or `<<-WORD` to the line holding only `WORD`) are skipped. The
/// depth is counted as the shell reads it: a bracket inside `'…'` or `"…"` is
/// text, and nothing in `$((…))` nests (its `<<` is a shift); only code put
/// inside a quote (`"$( { … } )"`, `` "`{ … }`" ``) and `${…}` open there.
/// In a `((…))` command or `for ((…))` header, shifts have the same meaning
/// but grouping parentheses count toward the command parser's depth limit.
/// Depth errs high (a `case` arm's `)` lowers it, never below zero). A segment
/// ends at a newline or a control operator (`;`, `&`, `|`, and the
/// two-character `&&`, `||`, `|&`, `;;`, `;&`) met at depth zero outside
/// every quote; the `&` of `>&`, `<&` and `&>` and the `|` of `>|` are
/// redirections, not separators.
fn scan(src: &str) -> Vec<Segment> {
    scan_heredocs(src, UnicodeDelimMode::Utf8).segments
}

/// [`scan`], and the delimiters of the here-documents left open at the end
/// of `src` (no line holds the delimiter), in the order bash reads their
/// bodies.
#[cfg(test)]
fn scan_open_heredocs(src: &str) -> (Vec<Segment>, Vec<Vec<u8>>) {
    let r = scan_heredocs(src, UnicodeDelimMode::Utf8);
    (r.segments, r.left_open)
}

fn scan_heredocs(src: &str, mode: UnicodeDelimMode) -> ScanResult {
    let b = src.as_bytes();
    let mut segments = Vec::new();
    let mut left_open: Vec<Vec<u8>> = Vec::new();
    let mut rewrites: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut unterminated_heredoc = false;
    let mut ambiguous_unicode_delim = false;
    let mut seg = Segment {
        start: 0,
        end: 0,
        cut: None,
    };
    let mut depth: usize = 0;
    let mut start_at_zero = 0;
    let mut i = 0;
    let mut word_start = true;
    let mut pending: Vec<PendingHereDoc> = Vec::new();
    let mut arithmetic_pairs = HashMap::new();
    // The quotes and expansions being read, innermost last.
    let mut stack: Vec<Frame> = Vec::new();
    let over = |depth: usize, start_at_zero: usize, seg: &mut Segment| {
        if depth > MAX_NESTING && seg.cut.is_none() {
            seg.cut = Some(start_at_zero);
        }
    };
    let close = |seg: Segment, end: usize, segments: &mut Vec<Segment>| {
        segments.push(Segment { end, ..seg });
    };
    while i < b.len() {
        if b[i] == b'\n' && !pending.is_empty() && in_code(&stack) {
            // The bodies belong to this segment; the newline that ends the
            // last delimiter line is the separator.
            let (end, closed, choices) = skip_heredoc_bodies(b, i, &pending, mode);
            for (idx, p) in pending.iter().enumerate() {
                if !p.in_backtick {
                    let chosen = choices.get(idx).copied().unwrap_or(match mode {
                        UnicodeDelimMode::Posix => UnicodeLocale::Posix,
                        UnicodeDelimMode::Utf8 | UnicodeDelimMode::Either => UnicodeLocale::Utf8,
                    });
                    if chosen == UnicodeLocale::Posix && p.posix_delim.is_some() {
                        rewrites.extend(p.posix_rewrites.iter().cloned());
                    } else {
                        rewrites.extend(p.utf8_rewrites.iter().cloned());
                    }
                }
            }
            if end >= b.len() {
                // A body that never ends runs to the end of the input, and
                // so hides every delimiter opened after it.
                for (idx, p) in pending.iter().enumerate().skip(closed) {
                    let delim = if choices.get(idx) == Some(&UnicodeLocale::Posix) {
                        p.posix_delim.as_ref().unwrap_or(&p.utf8_delim)
                    } else {
                        &p.utf8_delim
                    };
                    left_open.push(delim.clone());
                }
            }
            i = end;
            pending.clear();
            if i >= b.len() {
                break;
            }
        }
        let c = b[i];
        let next = b.get(i + 1).copied();
        // `$((` is arithmetic wherever `$` is syntax, and nests nothing.
        if c == b'$'
            && next == Some(b'(')
            && b.get(i + 2) == Some(&b'(')
            && !matches!(stack.last(), Some(Frame::Single | Frame::AnsiC))
        {
            stack.push(Frame::Arith {
                start: i,
                parens: 0,
                command: false,
            });
            i += 3;
            word_start = false;
            continue;
        }
        let mut popped = false;
        match stack.last_mut() {
            Some(Frame::Single) => {
                if c == b'\'' {
                    stack.pop();
                    popped = true;
                }
            }
            Some(Frame::AnsiC) => {
                if c == b'\\' {
                    i += 2;
                    word_start = false;
                    continue;
                }
                if c == b'\'' {
                    stack.pop();
                    popped = true;
                }
            }
            Some(Frame::Arith {
                parens, command, ..
            }) if c == b'(' => {
                *parens += 1;
                if *command {
                    depth += 1;
                }
            }
            Some(Frame::Arith {
                parens, command, ..
            }) if c == b')' => {
                if *parens > 0 {
                    *parens -= 1;
                    if *command {
                        depth = depth.saturating_sub(1);
                    }
                } else {
                    // A lone ')' also ends an incomplete expansion.
                    if *command {
                        depth = depth.saturating_sub(2);
                    }
                    stack.pop();
                    popped = true;
                    if next == Some(b')') {
                        i += 1;
                    }
                }
            }
            Some(Frame::Double(_)) | Some(Frame::Param { .. }) | Some(Frame::Arith { .. }) => {
                let arith = matches!(stack.last(), Some(Frame::Arith { .. }));
                let param = matches!(stack.last(), Some(Frame::Param { .. }));
                let unquoted_param =
                    matches!(stack.last(), Some(Frame::Param { quoted: false, .. }));
                match c {
                    b'\\' => i += 1,
                    b'}' if param => {
                        depth = depth.saturating_sub(1);
                        stack.pop();
                        popped = true;
                    }
                    b'"' if arith || param => stack.push(Frame::Double(i)),
                    b'\'' if arith || unquoted_param => stack.push(Frame::Single),
                    b'"' => {
                        stack.pop();
                        popped = true;
                    }
                    b'$' if next == Some(b'(') => {
                        let level = depth + 1;
                        open(
                            &mut depth,
                            &mut start_at_zero,
                            &mut stack,
                            Frame::Sub {
                                level,
                                backtick: false,
                            },
                        );
                        i += 2;
                        over(depth, start_at_zero, &mut seg);
                        word_start = true;
                        continue;
                    }
                    b'`' => {
                        let level = depth + 1;
                        open(
                            &mut depth,
                            &mut start_at_zero,
                            &mut stack,
                            Frame::Sub {
                                level,
                                backtick: true,
                            },
                        );
                    }
                    b'$' if next == Some(b'{') => {
                        open(
                            &mut depth,
                            &mut start_at_zero,
                            &mut stack,
                            Frame::Param {
                                start: i,
                                quoted: !arith && !unquoted_param,
                            },
                        );
                    }
                    b'$' if arith || unquoted_param => {
                        let p = skip_line_continuations(b, i + 1);
                        match b.get(p) {
                            Some(b'$') => {
                                i = p + 1;
                                word_start = false;
                                continue;
                            }
                            Some(b'\'') => {
                                stack.push(Frame::AnsiC);
                                i = p + 1;
                                word_start = false;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            None | Some(Frame::Sub { .. }) => match c {
                b'<' => {
                    let p = skip_line_continuations(b, i + 1);
                    if b.get(p) == Some(&b'<') {
                        // `<<<` is a here-string: no body follows.
                        let q = skip_line_continuations(b, p + 1);
                        if b.get(q) == Some(&b'<') {
                            i = q + 1;
                            word_start = false;
                            continue;
                        }
                        let in_backtick = stack
                            .iter()
                            .any(|f| matches!(f, Frame::Sub { backtick: true, .. }));
                        let parsed = heredoc_word_full(b, p + 1);
                        if parsed.unterminated {
                            unterminated_heredoc = true;
                        }
                        if parsed.posix_delim.is_some() && !in_backtick {
                            ambiguous_unicode_delim = true;
                        }
                        if let Some(utf8_delim) = parsed.delim {
                            pending.push(PendingHereDoc {
                                utf8_delim,
                                posix_delim: parsed.posix_delim,
                                strip: parsed.strip,
                                in_backtick,
                                utf8_rewrites: parsed.rewrites,
                                posix_rewrites: parsed.posix_rewrites,
                            });
                        }
                        i = parsed.end;
                        word_start = false;
                        continue;
                    }
                }
                b'\\' => {
                    i += 2;
                    word_start &= next == Some(b'\n');
                    continue;
                }
                b'$' => {
                    let p = skip_line_continuations(b, i + 1);
                    match b.get(p) {
                        Some(b'$') => {
                            i = p + 1;
                            word_start = false;
                            continue;
                        }
                        Some(b'\'') => {
                            stack.push(Frame::AnsiC);
                            i = p + 1;
                            word_start = false;
                            continue;
                        }
                        Some(b'{') => {
                            if depth == 0 {
                                start_at_zero = i;
                            }
                            depth += 1;
                            stack.push(Frame::Param {
                                start: i,
                                quoted: false,
                            });
                            over(depth, start_at_zero, &mut seg);
                            i = p + 1;
                            word_start = false;
                            continue;
                        }
                        _ => {}
                    }
                }
                b'\'' => stack.push(Frame::Single),
                b'"' => stack.push(Frame::Double(i)),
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
                    if c == b'(' && word_start {
                        let inner = skip_line_continuations(b, i + 1);
                        if b.get(inner) == Some(&b'(')
                            && arithmetic_pair(b, inner, &mut arithmetic_pairs)
                        {
                            stack.push(Frame::Arith {
                                start: i,
                                parens: 0,
                                command: true,
                            });
                            depth += 1;
                            over(depth, start_at_zero, &mut seg);
                            i = inner + 1;
                            word_start = false;
                            continue;
                        }
                    }
                }
                b'`' if matches!(stack.last(), Some(Frame::Sub { backtick: true, .. })) => {
                    depth = depth.saturating_sub(1)
                }
                b'`' => {
                    if depth == 0 {
                        start_at_zero = i;
                    }
                    let level = depth + 1;
                    depth += 1;
                    stack.push(Frame::Sub {
                        level,
                        backtick: true,
                    });
                }
                b'}' | b')' => depth = depth.saturating_sub(1),
                b'\n' | b';' | b'&' | b'|' if depth == 0 && stack.is_empty() => {
                    let prev = i.checked_sub(1).map(|p| b[p]);
                    let redirection = match c {
                        b'&' => matches!(prev, Some(b'>' | b'<')) || next == Some(b'>'),
                        b'|' => prev == Some(b'>'),
                        _ => false,
                    };
                    if !redirection {
                        close(seg, i, &mut segments);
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
                    // A reserved word can touch the opener (e.g. `for((…))`).
                    word_start = b.get(skip_line_continuations(b, end)) == Some(&b'(')
                        && matches!(
                            &src[i..end],
                            "if" | "elif"
                                | "then"
                                | "else"
                                | "while"
                                | "until"
                                | "do"
                                | "for"
                                | "time"
                                | "coproc"
                        );
                    i = end;
                    continue;
                }
                _ => {}
            },
        }
        // The `)` or `` ` `` that takes depth below a substitution opened
        // inside a quote ends it.
        if let Some(Frame::Sub { level, backtick }) = stack.last().copied() {
            let closer = if backtick { b'`' } else { b')' };
            if c == closer && depth < level {
                stack.pop();
                popped = true;
            }
        }
        over(depth, start_at_zero, &mut seg);
        word_start = !popped
            && matches!(
                c,
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'!' | b'`'
            );
        i += 1;
    }
    close(seg, b.len().max(seg.start), &mut segments);
    for p in pending {
        if !p.in_backtick {
            if mode == UnicodeDelimMode::Posix && p.posix_delim.is_some() {
                rewrites.extend(p.posix_rewrites);
            } else {
                rewrites.extend(p.utf8_rewrites);
            }
        }
        let delim = match mode {
            UnicodeDelimMode::Posix => p.posix_delim.unwrap_or(p.utf8_delim),
            UnicodeDelimMode::Utf8 | UnicodeDelimMode::Either => p.utf8_delim,
        };
        left_open.push(delim);
    }
    ScanResult {
        segments,
        left_open,
        rewrites,
        unterminated_heredoc,
        ambiguous_unicode_delim,
    }
}

struct HereDocWord {
    delim: Option<Vec<u8>>,
    posix_delim: Option<Vec<u8>>,
    strip: bool,
    end: usize,
    rewrites: Vec<(usize, usize, Vec<u8>)>,
    posix_rewrites: Vec<(usize, usize, Vec<u8>)>,
    unterminated: bool,
}

/// Decodes the escapes inside bash's `$'…'` ANSI-C string into `out`.
/// A NUL byte produced by an escape terminates this `$'…'` piece, as in bash.
/// Returns true when a non-ASCII `\u`/`\U` makes the result depend on
/// `locale`.
fn decode_ansi_c(raw: &[u8], out: &mut Vec<u8>, locale: UnicodeLocale) -> bool {
    let mut ambiguous = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let Some(&esc) = raw.get(i + 1) else {
            out.push(b'\\');
            break;
        };
        i += 2;
        match esc {
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'e' | b'E' => out.push(0x1b),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'\\' => out.push(b'\\'),
            b'\'' => out.push(b'\''),
            b'"' => out.push(b'"'),
            b'?' => out.push(b'?'),
            b'0'..=b'7' => {
                let mut v = u32::from(esc - b'0');
                for _ in 0..2 {
                    match raw.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                let byte = (v & 0xff) as u8;
                if byte == 0 {
                    break;
                }
                out.push(byte);
            }
            b'x' => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 {
                    if let Some(d) = raw.get(i).and_then(|&b| hex_digit(b)) {
                        v = v * 16 + d;
                        i += 1;
                        n += 1;
                    } else {
                        break;
                    }
                }
                if n == 0 {
                    out.extend_from_slice(b"\\x");
                } else {
                    let byte = (v & 0xff) as u8;
                    if byte == 0 {
                        break;
                    }
                    out.push(byte);
                }
            }
            b'u' | b'U' => {
                let max = if esc == b'u' { 4 } else { 8 };
                let mut v = 0u32;
                let mut n = 0;
                while n < max {
                    if let Some(d) = raw.get(i).and_then(|&b| hex_digit(b)) {
                        v = v * 16 + d;
                        i += 1;
                        n += 1;
                    } else {
                        break;
                    }
                }
                if n == 0 {
                    out.push(b'\\');
                    out.push(esc);
                } else if v == 0 {
                    break;
                } else if v <= 0x7f {
                    out.push(v as u8);
                } else if v > 0x7fff_ffff {
                } else {
                    ambiguous = true;
                    match locale {
                        UnicodeLocale::Utf8 => {
                            if let Some(ch) = char::from_u32(v) {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            } else {
                                out.push(0xff);
                            }
                        }
                        UnicodeLocale::Posix => {
                            let s = if v <= 0xffff {
                                format!("\\u{v:04X}")
                            } else {
                                format!("\\U{v:08X}")
                            };
                            out.extend_from_slice(s.as_bytes());
                        }
                    }
                }
            }
            b'c' => {
                let Some(&ch) = raw.get(i) else {
                    out.extend_from_slice(b"\\c");
                    break;
                };
                i += 1;
                if ch == b'\\' && raw.get(i) == Some(&b'\\') {
                    i += 1;
                }
                let byte = if ch == b'?' { 0x7f } else { ch & 0x1f };
                if byte == 0 {
                    break;
                }
                out.push(byte);
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
    }
    ambiguous
}

fn hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

/// Quotes a single-line UTF-8 string into a shell word whose quote-removed
/// value in `brush-parser` is `s`, always carrying a quoting character so the
/// here-document body is not expanded.
fn quote_for_heredoc(s: &str) -> String {
    if s.is_empty() {
        return "''".to_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    let mut first = true;
    for part in s.split('\'') {
        if !first {
            out.push_str("\\'");
        }
        first = false;
        if !part.is_empty() {
            out.push('\'');
            out.push_str(part);
            out.push('\'');
        }
    }
    out
}

/// The candidate rewrites of a command whose here-document delimiters hold
/// `$'…'`/`$"…"` pieces: one when unambiguous, several when locale-dependent.
pub(crate) enum NormalizedHeredocs<'a> {
    Single(Cow<'a, str>),
    Ambiguous(Vec<String>),
}

/// `src` with each `(start, end, replacement)` byte range replaced.
fn apply_rewrites(src: &str, rewrites: &[(usize, usize, Vec<u8>)]) -> String {
    let mut out = String::with_capacity(src.len());
    let mut at = 0;
    let mut nomatch_id = 0usize;
    for (start, end, bytes) in rewrites {
        out.push_str(&src[at..*start]);
        match std::str::from_utf8(bytes) {
            Ok(s) if !s.contains('\n') => out.push_str(&quote_for_heredoc(s)),
            _ => {
                let marker = loop {
                    let cand = format!("__loom_heredoc_nomatch_{nomatch_id}__");
                    nomatch_id += 1;
                    if !src.contains(&cand) {
                        break cand;
                    }
                };
                out.push('\'');
                out.push_str(&marker);
                out.push('\'');
            }
        }
        at = *end;
    }
    out.push_str(&src[at..]);
    out
}

/// Every distinct rewrite of `src` that bash could read, one per locale mode
/// ([`UnicodeDelimMode`]), for a command with locale-dependent delimiters.
pub(crate) fn normalize_heredoc_delimiters_all(src: &str) -> NormalizedHeredocs<'_> {
    if !src.contains('<') || !src.contains('$') {
        return NormalizedHeredocs::Single(Cow::Borrowed(src));
    }
    let utf8_scan = scan_heredocs(src, UnicodeDelimMode::Utf8);
    if !utf8_scan.ambiguous_unicode_delim {
        if utf8_scan.rewrites.is_empty() {
            return NormalizedHeredocs::Single(Cow::Borrowed(src));
        }
        return NormalizedHeredocs::Single(Cow::Owned(apply_rewrites(src, &utf8_scan.rewrites)));
    }
    let utf8 = apply_rewrites(src, &utf8_scan.rewrites);
    let posix_scan = scan_heredocs(src, UnicodeDelimMode::Posix);
    let posix = apply_rewrites(src, &posix_scan.rewrites);
    if posix == utf8 {
        return NormalizedHeredocs::Single(Cow::Owned(utf8));
    }
    let mut candidates = vec![utf8, posix];
    // A mix of spellings across documents is a real bash reading only if the
    // locale can change between them, so the text must assign one. Without
    // that, no locale produces the mix and judging it would deny on a guess.
    if mentions_locale_assignment(src) {
        let either_scan = scan_heredocs(src, UnicodeDelimMode::Either);
        let either = apply_rewrites(src, &either_scan.rewrites);
        if !candidates.contains(&either) {
            candidates.push(either);
        }
    }
    NormalizedHeredocs::Ambiguous(candidates)
}

/// Whether the command text names a variable that selects the locale
/// (`LC_ALL`, `LC_CTYPE`, `LANG`). Deliberately loose: a false positive only
/// adds a candidate to judge, a false negative would drop a real reading.
fn mentions_locale_assignment(src: &str) -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .any(|v| src.contains(v))
}

/// `src` under the UTF-8 reading of its here-document delimiters only. An
/// ambiguous command lists that reading first, before the POSIX one, in
/// [`normalize_heredoc_delimiters_all`]; the readings after it are dropped,
/// since evaluation judges them all and this is for tests.
#[cfg(test)]
fn normalize_heredoc_delimiters(src: &str) -> Cow<'_, str> {
    match normalize_heredoc_delimiters_all(src) {
        NormalizedHeredocs::Single(norm) => norm,
        NormalizedHeredocs::Ambiguous(mut candidates) => Cow::Owned(candidates.remove(0)),
    }
}

/// The heredoc word after `<<` at `at`: its delimiter with quotes and
/// backslashes removed (`None` when no word follows, as after `<<;`: bash
/// reports a syntax error and runs nothing), whether `<<-` strips leading
/// tabs, and the offset after the word. A word that is empty once its
/// quotes are removed (`<<''`) is a delimiter: an empty line ends it.
///
/// The delimiter is the word after quote removal, as bash reads it. A
/// blank, an operator or a quote inside `'…'`, `"…"`, `$'…'` or `$"…"` is
/// part of the word, so `<<'E F'` and `<<$'E F'` both delimit with `E F`
/// (loom-guard#16, loom-guard#18).
#[cfg(test)]
fn heredoc_word(b: &[u8], at: usize) -> (Option<Vec<u8>>, bool, usize) {
    let w = heredoc_word_full(b, at);
    (w.delim, w.strip, w.end)
}

/// Whether `delim` can equal a line of UTF-8 `src`: a single line of valid
/// UTF-8. A delimiter holding a newline or non-UTF-8 bytes can never match any
/// line in bash.
fn is_matchable_delim(delim: &[u8]) -> bool {
    std::str::from_utf8(delim).is_ok_and(|s| !s.contains('\n'))
}

fn heredoc_word_full(b: &[u8], at: usize) -> HereDocWord {
    let (mut w, ambig) = heredoc_word_with_locale(b, at, UnicodeLocale::Utf8);
    if ambig && !w.unterminated {
        let (posix, _) = heredoc_word_with_locale(b, at, UnicodeLocale::Posix);
        if let (Some(u_delim), Some(p_delim)) = (&w.delim, posix.delim) {
            if u_delim != &p_delim && (is_matchable_delim(u_delim) || is_matchable_delim(&p_delim))
            {
                w.posix_delim = Some(p_delim);
                w.posix_rewrites = posix.rewrites;
            }
        }
    }
    w
}

/// [`heredoc_word_full`] decoding `$'…'` pieces under `locale`.
fn heredoc_word_with_locale(b: &[u8], mut at: usize, locale: UnicodeLocale) -> (HereDocWord, bool) {
    at = skip_line_continuations(b, at);
    let strip = b.get(at) == Some(&b'-');
    if strip {
        at += 1;
    }
    loop {
        at = skip_line_continuations(b, at);
        if matches!(b.get(at), Some(b' ' | b'\t')) {
            at += 1;
        } else {
            break;
        }
    }
    let mut delim = Vec::new();
    let mut word = false;
    let mut rewrites = Vec::new();
    let mut unterminated = false;
    let mut ambiguous = false;
    // The quote being read, if any (`'` or `"`).
    let mut quote: Option<u8> = None;
    while let Some(&c) = b.get(at) {
        if quote.is_none()
            && (c.is_ascii_whitespace()
                || matches!(c, b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')'))
        {
            break;
        }
        // A backslash escapes the next byte, except inside `'…'`; inside
        // `"…"` it does so only before `$`, `` ` ``, `"`, `\` and a newline.
        // Backslash and newline together are a line continuation: both go.
        let escaped = c == b'\\'
            && quote != Some(b'\'')
            && b.get(at + 1).is_some_and(|&n| {
                quote != Some(b'"') || matches!(n, b'$' | b'`' | b'"' | b'\\' | b'\n')
            });
        if escaped {
            if b[at + 1] != b'\n' {
                delim.push(b[at + 1]);
            }
            at += 2;
            word = true;
            continue;
        }
        if quote.is_none() && c == b'$' {
            let p = skip_line_continuations(b, at + 1);
            match b.get(p) {
                // `$$` is a parameter of its own; whatever follows it starts
                // nothing (`$$'E F'` is `$$` + `'E F'`, `$$$'E F'` is `$$` + `$'E F'`).
                Some(b'$') => {
                    delim.extend_from_slice(b"$$");
                    word = true;
                    at = p + 1;
                    continue;
                }
                Some(b'\'') => {
                    let piece_start = at;
                    let raw_start = p + 1;
                    let mut j = raw_start;
                    let mut closed = false;
                    while j < b.len() {
                        if b[j] == b'\\' && j + 1 < b.len() {
                            j += 2;
                        } else if b[j] == b'\'' {
                            closed = true;
                            break;
                        } else {
                            j += 1;
                        }
                    }
                    let mut piece = Vec::new();
                    ambiguous |= decode_ansi_c(&b[raw_start..j], &mut piece, locale);
                    delim.extend_from_slice(&piece);
                    word = true;
                    if closed {
                        let piece_end = j + 1;
                        rewrites.push((piece_start, piece_end, piece));
                        at = piece_end;
                    } else {
                        unterminated = true;
                        at = b.len();
                    }
                    continue;
                }
                Some(b'"') => {
                    let piece_start = at;
                    let mut j = p + 1;
                    let mut closed = false;
                    let mut piece = Vec::new();
                    while j < b.len() {
                        if b[j] == b'\\'
                            && b.get(j + 1)
                                .is_some_and(|&n| matches!(n, b'$' | b'`' | b'"' | b'\\' | b'\n'))
                        {
                            if b[j + 1] != b'\n' {
                                piece.push(b[j + 1]);
                            }
                            j += 2;
                        } else if b[j] == b'"' {
                            closed = true;
                            break;
                        } else {
                            piece.push(b[j]);
                            j += 1;
                        }
                    }
                    delim.extend_from_slice(&piece);
                    word = true;
                    if closed {
                        let piece_end = j + 1;
                        rewrites.push((piece_start, piece_end, piece));
                        at = piece_end;
                    } else {
                        unterminated = true;
                        at = b.len();
                    }
                    continue;
                }
                _ => {}
            }
        }
        match c {
            // A quote opens or closes one; the other kind is text inside it.
            b'\'' | b'"' if quote.is_none_or(|q| q == c) => {
                quote = if quote == Some(c) { None } else { Some(c) };
            }
            _ => delim.push(c),
        }
        word = true;
        at += 1;
    }
    if quote.is_some() {
        unterminated = true;
    }
    if unterminated {
        rewrites.clear();
    }
    (
        HereDocWord {
            delim: word.then_some(delim),
            posix_delim: None,
            strip,
            end: at,
            rewrites,
            posix_rewrites: Vec::new(),
            unterminated,
        },
        ambiguous,
    )
}

/// From the newline at `nl`, skips each pending heredoc body in turn and
/// returns the offset of the newline that ends the last delimiter line (or
/// the end of the input if a body is never closed), how many bodies were
/// closed before that, and the locale spelling each closed body ended on.
fn skip_heredoc_bodies(
    b: &[u8],
    nl: usize,
    pending: &[PendingHereDoc],
    mode: UnicodeDelimMode,
) -> (usize, usize, Vec<UnicodeLocale>) {
    let mut end = nl;
    let mut choices = Vec::with_capacity(pending.len());
    let mut batch_choice: Option<UnicodeLocale> = None;
    for (n, p) in pending.iter().enumerate() {
        loop {
            if end + 1 >= b.len() {
                // Documents left open read under the locale that closed
                // the earlier ones in this batch.
                let fill = match (mode, batch_choice) {
                    (UnicodeDelimMode::Either, Some(l)) => l,
                    (UnicodeDelimMode::Posix, _) => UnicodeLocale::Posix,
                    _ => UnicodeLocale::Utf8,
                };
                choices.resize(pending.len(), fill);
                return (b.len(), n, choices);
            }
            let start = end + 1;
            let stop = b[start..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |k| start + k);
            end = stop;
            let mut line = &b[start..stop];
            if p.strip {
                while let [b'\t', rest @ ..] = line {
                    line = rest;
                }
            }
            match mode {
                UnicodeDelimMode::Utf8 => {
                    if line == p.utf8_delim.as_slice() {
                        choices.push(UnicodeLocale::Utf8);
                        break;
                    }
                }
                UnicodeDelimMode::Posix => {
                    let target = p.posix_delim.as_deref().unwrap_or(&p.utf8_delim);
                    if line == target {
                        choices.push(UnicodeLocale::Posix);
                        break;
                    }
                }
                UnicodeDelimMode::Either => {
                    // Documents opened on one line are read by one shell
                    // under one locale: once a locale-dependent delimiter
                    // has closed a document, later documents in the batch
                    // are held to the same spelling.
                    let ambiguous = p.posix_delim.is_some();
                    if (!ambiguous || batch_choice != Some(UnicodeLocale::Posix))
                        && line == p.utf8_delim.as_slice()
                    {
                        if ambiguous {
                            batch_choice = Some(UnicodeLocale::Utf8);
                        }
                        choices.push(UnicodeLocale::Utf8);
                        break;
                    }
                    if batch_choice != Some(UnicodeLocale::Utf8) {
                        if let Some(posix) = p.posix_delim.as_deref() {
                            if line == posix {
                                batch_choice = Some(UnicodeLocale::Posix);
                                choices.push(UnicodeLocale::Posix);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    (end, pending.len(), choices)
}

/// Openers in `b` with nothing skipped: `{`, `(`, and the words `if`,
/// `while`, `until`, `for`, `case` and `select` wherever they start a word.
fn openers(b: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if matches!(c, b'{' | b'(') {
            n += 1;
            i += 1;
        } else if c.is_ascii_alphabetic() {
            let end = b[i..]
                .iter()
                .position(|x| !x.is_ascii_alphanumeric() && *x != b'_')
                .map_or(b.len(), |k| i + k);
            let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if boundary
                && matches!(&b[i..end], b"if" | b"while" | b"until" | b"for" | b"case" | b"select")
            {
                n += 1;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    n
}

/// `None` when no top-level segment nests past [`MAX_NESTING`] and the whole
/// command holds at most [`MAX_OPENERS`] openers. Otherwise the command with
/// each over-deep segment cut short where its outermost too-deep construct
/// starts (trailing blanks and `;&|` trimmed; `:` if nothing is left), and
/// every other segment, separator and byte kept as written. So a command
/// before, after or beside the deep block, joined by `;`, `&&`, `||`, `&`,
/// `|` or a newline, is still judged, with the `cd`s and assignments around
/// it. Text inside the deep block, and anything that follows it in the same
/// segment, is not judged: the block is allowed unjudged, as "unknown means
/// log and allow" asks. A block that is never closed runs to the end of the
/// command, so everything after it is inside it.
///
/// Segments are kept in order while their openers fit in [`MAX_OPENERS`];
/// a segment that does not fit is replaced by `:`, and later segments that
/// fit are still kept. So the result never holds more than [`MAX_OPENERS`].
fn without_deep_segments(src: &str) -> Option<String> {
    without_deep_segments_with(src, true)
}

/// [`without_deep_segments`]; with `keep_head` false, an over-deep segment
/// is replaced by `:` whole.
fn without_deep_segments_with(src: &str, keep_head: bool) -> Option<String> {
    let segments = scan(src);
    if segments.iter().all(|s| s.cut.is_none()) && openers(src.as_bytes()) <= MAX_OPENERS {
        return None;
    }
    let mut out = String::with_capacity(src.len().min(1 << 20));
    let mut budget = MAX_OPENERS;
    let mut at = 0;
    for s in segments {
        out.push_str(&src[at..s.start]);
        let kept = match s.cut {
            None => &src[s.start..s.end],
            Some(_) if !keep_head => ":",
            Some(cut) => {
                let head = src[s.start..cut]
                    .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'));
                if head.trim().is_empty() {
                    ":"
                } else {
                    head
                }
            }
        };
        let n = openers(kept.as_bytes());
        if n <= budget {
            out.push_str(kept);
            budget -= n;
        } else {
            out.push(':');
        }
        at = s.end;
    }
    out.push_str(&src[at..]);
    Some(out)
}

/// Longest input, in lines, the fallback tries prefixes of.
const FALLBACK_MAX_LINES: usize = 200;

#[cfg(test)]
fn close_heredocs(src: &str) -> Option<String> {
    let norm = normalize_heredoc_delimiters(src);
    close_heredocs_raw(&norm)
}

/// `src` with a line holding its delimiter added after it for each
/// here-document left open at the end of the input. Bash does not treat one
/// as an error: it warns, reads the body to the end of the input, and runs
/// the commands around it. `None` when none is left open. `norm` is already
/// delimiter-normalized.
pub(crate) fn close_heredocs_raw(norm: &str) -> Option<String> {
    let scan = scan_heredocs(norm, UnicodeDelimMode::Utf8);
    if scan.unterminated_heredoc || scan.left_open.is_empty() {
        return None;
    }
    let open = scan.left_open;
    let mut out =
        String::with_capacity(norm.len() + open.iter().map(|d| d.len() + 2).sum::<usize>());
    out.push_str(norm);
    if !norm.ends_with('\n') {
        out.push('\n');
    }
    for delim in open {
        out.push_str(&String::from_utf8_lossy(&delim));
        out.push('\n');
    }
    Some(out)
}

/// Parses and walks one already-normalized candidate, falling back as
/// [`fallback_walk_raw`] does after a parse error.
fn walk_normalized(
    norm: &str,
    cwd: Option<&str>,
    home: Option<&str>,
    inherited: walk::Inherited,
    exists: &dyn Fn(&str) -> bool,
    enterable: &dyn Fn(&str) -> bool,
    physical: &dyn Fn(&str) -> String,
) -> (walk::Walk, bool) {
    match without_deep_segments(norm) {
        Some(rest) => {
            let parsed = parse::parse_program_raw(&rest).or_else(|_| {
                let bare = without_deep_segments_with(norm, false).unwrap_or_default();
                parse::parse_program_raw(&bare)
            });
            let mut w = match parsed {
                Ok(node) => walk::walk(&node, cwd, home, inherited, exists, enterable, physical),
                Err(_) => {
                    fallback_walk_raw(&rest, cwd, home, inherited, exists, enterable, physical)
                }
            };
            w.note("nesting-depth");
            (w, true)
        }
        None => match parse::parse_program_raw(norm) {
            Ok(node) => {
                (walk::walk(&node, cwd, home, inherited, exists, enterable, physical), false)
            }
            Err(_) => {
                (fallback_walk_raw(norm, cwd, home, inherited, exists, enterable, physical), true)
            }
        },
    }
}

/// After a top-level parse error, judge what bash would run.
///
/// A here-document left open is not a syntax error: bash warns, reads the
/// body to the end of the input and runs the commands around it. So the
/// command is first judged as bash reads it, with each such body closed at
/// the end ([`close_heredocs_raw`]); every body line stays prose.
///
/// Otherwise, judge the longest prefix of whole lines that parses: bash runs
/// the complete commands before a syntax error, then stops (loom ADR 0028
/// §2). Lines are not judged one by one, since a line inside a heredoc body
/// is prose, not a command. After a parse failure only the catastrophic tier
/// may enforce, and only on the text the fallback judged.
fn fallback_walk_raw(
    src: &str,
    cwd: Option<&str>,
    home: Option<&str>,
    inherited: walk::Inherited,
    exists: &dyn Fn(&str) -> bool,
    enterable: &dyn Fn(&str) -> bool,
    physical: &dyn Fn(&str) -> String,
) -> walk::Walk {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    if lines.len() > FALLBACK_MAX_LINES {
        return walk::Walk::default();
    }
    if let Some(closed) = close_heredocs_raw(src) {
        if let Ok(node) = parse::parse_program_raw(&closed) {
            return walk::walk(&node, cwd, home, inherited, exists, enterable, physical);
        }
    }
    for k in (1..lines.len()).rev() {
        let prefix: String = lines[..k].concat();
        if let Ok(node) = parse::parse_program_raw(&prefix) {
            return walk::walk(&node, cwd, home, inherited, exists, enterable, physical);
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
    fn scan_keeps_heredoc_bodies_in_their_segment() {
        let src = "cat <<'EOF' >x; y\nit's; (\nEOF\nz <<-\"E\"\n\t{\n\tE\nw";
        let parts: Vec<&str> = scan(src).iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(
            parts,
            [
                "cat <<'EOF' >x",
                " y\nit's; (\nEOF",
                "z <<-\"E\"\n\t{\n\tE",
                "w"
            ]
        );
        // `<<<` is a here-string, not a heredoc.
        assert_eq!(scan("cat <<< x\ny").len(), 2);
    }

    #[test]
    fn scan_arithmetic_commands_and_nested_subshells() {
        for head in [
            "(( 1 << 2 ))",
            "((n<<=2))",
            "(( (1 + 2) << 2 ))",
            "(( n = \"$(printf '%s' ')')\" << 2 ))",
            "(( n = ${value:-')'} << 2 ))",
            "(\\\n( 1 << 2 ))",
            "for (( i = 1 << 2; i < 9; i++ )); do :; done",
            "for((i = 1 << 2; i < 9; i++)); do :; done",
            "for\\\n((i = 1 << 2; i < 9; i++)); do :; done",
            "if (( 1 << 2 )); then :; fi",
            "x=$( (( 1 << 2 )); echo done )",
            r#"echo "$( (( 1 << 2 )) )""#,
        ] {
            let src = format!("{head}\nx\n2\ny");
            let parts: Vec<_> = scan(&src).iter().map(|s| &src[s.start..s.end]).collect();
            assert_eq!(parts, [head, "x", "2", "y"]);
        }
        for head in [
            "((cat <<E) | cat)",
            "( (cat <<E) | cat)",
            "((printf '%s' '))'; cat <<E) | cat)",
            "cat <((cat <<E))",
        ] {
            let doc = format!("{head}\nx\nE");
            let src = format!("{doc}\ny");
            let parts: Vec<_> = scan(&src).iter().map(|s| &src[s.start..s.end]).collect();
            assert_eq!(parts, [doc.as_str(), "y"]);
        }
    }

    #[test]
    fn scan_bounds_grouping_in_arithmetic_commands() {
        // brush-parser recurses on these parentheses in a command, even
        // though the same grouping in an arithmetic expansion is just text.
        let grouped = format!("{}1{}", "(".repeat(MAX_NESTING), ")".repeat(MAX_NESTING));
        let src = format!("(( {grouped} << 2 ))\nprintf done");
        assert_eq!(without_deep_segments(&src).as_deref(), Some(":\nprintf done"));

        // Exercise the cached negative answers when none of the openers match.
        let unclosed = "(".repeat(MAX_OPENERS + 1);
        assert_eq!(without_deep_segments(&unclosed).as_deref(), Some(":"));
    }

    #[test]
    fn the_parser_never_gets_more_than_max_openers() {
        let big = "( ".repeat(MAX_OPENERS + 1);
        // In a heredoc body, hidden from the depth count, so only the opener
        // budget sees it.
        let src = format!("a\ncat <<'EOF'\n{big}\nEOF\nb");
        let out = without_deep_segments(&src).expect("over the budget");
        assert!(openers(out.as_bytes()) <= MAX_OPENERS);
        assert_eq!(out, "a\n:\nb");
        let small = format!("a; {}; b", "( ".repeat(10));
        assert_eq!(without_deep_segments(&small), None);
        // Segments that fit are kept on both sides of one that does not.
        let flat = "(:)".repeat(MAX_OPENERS * 3 / 4);
        let src = format!("a; {flat}; {flat}; b");
        let want = format!("a; {flat};:; b");
        assert_eq!(without_deep_segments(&src), Some(want));
    }

    #[test]
    fn scan_counts_only_code_for_the_depth() {
        let many = "(".repeat(MAX_NESTING + 1);
        // Brackets inside double quotes are text: they neither raise the
        // depth nor keep a separator from splitting.
        let segs = scan(&format!("echo \"{many}{many}\"; x"));
        assert_eq!(segs.len(), 2, "{segs:?}");
        assert!(segs.iter().all(|s| s.cut.is_none()), "{segs:?}");
        // Nor does a closing one lower it.
        assert_eq!(scan("{ echo \"}\"; } ; x").len(), 2);
        // Code put inside a quote still nests, from where the quote opens.
        let deep =
            format!("{}echo hi{}", "{ ".repeat(MAX_NESTING + 1), "; }".repeat(MAX_NESTING + 1));
        for (open, close) in [("\"$(", " )\""), ("\"`", "`\"")] {
            let segs = scan(&format!("echo {open}{deep}{close}; x"));
            assert_eq!(segs.len(), 2, "{open}: {segs:?}");
            assert_eq!(segs[0].cut, Some(5), "{open}");
        }
        // A quote inside the substitution does not end the one around it, and
        // its heredoc is still read.
        assert_eq!(scan(r#"echo "$( echo ")" ")" )"; x"#).len(), 2);
        assert_eq!(scan("\"$(cat <<'E'\na;b\nE\n)\"; x").len(), 2);
        // `$((` is arithmetic: its `<<` is a shift, not a heredoc, so the
        // lines after it are read, and its parentheses do not nest.
        assert_eq!(scan("echo $((1<<2))\nx\n2\ny").len(), 4);
        let parens = format!("{}1{}", "(".repeat(MAX_NESTING + 1), ")".repeat(MAX_NESTING + 1));
        for src in [
            format!("echo $(({parens})); x"),
            format!("echo \"$(({parens}))\"; x"),
        ] {
            let segs = scan(&src);
            assert_eq!(segs.len(), 2, "{segs:?}");
            assert!(segs.iter().all(|s| s.cut.is_none()), "{segs:?}");
        }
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

    fn left_open(src: &str) -> Vec<String> {
        scan_open_heredocs(src)
            .1
            .iter()
            .map(|d| String::from_utf8_lossy(d).into_owned())
            .collect()
    }

    #[test]
    fn scan_reports_the_heredocs_left_open() {
        // Closed, or none.
        assert!(left_open("echo hi").is_empty());
        assert!(left_open("cat <<EOF\nbody\nEOF").is_empty());
        assert!(left_open("cat <<EOF; echo a\nbody\nEOF\necho b").is_empty());
        assert!(left_open("cat <<< EOF").is_empty());
        assert!(left_open("echo $(( 1 << E ))").is_empty());
        // Opened on a line with no body after it, in every spelling.
        for src in ["<<E; echo hi", "<<'E' echo hi", "<<-\"E\"\necho hi"] {
            assert_eq!(left_open(src), ["E"], "{src:?}");
        }
        // The scanner keeps its segments: the body stays in the segment that
        // follows the `;`.
        let src = "<<E; echo hi";
        let parts: Vec<&str> = scan(src).iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(parts, ["<<E", " echo hi"]);
        // Several on one line, in the order their bodies are read; and one
        // opened after a closed one.
        assert_eq!(left_open("cat <<A <<B; echo hi"), ["A", "B"]);
        assert_eq!(left_open("cat <<A\nA\ncat <<B"), ["B"]);
        // A body that never ends holds every delimiter opened inside it.
        assert_eq!(left_open("cat <<A\nbody <<B\nmore"), ["A"]);
        assert_eq!(left_open("cat <<A <<B\nbody"), ["A", "B"]);
        // Quotes, comments and arithmetic do not open one.
        assert!(left_open("echo '<<E' hi").is_empty());
        assert!(left_open("# <<E hi").is_empty());
        // A delimiter that is empty once its quotes are removed is one: an
        // empty line ends it. Nothing after the last newline is not a line.
        assert_eq!(left_open("<<''; echo hi"), [""]);
        assert_eq!(left_open("cat <<\"\"\nbody"), [""]);
        assert!(left_open("cat <<''\nbody\n\necho hi").is_empty());
        assert!(left_open("cat <<''\n\n").is_empty());
        assert_eq!(left_open("cat <<''\n"), [""]);
        assert_eq!(left_open("<<''; echo hi\n"), [""]);
        assert_eq!(left_open("cat <<''\nbody\n"), [""]);
        assert_eq!(left_open("cat <<E\nbody\n"), ["E"]);
        // No word after `<<` opens nothing.
        for src in [
            "cat <<; echo hi",
            "cat <<",
            "cat <<\necho hi",
            "cat <<-; echo hi",
        ] {
            assert!(left_open(src).is_empty(), "{src:?}");
        }
        let src = "cat <<; echo hi";
        let parts: Vec<&str> = scan(src).iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(parts, ["cat <<", " echo hi"]);
    }

    /// loom-guard#16: the delimiter is the word after quote removal, as bash
    /// reads it. A blank or a quote inside quotes is part of it, not the end
    /// of the word.
    #[test]
    fn heredoc_word_is_the_word_after_quote_removal() {
        let word = |src: &str| heredoc_word(src.as_bytes(), src.find('<').unwrap() + 2);
        let delim = |src: &str| String::from_utf8_lossy(&word(src).0.unwrap()).into_owned();
        for (src, want) in [
            ("<<'E F'", "E F"),
            ("<<\"E F\"", "E F"),
            ("<<E\\ F", "E F"),
            ("<<'E'\\''F'", "E'F"),
            ("<<E'F G'", "EF G"),
            ("<<'E\tF'", "E\tF"),
            ("<<'E\nF'", "E\nF"),
            ("<<'E'F", "EF"),
            ("<<\"E\\ F\"", "E\\ F"),
            ("<<\"E\\\"F\"", "E\"F"),
            ("<<\"E\\\\F\"", "E\\F"),
            ("<<E\\'F", "E'F"),
            ("<<E\\\nF", "EF"),
            ("<<''", ""),
            ("<<E", "E"),
        ] {
            assert_eq!(delim(src), want, "{src:?}");
            assert_eq!(word(src).2, src.len(), "{src:?}: the word runs to the end");
        }
        // The word ends at an unquoted blank or operator, and the scan goes on
        // after it, outside the quotes.
        let (d, strip, end) = heredoc_word(b"<<- \"E F\">x", 2);
        assert_eq!((d, strip, end), (Some(b"E F".to_vec()), true, 9));
        // An unterminated quote runs to the end of the input: bash reports a
        // syntax error.
        assert_eq!(delim("<<'E F; echo hi"), "E F; echo hi");
    }

    #[test]
    fn scan_reads_a_delimiter_with_quoted_whitespace() {
        // loom-guard#16: the delimiter used to come out cut at the blank, so
        // the body could not be closed at the end of the input and nothing on
        // the line was judged.
        for src in [
            "<<'E F'; echo hi",
            "<<\"E F\"; echo hi",
            "<<E\\ F; echo hi",
            "<<'E'\\''F'; echo hi",
            "<<E'F G'; echo hi",
            "<<'E\tF'; echo hi",
        ] {
            assert_eq!(left_open(src).len(), 1, "{src:?}");
        }
        assert_eq!(left_open("cat <<'E F' <<'G H'; echo hi"), ["E F", "G H"]);
        // What follows the delimiter is code again: a separator there splits,
        // and a quote opened after it closes.
        let src = "<<'E F'; echo 'a;b' && ( echo c )";
        let parts: Vec<&str> = scan(src).iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(parts, ["<<'E F'", " echo 'a;b' ", " ( echo c )"]);
        // A body ends at the line holding the whole delimiter, and what comes
        // after that line is read as code.
        assert!(left_open("cat <<'E F'\nbody\nE F\necho hi").is_empty());
        assert_eq!(left_open("cat <<'E F'\nbody\nE\nE F\ncat <<G"), ["G"]);
        // The body is still read: a line that only looks like the delimiter
        // does not end it.
        assert_eq!(left_open("cat <<'E F'\nbody\nE\nmore"), ["E F"]);
        // A quote left open inside the delimiter is a syntax error for bash;
        // the scanner reads it the same way, as one word to the end.
        assert_eq!(left_open("cat <<'E F; echo hi"), ["E F; echo hi"]);
        assert_eq!(scan("cat <<'E F; echo hi").len(), 1);
    }

    #[test]
    fn close_heredocs_ends_each_open_body_at_the_end_of_the_input() {
        assert_eq!(close_heredocs("echo hi"), None);
        assert_eq!(close_heredocs("cat <<EOF\nbody\nEOF"), None);
        for (src, want) in [
            ("<<E; echo hi", "<<E; echo hi\nE\n"),
            ("<<E; echo hi\n", "<<E; echo hi\nE\n"),
            ("cat <<A <<B; echo hi", "cat <<A <<B; echo hi\nA\nB\n"),
            ("cat <<A\nbody", "cat <<A\nbody\nA\n"),
            ("<<''; echo hi", "<<''; echo hi\n\n"),
            ("<<''; echo hi\n", "<<''; echo hi\n\n"),
        ] {
            let closed = close_heredocs(src).unwrap_or_else(|| panic!("{src:?}"));
            assert_eq!(closed, want);
            assert!(parse::parse_program(&closed).is_ok(), "{src:?}");
        }
        assert_eq!(close_heredocs("cat <<; echo hi"), None);
        // A syntax error elsewhere is not mended.
        assert!(parse::parse_program(&close_heredocs("echo ); <<E").unwrap()).is_err());
    }

    /// loom-guard#18: ANSI-C (`$'…'`) and locale (`$"…"`) quoting in a
    /// here-document delimiter decode to bash's delimiter, and closed documents
    /// parse cleanly while `$E F` stays body prose.
    #[test]
    fn ansi_c_heredoc_delimiter_matches_bash() {
        let word = |src: &str| heredoc_word(src.as_bytes(), src.find('<').unwrap() + 2);
        let delim = |src: &str| String::from_utf8_lossy(&word(src).0.unwrap()).into_owned();
        for (src, want) in [
            ("<<$'E F'", "E F"),
            ("<<$'E\\'F'", "E'F"),
            ("<<$'E\\\\F'", "E\\F"),
            ("<<$'E\\tF'", "E\tF"),
            ("<<$'E\\x20F'", "E F"),
            ("<<$'E\\040F'", "E F"),
            ("<<$'\\u0041B'", "AB"),
            ("<<$'\\U00000041B'", "AB"),
            ("<<$'\\u00e9'", "é"),
            ("<<$'\\xc3\\xa9'", "é"),
            ("<<$'\\a\\b\\e\\E\\f\\r\\v\\?\\\"'", "\x07\x08\x1b\x1b\x0c\r\x0b?\""),
            ("<<$'\\cB'", "\x02"),
            ("<<$'\\c\\\\X'", "\x1cX"),
            ("<<$'\\c\\n'", "\x1cn"),
            ("<<$'A\\zB'", "A\\zB"),
            ("<<$'a\\\nb'", "a\\\nb"),
            ("<<A$'B\\0C'D", "ABD"),
            ("<<$''", ""),
            ("<<A$'B C'D", "AB CD"),
            ("<<$'A'$'B'", "AB"),
            ("<<$\"E F\"", "E F"),
            ("<<$\"E\\\"F\"", "E\"F"),
            ("<<$\"E\\ F\"", "E\\ F"),
            ("<<$\"E\\\nF\"", "EF"),
            ("<<$\"\"", ""),
            ("<<$$'E F'", "$$E F"),
            ("<<$$$'E F'", "$$E F"),
            ("<<\\$'E F'", "$E F"),
            ("<<\\$$'E F'", "$E F"),
            ("<<'$'$'E F'", "$E F"),
            ("<<\"$\"'E F'", "$E F"),
            ("<<\"$'E F'\"", "$'E F'"),
            ("<<$\\\n'E F'", "E F"),
            ("<<\\\n$'E F'", "E F"),
        ] {
            assert_eq!(delim(src), want, "{src:?}");
            assert_eq!(word(src).2, src.len(), "{src:?}");
        }
        assert!(left_open("cat <<$'E F'\nbody\nE F\necho hi").is_empty());
        assert_eq!(left_open("cat <<$'E F'\nbody\n$E F\necho hi"), ["E F"]);
        assert_eq!(left_open("cat <<$'E F'\nbody\n$E F\nE F\ncat <<G"), ["G"]);
        assert_eq!(left_open("cat <<$'E F'; echo hi"), ["E F"]);
        assert!(parse::parse_program("cat <<$'E F'\nbody\nE F\necho hi").is_ok());
        assert!(parse::parse_program("cat <<$'E F'\nbody\n$E F\necho hi").is_err());
        assert!(parse::parse_program(&close_heredocs("cat <<$'E F'; echo hi").unwrap()).is_ok());
        assert!(parse::parse_program(&close_heredocs("cat <<$'E\\nF'; echo hi").unwrap()).is_ok());
        assert_eq!(close_heredocs("cat <<$'a\\'b; echo hi"), None);
    }

    #[test]
    fn non_ascii_unicode_heredoc_delimiters_produce_both_locale_candidates() {
        let cat = |parts: &[&str]| parts.concat();
        let u_e9 = cat(&["\\", "u00e9"]);
        let u_e9_upper = cat(&["\\", "u00E9"]);
        let big_u_e9 = cat(&["\\", "U000000e9"]);
        let u_e9_short = cat(&["\\", "ue9"]);
        let u_grin = cat(&["\\", "U0001f600"]);
        let u_grin_upper = cat(&["\\", "U0001F600"]);
        let u_surr = cat(&["\\", "ud800"]);
        let u_surr_upper = cat(&["\\", "uD800"]);
        let u_high = cat(&["\\", "U00110000"]);
        let u_overflow = cat(&["\\", "U80000000"]);
        let u_ascii = cat(&["\\", "u0041"]);
        let u_7f = cat(&["\\", "u007f"]);
        let u_80 = cat(&["\\", "u0080"]);

        for (src, want_utf8, want_posix) in [
            (
                cat(&["<<$'", &u_e9, "'"]),
                "é".as_bytes().to_vec(),
                u_e9_upper.as_bytes().to_vec(),
            ),
            (
                cat(&["<<$'", &big_u_e9, "'"]),
                "é".as_bytes().to_vec(),
                u_e9_upper.as_bytes().to_vec(),
            ),
            (
                cat(&["<<$'", &u_e9_short, "'"]),
                "é".as_bytes().to_vec(),
                u_e9_upper.as_bytes().to_vec(),
            ),
            (
                cat(&["<<$'", &u_80, "'"]),
                "\u{0080}".as_bytes().to_vec(),
                u_80.as_bytes().to_vec(),
            ),
            (
                cat(&["<<$'", &u_grin, "'"]),
                "😀".as_bytes().to_vec(),
                u_grin_upper.as_bytes().to_vec(),
            ),
            (cat(&["<<$'", &u_surr, "'"]), vec![0xff], u_surr_upper.as_bytes().to_vec()),
            (cat(&["<<$'", &u_high, "'"]), vec![0xff], u_high.as_bytes().to_vec()),
        ] {
            let w = heredoc_word_full(src.as_bytes(), 2);
            assert_eq!(w.delim, Some(want_utf8), "{src:?}");
            assert_eq!(w.posix_delim, Some(want_posix), "{src:?}");
        }

        for src in [
            cat(&["<<$'", &u_ascii, "B'"]),
            cat(&["<<$'", &u_7f, "B'"]),
            "<<$'\\u0000'".to_owned(),
            "<<$'\\u'".to_owned(),
            "<<$'\\U'".to_owned(),
            cat(&["<<$'A", &u_overflow, "B'"]),
            "<<$'\\xc3\\xa9'".to_owned(),
            "<<$'\\303\\251'".to_owned(),
            cat(&["<<$'A\\0", &u_e9, "'"]),
            cat(&["<<$'A\\n", &u_e9, "'"]),
            cat(&["<<$'\\x80", &u_e9, "'"]),
            cat(&["<<$'", &u_e9]),
        ] {
            let w = heredoc_word_full(src.as_bytes(), 2);
            assert_eq!(w.posix_delim, None, "{src:?}");
        }

        let single = cat(&["cat <<$'", &u_e9, "'\nbody\n", &u_e9_upper, "\necho hi"]);
        let NormalizedHeredocs::Ambiguous(cands) = normalize_heredoc_delimiters_all(&single) else {
            panic!("expected ambiguous candidates");
        };
        assert_eq!(cands.len(), 2);
        assert!(cands[0].starts_with("cat <<'é'"));
        assert!(cands[1].starts_with(&cat(&["cat <<'", &u_e9_upper, "'"])));

        let u_f1 = cat(&["\\", "u00f1"]);
        let u_f1_upper = cat(&["\\", "u00F1"]);
        let mixed = cat(&[
            "cat <<$'",
            &u_e9,
            "'\nbody1\né\nLC_ALL=C\ncat <<$'",
            &u_f1,
            "'\nbody2\n",
            &u_f1_upper,
            "\necho hi",
        ]);
        let NormalizedHeredocs::Ambiguous(cands) = normalize_heredoc_delimiters_all(&mixed) else {
            panic!("expected ambiguous candidates");
        };
        assert_eq!(cands.len(), 3);
        assert!(cands[2].contains("cat <<'é'"));
        assert!(cands[2].contains(&cat(&["cat <<'", &u_f1_upper, "'"])));
    }

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }
}
