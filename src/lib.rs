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
    let enterable = |p: &str| probe.enterable(p);
    let physical = |p: &str| probe.physical(p);
    let (mut walked, failed) = match without_deep_segments(&req.command) {
        // Nesting past the bound would overflow the parser's stack (and so
        // could more openers than MAX_OPENERS, if the scan misreads the
        // quoting). Each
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
                Ok(node) => walk::walk(&node, cwd, home, &exists, &enterable, &physical),
                Err(_) => fallback_walk(&rest, cwd, home, &exists, &enterable, &physical),
            };
            w.note("nesting-depth");
            (w, true)
        }
        None => match parse::parse_program(&req.command) {
            Ok(node) => (walk::walk(&node, cwd, home, &exists, &enterable, &physical), false),
            Err(_) => {
                (fallback_walk(&req.command, cwd, home, &exists, &enterable, &physical), true)
            }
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
        // only on the text the fallback judged; everything else is logged.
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
    /// `${…}` opened inside a quote or arithmetic: as [`Frame::Double`], but
    /// its `}` closes it.
    Param(usize),
    /// `$((…))`, opened at its `$`, with its own `(` still unclosed: `(` and
    /// `)` are arithmetic and `<<` a shift, so nothing in it nests.
    Arith { start: usize, parens: usize },
    /// `$(…)` or `` `…` `` opened inside a quote or arithmetic: code, ended
    /// by the `)` or `` ` `` that takes depth below `level`.
    Sub { level: usize, backtick: bool },
}

impl Frame {
    /// The byte its construct opens at; 0 for a frame that is never the
    /// outermost.
    fn start(self) -> usize {
        match self {
            Frame::Double(at) | Frame::Param(at) | Frame::Arith { start: at, .. } => at,
            _ => 0,
        }
    }
}

/// Whether [`scan`] is reading code: unquoted, or inside a substitution.
fn in_code(stack: &[Frame]) -> bool {
    matches!(stack.last(), None | Some(Frame::Sub { .. }))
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
/// Depth errs high (a `case` arm's `)` lowers it, never below zero). A segment
/// ends at a newline or a control operator (`;`, `&`, `|`, and the
/// two-character `&&`, `||`, `|&`, `;;`, `;&`) met at depth zero outside
/// every quote; the `&` of `>&`, `<&` and `&>` and the `|` of `>|` are
/// redirections, not separators.
fn scan(src: &str) -> Vec<Segment> {
    scan_open_heredocs(src).0
}

/// [`scan`], and the delimiters of the here-documents left open at the end
/// of `src` (no line holds the delimiter), in the order bash reads their
/// bodies.
fn scan_open_heredocs(src: &str) -> (Vec<Segment>, Vec<Vec<u8>>) {
    let b = src.as_bytes();
    let mut segments = Vec::new();
    let mut left_open: Vec<Vec<u8>> = Vec::new();
    let mut seg = Segment {
        start: 0,
        end: 0,
        cut: None,
    };
    let mut depth: usize = 0;
    let mut start_at_zero = 0;
    let mut i = 0;
    let mut word_start = true;
    // Heredocs opened on the current line: (delimiter, strip leading tabs).
    let mut pending: Vec<(Vec<u8>, bool)> = Vec::new();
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
            let (end, closed) = skip_heredoc_bodies(b, i, &pending);
            if end >= b.len() {
                // A body that never ends runs to the end of the input, and
                // so hides every delimiter opened after it.
                left_open.extend(pending[closed..].iter().map(|(d, _)| d.clone()));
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
            && !matches!(stack.last(), Some(Frame::Single))
        {
            stack.push(Frame::Arith {
                start: i,
                parens: 0,
            });
            i += 3;
            word_start = false;
            continue;
        }
        let mut popped = false;
        match stack.last().copied() {
            Some(Frame::Single) => {
                if c == b'\'' {
                    stack.pop();
                    popped = true;
                }
            }
            Some(Frame::Double(_)) | Some(Frame::Param(_)) | Some(Frame::Arith { .. }) => {
                let arith = matches!(stack.last(), Some(Frame::Arith { .. }));
                let param = matches!(stack.last(), Some(Frame::Param(_)));
                match c {
                    b'\\' => i += 1,
                    b'(' if arith => {
                        if let Some(Frame::Arith { parens, .. }) = stack.last_mut() {
                            *parens += 1;
                        }
                    }
                    b')' if arith
                        && matches!(stack.last(), Some(Frame::Arith { parens: 1.., .. })) =>
                    {
                        if let Some(Frame::Arith { parens, .. }) = stack.last_mut() {
                            *parens -= 1;
                        }
                    }
                    // `))` closes the arithmetic; a lone `)` is taken as its
                    // end too, so nothing after it is left unread.
                    b')' if arith => {
                        stack.pop();
                        popped = true;
                        if next == Some(b')') {
                            i += 1;
                        }
                    }
                    b'}' if param => {
                        depth = depth.saturating_sub(1);
                        stack.pop();
                        popped = true;
                    }
                    b'"' if arith || param => stack.push(Frame::Double(i)),
                    b'\'' if arith => stack.push(Frame::Single),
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
                        open(&mut depth, &mut start_at_zero, &mut stack, Frame::Param(i));
                    }
                    _ => {}
                }
            }
            None | Some(Frame::Sub { .. }) => match c {
                // `<<<` is a here-string: no body follows.
                b'<' if b[i..].starts_with(b"<<<") => {
                    i += 3;
                    word_start = false;
                    continue;
                }
                b'<' if next == Some(b'<') => {
                    let (delim, strip, end) = heredoc_word(b, i + 2);
                    if let Some(delim) = delim {
                        pending.push((delim, strip));
                    }
                    i = end;
                    word_start = false;
                    continue;
                }
                b'\\' => {
                    i += 2;
                    word_start = false;
                    continue;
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
                }
                b'`' if matches!(stack.last(), Some(Frame::Sub { backtick: true, .. })) => {
                    depth = depth.saturating_sub(1)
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
                    i = end;
                    word_start = false;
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
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'!'
            );
        i += 1;
    }
    close(seg, b.len().max(seg.start), &mut segments);
    // Opened on the last line, with no newline after it to start the body.
    left_open.extend(pending.into_iter().map(|(d, _)| d));
    (segments, left_open)
}

/// The heredoc word after `<<` at `at`: its delimiter with quotes and
/// backslashes removed (`None` when no word follows, as after `<<;`: bash
/// reports a syntax error and runs nothing), whether `<<-` strips leading
/// tabs, and the offset after the word. A word that is empty once its
/// quotes are removed (`<<''`) is a delimiter: an empty line ends it.
///
/// The delimiter is the word after quote removal, as bash reads it. A
/// blank, an operator or a quote inside `'…'` or `"…"` is part of the word,
/// so `<<'E F'` delimits with `E F`: read as `E`, the line that closes the
/// body would not be the one bash wants, and the document would look
/// unterminated to the parser too (loom-guard#16).
fn heredoc_word(b: &[u8], mut at: usize) -> (Option<Vec<u8>>, bool, usize) {
    let strip = b.get(at) == Some(&b'-');
    if strip {
        at += 1;
    }
    while matches!(b.get(at), Some(b' ' | b'\t')) {
        at += 1;
    }
    let mut delim = Vec::new();
    let mut word = false;
    // The quote being read, if any.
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
    (word.then_some(delim), strip, at)
}

/// From the newline at `nl`, skips each pending heredoc body in turn and
/// returns the offset of the newline that ends the last delimiter line (or
/// the end of the input if a body is never closed), and how many bodies
/// were closed before that.
fn skip_heredoc_bodies(b: &[u8], nl: usize, pending: &[(Vec<u8>, bool)]) -> (usize, usize) {
    let mut end = nl;
    for (n, (delim, strip)) in pending.iter().enumerate() {
        loop {
            // Nothing follows the last newline: there is no line left that
            // could hold the delimiter (not even an empty one).
            if end + 1 >= b.len() {
                return (b.len(), n);
            }
            let start = end + 1;
            let stop = b[start..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |k| start + k);
            end = stop;
            let mut line = &b[start..stop];
            if *strip {
                while let [b'\t', rest @ ..] = line {
                    line = rest;
                }
            }
            if line == delim.as_slice() {
                break;
            }
        }
    }
    (end, pending.len())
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

/// `src` with a line holding its delimiter added after it for each
/// here-document left open at the end of the input. Bash does not treat one
/// as an error: it warns, reads the body to the end of the input, and runs
/// the commands around it. `None` when none is left open.
fn close_heredocs(src: &str) -> Option<String> {
    let open = scan_open_heredocs(src).1;
    if open.is_empty() {
        return None;
    }
    let mut out =
        String::with_capacity(src.len() + open.iter().map(|d| d.len() + 2).sum::<usize>());
    out.push_str(src);
    if !src.ends_with('\n') {
        out.push('\n');
    }
    for delim in open {
        out.push_str(&String::from_utf8_lossy(&delim));
        out.push('\n');
    }
    Some(out)
}

/// After a top-level parse error, judge what bash would run.
///
/// A here-document left open is not a syntax error: bash warns, reads the
/// body to the end of the input and runs the commands around it. So the
/// command is first judged as bash reads it, with each such body closed at
/// the end ([`close_heredocs`]); every body line stays prose.
///
/// Otherwise, judge the longest prefix of whole lines that parses: bash runs
/// the complete commands before a syntax error, then stops (loom ADR 0028
/// §2). Lines are not judged one by one, since a line inside a heredoc body
/// is prose, not a command.
fn fallback_walk(
    src: &str,
    cwd: Option<&str>,
    home: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
    enterable: &dyn Fn(&str) -> bool,
    physical: &dyn Fn(&str) -> String,
) -> walk::Walk {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    if lines.len() > FALLBACK_MAX_LINES {
        return walk::Walk::default();
    }
    if let Some(closed) = close_heredocs(src) {
        if let Ok(node) = parse::parse_program(&closed) {
            return walk::walk(&node, cwd, home, exists, enterable, physical);
        }
    }
    for k in (1..lines.len()).rev() {
        let prefix: String = lines[..k].concat();
        if let Ok(node) = parse::parse_program(&prefix) {
            return walk::walk(&node, cwd, home, exists, enterable, physical);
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

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }
}
