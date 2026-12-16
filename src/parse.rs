//! The parser adapter: the only file that names `brush-parser` (loom ADR 0028).
//!
//! It turns brush's AST into the small, parser-neutral shape the walker reads
//! ([`Node`], [`Simple`], [`Word`], [`Redirect`]). Swapping the parser means
//! rewriting this file and nothing else.
//!
//! The model is the shell's own two levels: a program parses into commands
//! whose words are raw text, and a word splits into [`Part`]s. A command or
//! process substitution is kept as raw program text, which the walker parses
//! again with [`parse_program`].

use brush_parser::ast::{
    self, Command, CommandPrefixOrSuffixItem as Item, CompoundCommand as CC,
    IoFileRedirectKind as K, IoFileRedirectTarget as T, IoRedirect as R,
};
use brush_parser::word::{self, Parameter, ParameterExpr as PE, TildeExpr, WordPiece};
use brush_parser::ParserOptions;

/// A parsed program, reduced to what the guard needs.
#[derive(Debug, Clone)]
pub enum Node {
    /// One simple command.
    Simple(Simple),
    /// Runs in order in the current shell (lists, brace groups): a `cd` here
    /// changes the cwd of what follows.
    Seq(Vec<Node>),
    /// `a && b || c`: the first runs; each later one may or may not, and is
    /// joined to what precedes it ([`Join`]). A `cd` in a later one holds
    /// for the rest of the chain, and is uncertain after.
    AndOr(Box<Node>, Vec<(Join, Node)>),
    /// Alternatives that may or may not run (`if`/`case` arms, loop bodies).
    /// What they change is uncertain afterwards.
    Cond(Vec<Node>),
    /// `cmd &`: runs in a child shell, in the background.
    Async(Box<Node>),
    /// `for var in words; do body; done`.
    For {
        var: String,
        words: Option<Vec<Word>>,
        body: Box<Node>,
    },
    /// Runs in a child shell (subshell, pipeline stage, substitution): a `cd`
    /// inside does not escape.
    Child(Box<Node>),
    /// A compound command with its own redirects (`{ …; } > f`).
    Redirected(Box<Node>, Vec<Redirect>),
    /// A multi-stage pipeline. Every stage runs in its own child shell, and
    /// each stage's stdout feeds the next one's stdin.
    Pipeline(Vec<Node>),
    /// A function definition. The body runs when the function is called,
    /// with the caller's cwd, and is judged there.
    Function(String, Box<Node>),
    /// Syntax the guard does not model (arithmetic, `[[ ]]`). It may hold
    /// command substitutions, which are returned for judging.
    Opaque {
        construct: &'static str,
        words: Vec<Word>,
    },
}

/// How a later command of an `&&`/`||` chain is joined to what precedes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Join {
    /// `&&`: runs only if the chain has succeeded so far.
    And,
    /// `||`: runs only if the chain has failed so far.
    Or,
}

/// One simple command.
#[derive(Debug, Clone, Default)]
pub struct Simple {
    /// `NAME=value` words before the command name.
    pub assigns: Vec<Assign>,
    /// The command name and its arguments, in order.
    pub words: Vec<Word>,
    pub redirects: Vec<Redirect>,
    /// Process substitutions in argument position (`diff <(a) <(b)`).
    pub procsubs: Vec<Node>,
}

#[derive(Debug, Clone)]
pub struct Assign {
    /// The variable's base name (`d` for `d[0]=x`).
    pub name: String,
    /// `None` for an array or array-element assignment, which the guard
    /// does not resolve.
    pub value: Option<Word>,
    /// `NAME+=value`.
    pub append: bool,
}

/// One shell word: its raw text and its expansion pieces.
#[derive(Debug, Clone)]
pub struct Word {
    pub raw: String,
    /// `None` when the word itself did not parse (a nested parse error).
    pub parts: Option<Vec<Part>>,
}

/// A piece of a word after quote handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Literal text. `quoted` text is never a glob.
    Lit { text: String, quoted: bool },
    /// `~` at word start (`None`) or `~user`.
    Tilde(Option<String>),
    /// `$NAME` / `${NAME}`; `true` when inside double quotes (no word
    /// splitting).
    Var(String, bool),
    /// `${NAME:-word}` and friends: resolvable only if `NAME` is known.
    VarOr {
        name: String,
        default: Option<String>,
    },
    /// `$( … )` or backticks: raw program text.
    CmdSub(String),
    /// Anything else (`$1`, `$?`, `${#x}`, `$(( ))`, `~+`, …). Unresolvable.
    Opaque(&'static str),
}

#[derive(Debug, Clone)]
pub enum RedirectOp {
    /// `>`, `>|`, `&>`.
    Write,
    /// `>>`, `&>>`.
    Append,
    /// `<>`.
    ReadWrite,
    /// `<`.
    Read,
    /// `>&word` / `<&word` with a word that is not an fd number.
    Dup,
}

#[derive(Debug, Clone)]
pub enum Redirect {
    /// A file redirect. `fd` is the explicit left-hand fd, if any.
    File {
        fd: Option<i32>,
        op: RedirectOp,
        target: Word,
    },
    /// `>&2`, `2>&1`, `<&-`: descriptor `to` is made a copy of descriptor
    /// `from`, or closed when `from` is `None`. `close_from` is bash's
    /// `2>&1-`, which also closes `from`.
    FdDup {
        to: i32,
        from: Option<i32>,
        close_from: bool,
    },
    /// `<<DELIM`: the body is literal when `expand` is false (quoted delim).
    HereDoc {
        fd: Option<i32>,
        body: String,
        expand: bool,
        body_parts: Option<Vec<Part>>,
    },
    /// `<<< word`: `fd` is the explicit left-hand fd, if any.
    HereString { fd: Option<i32>, word: Word },
    /// `> >(cmd)` (`output`: the command reads what is written) or
    /// `< <(cmd)`.
    ProcSub { node: Box<Node>, output: bool },
    /// `{var}>out`: `inner` on an fd bash allocates (10 or above) and stores
    /// in `var` once the redirection succeeds. It is never fd 0.
    NamedFd { var: FdVar, inner: Box<Redirect> },
}

/// The `{var}` of a named-fd redirection.
#[derive(Debug, Clone)]
pub struct FdVar {
    /// The variable's base name (`arr` for `arr[i]`).
    pub name: String,
    /// The array subscript, as written.
    pub subscript: Option<Word>,
}

/// The parser options the guard uses: bash, with extglob.
fn options() -> ParserOptions {
    ParserOptions::default()
}

/// Parse a whole program. `Err` carries the parser's message.
pub fn parse_program(src: &str) -> Result<Node, String> {
    let src = crate::normalize_heredoc_delimiters(src);
    parse_program_raw(&src)
}

pub(crate) fn parse_program_raw(src: &str) -> Result<Node, String> {
    let opts = options();
    let mut p = brush_parser::Parser::new(std::io::Cursor::new(src.as_bytes()), &opts);
    let prog = p.parse_program().map_err(|e| e.to_string())?;
    let mut items = Vec::new();
    for cc in &prog.complete_commands {
        items.push(list(cc, src));
    }
    Ok(Node::Seq(items))
}

/// Split one raw word into parts. `None` when it does not parse.
pub fn parse_word(raw: &str) -> Option<Vec<Part>> {
    let pieces = word::parse(raw, &options()).ok()?;
    let mut out = Vec::new();
    pieces_into(&pieces, false, &mut out);
    Some(out)
}

fn mk_word(raw: &str) -> Word {
    Word {
        raw: raw.to_owned(),
        parts: parse_word(raw),
    }
}

fn list(l: &ast::CompoundList, src: &str) -> Node {
    Node::Seq(
        l.0.iter()
            .map(|item| {
                let n = and_or(&item.0, src);
                match item.1 {
                    ast::SeparatorOperator::Async => Node::Async(Box::new(n)),
                    ast::SeparatorOperator::Sequence => n,
                }
            })
            .collect(),
    )
}

fn and_or(a: &ast::AndOrList, src: &str) -> Node {
    if a.additional.is_empty() {
        return pipeline(&a.first, src);
    }
    let v: Vec<(Join, Node)> = a
        .additional
        .iter()
        .map(|x| match x {
            ast::AndOr::And(p) => (Join::And, pipeline(p, src)),
            ast::AndOr::Or(p) => (Join::Or, pipeline(p, src)),
        })
        .collect();
    Node::AndOr(Box::new(pipeline(&a.first, src)), v)
}

fn pipeline(p: &ast::Pipeline, src: &str) -> Node {
    if p.seq.len() == 1 {
        // A lone command runs in the current shell (`cd x` sticks).
        return command(&p.seq[0], src);
    }
    // Every stage of a multi-stage pipeline runs in a subshell (no lastpipe).
    Node::Pipeline(p.seq.iter().map(|c| command(c, src)).collect())
}

fn command(c: &Command, src: &str) -> Node {
    match c {
        Command::Simple(s) => simple(s, src),
        Command::Compound(cc, redirs) => {
            let body = compound(cc, src);
            match redirs {
                Some(r) if !r.0.is_empty() => Node::Redirected(
                    Box::new(body),
                    r.0.iter().map(|io| redirect(io, src)).collect(),
                ),
                _ => body,
            }
        }
        Command::Function(f) => {
            let body = compound(&f.body.0, src);
            let body = match &f.body.1 {
                Some(r) if !r.0.is_empty() => Node::Redirected(
                    Box::new(body),
                    r.0.iter().map(|io| redirect(io, src)).collect(),
                ),
                _ => body,
            };
            Node::Function(f.fname.value.clone(), Box::new(body))
        }
    }
}

fn compound(cc: &CC, src: &str) -> Node {
    match cc {
        CC::Arithmetic(a) => Node::Opaque {
            construct: "arithmetic",
            words: vec![mk_word(&a.expr.value)],
        },
        CC::ExtendedTest(_) => Node::Opaque {
            construct: "extended-test",
            words: vec![],
        },
        CC::ArithmeticForClause(f) => Node::Cond(vec![list(&f.body.list, src)]),
        CC::BraceGroup(b) => list(&b.list, src),
        CC::Subshell(s) => Node::Child(Box::new(list(&s.list, src))),
        CC::ForClause(f) => Node::For {
            var: f.variable_name.clone(),
            words: f
                .values
                .as_ref()
                .map(|v| v.iter().map(|w| mk_word(&w.value)).collect()),
            body: Box::new(list(&f.body.list, src)),
        },
        CC::CaseClause(c) => {
            let mut v = vec![Node::Opaque {
                construct: "case-value",
                words: vec![mk_word(&c.value.value)],
            }];
            let arms = c
                .cases
                .iter()
                .filter_map(|i| i.cmd.as_ref())
                .map(|i| list(i, src))
                .collect();
            v.push(Node::Cond(arms));
            Node::Seq(v)
        }
        CC::IfClause(i) => {
            // The first condition always runs; the rest may not.
            let mut arms = vec![list(&i.then, src)];
            for e in i.elses.iter().flatten() {
                let mut arm = Vec::new();
                if let Some(c) = &e.condition {
                    arm.push(list(c, src));
                }
                arm.push(list(&e.body, src));
                arms.push(Node::Seq(arm));
            }
            Node::Seq(vec![list(&i.condition, src), Node::Cond(arms)])
        }
        CC::WhileClause(w) | CC::UntilClause(w) => {
            Node::Seq(vec![list(&w.0, src), Node::Cond(vec![list(&w.1.list, src)])])
        }
        CC::Coprocess(c) => Node::Child(Box::new(command(&c.body, src))),
    }
}

fn simple(s: &ast::SimpleCommand, src: &str) -> Node {
    let mut out = Simple::default();
    for it in s.prefix.iter().flat_map(|p| p.0.iter()) {
        item(it, &mut out, src);
    }
    let suffix: &[Item] = s.suffix.as_ref().map_or(&[], |s| s.0.as_slice());
    let mut rest = suffix;
    if let Some(w) = &s.word_or_name {
        let named = match rest.first() {
            Some(Item::IoRedirect(io)) => named_fd(w, io, src),
            _ => None,
        };
        match named {
            // `{f}>out cmd`: a redirection, not the command word, so an
            // assignment after it is still a prefix.
            Some(r) => {
                out.redirects.push(r);
                rest = &rest[1..];
            }
            None => out.words.push(mk_word(&w.value)),
        }
    }
    let mut i = 0;
    while let Some(it) = rest.get(i) {
        let named = match (it, rest.get(i + 1)) {
            (Item::Word(w), Some(Item::IoRedirect(io))) => named_fd(w, io, src),
            _ => None,
        };
        match named {
            Some(r) => {
                out.redirects.push(r);
                i += 1;
            }
            None => item(it, &mut out, src),
        }
        i += 1;
    }
    Node::Simple(out)
}

fn item(it: &Item, out: &mut Simple, src: &str) {
    match it {
        Item::Word(w) => out.words.push(mk_word(&w.value)),
        Item::AssignmentWord(a, w) => {
            if out.words.is_empty() {
                let element = matches!(a.name, ast::AssignmentName::ArrayElementName(..));
                let value = match &a.value {
                    ast::AssignmentValue::Scalar(v) if !element => Some(mk_word(&v.value)),
                    _ => None,
                };
                out.assigns.push(Assign {
                    name: a.name.base_name().to_owned(),
                    value,
                    append: a.append,
                });
            } else {
                // Once the command word is present, keep the original operand.
                out.words.push(mk_word(&w.value));
            }
        }
        Item::IoRedirect(io) => out.redirects.push(redirect(io, src)),
        Item::ProcessSubstitution(_, sub) => {
            out.procsubs.push(list(&sub.list, src));
            // Keep its place in argv: `cp <(cmd) dest` has two operands.
            out.words.push(Word {
                raw: "<(…)".to_owned(),
                parts: Some(vec![Part::Opaque("process-substitution")]),
            });
        }
    }
}

fn is_fd_word(s: &str) -> bool {
    s == "-" || s.trim_end_matches('-').chars().all(|c| c.is_ascii_digit())
}

/// The descriptor a `>&` / `<&` copies onto: the left-hand number, or
/// stdin for `<&` and stdout for `>&`.
fn dup_to(fd: Option<i32>, kind: &K) -> i32 {
    fd.unwrap_or(match kind {
        K::DuplicateInput => 0,
        _ => 1,
    })
}

/// The descriptor a `>&word` / `<&word` copies, for a word bash reads as
/// one: `-` closes, `N-` copies `N` and then closes it.
fn dup_from(s: &str) -> (Option<i32>, bool) {
    match s.strip_suffix('-') {
        None => (s.parse().ok(), false),
        Some("") => (None, false),
        Some(n) => (n.parse().ok(), true),
    }
}

/// `{f}>out`: the redirection `io` with the variable its fd goes to, when
/// `w` is bash's `{var}` word for it. `None` when `w` is an ordinary word.
fn named_fd(w: &ast::Word, io: &R, src: &str) -> Option<Redirect> {
    if !matches!(io, R::File(None, ..) | R::HereDocument(None, ..) | R::HereString(None, _))
        || !abuts(w, src)
    {
        return None;
    }
    Some(Redirect::NamedFd {
        var: fd_var(w)?,
        inner: Box::new(redirect(io, src)),
    })
}

/// The `{var}` of a named-fd redirection: `{name}` or `{name[subscript]}`,
/// with the braces, the name and the brackets unquoted. Bash also accepts
/// nested array subscripts, which this recognizer does not yet handle.
fn fd_var(w: &ast::Word) -> Option<FdVar> {
    let raw = w.value.as_str();
    let inner = raw.strip_prefix('{')?.strip_suffix('}')?;
    let (name, sub) = match inner.split_once('[') {
        None => (inner, None),
        Some((name, rest)) => (name, Some(rest.strip_suffix(']')?)),
    };
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') || !name.chars().all(ident)
    {
        return None;
    }
    let pieces = word::parse(raw, &options()).ok()?;
    let brackets = |t: &str| t.contains(['[', ']', '{', '}']);
    match sub {
        None => {
            if pieces.len() != 1 || unquoted(&pieces[0]) != Some(raw) {
                return None;
            }
        }
        Some(sub) => {
            if sub.is_empty() {
                return None;
            }
            let (first, last) = (pieces.first()?, pieces.last()?);
            if pieces.len() == 1 {
                // `{f[i]}`: brackets only around the subscript.
                if unquoted(first) != Some(raw) || brackets(sub) {
                    return None;
                }
            } else if unquoted(first) != Some(&raw[..name.len() + 2])
                || unquoted(last) != Some("]}")
                || pieces[1..pieces.len() - 1]
                    .iter()
                    .any(|p| unquoted(p).is_some_and(brackets))
            {
                return None;
            }
        }
    }
    Some(FdVar {
        name: name.to_owned(),
        subscript: sub.map(mk_word),
    })
}

fn unquoted(p: &word::WordPieceWithSource) -> Option<&str> {
    match &p.piece {
        WordPiece::Text(t) => Some(t.as_str()),
        _ => None,
    }
}

/// Whether the redirection operator follows `w` directly in `src`: bash reads
/// `{f}>out` as one redirection and `{f} >out` as a command named `{f}`. A
/// `\<newline>` between the two is nothing.
fn abuts(w: &ast::Word, src: &str) -> bool {
    let Some(end) = w.loc.as_ref().map(|l| l.end.byte_offset) else {
        return false;
    };
    let mut rest = src.get(end..).unwrap_or_default();
    while let Some(after) = rest.strip_prefix("\\\n") {
        rest = after;
    }
    rest.starts_with(['<', '>'])
}

fn redirect(io: &R, src: &str) -> Redirect {
    match io {
        R::File(fd, kind, target) => match target {
            T::Fd(n) => Redirect::FdDup {
                to: dup_to(*fd, kind),
                from: Some(*n),
                close_from: false,
            },
            T::ProcessSubstitution(kind, sub) => Redirect::ProcSub {
                node: Box::new(list(&sub.list, src)),
                output: matches!(kind, ast::ProcessSubstitutionKind::Write),
            },
            T::Filename(w) | T::Duplicate(w) => {
                let op = match kind {
                    K::Write | K::Clobber => RedirectOp::Write,
                    K::Append => RedirectOp::Append,
                    K::ReadAndWrite => RedirectOp::ReadWrite,
                    K::Read => RedirectOp::Read,
                    K::DuplicateInput | K::DuplicateOutput => {
                        if is_fd_word(&w.value) {
                            let (from, close_from) = dup_from(&w.value);
                            return Redirect::FdDup {
                                to: dup_to(*fd, kind),
                                from,
                                close_from,
                            };
                        }
                        // `>&file` writes stdout and stderr to the file.
                        if matches!(kind, K::DuplicateOutput) {
                            RedirectOp::Write
                        } else {
                            RedirectOp::Dup
                        }
                    }
                };
                Redirect::File {
                    fd: *fd,
                    op,
                    target: mk_word(&w.value),
                }
            }
        },
        R::OutputAndError(w, append) => Redirect::File {
            fd: None,
            op: if *append {
                RedirectOp::Append
            } else {
                RedirectOp::Write
            },
            target: mk_word(&w.value),
        },
        R::HereString(fd, w) => Redirect::HereString {
            fd: *fd,
            word: mk_word(&w.value),
        },
        R::HereDocument(fd, h) => {
            let body_parts = if h.requires_expansion {
                word::parse_heredoc(&h.doc.value, &options())
                    .ok()
                    .map(|pieces| {
                        let mut out = Vec::new();
                        pieces_into(&pieces, true, &mut out);
                        out
                    })
            } else {
                None
            };
            Redirect::HereDoc {
                fd: *fd,
                body: h.doc.value.clone(),
                expand: h.requires_expansion,
                body_parts,
            }
        }
    }
}

fn pieces_into(pieces: &[word::WordPieceWithSource], quoted: bool, out: &mut Vec<Part>) {
    for p in pieces {
        match &p.piece {
            WordPiece::Text(t) => push_lit(out, t, quoted),
            WordPiece::SingleQuotedText(t) => push_lit(out, t, true),
            WordPiece::AnsiCQuotedText(t) => push_lit(out, &ansi_c(t), true),
            WordPiece::EscapeSequence(e) => {
                let t = e.strip_prefix('\\').unwrap_or(e);
                push_lit(out, t, true)
            }
            WordPiece::DoubleQuotedSequence(v) | WordPiece::GettextDoubleQuotedSequence(v) => {
                // `""` is still an (empty) literal word.
                if v.is_empty() {
                    push_lit(out, "", true);
                }
                pieces_into(v, true, out)
            }
            WordPiece::TildeExpansion(t) => out.push(match t {
                TildeExpr::Home => Part::Tilde(None),
                TildeExpr::UserHome(u) => Part::Tilde(Some(u.clone())),
                _ => Part::Opaque("tilde-dirstack"),
            }),
            WordPiece::CommandSubstitution(s) | WordPiece::BackquotedCommandSubstitution(s) => {
                out.push(Part::CmdSub(s.clone()))
            }
            WordPiece::ArithmeticExpression(_) => out.push(Part::Opaque("arithmetic")),
            WordPiece::ParameterExpansion(pe) => out.push(param(pe, quoted)),
        }
    }
}

fn push_lit(out: &mut Vec<Part>, t: &str, quoted: bool) {
    if let Some(Part::Lit { text, quoted: q }) = out.last_mut() {
        if *q == quoted {
            text.push_str(t);
            return;
        }
    }
    out.push(Part::Lit {
        text: t.to_owned(),
        quoted,
    });
}

fn param(pe: &PE, quoted: bool) -> Part {
    let named = |p: &Parameter| match p {
        Parameter::Named(n) => Some(n.clone()),
        _ => None,
    };
    match pe {
        PE::Parameter {
            parameter,
            indirect: false,
        } => named(parameter).map_or(Part::Opaque("special-parameter"), |n| Part::Var(n, quoted)),
        PE::UseDefaultValues {
            parameter,
            indirect: false,
            default_value,
            ..
        }
        | PE::AssignDefaultValues {
            parameter,
            indirect: false,
            default_value,
            ..
        } => match named(parameter) {
            Some(name) => Part::VarOr {
                name,
                default: default_value.clone(),
            },
            None => Part::Opaque("special-parameter"),
        },
        PE::UseAlternativeValue {
            alternative_value: Some(v),
            ..
        }
        | PE::IndicateErrorIfNullOrUnset {
            error_message: Some(v),
            ..
        } => {
            // The operand may hold a substitution (`${X:+$(cmd)}`): keep it
            // visible to the walker as an opaque part with that text.
            if v.contains("$(") || v.contains('`') {
                Part::CmdSub(format!("echo {v}"))
            } else {
                Part::Opaque("parameter-expansion")
            }
        }
        _ => Part::Opaque("parameter-expansion"),
    }
}

/// Decode the escapes of an ANSI-C `$'…'` string (the common ones).
fn ansi_c(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('e' | 'E') => out.push('\x1b'),
            Some('f') => out.push('\x0c'),
            Some('v') => out.push('\x0b'),
            Some('x') => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 && it.peek().is_some_and(char::is_ascii_hexdigit) {
                    v = v * 16 + it.next().and_then(|d| d.to_digit(16)).unwrap_or(0);
                    n += 1;
                }
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
            }
            Some(d @ '0'..='7') => {
                let mut v = d.to_digit(8).unwrap_or(0);
                let mut n = 1;
                while n < 3 && it.peek().is_some_and(|c| ('0'..='7').contains(c)) {
                    v = v * 8 + it.next().and_then(|d| d.to_digit(8)).unwrap_or(0);
                    n += 1;
                }
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
            }
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(t: &str, quoted: bool) -> Part {
        Part::Lit {
            text: t.into(),
            quoted,
        }
    }

    #[test]
    fn quotes_are_removed() {
        assert_eq!(parse_word("'a b'").unwrap(), vec![lit("a b", true)]);
        assert_eq!(parse_word("\"x\"y").unwrap(), vec![lit("x", true), lit("y", false)]);
        assert_eq!(parse_word("$'a\\nb'").unwrap(), vec![lit("a\nb", true)]);
        assert_eq!(
            parse_word("a\\ b").unwrap(),
            vec![lit("a", false), lit(" ", true), lit("b", false)]
        );
    }

    #[test]
    fn expansions_are_parts() {
        assert_eq!(parse_word("~/x").unwrap(), vec![Part::Tilde(None), lit("/x", false)]);
        assert_eq!(
            parse_word("$HOME/x").unwrap(),
            vec![Part::Var("HOME".into(), false), lit("/x", false)]
        );
        assert_eq!(parse_word("$(pwd)").unwrap(), vec![Part::CmdSub("pwd".into())]);
    }

    #[test]
    fn heredoc_body_and_quoting() {
        let Node::Seq(v) = parse_program("cat <<'EOF'\nhi $X\nEOF\n").unwrap() else {
            panic!()
        };
        let dbg = format!("{v:?}");
        assert!(dbg.contains("expand: false"), "{dbg}");
    }

    fn show(r: &Redirect) -> String {
        match r {
            Redirect::NamedFd { var, inner } => {
                let sub = var
                    .subscript
                    .as_ref()
                    .map_or(String::new(), |s| format!("[{}]", s.raw));
                format!("{{{}{sub}}}{}", var.name, show(inner))
            }
            Redirect::File { fd, op, target } => format!("{fd:?}{op:?}{}", target.raw),
            Redirect::FdDup {
                to,
                from,
                close_from,
            } => format!(
                "{to}>&{}{}",
                from.map_or("-".to_owned(), |n| n.to_string()),
                if *close_from { "-" } else { "" }
            ),
            Redirect::HereDoc {
                fd, expand, body, ..
            } => {
                format!("{fd:?}<<{expand:?}{:?}", body.trim_end())
            }
            Redirect::HereString { fd, word } => format!("{fd:?}<<<{}", word.raw),
            Redirect::ProcSub { output, .. } => format!("procsub({output})"),
        }
    }

    /// The words, assignment names and redirections of the one simple
    /// command in `src`.
    fn simple_of(src: &str) -> Simple {
        let Node::Seq(v) = parse_program(src).unwrap() else {
            panic!()
        };
        let [Node::Seq(v)] = v.as_slice() else {
            panic!("{v:?}")
        };
        let [Node::Simple(s)] = v.as_slice() else {
            panic!("{v:?}")
        };
        s.clone()
    }

    fn shape(src: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
        let s = simple_of(src);
        (
            s.words.iter().map(|w| w.raw.clone()).collect(),
            s.assigns.iter().map(|a| a.name.clone()).collect(),
            s.redirects.iter().map(show).collect(),
        )
    }

    /// loom-guard#57: `{var}<op>` is one redirection, wherever it stands.
    #[test]
    fn named_fd_redirects_are_redirections() {
        // Before the command word: the heredoc is still bash's to read.
        let (w, a, r) = shape("{f}>out bash <<'EOF'\necho\nEOF\n");
        assert_eq!(w, ["bash"]);
        assert!(a.is_empty());
        assert_eq!(r, ["{f}NoneWriteout", "None<<false\"echo\""]);
        // An assignment after it is still a prefix.
        let (w, a, r) = shape("{f}>/dev/null VAR=1 git checkout main");
        assert_eq!(w, ["git", "checkout", "main"]);
        assert_eq!(a, ["VAR"]);
        assert_eq!(r, ["{f}NoneWrite/dev/null"]);
        let (w, a, r) = shape("A=1 {f}>out X=2 cmd arg Y=3 {g}>log Z=4");
        assert_eq!(w, ["cmd", "arg", "Y=3", "Z=4"]);
        assert_eq!(a, ["A", "X"]);
        assert_eq!(r, ["{f}NoneWriteout", "{g}NoneWritelog"]);
        // Behind a launcher, and among the arguments.
        let (w, _, r) = shape("timeout {f}>/dev/null 5 git checkout main");
        assert_eq!(w, ["timeout", "5", "git", "checkout", "main"]);
        assert_eq!(r, ["{f}NoneWrite/dev/null"]);
        let (w, _, r) = shape("git checkout main {f}>out");
        assert_eq!(w, ["git", "checkout", "main"]);
        assert_eq!(r, ["{f}NoneWriteout"]);
        let (w, _, r) = shape("{f}>out {g}>out2 cmd");
        assert_eq!(w, ["cmd"]);
        assert_eq!(r, ["{f}NoneWriteout", "{g}NoneWriteout2"]);
        // Alone.
        let (w, _, r) = shape("{f}>out");
        assert!(w.is_empty());
        assert_eq!(r, ["{f}NoneWriteout"]);
        // An array element.
        let (w, _, r) = shape("{arr[0]}>/dev/null git checkout main");
        assert_eq!(w, ["git", "checkout", "main"]);
        assert_eq!(r, ["{arr[0]}NoneWrite/dev/null"]);
        let (w, _, r) = shape("printf '<%s>\\n' before {arr[$(printf 0)]}>/dev/null after");
        assert_eq!(w, ["printf", "'<%s>\\n'", "before", "after"]);
        assert_eq!(r, ["{arr[$(printf 0)]}NoneWrite/dev/null"]);
        let s = simple_of("{arr[$(printf 0)]}>out cmd");
        let [Redirect::NamedFd { var, .. }] = s.redirects.as_slice() else {
            panic!("{:?}", s.redirects)
        };
        assert_eq!(var.name, "arr");
        assert_eq!(var.subscript.as_ref().map(|s| s.raw.as_str()), Some("$(printf 0)"));
        assert!(matches!(
            var.subscript.as_ref().unwrap().parts.as_deref(),
            Some([Part::CmdSub(cmd)]) if cmd == "printf 0"
        ));
        // A `\<newline>` between `{f}` and the operator is nothing.
        for src in [
            "{f}>\\\n/dev/null cmd",
            "{f}\\\n>/dev/null cmd",
            "{f}\\\n\\\n>/dev/null cmd",
        ] {
            let (w, _, r) = shape(src);
            assert_eq!(w, ["cmd"], "{src:?}");
            assert_eq!(r, ["{f}NoneWrite/dev/null"], "{src:?}");
        }
        // Every operator but `&>` takes a named fd.
        for (src, want) in [
            ("{f}<file cmd", "{f}NoneReadfile"),
            ("{f}>>out cmd", "{f}NoneAppendout"),
            ("{f}<>out cmd", "{f}NoneReadWriteout"),
            ("{f}>|out cmd", "{f}NoneWriteout"),
            ("{f}>&2 cmd", "{f}1>&2"),
            ("{f}<<<word cmd", "{f}None<<<word"),
            ("{f}<<'EOF' cmd\nbody\nEOF\n", "{f}None<<false\"body\""),
            ("{f}> >(cat) cmd", "{f}procsub(true)"),
            ("{f}< <(cat) cmd", "{f}procsub(false)"),
            ("{f[0]}>>out cmd", "{f[0]}NoneAppendout"),
            ("{_a1}>out cmd", "{_a1}NoneWriteout"),
        ] {
            let (w, _, r) = shape(src);
            assert_eq!(w, ["cmd"], "{src:?}");
            assert_eq!(r, [want], "{src:?}");
        }
    }

    /// loom-guard#65: a dup names the descriptor it copies and the one it
    /// copies onto, and a here-string may feed a descriptor other than stdin.
    #[test]
    fn fd_dups_carry_both_descriptors() {
        for (src, want) in [
            // Implicit stdin, explicit stdin, and another descriptor.
            ("bash <&3", "0>&3"),
            ("bash 0<&3", "0>&3"),
            ("bash 4<&3", "4>&3"),
            ("cmd >&2", "1>&2"),
            ("cmd 1>&2", "1>&2"),
            ("cmd 2>&1", "2>&1"),
            ("exec 3>&1", "3>&1"),
            // Closing, and a copy that closes its source.
            ("bash <&-", "0>&-"),
            ("exec 3<&-", "3>&-"),
            ("cmd 2>&3-", "2>&3-"),
            // A here-string on a descriptor.
            ("cmd 3<<<'x'", "Some(3)<<<'x'"),
        ] {
            let (_, _, r) = shape(src);
            assert_eq!(r, [want], "{src:?}");
        }
        // The same command's list keeps the document before the dup.
        let (w, _, r) = shape("bash 3<<'EOF' <&3\ncat a\nEOF\n");
        assert_eq!(w, ["bash"]);
        assert_eq!(r, ["Some(3)<<false\"cat a\"", "0>&3"]);
        let s = simple_of("bash 2>&3- <&1");
        let [Redirect::FdDup {
            to,
            from,
            close_from,
        }, Redirect::FdDup {
            to: to2,
            from: from2,
            close_from: close2,
        }] = s.redirects.as_slice()
        else {
            panic!("{:?}", s.redirects)
        };
        assert_eq!((*to, *from, *close_from), (2, Some(3), true));
        assert_eq!((*to2, *from2, *close2), (0, Some(1), false));
        // A word the guard cannot follow is still a word dup, not a descriptor.
        let (_, _, r) = shape("bash <&$f");
        assert_eq!(r, ["NoneDup$f"]);
        let (_, _, r) = shape("bash <&3x");
        assert_eq!(r, ["NoneDup3x"]);
    }

    /// loom-guard#57: bash reads `{var}` as a named fd only when the braces
    /// and the name are unquoted, the name is an identifier, the subscript is
    /// complete, and the operator follows the braces directly.
    #[test]
    fn other_brace_words_stay_words() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            // Whitespace before the operator.
            (
                "{f} >/dev/null git checkout main",
                &["{f}", "git", "checkout", "main"],
                &["NoneWrite/dev/null"],
            ),
            ("{f} > out cmd", &["{f}", "cmd"], &["NoneWriteout"]),
            ("{f}\t>/dev/null cmd", &["{f}", "cmd"], &["NoneWrite/dev/null"]),
            ("{f}\\\n >/dev/null cmd", &["{f}", "cmd"], &["NoneWrite/dev/null"]),
            // Not an identifier.
            (
                "{1}>/dev/null git checkout main",
                &["{1}", "git", "checkout", "main"],
                &["NoneWrite/dev/null"],
            ),
            ("{}>out cmd", &["{}", "cmd"], &["NoneWriteout"]),
            ("{$f}>out cmd", &["{$f}", "cmd"], &["NoneWriteout"]),
            ("{f-g}>out cmd", &["{f-g}", "cmd"], &["NoneWriteout"]),
            // Quoted.
            ("\"{f}\">/dev/null cmd", &["\"{f}\"", "cmd"], &["NoneWrite/dev/null"]),
            ("{f\"\"}>/dev/null cmd", &["{f\"\"}", "cmd"], &["NoneWrite/dev/null"]),
            ("{'f'}>out cmd", &["{'f'}", "cmd"], &["NoneWriteout"]),
            // An empty or incomplete subscript, or a brace list.
            ("{f[]}>out cmd", &["{f[]}", "cmd"], &["NoneWriteout"]),
            ("{f[}]}>out cmd", &["{f[}]}", "cmd"], &["NoneWriteout"]),
            ("{f[a]b]}>out cmd", &["{f[a]b]}", "cmd"], &["NoneWriteout"]),
            (
                "{a,b}>out git checkout main",
                &["{a,b}", "git", "checkout", "main"],
                &["NoneWriteout"],
            ),
            ("{a..b}>out cmd", &["{a..b}", "cmd"], &["NoneWriteout"]),
            // `&>` is stdout and stderr; an explicit number is that fd.
            (
                "{f}&>/dev/null git checkout main",
                &["{f}", "git", "checkout", "main"],
                &["NoneWrite/dev/null"],
            ),
            ("{f}&>>/dev/null cmd", &["{f}", "cmd"], &["NoneAppend/dev/null"]),
            ("{f}2>out cmd", &["{f}2", "cmd"], &["NoneWriteout"]),
            ("{f} 2>out cmd", &["{f}", "cmd"], &["Some(2)Writeout"]),
            // A word that is no `{var}` at all.
            (
                "x<y bash <<'EOF'\necho\nEOF\n",
                &["x", "bash"],
                &["NoneReady", "None<<false\"echo\""],
            ),
        ];
        for (src, words, redirs) in cases {
            let (w, _, r) = shape(src);
            assert_eq!(w, *words, "{src:?}");
            assert_eq!(r, *redirs, "{src:?}");
        }
        // Only a redirection may take it: otherwise `{f}` is a word.
        let (w, _, r) = shape("echo {f}>out");
        assert_eq!(w, ["echo"]);
        assert_eq!(r, ["{f}NoneWriteout"]);
        let (w, _, r) = shape("echo {f}");
        assert_eq!(w, ["echo", "{f}"]);
        assert!(r.is_empty());
    }
}
