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
    /// `>&2`, `2>&1`, `<&-`: fd plumbing, no file.
    FdDup,
    /// `<<DELIM`: the body is literal when `expand` is false (quoted delim).
    HereDoc {
        fd: Option<i32>,
        body: String,
        expand: bool,
        body_parts: Option<Vec<Part>>,
    },
    /// `<<< word`.
    HereString(Word),
    /// `> >(cmd)` (`output`: the command reads what is written) or
    /// `< <(cmd)`.
    ProcSub { node: Box<Node>, output: bool },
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
        items.push(list(cc));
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

fn list(l: &ast::CompoundList) -> Node {
    Node::Seq(
        l.0.iter()
            .map(|item| {
                let n = and_or(&item.0);
                match item.1 {
                    ast::SeparatorOperator::Async => Node::Async(Box::new(n)),
                    ast::SeparatorOperator::Sequence => n,
                }
            })
            .collect(),
    )
}

fn and_or(a: &ast::AndOrList) -> Node {
    if a.additional.is_empty() {
        return pipeline(&a.first);
    }
    let v: Vec<(Join, Node)> = a
        .additional
        .iter()
        .map(|x| match x {
            ast::AndOr::And(p) => (Join::And, pipeline(p)),
            ast::AndOr::Or(p) => (Join::Or, pipeline(p)),
        })
        .collect();
    Node::AndOr(Box::new(pipeline(&a.first)), v)
}

fn pipeline(p: &ast::Pipeline) -> Node {
    if p.seq.len() == 1 {
        // A lone command runs in the current shell (`cd x` sticks).
        return command(&p.seq[0]);
    }
    // Every stage of a multi-stage pipeline runs in a subshell (no lastpipe).
    Node::Pipeline(p.seq.iter().map(command).collect())
}

fn command(c: &Command) -> Node {
    match c {
        Command::Simple(s) => simple(s),
        Command::Compound(cc, redirs) => {
            let body = compound(cc);
            match redirs {
                Some(r) if !r.0.is_empty() => {
                    Node::Redirected(Box::new(body), r.0.iter().map(redirect).collect())
                }
                _ => body,
            }
        }
        Command::Function(f) => {
            let body = compound(&f.body.0);
            let body = match &f.body.1 {
                Some(r) if !r.0.is_empty() => {
                    Node::Redirected(Box::new(body), r.0.iter().map(redirect).collect())
                }
                _ => body,
            };
            Node::Function(f.fname.value.clone(), Box::new(body))
        }
    }
}

fn compound(cc: &CC) -> Node {
    match cc {
        CC::Arithmetic(a) => Node::Opaque {
            construct: "arithmetic",
            words: vec![mk_word(&a.expr.value)],
        },
        CC::ExtendedTest(_) => Node::Opaque {
            construct: "extended-test",
            words: vec![],
        },
        CC::ArithmeticForClause(f) => Node::Cond(vec![list(&f.body.list)]),
        CC::BraceGroup(b) => list(&b.list),
        CC::Subshell(s) => Node::Child(Box::new(list(&s.list))),
        CC::ForClause(f) => Node::For {
            var: f.variable_name.clone(),
            words: f
                .values
                .as_ref()
                .map(|v| v.iter().map(|w| mk_word(&w.value)).collect()),
            body: Box::new(list(&f.body.list)),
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
                .map(list)
                .collect();
            v.push(Node::Cond(arms));
            Node::Seq(v)
        }
        CC::IfClause(i) => {
            // The first condition always runs; the rest may not.
            let mut arms = vec![list(&i.then)];
            for e in i.elses.iter().flatten() {
                let mut arm = Vec::new();
                if let Some(c) = &e.condition {
                    arm.push(list(c));
                }
                arm.push(list(&e.body));
                arms.push(Node::Seq(arm));
            }
            Node::Seq(vec![list(&i.condition), Node::Cond(arms)])
        }
        CC::WhileClause(w) | CC::UntilClause(w) => {
            Node::Seq(vec![list(&w.0), Node::Cond(vec![list(&w.1.list)])])
        }
        CC::Coprocess(c) => Node::Child(Box::new(command(&c.body))),
    }
}

fn simple(s: &ast::SimpleCommand) -> Node {
    let mut out = Simple::default();
    let mut before_name = true;
    let prefix = s.prefix.iter().flat_map(|p| p.0.iter());
    for it in prefix {
        item(it, &mut out, before_name);
    }
    if let Some(w) = &s.word_or_name {
        out.words.push(mk_word(&w.value));
        before_name = false;
    }
    for it in s.suffix.iter().flat_map(|p| p.0.iter()) {
        item(it, &mut out, before_name);
    }
    Node::Simple(out)
}

fn item(it: &Item, out: &mut Simple, before_name: bool) {
    match it {
        Item::Word(w) => out.words.push(mk_word(&w.value)),
        Item::AssignmentWord(a, w) => {
            if before_name {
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
                // `export X=1`, `local X=$(…)`: an argument to a builtin.
                out.words.push(mk_word(&w.value));
            }
        }
        Item::IoRedirect(io) => out.redirects.push(redirect(io)),
        Item::ProcessSubstitution(_, sub) => {
            out.procsubs.push(list(&sub.list));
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

fn redirect(io: &R) -> Redirect {
    match io {
        R::File(fd, kind, target) => match target {
            T::Fd(_) => Redirect::FdDup,
            T::ProcessSubstitution(kind, sub) => Redirect::ProcSub {
                node: Box::new(list(&sub.list)),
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
                            return Redirect::FdDup;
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
        R::HereString(_, w) => Redirect::HereString(mk_word(&w.value)),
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
}
