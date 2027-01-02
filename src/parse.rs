//! The parser adapter: the only file that names `brush-parser` (loom ADR 0028).
//!
//! It turns brush's AST into the small, parser-neutral shape the walker reads
//! ([`Node`], [`Simple`], [`Word`], [`Redirect`]). Swapping the parser means
//! rewriting this file and nothing else.
//!
//! The model is the shell's own two levels: a program parses into commands
//! whose words are raw text, and a word splits into [`Part`]s. A command or
//! process substitution is kept as raw program text, which the walker parses
//! again with `parse_program_raw`.

use std::ops::Range;

use brush_parser::ast::{
    self, Command, CommandPrefixOrSuffixItem as Item, CompoundCommand as CC,
    IoFileRedirectKind as K, IoFileRedirectTarget as T, IoRedirect as R, SourceLocation,
};
use brush_parser::word::{
    self, DoubleQuotedTextKind, Parameter, ParameterExpr as PE, TildeExpr, WordPiece,
};
use brush_parser::{ParserOptions, Token};

/// A parsed program, reduced to what the guard needs.
#[derive(Debug, Clone)]
pub enum Node {
    /// One simple command.
    Simple(Simple),
    /// Complete commands, each read by Bash before any part of it runs.
    Program(Vec<Node>),
    /// Runs in order in the current shell (lists, brace groups): a `cd` here
    /// changes the cwd of what follows.
    Seq(Vec<Node>),
    /// `a && b || c`: the first runs; each later one may or may not, and is
    /// joined to what precedes it ([`Join`]). A `cd` in a later one holds
    /// for the rest of the chain, and is uncertain after.
    AndOr(Box<Node>, Vec<(Join, Node)>),
    /// Alternatives whose bodies are walked independently, as in `case`.
    Cond {
        arms: Vec<(Node, bool, Fall)>,
        may_skip: bool,
    },
    If {
        condition: Box<Node>,
        then: Box<Node>,
        otherwise: Option<Box<Node>>,
    },
    Loop {
        condition: Box<Node>,
        body: Box<Node>,
        until: bool,
    },
    Negated(Box<Node>),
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
    /// Syntax the guard does not model (arithmetic, `[[ ]]`, the tested word
    /// of a `case`). It may hold command substitutions, which are returned
    /// for judging.
    Opaque {
        words: Vec<Word>,
    },
    /// Valid readings of one complete command containing compact subshell
    /// syntax. At least one mode parses the entire command.
    ExtglobRead {
        disabled: Option<Box<Node>>,
        enabled: Option<Box<Node>>,
    },
    /// The command word is a negated extglob with unknown matches.
    GlobCommand(Simple),
}

/// What a `case` arm does after its body. Only an arm that falls through hands
/// its stdin to the next arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fall {
    /// `;;`, or the last arm.
    No,
    /// `;&`: the next arm's body runs next.
    Always,
    /// `;;&`: the remaining patterns are tested next.
    Test,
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
    pub procsubs: Vec<ProcessSubstitution>,
}

#[derive(Debug, Clone)]
pub struct ProcessSubstitution {
    pub node: Node,
    /// Whether the process reads from the substituted path (`>(cmd)`).
    pub output: bool,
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Raw program text. Bash reads `$(…)` in ordinary words as part of
    /// the enclosing command, and reads backticks and heredoc text later.
    CmdSub {
        source: String,
        read_with_parent: bool,
    },
    /// An expansion whose operands may run substitutions. Only a named
    /// default-value expansion can take its result from a known variable.
    Expansion {
        value_from: Option<String>,
        operands: Vec<Word>,
    },
    /// Anything else (`$1`, `$?`, `${#x}`, `$(( ))`, `~+`, `<(…)`, …).
    /// Unresolvable.
    Opaque,
}

#[derive(Debug, Clone)]
pub enum RedirectOp {
    /// `>`, `>|`.
    Write,
    /// `>>`.
    Append,
    /// `&>` opens stdout and copies it onto stderr.
    WriteBoth,
    /// `&>>` does the same in append mode.
    AppendBoth,
    /// `<>`.
    ReadWrite,
    /// `<`.
    Read,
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
    /// A descriptor operand that needs expansion. Output duplication may
    /// also name a file. A move's trailing dash is syntax in the original word.
    DupWord {
        fd: Option<i32>,
        output: bool,
        target: Word,
        move_source: bool,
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
    /// `fd` is the descriptor the redirect replaces: the explicit left-hand
    /// one, else the operator's default (0 for `<`, 1 for `>`), whichever way
    /// the substitution itself points.
    ProcSub {
        fd: i32,
        node: Box<Node>,
        output: bool,
    },
    /// `{var}>out`: `inner` on an fd bash allocates (10 or above) and stores
    /// in `var`. A close uses the fd already held in the variable.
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

/// Parse a whole program under the UTF-8 reading of its here-document
/// delimiters only; evaluation judges every reading, so this is for tests.
#[cfg(test)]
pub(crate) fn parse_program(src: &str) -> Result<Node, String> {
    let src = crate::normalize_heredoc_delimiters(src);
    parse_program_raw(&src)
}

/// Parse a whole program whose here-document delimiters are already
/// normalized. `Err` carries the parser's message.
pub(crate) fn parse_program_raw(src: &str) -> Result<Node, String> {
    // The parser normally reads Bash with extended globbing enabled, so that
    // globs in arguments, patterns and assignments retain their word context.
    let enabled = ParserOptions::default();
    let primary = parse_ast(src, &enabled);
    if !may_have_compact_negation(src) {
        let (p, blanked) = primary?;
        return Ok(Node::Program(
            p.complete_commands
                .iter()
                .map(|cc| list(cc, src, &blanked))
                .collect(),
        ));
    }

    let disabled = ParserOptions {
        enable_extended_globbing: false,
        ..ParserOptions::default()
    };
    if !src.contains('\n')
        || primary
            .as_ref()
            .is_ok_and(|(p, _)| p.complete_commands.len() <= 1)
    {
        return Ok(Node::Program(read_command(src, primary, &disabled)?.into_iter().collect()));
    }

    // Read through a logical newline only when the grammar accepts the
    // complete command. A quoted newline or a line continuation is not a
    // newline operator. A heredoc body is delivered with its redirect,
    // before the operator ending the line that introduced it.
    let shape = primary.or_else(|_| parse_ast(src, &disabled));
    let tokens = brush_parser::uncached_tokenize_str(src, &enabled.tokenizer_options())
        .or_else(|_| brush_parser::uncached_tokenize_str(src, &disabled.tokenizer_options()))
        .map_err(|e| e.to_string())?;
    let mut end = 0;
    let newlines = tokens.iter().filter_map(|t| {
        end = end.max(t.location().end.byte_offset);
        matches!(t, Token::Operator(op, _) if op == "\n").then_some(end)
    });
    // AST spans can omit redirects and separators, but each end is a
    // lower bound. Skip incomplete prefixes of multiline compounds.
    let mut bounds = shape
        .iter()
        .flat_map(|(p, _)| &p.complete_commands)
        .map(|cc| cc.location().map_or(0, |s| s.end.byte_offset));
    let mut minimum = bounds.next().unwrap_or(0);
    let mut start = 0;
    let mut reads = Vec::new();
    let mut retries = 0;
    for end in newlines
        .filter(|&n| n < src.len())
        .chain(std::iter::once(src.len()))
    {
        if end <= start || (end < minimum && end != src.len()) {
            continue;
        }
        let part = src.get(start..end).ok_or("invalid command span")?;
        match read_command(part, parse_ast(part, &enabled), &disabled) {
            Ok(Some(node)) => {
                reads.push(node);
                minimum = bounds.next().unwrap_or(0);
            }
            Ok(None) => {}
            // When neither mode parses the whole script, use the same
            // retry budget as parse-error recovery for an incomplete read.
            Err(_) if end < src.len() && (shape.is_ok() || retries < crate::FALLBACK_MAX_LINES) => {
                retries += 1;
                continue;
            }
            Err(e) => return Err(e),
        }
        start = end;
        retries = 0;
    }
    Ok(Node::Program(reads))
}

fn may_have_compact_negation(src: &str) -> bool {
    src.contains("!(") || src.contains("!\\\n")
}

/// Keep only readings of the original, complete command. If extglob-off
/// syntax fails anywhere in it, only the glob reading is available.
fn read_command(
    src: &str,
    primary: Result<(ast::Program, Vec<NamedFd>), String>,
    disabled: &ParserOptions,
) -> Result<Option<Node>, String> {
    let single = |(p, blanked): (ast::Program, Vec<NamedFd>)| match p.complete_commands.as_slice() {
        [] => Ok(None),
        [cc] => Ok(Some(list(cc, src, &blanked))),
        _ => Err("expected one complete command".to_owned()),
    };
    let on = primary.and_then(single);
    if !may_have_compact_negation(src) {
        return on;
    }
    // Restrict an off-only fallback to an actual bang token. A name such
    // as `probe!()` by itself is outside the compact-negation ambiguity.
    let off = parse_disabled(src, disabled, on.is_err(), 0).and_then(|p| single(p).ok().flatten());
    if off.is_none() && !matches!(on, Ok(Some(_))) {
        return on;
    }
    Ok(Some(Node::ExtglobRead {
        disabled: off.map(Box::new),
        enabled: on.ok().flatten().map(Box::new),
    }))
}

/// A negation must parse in the original complete command with extglob off.
/// Brush keeps `$(…)` as word text. Its body must admit the same reading
/// before it or a sibling can supply a negated subshell.
fn parse_disabled(
    src: &str,
    opts: &ParserOptions,
    require_bang: bool,
    depth: usize,
) -> Option<(ast::Program, Vec<NamedFd>)> {
    let tokens = brush_parser::uncached_tokenize_str(src, &opts.tokenizer_options()).ok()?;
    if require_bang && !tokens.windows(2).any(|pair| is_compact_bang(pair, src)) {
        return None;
    }
    let parsed = match brush_parser::parse_tokens(&tokens, opts) {
        Ok(prog) => (prog, Vec::new()),
        Err(err) => without_named_fds(src, err, opts).ok()?,
    };
    if src.contains("$(") {
        check_inline_substitutions(&tokens, opts, depth)?;
    }
    Some(parsed)
}

fn check_inline_substitutions(tokens: &[Token], opts: &ParserOptions, depth: usize) -> Option<()> {
    let mut parts = Vec::new();
    let mut iter = tokens.iter();
    while let Some(t) = iter.next() {
        // Brush queues the delimiter, body, and a zero-width end tag
        // together. A here-document is expanded when executed.
        if matches!(t, Token::Operator(op, _) if op == "<<" || op == "<<-")
            && iter
                .as_slice()
                .get(2)
                .is_some_and(|tag| tag.location().len_bytes() == 0)
        {
            iter.nth(2);
        } else if let Token::Word(raw, _) = t {
            if raw.contains("$(") {
                parts.extend(parse_word(raw)?);
            }
        }
    }
    while let Some(part) = parts.pop() {
        match part {
            Part::CmdSub {
                source,
                read_with_parent: true,
            } => {
                if depth >= crate::MAX_NESTING {
                    return None;
                }
                parse_disabled(&source, opts, false, depth + 1)?;
            }
            Part::Expansion { operands, .. } => {
                for word in operands {
                    parts.extend(word.parts?);
                }
            }
            _ => {}
        }
    }
    Some(())
}

/// A standalone bang against `(`. In `name!()`, the bang is part of a name
/// and turning off extglob for that alone would change an unrelated parse.
fn is_compact_bang(pair: &[Token], src: &str) -> bool {
    let [Token::Word(bang, left), Token::Operator(paren, right)] = pair else {
        return false;
    };
    bang == "!"
        && paren == "("
        && src
            .get(left.end.byte_offset..right.start.byte_offset)
            .is_some_and(joins)
}

/// Whether only `\<newline>` separates two tokens.
fn joins(gap: &str) -> bool {
    gap.is_empty() || gap == "\\\n".repeat(gap.len() / 2)
}

/// The AST of `src`, with the `{var}>…` words [`without_named_fds`] blanked
/// when the first parse fails.
fn parse_ast(src: &str, opts: &ParserOptions) -> Result<(ast::Program, Vec<NamedFd>), String> {
    let mut p = brush_parser::Parser::new(std::io::Cursor::new(src.as_bytes()), opts);
    match p.parse_program() {
        Ok(prog) => Ok((prog, Vec::new())),
        Err(err) => without_named_fds(src, err, opts),
    }
}

/// Most `{var}>…` words one command may hold for [`without_named_fds`].
const MAX_NAMED_FDS: usize = 64;

/// One `{var}>…` word blanked for a parse (see [`without_named_fds`]).
#[derive(Debug)]
struct NamedFd {
    /// Byte offset of the token its operator introduces: the target, the
    /// document's delimiter, the here-string, or the `(` of a process
    /// substitution.
    operand: usize,
    var: FdVar,
}

/// brush-parser's grammar takes only a number before a redirection operator,
/// so a `{var}>out` word after a compound command (`done {fd}<file`) is a
/// syntax error, and after a parse error nothing on the line is judged. Bash
/// reads `{var}` as a redirection's prefix wherever a redirection may stand.
/// So after a parse error the line is parsed once more with every such word
/// blanked. The blank is as long as the word, so every offset holds, and the
/// conversion gives each redirection its variable back ([`redirect`]).
///
/// `Err` keeps the first error: when the line still does not parse, and when
/// bash rejects it as well, because a `{var}>…` word stands where bash
/// requires a word (`{f}> {g}>out`: `{g}>` is a redirection, not a filename).
fn without_named_fds(
    src: &str,
    err: brush_parser::ParseError,
    opts: &ParserOptions,
) -> Result<(ast::Program, Vec<NamedFd>), String> {
    let first = || Err(err.to_string());
    // A `{var}` word ends with `}`, and its operator follows at once (or
    // after a `\<newline>`): without one of these there is nothing to blank.
    if !src.contains("}>") && !src.contains("}<") && !src.contains("}\\\n") {
        return first();
    }
    let toks = brush_parser::uncached_tokenize_str(src, &opts.tokenizer_options())
        .map_err(|_| err.to_string())?;
    let Some(words) = named_fd_words(src, &toks) else {
        return first();
    };
    if words.is_empty() {
        return first();
    }
    let mut text = src.to_owned();
    for (_, span) in &words {
        text.replace_range(span.clone(), &" ".repeat(span.len()));
    }
    let mut p = brush_parser::Parser::new(std::io::Cursor::new(text.as_bytes()), opts);
    let prog = p.parse_program().map_err(|_| err.to_string())?;
    let blanked = words.into_iter().map(|(word, _)| word).collect();
    Ok((prog, blanked))
}

/// The `{var}>…` words of `toks`: an unquoted `{name}` or `{name[subscript]}`
/// word whose redirection operator follows it directly (nothing between but a
/// `\<newline>`), each with the span it takes up in `src`.
///
/// `None` when there are more than [`MAX_NAMED_FDS`], or when one stands
/// where bash requires a word (the target of a redirection, a document's
/// delimiter): bash rejects the whole line then.
fn named_fd_words(src: &str, toks: &[Token]) -> Option<Vec<(NamedFd, Range<usize>)>> {
    /// A redirection operator after which a word must follow.
    fn opens_operand(op: &str) -> bool {
        matches!(op, "<" | ">" | ">>" | "<>" | ">|" | "<&" | ">&" | "<<<" | "<<" | "<<-")
    }
    let mut out = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        let Token::Word(_, loc) = tok else {
            continue;
        };
        let Some(Token::Operator(op, op_loc)) = toks.get(i + 1) else {
            continue;
        };
        let (end, start) = (loc.end.byte_offset, op_loc.start.byte_offset);
        if !op.starts_with(['<', '>']) || !src.get(end..start).is_some_and(joins) {
            continue;
        }
        if i > 0 && matches!(&toks[i - 1], Token::Operator(o, _) if opens_operand(o)) {
            return None;
        }
        let Some(var) = fd_var(&ast::Word::from(tok)) else {
            continue;
        };
        // A process substitution begins at its `(` (`{f}> >(cat)`: the `>` of
        // `>(` is the token right after the operator).
        let mut at = i + 2;
        if matches!(toks.get(at), Some(Token::Operator(o, _)) if o == "<" || o == ">")
            && matches!(toks.get(at + 1), Some(Token::Operator(o, _)) if o == "(")
        {
            at += 1;
        }
        let operand = toks.get(at)?.location().start.byte_offset;
        out.push((NamedFd { operand, var }, loc.start.byte_offset..end));
        if out.len() > MAX_NAMED_FDS {
            return None;
        }
    }
    Some(out)
}

/// Split one raw word into parts. `None` when it does not parse.
pub fn parse_word(raw: &str) -> Option<Vec<Part>> {
    word_parts(raw, None)
}

fn word_parts(raw: &str, context: Option<DoubleQuotedTextKind>) -> Option<Vec<Part>> {
    let pieces = match context {
        Some(kind) => word::parse_double_quoted_text(raw, kind, &ParserOptions::default()),
        None => word::parse(raw, &ParserOptions::default()),
    }
    .ok()?;
    let mut out = Vec::new();
    pieces_into(&pieces, context, &mut out);
    Some(out)
}

/// The literal text `raw` starts with, if it is certain to expand to exactly
/// one word even though its value is unknown. `None` if it might not: an
/// unquoted expansion, glob or brace, or a quoted one that can splat.
pub fn one_word_prefix(raw: &str) -> Option<String> {
    let mut prefix = String::new();
    let mut known = true;
    for p in word::parse(raw, &ParserOptions::default()).ok()? {
        let inner = match &p.piece {
            WordPiece::Text(t) if t.contains(['*', '?', '[', '{']) => return None,
            WordPiece::Text(_)
            | WordPiece::SingleQuotedText(_)
            | WordPiece::AnsiCQuotedText(_)
            | WordPiece::EscapeSequence(_)
            | WordPiece::TildeExpansion(_) => std::slice::from_ref(&p),
            WordPiece::DoubleQuotedSequence(v) | WordPiece::GettextDoubleQuotedSequence(v) => {
                v.as_slice()
            }
            _ => return None,
        };
        for q in inner {
            // `"$@"`, `"${a[@]}"` and indirect `"${!x}"` can be many words.
            if matches!(q.piece, WordPiece::ParameterExpansion(_))
                && raw.get(q.start_index..q.end_index)?.contains(['@', '!'])
            {
                return None;
            }
            let mut piece = Vec::new();
            pieces_into(std::slice::from_ref(q), None, &mut piece);
            match piece.as_slice() {
                [Part::Lit { text, .. }] if known => prefix.push_str(text),
                _ => known = false,
            }
        }
    }
    Some(prefix)
}

fn mk_word(raw: &str) -> Word {
    Word {
        raw: raw.to_owned(),
        parts: parse_word(raw),
    }
}

fn list(l: &ast::CompoundList, src: &str, blanked: &[NamedFd]) -> Node {
    Node::Seq(
        l.0.iter()
            .map(|item| {
                let n = and_or(&item.0, src, blanked);
                match item.1 {
                    ast::SeparatorOperator::Async => Node::Async(Box::new(n)),
                    ast::SeparatorOperator::Sequence => n,
                }
            })
            .collect(),
    )
}

fn and_or(a: &ast::AndOrList, src: &str, blanked: &[NamedFd]) -> Node {
    if a.additional.is_empty() {
        return pipeline(&a.first, src, blanked);
    }
    let v: Vec<(Join, Node)> = a
        .additional
        .iter()
        .map(|x| match x {
            ast::AndOr::And(p) => (Join::And, pipeline(p, src, blanked)),
            ast::AndOr::Or(p) => (Join::Or, pipeline(p, src, blanked)),
        })
        .collect();
    Node::AndOr(Box::new(pipeline(&a.first, src, blanked)), v)
}

fn pipeline(p: &ast::Pipeline, src: &str, blanked: &[NamedFd]) -> Node {
    let node = if p.seq.len() == 1 {
        // A lone command runs in the current shell (`cd x` sticks).
        command(&p.seq[0], src, blanked, true)
    } else {
        // Every stage of a multi-stage pipeline runs in a subshell (no lastpipe).
        Node::Pipeline(
            p.seq
                .iter()
                .enumerate()
                .map(|(i, c)| command(c, src, blanked, i == 0))
                .collect(),
        )
    };
    if p.bang {
        Node::Negated(Box::new(node))
    } else {
        node
    }
}

fn command(c: &Command, src: &str, blanked: &[NamedFd], can_negate: bool) -> Node {
    match c {
        Command::Simple(s) => {
            let parsed = simple(s, src, blanked);
            if can_negate && s.prefix.is_none() {
                compact_glob(parsed)
            } else {
                Node::Simple(parsed)
            }
        }
        Command::Compound(cc, redirs) => {
            let body = compound(cc, src, blanked);
            let redirs = redirs
                .iter()
                .flat_map(|r| &r.0)
                .map(|io| redirect(io, src, blanked));
            redirected(body, redirs.collect())
        }
        Command::Function(f) => {
            let body = compound(&f.body.0, src, blanked);
            let body = match &f.body.1 {
                Some(r) if !r.0.is_empty() => Node::Redirected(
                    Box::new(body),
                    r.0.iter().map(|io| redirect(io, src, blanked)).collect(),
                ),
                _ => body,
            };
            Node::Function(f.fname.value.clone(), Box::new(body))
        }
    }
}

fn redirected(body: Node, redirs: Vec<Redirect>) -> Node {
    if redirs.is_empty() {
        return body;
    }
    // A subshell does its redirections in its own shell: a `{var}>out` of
    // its own does not reach past it.
    match body {
        Node::Child(inner) => Node::Child(Box::new(Node::Redirected(inner, redirs))),
        body => Node::Redirected(Box::new(body), redirs),
    }
}

fn compound(cc: &CC, src: &str, blanked: &[NamedFd]) -> Node {
    match cc {
        CC::Arithmetic(a) => Node::Opaque {
            words: vec![mk_word(&a.expr.value)],
        },
        CC::ExtendedTest(test) => {
            let mut words = Vec::new();
            test_words(&test.expr, &mut words);
            Node::Opaque { words }
        }
        CC::ArithmeticForClause(f) => Node::Cond {
            arms: vec![(list(&f.body.list, src, blanked), true, Fall::No)],
            may_skip: true,
        },
        CC::BraceGroup(b) => list(&b.list, src, blanked),
        CC::Subshell(s) => Node::Child(Box::new(list(&s.list, src, blanked))),
        CC::ForClause(f) => Node::For {
            var: f.variable_name.clone(),
            words: for_words(f, src),
            body: Box::new(list(&f.body.list, src, blanked)),
        },
        CC::CaseClause(c) => {
            // The tested word comes first, for its substitutions.
            let mut v = vec![Node::Opaque {
                words: vec![mk_word(&c.value.value)],
            }];
            let exits_after_match = c
                .cases
                .iter()
                .all(|item| matches!(item.post_action, ast::CaseItemPostAction::ExitCase));
            let mut may_skip = true;
            let arms = c
                .cases
                .iter()
                .map(|item| {
                    let mut matches = item
                        .patterns
                        .iter()
                        .map(|p| case_match(&c.value.value, &p.value));
                    let binding_reachable = !exits_after_match
                        || (may_skip && matches.clone().any(|m| m != Some(false)));
                    may_skip &= !exits_after_match || !matches.any(|m| m == Some(true));
                    let body = item
                        .cmd
                        .as_ref()
                        .map_or(Node::Seq(vec![]), |cmd| list(cmd, src, blanked));
                    let fall = match item.post_action {
                        ast::CaseItemPostAction::ExitCase => Fall::No,
                        ast::CaseItemPostAction::UnconditionallyExecuteNextCaseItem => Fall::Always,
                        ast::CaseItemPostAction::ContinueEvaluatingCases => Fall::Test,
                    };
                    (body, binding_reachable, fall)
                })
                .collect();
            v.push(Node::Cond { arms, may_skip });
            Node::Seq(v)
        }
        CC::IfClause(i) => {
            let mut otherwise = None;
            for e in i.elses.iter().flatten().rev() {
                let then = list(&e.body, src, blanked);
                let arm = match &e.condition {
                    Some(c) => Node::If {
                        condition: Box::new(list(c, src, blanked)),
                        then: Box::new(then),
                        otherwise,
                    },
                    None => then,
                };
                otherwise = Some(Box::new(arm));
            }
            Node::If {
                condition: Box::new(list(&i.condition, src, blanked)),
                then: Box::new(list(&i.then, src, blanked)),
                otherwise,
            }
        }
        CC::WhileClause(w) | CC::UntilClause(w) => Node::Loop {
            condition: Box::new(list(&w.0, src, blanked)),
            body: Box::new(list(&w.1.list, src, blanked)),
            until: matches!(cc, CC::UntilClause(_)),
        },
        CC::Coprocess(c) => Node::Child(Box::new(command(&c.body, src, blanked, false))),
    }
}

/// The parser represents both an empty `in` list and implicit positional
/// parameters as `None`. Recover the distinction from the parsed header.
fn for_words(f: &ast::ForClauseCommand, src: &str) -> Option<Vec<Word>> {
    if let Some(values) = &f.values {
        return Some(values.iter().map(|w| mk_word(&w.value)).collect());
    }
    let header = src.get(f.loc.start.byte_offset..f.body.loc.start.byte_offset)?;
    let tokens =
        brush_parser::uncached_tokenize_str(header, &ParserOptions::default().tokenizer_options())
            .ok()?;
    tokens
        .iter()
        .filter_map(|token| match token {
            Token::Word(word, _) => Some(word.as_str()),
            _ => None,
        })
        .nth(2)
        .filter(|word| *word == "in")
        .map(|_| Vec::new())
}

/// Mandatory matches for a catch-all or an exact plain word. When the plain
/// words differ only in case, `nocasematch` can decide the outcome.
fn case_match(value: &str, pattern: &str) -> Option<bool> {
    let plain = |word: &str| word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if pattern == "*" || (value == pattern && plain(value)) {
        Some(true)
    } else if plain(value) && plain(pattern) && !value.eq_ignore_ascii_case(pattern) {
        Some(false)
    } else {
        None
    }
}

fn test_words(expr: &ast::ExtendedTestExpr, out: &mut Vec<Word>) {
    use ast::ExtendedTestExpr::*;
    match expr {
        And(left, right) | Or(left, right) => {
            test_words(left, out);
            test_words(right, out);
        }
        Not(inner) | Parenthesized(inner) => test_words(inner, out),
        UnaryTest(_, word) => out.push(mk_word(&word.value)),
        BinaryTest(_, left, right) => {
            out.push(mk_word(&left.value));
            out.push(mk_word(&right.value));
        }
    }
}

fn simple(s: &ast::SimpleCommand, src: &str, blanked: &[NamedFd]) -> Simple {
    let mut out = Simple::default();
    for it in s.prefix.iter().flat_map(|p| p.0.iter()) {
        item(it, &mut out, src, blanked);
    }
    let suffix: &[Item] = s.suffix.as_ref().map_or(&[], |s| s.0.as_slice());
    let mut rest = suffix;
    if let Some(w) = &s.word_or_name {
        let named = match rest.first() {
            Some(Item::IoRedirect(io)) => named_fd(w, io, src, blanked),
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
            (Item::Word(w), Some(Item::IoRedirect(io))) => named_fd(w, io, src, blanked),
            _ => None,
        };
        match named {
            Some(r) => {
                out.redirects.push(r);
                i += 1;
            }
            None => item(it, &mut out, src, blanked),
        }
        i += 1;
    }
    out
}

fn compact_glob(mut simple: Simple) -> Node {
    let [word] = simple.words.as_mut_slice() else {
        return Node::Simple(simple);
    };
    if !word.raw.starts_with("!(") || !word.raw.ends_with(')') {
        return Node::Simple(simple);
    }
    // Substitutions in the glob and redirects still run. Its matches are
    // unknown, so the pattern itself cannot name a literal command.
    if let Some(parts) = &mut word.parts {
        parts.push(Part::Opaque);
    }
    Node::GlobCommand(simple)
}

fn item(it: &Item, out: &mut Simple, src: &str, blanked: &[NamedFd]) {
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
        Item::IoRedirect(io) => out.redirects.push(redirect(io, src, blanked)),
        Item::ProcessSubstitution(kind, sub) => {
            let output = matches!(kind, ast::ProcessSubstitutionKind::Write);
            out.procsubs.push(ProcessSubstitution {
                node: list(&sub.list, src, blanked),
                output,
            });
            // Keep its place in argv: `cp <(cmd) dest` has two operands.
            out.words.push(Word {
                raw: "<(…)".to_owned(),
                parts: Some(vec![Part::Opaque]),
            });
        }
    }
}

/// Use the explicit left-hand fd, or the default for this operator.
fn redirect_fd(fd: Option<i32>, kind: &K) -> i32 {
    fd.unwrap_or(match kind {
        K::Read | K::ReadAndWrite | K::DuplicateInput => 0,
        _ => 1,
    })
}

/// `-` closes the descriptor. A move strips the suffix written in the
/// original operand before interpreting the expanded descriptor number.
pub(crate) fn dup_from(s: &str, move_source: bool) -> Option<Option<i32>> {
    let digits = if move_source {
        s.strip_suffix('-')?
    } else if s == "-" {
        return Some(None);
    } else {
        s
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Some(digits.parse().ok()?))
}

/// `{f}>out`: the redirection `io` with the variable its fd goes to, when
/// `w` is bash's `{var}` word for it. `None` when `w` is an ordinary word.
fn named_fd(w: &ast::Word, io: &R, src: &str, blanked: &[NamedFd]) -> Option<Redirect> {
    if !matches!(io, R::File(None, ..) | R::HereDocument(None, ..) | R::HereString(None, _))
        || !abuts(w, src)
    {
        return None;
    }
    // `io` is `w`'s own redirection: it is not one of the blanked words'.
    Some(Redirect::NamedFd {
        var: fd_var(w)?,
        inner: Box::new(redirect_of(io, src, blanked)),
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
    let pieces = word::parse(raw, &ParserOptions::default()).ok()?;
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

fn redirect(io: &R, src: &str, blanked: &[NamedFd]) -> Redirect {
    // A `{var}>out` blanked for the parse: give the redirection its variable.
    match operand_offset(io).and_then(|at| blanked.iter().find(|n| n.operand == at)) {
        Some(n) => Redirect::NamedFd {
            var: n.var.clone(),
            inner: Box::new(redirect_of(io, src, blanked)),
        },
        None => redirect_of(io, src, blanked),
    }
}

/// Where the operand of `io` starts in the source, for matching it with the
/// `{var}>…` word before its operator ([`redirect`]). `None` where there is
/// none to match: `&>`, and the `2>&1` brush adds to a stage of `|&`.
fn operand_offset(io: &R) -> Option<usize> {
    let start = |w: &ast::Word| w.loc.as_ref().map(|l| l.start.byte_offset);
    match io {
        R::File(_, _, T::Filename(w) | T::Duplicate(w)) => start(w),
        R::File(_, _, T::ProcessSubstitution(_, sub)) => Some(sub.loc.start.byte_offset),
        R::File(_, _, T::Fd(_)) | R::OutputAndError(..) => None,
        R::HereDocument(_, h) => start(&h.here_end),
        R::HereString(_, w) => start(w),
    }
}

fn redirect_of(io: &R, src: &str, blanked: &[NamedFd]) -> Redirect {
    match io {
        R::File(fd, kind, target) => match target {
            T::Fd(n) => Redirect::FdDup {
                to: redirect_fd(*fd, kind),
                from: Some(*n),
                close_from: false,
            },
            T::ProcessSubstitution(sub_kind, sub) => Redirect::ProcSub {
                fd: redirect_fd(*fd, kind),
                node: Box::new(list(&sub.list, src, blanked)),
                output: matches!(sub_kind, ast::ProcessSubstitutionKind::Write),
            },
            T::Filename(w) | T::Duplicate(w) => {
                let op = match kind {
                    K::Write | K::Clobber => RedirectOp::Write,
                    K::Append => RedirectOp::Append,
                    K::ReadAndWrite => RedirectOp::ReadWrite,
                    K::Read => RedirectOp::Read,
                    K::DuplicateInput | K::DuplicateOutput => {
                        let move_source = w.value != "-" && w.value.ends_with('-');
                        if let Some(from) = dup_from(&w.value, move_source) {
                            return Redirect::FdDup {
                                to: redirect_fd(*fd, kind),
                                from,
                                close_from: move_source,
                            };
                        }
                        return Redirect::DupWord {
                            fd: *fd,
                            output: matches!(kind, K::DuplicateOutput),
                            target: mk_word(&w.value),
                            move_source,
                        };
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
                RedirectOp::AppendBoth
            } else {
                RedirectOp::WriteBoth
            },
            target: mk_word(&w.value),
        },
        R::HereString(fd, w) => Redirect::HereString {
            fd: *fd,
            word: mk_word(&w.value),
        },
        R::HereDocument(fd, h) => {
            let body_parts = if h.requires_expansion {
                word_parts(&h.doc.value, Some(DoubleQuotedTextKind::HereDoc))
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

fn pieces_into(
    pieces: &[word::WordPieceWithSource],
    context: Option<DoubleQuotedTextKind>,
    out: &mut Vec<Part>,
) {
    let quoted = context.is_some();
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
                pieces_into(v, Some(DoubleQuotedTextKind::WordInDoubleQuotes), out)
            }
            WordPiece::TildeExpansion(t) => out.push(match t {
                TildeExpr::Home => Part::Tilde(None),
                TildeExpr::UserHome(u) => Part::Tilde(Some(u.clone())),
                // `~+`, `~-` and `~N` name the directory stack.
                _ => Part::Opaque,
            }),
            WordPiece::CommandSubstitution(s) => out.push(Part::CmdSub {
                source: s.clone(),
                read_with_parent: !matches!(context, Some(DoubleQuotedTextKind::HereDoc)),
            }),
            WordPiece::BackquotedCommandSubstitution(s) => out.push(Part::CmdSub {
                source: s.clone(),
                read_with_parent: false,
            }),
            WordPiece::ArithmeticExpression(a) => {
                out.push(arithmetic_operands(a, None));
            }
            WordPiece::ParameterExpansion(pe) => out.push(param(pe, context)),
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

/// Keep operand boundaries and quote context. Only operands that might hold
/// a substitution need a second word parse.
fn with_operands<'a>(
    value: Part,
    operands: impl IntoIterator<Item = &'a str>,
    context: Option<DoubleQuotedTextKind>,
) -> Part {
    let words: Vec<_> = operands
        .into_iter()
        .filter(|raw| raw.contains("$(") || raw.contains('`'))
        .map(|raw| Word {
            raw: raw.to_owned(),
            parts: word_parts(raw, context),
        })
        .collect();
    if words.is_empty() {
        value
    } else {
        let value_from = match value {
            Part::VarOr { name, .. } => Some(name),
            _ => None,
        };
        Part::Expansion {
            value_from,
            operands: words,
        }
    }
}

fn arithmetic_operands(
    first: &ast::UnexpandedArithmeticExpr,
    second: Option<&ast::UnexpandedArithmeticExpr>,
) -> Part {
    // Arithmetic expands dollar and backtick substitutions even between
    // single quotes. As in a here-doc body, quote characters are ordinary.
    let values = std::iter::once(first)
        .chain(second)
        .map(|e| e.value.as_str());
    with_operands(Part::Opaque, values, Some(DoubleQuotedTextKind::HereDoc))
}

fn param(pe: &PE, context: Option<DoubleQuotedTextKind>) -> Part {
    let default_context = context.map(|kind| match kind {
        DoubleQuotedTextKind::HereDoc | DoubleQuotedTextKind::WordInHereDocOrPrompt => {
            DoubleQuotedTextKind::WordInHereDocOrPrompt
        }
        _ => DoubleQuotedTextKind::WordInDoubleQuotes,
    });
    match pe {
        PE::Parameter {
            parameter: Parameter::Named(name),
            indirect: false,
        } => Part::Var(name.clone(), context.is_some()),
        PE::UseDefaultValues {
            parameter,
            indirect,
            default_value,
            ..
        }
        | PE::AssignDefaultValues {
            parameter,
            indirect,
            default_value,
            ..
        } => {
            let value = match (parameter, indirect) {
                (Parameter::Named(name), false) => Part::VarOr {
                    name: name.clone(),
                    default: default_value.clone(),
                },
                _ => Part::Opaque,
            };
            with_operands(value, default_value.as_deref(), default_context)
        }
        PE::UseAlternativeValue {
            alternative_value: operand,
            ..
        }
        | PE::IndicateErrorIfNullOrUnset {
            error_message: operand,
            ..
        } => with_operands(Part::Opaque, operand.as_deref(), default_context),
        PE::RemoveSmallestSuffixPattern { pattern, .. }
        | PE::RemoveLargestSuffixPattern { pattern, .. }
        | PE::RemoveSmallestPrefixPattern { pattern, .. }
        | PE::RemoveLargestPrefixPattern { pattern, .. }
        | PE::UppercaseFirstChar { pattern, .. }
        | PE::UppercasePattern { pattern, .. }
        | PE::LowercaseFirstChar { pattern, .. }
        | PE::LowercasePattern { pattern, .. } => {
            with_operands(Part::Opaque, pattern.as_deref(), None)
        }
        PE::ReplaceSubstring {
            pattern,
            replacement,
            ..
        } => with_operands(
            Part::Opaque,
            std::iter::once(pattern.as_str()).chain(replacement.as_deref()),
            None,
        ),
        PE::Substring { offset, length, .. } => arithmetic_operands(offset, length.as_ref()),
        // The other forms (`${#x}`, `${!x}`, …) have no word operand.
        _ => Part::Opaque,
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
        assert_eq!(
            parse_word("$(pwd)").unwrap(),
            vec![Part::CmdSub {
                source: "pwd".into(),
                read_with_parent: true
            }]
        );
    }

    #[test]
    fn heredoc_body_and_quoting() {
        let Node::Program(v) = parse_program("cat <<'EOF'\nhi $X\nEOF\n").unwrap() else {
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
            Redirect::DupWord { fd, target, .. } => format!("{fd:?}Dup{}", target.raw),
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
        let Node::Program(v) = parse_program(src).unwrap() else {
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
            Some([Part::CmdSub { source, .. }]) if source == "printf 0"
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

    #[test]
    fn a_here_string_keeps_its_fd() {
        for (src, want) in [
            ("bash 10<<<word", &["Some(10)<<<word"][..]),
            ("bash 0<<<word", &["Some(0)<<<word"][..]),
            ("bash <<<word", &["None<<<word"][..]),
            ("10<<<'a b' cmd arg", &["Some(10)<<<'a b'"][..]),
            ("cmd 1<<<word 2<<<other", &["Some(1)<<<word", "Some(2)<<<other"][..]),
        ] {
            let (_, _, r) = shape(src);
            assert_eq!(r, *want, "{src:?}");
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
                &["NoneWriteBoth/dev/null"],
            ),
            ("{f}&>>/dev/null cmd", &["{f}", "cmd"], &["NoneAppendBoth/dev/null"]),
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

#[cfg(test)]
mod named_fd_tests {
    use super::*;

    /// A redirection's shape: a named fd as `{var}` around its redirection.
    fn redir(r: &Redirect) -> String {
        match r {
            Redirect::NamedFd { var, inner } => {
                let sub = var
                    .subscript
                    .as_ref()
                    .map_or(String::new(), |s| format!("[{}]", s.raw));
                format!("{{{}{sub}}}{}", var.name, redir(inner))
            }
            Redirect::File { fd, op, target } => format!("{fd:?}{op:?}{}", target.raw),
            Redirect::DupWord { fd, target, .. } => format!("{fd:?}dup{}", target.raw),
            Redirect::FdDup { to, .. } => format!("dup({to})"),
            Redirect::HereDoc {
                fd, expand, body, ..
            } => format!("{fd:?}<<{expand:?}:{:?}", body.trim_end()),
            Redirect::HereString { word, .. } => format!("<<<{}", word.raw),
            Redirect::ProcSub { output, .. } => format!("procsub({output})"),
        }
    }

    /// A node's shape: a subshell as `( … )`, a group with its redirections
    /// as `{ …; }`.
    fn render(n: &Node) -> String {
        match n {
            Node::Simple(s) => {
                let mut out = s
                    .words
                    .iter()
                    .map(|w| w.raw.clone())
                    .collect::<Vec<_>>()
                    .join(" ");
                for r in &s.redirects {
                    out.push(' ');
                    out.push_str(&redir(r));
                }
                out
            }
            Node::Program(v) | Node::Seq(v) => v.iter().map(render).collect::<Vec<_>>().join("; "),
            Node::Child(c) => format!("({})", render(c)),
            Node::Redirected(body, rs) => {
                let rs: Vec<String> = rs.iter().map(redir).collect();
                format!("{{ {}; }} {}", render(body), rs.join(" "))
            }
            Node::Function(name, body) => format!("{name}() {}", render(body)),
            Node::For { var, body, .. } => format!("for {var} {}", render(body)),
            Node::Cond { arms, .. } => format!(
                "cond({})",
                arms.iter()
                    .map(|(arm, ..)| render(arm))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Node::If {
                condition,
                then,
                otherwise,
            } => {
                let mut arms = render(then);
                if let Some(otherwise) = otherwise {
                    arms.push_str("; ");
                    arms.push_str(&render(otherwise));
                }
                format!("{}; cond({arms})", render(condition))
            }
            Node::Loop {
                condition, body, ..
            } => {
                format!("{}; cond({})", render(condition), render(body))
            }
            Node::Opaque { .. } => "opaque".to_string(),
            other => format!("{other:?}").chars().take(30).collect::<String>(),
        }
    }

    fn shape(src: &str) -> String {
        render(&parse_program(src).unwrap_or_else(|e| panic!("{src:?}: {e}")))
    }

    /// The commands of `src`, which holds one complete command.
    fn commands(src: &str) -> Vec<Node> {
        let Node::Program(v) = parse_program(src).unwrap_or_else(|e| panic!("{src:?}: {e}")) else {
            panic!()
        };
        let [Node::Seq(v)] = v.as_slice() else {
            panic!("{v:?}")
        };
        v.clone()
    }

    fn named(n: &Node) -> &Redirect {
        let Node::Redirected(_, rs) = n else {
            panic!("{n:?}")
        };
        let [r] = rs.as_slice() else { panic!("{rs:?}") };
        r
    }

    /// loom-guard#59: brush-parser takes only a number before a redirection
    /// operator, so a `{var}>out` word after a compound command was a syntax
    /// error. The line is now parsed again with the word blanked, and the
    /// redirection gets the variable back.
    #[test]
    fn a_named_fd_word_after_a_compound_command_is_part_of_its_redirection() {
        for (src, want) in [
            ("{ :; } {f}>/dev/null; echo hi", "{ :; } {f}NoneWrite/dev/null; echo hi"),
            (
                "while false; do :; done {fd}</dev/null; echo hi",
                "{ false; cond(:); } {fd}NoneRead/dev/null; echo hi",
            ),
            ("until true; do :; done {fd}<file", "{ true; cond(:); } {fd}NoneReadfile"),
            ("for i in 1; do :; done {fd}>>out", "{ for i :; } {fd}NoneAppendout"),
            (
                "if false; then :; elif true; then :; else :; fi {fd}>|out",
                "{ false; cond(:; true; cond(:; :)); } {fd}NoneWriteout",
            ),
            (
                "case $x in x) : ;; y) : ;; esac {fd}<>out",
                "{ opaque; cond(:; :); } {fd}NoneReadWriteout",
            ),
            ("( :; ){f}>out", "({ :; } {f}NoneWriteout)"),
            ("( :; ) {f}>out", "({ :; } {f}NoneWriteout)"),
            ("function g { :; } {fd}>out", "g() { :; } {fd}NoneWriteout"),
            ("f() { :; } {f}<<'EOF'\nbody\nEOF\n", "f() { :; } {f}None<<false:\"body\""),
            ("{ :; } {f}\\\n>/dev/null", "{ :; } {f}NoneWrite/dev/null"),
            ("{ :; } {f}>\\\n/dev/null", "{ :; } {f}NoneWrite/dev/null"),
            ("{ :; } {f}>\t/dev/null", "{ :; } {f}NoneWrite/dev/null"),
            ("{ :; } {f}>&2", "{ :; } {f}dup(1)"),
            ("{ :; } {f}<<<word", "{ :; } {f}<<<word"),
            ("{ :; } {f}> >(cat)", "{ :; } {f}procsub(true)"),
            ("{ :; } {f}< <(cat)", "{ :; } {f}procsub(false)"),
            (
                "{ :; } {a}>/dev/null {b}</dev/null; echo hi",
                "{ :; } {a}NoneWrite/dev/null {b}NoneRead/dev/null; echo hi",
            ),
            ("(( 1 )) {f}>out", "{ opaque; } {f}NoneWriteout"),
        ] {
            assert_eq!(shape(src), want, "{src:?}");
        }
        let v = commands("{ :; } {f}>out");
        let Redirect::NamedFd { var, inner } = named(&v[0]) else {
            panic!()
        };
        assert_eq!(var.name, "f");
        assert!(var.subscript.is_none());
        assert!(matches!(
            inner.as_ref(),
            Redirect::File {
                fd: None,
                op: RedirectOp::Write,
                target
            } if target.raw == "out"
        ));
        // A subshell does the redirection in its own shell.
        let v = commands("( :; ) {f}>out");
        let Node::Child(c) = &v[0] else {
            panic!("{v:?}")
        };
        assert!(matches!(named(c), Redirect::NamedFd { var, .. } if var.name == "f"));
        // `{arr[sub]}`: the subscript is a word of its own, with its
        // substitution.
        let v = commands("{ :; } {arr[$(printf 0)]}>out");
        let Redirect::NamedFd { var, .. } = named(&v[0]) else {
            panic!()
        };
        assert_eq!(var.name, "arr");
        assert_eq!(var.subscript.as_ref().map(|s| s.raw.as_str()), Some("$(printf 0)"));
        assert!(matches!(
            var.subscript.as_ref().unwrap().parts.as_deref(),
            Some([Part::CmdSub { source, .. }]) if source == "printf 0"
        ));
    }

    /// loom-guard#59: on a line parsed again, a `{var}` word of a simple
    /// command is the redirection bash reads too.
    #[test]
    fn a_named_fd_word_of_a_simple_command_on_such_a_line_is_a_redirection() {
        for (src, want) in [
            (
                "{ :; } {g}>out; cmd {f}>err",
                "{ :; } {g}NoneWriteout; cmd {f}NoneWriteerr",
            ),
            (
                "{ :; } {g}>out; {f}>err cmd",
                "{ :; } {g}NoneWriteout; cmd {f}NoneWriteerr",
            ),
            (
                "{ :; } {g}>out; bash {f}<<'EOF'\necho hi\nEOF\n",
                "{ :; } {g}NoneWriteout; bash {f}None<<false:\"echo hi\"",
            ),
            // Only a redirection's own word: inside a document, a string,
            // or apart from its operator, `{g}` is text.
            (
                "{ :; } {f}>out; cat <<'EOF'\n{g}>y\nEOF\necho '{h}>z' \"{i}>w\" {j}>v",
                "{ :; } {f}NoneWriteout; cat None<<false:\"{g}>y\"; echo '{h}>z' \"{i}>w\" {j}NoneWritev",
            ),
        ] {
            assert_eq!(shape(src), want, "{src:?}");
        }
        // The same reading as on a line that parses at once (#57).
        assert_eq!(shape("cmd {f}>err"), "cmd {f}NoneWriteerr");
    }

    /// loom-guard#59: bash rejects these lines itself (checked on bash
    /// 5.2.21), so the first parse error stands. So do lines that fail for
    /// another reason.
    #[test]
    fn brace_words_bash_rejects_keep_the_parse_error() {
        for src in [
            "{ :; } {f}> {g}>out",
            "{ :; } {f}<<{g}>x\nbody\n{g}>x\n",
            "{ :; } {f}>out; if; then",
            "{ :; } {f} >out",
            "{ :; } {f}\n>/dev/null",
            "{ :; } {f}&>/dev/null",
            "{ :; } \"{f}\">out",
            "{ :; } {f}>(cat)",
            "{fd}</dev/null while true; do :; done",
            "{ :; } {f}>out; cat <<'EOF'\n{g}>y",
        ] {
            assert!(parse_program(src).is_err(), "{src:?}");
        }
        // More of them than the retry reads: the first parse error stands.
        let many: String = (0..=MAX_NAMED_FDS)
            .map(|i| format!("{{v{i}}}>/dev/null "))
            .collect();
        assert!(parse_program(&format!("{{ :; }} {many}")).is_err());
        // A simple command parses at once, so it needs no retry.
        let v = commands(&format!("{many}cmd"));
        let [Node::Simple(s)] = v.as_slice() else {
            panic!("{v:?}")
        };
        assert_eq!(s.words.len(), 1);
        assert_eq!(s.redirects.len(), MAX_NAMED_FDS + 1);
        // One fewer is read.
        let fewer = many.replace("{v0}>/dev/null ", "");
        let want: String = (1..=MAX_NAMED_FDS)
            .map(|i| format!("{{v{i}}}NoneWrite/dev/null "))
            .collect();
        assert_eq!(shape(&format!("{{ :; }} {fewer}")), format!("{{ :; }} {}", want.trim_end()));
    }

    /// A redirected subshell does its redirections in its own shell.
    #[test]
    fn a_redirected_subshell_is_a_subshell_of_the_redirected_body() {
        assert_eq!(shape("( echo ) >out"), "({ echo; } NoneWriteout)");
        assert_eq!(shape("( echo ) 2>&1 </dev/null"), "({ echo; } dup(2) NoneRead/dev/null)");
        assert_eq!(shape("{ echo; } >out"), "{ echo; } NoneWriteout");
        assert_eq!(shape("coproc c { echo; } >out"), "({ echo; } NoneWriteout)");
    }
}
