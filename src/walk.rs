//! The walk: from a parsed program to every simple command that would run.
//!
//! Each [`Invocation`] carries its argv (after peeling launchers such as
//! `sudo`, `env`, `timeout`, `xargs`), its write targets and its effective
//! cwd. The walk follows the shell's own scoping:
//!
//! - a `cd` in a list changes the cwd of what follows it; a `cd` in a
//!   subshell, pipeline stage or background job (`&`) does not;
//! - what a branch that may not run changes (`a && cd x`, an `if` arm, a loop
//!   body) is uncertain afterwards, so it becomes unknown;
//! - a `cd` to a directory that does not exist (and was not created earlier in
//!   the same command) fails and leaves the cwd alone, as does a `cd` whose
//!   redirect fails;
//! - a `cd` to a path that exists but is not a directory the process can
//!   enter (`/dev/null`, a file, a directory it may not search) fails too:
//!   the cwd stays, and in an `&&`/`||` chain the operator decides what runs;
//! - a function body is judged where it is called, with the caller's cwd, and
//!   a `return` in it ends the invocation there: what follows never runs,
//!   and the caller goes on in what that path left, by the status it left
//!   with, so a continuation joined by `&&`, by `||` or an `if` arm sees only
//!   that, and a later command either.
//!
//! String payloads that the shell would run (`bash -c '…'`, `eval …`, a
//! heredoc fed to `sh`, `echo … | bash`, `ssh host '…'`, a script written by a
//! heredoc earlier in the same command and then run) are parsed again, to a
//! bounded depth.
//!
//! A word built from something the walk cannot know (an unset variable, a
//! command substitution's output) stays unresolved. If that word can vanish
//! from a `cd`, the walker also checks possible directories in log mode,
//! within one budget for the evaluation.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::parse::{
    self, ExpansionValue, Fall, Join, Node, Part, Redirect, RedirectOp, Simple, Word,
};
use crate::repo;

/// Deepest nesting of re-parsed payloads and function calls.
const MAX_DEPTH: usize = 8;
/// Most `for` values walked one by one.
const MAX_FOR_VALUES: usize = 8;
/// Most distinct possible stdin texts kept at a control-flow join.
const MAX_STDIN_TEXTS: usize = 8;

/// One argument word after expansion, as far as the walk can take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// The expanded text, or `None` when part of it is unknown.
    pub text: Option<String>,
    /// The raw word as written.
    pub raw: String,
    /// Holds an unquoted glob character (`*`, `?`, `[`).
    pub glob: bool,
    /// Unknown, and nothing but unquoted expansions: bash may drop the word.
    pub may_vanish: bool,
}

impl Arg {
    pub fn lit(s: &str) -> Self {
        Arg {
            text: Some(s.to_owned()),
            raw: s.to_owned(),
            glob: false,
            may_vanish: false,
        }
    }

    pub fn unknown(raw: &str) -> Self {
        Arg {
            text: None,
            raw: raw.to_owned(),
            glob: false,
            may_vanish: false,
        }
    }

    /// The resolved text, if known.
    pub fn as_str(&self) -> Option<&str> {
        self.text.as_deref()
    }

    /// Resolved and equal to `s`.
    pub fn is(&self, s: &str) -> bool {
        self.text.as_deref() == Some(s)
    }

    /// Looks like an option: resolved text, or else the raw word, starts
    /// with `-` (`--repo="$X"` is an option even though `$X` is unknown).
    pub fn is_option(&self) -> bool {
        match self.as_str() {
            Some(t) => t.starts_with('-') && t.len() > 1,
            None => self.raw.starts_with('-'),
        }
    }
}

/// Text fed to a command's stdin that the guard can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stdin {
    /// A heredoc or here-string body, or the literal output of an
    /// `echo`/`printf` stage piped in.
    Text(String),
    /// The walker cannot read the input text, including when the fd is closed.
    Unknown,
    /// Several inputs can reach this reader. An untracked input is possible
    /// when a path has no binding or exceeds the limit on retained texts.
    Alternatives { texts: Vec<String>, unknown: bool },
}

impl Stdin {
    pub(crate) fn texts(&self) -> &[String] {
        match self {
            Self::Text(text) => std::slice::from_ref(text),
            Self::Unknown => &[],
            Self::Alternatives { texts, .. } => texts,
        }
    }

    pub(crate) fn has_unknown(&self) -> bool {
        matches!(self, Self::Unknown | Self::Alternatives { unknown: true, .. })
    }

    fn join(inputs: impl IntoIterator<Item = Option<Self>>) -> Option<Self> {
        let mut inputs = inputs.into_iter();
        let first = inputs.next()?;
        // Most joins leave stdin alone. Avoid collecting text in that case.
        let Some(second) = inputs.find(|input| input != &first) else {
            return first;
        };
        let mut texts = Vec::new();
        let mut unknown = false;
        for input in [first, second].into_iter().chain(inputs) {
            unknown |= input.as_ref().is_none_or(Self::has_unknown);
            for text in input.iter().flat_map(Self::texts) {
                if !texts.contains(text) {
                    if texts.len() < MAX_STDIN_TEXTS {
                        texts.push(text.clone());
                    } else {
                        unknown = true;
                    }
                }
            }
        }
        if texts.is_empty() {
            Some(Self::Unknown)
        } else if texts.len() == 1 && !unknown {
            texts.pop().map(Self::Text)
        } else {
            Some(Self::Alternatives { texts, unknown })
        }
    }
}

/// The input on a descriptor and the pipeline stages it can read from.
#[derive(Clone, Debug, Default)]
struct InputBinding {
    value: Option<Stdin>,
    /// Sorted, distinct command names of all reachable producers.
    producers: Vec<String>,
}

impl InputBinding {
    fn redirected(value: Stdin) -> Self {
        Self {
            value: Some(value),
            producers: Vec::new(),
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.value = Stdin::join([self.value, other.value]);
        if self.producers.is_empty() {
            self.producers = other.producers;
        } else if !other.producers.is_empty() && self.producers != other.producers {
            self.producers.extend(other.producers);
            self.producers.sort_unstable();
            self.producers.dedup();
        }
        self
    }
}

type Descriptors = HashMap<i32, InputBinding>;

fn join_descriptors(exits: impl IntoIterator<Item = Descriptors>) -> Descriptors {
    exits
        .into_iter()
        .reduce(|mut left, mut right| {
            for (fd, input) in &mut left {
                *input = std::mem::take(input).merge(right.remove(fd).unwrap_or_default());
            }
            // A descriptor absent on one path has an untracked input there.
            left.extend(
                right
                    .into_iter()
                    .map(|(fd, input)| (fd, InputBinding::default().merge(input))),
            );
            left
        })
        .unwrap_or_default()
}

/// Where control goes after a command: on to what follows it in the
/// enclosing sequence, or back to the caller of the function it is in.
#[derive(Debug, Default)]
struct Flow {
    /// Control reaches what follows in the enclosing sequence, in the scope
    /// that was walked, with the status of the command that ran last.
    falls: bool,
    /// That status, when the walk knows it.
    status: Option<bool>,
    /// The target of a `cd` that cannot be entered, when its failure is the
    /// status of the last command that ran in this shell.
    failed_cd: Option<String>,
    /// A `return` ended the function's invocation (a sourced file's) with
    /// this status, `None` when the walk cannot tell, in this scope.
    returns: Vec<(Option<bool>, Scope)>,
    /// The scope on success and on failure when they differ, as after a
    /// function call whose body returned early. The walked scope then holds
    /// both; `None` for a status that cannot happen.
    by_status: Option<ByStatus>,
}

/// A scope for each status of an exit. Boxed: the walk recurses through
/// deeply nested syntax, and these would be on its stack at every level.
#[derive(Debug, Default)]
struct ByStatus {
    success: Option<Box<Scope>>,
    failure: Option<Box<Scope>>,
}

impl Flow {
    /// Control goes on, with this status (`None`: the walk cannot tell).
    fn on(status: Option<bool>) -> Self {
        Flow {
            falls: true,
            status,
            ..Self::default()
        }
    }

    /// This command, then the next one in its sequence. The caller walks
    /// the next one only while control goes on.
    fn then(mut self, next: Flow) -> Flow {
        self.returns.extend(next.returns);
        Flow {
            returns: self.returns,
            ..next
        }
    }

    /// The scope left on finishing with this status: `None` when it cannot.
    fn scope_on(&self, success: bool, sc: &Scope) -> Option<Box<Scope>> {
        if let Some(b) = &self.by_status {
            return if success { &b.success } else { &b.failure }.clone();
        }
        (self.falls && self.status != Some(!success)).then(|| Box::new(sc.clone()))
    }

    /// Apply `f` to each scope an exit leaves behind, but the walked one.
    fn at_exits(&mut self, f: impl Fn(&mut Scope)) {
        for (_, s) in &mut self.returns {
            f(s);
        }
        if let Some(b) = &mut self.by_status {
            for s in [&mut b.success, &mut b.failure].into_iter().flatten() {
                f(s);
            }
        }
    }
}

/// The scope at each status of an `&&`/`||` chain's exit, or of either of
/// two commands (an `if`'s branches, a function's candidate bodies).
#[derive(Debug, Default)]
struct Exits {
    /// Where control goes on from here with this status: `None` when it
    /// cannot (a `return` may still end the function here).
    success: Option<Box<Scope>>,
    failure: Option<Box<Scope>>,
    /// A `return` inside ended the enclosing function, with this status
    /// and in this scope.
    returns: Vec<(Option<bool>, Scope)>,
    /// An exit's scope depends on the status, so the walked scope alone
    /// does not describe them.
    split: bool,
    /// A `cd` that cannot be entered failed last, as [`Flow::failed_cd`].
    failed_cd: Option<String>,
}

/// Both scopes, where each is reachable; otherwise the one that is.
fn join_scope(a: Option<Box<Scope>>, b: Option<Box<Scope>>) -> Option<Box<Scope>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(Box::new(x.joined(*y))),
        (x, y) => x.or(y),
    }
}

/// The one status a `return` may have left with, when the walk knows it.
fn return_status(returns: &[(Option<bool>, Scope)]) -> Option<bool> {
    let first = returns.first()?.0?;
    returns
        .iter()
        .all(|(s, _)| *s == Some(first))
        .then_some(first)
}

impl Exits {
    /// A command walked in `scope`, which is where it goes on from.
    fn of(flow: Flow, scope: &Scope) -> Self {
        Exits {
            success: flow.scope_on(true, scope),
            failure: flow.scope_on(false, scope),
            returns: flow.returns,
            split: flow.by_status.is_some(),
            failed_cd: flow.falls.then_some(flow.failed_cd).flatten(),
        }
    }

    /// Something invoked in this shell (a function's body, a sourced file),
    /// walked in `scope`: its `return`s are how else it finishes, and the
    /// caller goes on in what each left.
    fn invocation(flow: Flow, scope: &Scope) -> Self {
        let mut e = Self::of(flow, scope);
        e.split |= !e.returns.is_empty();
        for (status, s) in std::mem::take(&mut e.returns) {
            if status != Some(false) {
                e.success = join_scope(e.success.take(), Some(Box::new(s.clone())));
            }
            if status != Some(true) {
                e.failure = join_scope(e.failure.take(), Some(Box::new(s)));
            }
        }
        e
    }

    /// `… && next`: it runs only on success, so what the chain had already
    /// left on failure it still leaves when `next` fails another way.
    fn and(&mut self, next: Self) {
        let earlier = self.failure.is_some();
        let Exits {
            success,
            failure,
            returns,
            split,
            failed_cd,
        } = next;
        let same_cd = self.failed_cd == failed_cd;
        self.success = success;
        self.failure = join_scope(self.failure.take(), failure);
        self.absorb(returns, split, failed_cd);
        if earlier && !same_cd {
            self.failed_cd = None;
        }
    }

    /// `… || next`: it runs only on failure.
    fn or(&mut self, next: Self) {
        let Exits {
            success,
            failure,
            returns,
            split,
            failed_cd,
        } = next;
        self.failure = failure;
        self.success = join_scope(self.success.take(), success);
        self.absorb(returns, split, failed_cd);
    }

    /// Either each of `exits` ran (an `if`'s branches, a function's
    /// candidate bodies).
    fn either_all(mut exits: impl Iterator<Item = Self>) -> Self {
        let Some(first) = exits.next() else {
            return Self::default();
        };
        exits.fold(first, |mut all, next| {
            all.either(next);
            all
        })
    }

    /// Either this one or `next` ran.
    fn either(&mut self, next: Self) {
        // One that goes on only with a status leaves that status its own
        // scope alone, so the scopes by status differ.
        let only = |e: &Exits| match (e.success.is_some(), e.failure.is_some()) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        };
        let apart = matches!((only(self), only(&next)), (Some(a), Some(b)) if a != b);
        let Exits {
            success,
            failure,
            returns,
            split,
            failed_cd,
        } = next;
        let same_cd = self.failed_cd == failed_cd;
        self.success = join_scope(self.success.take(), success);
        self.failure = join_scope(self.failure.take(), failure);
        self.absorb(returns, split || apart, failed_cd);
        if !same_cd {
            self.failed_cd = None;
        }
    }

    /// What `next` adds whichever way it was joined, once its scopes by
    /// status are dealt with.
    fn absorb(
        &mut self,
        returns: Vec<(Option<bool>, Scope)>,
        split: bool,
        failed_cd: Option<String>,
    ) {
        self.returns.extend(returns);
        self.split |= split;
        self.failed_cd = failed_cd;
    }

    /// The scope the next command of the chain, joined by `join`, runs in:
    /// `None` when it never runs.
    fn take(&mut self, join: Join) -> Option<Box<Scope>> {
        match join {
            Join::And => self.success.take(),
            Join::Or => self.failure.take(),
        }
    }

    /// Record a command that ran where `join` says it may.
    fn record(&mut self, join: Join, next: Self) {
        match join {
            Join::And => self.and(next),
            Join::Or => self.or(next),
        }
    }

    /// The command these are the exits of: [`Flow`].
    fn into_flow(self) -> Flow {
        let status = match (&self.success, &self.failure) {
            (Some(_), None) => Some(true),
            (None, Some(_)) => Some(false),
            _ => None,
        };
        Flow {
            falls: self.success.is_some() || self.failure.is_some(),
            status,
            failed_cd: if status == Some(true) {
                None
            } else {
                self.failed_cd
            },
            returns: self.returns,
            by_status: self.split.then(|| ByStatus {
                success: self.success,
                failure: self.failure,
            }),
        }
    }

    /// [`Self::into_flow`], once `sc` holds the union of the exits: `more`,
    /// the scope the command's last part was walked in, and, when they
    /// differ, each status's own scope.
    fn finish(self, sc: &mut Scope, more: Vec<Scope>) -> Flow {
        // Only a status that can happen contributes its descriptors.
        let exits = [&self.success, &self.failure].into_iter().flatten();
        let fds = join_descriptors(exits.clone().map(|s| s.fds.clone()));
        let mut scopes = more;
        if self.split {
            scopes.extend(self.success.clone().map(|s| *s));
            scopes.extend(self.failure.clone().map(|s| *s));
        }
        // A definite cd or unset may have cleared an earlier cwd guess or
        // custom IFS on every path that reaches the following command.
        sc.merge(scopes, fds);
        sc.guesses.clear();
        sc.forget_ifs();
        // Seed the join from an actual exit. The scope before the join
        // cannot supply the value to restore on return from a function.
        let mut exits = exits;
        if let Some(first) = exits.next() {
            sc.add_guesses(&first.guesses, first.guesses_dropped);
            sc.ifs = first.ifs.clone();
            sc.shadowed_ifs = first.shadowed_ifs.clone();
        }
        for end in exits {
            sc.add_guesses(&end.guesses, end.guesses_dropped);
            sc.merge_ifs(end);
        }
        self.into_flow()
    }
}

/// One simple command that would execute.
#[derive(Debug, Clone)]
pub struct Invocation {
    /// The command and its arguments, launchers peeled off.
    pub argv: Vec<Arg>,
    /// `NAME=value` prefixes in effect for this command (including `env`'s).
    pub assigns: Vec<(String, Arg)>,
    /// Launchers that were peeled (`sudo`, `env`, `xargs`, …), outermost first.
    pub via: Vec<&'static str>,
    /// Effective working directory; `None` when it is unknown.
    pub cwd: Option<String>,
    /// Write-redirect targets (`>`, `>>`, `&>`, `<>`, `>&file`): each one's
    /// absolute normalized path, or `None` when unresolved.
    pub writes: Vec<Option<String>>,
    pub stdin: Option<Stdin>,
    /// The first producer by name. Use [`Self::pipe_producers`] for all
    /// possible producers.
    pub piped_from: Option<String>,
    additional_pipe_producers: Vec<String>,
    /// Text `xargs` reads its arguments from, when known.
    pub xargs_input: Option<String>,
    /// Judged from the alternate cwd of a failed-cd chain (`Scope::maybe_cwd`):
    /// a directory the walk only suspects, so it may log but never enforce.
    pub speculative: bool,
    /// A match reached only from a directory in `Scope::guesses` is logged
    /// even when its rule normally enforces.
    pub log_only: bool,
}

impl Invocation {
    fn new(argv: Vec<Arg>, cwd: Option<String>) -> Self {
        Invocation {
            argv,
            assigns: vec![],
            via: vec![],
            cwd,
            writes: vec![],
            stdin: None,
            piped_from: None,
            additional_pipe_producers: vec![],
            xargs_input: None,
            speculative: false,
            log_only: false,
        }
    }

    /// The pipeline stage names this command can read from, when known.
    /// A command in a local stage that reads no pipe keeps the stage before
    /// it as written (#76).
    pub fn pipe_producers(&self) -> impl Iterator<Item = &str> {
        self.piped_from
            .iter()
            .chain(&self.additional_pipe_producers)
            .map(String::as_str)
    }

    fn set_pipe_producers(&mut self, producers: &[String], written: Option<&str>) {
        self.piped_from = producers
            .first()
            .cloned()
            .or_else(|| written.map(str::to_owned));
        self.additional_pipe_producers = producers.get(1..).unwrap_or_default().to_vec();
    }

    /// Basename of the command word, if resolved.
    pub fn name(&self) -> Option<&str> {
        let n = self.argv.first()?.as_str()?;
        Some(n.rsplit('/').next().unwrap_or(n))
    }

    /// Arguments after the command word.
    pub fn args(&self) -> &[Arg] {
        self.argv.get(1..).unwrap_or(&[])
    }

    /// Value of a `NAME=` prefix on this command.
    pub fn assign(&self, name: &str) -> Option<&Arg> {
        self.assigns
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    }

    /// Resolve a path operand against this command's cwd.
    pub fn path(&self, a: &Arg) -> Option<String> {
        let t = a.as_str()?;
        if t.starts_with('/') {
            return Some(repo::normalize(t));
        }
        Some(repo::join(self.cwd.as_deref()?, t))
    }

    /// Only the shell itself runs it (no launcher but `builtin`/`command`),
    /// so builtins like `cd` act on the current shell.
    fn in_shell(&self) -> bool {
        self.via.iter().all(|v| matches!(*v, "builtin" | "command"))
    }

    /// Redirects on Bash builtins run in the calling shell. A pathname
    /// such as /bin/true selects an external command even for a builtin name.
    fn is_shell_builtin(&self) -> bool {
        const BUILTINS: &[&str] = &[
            ".",
            ":",
            "[",
            "alias",
            "bg",
            "bind",
            "break",
            "builtin",
            "caller",
            "cd",
            "command",
            "compgen",
            "complete",
            "compopt",
            "continue",
            "declare",
            "dirs",
            "disown",
            "echo",
            "enable",
            "eval",
            "exec",
            "exit",
            "export",
            "false",
            "fc",
            "fg",
            "getopts",
            "hash",
            "help",
            "history",
            "jobs",
            "kill",
            "let",
            "local",
            "logout",
            "mapfile",
            "popd",
            "printf",
            "pushd",
            "pwd",
            "read",
            "readarray",
            "readonly",
            "return",
            "set",
            "shift",
            "shopt",
            "source",
            "suspend",
            "test",
            "times",
            "trap",
            "true",
            "type",
            "typeset",
            "ulimit",
            "umask",
            "unalias",
            "unset",
            "wait",
        ];
        self.in_shell()
            && (self.via.contains(&"builtin")
                || self
                    .argv
                    .first()
                    .and_then(Arg::as_str)
                    .is_some_and(|name| BUILTINS.contains(&name)))
    }
}

/// Everything the walk found.
#[derive(Debug, Default)]
pub struct Walk {
    pub invocations: Vec<Invocation>,
    /// Construct classes the walk could not resolve, in order, deduplicated.
    pub unresolved: Vec<&'static str>,
    /// Classes met in a guessed reading (`Invocation::log_only`). Kept apart
    /// so none of them changes how the real reading's matches enforce.
    pub guessed: Vec<&'static str>,
}

impl Walk {
    fn note_guessed(&mut self, class: &'static str) {
        if !self.guessed.contains(&class) {
            self.guessed.push(class);
        }
    }

    pub fn note(&mut self, class: &'static str) {
        if !self.unresolved.contains(&class) {
            self.unresolved.push(class);
        }
    }

    pub(crate) fn extend(&mut self, other: Walk) {
        self.invocations.extend(other.invocations);
        for c in other.unresolved {
            self.note(c);
        }
        for c in other.guessed {
            self.note_guessed(c);
        }
    }
}

/// Local stages carry the syntactic producer (#76). An inherited producer
/// follows fd 0 through the first stage of a nested pipeline. Inside the
/// program a command hands its stdin to (an ssh remote program, `su`), it
/// follows fd 0 throughout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PipeContext {
    #[default]
    LocalStage,
    Inherited,
    Forwarded,
}

/// Delimiters that can affect an unquoted field on any path to this scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Ifs {
    #[default]
    Default,
    Changed(HashSet<char>),
    Unknown,
}

impl Ifs {
    fn merge(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::Unknown, _) | (_, Self::Default) => {}
            (Self::Changed(a), Self::Changed(b)) => a.extend(b),
            (_, other) => *self = other,
        }
    }
}

/// Most directories kept as guesses at once; more are dropped and recorded.
const MAX_GUESSES: usize = 4;
/// Total alternate directory readings per evaluation, including nested
/// payloads and alternate parses. Allows four full sets of candidate cwds.
const MAX_GUESS_READINGS: usize = 16;

/// What the shell knows at a point in the program.
#[derive(Debug, Clone, Default)]
struct Scope {
    cwd: Option<String>,
    /// How the last `cd` spelled the cwd, with the physical path it resolved
    /// to: bash pops `cd ..` from the spelled path, while `cwd` (what the
    /// kernel resolves a relative path against) is physical. Counts only
    /// while `cwd` still equals that physical path.
    spelled: Option<(String, String)>,
    /// Variables with known values. Absent means unset or unknown.
    vars: HashMap<String, String>,
    /// `$SHELL` as the command inherited it, until the command changes it.
    /// Kept out of `vars`: only `su -p` reads it.
    inherited_shell: Option<String>,
    readonly: HashSet<String>,
    dirstack: Vec<Option<String>>,
    /// Each function's possible bodies (more than one after a definition in
    /// a branch that may not have run).
    funcs: HashMap<String, Vec<Rc<Node>>>,
    /// Files this command wrote with known content (`cat > x.sh <<EOF`).
    files: HashMap<String, String>,
    /// After a chain whose `cd` has a missing target: `(entry, target)`. The
    /// cwd is still `entry`, but if something the walk cannot see created
    /// `target` the chain moved there, so later commands are judged from both.
    /// Counts only while `cwd` still equals `entry`.
    maybe_cwd: Option<(String, String)>,
    /// Directories a `cd` could have entered if unquoted operands vanish,
    /// one per path that may have run. Commands also run through the walker
    /// from each in log mode only.
    guesses: Vec<String>,
    /// A guess beyond [`MAX_GUESSES`] was dropped.
    guesses_dropped: bool,
    ifs: Ifs,
    /// Set by `local IFS` in a function: the delimiters its return restores,
    /// and `$IFS` with them.
    shadowed_ifs: Option<(Ifs, Option<String>)>,
    pipe_context: PipeContext,
    /// Open descriptors with tracked input: a compound command's stdin
    /// and bindings a bare `exec` keeps for the rest of the shell.
    fds: Descriptors,
}

impl Scope {
    /// Where a `cd` operand is joined: the spelled cwd while it still holds.
    fn cd_base(&self) -> Option<&str> {
        match (&self.spelled, &self.cwd) {
            (Some((spelled, phys)), Some(c)) if phys == c => Some(spelled),
            _ => self.cwd.as_deref(),
        }
    }

    fn forget_cwd(&mut self) {
        self.cwd = None;
        self.clear_guesses();
    }

    fn clear_guesses(&mut self) {
        self.guesses.clear();
        self.guesses_dropped = false;
    }

    fn at_alternate_cwd(&self, cwd: &str) -> Self {
        let mut other = self.clone();
        other.clear_guesses();
        other.maybe_cwd = None;
        other.cwd = Some(cwd.to_owned());
        other.spelled = None;
        other
    }

    fn add_guesses(&mut self, more: &[String], dropped: bool) {
        self.guesses_dropped |= dropped;
        for g in more {
            if self.guesses.contains(g) {
                continue;
            }
            if self.guesses.len() < MAX_GUESSES {
                self.guesses.push(g.clone());
            } else {
                self.guesses_dropped = true;
            }
        }
    }

    fn forget_ifs(&mut self) {
        self.ifs = Ifs::Default;
        self.shadowed_ifs = None;
    }

    /// Union the delimiters of `o`, another path to this point. A path with
    /// no `local IFS` restores what it has now.
    fn merge_ifs(&mut self, o: &Scope) {
        if self.shadowed_ifs.is_some() || o.shadowed_ifs.is_some() {
            let under = |s: &Scope| {
                s.shadowed_ifs
                    .clone()
                    .unwrap_or_else(|| (s.ifs.clone(), s.vars.get("IFS").cloned()))
            };
            let (mut ifs, value) = under(self);
            let (other, other_value) = under(o);
            ifs.merge(other);
            self.shadowed_ifs = Some((ifs, value.filter(|v| Some(v) == other_value.as_ref())));
        }
        self.ifs.merge(o.ifs.clone());
    }

    /// `local IFS`, `local IFS=…`: this function's own delimiters.
    fn shadow_ifs(&mut self) {
        if self.readonly.contains("IFS") || self.shadowed_ifs.is_some() {
            return;
        }
        self.shadowed_ifs = Some((self.ifs.clone(), self.vars.get("IFS").cloned()));
        // Unset until assigned: default splitting.
        self.vars.remove("IFS");
        self.ifs = Ifs::Default;
    }

    /// The return of a function: undo its `local IFS`, and bring back the
    /// caller's own.
    fn leave_function(&mut self, outer: &Option<(Ifs, Option<String>)>) {
        if let Some((ifs, value)) = std::mem::replace(&mut self.shadowed_ifs, outer.clone()) {
            self.ifs = ifs;
            match value {
                Some(v) => self.vars.insert("IFS".to_owned(), v),
                None => self.vars.remove("IFS"),
            };
        }
    }

    /// A new shell process sets up its own `IFS`, whatever it inherits.
    fn fresh_shell(&self) -> Scope {
        let mut s = self.clone();
        s.vars.remove("IFS");
        s.forget_ifs();
        s
    }

    /// What bash's `$PWD` holds: the spelled cwd while it still holds.
    fn pwd(&self) -> Option<String> {
        self.cd_base().map(str::to_owned)
    }

    /// `pwd`, unless the cwd is one of two candidates after a failed-cd chain:
    /// what `cd -` / `popd` would return to is then unknown too.
    fn definite_pwd(&self) -> Option<String> {
        match (&self.maybe_cwd, &self.cwd) {
            (Some((entry, _)), Some(c)) if entry == c => None,
            _ => self.pwd(),
        }
    }

    fn set(&mut self, name: &str, value: Option<String>) {
        if self.readonly.contains(name) {
            return; // the assignment fails
        }
        if name == "SHELL" {
            self.inherited_shell = None;
        }
        if name == "IFS" {
            self.ifs = match value.as_deref() {
                Some(" \t\n") => Ifs::Default,
                Some(v) => Ifs::Changed(v.chars().collect()),
                None => Ifs::Unknown,
            };
        }
        match value {
            Some(v) => self.vars.insert(name.to_owned(), v),
            None => self.vars.remove(name),
        };
    }

    fn unset(&mut self, operand: &str) {
        let name = operand.split('[').next().unwrap_or(operand);
        if matches!(operand, "IFS" | "IFS[0]") && !self.readonly.contains(name) {
            self.vars.remove(name);
            self.ifs = Ifs::Default;
        } else {
            self.set(name, None);
        }
    }

    fn stdin(&self) -> InputBinding {
        self.fds.get(&0).cloned().unwrap_or_default()
    }

    fn set_stdin(&mut self, stdin: InputBinding) {
        if stdin.value.is_some() {
            self.fds.insert(0, stdin);
        } else {
            self.fds.remove(&0);
        }
    }

    /// What two exits of one command may have left, when the walk cannot
    /// tell which happened.
    fn joined(mut self, mut other: Scope) -> Scope {
        let fds = join_descriptors([
            std::mem::take(&mut self.fds),
            std::mem::take(&mut other.fds),
        ]);
        self.merge(vec![other], fds);
        self
    }

    /// Keep the prior conservative treatment of other state. Descriptors are
    /// joined separately because callers know which paths can reach the next
    /// reader.
    fn merge(&mut self, outcomes: Vec<Scope>, fds: Descriptors) {
        for o in outcomes {
            self.merge_ifs(&o);
            if o.cwd != self.cwd || o.maybe_cwd != self.maybe_cwd {
                // A cwd that is one of two candidates in some outcome and
                // definite in another is unknown.
                self.cwd = None;
            }
            if o.maybe_cwd != self.maybe_cwd || self.cwd.is_none() {
                self.maybe_cwd = None;
            }
            self.vars.retain(|k, v| o.vars.get(k) == Some(v));
            self.add_guesses(&o.guesses, o.guesses_dropped);
            if o.inherited_shell != self.inherited_shell {
                self.inherited_shell = None;
            }
            if o.dirstack != self.dirstack {
                self.dirstack.clear();
            }
            for (k, bodies) in o.funcs {
                let mine = self.funcs.entry(k).or_default();
                for b in bodies {
                    if !mine.iter().any(|m| Rc::ptr_eq(m, &b)) {
                        mine.push(b);
                    }
                }
            }
            for (k, f) in o.files {
                self.files.entry(k).or_insert(f);
            }
            self.readonly.extend(o.readonly);
        }
        self.fds = fds;
    }
}

/// Whether a loop body names `break` or `continue`, so that the loop can end
/// or restart with descriptors as they were before the body's last redirect.
fn leaves_loop_early(node: &Node) -> bool {
    match node {
        Node::Simple(s) => s
            .words
            .first()
            .is_some_and(|w| matches!(w.raw.as_str(), "break" | "continue")),
        Node::Seq(v) | Node::Pipeline(v) => v.iter().any(leaves_loop_early),
        Node::AndOr(first, rest) => {
            leaves_loop_early(first) || rest.iter().any(|(_, n)| leaves_loop_early(n))
        }
        Node::Cond { arms, .. } => arms.iter().any(|(n, ..)| leaves_loop_early(n)),
        Node::If {
            condition,
            then,
            otherwise,
        } => {
            leaves_loop_early(condition)
                || leaves_loop_early(then)
                || otherwise.as_deref().is_some_and(leaves_loop_early)
        }
        Node::Loop {
            condition, body, ..
        } => leaves_loop_early(condition) || leaves_loop_early(body),
        Node::For { body, .. } => leaves_loop_early(body),
        Node::Negated(n) | Node::Async(n) | Node::Child(n) | Node::Function(_, n) => {
            leaves_loop_early(n)
        }
        Node::Redirected(n, _) => leaves_loop_early(n),
        Node::Opaque { .. } => false,
    }
}

/// Walk a parsed program from `cwd` (absolute) with `home`, and `shell` the
/// inherited `$SHELL` where the caller knows it. `exists` tells
/// whether a path exists (a `cd` to a missing directory fails), and
/// `enterable` whether it is a directory the process can enter (a `cd` to
/// any other path that exists fails too). `physical` resolves the symlinks
/// in a directory a `cd` enters, for resolving relative paths as the kernel
/// does. The `cd` builtin itself is logical: `cd ..` pops the spelled path.
pub fn walk(
    root: &Node,
    cwd: Option<&str>,
    home: Option<&str>,
    shell: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
    enterable: &dyn Fn(&str) -> bool,
    physical: &dyn Fn(&str) -> String,
) -> Walk {
    WalkContext::new(cwd, home, shell, exists, enterable, physical).walk(root)
}

/// Each top-level parse starts with the same shell state. All parses of
/// one request share the remaining budget for guessed directories.
pub(crate) struct WalkContext<'a> {
    cwd: Option<&'a str>,
    home: Option<&'a str>,
    shell: Option<&'a str>,
    exists: &'a dyn Fn(&str) -> bool,
    enterable: &'a dyn Fn(&str) -> bool,
    physical: &'a dyn Fn(&str) -> String,
    guess_readings_left: usize,
}

impl<'a> WalkContext<'a> {
    pub(crate) fn new(
        cwd: Option<&'a str>,
        home: Option<&'a str>,
        shell: Option<&'a str>,
        exists: &'a dyn Fn(&str) -> bool,
        enterable: &'a dyn Fn(&str) -> bool,
        physical: &'a dyn Fn(&str) -> String,
    ) -> Self {
        Self {
            cwd,
            home,
            shell,
            exists,
            enterable,
            physical,
            guess_readings_left: MAX_GUESS_READINGS,
        }
    }

    pub(crate) fn walk(&mut self, root: &Node) -> Walk {
        self.walk_flow(root).0
    }

    fn walk_flow(&mut self, root: &Node) -> (Walk, Flow) {
        let mut scope = Scope {
            cwd: self.cwd.map(repo::normalize),
            inherited_shell: self.shell.map(str::to_owned),
            ..Scope::default()
        };
        if let Some(h) = self.home {
            scope.vars.insert("HOME".to_owned(), h.to_owned());
        }
        let mut w = Walker {
            out: Walk::default(),
            depth: 0,
            exists: self.exists,
            enterable: self.enterable,
            physical: self.physical,
            guess_readings_left: &mut self.guess_readings_left,
            in_guess: false,
            created: HashSet::new(),
            cd_chained: false,
            failed_cd: None,
            missing_cd: false,
            last_missing: None,
            frames: 0,
        };
        let flow = w.node(root, &mut scope, None);
        (w.out, flow)
    }
}

struct Walker<'a> {
    out: Walk,
    depth: usize,
    guess_readings_left: &'a mut usize,
    /// Commands reached inside a guessed reading draw from the same budget.
    in_guess: bool,
    exists: &'a dyn Fn(&str) -> bool,
    enterable: &'a dyn Fn(&str) -> bool,
    physical: &'a dyn Fn(&str) -> String,
    /// Directories this command creates before using them (`mkdir -p x &&
    /// cd x`).
    created: HashSet<String>,
    /// Walking a `cd` that an `&&`/`||` chain continues after. A target that
    /// is missing fails it, unless something this walk cannot see creates it:
    /// see `missing_cd`.
    cd_chained: bool,
    /// Set by a `cd` that cannot enter its target, and by `eval` and `source`
    /// for a payload that ends with one. `simple` reads it as soon as the
    /// command is walked, so it is never set between commands.
    failed_cd: Option<String>,
    /// A `cd` in the chain being walked has a target that does not exist.
    missing_cd: bool,
    /// The target of the most recent such `cd`.
    last_missing: Option<String>,
    /// Function bodies and sourced files being walked, each a frame a
    /// `return` ends. Outside them bash reports an error and goes on, and a
    /// child shell is in none of this shell's.
    frames: usize,
}

/// Shells whose `-c` string or stdin is shell code the guard can read.
pub const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "ash", "mksh", "fish"];

/// Interpreters whose inline programs the guard does not read.
pub fn is_interpreter(name: &str) -> bool {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        base,
        "python"
            | "pypy"
            | "perl"
            | "ruby"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "php"
            | "lua"
            | "luajit"
            | "Rscript"
            | "osascript"
            | "tclsh"
            | "pwsh"
            | "groovy"
            | "julia"
    )
}

/// What a simple command hands on: its known stdout (for a pipe or an
/// output process substitution) and its name.
type Feed = Option<(Stdin, String)>;

impl Walker<'_> {
    fn guess_budget_exhausted(&mut self) -> bool {
        let exhausted = *self.guess_readings_left == 0;
        if exhausted {
            self.out.note("cwd-guess-limit");
        }
        exhausted
    }

    /// Charge a guessed reading before doing its work so recursive calls
    /// see the reduced budget. A skipped reading is visible in the verdict.
    fn take_guess_reading(&mut self) -> bool {
        if self.guess_budget_exhausted() {
            return false;
        }
        *self.guess_readings_left -= 1;
        true
    }

    /// A directory this command made before using it.
    fn made(&self, p: &str) -> bool {
        self.created.iter().any(|c| repo::is_within(c, p))
    }

    fn dir_exists(&self, p: &str) -> bool {
        (self.exists)(p) || self.made(p)
    }

    /// A `cd` to `p` would work.
    fn can_enter(&self, p: &str) -> bool {
        (self.enterable)(p) || self.made(p)
    }

    /// The scope as if a `cd` that cannot succeed had worked: for the
    /// commands joined to it by `&&` in a chain, which never run.
    fn as_if(sc: &Scope, failed: Option<String>) -> Option<Scope> {
        let mut s = sc.clone();
        s.cwd = Some(failed?);
        s.clear_guesses();
        Some(s)
    }

    /// Walk `n` in `sc`, the scope it runs in. A compound pipeline stage
    /// keeps its stdin in the scope's fd 0. `from` names its preceding stage
    /// as written, for the local fallback. Returns where control goes afterwards
    /// ([`Flow`]).
    fn node(&mut self, n: &Node, sc: &mut Scope, from: Option<&str>) -> Flow {
        // A compound command can do work of its own (including redirects)
        // even if every simple command in its body would be skipped.
        if self.in_guess && self.guess_budget_exhausted() {
            return Flow::on(None);
        }
        match n {
            Node::Simple(s) => self.simple(s, sc, from).1,
            Node::Seq(v) => {
                let mut flow = Flow::on(None);
                for c in v {
                    // A `return` ended the invocation: what follows never runs.
                    if !flow.falls {
                        break;
                    }
                    flow = flow.then(self.node(c, sc, from));
                }
                flow
            }
            Node::AndOr(first, rest) => {
                // A missing target: the rest of an `&&` chain is judged as if
                // the cd worked; the rest is judged from where it started.
                let outer_missing = std::mem::take(&mut self.missing_cd);
                self.cd_chained = matches!(first.as_ref(), Node::Simple(_));
                let first = self.node(first, sc, from);
                self.cd_chained = false;
                let mut path = sc.clone();
                let mut chain = Exits::of(first, &path);
                let mut as_if = Self::as_if(&path, chain.failed_cd.clone());
                for (i, (join, c)) in rest.iter().enumerate() {
                    self.cd_chained = i + 1 < rest.len() && matches!(c, Node::Simple(_));
                    if let Some(mut s) = as_if.take() {
                        if *join == Join::And {
                            // Joined by `&&` to a cd that cannot succeed, it
                            // never runs: judged as if the cd had worked.
                            self.node(c, &mut s, from);
                            self.cd_chained = false;
                            as_if = Some(s);
                            continue;
                        }
                        // Joined by `||`, it runs: the chain has failed.
                    }
                    // Where the chain is when `c` runs: the scope its
                    // predecessor left with the status `c` is joined by.
                    let next = chain.take(*join);
                    let reachable = next.is_some();
                    if let Some(s) = next {
                        path = *s;
                    }
                    let flow = self.node(c, &mut path, from);
                    // A cd that never ran leaves nothing to judge as if.
                    as_if = reachable
                        .then(|| Self::as_if(&path, flow.failed_cd.clone()))
                        .flatten();
                    if reachable {
                        chain.record(*join, Exits::of(flow, &path));
                    }
                    self.cd_chained = false;
                }
                if std::mem::replace(&mut self.missing_cd, outer_missing) {
                    // Whether the cd worked is not known after the chain: the
                    // cwd stays the entry directory, and what follows is also
                    // judged from the target (see `Scope::maybe_cwd`).
                    // Only one such pair is carried: a second failed-cd chain
                    // (nested, or after an earlier one) leaves the cwd unknown.
                    let target = self.last_missing.take();
                    match (path.maybe_cwd.is_some(), path.cwd.clone(), target) {
                        (false, Some(entry), Some(t)) => path.maybe_cwd = Some((entry, t)),
                        _ => {
                            path.forget_cwd();
                            path.maybe_cwd = None;
                        }
                    }
                    // A function the chain defines directly after the cd is
                    // there to be called afterwards, if the cd did work.
                    for (join, c) in rest {
                        if let (Join::And, Node::Function(name, body)) = (join, c) {
                            path.funcs
                                .entry(name.clone())
                                .or_default()
                                .push(Rc::new((**body).clone()));
                        }
                    }
                }
                // The chain's own outcome stands (a later `cd` inside it may
                // have cleared it): let `merge` see it as agreed.
                sc.maybe_cwd = path.maybe_cwd.clone();
                chain.finish(sc, vec![path])
            }
            Node::Cond { arms, may_skip } => {
                let mut outcomes = Vec::new();
                let mut inputs = Vec::new();
                let mut flow = Flow {
                    falls: *may_skip,
                    ..Flow::default()
                };
                if *may_skip {
                    inputs.push(sc.fds.clone());
                }
                // A falling arm's descriptors reach the next arm, which a
                // matching pattern can also enter directly.
                let mut carried = None;
                for (i, (a, reachable, fall)) in arms.iter().enumerate() {
                    let mut inner = sc.clone();
                    if let Some(prev) = carried.take() {
                        inner.fds = join_descriptors([sc.fds.clone(), prev]);
                    }
                    let arm = self.node(a, &mut inner, from);
                    let goes_on = *fall != Fall::No && i + 1 < arms.len();
                    if arm.falls {
                        if goes_on {
                            carried = Some(inner.fds.clone());
                        }
                        // `;&` always continues into the next body, so its own
                        // outgoing descriptors are not where the case ends.
                        if *reachable && !(goes_on && *fall == Fall::Always) {
                            inputs.push(inner.fds.clone());
                        }
                        outcomes.push(inner);
                    }
                    // An arm that may not match is judged, but cannot return.
                    if *reachable {
                        flow.falls |= arm.falls;
                        flow.returns.extend(arm.returns);
                    }
                }
                sc.merge(outcomes, join_descriptors(inputs));
                flow
            }
            Node::If {
                condition,
                then,
                otherwise,
            } => {
                let cond = self.node(condition, sc, from);
                // Each branch runs in what the condition left with its status.
                let on_yes = cond.scope_on(true, sc);
                let on_no = cond.scope_on(false, sc);
                let yes_reached = on_yes.is_some();
                let no_reached = on_no.is_some();
                let mut yes = on_yes.map_or_else(|| sc.clone(), |s| *s);
                let then = self.node(then, &mut yes, from);
                let mut no = on_no.map_or_else(|| sc.clone(), |s| *s);
                // A condition that fails leaves the status at zero.
                let otherwise = match otherwise {
                    Some(o) => self.node(o, &mut no, from),
                    None => Flow::on(Some(true)),
                };
                // A `return` in the condition ends the invocation before
                // either branch.
                let mut flow = self.branches(sc, yes_reached, then, yes, no_reached, otherwise, no);
                flow.returns.extend(cond.returns);
                flow
            }
            Node::Loop {
                condition,
                body,
                until,
            } => {
                let cond = self.node(condition, sc, from);
                let runs = cond.status.map(|success| success != *until);
                let mut inner = sc.clone();
                let body_flow = self.node(body, &mut inner, from);
                let early = leaves_loop_early(body);
                let fds = match runs {
                    Some(true) if !early => std::mem::take(&mut inner.fds),
                    Some(false) => std::mem::take(&mut sc.fds),
                    _ => join_descriptors([
                        std::mem::take(&mut sc.fds),
                        std::mem::take(&mut inner.fds),
                    ]),
                };
                sc.merge(vec![inner], fds);
                // The status is that of the body's last command; a loop
                // that never ran succeeds.
                let mut flow = Flow::on((runs == Some(false)).then_some(true));
                flow.returns.extend(cond.returns);
                if !cond.falls {
                    // A `return` in the condition: the body never runs.
                    flow.falls = false;
                } else if runs != Some(false) {
                    flow.returns.extend(body_flow.returns);
                    if runs == Some(true) && !body_flow.falls {
                        flow.falls = false;
                    }
                }
                flow
            }
            Node::Negated(body) => {
                let mut flow = self.node(body, sc, from);
                flow.status = flow.status.map(|success| !success);
                if let Some(b) = &mut flow.by_status {
                    std::mem::swap(&mut b.success, &mut b.failure);
                }
                // The cd's failure is then not the status. A `return` keeps
                // its own status: `!` does not invert it.
                flow.failed_cd = None;
                flow
            }
            Node::Async(c) => {
                // With job control off, as in a script or an ssh remote
                // program, a background command reads /dev/null rather than
                // the shell's input; its own redirects still replace that.
                let mut inner = sc.clone();
                inner.set_stdin(InputBinding::redirected(Stdin::Unknown));
                self.node(c, &mut inner, from);
                Flow::on(Some(true))
            }
            // A subshell's status is its last command's; its cwd, and a
            // `return` inside it, stay there.
            Node::Child(c) => {
                let mut inner = sc.clone();
                let flow = self.node(c, &mut inner, from);
                Flow {
                    status: if flow.falls {
                        flow.status
                    } else {
                        return_status(&flow.returns)
                    },
                    failed_cd: flow.failed_cd,
                    ..Flow::on(None)
                }
            }
            Node::For { var, words, body } => self.for_loop(var, words.as_deref(), body, sc, from),
            Node::Pipeline(stages) => {
                let mut feed: Feed = None;
                for (i, st) in stages.iter().enumerate() {
                    let mut inner = sc.clone();
                    if inner.pipe_context != PipeContext::Forwarded {
                        // A new local pipe has its own producer. Only its
                        // first stage can inherit one from the outer pipe.
                        inner.pipe_context = if i == 0 && from.is_some() {
                            PipeContext::Inherited
                        } else {
                            PipeContext::LocalStage
                        };
                    }
                    // Install the pipe before any stage expansion. A saved
                    // descriptor still names the pipe it inherited (#170).
                    let (stdin, previous) = match feed.take() {
                        Some((value, name)) => (Some(value), Some(name)),
                        None if i > 0 => (Some(Stdin::Unknown), None),
                        None => (None, None),
                    };
                    if let Some(value) = stdin {
                        inner.set_stdin(InputBinding {
                            value: Some(value),
                            producers: previous.iter().cloned().collect(),
                        });
                    }
                    let from = if i == 0 { from } else { previous.as_deref() };
                    feed = match st {
                        Node::Simple(s) => self.simple(s, &mut inner, from).0,
                        other => {
                            self.node(other, &mut inner, from);
                            None
                        }
                    };
                }
                Flow::on(None)
            }
            Node::Redirected(body, redirs) => {
                let mut guessed_writes = Vec::new();
                let mut r = self.redirects(redirs, sc, Some(&mut guessed_writes));
                let start = self.out.invocations.len();
                // The redirects hold for the body; the enclosing descriptors
                // are back afterwards. A move of an inherited descriptor
                // closes it in this shell.
                r.apply_moves(sc, true);
                let flow = self
                    .with_fds(sc, r.fds, |w, sc| ((), w.node(body, sc, from)))
                    .1;
                for (fds, p) in r.out_procsubs {
                    let mut inner = sc.clone();
                    inner.fds.extend(fds);
                    inner.set_stdin(InputBinding::redirected(Stdin::Unknown));
                    self.node(&p, &mut inner, None);
                }
                // The enclosing shell opened these files. A guessed reading
                // of the body cannot make that write speculative.
                if !r.writes.is_empty() {
                    let real = self.out.invocations[start..]
                        .iter_mut()
                        .find(|inv| !inv.speculative && !inv.log_only);
                    if let Some(inv) = real {
                        inv.writes.extend(r.writes);
                    } else {
                        let mut inv = Invocation::new(vec![Arg::lit(":")], sc.cwd.clone());
                        inv.writes = r.writes;
                        self.out.invocations.push(inv);
                    }
                }
                self.out.invocations.extend(guessed_writes);
                flow
            }
            Node::Function(name, body) => {
                sc.funcs
                    .insert(name.clone(), vec![Rc::new((**body).clone())]);
                Flow::on(None)
            }
            Node::Opaque { words } => {
                for w in words {
                    self.word_subs(w, sc, None);
                }
                Flow::on(None)
            }
        }
    }

    /// What follows the branches of an `if`, each walked in its `scope`:
    /// the walk sees each one that goes on (`reached` and not returned), and
    /// the `if` finishes with either's status. A branch that may not run was
    /// judged all the same, but leaves nothing behind.
    #[allow(clippy::too_many_arguments)]
    fn branches(
        &mut self,
        sc: &mut Scope,
        yes_reached: bool,
        then: Flow,
        yes: Scope,
        no_reached: bool,
        otherwise: Flow,
        no: Scope,
    ) -> Flow {
        let mut by_status = Vec::new();
        let mut scopes = Vec::new();
        let mut fds = Vec::new();
        for (reached, branch, scope) in [(yes_reached, then, yes), (no_reached, otherwise, no)] {
            if !reached {
                continue;
            }
            let falls = branch.falls;
            by_status.push(Exits::of(branch, &scope));
            if falls {
                fds.push(scope.fds.clone());
                scopes.push(scope);
            }
        }
        // The continuing branches carry the cwd guesses and delimiters out.
        sc.clear_guesses();
        sc.forget_ifs();
        if let Some(first) = scopes.first() {
            sc.ifs = first.ifs.clone();
            sc.shadowed_ifs = first.shadowed_ifs.clone();
        }
        sc.merge(scopes, join_descriptors(fds));
        Exits::either_all(by_status.into_iter()).into_flow()
    }

    /// Walk `run` with these descriptors bound for its duration (one with no
    /// tracked input is closed). The enclosing bindings are back afterwards,
    /// where `run` goes on and at each exit it leaves by; changes to the rest
    /// of the shell scope still take effect.
    fn with_fds<T>(
        &mut self,
        sc: &mut Scope,
        fds: Descriptors,
        run: impl FnOnce(&mut Self, &mut Scope) -> (T, Flow),
    ) -> (T, Flow) {
        if fds.is_empty() {
            return run(self, sc);
        }
        let saved: Vec<_> = fds
            .into_iter()
            .map(|(fd, input)| {
                let held = sc.fds.remove(&fd);
                if input.value.is_some() {
                    sc.fds.insert(fd, input);
                }
                (fd, held)
            })
            .collect();
        let (out, mut flow) = run(self, sc);
        let restore = |s: &mut Scope| {
            for (fd, held) in &saved {
                match held {
                    Some(input) => s.fds.insert(*fd, input.clone()),
                    None => s.fds.remove(fd),
                };
            }
        };
        restore(sc);
        flow.at_exits(restore);
        (out, flow)
    }

    fn for_loop(
        &mut self,
        var: &str,
        words: Option<&[Word]>,
        body: &Node,
        sc: &mut Scope,
        from: Option<&str>,
    ) -> Flow {
        let mut values: Option<Vec<String>> = Some(Vec::new());
        match words {
            None => values = None, // `for x; do`: the positional parameters
            Some(ws) => {
                for w in ws {
                    self.word_subs(w, sc, None);
                    let args = self.expand(w, sc);
                    for a in args {
                        match (a.text, a.glob, values.as_mut()) {
                            (Some(t), false, Some(v)) => v.push(t),
                            _ => values = None,
                        }
                    }
                }
            }
        }
        // The status is that of the last iteration's last command; a loop
        // over nothing succeeds.
        let mut flow = Flow::on(None);
        match values {
            Some(vals) if !vals.is_empty() && vals.len() <= MAX_FOR_VALUES => {
                let mut outcomes = Vec::new();
                let early = leaves_loop_early(body);
                let mut fds = sc.fds.clone();
                // A `break` or `continue` can leave with descriptors as they were
                // before any iteration's redirect: keep each possible one.
                let mut exits = Vec::new();
                for v in &vals {
                    let mut inner = sc.clone();
                    if early {
                        exits.push(fds.clone());
                    }
                    inner.fds = fds;
                    inner.set(var, Some(v.clone()));
                    let iteration = self.node(body, &mut inner, from);
                    fds = std::mem::take(&mut inner.fds);
                    outcomes.push(inner);
                    flow.returns.extend(iteration.returns);
                    // A `return` in an iteration ends the invocation: no
                    // later one runs.
                    if !iteration.falls {
                        flow.falls = false;
                        break;
                    }
                }
                if early {
                    fds = join_descriptors(exits.into_iter().chain([fds]));
                }
                sc.merge(outcomes, fds);
                sc.set(var, vals.last().cloned());
            }
            Some(vals) if vals.is_empty() => flow.status = Some(true),
            _ => {
                sc.set(var, None);
                let mut inner = sc.clone();
                let iteration = self.node(body, &mut inner, from);
                let fds = if values.is_some() && !leaves_loop_early(body) {
                    std::mem::take(&mut inner.fds)
                } else {
                    join_descriptors([std::mem::take(&mut sc.fds), std::mem::take(&mut inner.fds)])
                };
                sc.merge(vec![inner], fds);
                sc.set(var, None);
                flow.returns.extend(iteration.returns);
            }
        }
        flow
    }

    /// Parse and walk a payload the shell would run. `same_shell`: `eval`,
    /// `source` (cwd changes stick) vs. a child shell. The payload inherits
    /// the input bindings in `sc`. Returns what
    /// [`Walker::node`] does for a payload run in this shell, and only that
    /// it goes on for a child shell's.
    fn payload(
        &mut self,
        src: &str,
        sc: &mut Scope,
        same_shell: bool,
        class: &'static str,
    ) -> Flow {
        if self.depth >= MAX_DEPTH {
            self.out.note("nesting-depth");
            return Flow::on(None);
        }
        match crate::normalize_heredoc_delimiters_all(src) {
            crate::NormalizedHeredocs::Single(norm) => match parse::parse_program_raw(&norm) {
                Ok(n) => {
                    self.depth += 1;
                    let flow = if same_shell {
                        self.node(&n, sc, None)
                    } else {
                        // A child shell is in no function of this one: a
                        // `return` there reports an error and goes on.
                        let outer = std::mem::take(&mut self.frames);
                        let mut inner = sc.clone();
                        self.node(&n, &mut inner, None);
                        self.frames = outer;
                        Flow::on(None)
                    };
                    self.depth -= 1;
                    flow
                }
                Err(_) => {
                    self.out.note(class);
                    Flow::on(None)
                }
            },
            crate::NormalizedHeredocs::Ambiguous(candidates) => {
                self.out.note("heredoc-locale-delim");
                self.depth += 1;
                // A child shell is in no function of this one.
                let outer = self.frames;
                if !same_shell {
                    self.frames = 0;
                }
                let mut any_parsed = false;
                let mut outcomes = Vec::new();
                for cand in &candidates {
                    let parsed = parse::parse_program_raw(cand).or_else(|_| {
                        crate::close_heredocs_raw(cand)
                            .ok_or_else(String::new)
                            .and_then(|closed| parse::parse_program_raw(&closed))
                    });
                    if let Ok(n) = parsed {
                        any_parsed = true;
                        let mut inner = sc.clone();
                        self.node(&n, &mut inner, None);
                        if same_shell {
                            outcomes.push(inner);
                        }
                    }
                }
                self.depth -= 1;
                self.frames = outer;
                if !any_parsed {
                    self.out.note(class);
                } else if same_shell {
                    let fds =
                        join_descriptors(outcomes.iter_mut().map(|s| std::mem::take(&mut s.fds)));
                    let mut it = outcomes.into_iter();
                    if let Some(first) = it.next() {
                        *sc = first;
                        sc.merge(it.collect(), fds);
                    }
                }
                Flow::on(None)
            }
        }
    }

    /// Walk the command substitutions inside a word.
    fn word_subs(&mut self, w: &Word, sc: &mut Scope, preceding: Option<&Descriptors>) {
        match &w.parts {
            Some(parts) => self.parts_subs(parts, sc, preceding),
            None => self.out.note("nested-parse-error"),
        }
    }

    fn parts_subs(&mut self, parts: &[Part], sc: &mut Scope, preceding: Option<&Descriptors>) {
        for p in parts {
            match p {
                Part::CmdSub(src, _) => {
                    if let Some(fds) = preceding {
                        self.with_fds(sc, fds.clone(), |w, sc| {
                            ((), w.payload(src, sc, false, "nested-parse-error"))
                        });
                    } else {
                        self.payload(src, sc, false, "nested-parse-error");
                    }
                }
                Part::Expansion { operands, .. } => {
                    for word in operands {
                        self.word_subs(word, sc, preceding);
                    }
                }
                Part::VarOr { default, .. } => self.word_subs(default, sc, preceding),
                _ => {}
            }
        }
    }

    /// Expand the pieces in order. The value before splitting is also what
    /// an assigning default stores, even if the word yields no arguments.
    fn word_value(&mut self, w: &Word, sc: &mut Scope, fallback: bool) -> WordValue {
        let Some(parts) = &w.parts else {
            return WordValue::unknown();
        };
        let mut result = WordValue::empty();
        for (i, part) in parts.iter().enumerate() {
            let piece = match part {
                Part::Lit { text, quoted } => {
                    // Unquoted text inside a default is itself expansion output.
                    let mut literal = if fallback {
                        WordValue::variable(Some(text.clone()), *quoted, sc)
                    } else {
                        WordValue::literal(Some(text.clone()))
                    };
                    if !quoted && is_brace_expansion(text) {
                        self.out.note("brace-expansion");
                        literal.text = None;
                    }
                    literal.glob = !quoted && text.contains(['*', '?', '[']);
                    literal
                }
                Part::Tilde(None) if i == 0 => WordValue::literal(sc.vars.get("HOME").cloned()),
                Part::Var(name, quoted) => {
                    let value = if name == "PWD" {
                        sc.cwd.clone()
                    } else {
                        sc.vars.get(name).cloned()
                    };
                    WordValue::variable(value, *quoted, sc)
                }
                Part::VarOr {
                    name,
                    default,
                    assign,
                    or_null,
                    quoted,
                } => {
                    match default_of(sc, name, *or_null) {
                        Used::Value(v) => WordValue::variable(Some(v.to_owned()), *quoted, sc),
                        Used::Default => {
                            let mut value = self.word_value(default, sc, true);
                            if *assign {
                                sc.set(name, value.text.clone());
                            }
                            if *quoted {
                                value.presence = FieldPresence::Present;
                                value.splits = false;
                            }
                            value
                        }
                        Used::Unknown => {
                            // The inherited value could itself be all IFS whitespace,
                            // even when the fallback is a nonempty literal.
                            if *assign {
                                sc.set(name, None);
                            }
                            WordValue::variable(None, *quoted, sc)
                        }
                    }
                }
                Part::Expansion {
                    value: ExpansionValue::Number { signed },
                    quoted,
                    ..
                } => {
                    let mut value = WordValue::unknown();
                    value.splits = !quoted
                        && match &sc.ifs {
                            Ifs::Default => false,
                            Ifs::Changed(ifs) => ifs
                                .iter()
                                .any(|c| c.is_ascii_digit() || (*signed && *c == '-')),
                            Ifs::Unknown => true,
                        };
                    value
                }
                Part::CmdSub(_, false) | Part::Expansion { quoted: false, .. } => {
                    let mut value = WordValue::variable(None, false, sc);
                    // A substitution splits only if its output contains a delimiter.
                    if matches!(&sc.ifs, Ifs::Changed(ifs) if ifs.is_empty()) {
                        value.splits = false;
                    }
                    value
                }
                _ => WordValue::unknown(),
            };
            result.append(piece);
        }
        result
    }

    /// A word whose fields all vanish supplies no argument. Only a single
    /// known unquoted variable can be split into multiple known fields.
    fn expand(&mut self, w: &Word, sc: &mut Scope) -> Vec<Arg> {
        if let Some(words) = brace_alternatives(w) {
            return words.iter().flat_map(|w| self.expand(w, sc)).collect();
        }
        let value = self.word_value(w, sc, false);
        if value.presence == FieldPresence::Absent {
            return vec![];
        }
        if value.splits
            && sc.ifs == Ifs::Default
            && matches!(
                w.parts.as_deref(),
                Some([Part::Var(_, false) | Part::VarOr { quoted: false, .. }])
            )
        {
            if let Some(text) = &value.text {
                return text
                    .split(IFS_WHITESPACE)
                    .filter(|field| !field.is_empty())
                    .map(Arg::lit)
                    .collect();
            }
        }
        vec![self.argument(w, value)]
    }

    fn argument(&mut self, w: &Word, mut value: WordValue) -> Arg {
        if value.splits {
            self.out.note("word-splitting");
            value.text = None;
        }
        Arg {
            may_vanish: value.text.is_none() && value.presence == FieldPresence::Maybe,
            text: value.text,
            raw: w.raw.clone(),
            glob: value.glob,
        }
    }

    /// Assignments and here-strings use the value before field splitting.
    fn resolve(&mut self, w: &Word, sc: &mut Scope) -> Arg {
        let value = self.word_value(w, sc, false);
        Arg {
            text: value.text,
            raw: w.raw.clone(),
            glob: value.glob,
            may_vanish: false,
        }
    }

    /// A redirect operand that may split is an ambiguous redirect, not one path.
    fn redirect_target(&mut self, w: &Word, sc: &mut Scope) -> Arg {
        let value = self.word_value(w, sc, false);
        self.argument(w, value)
    }

    fn abs(&self, a: &Arg, sc: &Scope) -> Option<String> {
        match a.as_str() {
            Some(t) if t.starts_with('/') => Some(repo::normalize(t)),
            Some(t) => sc.cwd.as_deref().map(|c| repo::join(c, t)),
            None => None,
        }
    }

    /// Resolve redirects left to right. An operand is expanded with the
    /// incoming bindings and the effects of any preceding redirects.
    fn redirects(
        &mut self,
        rs: &[Redirect],
        sc: &mut Scope,
        mut group_writes: Option<&mut Vec<Invocation>>,
    ) -> Redirs {
        let mut r = Redirs::default();
        // Track bindings whose descriptor number Bash allocates at runtime.
        let mut named_inputs: HashMap<&str, InputBinding> = HashMap::new();
        for red in rs {
            let (var, red) = match red {
                Redirect::NamedFd { var, inner } => {
                    if let Some(sub) = &var.subscript {
                        self.word_subs(sub, sc, Some(&r.bound()));
                    }
                    (Some(var), inner.as_ref())
                }
                red => (None, red),
            };
            let mut dup = None;
            let (to, mut input) = match red {
                Redirect::File { fd, op, target } => {
                    self.word_subs(target, sc, Some(&r.bound()));
                    if !matches!(op, RedirectOp::Read) {
                        self.group_redirects(target, sc, group_writes.as_deref_mut(), false);
                    }
                    let resolved = self.redirect_target(target, sc);
                    let to = fd.unwrap_or(match op {
                        RedirectOp::Read | RedirectOp::ReadWrite => 0,
                        _ => 1,
                    });
                    if matches!(op, RedirectOp::Read) {
                        if var.is_none() && to == 0 {
                            if let Some(path) = self.abs(&resolved, sc) {
                                r.fails |= !(self.exists)(&path) && !sc.files.contains_key(&path);
                            }
                        }
                    } else {
                        self.record_redirect_write(&mut r, &resolved, sc);
                        if matches!(op, RedirectOp::WriteBoth | RedirectOp::AppendBoth) {
                            r.fds.insert(2, InputBinding::redirected(Stdin::Unknown));
                        }
                    }
                    (to, InputBinding::redirected(Stdin::Unknown))
                }
                Redirect::DupWord {
                    fd,
                    output,
                    target,
                    move_source,
                } => {
                    self.word_subs(target, sc, Some(&r.bound()));
                    let to = fd.unwrap_or(if *output { 1 } else { 0 });
                    let source = match (move_source, target.parts.as_deref()) {
                        (false, Some([Part::Var(name, _)])) => Some(name.as_str()),
                        (true, Some([Part::Var(name, _), Part::Lit { text, .. }]))
                            if text == "-" =>
                        {
                            Some(name.as_str())
                        }
                        _ => None,
                    };
                    let named_input = source.and_then(|name| {
                        if *move_source {
                            named_inputs.remove(name)
                        } else {
                            named_inputs.get(name).cloned()
                        }
                    });
                    if let Some(input) = named_input {
                        (to, input)
                    } else {
                        if *output && !move_source {
                            self.group_redirects(target, sc, group_writes.as_deref_mut(), true);
                        }
                        let resolved = self.redirect_target(target, sc);
                        dup = resolved
                            .as_str()
                            .and_then(|text| parse::dup_from(text, *move_source))
                            .map(|from| (from, *move_source));
                        if dup.is_none() && *output && !move_source {
                            self.record_redirect_write(&mut r, &resolved, sc);
                            if matches!(fd, None | Some(1)) && var.is_none() {
                                // `>&file` and `1>&file` both redirect stdout and stderr.
                                r.fds.insert(2, InputBinding::redirected(Stdin::Unknown));
                            }
                        }
                        (to, InputBinding::redirected(Stdin::Unknown))
                    }
                }
                Redirect::FdDup {
                    to,
                    from,
                    close_from,
                } => {
                    dup = Some((*from, *close_from));
                    (*to, InputBinding::redirected(Stdin::Unknown))
                }
                Redirect::HereDoc {
                    fd,
                    body,
                    expand,
                    body_parts,
                } => {
                    // An unquoted delimiter: its substitutions run when the
                    // document is read, whatever descriptor it feeds.
                    let text = if *expand {
                        match body_parts {
                            Some(parts) => {
                                self.parts_subs(parts, sc, Some(&r.bound()));
                                Stdin::Text(body.clone())
                            }
                            None => {
                                self.out.note("nested-parse-error");
                                Stdin::Unknown
                            }
                        }
                    } else {
                        Stdin::Text(body.clone())
                    };
                    (fd.unwrap_or(0), InputBinding::redirected(text))
                }
                Redirect::HereString { fd, word } => {
                    self.word_subs(word, sc, Some(&r.bound()));
                    if var.is_some_and(|v| {
                        writes_scalar(v) == Some(false) || sc.readonly.contains(&v.name)
                    }) {
                        continue;
                    }
                    let text = self
                        .resolve(word, sc)
                        .text
                        .map_or(Stdin::Unknown, Stdin::Text);
                    (fd.unwrap_or(0), InputBinding::redirected(text))
                }
                Redirect::ProcSub { fd, node, output } => {
                    if *output {
                        r.out_procsubs.push((r.bound(), (**node).clone()));
                    } else {
                        let mut inner = sc.clone();
                        inner.fds.extend(r.bound());
                        self.node(node, &mut inner, None);
                    }
                    (*fd, InputBinding::redirected(Stdin::Unknown))
                }
                Redirect::NamedFd { .. } => continue, // unwrapped above
            };

            let mut moved_from = None;
            if let Some((from, close_from)) = dup {
                if let Some(from) = from {
                    if var.is_none() && from == to {
                        // Copying or moving a descriptor onto itself changes
                        // nothing. For fd 0, the command still reads it, but
                        // nothing arranges to restore it afterwards, so it is
                        // not a binding of its own. Keep any binding an
                        // earlier redirect in the list set.
                        if to == 0 && !r.fds.contains_key(&0) {
                            r.inherited = Some(r.held(0, sc));
                        }
                        continue;
                    }
                    input = r.held(from, sc);
                    if close_from && (var.is_some() || from != to) {
                        moved_from = Some(from);
                    }
                } else if let Some(var) = var {
                    // Closing a named fd uses its current value without assigning it.
                    if writes_scalar(var) == Some(true) {
                        named_inputs.remove(var.name.as_str());
                        if let Some(fd) =
                            sc.vars.get(&var.name).and_then(|value| value.parse().ok())
                        {
                            r.fds.insert(fd, InputBinding::redirected(Stdin::Unknown));
                        }
                    }
                    continue;
                }
            }

            // Read the source before rebinding the destination (including `{f}<&$f`).
            if let Some(var) = var {
                let scalar = writes_scalar(var);
                if scalar != Some(false) && !sc.readonly.contains(&var.name) {
                    let name = var.name.as_str();
                    sc.vars.remove(name);
                    if scalar == Some(true) {
                        named_inputs.insert(name, input);
                    } else {
                        named_inputs.remove(name);
                    }
                }
            } else {
                r.fds.insert(to, input);
            }
            if let Some(from) = moved_from {
                if let Some(input) = r.fds.get_mut(&from) {
                    *input = InputBinding::redirected(Stdin::Unknown);
                } else {
                    // No earlier destination saved this binding for restoration.
                    r.moved_from_scope.insert(from);
                }
            }
        }
        r
    }

    fn record_redirect_write(&mut self, r: &mut Redirs, target: &Arg, sc: &Scope) {
        let path = self.abs(target, sc);
        match &path {
            None => self.out.note("redirect-target"),
            Some(p) => {
                let parent = p
                    .rsplit_once('/')
                    .map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
                r.fails |= !self.dir_exists(parent) && !parent.starts_with("/dev");
            }
        }
        r.writes.push(path);
    }

    /// Simple commands already resolve their redirects on every reading.
    /// A group opens its output before running the body. Expand the original
    /// word in each directory before any assignment in it changes the scope.
    fn group_redirects(
        &mut self,
        target: &Word,
        sc: &Scope,
        writes: Option<&mut Vec<Invocation>>,
        dup: bool,
    ) {
        let Some(writes) = writes else { return };
        if matches!(target.parts.as_deref(), Some([Part::Lit { text, .. }]) if text.starts_with('/'))
        {
            return;
        }
        if sc.guesses_dropped {
            self.out.note("cwd-guess-limit");
        }
        for cwd in &sc.guesses {
            if !self.take_guess_reading() {
                break;
            }
            let mut other = sc.at_alternate_cwd(cwd);
            let real = std::mem::take(&mut self.out);
            let alternate = self.redirect_target(target, &mut other);
            let diagnostics = std::mem::replace(&mut self.out, real);
            for class in diagnostics.unresolved {
                self.out.note_guessed(class);
            }
            if dup
                && alternate
                    .as_str()
                    .is_some_and(|t| parse::dup_from(t, false).is_some())
            {
                continue;
            }
            let mut inv = Invocation::new(vec![Arg::lit(":")], Some(cwd.clone()));
            inv.writes.push(self.abs(&alternate, &other));
            inv.log_only = true;
            writes.push(inv);
        }
    }

    /// Walk one simple command. Returns what it feeds a following pipeline
    /// stage (its literal output if it is an `echo`/`printf`/`cat <<EOF`,
    /// else unknown) with its command name, and where control goes
    /// afterwards ([`Flow`]).
    fn simple(&mut self, s: &Simple, sc: &mut Scope, written_from: Option<&str>) -> (Feed, Flow) {
        // After a failed-cd chain the cwd may be either of two directories:
        // judge the command from the other one too, on a scope that is
        // dropped afterwards.
        let alt = match (&sc.maybe_cwd, &sc.cwd) {
            (Some((entry, target)), Some(c)) if entry == c => Some(target.as_str()),
            _ => None,
        };
        if let Some(target) = alt {
            let start = self.out.invocations.len();
            self.simple_at(s, &mut sc.at_alternate_cwd(target), written_from);
            for inv in &mut self.out.invocations[start..] {
                inv.speculative = true;
            }
        }
        if sc.guesses_dropped {
            self.out.note("cwd-guess-limit");
        }
        // Only the incoming directories run this command. A second uncertain
        // cd can also yield a new relative target from one of them.
        for i in 0..sc.guesses.len() {
            if self.guess_budget_exhausted() {
                break;
            }
            // Isolate this reading's shell effects and diagnostics. Its nested
            // commands still draw from the evaluation's remaining budget.
            let mut guess = Walker {
                in_guess: true,
                guess_readings_left: self.guess_readings_left,
                out: Walk::default(),
                created: self.created.clone(),
                failed_cd: self.failed_cd.clone(),
                last_missing: self.last_missing.clone(),
                ..*self
            };
            let mut other = sc.at_alternate_cwd(&sc.guesses[i]);
            guess.simple_at(s, &mut other, written_from);
            sc.add_guesses(&other.guesses, other.guesses_dropped);
            for mut inv in guess.out.invocations {
                inv.log_only = true;
                self.out.invocations.push(inv);
            }
            for class in guess.out.guessed.into_iter().chain(guess.out.unresolved) {
                self.out.note_guessed(class);
            }
        }
        self.simple_at(s, sc, written_from)
    }

    fn simple_at(
        &mut self,
        s: &Simple,
        sc: &mut Scope,
        written_from: Option<&str>,
    ) -> (Feed, Flow) {
        if self.in_guess && !self.take_guess_reading() {
            return (None, Flow::on(None));
        }
        // Substitutions run first, in the current cwd.
        for a in &s.assigns {
            if let Some(v) = &a.value {
                self.word_subs(v, sc, None);
            }
        }
        for w in &s.words {
            self.word_subs(w, sc, None);
        }
        let mut output_args = Vec::new();
        for p in &s.procsubs {
            let mut inner = sc.clone();
            if p.output {
                output_args.push((&p.node, inner));
            } else {
                self.node(&p.node, &mut inner, None);
            }
        }
        let assigns: Vec<(String, Arg)> = s
            .assigns
            .iter()
            .map(|a| {
                let mut v = match &a.value {
                    Some(w) => self.resolve(w, sc),
                    None => Arg::unknown("(array)"),
                };
                if a.append {
                    v.text = match (sc.vars.get(&a.name), v.text) {
                        (Some(old), Some(new)) => Some(format!("{old}{new}")),
                        _ => None,
                    };
                }
                (a.name.clone(), v)
            })
            .collect();
        let mut argv: Vec<Arg> = Vec::new();
        for w in &s.words {
            argv.extend(self.expand(w, sc));
        }

        // Bash expands the command words before applying redirects in order.
        // Without a command, fd assignments live only for the redirects.
        let mut temporary;
        let redirect_scope = if argv.is_empty() && !s.redirects.is_empty() {
            temporary = sc.clone();
            &mut temporary
        } else {
            &mut *sc
        };
        let mut r = self.redirects(&s.redirects, redirect_scope, None);
        if argv.is_empty() {
            r.apply_moves(sc, true);
            // Bare assignments set shell variables.
            for (n, v) in assigns {
                sc.set(&n, v.text);
            }
            // A redirection on its own opens and closes its fd: bash stores
            // nothing in a `{var}` it names.
            if !r.writes.is_empty() {
                let mut inv = Invocation::new(vec![Arg::lit(":")], sc.cwd.clone());
                inv.writes = r.writes;
                self.out.invocations.push(inv);
            }
            return (None, Flow::on(None));
        }

        // Inherit the enclosing input or persistent stdin when fd 0 was left alone.
        let stdin = r
            .binding(0)
            .or(r.inherited.take())
            .unwrap_or_else(|| sc.stdin());

        let mut inv = Invocation::new(argv, sc.cwd.clone());
        inv.assigns = assigns;
        inv.writes = std::mem::take(&mut r.writes);
        inv.stdin = stdin.value.clone();
        let mut extra = Vec::new();
        self.peel(&mut inv, &mut extra);
        let consumes_stdin = inv.via.contains(&"xargs");
        // The stage whose output the command still reads once its redirects
        // are applied: a peeled xargs has already taken stdin for its
        // arguments.
        let reads = if consumes_stdin {
            &[][..]
        } else {
            &stdin.producers
        };
        let written = written_from.filter(|_| sc.pipe_context == PipeContext::LocalStage);
        inv.set_pipe_producers(reads, written);
        if inv.argv.first().is_some_and(|a| a.text.is_none()) {
            // `$CMD args`: anything could run, including a `cd`.
            self.out.note("computed-command");
        }
        let keeps_redirects = inv.name() == Some("exec") && inv.via.iter().all(|v| *v == "command");
        let name = inv.name().map(str::to_owned);
        for (node, mut inner) in output_args {
            // This pipe receives writes to the argument. A tee writes its
            // effective input to that path, including redirected input.
            let value = if name.as_deref() == Some("tee") {
                inv.stdin.clone().unwrap_or(Stdin::Unknown)
            } else {
                Stdin::Unknown
            };
            inner.set_stdin(InputBinding::redirected(value));
            self.node(node, &mut inner, None);
        }
        let func = inv
            .argv
            .first()
            .and_then(Arg::as_str)
            .filter(|_| inv.via.is_empty())
            .and_then(|n| sc.funcs.get(n).cloned());
        // Only recognize status when the syntax names one of these builtins
        // without expansions, redirects or a launcher in front.
        let literal = if inv.via.is_empty()
            && s.assigns.is_empty()
            && s.redirects.is_empty()
            && s.procsubs.is_empty()
            && func.is_none()
        {
            match inv.argv.first().and_then(Arg::as_str) {
                Some(":" | "true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            }
        } else {
            None
        };
        if !r.moved_from_scope.is_empty() {
            let same_shell = func.is_some() || inv.is_shell_builtin() || keeps_redirects;
            r.apply_moves(sc, same_shell);
        }
        let run = |w: &mut Self, sc: &mut Scope| -> (Option<Stdin>, Flow) {
            if r.fails && matches!(name.as_deref(), Some("cd" | "pushd" | "popd")) {
                // A redirect that cannot be opened stops the command, if the
                // filesystem is as it looks now: the cwd is uncertain.
                w.out.note("cd-target");
                sc.forget_cwd();
                (None, Flow::on(None))
            } else if let Some(bodies) = func {
                (None, w.call(&bodies, &inv.assigns, sc, written_from))
            } else {
                // SSH forwards the effective input, including redirects on
                // an enclosing local group or function call.
                let (feed, mut flow) = w.semantics(&inv, sc, reads, r.fails);
                // A `cd` that cannot enter its target reports it through the
                // walker, as does `eval` or `source` for a payload ending in one.
                let failed_cd = w.failed_cd.take();
                flow.failed_cd = flow.failed_cd.or(failed_cd);
                if flow.falls && flow.status.is_none() {
                    // Such a `cd` fails; a bare `true` or `false` is its status.
                    flow.status = if flow.failed_cd.is_some() {
                        Some(false)
                    } else {
                        literal
                    };
                }
                (feed, flow)
            }
        };
        if consumes_stdin && (r.fds.contains_key(&0) || sc.fds.contains_key(&0)) {
            r.fds.insert(
                0,
                InputBinding {
                    value: inv.stdin.clone(),
                    ..InputBinding::default()
                },
            );
        }
        let (feed, flow) = if keeps_redirects {
            // A bare exec keeps its redirects in this shell.
            sc.fds.extend(r.fds);
            run(self, sc)
        } else {
            // A function or payload inherits every effective descriptor
            // for the duration of the command.
            self.with_fds(sc, r.fds, run)
        };
        // Known content written to a file (`cat > x.sh <<EOF`).
        if let Some(Stdin::Text(t)) = &feed {
            for p in inv.writes.iter().flatten() {
                sc.files.insert(p.clone(), t.clone());
            }
        }
        if name.as_deref() == Some("tee") {
            if let Some(Stdin::Text(t)) = &inv.stdin {
                for a in inv.args().iter().filter(|a| !a.is_option()) {
                    if let Some(p) = inv.path(a) {
                        sc.files.insert(p, t.clone());
                    }
                }
            }
        }
        let piped_out = feed.clone().unwrap_or(Stdin::Unknown);
        self.out.invocations.push(inv);
        self.out.invocations.extend(extra);
        for (fds, p) in r.out_procsubs {
            let mut inner = sc.clone();
            inner.fds.extend(fds);
            inner.set_stdin(InputBinding::redirected(piped_out.clone()));
            self.node(&p, &mut inner, None);
        }
        (name.map(|n| (feed.unwrap_or(Stdin::Unknown), n)), flow)
    }

    /// Run a shell function's body in the caller's shell, where it reads
    /// what a pipeline hands the call: `from` names the stage before it.
    /// The call goes on in what the body left, by the status it left with:
    /// a `return` is one way for it to end.
    fn call(
        &mut self,
        bodies: &[Rc<Node>],
        assigns: &[(String, Arg)],
        sc: &mut Scope,
        from: Option<&str>,
    ) -> Flow {
        if self.depth >= MAX_DEPTH {
            self.out.note("function-recursion");
            return Flow::on(None);
        }
        self.depth += 1;
        self.frames += 1;
        let outer = sc.shadowed_ifs.take();
        // A prefix assignment is already local to this invocation. A later
        // `local IFS` in the same frame keeps its value.
        for (name, value) in assigns {
            if name == "IFS" {
                sc.shadow_ifs();
                sc.set(name, value.text.clone());
            }
        }
        let mut outcomes = None;
        let exits = if let [body] = bodies {
            Exits::invocation(self.node(body, sc, from), sc)
        } else {
            let mut scopes = Vec::new();
            let mut exits = Vec::new();
            for b in bodies {
                let mut inner = sc.clone();
                let flow = self.node(b, &mut inner, from);
                exits.push(Exits::invocation(flow, &inner));
                scopes.push(inner);
            }
            outcomes = Some(scopes);
            Exits::either_all(exits.into_iter())
        };
        self.frames -= 1;
        self.depth -= 1;
        if let Some(scopes) = outcomes {
            // One of the bodies runs; each outcome already carries the
            // incoming descriptors it leaves alone, so the state from before
            // the call is no exit of its own.
            let fds = join_descriptors(scopes.iter().map(|s| s.fds.clone()));
            sc.merge(scopes, fds);
        }
        let mut flow = exits.finish(sc, Vec::new());
        sc.leave_function(&outer);
        flow.at_exits(|s| s.leave_function(&outer));
        flow.falls = true;
        flow
    }

    /// Apply what the shell itself does with this command: `cd`, variable
    /// builtins, `eval`, shells fed code, interpreters fed code. Returns
    /// the literal text the command prints, for a following pipe stage, and
    /// where control goes afterwards ([`Flow`]). `fails`: a redirection on
    /// the command cannot be opened, which stops it before it runs.
    /// `stdin_producers` names the stages the command can read from.
    fn semantics(
        &mut self,
        inv: &Invocation,
        sc: &mut Scope,
        stdin_producers: &[String],
        fails: bool,
    ) -> (Option<Stdin>, Flow) {
        let flow = Flow::on(None);
        let Some(name) = inv.name().map(str::to_owned) else {
            return (None, flow);
        };
        let args = inv.args();
        let in_shell = inv.in_shell();
        match name.as_str() {
            "cd" | "pushd" | "popd" if in_shell => self.cd(&name, args, &inv.assigns, sc),
            // `return [n]` ends the function or sourced file it is in, with
            // the status `n` (modulo 256) or, without `n`, the last one.
            // Elsewhere bash reports an error and goes on; so it does when a
            // redirection on the `return` cannot be opened.
            "return" if in_shell && !fails && self.frames > 0 => {
                let status = args
                    .first()
                    .and_then(Arg::as_str)
                    .and_then(|n| n.trim().parse::<i64>().ok())
                    .map(|n| n & 0xff == 0);
                return (
                    None,
                    Flow {
                        falls: false,
                        status,
                        returns: vec![(status, sc.clone())],
                        ..Flow::default()
                    },
                );
            }
            "export" | "declare" | "typeset" | "local" | "readonly" if in_shell => {
                let nameref = args.iter().any(|a| {
                    a.as_str()
                        .is_some_and(|t| t.starts_with('-') && t.contains('n'))
                });
                // In a function these declare locals, unless `-g`.
                let local = self.frames > 0
                    && (name == "local"
                        || matches!(name.as_str(), "declare" | "typeset")
                            && !args.iter().any(|a| {
                                a.as_str()
                                    .is_some_and(|t| t.starts_with('-') && t.contains('g'))
                            }));
                for a in args.iter().filter(|a| !a.is_option()) {
                    let raw = a.as_str().unwrap_or(&a.raw);
                    if local && matches!(raw.split(['=', '+', '[']).next(), Some("IFS")) {
                        sc.shadow_ifs();
                    }
                    let Some((n, v)) = raw.split_once('=') else {
                        if name == "readonly" {
                            sc.readonly.insert(raw.to_owned());
                        }
                        continue;
                    };
                    let (n, append) = match n.strip_suffix('+') {
                        Some(base) => (base, true),
                        None => (n, false),
                    };
                    let n = n.split('[').next().unwrap_or(n).to_owned();
                    let value = if nameref
                        || append
                        || a.text.is_none()
                        || raw.contains('[') && raw.find('[') < raw.find('=')
                    {
                        None
                    } else {
                        Some(v.to_owned())
                    };
                    sc.set(&n, value);
                    if name == "readonly" {
                        sc.readonly.insert(n);
                    }
                }
            }
            "unset" if in_shell => {
                let mut operands = args.iter().peekable();
                while let Some(opt) = operands.next_if(|a| a.is_option()) {
                    if opt.is("--") {
                        break;
                    }
                    // Only a valid variable unset can restore default splitting.
                    if !opt
                        .as_str()
                        .is_some_and(|s| s[1..].chars().all(|c| matches!(c, 'v' | 'n')))
                    {
                        return (None, flow);
                    }
                }
                for a in operands {
                    match a.as_str() {
                        Some(t) => sc.unset(t),
                        None => self.out.note("unset-computed"),
                    }
                }
            }
            "read" | "mapfile" | "readarray" | "getopts" | "printf" if in_shell => {
                return (self.assigning_builtin(&name, inv, sc), flow);
            }
            "source" | "." if in_shell => {
                let script = args.first().and_then(|a| inv.path(a));
                match script.and_then(|p| sc.files.get(&p).cloned()) {
                    // The payload runs in this shell: its last command decides
                    // the status, and a `return` in it ends no more than the
                    // file, leaving the caller what it had then.
                    Some(src) => {
                        self.frames += 1;
                        let payload = self.payload(&src, sc, true, "shell-payload");
                        self.frames -= 1;
                        let mut flow = Exits::invocation(payload, sc).finish(sc, Vec::new());
                        flow.falls = true;
                        return (None, flow);
                    }
                    None => {
                        // An unread file can set any variable.
                        self.out.note("source");
                        let home = sc.vars.get("HOME").cloned();
                        sc.vars.clear();
                        sc.inherited_shell = None;
                        if let Some(h) = home {
                            sc.vars.insert("HOME".to_owned(), h);
                        }
                    }
                }
            }
            // The payload runs in this shell, inside the function it may be
            // in: a `return` there returns from that function.
            "eval" => {
                if args.iter().all(|a| a.text.is_some()) {
                    let src: Vec<&str> = args.iter().filter_map(Arg::as_str).collect();
                    return (None, self.payload(&src.join(" "), sc, true, "eval-payload"));
                } else {
                    self.out.note("eval-computed");
                }
            }
            "echo" => {
                let words: Option<Vec<&str>> = args
                    .iter()
                    .filter(|a| !(a.is("-n") || a.is("-e") || a.is("-E")))
                    .map(Arg::as_str)
                    .collect();
                return (
                    Some(words.map_or(Stdin::Unknown, |w| Stdin::Text(w.join(" ") + "\n"))),
                    flow,
                );
            }
            "cat" if args.is_empty() || args.iter().all(|a| a.is("-")) => {
                return (inv.stdin.clone(), flow);
            }
            "mkdir" => {
                for a in args.iter().filter(|a| !a.is_option()) {
                    if let Some(p) = inv.path(a) {
                        self.created.insert(p);
                    }
                }
            }
            "git" => {
                // Directories git creates: `clone <url> [dir]`, `worktree add <path>`.
                let pos: Vec<&Arg> = args.iter().filter(|a| !a.is_option()).collect();
                let made = match pos
                    .iter()
                    .filter_map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    ["clone", url] => Some(
                        url.trim_end_matches('/')
                            .rsplit(['/', ':'])
                            .next()
                            .unwrap_or("")
                            .trim_end_matches(".git")
                            .to_owned(),
                    ),
                    ["clone", _, dir, ..] => Some((*dir).to_owned()),
                    ["worktree", "add", path, ..] => Some((*path).to_owned()),
                    _ => None,
                };
                if let Some(p) = made
                    .filter(|m| !m.is_empty())
                    .and_then(|m| inv.path(&Arg::lit(&m)))
                {
                    self.created.insert(p);
                }
            }
            "ssh" => self.ssh(inv, stdin_producers),
            "su" => self.su(inv, sc, stdin_producers),
            n if SHELLS.contains(&n) => self.shell(inv, sc),
            n if is_interpreter(n) => {
                let inline = args.iter().any(|a| {
                    a.as_str().is_some_and(|t| {
                        matches!(t, "-c" | "-e" | "-E" | "-") || t.starts_with("-c")
                    })
                });
                if inline
                    || inv
                        .stdin
                        .as_ref()
                        .is_some_and(|input| !input.texts().is_empty())
                {
                    self.out.note("interpreter-payload");
                }
            }
            _ => {
                // A script this command wrote, run by path (`./x.sh`).
                if let Some(first) = inv.argv.first() {
                    if let Some(src) = inv
                        .path(first)
                        .filter(|_| first.as_str().is_some_and(|t| t.contains('/')))
                        .and_then(|p| sc.files.get(&p).cloned())
                    {
                        if src.starts_with("#!")
                            && !src.lines().next().is_some_and(|l| l.contains("sh"))
                        {
                            self.out.note("interpreter-payload");
                        } else {
                            self.payload(&src, &mut sc.fresh_shell(), false, "shell-payload");
                        }
                    }
                }
            }
        }
        (None, flow)
    }

    fn cd(&mut self, name: &str, args: &[Arg], assigns: &[(String, Arg)], sc: &mut Scope) {
        // `NAME=value cd`: bash applies the assignment to the builtin it
        // precedes, so it wins over the shell's own variable.
        let var = |n: &str| -> Option<&str> {
            match assigns.iter().rev().find(|(k, _)| k == n) {
                Some((_, v)) => v.as_str(),
                None => sc.vars.get(n).map(String::as_str),
            }
        };
        let mut ops: Vec<&Arg> = Vec::new();
        let mut no_cd = false;
        let mut dashdash = false;
        for a in args {
            match a.as_str() {
                Some("--") if !dashdash => dashdash = true,
                Some("-n") if !dashdash && name != "cd" => no_cd = true,
                Some(t)
                    if !dashdash
                        && t.starts_with('-')
                        && t.len() > 1
                        && !t[1..].starts_with(|c: char| c.is_ascii_digit()) => {}
                _ => ops.push(a),
            }
        }
        if name == "popd" {
            match ops.first().and_then(|a| a.as_str()) {
                Some(t) if t.starts_with('+') || t.starts_with('-') => {
                    // Removes a stack entry; `+0`/`-<last>` would also cd.
                    if t == "+0" {
                        sc.forget_cwd();
                        self.out.note("dirstack");
                    }
                    sc.dirstack.pop();
                }
                _ if no_cd => {
                    sc.dirstack.pop();
                }
                _ => {
                    if let Some(d) = sc.dirstack.pop() {
                        self.restore(sc, d);
                    }
                    // An empty stack is an error: the cwd stays.
                }
            }
            return;
        }
        let rotation =
            |a: &Arg| name == "pushd" && a.as_str().is_some_and(|t| t.starts_with(['+', '-']));
        let path = |t: &str| {
            if t.starts_with('/') {
                Some(repo::normalize(t))
            } else {
                sc.cd_base().map(|base| repo::join(base, t))
            }
        };
        let target_for = |operand: Option<&Arg>| match operand {
            None if name == "cd" => var("HOME").and_then(path),
            None => sc.dirstack.last().cloned().flatten(),
            Some(a) if name == "cd" && a.is("-") => var("OLDPWD").and_then(path),
            Some(a) if rotation(a) => None,
            Some(a) => a.as_str().and_then(path),
        };
        if !no_cd && ops.iter().any(|a| a.may_vanish) {
            let mut kept = ops.iter().copied().filter(|a| !a.may_vanish);
            let operand = kept.next();
            if kept.next().is_none() {
                let target = target_for(operand).filter(|t| self.can_enter(t));
                if ops.len() == 1 {
                    // If the word stays, the only operand is an unknown path.
                    self.out.note("cd-target");
                    sc.cwd = None;
                }
                if let Some(t) = target {
                    let guess = if (self.enterable)(&t) {
                        (self.physical)(&t)
                    } else {
                        t
                    };
                    // Failure leaves every incoming directory reachable.
                    sc.add_guesses(&[guess], false);
                }
                return;
            }
        }
        if ops.len() > 1 {
            return;
        }
        match ops.first() {
            None if name == "pushd" => {
                // `pushd` alone swaps the top two entries.
                let top = sc.dirstack.pop();
                if let Some(t) = top {
                    let cur = sc.definite_pwd();
                    sc.dirstack.push(cur);
                    self.restore(sc, t);
                }
                return;
            }
            Some(a) if rotation(a) => {
                // Rotation: the new cwd is some stack entry.
                sc.forget_cwd();
                self.out.note("dirstack");
                return;
            }
            _ => {}
        }
        let Some(target) = target_for(ops.first().copied()) else {
            self.out.note("cd-target");
            sc.forget_cwd();
            return;
        };
        if !self.can_enter(&target) {
            if self.dir_exists(&target) {
                // Not a directory, or one this process cannot enter: bash's
                // cd fails and keeps the cwd.
                self.failed_cd = Some(target);
                return;
            }
            if !self.cd_chained {
                // It may fail, or something this walk cannot see may create it.
                self.out.note("cd-target");
                sc.forget_cwd();
                return;
            }
            // In a chain, what follows `&&` runs only if the cd worked, and
            // is judged from the target. What follows `||` runs where the
            // session still is, and so does what follows the chain, unless
            // something this walk cannot see created the target: the chain
            // leaves the cwd unknown.
            self.last_missing = Some(target.clone());
            self.failed_cd = Some(target);
            self.missing_cd = true;
            return;
        }
        if name == "pushd" {
            if no_cd {
                sc.dirstack.push(Some(target));
                return;
            }
            sc.dirstack.push(sc.definite_pwd());
        }
        if let Some(c) = sc.definite_pwd() {
            sc.vars.insert("OLDPWD".to_owned(), c);
        } else {
            sc.vars.remove("OLDPWD");
        }
        self.enter(sc, target);
    }

    /// Return to a remembered `$PWD` (`popd`, a bare `pushd` swap); `None` is
    /// a directory the walk lost track of.
    fn restore(&self, sc: &mut Scope, pwd: Option<String>) {
        match pwd {
            Some(t) => self.enter(sc, t),
            None => {
                sc.forget_cwd();
                sc.spelled = None;
                sc.maybe_cwd = None;
            }
        }
    }

    /// Enter `target` as spelled: a directory that exists is entered by its
    /// physical path (what the kernel resolves relative operands against),
    /// while the spelling is kept for the `cd` builtin's own `..`. One this
    /// walk only assumes (made earlier in the command) stays as spelled.
    fn enter(&self, sc: &mut Scope, target: String) {
        // A definite cwd settles what a failed-cd chain left open.
        sc.maybe_cwd = None;
        sc.clear_guesses();
        if (self.enterable)(&target) {
            let phys = (self.physical)(&target);
            sc.spelled = (phys != target).then(|| (target, phys.clone()));
            sc.cwd = Some(phys);
        } else {
            sc.spelled = None;
            sc.cwd = Some(target);
        }
    }

    /// `read`, `mapfile`, `getopts`, `printf -v`: they assign variables from
    /// input the guard cannot see.
    fn assigning_builtin(&mut self, name: &str, inv: &Invocation, sc: &mut Scope) -> Option<Stdin> {
        let args = inv.args();
        match name {
            "printf" => {
                let mut it = args.iter().peekable();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        Some("-v") => {
                            if let Some(t) = it.next().and_then(Arg::as_str) {
                                sc.set(t.split('[').next().unwrap_or(t), None);
                            }
                            return None;
                        }
                        Some(t) if t.starts_with("-v") => {
                            sc.set(t[2..].split('[').next().unwrap_or(""), None);
                            return None;
                        }
                        _ => {}
                    }
                }
                // Plain printf: its output, when every argument is literal
                // and holds no format directive.
                let words: Option<Vec<&str>> = args.iter().map(Arg::as_str).collect();
                return Some(match words {
                    Some(w) if !w.is_empty() && !w[0].contains('%') && w.len() == 1 => {
                        Stdin::Text(w[0].replace("\\n", "\n"))
                    }
                    _ => Stdin::Unknown,
                });
            }
            "getopts" => {
                if let Some(t) = args.get(1).and_then(Arg::as_str) {
                    sc.set(t, None);
                }
            }
            _ => self.read_builtin(name, args, sc),
        }
        None
    }

    /// `read`, `mapfile` and `readarray`: mark what they assign as unknown.
    /// Options are read as bash's getopt does: flags group (`-rs`), a value
    /// is the rest of its word or else the next one (`-t5`, `-st 5`), and
    /// `--` or the first name ends them.
    fn read_builtin(&mut self, name: &str, args: &[Arg], sc: &mut Scope) {
        let read = name == "read";
        // The options that take a value differ: `-t` and `-s` are flags in
        // one builtin and take a value in the other.
        let with_value = if read { "adinNptu" } else { "cCdnOsu" };
        let mut names = Vec::new();
        let mut array = None;
        let mut options = true;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(t) = a.as_str() else {
                self.out.note("read-target");
                continue;
            };
            if options && t == "--" {
                options = false;
            } else if let Some(flags) = t.strip_prefix('-').filter(|f| options && !f.is_empty()) {
                let Some((at, c)) = flags.char_indices().find(|(_, c)| with_value.contains(*c))
                else {
                    continue;
                };
                let attached = &flags[at + c.len_utf8()..];
                let value = match attached {
                    "" => it.next().map(Arg::as_str),
                    glued => Some(Some(glued)),
                };
                if read && c == 'a' {
                    match value {
                        Some(Some(v)) => array = Some(v),
                        Some(None) => self.out.note("read-target"),
                        None => {}
                    }
                }
            } else {
                options = false;
                names.push(t);
            }
        }
        // `read -a` assigns the array and no other name; `mapfile` takes one.
        if let Some(array) = array {
            names = vec![array];
        } else if !read {
            names.truncate(1);
        }
        if names.is_empty() {
            names.push(if read { "REPLY" } else { "MAPFILE" });
        }
        for n in names {
            sc.set(n.split('[').next().unwrap_or(n), None);
        }
    }

    /// `bash -c '…'`, `sh <<EOF`, `echo … | bash`, `bash x.sh` (written
    /// earlier in this command).
    fn shell(&mut self, inv: &Invocation, sc: &mut Scope) {
        let sc = &mut sc.fresh_shell();
        let args = inv.args();
        let mut i = 0;
        let mut c_flag = false;
        while i < args.len() {
            let Some(t) = args[i].as_str() else { break };
            if t == "--" {
                i += 1;
                break;
            }
            if t.starts_with('-') || t.starts_with('+') {
                if !t.starts_with("--") && t[1..].contains('c') {
                    c_flag = true;
                }
                // `-o opt` / `-O opt` take an operand.
                if matches!(t, "-o" | "-O" | "+o" | "+O" | "--rcfile" | "--init-file") {
                    i += 1;
                }
                i += 1;
                continue;
            }
            break;
        }
        if c_flag {
            if let Some(a) = args.get(i) {
                match (a.as_str(), &inv.xargs_input) {
                    (Some(src), _) => {
                        self.payload(src, sc, false, "shell-payload");
                    }
                    (None, Some(input)) if a.raw == "{xargs-input}" => {
                        for line in input.lines().filter(|l| !l.trim().is_empty()) {
                            self.payload(line, sc, false, "shell-payload");
                        }
                    }
                    (None, _) => self.out.note("shell-payload-computed"),
                }
            }
            return;
        }
        if let Some(script) = args.get(i) {
            // `bash script.sh`: runs a file; readable only if this command
            // wrote it.
            match inv.path(script).and_then(|p| sc.files.get(&p).cloned()) {
                Some(src) => {
                    self.payload(&src, sc, false, "shell-payload");
                }
                None if (script.text.is_none() || script.glob) && !sc.files.is_empty() => {
                    self.out.note("script-computed");
                }
                None => {}
            }
            return;
        }
        self.stdin_payload(inv, sc);
    }

    /// A shell reading its program from stdin.
    fn stdin_payload(&mut self, inv: &Invocation, sc: &mut Scope) {
        let Some(input) = &inv.stdin else { return };
        for src in input.texts() {
            // This input is the child's program. Its commands cannot
            // read the entire program again from the same descriptor.
            let mut inner = sc.clone();
            inner.fds.remove(&0);
            self.payload(src, &mut inner, false, "shell-payload");
        }
        if input.has_unknown() {
            self.out.note("shell-stdin");
        }
    }

    /// `ssh host 'cmd'` / `ssh host <<EOF`: a shell on another machine. Its
    /// cwd and variables are unknown. ssh forwards its stdin to the remote
    /// side, unless `-n`, or `-f` which implies it, reads `/dev/null`.
    /// The remote command inherits the input and its producers. With no
    /// remote command, the login shell reads that input as its program
    /// (loom-guard#171).
    fn ssh(&mut self, inv: &Invocation, stdin_producers: &[String]) {
        let mut rest = inv.args();
        let mut saw_host = false;
        let mut stdin_null = None;
        let mut fork_after_auth = None;
        let mut no_session = None;
        while let [arg, tail @ ..] = rest {
            let word = arg.as_str();
            if word == Some("--") {
                // Before the destination, the next word is the host. After
                // it, every remaining word belongs to the remote command.
                rest = if saw_host {
                    tail
                } else {
                    tail.get(1..).unwrap_or(&[])
                };
                break;
            }
            let Some(flags) = word
                .and_then(|t| t.strip_prefix('-'))
                .filter(|t| !t.is_empty())
            else {
                if saw_host {
                    break;
                }
                saw_host = true;
                rest = tail;
                continue;
            };
            rest = tail;
            let mut flags = flags.chars();
            while let Some(flag) = flags.next() {
                match flag {
                    'G' => return, // OpenSSH prints its configuration and exits.
                    'n' => stdin_null = Some(true),
                    'f' => fork_after_auth = Some(true),
                    'N' => no_session = Some(true),
                    's' => {
                        // The subsystem flag also sets SessionType. OpenSSH
                        // rejects combining it with a sessionless mode.
                        no_session.get_or_insert(false);
                    }
                    // An option operand consumes the rest of its cluster or
                    // the next word, including any flag-looking characters.
                    c if "BDEFIJLOPQRSWbceilmopw".contains(c) => {
                        let operand = if flags.as_str().is_empty() {
                            rest.split_off_first().and_then(Arg::as_str)
                        } else {
                            Some(flags.as_str())
                        };
                        if c == 'o' {
                            // Each configuration keyword uses its first value.
                            match operand.and_then(ssh_config_option) {
                                Some(SshConfigOption::StdinNull(value)) => {
                                    stdin_null.get_or_insert(value);
                                }
                                Some(SshConfigOption::ForkAfterAuthentication(value)) => {
                                    fork_after_auth.get_or_insert(value);
                                }
                                Some(SshConfigOption::NoSession(value)) => {
                                    no_session.get_or_insert(value);
                                }
                                None => {}
                            }
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        if no_session == Some(true) {
            return;
        }
        // Both the configuration keyword and its short flag, -f, imply -n.
        let forwards = stdin_null != Some(true) && fork_after_auth != Some(true);
        let mut remote = Scope {
            pipe_context: PipeContext::Forwarded,
            ..Scope::default()
        };
        if rest.is_empty() {
            // `ssh h <<EOF`, `curl … | ssh h`: a login shell reading its
            // program from stdin. Which shell the host runs is unknown, so
            // the walk records it as the generic one, on the input ssh
            // forwards and piped from the stage ssh reads, ahead of the
            // program it reads.
            if forwards {
                let mut login = Invocation::new(vec![Arg::lit("sh")], None);
                login.stdin = inv.stdin.clone();
                login.set_pipe_producers(stdin_producers, None);
                self.out.invocations.push(login);
                self.stdin_payload(inv, &mut remote);
            }
            return;
        }
        // The remote command reads what this one does.
        if forwards {
            remote.set_stdin(InputBinding {
                value: inv.stdin.clone(),
                producers: stdin_producers.to_vec(),
            });
        }
        let words: Option<Vec<&str>> = rest.iter().map(Arg::as_str).collect();
        match words {
            Some(w) => {
                self.payload(&w.join(" "), &mut remote, false, "shell-payload");
            }
            None => self.out.note("shell-payload-computed"),
        }
    }

    /// `su -c '…'`, `su`: a shell as another user. su runs the executable it
    /// selects: the one `-s` names, `$SHELL` where the environment is kept,
    /// else the user's shell, which is not known and stands as `sh`. That
    /// executable takes `-c` and the program, then the words after the user,
    /// so a program is read as shell code only where it is a shell. su hands
    /// its stdin on to the selected executable. When the executable is
    /// unknown, the walk records `su-shell` and visits the program without
    /// attributing the inherited pipes to its commands.
    fn su(&mut self, inv: &Invocation, sc: &Scope, stdin_producers: &[String]) {
        let Some(run) = su_run(inv.args()) else {
            return;
        };
        let shell = match run.shell {
            Some(named) => named,
            None if run.preserved => inv
                .assign("SHELL")
                .cloned()
                .or_else(|| {
                    sc.vars
                        .get("SHELL")
                        .or(sc.inherited_shell.as_ref())
                        .map(|v| Arg::lit(v))
                })
                .unwrap_or_else(|| Arg::unknown("$SHELL")),
            None => Arg::lit("sh"),
        };
        let known = shell.text.is_some();
        if !known {
            self.out.note("su-shell");
        }
        let mut started = Invocation::new(vec![shell], inv.cwd.clone());
        started.via = inv.via.clone();
        started.via.push("su");
        started.stdin = inv.stdin.clone();
        let is_shell = started.name().is_some_and(|n| SHELLS.contains(&n));
        // Shells outside `SHELLS` that take a program with `-c` too.
        let takes_program = is_shell
            || started
                .name()
                .is_some_and(|n| ["rbash", "csh", "tcsh", "yash", "posh"].contains(&n));
        let mut inner = sc.fresh_shell();
        inner.pipe_context = PipeContext::Forwarded;
        if !known {
            for input in inner.fds.values_mut() {
                input.producers.clear();
            }
        }
        match run.command {
            Some(command) if takes_program || !known => match command.as_str() {
                Some(src) => {
                    self.payload(src, &mut inner, false, "shell-payload");
                }
                None => self.out.note("shell-payload-computed"),
            },
            command => {
                if let Some(command) = command {
                    started.argv.extend([Arg::lit("-c"), command]);
                }
                started.argv.extend(run.args);
                if known {
                    started.set_pipe_producers(stdin_producers, None);
                }
                if is_shell {
                    self.shell(&started, &mut inner);
                } else if !known {
                    self.stdin_payload(&started, &mut inner);
                }
                self.out.invocations.push(started);
            }
        }
    }

    /// Peel launchers off `inv.argv` in place. `find -exec` and similar add
    /// separate invocations to `extra`.
    fn peel(&mut self, inv: &mut Invocation, extra: &mut Vec<Invocation>) {
        let mut xargs_replace: Option<String> = None;
        for _ in 0..16 {
            let Some(name) = inv.name().map(str::to_owned) else {
                return;
            };
            let args: Vec<Arg> = inv.args().to_vec();
            let peeled = match name.as_str() {
                "sudo" | "doas" => self.peel_sudo(inv, &args),
                "env" => self.peel_env(inv, &args),
                "nice" => skip_opts(&args, &["-n", "--adjustment"], 0, |t| {
                    t.len() > 1 && t[1..].chars().all(|c| c.is_ascii_digit())
                }),
                "timeout" => {
                    skip_opts(&args, &["-s", "--signal", "-k", "--kill-after"], 1, |_| false)
                }
                "nohup" | "builtin" => Some(0),
                "time" => skip_opts(&args, &["-f", "--format", "-o", "--output"], 0, |_| false),
                "exec" => skip_opts(&args, &["-a"], 0, |_| false),
                "command" => {
                    // `command -v x` / `-V` only looks the name up.
                    if args.iter().any(|a| a.is("-v") || a.is("-V")) {
                        return;
                    }
                    skip_opts(&args, &[], 0, |_| false)
                }
                "stdbuf" => skip_opts(&args, &["-i", "-o", "-e"], 0, |_| false),
                "ionice" => skip_opts(&args, &["-c", "-n", "-p", "-P", "-u"], 0, |_| false),
                "xargs" => {
                    let at = self.peel_xargs(&args, &mut xargs_replace);
                    if at.is_some() {
                        if let Some(Stdin::Text(t)) = inv.stdin.take() {
                            inv.xargs_input = Some(t);
                        }
                    }
                    at
                }
                "find" => {
                    self.find_exec(inv, &args, extra);
                    return;
                }
                _ => return,
            };
            match peeled {
                Some(k) if k < args.len() => {
                    inv.via.push(launcher_name(&name));
                    inv.argv = args[k..].to_vec();
                    if name == "xargs" {
                        match xargs_replace.take() {
                            // The input replaces the token in the arguments.
                            Some(r) => {
                                for a in inv.argv.iter_mut() {
                                    if a.as_str().is_some_and(|t| t.contains(r.as_str())) {
                                        *a = Arg::unknown("{xargs-input}");
                                    }
                                }
                            }
                            // Otherwise it is appended.
                            None => inv.argv.push(Arg::unknown("{xargs-input}")),
                        }
                    }
                }
                Some(_) => return, // the launcher alone (`sudo -v`, `env`)
                None => {
                    self.out.note("launcher-option");
                    return;
                }
            }
        }
    }

    fn peel_sudo(&mut self, inv: &mut Invocation, args: &[Arg]) -> Option<usize> {
        let with_arg = [
            "-u",
            "-g",
            "-C",
            "-h",
            "-p",
            "-r",
            "-t",
            "-U",
            "-D",
            "-T",
            "-R",
            "--user",
            "--group",
            "--close-from",
            "--host",
            "--prompt",
            "--role",
            "--type",
            "--other-user",
            "--chdir",
            "--command-timeout",
            "--chroot",
        ];
        let mut shell_mode = false;
        let mut i = 0;
        while i < args.len() {
            let Some(t) = args[i].as_str() else {
                if args[i].is_option() {
                    self.out.note("launcher-option");
                }
                return Some(i);
            };
            if t == "--" {
                i += 1;
                break;
            }
            if t == "-D" || t == "--chdir" {
                inv.cwd = args.get(i + 1).and_then(|a| inv.path(a));
                if inv.cwd.is_none() {
                    self.out.note("launcher-cwd");
                }
                i += 2;
                continue;
            }
            if let Some(d) = t.strip_prefix("--chdir=") {
                inv.cwd = inv.path(&Arg::lit(d));
                i += 1;
                continue;
            }
            if with_arg.contains(&t) {
                i += 2;
                continue;
            }
            if t == "--shell" || t == "--login" {
                shell_mode = true;
                i += 1;
                continue;
            }
            if t.starts_with("--") {
                i += 1; // --preserve-env[=…], --non-interactive, …
                continue;
            }
            if t.starts_with('-') && t.len() > 1 {
                if t[1..].contains(['s', 'i']) {
                    shell_mode = true;
                }
                i += 1;
                continue;
            }
            if is_assignment(t) {
                inv.assigns.push(split_assign(&args[i]));
                i += 1;
                continue;
            }
            return Some(i);
        }
        if i >= args.len() && shell_mode {
            // `sudo -s` / `sudo -i` alone: a root shell reading stdin.
            inv.via.push("sudo");
            inv.argv = vec![Arg::lit("sh")];
        }
        Some(i)
    }

    fn peel_env(&mut self, inv: &mut Invocation, args: &[Arg]) -> Option<usize> {
        let mut i = 0;
        while i < args.len() {
            let Some(t) = args[i].as_str() else {
                if args[i].is_option() {
                    self.out.note("launcher-option");
                    return None;
                }
                return Some(i);
            };
            match t {
                "--" => return Some(i + 1),
                "-i" | "--ignore-environment" | "-0" | "--null" | "-v" | "--debug" | "-" => i += 1,
                "-u" | "--unset" => i += 2,
                "-C" | "--chdir" => {
                    inv.cwd = args.get(i + 1).and_then(|a| inv.path(a));
                    if inv.cwd.is_none() {
                        self.out.note("launcher-cwd");
                    }
                    i += 2;
                }
                "-S" | "--split-string" => {
                    self.out.note("env-split-string");
                    return None;
                }
                _ if t.starts_with("--chdir=") => {
                    inv.cwd = inv.path(&Arg::lit(&t["--chdir=".len()..]));
                    i += 1;
                }
                _ if t.starts_with("--unset=") => i += 1,
                _ if t.starts_with("-C") && t.len() > 2 => {
                    inv.cwd = inv.path(&Arg::lit(&t[2..]));
                    i += 1;
                }
                _ if t.starts_with('-') && t.len() > 1 => {
                    // A flag cluster such as `-iC dir`.
                    if t[1..].chars().all(|c| matches!(c, 'i' | '0' | 'v')) {
                        i += 1;
                        continue;
                    }
                    if t[1..].ends_with('C')
                        && t[1..t.len() - 1]
                            .chars()
                            .all(|c| matches!(c, 'i' | '0' | 'v'))
                    {
                        inv.cwd = args.get(i + 1).and_then(|a| inv.path(a));
                        i += 2;
                        continue;
                    }
                    return None;
                }
                _ if is_assignment(t) => {
                    inv.assigns.push(split_assign(&args[i]));
                    i += 1;
                }
                _ => return Some(i),
            }
        }
        Some(i)
    }

    fn peel_xargs(&mut self, args: &[Arg], replace: &mut Option<String>) -> Option<usize> {
        let with_arg = [
            "-L",
            "-n",
            "-P",
            "-s",
            "-d",
            "-E",
            "-a",
            "--arg-file",
            "--delimiter",
            "--max-args",
            "--max-procs",
            "--max-chars",
            "--max-lines",
            "--eof",
            "--process-slot-var",
        ];
        let mut i = 0;
        let mut at = None;
        while i < args.len() {
            let t = args[i].as_str()?;
            if t == "--" {
                at = Some(i + 1);
                break;
            }
            if t == "-I" || t == "--replace" {
                *replace = args.get(i + 1).and_then(Arg::as_str).map(str::to_owned);
                i += 2;
                continue;
            }
            if let Some(r) = t.strip_prefix("--replace=") {
                *replace = Some(r.to_owned());
                i += 1;
                continue;
            }
            if let Some(r) = t.strip_prefix("-I").or_else(|| t.strip_prefix("-i")) {
                *replace = Some(if r.is_empty() {
                    "{}".to_owned()
                } else {
                    r.to_owned()
                });
                i += 1;
                continue;
            }
            if with_arg.contains(&t) {
                i += 2;
                continue;
            }
            if t.starts_with('-') && t.len() > 1 {
                i += 1;
                continue;
            }
            at = Some(i);
            break;
        }
        Some(at.unwrap_or(i))
    }

    /// `find … -exec cmd {} ;` and friends: each command is an invocation.
    fn find_exec(&mut self, inv: &Invocation, args: &[Arg], extra: &mut Vec<Invocation>) {
        let mut i = 0;
        while i < args.len() {
            let is_exec = args[i]
                .as_str()
                .is_some_and(|t| matches!(t, "-exec" | "-execdir" | "-ok" | "-okdir"));
            if !is_exec {
                i += 1;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < args.len() && !(args[end].is(";") || args[end].is("+")) {
                end += 1;
            }
            if end > start {
                let argv: Vec<Arg> = args[start..end]
                    .iter()
                    .map(|a| {
                        if a.is("{}") {
                            Arg::unknown("{}")
                        } else {
                            a.clone()
                        }
                    })
                    .collect();
                let mut e = Invocation::new(argv, inv.cwd.clone());
                e.assigns = inv.assigns.clone();
                e.via = vec!["find"];
                extra.push(e);
            }
            i = end + 1;
        }
    }
}

#[derive(Default)]
struct Redirs {
    writes: Vec<Option<String>>,
    /// A redirect that cannot be opened: the command does not run.
    fails: bool,
    /// `> >(cmd)`: walked after the command, fed its output, with the
    /// descriptors bound to its left.
    out_procsubs: Vec<(Descriptors, Node)>,
    /// What each descriptor a redirect binds holds: the text of a `<<` or
    /// `<<<` on it, or unknown. An absent entry leaves the fd inherited.
    /// A later `<&N` on the same command copies
    /// it, and a bare `exec` keeps it for the rest of the shell.
    fds: Descriptors,
    /// Descriptors first touched as the source of a move. No destination
    /// saved their original bindings for restoration in the calling shell.
    moved_from_scope: HashSet<i32>,
    /// What the command reads after `0<&0`: fd 0 as it already was, which
    /// is not a binding to restore, so it stays out of `fds`.
    inherited: Option<InputBinding>,
}

impl Redirs {
    /// The bindings set so far: what the next redirection's expansion sees.
    fn bound(&self) -> Descriptors {
        let closed = InputBinding::redirected(Stdin::Unknown);
        let moved = self.moved_from_scope.iter().map(|fd| (*fd, closed.clone()));
        let set = self.fds.iter().map(|(fd, input)| (*fd, input.clone()));
        moved.chain(set).collect()
    }

    /// A copy reads the latest binding, falling back to the inherited one.
    fn held(&self, fd: i32, sc: &Scope) -> InputBinding {
        self.binding(fd)
            .or_else(|| sc.fds.get(&fd).cloned())
            .unwrap_or_else(|| InputBinding::redirected(Stdin::Unknown))
    }

    fn binding(&self, fd: i32) -> Option<InputBinding> {
        self.fds.get(&fd).cloned().or_else(|| {
            self.moved_from_scope
                .contains(&fd)
                .then(|| InputBinding::redirected(Stdin::Unknown))
        })
    }

    /// A source first moved away is closed in the shell doing the move.
    /// A later destination redirect saves that closed binding, while a
    /// move in a child only shadows the parent's binding temporarily.
    fn apply_moves(&mut self, sc: &mut Scope, same_shell: bool) {
        for &fd in &self.moved_from_scope {
            let closed = InputBinding::redirected(Stdin::Unknown);
            if same_shell {
                sc.fds.insert(fd, closed);
            } else {
                self.fds.entry(fd).or_insert(closed);
            }
        }
    }
}

/// Whether `{name[subscript]}` assigns element 0, which `$name` reads: `Some`
/// when the subscript is a plain number, `None` when it is arithmetic or
/// otherwise unresolved and so might be 0.
fn writes_scalar(var: &parse::FdVar) -> Option<bool> {
    let Some(sub) = &var.subscript else {
        return Some(true);
    };
    match sub.parts.as_deref() {
        Some([Part::Lit { text, .. }])
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(text.bytes().all(|b| b == b'0'))
        }
        _ => None,
    }
}

/// Most words one brace list may expand to.
const MAX_BRACE_WORDS: usize = 8;

/// Expand the first plain brace list (`{a,b}`, no nesting) in an unquoted
/// literal part into one word per alternative. Ranges (`{1..3}`) and nested
/// lists are left alone (and later recorded as unresolved).
fn brace_alternatives(w: &Word) -> Option<Vec<Word>> {
    let parts = w.parts.as_ref()?;
    // Bound the product: at most two lists of MAX_BRACE_WORDS each.
    let lists: usize = parts
        .iter()
        .map(|p| match p {
            Part::Lit {
                text,
                quoted: false,
            } => text.matches('{').count(),
            _ => 0,
        })
        .sum();
    if lists > 2 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        let Part::Lit {
            text,
            quoted: false,
        } = p
        else {
            continue;
        };
        let Some(open) = text.find('{') else { continue };
        let Some(len) = text[open..].find('}') else {
            continue;
        };
        let inner = &text[open + 1..open + len];
        if !inner.contains(',') || inner.contains('{') || inner.contains("..") {
            continue;
        }
        let alts: Vec<&str> = inner.split(',').collect();
        if alts.len() > MAX_BRACE_WORDS {
            return None;
        }
        let (pre, post) = (&text[..open], &text[open + len + 1..]);
        return Some(
            alts.iter()
                .map(|alt| {
                    let mut np = parts.clone();
                    np[i] = Part::Lit {
                        text: format!("{pre}{alt}{post}"),
                        quoted: false,
                    };
                    Word {
                        raw: w.raw.clone(),
                        parts: Some(np),
                    }
                })
                .collect(),
        );
    }
    None
}

/// `{a,b}` or `{1..3}`: expands to several words.
fn is_brace_expansion(t: &str) -> bool {
    let Some(open) = t.find('{') else {
        return false;
    };
    let Some(close) = t[open..].find('}') else {
        return false;
    };
    let inner = &t[open + 1..open + close];
    inner.contains(',') || inner.contains("..")
}

fn launcher_name(n: &str) -> &'static str {
    match n {
        "sudo" => "sudo",
        "doas" => "doas",
        "env" => "env",
        "nice" => "nice",
        "timeout" => "timeout",
        "nohup" => "nohup",
        "builtin" => "builtin",
        "time" => "time",
        "exec" => "exec",
        "command" => "command",
        "stdbuf" => "stdbuf",
        "ionice" => "ionice",
        "xargs" => "xargs",
        _ => "launcher",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FieldPresence {
    Absent,
    Maybe,
    Present,
}

const IFS_WHITESPACE: [char; 3] = [' ', '\t', '\n'];

/// The text before field splitting and what can survive it. A literal,
/// including an empty quoted one, retains the argument around other pieces.
struct WordValue {
    text: Option<String>,
    presence: FieldPresence,
    splits: bool,
    glob: bool,
}

impl WordValue {
    fn empty() -> Self {
        Self {
            text: Some(String::new()),
            presence: FieldPresence::Absent,
            splits: false,
            glob: false,
        }
    }

    fn literal(text: Option<String>) -> Self {
        Self {
            text,
            presence: FieldPresence::Present,
            ..Self::empty()
        }
    }

    fn unknown() -> Self {
        Self::literal(None)
    }

    fn variable(text: Option<String>, quoted: bool, sc: &Scope) -> Self {
        if quoted {
            return Self::literal(text);
        }
        let presence = match text.as_deref() {
            Some("") => FieldPresence::Absent,
            Some(t) if !t.chars().all(|c| IFS_WHITESPACE.contains(&c)) => FieldPresence::Present,
            Some(_) if sc.ifs == Ifs::Default => FieldPresence::Absent,
            Some(t)
                if sc
                    .vars
                    .get("IFS")
                    .is_some_and(|ifs| t.chars().any(|c| !ifs.contains(c))) =>
            {
                FieldPresence::Present
            }
            _ => FieldPresence::Maybe,
        };
        let splits = match (&sc.ifs, text.as_deref()) {
            (Ifs::Default, t) => t.is_some_and(|t| t.contains(IFS_WHITESPACE)),
            (_, Some("")) => false,
            (Ifs::Changed(ifs), Some(t)) => t
                .chars()
                .any(|c| IFS_WHITESPACE.contains(&c) || ifs.contains(&c)),
            _ => true,
        };
        Self {
            text,
            presence,
            splits,
            glob: false,
        }
    }

    fn append(&mut self, piece: Self) {
        match (&mut self.text, piece.text) {
            (Some(text), Some(t)) if text.is_empty() => *text = t,
            (Some(text), Some(t)) => text.push_str(&t),
            _ => self.text = None,
        }
        self.presence = self.presence.max(piece.presence);
        self.splits |= piece.splits;
        self.glob |= piece.glob;
    }
}

/// What `${name-default}` / `${name:-default}` takes.
enum Used<'a> {
    Value(&'a str),
    Default,
    /// Unset or never seen: either one.
    Unknown,
}

fn default_of<'a>(sc: &'a Scope, name: &str, or_null: bool) -> Used<'a> {
    let value = if name == "PWD" {
        sc.cwd.as_ref()
    } else {
        sc.vars.get(name)
    };
    match value {
        Some(v) if v.is_empty() && or_null => Used::Default,
        Some(v) => Used::Value(v),
        None => Used::Unknown,
    }
}

fn is_assignment(t: &str) -> bool {
    match t.split_once('=') {
        Some((n, _)) => {
            !n.is_empty()
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !n.starts_with(|c: char| c.is_ascii_digit())
        }
        None => false,
    }
}

fn split_assign(a: &Arg) -> (String, Arg) {
    let t = a.as_str().unwrap_or_default();
    let (n, v) = t.split_once('=').unwrap_or((t, ""));
    (n.to_owned(), Arg::lit(v))
}

/// Skip a launcher's options. `with_arg` options take an operand; then
/// `positional` operands (timeout's duration) are skipped. Returns the index
/// of the inner command, or `None` on an option it does not know.
fn skip_opts(
    args: &[Arg],
    with_arg: &[&str],
    positional: usize,
    extra_flag: impl Fn(&str) -> bool,
) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].as_str()?;
        if t == "--" {
            i += 1;
            break;
        }
        if !t.starts_with('-') || t == "-" {
            break;
        }
        if with_arg.contains(&t) {
            i += 2;
            continue;
        }
        if t.starts_with("--") || extra_flag(t) {
            i += 1;
            continue;
        }
        // Glued short option with operand (`-n10`, `-oL`) or a flag cluster.
        let short = &t[..2];
        if with_arg.contains(&short)
            || t.len() == 2
            || t[1..].chars().all(|c| c.is_ascii_alphabetic())
        {
            i += 1;
            continue;
        }
        return None;
    }
    Some(i + positional)
}

enum SshConfigOption {
    StdinNull(bool),
    ForkAfterAuthentication(bool),
    NoSession(bool),
}

fn ssh_config_option(option: &str) -> Option<SshConfigOption> {
    let option = option.trim_matches([' ', '\t', '\r', '\n', '\x0c']);
    let (key, value) = option.split_at(option.find([' ', '\t', '='])?);
    let parse = match key.to_ascii_lowercase().as_str() {
        "stdinnull" => SshConfigOption::StdinNull,
        "forkafterauthentication" => SshConfigOption::ForkAfterAuthentication,
        "sessiontype" => SshConfigOption::NoSession,
        _ => return None,
    };
    let value = value.trim_start_matches([' ', '\t']);
    let value = value
        .strip_prefix('=')
        .unwrap_or(value)
        .trim_start_matches([' ', '\t']);
    let mut word = String::new();
    let mut quote = None;
    for (i, ch) in value.char_indices() {
        match (quote, ch) {
            // These keywords only accept fixed words without escaped characters.
            (_, '\\') => return None,
            (Some(open), ch) if ch == open => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None, ' ' | '\t') => {
                let tail = value[i..].trim_start_matches([' ', '\t']);
                if !tail.is_empty() && !tail.starts_with('#') {
                    return None;
                }
                break;
            }
            _ => word.push(ch),
        }
    }
    if quote.is_some() {
        return None;
    }
    let word = word.to_ascii_lowercase();
    if key.eq_ignore_ascii_case("SessionType") {
        return match word.as_str() {
            "none" => Some(parse(true)),
            "default" | "subsystem" => Some(parse(false)),
            _ => None,
        };
    }
    match word.as_str() {
        "yes" | "true" => Some(parse(true)),
        "no" | "false" => Some(parse(false)),
        _ => None,
    }
}

/// What `su` runs (util-linux): the shell, with the words after the user as
/// its own arguments, or with `-c` and the program that option names.
struct Su {
    /// The program of `-c`, `--command` or `--session-command`.
    command: Option<Arg>,
    /// The operand of `-s` / `--shell`.
    shell: Option<Arg>,
    /// The words after the user, which the shell takes as its arguments.
    args: Vec<Arg>,
    /// `-m` / `-p` / `--preserve-environment` keeps the environment, so the
    /// shell is `$SHELL`. A login shell (`-`, `-l`, `--login`) sets it again.
    preserved: bool,
}

/// su's long options, and whether each takes an operand.
const SU_LONG_OPTIONS: &[(&str, bool)] = &[
    ("command", true),
    ("session-command", true),
    ("shell", true),
    ("group", true),
    ("supp-group", true),
    ("whitelist-environment", true),
    ("user", true),
    ("fast", false),
    ("login", false),
    ("preserve-environment", false),
    ("pty", false),
    ("help", false),
    ("version", false),
];

/// The long option `name` spells, as `getopt_long` matches it: exactly, or
/// as the prefix of one option only.
fn su_long_option(name: &str) -> Option<(&'static str, bool)> {
    if let Some(exact) = SU_LONG_OPTIONS.iter().find(|o| o.0 == name) {
        return Some(*exact);
    }
    let mut matching = SU_LONG_OPTIONS.iter().filter(|o| o.0.starts_with(name));
    let first = *matching.next()?;
    matching.next().is_none().then_some(first)
}

/// What `su` runs, reading options as util-linux 2.39 does: anywhere before
/// `--`, past the user too. `None`: su exits before running anything
/// (`--help`, `--version`, `-u`, which only runuser takes, an unknown or
/// ambiguous option, or an operand missing or not wanted).
fn su_run(args: &[Arg]) -> Option<Su> {
    let mut su = Su {
        command: None,
        shell: None,
        args: Vec::new(),
        preserved: false,
    };
    let mut login = false;
    let mut operands: Vec<Arg> = Vec::new();
    let mut only_operands = false;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        i += 1;
        // A word the walk cannot read may be anything: an operand.
        let Some(t) = a.as_str() else {
            operands.push(a.clone());
            continue;
        };
        if only_operands || !t.starts_with('-') || t == "-" {
            operands.push(a.clone());
        } else if t == "--" {
            only_operands = true;
        } else if let Some(long) = t.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            let (name, takes_operand) = su_long_option(name)?;
            let operand = if takes_operand {
                Some(option_operand(attached, args, &mut i)?)
            } else if attached.is_some() {
                return None;
            } else {
                None
            };
            match name {
                "command" | "session-command" => su.command = operand,
                "shell" => su.shell = operand,
                "preserve-environment" => su.preserved = true,
                "login" => login = true,
                "help" | "version" | "user" => return None,
                _ => {}
            }
        } else {
            // A cluster of short options. One that takes an operand takes the
            // rest of the cluster, or else the next word.
            let mut rest = &t[1..];
            while !rest.is_empty() {
                let c = rest.chars().next().unwrap();
                rest = &rest[c.len_utf8()..];
                match c {
                    'c' | 's' | 'g' | 'G' | 'w' => {
                        let operand =
                            option_operand(Some(rest).filter(|r| !r.is_empty()), args, &mut i)?;
                        rest = "";
                        match c {
                            'c' => su.command = Some(operand),
                            's' => su.shell = Some(operand),
                            _ => {}
                        }
                    }
                    'l' => login = true,
                    'm' | 'p' => su.preserved = true,
                    'f' | 'P' => {}
                    _ => return None,
                }
            }
        }
    }
    // The first operand may be a lone `-`, a login shell; the next is the
    // user; what is left, the shell takes as its own arguments.
    let mut operands = operands.into_iter();
    if operands.next().is_some_and(|a| a.is("-")) {
        login = true;
        operands.next();
    }
    su.args = operands.collect();
    if login {
        su.preserved = false;
    }
    Some(su)
}

/// The operand of an option: the text attached to it (`-cCMD`,
/// `--command=CMD`), else the next word.
fn option_operand(attached: Option<&str>, args: &[Arg], i: &mut usize) -> Option<Arg> {
    match attached {
        Some(t) => Some(Arg::lit(t)),
        None => {
            let a = args.get(*i).cloned();
            *i += 1;
            a
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str, cwd: &str) -> Walk {
        let exists = |p: &str| !p.contains("missing");
        let enterable = |p: &str| exists(p) && !p.contains("unenterable");
        walk(
            &parse::parse_program(src).unwrap(),
            Some(cwd),
            Some("/home/u"),
            None,
            &exists,
            &enterable,
            &|p: &str| p.to_owned(),
        )
    }

    fn names(w: &Walk) -> Vec<String> {
        w.invocations
            .iter()
            .map(|i| {
                i.argv
                    .iter()
                    .map(|a| a.text.clone().unwrap_or("?".into()))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    fn cwd_of(w: &Walk, cmd: &str) -> Option<String> {
        let i = names(w)
            .iter()
            .position(|n| n == cmd)
            .unwrap_or_else(|| panic!("{cmd} not in {:?}", names(w)));
        w.invocations[i].cwd.clone()
    }

    /// What each `read` of a walk reads: its variable and its input, by
    /// variable.
    fn reads(w: &Walk) -> Vec<(String, Option<Stdin>)> {
        let mut reads: Vec<_> = w
            .invocations
            .iter()
            .filter(|i| i.name() == Some("read"))
            .map(|i| {
                (
                    i.args()
                        .iter()
                        .find(|a| !a.is_option())
                        .map(|a| a.raw.clone())
                        .unwrap_or_default(),
                    i.stdin.clone(),
                )
            })
            .collect();
        reads.sort_by(|a, b| a.0.cmp(&b.0));
        reads
    }

    fn text(t: &str) -> Option<Stdin> {
        Some(Stdin::Text(t.to_owned()))
    }

    /// The status the program leaves, when the walk knows it.
    fn status_of(src: &str) -> Option<bool> {
        let exists = |p: &str| !p.contains("missing");
        let enterable = |p: &str| exists(p) && !p.contains("unenterable");
        WalkContext::new(Some("/s"), Some("/home/u"), None, &exists, &enterable, &|p: &str| {
            p.to_owned()
        })
        .walk_flow(&parse::parse_program(src).unwrap())
        .1
        .status
    }

    #[test]
    fn cd_flows_through_lists_not_subshells() {
        let w = run("cd /a && (cd b; touch x) && rm y", "/start");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/a/b"));
        assert_eq!(cwd_of(&w, "rm y").as_deref(), Some("/a"));
    }

    #[test]
    fn group_output_belongs_to_the_real_reading() {
        let w = run("cd $opts /other; { echo marker; } > /fixture/output", "/start");
        let echoes: Vec<_> = w
            .invocations
            .iter()
            .filter(|i| i.name() == Some("echo"))
            .collect();
        assert_eq!(echoes.len(), 2);
        for inv in echoes {
            if inv.log_only {
                assert_eq!(inv.cwd.as_deref(), Some("/other"));
                assert!(inv.writes.is_empty());
            } else {
                assert_eq!(inv.cwd.as_deref(), Some("/start"));
                assert_eq!(inv.writes, [Some("/fixture/output".to_owned())]);
            }
        }
    }

    #[test]
    fn joining_identical_ifs_is_idempotent() {
        let mut sc = Scope::default();
        sc.set("IFS", Some(":".into()));
        for _ in 0..8 {
            sc = sc.clone().joined(sc);
            assert_eq!(sc.ifs, Ifs::Changed(HashSet::from([':'])));
            assert_eq!(sc.vars.get("IFS").map(String::as_str), Some(":"));
        }
        let mut other = Scope::default();
        other.set("IFS", Some(":,,".into()));
        let joined = sc.joined(other);
        assert_eq!(joined.ifs, Ifs::Changed(HashSet::from([':', ','])));
        assert!(!joined.vars.contains_key("IFS"));
    }

    #[test]
    fn splitting_uses_the_quote_context_of_each_expansion() {
        for (word, split) in [
            (r#""pre"${V:-}"#, true),
            (r#"pre"${V:-}""#, false),
            (r#""pre"${V:-$(echo "unused")}"#, true),
            (r#"pre"${V:-$(echo unused)}""#, false),
        ] {
            let w = run(&format!("IFS=:; V=a:b; echo {word}"), "/start");
            let arg = &w.invocations.last().unwrap().args()[0];
            assert_eq!(w.unresolved.contains(&"word-splitting"), split, "{word}");
            assert_eq!(arg.as_str(), (!split).then_some("prea:b"), "{word}");
        }
    }

    #[test]
    fn unsetting_ifs_restores_default_field_splitting() {
        for reset in [
            "unset IFS",
            "true && unset IFS",
            "if true; then unset IFS; fi",
        ] {
            let w = run(&format!("IFS=:; {reset}; V='a:b c'; echo $V"), "/start");
            assert!(!w.unresolved.contains(&"word-splitting"), "{reset}");
            let args = w
                .invocations
                .last()
                .unwrap()
                .args()
                .iter()
                .map(Arg::as_str)
                .collect::<Vec<_>>();
            assert_eq!(args, [Some("a:b"), Some("c")], "{reset}");
        }

        for cmd in [
            "IFS=$unknown",
            "readonly IFS=:; unset IFS",
            "IFS=:; unset -f IFS",
            "IFS=:; unset 'IFS[1]'",
        ] {
            let w = run(&format!("{cmd}; V=a:b; echo $V"), "/start");
            assert!(w.unresolved.contains(&"word-splitting"), "{cmd}");
        }
    }

    #[test]
    fn a_single_vanishing_cd_operand_has_a_log_only_no_argument_reading() {
        for (cmd, base, target) in [
            ("cd $opts", "/start", "/home/u"),
            ("HOME=/fixture cd ${opts:-}", "/start", "/fixture"),
            ("HOME=child cd $opts", "/start", "/start/child"),
            ("pushd /second; pushd $opts", "/first", "/first"),
        ] {
            let w = run(&format!("{cmd} && echo marker"), base);
            let echoes: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("echo"))
                .collect();
            assert_eq!(echoes.len(), 2, "{cmd}");
            assert!(
                echoes
                    .iter()
                    .any(|i| i.log_only && i.cwd.as_deref() == Some(target)),
                "{cmd}"
            );
            assert!(echoes.iter().any(|i| !i.log_only && i.cwd.is_none()), "{cmd}");
        }
        for cmd in [
            r#"cd "$opts""#,
            "pushd $opts",
            "pushd -n $opts",
            "cd $((1))",
            "cd $?",
            "cd ${#opts}",
            "prefix=x; cd $prefix$opts",
            "IFS=:; blank=' '; cd $blank",
        ] {
            let w = run(&format!("{cmd}; echo marker"), "/start");
            assert!(w.invocations.iter().all(|i| !i.log_only), "{cmd}");
        }
        for next in ["cd /next", "true && cd /next", "if true; then cd /next; fi"] {
            let w = run(&format!("cd $opts; {next}; echo marker"), "/start");
            assert!(
                w.invocations
                    .iter()
                    .filter(|i| i.name() == Some("echo"))
                    .all(|i| !i.log_only),
                "{next}"
            );
        }
    }

    #[test]
    fn a_default_is_taken_as_its_operator_says() {
        let args = |src: &str| {
            let w = run(src, "/start");
            w.invocations
                .iter()
                .rfind(|i| !i.log_only && i.name() == Some("echo"))
                .unwrap()
                .args()
                .iter()
                .map(|a| a.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        };
        let one = |t: &str| Some(t.to_owned());
        assert_eq!(args("V=; echo ${V-fallback} /f"), [one("/f")]);
        assert_eq!(args("V=; echo ${V:-fallback} /f"), [one("fallback"), one("/f")]);
        assert_eq!(args("V=x; echo ${V-fallback}"), [one("x")]);
        assert_eq!(args("V=; echo ${V-$(x)} /f"), [one("/f")]);
        assert_eq!(args("V=; echo ${V:-$(x)} /f"), [None, one("/f")]);
        for op in ["-", ":="] {
            let w = run(&format!("V=; cd ${{V{op}fallback}} /fixture; pwd"), "/start");
            let pwd = w.invocations.last().unwrap();
            let cwd = if op == "-" { "/fixture" } else { "/start" };
            assert_eq!(pwd.cwd.as_deref(), Some(cwd), "{op}");
        }
    }

    #[test]
    fn assigning_defaults_update_later_expansions_in_word_order() {
        for (src, expected) in [
            (r#"V=; : "${V:=kept}"; cd ${V:-} /tmp; pwd"#, "/"),
            (r#"V=; : "${V:-kept}"; cd ${V:-} /tmp; pwd"#, "/tmp"),
            (r#"V=; : "${V=kept}"; cd ${V:-} /tmp; pwd"#, "/tmp"),
            (r#"V=; B=kept; : "${V:=$B}"; cd ${V:-} /tmp; pwd"#, "/"),
            (r#"V=; B=; cd ${V:-$B} /tmp; pwd"#, "/tmp"),
            (r#"V=; B=' '; cd ${V:-$B} /tmp; pwd"#, "/tmp"),
            (r#"V=; cd ${V:- } /tmp; pwd"#, "/tmp"),
            (r#"V=; B=; cd ${V:-${B:-}} /tmp; pwd"#, "/tmp"),
            (r#"V=; B=; cd ${V:-"$B"} /tmp; pwd"#, "/"),
        ] {
            let w = run(src, "/");
            assert_eq!(cwd_of(&w, "pwd").as_deref(), Some(expected), "{src}");
        }
        let w = run(r#"V=; echo "$V" "${V:=kept}" "$V"; echo "$V""#, "/");
        assert_eq!(names(&w), ["echo  kept kept", "echo kept"]);
        let w = run(r#"V=; : "${V:=$(flags)}"; echo "$V""#, "/");
        assert_eq!(names(&w), ["flags", ": ?", "echo ?"]);
    }

    #[test]
    fn a_second_uncertain_cd_preserves_the_failure_directories() {
        for src in [
            "cd $a /tmp; cd $b /usr; pwd",
            "cd $a /tmp; pushd $b /usr; pwd",
            "cd $a /tmp; cd $b /tmp; cd $c /usr; pwd",
        ] {
            let w = run(src, "/");
            let pwd: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("pwd"))
                .map(|i| (i.cwd.as_deref(), i.log_only))
                .collect();
            assert_eq!(
                pwd,
                [
                    (Some("/tmp"), true),
                    (Some("/usr"), true),
                    (Some("/"), false)
                ],
                "{src}"
            );
            assert!(!w.unresolved.contains(&"cwd-guess-limit"));
        }
    }

    #[test]
    fn a_second_uncertain_cd_resolves_relative_targets_from_each_directory() {
        let w = run("cd $a /tmp; cd $b sub; pwd", "/");
        let dirs: Vec<_> = w
            .invocations
            .iter()
            .filter(|i| i.name() == Some("pwd") && i.log_only)
            .filter_map(|i| i.cwd.as_deref())
            .collect();
        assert_eq!(dirs.len(), 3);
        for path in ["/tmp", "/sub", "/tmp/sub"] {
            assert!(dirs.contains(&path), "{dirs:?}");
        }
        assert_eq!(w.invocations.last().unwrap().cwd.as_deref(), Some("/"));
    }

    #[test]
    fn a_branch_join_keeps_each_guessed_directory() {
        let guessed = |src: &str| {
            let w = run(src, "/start");
            let mut dirs: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.log_only && i.name() == Some("pwd"))
                .filter_map(|i| i.cwd.clone())
                .collect();
            dirs.sort();
            (dirs, w.unresolved.contains(&"cwd-guess-limit"))
        };
        for src in [
            "if x; then cd $o /a; else cd $o /b; fi; pwd",
            "case x in y) cd $o /a;; *) cd $o /b;; esac; pwd",
            "f() { if x; then cd $o /a; return; fi; cd $o /b; }; f; pwd",
        ] {
            assert_eq!(guessed(src), (vec!["/a".into(), "/b".into()], false), "{src}");
        }
        let arms: String = (0..=MAX_GUESSES)
            .map(|i| format!("{i}) cd $o /d{i};; "))
            .collect();
        let (dirs, dropped) = guessed(&format!("case $x in {arms}esac; pwd"));
        assert_eq!((dirs.len(), dropped), (MAX_GUESSES, true));
    }

    #[test]
    fn a_groups_relative_output_lands_in_each_directory() {
        for redirect in [
            "out",
            r#""$PWD/out""#,
            r#""${PWD}/out""#,
            r#""${V:=$PWD}/out""#,
        ] {
            let w = run(&format!("V=; cd $o /other; {{ :; }} > {redirect}"), "/start");
            let writes = |log_only| {
                w.invocations
                    .iter()
                    .filter(|i| i.log_only == log_only)
                    .flat_map(|i| i.writes.clone())
                    .flatten()
                    .collect::<Vec<_>>()
            };
            assert_eq!(writes(false), ["/start/out"]);
            assert_eq!(writes(true), ["/other/out"]);
        }
    }

    #[test]
    fn nested_directory_readings_share_one_budget() {
        let mut ctx =
            WalkContext::new(Some("/start"), None, None, &|_| true, &|_| true, &str::to_owned);
        ctx.guess_readings_left = 4;
        let node = parse::parse_program(
            "if x; then cd $o /a; else cd $o /b; fi; \
             bash -c 'cd $o /inner; pwd; { :; } > /fixture/out'; echo done",
        )
        .unwrap();
        let w = ctx.walk(&node);
        assert_eq!(w.invocations.iter().filter(|i| i.log_only).count(), 4);
        assert!(w
            .invocations
            .iter()
            .any(|i| i.log_only && i.cwd.as_deref() == Some("/inner")));
        assert!(w.unresolved.contains(&"cwd-guess-limit"));
        for name in ["pwd", "echo"] {
            assert!(w.invocations.iter().any(|i| !i.log_only
                && i.name() == Some(name)
                && i.cwd.as_deref() == Some("/start")));
        }
    }

    #[test]
    fn alternate_parses_and_group_writes_share_the_guess_budget() {
        let mut ctx =
            WalkContext::new(Some("/start"), None, None, &|_| true, &|_| true, &str::to_owned);
        ctx.guess_readings_left = 2;
        let node = parse::parse_program("cd $o /other; { pwd > inner; } > outer").unwrap();
        // The first parse uses its two readings exactly: one for the group's
        // redirect and one for the simple command, including its redirect.
        for available in [true, false] {
            let w = ctx.walk(&node);
            assert_eq!(w.unresolved.contains(&"cwd-guess-limit"), !available);
            let writes = |guessed| {
                w.invocations
                    .iter()
                    .filter(|i| i.log_only == guessed)
                    .flat_map(|i| i.writes.iter().filter_map(Option::as_deref))
                    .collect::<Vec<_>>()
            };
            assert_eq!(writes(false), ["/start/inner", "/start/outer"]);
            if available {
                assert_eq!(writes(true), ["/other/inner", "/other/outer"]);
            } else {
                assert!(writes(true).is_empty());
            }
        }
    }

    #[test]
    fn a_changed_ifs_splits_redirect_operands_and_substitutions() {
        for (cmd, split) in [
            (": < $V", true),
            (": ${B:-a:b}", true),
            (r#": "${B:-a:b}""#, false),
            (": > $V", true),
            (": >& $V", true),
            ("{ :; } > $V", true),
            ("echo $(printf a:b)", true),
            ("echo pre`printf a:b`", true),
            (": > $(printf a:b)", true),
            (r#": < "$V""#, false),
            (r#"echo "$(printf a:b)""#, false),
        ] {
            let w = run(&format!("IFS=:; V=a:b; B=; {cmd}"), "/start");
            assert_eq!(w.unresolved.contains(&"word-splitting"), split, "{cmd}");
        }
        for ifs in ["", "IFS=; "] {
            let w = run(&format!("{ifs}echo $(printf a:b)"), "/start");
            assert!(!w.unresolved.contains(&"word-splitting"), "{ifs}");
        }
    }

    #[test]
    fn function_ifs_is_scoped_to_the_call_and_local_declarations_are_idempotent() {
        for src in [
            "V=a:b; f() { echo $V; }; IFS=: f; echo $V",
            "V=a:b; f() { local IFS=:; local IFS; echo $V; }; f; echo $V",
            "V=a:b; f() { echo $V; return; }; IFS=: f; echo $V",
            "V=a:b; f() { local IFS; echo $V; }; IFS=: f; echo $V",
        ] {
            let w = run(src, "/start");
            assert!(w.unresolved.contains(&"word-splitting"), "{src}");
            let echoes: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("echo"))
                .map(|i| i.args()[0].as_str())
                .collect();
            assert_eq!(echoes, [None, Some("a:b")], "{src}");
        }
        for body in [
            r#"echo "$IFS""#,
            r#"if true; then echo "$IFS"; fi"#,
            r#"echo "$IFS"; return"#,
        ] {
            let w = run(&format!(r#"IFS=,; f() {{ {body}; }}; IFS=: f; echo "$IFS""#), "/start");
            let echoes: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("echo"))
                .map(|i| i.args()[0].as_str())
                .collect();
            assert_eq!(echoes, [Some(":"), Some(",")], "{body}");
        }
    }

    #[test]
    fn numeric_expansions_can_split_on_digits_and_a_minus_sign() {
        for (word, split) in [
            ("$((123))", true),
            (r#""$((123))""#, false),
            ("$?", true),
            ("$$", true),
            ("$#", true),
            ("${#V}", true),
            (r#""${#V}""#, false),
        ] {
            let w = run(&format!("IFS=2; echo {word}"), "/start");
            assert_eq!(w.unresolved.contains(&"word-splitting"), split, "{word}");
            assert!(!w.invocations.last().unwrap().args()[0].may_vanish, "{word}");
        }
        let w = run("IFS=-; echo $? $$ $# ${#V}", "/start");
        assert!(!w.unresolved.contains(&"word-splitting"));
        for (ifs, split) in [(":", false), ("-", true), ("", false), ("$unknown", true)] {
            let w = run(&format!("IFS={ifs}; echo $((-23))"), "/start");
            assert_eq!(w.unresolved.contains(&"word-splitting"), split, "{ifs}");
        }
    }

    #[test]
    fn a_custom_ifs_ends_with_its_shell_or_function() {
        for (cmd, split) in [
            ("IFS=:; bash -c 'V=a:b; echo $V'", false),
            ("IFS=:; bash <<'E'\nV=a:b; echo $V\nE", false),
            ("IFS=:; (V=a:b; echo $V)", true),
            ("IFS=:; x=$(V=a:b; echo $V)", true),
            ("f() { local IFS=:; }; f; V=a:b; echo $V", false),
            ("f() { declare IFS=:; return; }; f; V=a:b; echo $V", false),
            ("f() { if x; then local IFS=:; fi; }; f; V=a:b; echo $V", false),
            ("f() { local IFS=:; V=a:b; echo $V; }; f", true),
            ("f() { local IFS=:; g; }; g() { V=a:b; echo $V; }; f", true),
            ("f() { declare -g IFS=:; }; f; V=a:b; echo $V", true),
            ("f() { IFS=:; }; f; V=a:b; echo $V", true),
            ("IFS=:; f() { local IFS; }; f; V=a:b; echo $V", true),
            ("IFS=:; f() { local IFS; V=a:b; echo $V; }; f", false),
        ] {
            let w = run(cmd, "/start");
            assert_eq!(w.unresolved.contains(&"word-splitting"), split, "{cmd}");
        }
    }

    #[test]
    fn uncertain_cd_becomes_unknown() {
        let w = run("false && cd /a; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x"), None);
        let w = run("cd /a & touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        // A missing directory: the cd may fail, or be created unseen.
        let w = run("cd /missing; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x"), None);
        // In a chain, what follows runs only if the cd worked.
        let w = run("cd /missing && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/missing"));
        let w = run("mkdir -p /missing/d && cd /missing/d && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/missing/d"));
        let w = run("cd /a /b; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
    }

    #[test]
    fn cd_to_a_path_that_cannot_be_entered_keeps_the_cwd() {
        // bash fails it: not a directory, or one this process cannot enter.
        for src in ["cd /unenterable; touch x", "pushd /unenterable; touch x"] {
            let w = run(src, "/s");
            assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"), "{src}");
            assert!(w.unresolved.is_empty(), "{src}: {:?}", w.unresolved);
        }
        // In a chain, what is joined by && never runs: judged as if the cd
        // had worked, and it leaves the cwd alone after the chain.
        let w = run("cd /unenterable && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/unenterable"));
        let w = run("cd /unenterable && touch x; touch y", "/s");
        assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/s"));
        let w = run("X=1; cd /unenterable && X=2; touch \"$X\"; touch y", "/s");
        assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/s"));
        assert!(names(&w).contains(&"touch 1".to_string()), "{:?}", names(&w));
        // What is joined by || runs, where the cd left the cwd.
        let w = run("cd /unenterable || touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("cd /unenterable && touch x || touch y", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/unenterable"));
        assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/s"));
        let w = run("cd /unenterable && touch x || cd /tmp && touch y", "/s");
        assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/tmp"));
        // Not the first in the chain either.
        let w = run("cd /tmp && cd /unenterable; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/tmp"));
        // Whatever it is the last command of has failed.
        for src in [
            "( cd /unenterable )",
            "{ cd /unenterable && true; }",
            "f() { cd /unenterable; }; f",
            "eval 'cd /unenterable'",
        ] {
            let w = run(&format!("{src} && touch x"), "/s");
            assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/unenterable"), "{src}");
            let w = run(&format!("{src}; touch x"), "/s");
            assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"), "{src}");
            let w = run(&format!("{src} || touch x; touch y"), "/s");
            assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"), "{src}");
            assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/s"), "{src}");
        }
        // Unless something ran after it there: that decides the status.
        let w = run("f() { cd /unenterable; echo a; }; f && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("eval 'cd /unenterable; echo a' && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        // A directory this command made is enterable.
        let w = run("mkdir -p /unenterable/d && cd /unenterable/d && touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/unenterable/d"));
    }

    #[test]
    fn a_missing_target_in_a_chain_fails_for_what_it_does_not_gate() {
        // `||` runs where the session still is; `&&` is judged as if the cd worked.
        let w = run("cd /missing || touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("cd /missing && true || touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("cd /missing && touch x || touch y", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/missing"));
        assert_eq!(cwd_of(&w, "touch y").as_deref(), Some("/s"));
        // After the chain, whether the cd worked is not known: the command is
        // judged from the entry directory and from the target.
        for src in [
            "cd /missing && true; touch x",
            "{ cd /missing && true; }; touch x",
        ] {
            let w = run(src, "/s");
            let mut cwds: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("touch"))
                .map(|i| i.cwd.clone())
                .collect();
            cwds.sort();
            assert_eq!(cwds, [Some("/missing".to_owned()), Some("/s".to_owned())], "{src}");
        }
        // A chain with no missing target is unchanged.
        let w = run("cd /a && true; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/a"));
    }

    #[test]
    fn assignments_on_cd_apply_to_it() {
        let w = run("HOME=/unenterable cd; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("OLDPWD=/unenterable cd -; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/s"));
        let w = run("HOME=/h cd; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/h"));
        // It is for that command only.
        let w = run("HOME=/h cd /a; cd; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/home/u"));
        // A value the walk cannot resolve leaves the cwd unknown.
        let w = run("HOME=$(f) cd; touch x", "/s");
        assert_eq!(cwd_of(&w, "touch x"), None);
    }

    #[test]
    fn tilde_and_home_resolve() {
        let w = run("cd ~/x && rm -rf $HOME/y", "/s");
        assert_eq!(cwd_of(&w, "rm -rf /home/u/y").as_deref(), Some("/home/u/x"));
        let w = run("HOME=/r; echo hi > ~/f", "/s");
        assert_eq!(w.invocations[0].writes[0].as_deref(), Some("/r/f"));
    }

    #[test]
    fn functions_run_where_called() {
        let w = run("g() { rm -f a; }; cd /usr && g", "/s");
        assert_eq!(cwd_of(&w, "rm -f a").as_deref(), Some("/usr"));
        let w = run("f() { echo x; }; f() { rm -f b; }; f", "/s");
        assert!(names(&w).contains(&"rm -f b".to_string()));
        assert!(!names(&w).contains(&"echo x".to_string()));
    }

    /// loom-guard#152: a `return` ends the function's invocation, so a
    /// definition written after it never exists, and a later call still
    /// finds the one from before (checked with an inert reader on bash
    /// 5.2.21).
    #[test]
    fn a_definition_after_a_return_is_never_selected() {
        for call in [
            "true && setup; report <<<marker",
            "if true; then setup; fi; report <<<marker",
        ] {
            let src = format!(
                "report() {{ read -r before; }}; \
                 setup() {{ return 0; report() {{ read -r after; }}; }}; {call}"
            );
            assert_eq!(reads(&run(&src, "/s")), [("before".into(), text("marker"))], "{call}");
        }
    }

    /// loom-guard#152: a function that may finish on different paths leaves
    /// the definition of the path it finished on. A caller joined by `&&`,
    /// by `||` or an `if` arm sees the one of the status it runs with; a
    /// later command can see either. Each `read` reads only its own
    /// markers: no reader gets the other path's.
    #[test]
    fn a_call_leaves_the_definition_of_the_status_it_finished_with() {
        let with_return = "setup() {
            if condition; then
                report() { read -r failed; }
                return 1
            fi
            report() { read -r succeeded; }
            return 0
        }";
        // The same, falling through on a known final status.
        let falling = "setup() {
            if condition; then
                report() { read -r failed; }
                false
            else
                report() { read -r succeeded; }
                true
            fi
        }";
        let both = |marker: &str| {
            vec![
                ("failed".into(), text(marker)),
                ("succeeded".into(), text(marker)),
            ]
        };
        for setup in [with_return, falling] {
            // A condition the walk cannot tell: either exit is possible.
            let unknown = [
                ("setup && report <<<success", vec![("succeeded".into(), text("success"))]),
                ("setup || report <<<failure", vec![("failed".into(), text("failure"))]),
                (
                    "if setup; then report <<<then; else report <<<else; fi",
                    vec![
                        ("failed".into(), text("else")),
                        ("succeeded".into(), text("then")),
                    ],
                ),
                ("setup; report <<<later", both("later")),
            ];
            for (call, expected) in unknown {
                let src = format!("{setup}; {call}");
                assert_eq!(reads(&run(&src, "/s")), expected, "{call}");
            }
            // A condition the walk knows: it leaves one exit, and a
            // continuation that cannot run is judged from that one alone.
            for (call, reader, marker) in [
                ("setup && report <<<failure", "failed", "failure"),
                ("setup; report <<<later", "failed", "later"),
            ] {
                let src = format!("condition() {{ true; }}; {setup}; {call}");
                assert_eq!(reads(&run(&src, "/s")), [(reader.into(), text(marker))], "{call}");
            }
            for (call, reader, marker) in [
                ("setup || report <<<failure", "succeeded", "failure"),
                ("setup; report <<<later", "succeeded", "later"),
            ] {
                let src = format!("condition() {{ false; }}; {setup}; {call}");
                assert_eq!(reads(&run(&src, "/s")), [(reader.into(), text(marker))], "{call}");
            }
        }
        // After a conditional join a later call can run either body, and
        // the other call sees only its own arm's.
        let w = run(
            &format!("{with_return}; if setup; then report <<<then; fi; setup; report <<<later"),
            "/s",
        );
        assert_eq!(
            reads(&w),
            [
                ("failed".into(), text("later")),
                ("succeeded".into(), text("then")),
                ("succeeded".into(), text("later")),
            ]
        );
    }

    /// loom-guard#152: a `return` ends the current invocation wherever it is
    /// written, so what follows it in the function never runs. Where Bash
    /// goes on past one, the walk does too.
    #[test]
    fn a_return_ends_the_invocation() {
        let reached = |body: &str, setup: &str| {
            names(&run(&format!("{setup}f() {{ {body}; touch a; }}; f"), "/s"))
                .contains(&"touch a".to_owned())
        };
        // Ends it: plain, under a condition, a `!`, a loop or a `case` arm.
        for body in [
            "return 0",
            "return 1",
            "return",
            "if true; then return 1; fi",
            "if false; then :; else return 1; fi",
            "! return 0",
            "for i in 1 2; do return 2; done",
            "while true; do return 0; done",
            "case x in x) return 3 ;; esac",
            "true && return 0",
            "false || return 0",
            "builtin return 7",
            "eval 'return 0'",
        ] {
            assert!(!reached(body, ""), "{body}");
        }
        // In a condition: the statement is left at once, and what follows
        // it never runs. (The branches are judged all the same, as any
        // branch that cannot run is.)
        for src in [
            "f() { if return 0; then touch b; fi; touch a; }; f",
            "f() { if return 0; then touch b; else touch c; fi; touch a; }; f",
            "f() { while return 0; do touch b; done; touch a; }; f",
            "f() { until return 0; do touch b; done; touch a; }; f",
        ] {
            let n = names(&run(src, "/s"));
            assert!(!n.contains(&"touch a".to_string()), "{src}: {n:?}");
        }
        // Goes on: a `return` that may be skipped, a command that merely
        // fails, a callee's return, a `return` in a subshell or a pipeline
        // stage, one that a failed redirect stops, and one that names a
        // function.
        for (body, setup) in [
            ("if condition; then return 1; fi", ""),
            ("false && return 0", ""),
            ("true || return 0", ""),
            ("condition && return 0", ""),
            ("while condition; do return 0; done", ""),
            ("until condition; do return 0; done", ""),
            ("for i in $items; do return 0; done", ""),
            ("false", ""),
            ("cd /unenterable", ""),
            ("g", "g() { return 1; }; "),
            ("g", "g() { cd /unenterable; }; "),
            ("( return 0 )", ""),
            ("{ return 3; } | cat", ""),
            ("return 0 </missing", ""),
            ("return", "return() { :; }; "),
        ] {
            assert!(reached(body, setup), "{body}");
        }
        let n = names(&run("f() { return 0 & touch a; }; f", "/s"));
        assert!(n.contains(&"touch a".to_string()), "{n:?}");
        // In a subshell or a pipeline stage the `return` ends that shell:
        // what follows it there never runs either.
        for body in [
            "( return 0; touch b ); touch a",
            "{ return 3; touch b; } | cat; touch a",
        ] {
            let n = names(&run(&format!("f() {{ {body}; }}; f"), "/s"));
            assert!(n.contains(&"touch a".to_string()), "{body}: {n:?}");
            assert!(!n.contains(&"touch b".to_string()), "{body}: {n:?}");
        }
        // Outside a function bash reports an error and goes on.
        for src in [
            "return 0; touch a",
            "eval 'return 0'; touch a",
            "bash -c 'return 0; touch a'",
            "printf 'return 0\\ntouch a\\n' | bash",
            "( return 0; touch a )",
        ] {
            assert!(names(&run(src, "/s")).contains(&"touch a".to_string()), "{src}");
        }
        // A sourced file is an invocation of its own: a `return` ends it,
        // not the function that sourced it.
        let w =
            run("f() { echo 'return 0; touch b' > /s/s.sh; source /s/s.sh; touch a; }; f", "/s");
        let n = names(&w);
        assert!(n.contains(&"touch a".to_string()), "{n:?}");
        assert!(!n.contains(&"touch b".to_string()), "{n:?}");
    }

    /// loom-guard#152: what a body binds fd 0 to before it returns is what
    /// the caller reads after the call, on either exit; a redirect on the
    /// call itself is gone by then.
    #[test]
    fn stdin_bound_before_a_return_survives_the_call() {
        let w = run(
            "f() { if condition; then exec <<<'one'; return 0; fi; exec <<<'two'; return 1; }; \
             f; read -r after",
            "/s",
        );
        let Some(Stdin::Alternatives { mut texts, unknown }) = reads(&w)[0].1.clone() else {
            panic!("expected both inputs: {:?}", reads(&w));
        };
        texts.sort();
        assert_eq!(texts, ["one", "two"]);
        assert!(!unknown);
        assert_eq!(reads(&w).len(), 1);
        for body in [
            "exec <<<'inner'; return 0",
            "return 0",
            "if condition; then return 1; fi",
        ] {
            let src = format!("exec <<<'outer'; f() {{ {body}; }}; f <<< 'call'; read -r after");
            assert_eq!(reads(&run(&src, "/s")), [("after".into(), text("outer"))], "{body}");
        }
        let w = run("f() { exec <<<'inner'; return 0; }; f; read -r after", "/s");
        assert_eq!(reads(&w), [("after".into(), text("inner"))]);
    }

    /// loom-guard#152: the status of a `cd` that cannot be entered is its
    /// command's, through a function, a group or a subshell, negated or
    /// skipped in a chain; so the walker knows which continuation runs.
    #[test]
    fn the_status_of_a_cd_that_cannot_be_entered_is_its_commands() {
        for src in [
            "cd /unenterable",
            "false && cd /unenterable",
            "f() { cd /unenterable; }; f",
            "{ cd /unenterable && true; }",
            "( cd /unenterable )",
            "eval 'cd /unenterable'",
            "! true || cd /unenterable",
        ] {
            assert_eq!(status_of(src), Some(false), "{src}");
        }
        for src in [
            "! cd /unenterable",
            "true || cd /unenterable",
            "f() { ! cd /unenterable; }; f",
        ] {
            assert_eq!(status_of(src), Some(true), "{src}");
        }
        assert_eq!(status_of("f() { if condition; then cd /unenterable; fi; }; f"), None);
        // What runs after a success is judged from where the shell is, not
        // as if the cd had worked.
        for chain in [
            "! cd /unenterable && touch x",
            "true || cd /unenterable && touch x",
        ] {
            assert_eq!(cwd_of(&run(chain, "/s"), "touch x").as_deref(), Some("/s"), "{chain}");
        }
        for chain in [
            "cd /unenterable && touch x",
            "f() { cd /unenterable; }; f && touch x",
            "false || cd /unenterable && touch x",
        ] {
            assert_eq!(
                cwd_of(&run(chain, "/s"), "touch x").as_deref(),
                Some("/unenterable"),
                "{chain}"
            );
        }
    }

    #[test]
    fn launchers_peel() {
        let w = run("sudo -u x env -C /t FOO=1 timeout -s 9 5 nice -n 3 rm -rf z", "/s");
        let i = &w.invocations[0];
        assert_eq!(i.name(), Some("rm"));
        assert_eq!(i.cwd.as_deref(), Some("/t"));
        assert_eq!(i.via, vec!["sudo", "env", "timeout", "nice"]);
        assert!(i.assign("FOO").is_some_and(|a| a.is("1")));
        let w = run("X=\"timeout 5\"; $X git commit", "/s");
        assert_eq!(w.invocations[0].name(), Some("git"));
    }

    #[test]
    fn payloads_are_reparsed() {
        let w = run("bash -c 'cd /q && rm -rf a' ; eval \"git status\"", "/s");
        assert_eq!(cwd_of(&w, "rm -rf a").as_deref(), Some("/q"));
        // bash -c ran in a child: the cd did not stick.
        assert_eq!(cwd_of(&w, "git status").as_deref(), Some("/s"));
    }

    #[test]
    fn substitutions_and_heredocs_to_shells() {
        let w = run("x=$(git rev-parse HEAD)\nbash <<'EOF'\nrm -rf b\nEOF\n", "/s");
        assert!(names(&w).contains(&"rm -rf b".to_string()));
        assert!(names(&w).contains(&"git rev-parse HEAD".to_string()));
        let w = run("cat > /s/x.sh <<'EOF'\nrm -rf c\nEOF\nbash /s/x.sh", "/s");
        assert!(names(&w).contains(&"rm -rf c".to_string()), "{:?}", names(&w));
        let w = run("cat > >(bash) <<'EOF'\nrm -rf d\nEOF", "/s");
        assert!(names(&w).contains(&"rm -rf d".to_string()), "{:?}", names(&w));
        let w = run("sudo -s <<'EOF'\nrm -rf e\nEOF", "/s");
        assert!(names(&w).contains(&"rm -rf e".to_string()), "{:?}", names(&w));
        let w = run("ssh h 'rm -rf f'", "/s");
        assert!(names(&w).contains(&"rm -rf f".to_string()), "{:?}", names(&w));
    }

    #[test]
    fn heredoc_on_a_non_std_fd_still_visits_its_substitutions() {
        // Bash expands an unquoted-delimiter body whatever fd it feeds.
        let w = run("cat 3<<EOF\n$(touch a)\nEOF", "/s");
        assert!(names(&w).contains(&"touch a".to_string()), "{:?}", names(&w));
        let w = run("cat 3<<EOF\n`touch b`\nEOF", "/s");
        assert!(names(&w).contains(&"touch b".to_string()), "{:?}", names(&w));
        let w = run("cd /a && cat 3<<EOF\n$(touch c)\nEOF", "/s");
        assert_eq!(cwd_of(&w, "touch c").as_deref(), Some("/a"));
        // A quoted delimiter keeps the body literal.
        let w = run("cat 3<<'EOF'\n$(touch d)\nEOF", "/s");
        assert!(!names(&w).contains(&"touch d".to_string()), "{:?}", names(&w));
        assert!(w.unresolved.is_empty(), "{:?}", w.unresolved);
        // The body is not the command's stdin: a shell does not read it.
        fn bash(w: &Walk) -> &Invocation {
            w.invocations
                .iter()
                .find(|i| i.name() == Some("bash"))
                .unwrap()
        }
        let w = run("bash 3<<EOF\ntouch e\nEOF", "/s");
        assert_eq!(names(&w), ["bash".to_string()]);
        assert_eq!(bash(&w).stdin, None);
        let w = run("bash <<EOF\ntouch f\nEOF", "/s");
        assert!(names(&w).contains(&"touch f".to_string()), "{:?}", names(&w));
        assert_eq!(bash(&w).stdin, Some(Stdin::Text("touch f\n".into())));
        // A body the walker cannot parse is recorded, not skipped.
        let deep = format!("{}touch g{}", "$(".repeat(33), ")".repeat(33));
        let w = run(&format!("cat 3<<EOF\n{deep}\nEOF"), "/s");
        assert!(w.unresolved.contains(&"nested-parse-error"), "{:?}", w.unresolved);
    }

    #[test]
    fn interpreter_heredoc_is_opaque() {
        let w = run("cd ~/x && python3 - <<'EOF'\nimport os\nEOF\n", "/s");
        assert!(w.unresolved.contains(&"interpreter-payload"));
        assert_eq!(w.invocations[1].cwd.as_deref(), Some("/home/u/x"));
    }

    #[test]
    fn find_exec_and_xargs() {
        let w = run("find . -name x -exec rm -rf {} + ; ls | xargs -0 rm -f", "/s");
        let n = names(&w);
        assert!(n.contains(&"rm -rf ?".to_string()), "{n:?}");
        assert!(n.contains(&"rm -f ?".to_string()), "{n:?}");
        let w = run("xargs -I{} sh -c {} <<'EOF'\nrm -rf g\nEOF", "/s");
        assert!(names(&w).contains(&"rm -rf g".to_string()), "{:?}", names(&w));
    }

    #[test]
    fn echo_piped_to_shell() {
        let w = run("echo 'rm -rf q' | sh", "/s");
        assert!(names(&w).contains(&"rm -rf q".to_string()));
    }

    /// loom-guard#76: a compound pipeline stage gave the commands inside it
    /// its feed but not the name of the stage before it, so a shell in a
    /// group, a subshell, an `if`, a loop or a chain had `piped_from = None`
    /// and the pipe-to-shell rule did not fire where it does for a simple
    /// stage. Bash runs every command of such a stage with the pipe on its
    /// stdin, so each carries the stage's producer.
    #[test]
    fn a_compound_pipeline_stage_passes_its_producer_to_the_commands_inside_it() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        assert_eq!(producers(&curl("bash"), "bash"), [Some("curl".into())]);
        for stage in [
            "{ bash; }",
            "( bash )",
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "if false; then :; elif true; then bash; fi",
            "case x in x) bash ;; esac",
            "for i in 1; do bash; done",
            "while true; do bash; break; done",
            "{ true && bash; }",
            "{ false || bash; }",
            "{ echo x; bash; }",
            "{ { bash; }; }",
            "{ ( bash ); }",
            "{ if true; then bash; fi; }",
            "{ cd /tmp; bash; }",
            "{ bash & }",
            "{ bash; } >/dev/null",
            "( bash ) 2>/dev/null",
            "{ bash; } </dev/null",
            "{ bash; } 0<&0",
        ] {
            assert_eq!(producers(&curl(stage), "bash"), [Some("curl".into())], "{stage}");
        }
        // Both commands belong to the same local pipeline stage (#76).
        assert_eq!(
            producers(&curl("{ bash & bash; }"), "bash"),
            [Some("curl".into()), Some("curl".into())]
        );
        // The stage before it, whatever its name.
        assert_eq!(producers("wget https://x | { bash; }", "bash"), [Some("wget".into())]);
        assert_eq!(producers("echo hi | { bash; }", "bash"), [Some("echo".into())]);
        // Not the pipe: a later stage of a pipeline inside the group reads the
        // stage before it in that pipeline, an output process substitution
        // reads its command's output, and the group is what feeds what
        // follows it.
        assert_eq!(producers(&curl("{ echo hi | bash; }"), "bash"), [Some("echo".into())]);
        assert_eq!(producers(&curl("{ tee >(bash); }"), "bash"), [None]);
        assert_eq!(producers(&curl("{ cat; } | bash"), "bash"), [None]);
        // The first stage has no producer, and neither has what runs after the
        // pipeline: `a | b && c` is a list, so `c` reads the shell's stdin.
        assert_eq!(producers(&curl("{ bash; }"), "curl"), [None]);
        assert_eq!(producers(&curl("{ bash; }; bash"), "bash"), [Some("curl".into()), None]);
        assert_eq!(producers(&curl("true && bash"), "bash"), [None]);
        assert_eq!(producers(&curl("false || bash"), "bash"), [None]);
    }

    /// loom-guard#81: a function called as a pipeline stage carried the name
    /// of the stage before it, but dropped it at its entry, so a shell in its
    /// body had `piped_from = None` and the pipe-to-shell rule did not fire
    /// where it does for the compound stage `curl … | { bash; }`. Bash runs a
    /// function in the caller's shell with the call's stdin, so its body
    /// carries the call's producer.
    #[test]
    fn a_function_called_as_a_pipeline_stage_passes_its_producer_into_its_body() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        let defined = |src: &str| ["f() { bash; }; ", src].concat();
        assert_eq!(producers(&defined(&curl("f")), "bash"), [Some("curl".into())]);
        for stage in [
            "{ f; }",
            "( f )",
            "if true; then f; fi",
            "if false; then :; else f; fi",
            "case x in x) f ;; esac",
            "{ true && f; }",
            "{ false || f; }",
            "{ echo x; f; }",
            "{ { f; }; }",
            "{ f & }",
            "{ f; } >/dev/null",
            "{ f; } </dev/null",
        ] {
            assert_eq!(producers(&defined(&curl(stage)), "bash"), [Some("curl".into())], "{stage}");
        }
        // The stage before it, whatever its name.
        assert_eq!(producers(&defined("wget https://x | f"), "bash"), [Some("wget".into())]);
        // Through a function the body calls, and for each body of a name
        // defined in both arms of an `if`.
        assert_eq!(
            producers(&["g() { bash; }; f() { g; }; ", &curl("f")].concat(), "bash"),
            [Some("curl".into())]
        );
        assert_eq!(
            producers(
                &[
                    "if cond; then f() { bash; }; else f() { bash; }; fi; ",
                    &curl("f")
                ]
                .concat(),
                "bash",
            ),
            [Some("curl".into()), Some("curl".into())],
        );
        // A later stage of a pipeline inside the body reads the stage before
        // it in that pipeline.
        assert_eq!(producers(&defined(&curl("{ echo hi | f; }")), "bash"), [Some("echo".into())]);
        assert_eq!(
            producers(&["f() { echo hi | bash; }; ", &curl("f")].concat(), "bash"),
            [Some("echo".into())],
        );
        // Without an incoming producer the body has none: a call on its own,
        // the first stage of a pipeline, and a command after the pipeline.
        assert_eq!(producers(&defined("f"), "bash"), [None]);
        assert_eq!(producers(&defined("f | bash"), "bash"), [None, Some("f".into())]);
        assert_eq!(producers(&defined(&curl("{ f; }; bash")), "bash"), [Some("curl".into()), None]);
        assert_eq!(producers(&defined(&curl("true && f")), "bash"), [None]);
    }

    #[test]
    fn assignments_and_assigning_builtins() {
        let w = run("D=/tmp/x; rm -rf \"$D\"/y", "/s");
        assert!(w.invocations[0].argv[2].is("/tmp/x/y"));
        for src in [
            "d=/tmp/a; read d < /etc/f; rm -rf \"$d\"",
            "d=/tmp/a; printf -v d /etc; rm -rf \"$d\"",
            "d=/tmp/a; d[0]=/etc; rm -rf \"$d\"",
            "d=/tmp/a; false && d=/etc; rm -rf \"$d\"",
            "d=/tmp/a; for d in /etc; do :; done; rm -rf \"$d\"",
        ] {
            let w = run(src, "/s");
            let rm = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("rm"))
                .unwrap();
            assert!(!rm.argv[2].is("/tmp/a"), "{src}: {:?}", rm.argv[2]);
        }
        let w = run("readonly B=x; B=y; echo \"$B\"", "/s");
        assert!(w
            .invocations
            .iter()
            .any(|i| i.argv.get(1).is_some_and(|a| a.is("x"))));
    }

    #[test]
    fn read_builtins_parse_their_options_as_bash_does() {
        // Whether `var` still holds its earlier value after `cmd`.
        let kept = |cmd: &str, var: &str| {
            let src = format!("{var}=/tmp/a; {cmd} < /etc/f; echo \"${var}\"");
            let w = run(&src, "/s");
            let echo = w.invocations.iter().find(|i| i.name() == Some("echo"));
            echo.unwrap().argv[1].is("/tmp/a")
        };
        // (command, the variable it assigns, one it leaves alone)
        for (cmd, assigned, safe) in [
            ("mapfile -t d", "d", "MAPFILE"),
            ("readarray -t d", "d", "MAPFILE"),
            ("read -s d", "d", "REPLY"),
            ("read -afoo", "foo", "REPLY"),
            ("read -ar d", "r", "d"),
            ("read -rs d", "d", "REPLY"),
            ("read -es d", "d", "REPLY"),
            ("read -st 5 d", "d", "REPLY"),
            ("read -t5 d", "d", "REPLY"),
            ("read -t 5 d", "d", "REPLY"),
            ("read -p prompt d", "d", "prompt"),
            ("read -rp prompt d", "d", "prompt"),
            ("read -ra arr d", "arr", "d"),
            ("read -r -- d", "d", "REPLY"),
            ("read d e", "e", "REPLY"),
            ("read 'd[0]'", "d", "REPLY"),
            ("read -rs", "REPLY", "d"),
            ("read -t 5", "REPLY", "d"),
            ("mapfile -s 1 d", "d", "MAPFILE"),
            ("mapfile -n 1 d", "d", "MAPFILE"),
            ("mapfile -tn1 d", "d", "MAPFILE"),
            ("mapfile -tn 1 d", "d", "MAPFILE"),
            ("readarray -t -- d", "d", "MAPFILE"),
            ("mapfile d e", "d", "e"),
            ("mapfile -t", "MAPFILE", "d"),
            ("readarray -n 1", "MAPFILE", "d"),
        ] {
            assert!(!kept(cmd, assigned), "{cmd}: {assigned} is assigned");
            assert!(kept(cmd, safe), "{cmd}: {safe} is not assigned");
        }
    }

    #[test]
    fn named_fd_redirects_keep_the_command_and_visit_the_subscript_once() {
        // The subscript's substitution runs once, and the argument slots
        // before and after the redirection keep their place.
        let w = run("printf '<%s>\\n' before {arr[$(printf 0)]}>/dev/null after", "/s");
        assert_eq!(names(&w), ["printf 0", "printf <%s>\\n before after"]);
        assert!(w.unresolved.is_empty(), "{:?}", w.unresolved);
        // Also through a launcher, and as the first word of the command.
        let w = run("timeout {fd}>/dev/null 5 rm -f a", "/s");
        assert_eq!(names(&w), ["rm -f a"]);
        let w = run("{fd}>/dev/null X=1 rm -f a \"$X\"", "/s");
        let rm = &w.invocations[0];
        assert_eq!(rm.name(), Some("rm"));
        assert!(rm.assign("X").is_some_and(|a| a.is("1")));
        // The write target is still the command's.
        let w = run("{fd}>/s/o cmd", "/s");
        assert_eq!(w.invocations[0].writes[0].as_deref(), Some("/s/o"));
    }

    #[test]
    fn a_named_fd_is_not_stdin() {
        // `{f}<<EOF bash` feeds fd $f: bash reads its own stdin, so the
        // body is not what runs. (A payload's commands are recorded before
        // the shell that runs them.)
        let w = run("{f}<<'EOF' bash\nrm -rf a\nEOF\n", "/s");
        assert_eq!(names(&w), ["bash"]);
        let w = run("{f}<<'EOF' bash\nrm -rf a\nEOF\nbash <<'EOF'\nrm -rf b\nEOF\n", "/s");
        assert_eq!(names(&w), ["bash", "rm -rf b", "bash"]);
        // Its substitutions run all the same.
        let w = run("{f}<<EOF cmd\n$(rm -rf c)\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf c", "cmd"]);
        // `{f}<file` opens a file on the new fd, not on stdin.
        let w = run("{f}</s/f cat", "/s");
        assert_eq!(names(&w), ["cat"]);
        assert!(w.invocations[0].stdin.is_none());
    }

    /// loom-guard#63: `{f}<<'EOF' bash <&$f` dupes the heredoc's fd onto
    /// stdin, so bash reads the body.
    #[test]
    fn a_named_fd_heredoc_duped_onto_stdin_feeds_the_shell() {
        let fed = |src: &str, body: &str| {
            let w = run(src, "/s");
            assert_eq!(names(&w), [body.trim_end(), "bash"], "{src:?}");
            let sh = &w.invocations[1];
            assert_eq!(sh.stdin, Some(Stdin::Text(body.to_owned())), "{src:?}");
        };
        let not_fed = |src: &str| {
            let w = run(src, "/s");
            assert!(!names(&w).iter().any(|n| n.starts_with("rm ")), "{src:?}: {:?}", names(&w));
            let sh = w.invocations.iter().find(|i| i.name() == Some("bash"));
            assert!(
                !matches!(sh.map(|i| &i.stdin), Some(Some(Stdin::Text(_)))),
                "{src:?}: {:?}",
                sh.map(|i| i.stdin.clone())
            );
        };
        let stdin_fed = |src: &str| {
            let w = run(src, "/s");
            let sh = w.invocations.iter().find(|i| i.name() == Some("bash"));
            assert_eq!(
                sh.map(|i| i.stdin.clone()),
                Some(Some(Stdin::Text("rm -rf a\n".to_owned()))),
                "{src:?}"
            );
        };
        for dup in ["<&$f", "0<&$f", "<&\"$f\"", "<&${f}"] {
            fed(&format!("{{f}}<<'EOF' bash {dup}\nrm -rf a\nEOF\n"), "rm -rf a\n");
        }
        // Behind the interpreter word, another variable in between, and an
        // element `$f` reads.
        fed("bash {f}<<'EOF' <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' {g}>/dev/null bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f[0]}<<'EOF' bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        // A here-string the same way, and an unquoted delimiter.
        fed("{f}<<<'rm -rf a' bash <&$f\n", "rm -rf a");
        fed("{f}<<EOF bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        // Named and numbered descriptors can copy each other's current input.
        for src in [
            "{f}<<<'echo marker' bash 3<&$f <&3",
            "3<<<'echo marker' bash {f}<&3 <&$f",
            "exec 3<<<'echo marker'; bash {f}<&3 <&$f",
        ] {
            let w = run(src, "/s");
            let sh = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("bash"))
                .unwrap();
            assert_eq!(sh.stdin, Some(Stdin::Text("echo marker".into())), "{src:?}");
        }
        // No dup, another variable, or the dup first: `$f` is then its old value.
        not_fed("{f}<<'EOF' bash\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$g\nrm -rf a\nEOF\n");
        not_fed("bash <&$f {f}<<'EOF'\nrm -rf a\nEOF\n");
        // Not onto stdin.
        not_fed("{f}<<'EOF' bash 3<&$f\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' {g}<&$f bash\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash {g}<&$f\nrm -rf a\nEOF\n");
        // A named dup keeps the input available for a later dup to stdin.
        fed("{f}<<'EOF' {g}<&$f bash <&$g\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' {g}<&$f {h}<&$g bash <&$h\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' {f}<&$f bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        // A later redirection on the same variable, or on stdin.
        not_fed("{f}<<'EOF' {f}>/dev/null bash <&$f\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' {g}<&$f {g}</dev/null bash <&$g\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$f </dev/null\nrm -rf a\nEOF\n");
        // Any later redirect that replaces fd 0 drops the body, even when what
        // it reads is unknown or the fd is closed.
        not_fed("{f}<<'EOF' {g}</dev/null bash <&$f <&$g\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$f 0<>/dev/null\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$f <&3\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$f <&-\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' bash <&$f < <(:)\nrm -rf a\nEOF\n");
        // A redirect of only another fd leaves stdin fed.
        fed("{f}<<'EOF' {g}</dev/null bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' bash <&$f 3</dev/null\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' bash <&$f 2>&1\nrm -rf a\nEOF\n", "rm -rf a\n");
        // Copying fd 0 onto itself, or an output redirect whose target is a
        // process substitution, leaves stdin fed.
        fed("{f}<<'EOF' bash <&$f 0<&0\nrm -rf a\nEOF\n", "rm -rf a\n");
        fed("{f}<<'EOF' bash <&$f <&0\nrm -rf a\nEOF\n", "rm -rf a\n");
        stdin_fed("{f}<<'EOF' bash <&$f > >(:)\nrm -rf a\nEOF\n");
        stdin_fed("{f}<<'EOF' bash <&$f 1> >(:)\nrm -rf a\nEOF\n");
        stdin_fed("{f}<<'EOF' bash <&$f > <(:)\nrm -rf a\nEOF\n");
        stdin_fed("{f}<<'EOF' bash <&$f 1> <(:)\nrm -rf a\nEOF\n");
        // A move of another fd, or an explicit fd-0 process substitution,
        // still replaces it.
        not_fed("{f}<<'EOF' bash <&$f 0< <(:)\nrm -rf a\nEOF\n");
        // A subscript that evaluates to 0 replaces `$f`; one that is not 0 does
        // not; one that cannot be resolved may have, so the old input goes.
        not_fed("{f}<<'EOF' {f[1-1]}</dev/null bash <&$f\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' {f[$n]}</dev/null bash <&$f\nrm -rf a\nEOF\n");
        not_fed("{f}<<'EOF' {f[00]}</dev/null bash <&$f\nrm -rf a\nEOF\n");
        fed("{f}<<'EOF' {f[1]}</dev/null bash <&$f\nrm -rf a\nEOF\n", "rm -rf a\n");
        // An element `$f` does not read, or a variable bash cannot assign.
        not_fed("{f[1]}<<'EOF' bash <&$f\nrm -rf a\nEOF\n");
        not_fed("readonly f=5; {f}<<'EOF' bash <&$f\nrm -rf a\nEOF\n");
    }

    /// loom-guard#65: a document on a numbered descriptor feeds a shell once
    /// a `<&N` copies that descriptor onto stdin, on the same command or
    /// after a bare `exec` bound it for the rest of the shell.
    #[test]
    fn a_numbered_fd_document_duped_onto_stdin_feeds_the_shell() {
        fn bash(w: &Walk) -> &Invocation {
            w.invocations
                .iter()
                .find(|i| i.name() == Some("bash"))
                .expect("bash")
        }
        let fed = |src: &str, body: &str, cmds: &[&str]| {
            let w = run(src, "/s");
            assert_eq!(names(&w), cmds, "{src:?}");
            assert_eq!(bash(&w).stdin, Some(Stdin::Text(body.to_owned())), "{src:?}");
            assert!(!w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        let unknown = |src: &str| {
            let w = run(src, "/s");
            assert!(!names(&w).iter().any(|n| n.starts_with("touch")), "{src:?}: {:?}", names(&w));
            assert_eq!(bash(&w).stdin, Some(Stdin::Unknown), "{src:?}");
            assert!(w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        // The same command: the descriptor is the command's stdin, spelled
        // or not, wherever the document stands in the list.
        for redirs in [
            "3<<'EOF' <&3",
            "3<<'EOF' 0<&3",
            "</dev/null 3<<'EOF' <&3",
            "3<<'EOF' 4<&3 <&4",
            "3<<'EOF' <&3-",
        ] {
            fed(&format!("bash {redirs}\ntouch a\nEOF\n"), "touch a\n", &["touch a", "bash"]);
        }
        fed("3<<'EOF' bash <&3\ntouch a\nEOF\n", "touch a\n", &["touch a", "bash"]);
        fed("bash <<'EOF' 3<&0 <&3\ntouch a\nEOF\n", "touch a\n", &["touch a", "bash"]);
        fed("bash 3<<<'touch a' <&3", "touch a", &["touch a", "bash"]);
        // An unquoted delimiter walks as a document on stdin does: its
        // substitutions run too.
        let on_stdin = run("bash <<EOF\n$(touch b)\ntouch a\nEOF\n", "/s");
        let numbered = run("bash 3<<EOF <&3\n$(touch b)\ntouch a\nEOF\n", "/s");
        assert!(names(&on_stdin).contains(&"touch a".to_string()));
        assert_eq!(names(&numbered), names(&on_stdin));
        assert_eq!(bash(&numbered).stdin, bash(&on_stdin).stdin);
        // A bare `exec` binds the descriptor for the rest of the shell.
        fed(
            "exec 3<<'EOF'\ntouch a\nEOF\nbash <&3\n",
            "touch a\n",
            &["exec", "touch a", "bash"],
        );
        for rest in [
            "bash 0<&3",
            "cat <&3 | bash",
            "exec 4<&3; bash <&4",
            "(bash <&3)",
            "exec <&3; bash",
            "for i in 1; do :; done; bash <&3",
        ] {
            let w = run(&format!("exec 3<<<'touch a'; {rest}"), "/s");
            assert_eq!(names(&w).last().map(String::as_str), Some("bash"), "{rest:?}");
            assert!(names(&w).contains(&"touch a".to_string()), "{rest:?}: {:?}", names(&w));
            assert_eq!(bash(&w).stdin, Some(Stdin::Text("touch a".into())), "{rest:?}");
        }
        for (src, cmds) in [
            // Through `command`, and with an option of its own.
            ("command exec 3<<<'touch a'; bash <&3", &["exec", "touch a", "bash"][..]),
            ("exec -c 3<<<'touch a'; bash <&3", &["exec -c", "touch a", "bash"][..]),
            // In a function body, which runs in this shell.
            (
                "f() { exec 3<<<'touch a'; }; f; bash <&3",
                &["exec", "f", "touch a", "bash"][..],
            ),
            // The latest binding wins.
            (
                "exec 3<<<'touch b'; exec 3<<<'touch a'; bash <&3",
                &["exec", "exec", "touch a", "bash"][..],
            ),
            // A known successful branch or chain keeps its binding.
            (
                "if true; then exec 3<<<'touch a'; fi; bash <&3",
                &["true", "exec", "touch a", "bash"][..],
            ),
            ("true && exec 3<<<'touch a'; bash <&3", &["true", "exec", "touch a", "bash"][..]),
        ] {
            fed(src, "touch a", cmds);
        }
        // A pipe the command reads is copied too (`<&0`).
        fed("echo 'touch a' | bash <&0", "touch a\n", &["echo touch a", "touch a", "bash"]);
        // A descriptor nothing bound, or bound after the dup.
        for src in [
            "bash <&3",
            "bash <&1",
            "bash <&0",
            "bash <&3 3<<'EOF'\ntouch a\nEOF\n",
            "exec 3</dev/null; bash <&3",
            "exec 4<&3 3<<<'touch a'; bash <&4",
        ] {
            unknown(src);
        }
        // Rebound to something else, closed, or moved away first.
        for redirs in ["3</dev/null <&3", "3<&- <&3", "4<&3- <&3", "<&3 </dev/null"] {
            unknown(&format!("bash 3<<'EOF' {redirs}\ntouch a\nEOF\n"));
        }
        for rest in [
            "exec 3</dev/null; bash <&3",
            "exec 3<&-; bash <&3",
            "exec 4<&3-; bash <&3",
        ] {
            unknown(&format!("exec 3<<<'touch a'; {rest}"));
        }
        // Not bound for what follows: no `exec`, `builtin exec`, a child
        // shell, a body not called, or an unreachable branch or chain.
        for src in [
            "3<<<'touch a'; bash <&3",
            "builtin exec 3<<<'touch a'; bash <&3",
            "(exec 3<<<'touch a'); bash <&3",
            "exec 3<<<'touch a' & bash <&3",
            "f() { exec 3<<<'touch a'; }; bash <&3",
            "if false; then exec 3<<<'touch a'; fi; bash <&3",
            "false && exec 3<<<'touch a'; bash <&3",
        ] {
            unknown(src);
        }
        // A redirect on another descriptor leaves stdin alone.
        for src in [
            "bash 4<&3",
            "bash 3<<<'touch a'",
            "bash 3<<'EOF' 4<&3\ntouch a\nEOF\n",
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["bash"], "{src:?}");
            assert_eq!(bash(&w).stdin, None, "{src:?}");
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
        }
    }

    #[test]
    fn named_fd_assignments_are_visible_to_later_redirects() {
        for (binding, expected) in [
            ("{f}", Stdin::Unknown),
            ("{f[0]}", Stdin::Unknown),
            ("{f[$i]}", Stdin::Unknown),
            ("{h}", Stdin::Text("printf OLD".into())),
            ("{f[1]}", Stdin::Text("printf OLD".into())),
        ] {
            let src =
                format!(r#"f='printf OLD'; {binding}<<<first {{g}}<<<"$f" bash -s -- "$f" <&$g"#);
            let w = run(&src, "/s");
            let sh = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("bash"))
                .unwrap();
            assert_eq!(sh.stdin.as_ref(), Some(&expected), "{src}");
            assert!(sh.argv.last().unwrap().is("printf OLD"), "{src}");
        }
        // The variable still has its old value in its own redirect operand.
        let w = run(r#"f='printf OLD'; {f}<<<"$f" cat <&$f"#, "/s");
        assert_eq!(w.invocations[0].stdin, Some(Stdin::Text("printf OLD".into())));
        let w = run(r#"f=0; {f}<&- {g}<<<"$f" cat <&$g"#, "/s");
        assert_eq!(w.invocations[0].stdin, Some(Stdin::Text("0".into())));
    }

    #[test]
    fn a_numbered_fd_is_not_stdin() {
        let w = run("{ bash; } 10<<<'rm -rf a'", "/s");
        assert_eq!(names(&w), ["bash"]);
        assert!(w.invocations[0].stdin.is_none());
        let w = run("bash 3<<<'rm -rf a'", "/s");
        assert_eq!(names(&w), ["bash"]);
        assert!(w.invocations[0].stdin.is_none());
        let w = run("{ bash; } 3<<<\"$(rm -rf b)\"", "/s");
        assert_eq!(names(&w), ["rm -rf b", "bash"]);
        assert!(w.invocations[1].stdin.is_none());
        let w = run("{ bash; } <<<'rm -rf a'", "/s");
        assert_eq!(names(&w), ["rm -rf a", "bash"]);
        let w = run("{ bash; } 0<<<'rm -rf a'", "/s");
        assert_eq!(names(&w), ["rm -rf a", "bash"]);
        let w = run("{ :; } 3<<EOF\n$(rm -rf c)\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf c", ":"]);
        let w = run("cat 3<<EOF\n$(rm -rf c)\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf c", "cat"]);
        assert!(w.invocations[1].stdin.is_none());
        let w = run("cat 3<<'EOF'\n$(rm -rf c)\nEOF\n", "/s");
        assert_eq!(names(&w), ["cat"]);
        assert!(w.invocations[0].stdin.is_none());
        let w = run("bash 0<<EOF\nrm -rf d\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf d", "bash"]);
    }

    #[test]
    fn a_numbered_fd_copied_to_stdin_feeds_stdin() {
        // Left alone, fd 3 is not stdin; copied to it, it is.
        let w = run("bash 3<<<'rm -rf a'", "/s");
        assert_eq!(names(&w), ["bash"]);
        let w = run("bash 3<<<'rm -rf a' 0<&3", "/s");
        assert_eq!(names(&w), ["rm -rf a", "bash"]);
        let w = run("bash 3<<<'rm -rf a' <&3", "/s");
        assert_eq!(names(&w), ["rm -rf a", "bash"]);
        let w = run("bash 3<<EOF 0<&3\nrm -rf a\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf a", "bash"]);
        // Closed, or copied from another fd, it is not.
        let w = run("bash 3<<<'rm -rf a' 3<&- 0<&3", "/s");
        assert_eq!(names(&w), ["bash"]);
        let w = run("bash 3<<<'rm -rf a' 0<&4", "/s");
        assert_eq!(names(&w), ["bash"]);
    }

    #[test]
    fn descriptor_copies_moves_and_replacements_follow_redirect_order() {
        for (src, expected) in [
            ("cat 3<<<marker 4<&3 <&4", Some("marker")),
            ("cat 3<<<marker 4<&3- <&4", Some("marker")),
            ("cat 3<<<marker 4<&3- <&3", None),
            ("cat 3<<'END' 3</dev/null <&3\nmarker\nEND\n", None),
            ("cat 3<<<marker 4</dev/null 3<&4 <&3", None),
            ("cat <<<marker 4</dev/null <&4", None),
            ("cat <<<marker 4<&0-", None),
            ("cat 3<<<marker 3<&3- <&3", Some("marker")),
            ("cat 3<<<marker {slot}<&3- <&3", None),
            ("cat <<<marker 0<>/dev/null", None),
            ("cat 2<<<marker &>/dev/null <&2", None),
            ("cat 2<<<marker &>>/dev/null <&2", None),
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["cat"], "{src:?}");
            let stdin = expected.map_or(Stdin::Unknown, |s| Stdin::Text(s.to_owned()));
            assert_eq!(w.invocations[0].stdin, Some(stdin), "{src:?}");
        }
        let w = run("cat 3<<<marker 3< <(printf other) <&3", "/s");
        assert_eq!(names(&w), ["printf other", "cat"]);
        assert_eq!(w.invocations[1].stdin, Some(Stdin::Unknown));
    }

    #[test]
    fn redirection_expansions_see_the_bindings_to_their_left() {
        let cats = |src: &str| -> Vec<Option<Stdin>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some("cat"))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |s: &str| Some(Stdin::Text(s.to_owned()));
        // The substitution reads the replacement; the next command reads the
        // group's binding again.
        for redirect in [
            "<<<\"$(cat <&3)\"",
            "<<END\n$(cat <&3)\nEND\n",
            ">\"$(cat <&3)\"",
            ">&\"$(cat <&3)\"",
            "< <(cat <&3)",
            "> >(cat <&3)",
        ] {
            let src = format!("{{ : 3<<<inner {redirect}\ncat <&3; }} 3<<<outer");
            assert_eq!(cats(&src), [text("inner"), text("outer")], "{src:?}");
            let src = format!("{{ {{ cat <&3; }} 3<<<inner {redirect}\ncat <&3; }} 3<<<outer");
            let mut got = cats(&src);
            assert_eq!(got.pop(), Some(text("outer")), "{src:?}");
            assert_eq!(got, [text("inner"), text("inner")], "{src:?}");
        }
        // A binding to the right is not set yet, and a moved source is closed.
        let src = "{ : <<<\"$(cat <&3)\" 3<<<inner; } 3<<<outer";
        assert_eq!(cats(src), [text("outer")]);
        let src = "{ : 4<&3- <<<\"$(cat <&3)\"; } 3<<<outer";
        assert_eq!(cats(src), [Some(Stdin::Unknown)]);
    }

    #[test]
    fn a_group_scopes_its_redirected_descriptors() {
        let w = run("{ cat; } 3<<<marker", "/s");
        assert_eq!(w.invocations[0].stdin, None);
        let w = run("{ cat <&3; } 3<<<marker; cat <&3", "/s");
        assert_eq!(names(&w), ["cat", "cat"]);
        assert_eq!(w.invocations[0].stdin, Some(Stdin::Text("marker".into())));
        assert_eq!(w.invocations[1].stdin, Some(Stdin::Unknown));

        let w = run("exec 3<<<outer; { cat <&4; } 4<&3-; cat <&3", "/s");
        assert_eq!(w.invocations[1].stdin, Some(Stdin::Text("outer".into())));
        assert_eq!(w.invocations[2].stdin, Some(Stdin::Unknown));
        let w = run("{ bash; } <<<'bash'", "/s");
        assert_eq!(names(&w), ["bash", "bash"]);
        assert!(w.unresolved.is_empty());

        // The group's descriptor is restored. An unrelated descriptor that
        // its body bound with exec stays open in the surrounding shell.
        let w = run(
            "exec 3<<<outer; { { exec 4<<<saved; cat <&3; } 3<<<inner; cat <&3; } 3<<<middle; cat <&3; cat <&4",
            "/s",
        );
        let inputs: Vec<_> = w
            .invocations
            .iter()
            .filter(|i| i.name() == Some("cat"))
            .map(|i| i.stdin.clone())
            .collect();
        assert_eq!(
            inputs,
            ["inner", "middle", "outer", "saved"].map(|s| Some(Stdin::Text(s.into())))
        );
    }

    #[test]
    fn a_command_passes_its_own_descriptors_to_nested_evaluation() {
        let cats = |cmd: &str| -> Vec<Option<Stdin>> {
            run(cmd, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some("cat"))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let marker = vec![Some(Stdin::Text("marker".into()))];
        // Inherited from the group, in a shell payload and in a function.
        assert_eq!(cats("{ bash -c 'cat <&3'; } 3<<<marker"), marker);
        assert_eq!(cats("f() { cat <&3; }; { f; } 3<<<marker"), marker);
        // Replaced on the command itself: the group's text is not read.
        assert_eq!(cats("{ bash -c 'cat <&3' 3</dev/null; } 3<<<marker"), [Some(Stdin::Unknown)]);
        assert_eq!(cats("f() { cat <&3; }; { f 3</dev/null; } 3<<<marker"), [Some(Stdin::Unknown)]);
        // The group's binding is back once the command is done.
        assert_eq!(
            cats("{ bash -c 'cat <&3' 3</dev/null; cat <&3; } 3<<<marker"),
            [Some(Stdin::Unknown), Some(Stdin::Text("marker".into()))]
        );
    }

    #[test]
    fn nested_commands_restore_replaced_stdin() {
        for cmd in ["bash -c 'cat'", "f", "eval 'cat'"] {
            let src = format!("f() {{ cat; }}; {{ {cmd}; }} <<<marker");
            let cats = |src: &str| -> Vec<Option<Stdin>> {
                run(src, "/s")
                    .invocations
                    .iter()
                    .filter(|i| i.name() == Some("cat"))
                    .map(|i| i.stdin.clone())
                    .collect()
            };
            let marker = Some(Stdin::Text("marker".into()));
            assert_eq!(cats(&src).as_slice(), std::slice::from_ref(&marker), "{src}");
            let src = format!("f() {{ cat; }}; {{ {cmd} </dev/null; cat; }} <<<marker");
            assert_eq!(cats(&src), [Some(Stdin::Unknown), marker], "{src}");
        }
    }

    #[test]
    fn moves_close_inherited_fds_only_in_the_shell_that_runs_them() {
        for (cmd, expected) in [
            (":", Stdin::Unknown),
            ("f", Stdin::Unknown),
            ("printf ''", Stdin::Unknown),
            ("command :", Stdin::Unknown),
            ("/bin/true", Stdin::Text("marker".into())),
            ("command /bin/true", Stdin::Text("marker".into())),
            ("( : )", Stdin::Text("marker".into())),
            ("{ :; }", Stdin::Unknown),
        ] {
            let src = format!("f() {{ :; }}; {{ {cmd} 4<&3-; cat <&3; }} 3<<<marker");
            let w = run(&src, "/s");
            let cat = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(cat.stdin, Some(expected), "{src}");
        }
        // An earlier redirect of the source has already saved the original.
        let w = run("exec 3<<<outer; : 3<<<inner 4<&3-; cat <&3", "/s");
        assert_eq!(w.invocations.last().unwrap().stdin, Some(Stdin::Text("outer".into())));
        // A move alone does not undo a later exec in the function.
        let w = run("f() { exec 3<<<inner; }; exec 3<<<outer; f 4<&3-; cat <&3", "/s");
        assert_eq!(w.invocations.last().unwrap().stdin, Some(Stdin::Text("inner".into())));
        // If the source is redirected again, the saved binding is already closed.
        let w = run("exec 3<<<outer; : 4<&3- 3<<<inner; cat <&3", "/s");
        assert_eq!(w.invocations.last().unwrap().stdin, Some(Stdin::Unknown));
    }

    #[test]
    fn a_named_fd_overwrites_its_variable_once_the_command_runs() {
        // Words expand before the redirection, so `$f` is still the old value.
        let w = run("f=/tmp/a; {f}>/s/o echo \"$f\"", "/s");
        assert_eq!(names(&w), ["echo /tmp/a"]);
        // Afterwards bash has replaced it with an fd number.
        let w = run("f=/tmp/a; {f}>/s/o cmd; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w), ["cmd", "rm -rf ?"]);
        let w = run("f=/tmp/a; {f[0]}>/s/o cmd; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w), ["cmd", "rm -rf ?"]);
        let w = run("f=/tmp/a; {f[$(printf 0)]}>/s/o cmd; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w), ["printf 0", "cmd", "rm -rf ?"]);
        // For a group too, see
        // `a_named_fd_after_a_compound_command_belongs_to_the_shell_that_runs_it`.
        // A redirection on its own opens and closes the fd: nothing is assigned.
        let w = run("f=/tmp/a; {f}>/s/o; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w).last().map(String::as_str), Some("rm -rf /tmp/a"));
    }

    /// loom-guard#59: `{var}>out` after a compound command (brush-parser cannot
    /// read it; the parser adapter blanks the word and gives the redirection its
    /// variable back). Bash does the redirection before the compound command
    /// runs, in the shell that runs it.
    #[test]
    fn a_named_fd_after_a_compound_command_belongs_to_the_shell_that_runs_it() {
        // Inside the group, `$f` is already the fd number.
        let w = run("f=/tmp/a; { rm -rf \"$f\"; } {f}>/s/o", "/s");
        assert_eq!(names(&w), ["rm -rf ?"]);
        assert_eq!(w.invocations[0].writes[0].as_deref(), Some("/s/o"));
        // After it.
        let w = run("f=/tmp/a; { :; } {f}>/s/o; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w), [":", "rm -rf ?"]);
        // A subshell does the redirection in its own shell: outside it, before
        // and after, the value is the old one.
        let w = run("f=/tmp/a; ( rm -rf \"$f\"; ) {f}>/s/o; rm -rf \"$f\"", "/s");
        assert_eq!(names(&w), ["rm -rf ?", "rm -rf /tmp/a"]);
        // The subscript's substitution runs first, once.
        let w = run("{ :; } {arr[$(printf 0)]}>/s/o; echo after", "/s");
        assert_eq!(names(&w), ["printf 0", ":", "echo after"]);
    }

    /// loom-guard#59: the named fd is never stdin, and an unquoted document on
    /// it is expanded all the same.
    #[test]
    fn a_named_fd_after_a_compound_command_is_not_stdin() {
        for src in [
            "{ cat; } {f}<<'EOF'\nrm -rf a\nEOF\n",
            "{ cat; } {f}<<<'rm -rf a'",
            "{ cat; } {f}</s/f",
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["cat"], "{src:?}");
            assert!(w.invocations[0].stdin.is_none(), "{src:?}");
        }
        let w = run("{ cat; } <<'EOF'\nrm -rf a\nEOF\n", "/s");
        assert!(w.invocations[0].stdin.is_some());
        let w = run("{ cat; } {f}<<EOF\n$(rm -rf c)\nEOF\n", "/s");
        assert_eq!(names(&w), ["rm -rf c", "cat"]);
    }

    #[test]
    fn output_duplication_records_filenames_with_a_quoted_or_expanded_dash() {
        for src in [
            r#"echo marker >&"2-""#,
            r#"echo marker >&2"-""#,
            r#"file=2-; echo marker >&"$file""#,
            r#"file=2-; { echo marker; } >&"$file""#,
        ] {
            let w = run(src, "/s");
            let writes = &w.invocations[0].writes;
            assert_eq!(writes.len(), 1, "{src}");
            assert_eq!(writes[0].as_deref(), Some("/s/2-"), "{src}");
        }
    }

    #[test]
    fn input_duplication_moves_only_with_a_dash_in_the_original_syntax() {
        let text = Stdin::Text("marker".into());
        for (src, expected) in [
            (r#"fd=3-; cat 3<<<marker <&"$fd""#, Stdin::Unknown),
            (r#"cat 3<<<marker <&"3-""#, Stdin::Unknown),
            (r#"fd=3; cat 3<<<marker <&"$fd"-"#, text.clone()),
            (r#"fd=3; cat 3<<<marker 4<&"$fd"- <&4"#, text),
            (r#"fd=3; cat 3<<<marker 4<&"$fd"- <&3"#, Stdin::Unknown),
        ] {
            let w = run(src, "/s");
            assert_eq!(w.invocations[0].stdin.as_ref(), Some(&expected), "{src}");
        }
    }

    #[test]
    fn a_bare_exec_rebinds_stdin_inside_a_compound_stage() {
        for stage in [
            "if true; then exec <<<'replacement'; read -r value; fi",
            "case x in x) exec <<<'replacement'; read -r value ;; esac",
            "for i in 1; do exec <<<'replacement'; read -r value; done",
            "{ exec <<<'replacement' && read -r value; }",
            "{ { exec <<<'replacement'; false; } || read -r value; }",
            "if true; then exec <<<'replacement'; read -r value <&0; fi",
        ] {
            let src = format!("echo original | {stage}");
            let w = run(&src, "/s");
            let read = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("read"))
                .unwrap();
            assert_eq!(read.stdin, Some(Stdin::Text("replacement".into())), "{src}");
        }

        for (src, expected) in [
            (
                "exec <<<'outer'; echo original | { read -r before; exec <<<'replacement'; read -r after; }; read -r outside",
                vec!["original\n", "replacement", "outer"],
            ),
            (
                "exec <<<'outer'; if true; then read -r before; exec <<<'replacement'; read -r after; fi <<<'group'; read -r outside",
                vec!["group", "replacement", "outer"],
            ),
        ] {
            let w = run(src, "/s");
            let inputs: Vec<_> = w
                .invocations
                .into_iter()
                .filter(|i| i.name() == Some("read"))
                .map(|i| i.stdin)
                .collect();
            let expected: Vec<_> = expected
                .into_iter()
                .map(|text| Some(Stdin::Text(text.into())))
                .collect();
            assert_eq!(inputs, expected, "{src}");
        }
    }

    #[test]
    fn redirected_stage_reads_the_final_binding_of_fd_zero() {
        let pipe = Stdin::Text("pipe_marker\n".into());
        let replacement = Stdin::Text("replacement".into());
        for (redirs, expected) in [
            ("2>/dev/null", &pipe),
            ("<>/dev/null", &Stdin::Unknown),
            ("0<>/dev/null", &Stdin::Unknown),
            ("<<<replacement 0>/dev/null", &Stdin::Unknown),
            ("<&-", &Stdin::Unknown),
            ("3<&0-", &Stdin::Unknown),
            ("{saved}<&0-", &Stdin::Unknown),
            ("3<&0- <&3", &pipe),
            ("0<&0-", &pipe),
            ("{zero}<&-", &Stdin::Unknown),
            ("3<&\"$zero\"-", &Stdin::Unknown),
            ("<&\"$unknown\"", &Stdin::Unknown),
            ("{zero}</dev/null <&\"$zero\"", &Stdin::Unknown),
            ("3<<<replacement 0>&\"$fd\"", &replacement),
            ("2<&0 &>/dev/null <&2", &Stdin::Unknown),
            ("2<&0 >&/dev/null <&2", &Stdin::Unknown),
            ("2<&0 1>&/dev/null <&2", &Stdin::Unknown),
            ("3<&0 <>/dev/null <&3", &pipe),
            ("3</dev/null <&\"$fd\"", &Stdin::Unknown),
            ("3<<<replacement <&\"$fd\"", &replacement),
            ("< <(echo replacement)", &Stdin::Unknown),
            ("3< <(echo replacement)", &pipe),
            ("3<<<replacement 3< <(echo other) <&3", &Stdin::Unknown),
            ("0> >(true)", &Stdin::Unknown),
            ("< <(echo other) <<<replacement", &replacement),
        ] {
            for stage in ["{ cat; }", "( cat )"] {
                let src = format!("fd=3; zero=0; echo pipe_marker | {stage} {redirs}");
                let w = run(&src, "/s");
                let cat = w
                    .invocations
                    .iter()
                    .find(|i| i.name() == Some("cat"))
                    .unwrap();
                assert_eq!(cat.stdin.as_ref(), Some(expected), "{src}");
            }
        }
    }

    #[test]
    fn a_later_reader_keeps_stdin_after_control_flow_joins() {
        for (control, expected) in [
            ("if false; then exec <<<'replacement'; fi", "original\n"),
            ("if true; then exec <<<'replacement'; fi", "replacement"),
            (
                "if condition; then exec <<<'replacement'; else exec <<<'replacement'; fi",
                "replacement",
            ),
            ("false && exec <<<'replacement'", "original\n"),
            ("true || exec <<<'replacement'", "original\n"),
            ("true && exec <<<'replacement'", "replacement"),
            ("false || exec <<<'replacement'", "replacement"),
            ("! true && exec <<<'replacement'", "original\n"),
            ("true || exec <<<'skipped' && exec <<<'replacement'", "replacement"),
            ("if false; then :; elif true; then exec <<<'replacement'; fi", "replacement"),
            ("case x in *) exec <<<'replacement' ;; esac", "replacement"),
            ("case x in x) exec <<<'replacement' ;; esac", "replacement"),
            ("case x in y) exec <<<'replacement' ;; esac", "original\n"),
            ("while false; do exec <<<'replacement'; done", "original\n"),
            ("until true; do exec <<<'replacement'; done", "original\n"),
            ("for i in 1; do exec <<<'replacement'; done", "replacement"),
            ("for i in; do exec <<<'replacement'; done", "original\n"),
        ] {
            let src = format!("echo original | {{ {control}; read -r after; }}");
            let w = run(&src, "/s");
            let read = w.invocations.last().unwrap();
            assert_eq!(read.name(), Some("read"), "{src}");
            assert_eq!(read.stdin, Some(Stdin::Text(expected.into())), "{src}");
        }
    }

    #[test]
    fn a_later_reader_can_receive_each_possible_stdin() {
        for control in [
            "if condition; then exec <<<'printf replacement'; fi",
            "condition && exec <<<'printf replacement'",
            "condition || exec <<<'printf replacement'",
            "case $value in x) exec <<<'printf replacement' ;; esac",
            "for i in $values; do exec <<<'printf replacement'; done",
            "while condition; do exec <<<'printf replacement'; done",
        ] {
            let src = format!("echo 'printf original' | {{ {control}; read -r after <&0; }}");
            let w = run(&src, "/s");
            let Some(Stdin::Alternatives { mut texts, unknown }) =
                w.invocations.into_iter().last().unwrap().stdin
            else {
                panic!("expected two possible inputs: {src}");
            };
            texts.sort();
            assert_eq!(texts, ["printf original\n", "printf replacement"], "{src}");
            assert!(!unknown, "{src}");

            let src = format!("echo 'printf original' | {{ {control}; bash; }}");
            let cmds = names(&run(&src, "/s"));
            assert!(cmds.iter().any(|cmd| cmd == "printf original"), "{src}");
            assert!(cmds.iter().any(|cmd| cmd == "printf replacement"), "{src}");
        }

        let w = run("if condition; then exec <<<'printf replacement'; fi; bash", "/s");
        assert!(names(&w).iter().any(|cmd| cmd == "printf replacement"));
        assert!(w.unresolved.contains(&"shell-stdin"));
    }

    #[test]
    fn a_shell_does_not_reuse_its_program_as_stdin_for_a_child_command() {
        let w = run("echo bash | { bash; }", "/s");
        assert_eq!(names(&w), ["echo bash", "bash", "bash"]);
        assert!(w.unresolved.is_empty(), "{:?}", w.unresolved);
    }

    #[test]
    fn nested_commands_use_the_redirected_stdin_only_for_their_duration() {
        for (setup, command) in [
            ("", "bash -c 'bash'"),
            ("f() { bash; }; ", "f"),
            ("echo bash > script.sh; ", "source ./script.sh"),
            ("", "eval 'bash'"),
            ("", "su -c 'bash'"),
            ("echo bash > script.sh; ", "./script.sh"),
            ("echo bash > script.sh; ", "bash ./script.sh"),
        ] {
            for (redirect, stdin) in [
                ("</dev/null", Stdin::Unknown),
                ("<<<'printf redirect-marker'", Stdin::Text("printf redirect-marker".into())),
                ("0<&0", Stdin::Text("printf pipe-marker\n".into())),
                ("2>/dev/null", Stdin::Text("printf pipe-marker\n".into())),
            ] {
                let src = format!(
                    "{setup}echo 'printf pipe-marker' | if true; then {command} {redirect}; read -r after; fi"
                );
                let w = run(&src, "/s");
                let reader = w
                    .invocations
                    .iter()
                    .find(|i| i.name() == Some("bash") && i.args().is_empty())
                    .unwrap();
                assert_eq!(reader.stdin, Some(stdin), "{src}");
                let after = w.invocations.last().unwrap();
                assert_eq!(after.name(), Some("read"), "{src}");
                assert_eq!(after.stdin, Some(Stdin::Text("printf pipe-marker\n".into())), "{src}");
            }
        }
    }

    #[test]
    fn a_redirected_pipeline_stage_keeps_the_pipe_unless_fd_0_is_redirected() {
        for src in [
            "echo 'touch a' | { cat; } >/dev/null",
            "echo 'touch a' | ( cat ) >/dev/null",
            "echo 'touch a' | { cat; } 2>/dev/null",
            "echo 'touch a' | ( cat ) >out 2>&1",
            "echo 'touch a' | { cat; } {f}</s/f",
            "echo 'touch a' | ( cat ) 3>/dev/null",
            "echo 'touch a' | { cat; } >/dev/null &",
            "echo 'touch a' | { cat; } 0<&0",
            "echo 'touch a' | ( cat ) <&0",
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["echo touch a", "cat"], "{src:?}");
            assert_eq!(w.invocations[1].stdin, Some(Stdin::Text("touch a\n".into())), "{src:?}");
        }
        for src in [
            "echo 'touch a' | { sh; } >/dev/null",
            "echo 'touch a' | ( sh ) 2>/dev/null",
            "echo 'touch a' | { sh; } >/dev/null &",
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["echo touch a", "touch a", "sh"], "{src:?}");
        }
        let w = run("cat <<'EOF' > >({ sh; } 2>/dev/null)\ntouch a\nEOF\n", "/s");
        assert_eq!(names(&w), ["cat", "touch a", "sh"]);
        for src in [
            "echo 'touch a' | { cat; } </s/f",
            "echo 'touch a' | ( cat ) </s/f",
            "echo 'touch a' | { cat; } >/dev/null </s/f",
            "echo 'touch a' | { cat; } </s/f 2>/dev/null",
            "echo 'touch a' | ( cat ) 0</s/f",
        ] {
            let w = run(src, "/s");
            assert_eq!(names(&w), ["echo touch a", "cat"], "{src:?}");
            assert_eq!(w.invocations[1].stdin, Some(Stdin::Unknown), "{src:?}");
        }
        let w = run("echo 'touch a' | { sh; } >/dev/null <<'EOF'\ntouch b\nEOF", "/s");
        assert_eq!(names(&w), ["echo touch a", "touch b", "sh"]);
        let w = run("echo 'touch a' | ( sh ) <<< 'touch b'", "/s");
        assert_eq!(names(&w), ["echo touch a", "touch b", "sh"]);
        let w = run("echo 'touch a' | { cat; } 3<<<'touch b' <&3", "/s");
        assert_eq!(names(&w), ["echo touch a", "cat"]);
        assert_eq!(w.invocations[1].stdin, Some(Stdin::Text("touch b".into())));
    }

    #[test]
    fn only_a_temporary_stdin_redirect_restores_the_callers_stdin() {
        for (setup, command) in [
            ("f() { exec <<<'updated'; }; ", "f"),
            ("echo \"exec <<<'updated'\" > script.sh; ", "source ./script.sh"),
            ("", "eval \"exec <<<'updated'\""),
        ] {
            for (redirect, expected) in [
                ("", "updated"),
                ("<<<'temporary'", "original"),
                ("0<&0", "updated"),
                ("2>/dev/null", "updated"),
            ] {
                let src = format!("exec <<<'original'; {setup}{command} {redirect}; read -r after");
                let w = run(&src, "/s");
                let after = w.invocations.last().unwrap();
                assert_eq!(after.name(), Some("read"), "{src}");
                assert_eq!(after.stdin, Some(Stdin::Text(expected.into())), "{src}");
            }
        }
    }

    #[test]
    fn a_group_that_moves_fd_0_onto_itself_does_not_restore_stdin_after_an_inner_exec() {
        // Bash 5.2: the self-redirection changes nothing, so the `exec`
        // inside the group replaces stdin for the reader that follows it.
        for redirect in ["0<&0-", "0<&$z", "<&0-", "0<&0"] {
            for group in ["{ exec <<<after; }", "( exec <<<after )"] {
                let src = format!("z=0; echo before | {{ {group} {redirect}; cat; }}");
                let w = run(&src, "/s");
                let cat = w
                    .invocations
                    .iter()
                    .rev()
                    .find(|i| i.name() == Some("cat"))
                    .unwrap();
                // A subshell's exec never reaches the parent; a group's does.
                let expected = if group.starts_with('(') {
                    "before\n"
                } else {
                    "after"
                };
                assert_eq!(cat.stdin, Some(Stdin::Text(expected.into())), "{src}");
            }
        }
    }

    #[test]
    fn a_literal_fd_0_self_copy_leaves_the_command_reading_what_fd_0_already_held() {
        let stdin_of = |src: &str| {
            run(src, "/s")
                .invocations
                .into_iter()
                .find(|i| i.name() == Some("bash"))
                .unwrap()
                .stdin
        };
        for redirect in ["0<&0", "<&0", "0<&0-", "<&0-"] {
            assert_eq!(stdin_of(&format!("bash {redirect}")), Some(Stdin::Unknown), "{redirect}");
        }
        assert_eq!(run("bash 0<&0", "/s").unresolved, ["shell-stdin"]);
        for src in [
            "bash 0<&0 <<<'text'",
            "bash <<<'text' 0<&0",
            "exec <<<'text'; bash 0<&0",
        ] {
            assert_eq!(stdin_of(src), Some(Stdin::Text("text".into())), "{src}");
        }
        assert_eq!(stdin_of("bash {f}<&0"), None);
        assert_eq!(stdin_of("bash {f}<&0 0<&$f"), Some(Stdin::Unknown));
        assert_eq!(stdin_of("bash"), None);
    }

    #[test]
    fn a_command_launched_by_xargs_does_not_inherit_its_input() {
        let w = run("echo value | { xargs -I{} bash -c 'bash' {}; }", "/s");
        let reader = w
            .invocations
            .iter()
            .find(|i| i.name() == Some("bash") && i.args().is_empty())
            .unwrap();
        assert_eq!(reader.stdin, None);
    }

    /// A reader after a loop that left early, or inside a falling-through
    /// `case` arm, sees the fd 0 bash gives it (loom-guard#73).
    #[test]
    fn stdin_survives_early_loop_exits_and_case_fall_through() {
        let readers = |src: &str| -> Vec<Stdin> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .filter_map(|i| i.stdin.clone())
                .collect()
        };
        let reads = |src: &str, want: &str| {
            let got = readers(src);
            assert!(
                got.iter()
                    .any(|s| s.texts().iter().any(|t| t.trim_end() == want)),
                "{src:?} should read {want:?}, got {got:?}"
            );
        };
        // Bash reads `first`: redirect, then break on the first iteration.
        reads(
            "echo original | { for i in first second; do exec <<<$i; break; done; bash; }",
            "first",
        );
        // Bash reads `original`: the redirect is never reached.
        reads(
            "echo original | { for i in first second; do continue; exec <<<$i; done; bash; }",
            "original",
        );
        reads(
            "echo original | { while true; do break; exec <<<replacement; done; bash; }",
            "original",
        );
        reads(
            "echo original | { until false; do break; exec <<<replacement; done; bash; }",
            "original",
        );
        // Normal completion still reads the last iteration's input.
        let normal =
            readers("echo original | { for i in first second; do exec <<<$i; done; bash; }");
        assert_eq!(normal, [Stdin::Text("second".into())]);
        // A `;&` or `;;&` arm hands its fd 0 to the next arm's reader.
        for term in [";&", ";;&"] {
            reads(&format!("echo original | {{ case x in x) exec <<<replacement {term} x) bash ;; esac; }}"), "replacement");
        }
        let plain =
            readers("echo original | { case x in x) exec <<<replacement ;; x) bash ;; esac; }");
        assert_eq!(plain, [Stdin::Text("original\n".into())]);
    }

    /// loom-guard#73: bash runs a compound command that is a pipeline stage
    /// with the pipe on its stdin, and so does every command inside it. The
    /// walk gave such a stage its feed, but an `&&`/`||` chain, an `if`/`case`
    /// arm or loop body, and a `for` loop did not pass it on: a shell there
    /// read nothing.
    #[test]
    fn a_compound_pipeline_stage_feeds_the_shells_inside_it() {
        fn bash(w: &Walk) -> &Invocation {
            w.invocations
                .iter()
                .find(|i| i.name() == Some("bash"))
                .expect("bash")
        }
        let fed = |src: &str, body: &str| {
            let w = run(src, "/s");
            assert_eq!(bash(&w).stdin, Some(Stdin::Text(body.to_owned())), "{src:?}");
            assert!(names(&w).contains(&"touch a".to_string()), "{src:?}: {:?}", names(&w));
            assert!(!w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        for stage in [
            "{ true; bash; }",
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "if false; then :; elif true; then bash; fi",
            "case x in x) bash ;; esac",
            "case x in y) : ;; *) bash ;; esac",
            "for i in 1; do bash; done",
            "{ true && bash; }",
            "{ false || bash; }",
            "{ true && : || bash; }",
            "while true; do bash; break; done",
            "until true; do bash; break; done",
            "if true; then { true || bash; }; fi",
            "for i in 1 2; do if true; then bash; fi; done",
            "{ cd /missing && bash; }",
            "{ cd /missing || bash; }",
        ] {
            fed(&format!("echo 'touch a' | {stage}"), "touch a\n");
        }
        assert_eq!(
            names(&run("echo 'touch a' | if true; then bash; fi", "/s")),
            ["echo touch a", "true", "touch a", "bash"]
        );
        assert_eq!(
            names(&run("echo 'touch a' | { true && bash; }", "/s")),
            ["echo touch a", "true", "touch a", "bash"]
        );
        assert_eq!(
            names(&run("echo 'touch a' | for i in 1 2; do bash; done", "/s")),
            ["echo touch a", "touch a", "bash", "touch a", "bash"]
        );
        for src in [
            "echo 'touch a' | if true; then bash 0<&0; fi",
            "echo 'touch a' | for i in 1; do bash <&0; done",
            "echo 'touch a' | if true; then bash 2>/dev/null; fi",
            "echo 'touch a' | { true && bash 2>/dev/null; }",
            "if true; then bash; fi <<'EOF'\ntouch a\nEOF\n",
            "for i in 1; do bash; done <<'EOF'\ntouch a\nEOF\n",
            "{ true && bash; } <<'EOF'\ntouch a\nEOF\n",
        ] {
            fed(src, "touch a\n");
        }
        for (src, stdin) in [
            ("echo 'touch a' | if true; then bash </dev/null; fi", Some(Stdin::Unknown)),
            ("echo 'touch a' | for i in 1; do bash </dev/null; done", Some(Stdin::Unknown)),
            ("echo 'touch a' | { true && bash </dev/null; }", Some(Stdin::Unknown)),
            (
                "echo 'touch a' | for i in 1; do bash <<<'touch b'; done",
                Some(Stdin::Text("touch b".into())),
            ),
            (
                "echo 'touch a' | { false || bash <<<'touch c'; }",
                Some(Stdin::Text("touch c".into())),
            ),
        ] {
            let w = run(src, "/s");
            assert_eq!(bash(&w).stdin, stdin, "{src:?}");
            assert!(!names(&w).contains(&"touch a".to_string()), "{src:?}: {:?}", names(&w));
        }
        for (piped, alone) in [
            (
                "echo 'touch a' | if true; then bash </dev/null; fi",
                "if true; then bash </dev/null; fi",
            ),
            (
                "echo 'touch a' | for i in 1; do bash <<<'touch b'; done",
                "for i in 1; do bash <<<'touch b'; done",
            ),
        ] {
            let (a, b) = (run(piped, "/s"), run(alone, "/s"));
            assert_eq!(bash(&a).stdin, bash(&b).stdin, "{piped:?}");
            assert_eq!(names(&a)[1..], names(&b), "{piped:?}");
            assert_eq!(a.unresolved, b.unresolved, "{piped:?}");
        }
        let w = run("if true; then bash; fi </dev/null", "/s");
        assert_eq!(names(&w), ["true", "bash"]);
        assert_eq!(bash(&w).stdin, Some(Stdin::Unknown));
        for src in [
            "cat /s/f | if true; then bash; fi",
            "cat /s/f | for i in 1; do bash; done",
            "cat /s/f | { true && bash; }",
        ] {
            let w = run(src, "/s");
            assert_eq!(bash(&w).stdin, Some(Stdin::Unknown), "{src:?}");
            assert_eq!(w.unresolved, ["shell-stdin"], "{src:?}: {:?}", w.unresolved);
        }
    }

    /// loom-guard#85: ssh hands its stdin to the remote command, so a shell
    /// in `ssh h 'bash'` reads what was piped in or redirected, as a shell in
    /// `bash -c 'bash'` does. The walk walked the remote program on a scope
    /// that tracked no descriptor: the shell read nothing, and what the
    /// command fed it went unjudged.
    #[test]
    fn a_shell_in_an_ssh_program_reads_the_stdin_of_its_command() {
        // A shell on the remote side: the walk knows no cwd there.
        let shells = |w: &Walk| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.cwd.is_none() && i.name().is_some_and(|n| SHELLS.contains(&n)))
                .filter(|i| i.args().is_empty())
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        let fed = |src: &str, body: &str| {
            let w = run(src, "/s");
            assert_eq!(shells(&w), [text(body)], "{src:?}: {:?}", names(&w));
            assert!(names(&w).contains(&body.trim_end().to_owned()), "{src:?}: {:?}", names(&w));
            assert!(!w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        // What the command reads: a pipe, a here-string, a here-document,
        // the shell's own fd 0, and all of it past options and launchers.
        for (src, body) in [
            ("echo 'touch a' | ssh h 'bash'", "touch a\n"),
            ("ssh h 'bash' <<< 'touch a'", "touch a"),
            ("ssh h bash <<< 'touch a'", "touch a"),
            ("ssh h 'bash' <<'EOF'\ntouch a\nEOF\n", "touch a\n"),
            ("exec <<<'touch a'; ssh h 'bash'", "touch a"),
            ("exec 3<<<'touch a'; ssh h 'bash' <&3", "touch a"),
            ("ssh -i key -p 2222 user@h 'bash' <<< 'touch a'", "touch a"),
            ("ssh -o BatchMode=no -tT -4 h 'bash' <<< 'touch a'", "touch a"),
            ("sudo ssh h 'bash' <<< 'touch a'", "touch a"),
            ("timeout 5 ssh h 'bash' <<< 'touch a'", "touch a"),
        ] {
            fed(src, body);
        }
        // An operand is not a cluster: its letter ends the flags.
        fed("ssh -i./id_f h 'bash' <<< 'touch a'", "touch a");
        fed("ssh -oUser=none h 'bash' <<< 'touch a'", "touch a");
        // A consumer inside a conditional, a loop or a chain in the program.
        for in_program in [
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "case x in x) bash ;; esac",
            "for i in 1; do bash; done",
            "true && bash",
            "{ bash; }",
        ] {
            fed(&format!("echo 'touch a' | ssh h '{in_program}'"), "touch a\n");
            fed(&format!("ssh h '{in_program}' <<< 'touch a'"), "touch a");
        }
        // Through a second hop.
        fed("ssh h \"ssh h2 'bash'\" <<< 'touch a'", "touch a");
        // `-n`, also inside a cluster, and `-f`, which implies it: ssh reads
        // /dev/null, so nothing reaches the remote side.
        let unfed = |src: &str| {
            let w = run(src, "/s");
            assert!(!names(&w).iter().any(|n| n.starts_with("touch")), "{src:?}: {:?}", names(&w));
            assert_eq!(shells(&w), [None], "{src:?}: {:?}", names(&w));
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
        };
        for (opts, feed) in [
            ("-n", "<<< 'touch a'"),
            ("-f", "<<< 'touch a'"),
            ("-nf", "<<< 'touch a'"),
            ("-fnq", "<<< 'touch a'"),
            ("-qn", "<<< 'touch a'"),
            ("-n", "<<'EOF'\ntouch a\nEOF\n"),
        ] {
            unfed(&format!("ssh {opts} h 'bash' {feed}"));
        }
        unfed("echo 'touch a' | ssh -n h 'bash'");
        unfed("ssh -n -i key h 'bash' <<< 'touch a'");
        // What a command in the program reads itself wins there.
        for (program, stdin) in [
            ("bash <<< \"touch inner\"", text("touch inner")),
            ("bash </dev/null", Some(Stdin::Unknown)),
            ("echo \"touch inner\" | bash", text("touch inner\n")),
        ] {
            let src = format!("ssh h '{program}' <<< 'touch outer'");
            let w = run(&src, "/s");
            assert_eq!(shells(&w), [stdin], "{src}");
            assert!(!names(&w).contains(&"touch outer".to_owned()), "{src}: {:?}", names(&w));
        }
        // A reader after a join in the program reads the join's input.
        let reader = |src: &str| {
            run(src, "/s")
                .invocations
                .into_iter()
                .find(|i| i.name() == Some("cat") && i.cwd.is_none())
                .map(|i| i.stdin)
        };
        for (program, stdin) in [
            ("cat", text("touch outer")),
            ("if true; then exec <<< \"touch inner\"; fi; cat", text("touch inner")),
            ("if false; then exec <<< \"touch inner\"; fi; cat", text("touch outer")),
            ("for i in 1; do exec <<< \"touch inner\"; done; cat", text("touch inner")),
            ("false && exec <<< \"touch inner\"; cat", text("touch outer")),
        ] {
            let src = format!("ssh h '{program}' <<< 'touch outer'");
            assert_eq!(reader(&src), Some(stdin), "{src}");
        }
        let got = reader(
            "ssh h 'if condition; then exec <<< \"touch inner\"; fi; cat' <<< 'touch outer'",
        );
        let Some(Some(Stdin::Alternatives { mut texts, unknown })) = got else {
            panic!("expected two possible inputs: {got:?}");
        };
        texts.sort();
        assert_eq!(texts, ["touch inner", "touch outer"]);
        assert!(!unknown);
        // The program's fd 0 is the remote side's own: a bare `exec` in it
        // does not reach the next local reader, which reads what it read
        // before.
        let local = |src: &str| {
            run(src, "/s")
                .invocations
                .into_iter()
                .find(|i| i.name() == Some("cat") && i.cwd.is_some())
                .map(|i| i.stdin)
        };
        let program = "ssh h \"exec <<<'touch inner'; cat\" <<< 'touch outer'; cat";
        assert_eq!(local(program), Some(None));
        let src = format!("exec <<<'touch own'; {program}");
        assert_eq!(local(&src), Some(text("touch own")));
        // A feed the guard cannot read is the shell's unknown stdin.
        let w = run("cat /s/f | ssh h 'bash'", "/s");
        assert_eq!(shells(&w), [Some(Stdin::Unknown)]);
        assert_eq!(w.unresolved, ["shell-stdin"], "{:?}", w.unresolved);
    }

    /// loom-guard#85: with no remote command, `ssh h <<'EOF'` is a login
    /// shell reading its program from stdin, whose commands read nothing;
    /// with `-n` it reads nothing either. The login shell is an invocation
    /// too (loom-guard#171).
    #[test]
    fn an_ssh_login_shell_reads_its_program_from_stdin() {
        // The login shell is recorded on what the ssh command reads, from
        // the stage before it when a pipe, and its commands read nothing.
        for (src, before, program, producer) in [
            ("ssh h <<'EOF'\ntouch a\nEOF\n", None, "touch a\n", None),
            ("ssh h <<< 'touch a'", None, "touch a", None),
            ("echo 'touch a' | ssh h", Some("echo touch a"), "touch a\n", Some("echo")),
        ] {
            let w = run(src, "/s");
            let mut expected = before.into_iter().collect::<Vec<_>>();
            expected.extend(["sh", "touch a", "ssh h"]);
            assert_eq!(names(&w), expected, "{src:?}");
            let login = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("sh"))
                .unwrap();
            assert_eq!(login.cwd, None, "{src:?}");
            assert_eq!(login.stdin, Some(Stdin::Text(program.to_owned())), "{src:?}");
            assert_eq!(login.piped_from.as_deref(), producer, "{src:?}");
            let touch = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("touch"))
                .unwrap();
            assert_eq!(touch.cwd, None, "{src:?}");
            assert!(touch.stdin.is_none(), "{src:?}");
            assert!(touch.piped_from.is_none(), "{src:?}");
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
        }
        for src in [
            "ssh -n h <<'EOF'\ntouch a\nEOF\n",
            "ssh -nf h <<< 'touch a'",
            "echo 'touch a' | ssh -f h",
        ] {
            let w = run(src, "/s");
            assert!(!names(&w).iter().any(|n| n.starts_with("touch")), "{src:?}: {:?}", names(&w));
            assert!(!names(&w).contains(&"sh".to_owned()), "{src:?}: {:?}", names(&w));
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
        }
    }

    /// loom-guard#80: bash runs the program of `bash -c '…'`, of `eval '…'`,
    /// of `su -c '…'` and of a script this command wrote with the stdin of
    /// that command, a pipe or a redirect on it (checked with an inert
    /// payload on bash 5.2.21). The walk installed that input for the program
    /// only when the caller already tracked fd 0: with none tracked, a shell
    /// in the program read nothing, so what the command fed it went unjudged
    /// with `parse=understood`.
    #[test]
    fn a_shell_inside_an_inline_program_reads_the_stdin_of_its_command() {
        let shells = |w: &Walk| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name().is_some_and(|n| SHELLS.contains(&n)) && i.args().is_empty())
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        let fed = |src: &str, body: &str| {
            let w = run(src, "/s");
            assert_eq!(shells(&w), [text(body)], "{src:?}: {:?}", names(&w));
            assert!(names(&w).contains(&"touch a".to_string()), "{src:?}: {:?}", names(&w));
            assert!(!w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        // Every program a command has the walk walk. The caller tracks no fd 0.
        for (setup, command) in [
            ("", "bash -c 'bash'"),
            ("", "eval 'bash'"),
            ("", "su -c 'bash'"),
            ("echo bash > script.sh; ", "./script.sh"),
            ("echo bash > script.sh; ", "bash ./script.sh"),
            ("echo bash > script.sh; ", "source ./script.sh"),
        ] {
            for (call, body) in [
                (format!("echo 'touch a' | {command}"), "touch a\n"),
                (format!("{command} <<< 'touch a'"), "touch a"),
                (format!("{command} <<'EOF'\ntouch a\nEOF\n"), "touch a\n"),
            ] {
                fed(&format!("{setup}{call}"), body);
            }
        }
        // A consumer inside a conditional, a loop or a chain in the program.
        for in_program in [
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "case x in x) bash ;; esac",
            "for i in 1; do bash; done",
            "true && bash",
            "{ bash; }",
        ] {
            for command in [
                format!("bash -c '{in_program}'"),
                format!("eval '{in_program}'"),
            ] {
                fed(&format!("echo 'touch a' | {command}"), "touch a\n");
                fed(&format!("{command} <<< 'touch a'"), "touch a");
            }
        }
        // The caller tracks fd 0: the command's own input is still what the
        // program reads.
        for command in ["bash -c 'bash'", "eval 'bash'"] {
            fed(&format!("exec <<<'touch outer'; {command} <<< 'touch a'"), "touch a");
        }
        // A feed the guard cannot read is the shell's unknown stdin.
        for command in ["bash -c 'bash'", "eval 'bash'"] {
            let w = run(&format!("cat /etc/hostname | {command}"), "/s");
            assert_eq!(shells(&w), [Some(Stdin::Unknown)], "{command}");
            assert_eq!(w.unresolved, ["shell-stdin"], "{command}: {:?}", w.unresolved);
        }
    }

    /// loom-guard#80: inside the program, a redirect on stdin or a pipe still
    /// replaces the input of the command, and the command leaves the caller's
    /// fd 0 as it was, tracked or not.
    #[test]
    fn an_inline_program_leaves_the_callers_stdin_as_it_was() {
        let inputs = |w: &Walk, name: &str| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some(name) && i.args().is_empty())
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        for command in ["bash -c '{program}'", "eval '{program}'"] {
            let with = |program: &str| command.replace("{program}", program);
            // What a command in the program reads itself wins there.
            for (program, stdin) in [
                ("bash <<< \"touch inner\"", text("touch inner")),
                ("bash </dev/null", Some(Stdin::Unknown)),
                ("echo \"touch inner\" | bash", text("touch inner\n")),
            ] {
                let src = with(program);
                let w = run(&format!("echo 'touch outer' | {src}"), "/s");
                assert_eq!(inputs(&w, "bash"), std::slice::from_ref(&stdin), "{src}");
                let w = run(&format!("{src} <<< 'touch outer'"), "/s");
                assert_eq!(inputs(&w, "bash"), [stdin], "{src}");
                assert!(!names(&w).contains(&"touch outer".to_string()), "{src}: {:?}", names(&w));
            }
            // After the command the caller reads what it read before: nothing
            // tracked, or its own input.
            for (program, inside) in [
                ("cat", "touch outer"),
                ("exec <<< \"touch inner\"; cat", "touch inner"),
            ] {
                let src = format!("{} <<< 'touch outer'; bash", with(program));
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "cat"), [text(inside)], "{src}");
                assert_eq!(inputs(&w, "bash"), [None], "{src}");
                assert!(!names(&w).contains(&"touch outer".to_string()), "{src}: {:?}", names(&w));
                let src = format!("exec <<<'touch own'; {} <<< 'touch outer'; bash", with(program));
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "cat"), [text(inside)], "{src}");
                assert_eq!(inputs(&w, "bash"), [text("touch own")], "{src}");
            }
        }
    }

    /// loom-guard#80: a reader after a control-flow join in the program reads
    /// the join's input, and a shell reading its program from stdin still
    /// keeps fd 0 off its own commands.
    #[test]
    fn a_reader_after_a_join_in_an_inline_program_keeps_the_joins_input() {
        let inputs = |w: &Walk, name: &str| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some(name) && i.args().is_empty())
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        for command in ["bash -c '{program}'", "eval '{program}'"] {
            let with = |program: &str| {
                format!("{} <<< 'touch outer'", command.replace("{program}", program))
            };
            for (program, stdin) in [
                ("cat", text("touch outer")),
                ("if true; then exec <<< \"touch inner\"; fi; cat", text("touch inner")),
                ("if false; then exec <<< \"touch inner\"; fi; cat", text("touch outer")),
                ("for i in 1; do exec <<< \"touch inner\"; done; cat", text("touch inner")),
                ("false && exec <<< \"touch inner\"; cat", text("touch outer")),
            ] {
                let src = with(program);
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "cat"), [stdin], "{src}");
            }
            // Both inputs can reach the reader after an uncertain branch.
            let src = with("if condition; then exec <<< \"touch inner\"; fi; cat");
            let mut readers = inputs(&run(&src, "/s"), "cat");
            let Some(Some(Stdin::Alternatives { mut texts, unknown })) = readers.pop() else {
                panic!("expected two possible inputs: {src}: {readers:?}");
            };
            texts.sort();
            assert_eq!(texts, ["touch inner", "touch outer"], "{src}");
            assert!(!unknown, "{src}");
        }
        // A shell reading its program from stdin: its commands cannot read
        // the program again, whether the feed is the command's own or the
        // caller's fd 0 is tracked.
        for src in [
            "bash <<'EOF'\nbash\nEOF\n",
            "echo bash | bash",
            "bash <<< 'bash'",
            "exec <<<'touch outer'; bash <<'EOF'\nbash\nEOF\n",
            "exec <<<'touch outer'; bash <<< 'bash'",
        ] {
            let w = run(src, "/s");
            let got = inputs(&w, "bash");
            assert_eq!(got.len(), 2, "{src:?}: {got:?}");
            assert_eq!(got[0], None, "{src:?}: the program's own shell reads nothing");
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
            assert!(!names(&w).contains(&"touch outer".to_string()), "{src:?}: {:?}", names(&w));
        }
    }

    #[test]
    fn ssh_readers_keep_the_producer_on_reachable_paths() {
        for (program, producer) in [
            ("if true; then exec </dev/null; fi; cat", None),
            ("if check; then exec </dev/null; else exec </dev/null; fi; cat", None),
            ("true && exec </dev/null; cat", None),
            ("exec 3<&0; exec </dev/null; exec <&3; cat", Some("printf")),
            ("if false; then exec </dev/null; fi; cat", Some("printf")),
            ("if check; then exec </dev/null; fi; cat", Some("printf")),
            ("{ exec </dev/null; } </dev/null; cat", Some("printf")),
            ("exec </dev/null; echo text | { cat; }", Some("echo")),
        ] {
            let w = run(&format!("printf hello | ssh h '{program}'"), "/s");
            let reader = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.piped_from.as_deref(), producer, "{program}");
        }
        // Rebinding fd 0 through a duplicate of the same pipe still forwards it.
        let w = run("printf hello | { ssh h cat; } 3<&0 <&3", "/s");
        let reader = w
            .invocations
            .iter()
            .find(|i| i.name() == Some("cat"))
            .unwrap();
        assert_eq!(reader.piped_from.as_deref(), Some("printf"));
    }

    #[test]
    fn ssh_readers_follow_saved_descriptors_through_branches_and_groups() {
        for (program, producers) in [
            ("if true; then exec 3</dev/null; fi; cat <&3", vec![None]),
            ("if check; then exec 3</dev/null; else exec 3<&-; fi; cat <&3", vec![None]),
            ("if check; then exec 3</dev/null; fi; cat <&3", vec![Some("date")]),
            ("true && exec 3</dev/null; cat <&3", vec![None]),
            ("false && exec 3</dev/null; cat <&3", vec![Some("date")]),
            ("if true; then exec 4<&3; fi; cat <&4", vec![Some("date")]),
            ("{ cat <&3; } 3</dev/null; cat <&3", vec![None, Some("date")]),
            ("f() { cat <&3; }; f 3</dev/null; cat <&3", vec![None, Some("date")]),
            (
                "if check; then f() { exec 3</dev/null; }; else f() { :; exec 3</dev/null; }; fi; f; cat <&3",
                vec![None],
            ),
            (
                "if check; then f() { exec 3</dev/null; }; else f() { :; }; fi; f; cat <&3",
                vec![Some("date")],
            ),
            ("cat & cat", vec![None, Some("date")]),
            ("cat <&3 & cat", vec![Some("date"), Some("date")]),
        ] {
            let w = run(&format!("date | ssh h 'exec 3<&0; {program}'"), "/s");
            let actual: Vec<_> = w
                .invocations
                .iter()
                .filter(|i| i.name() == Some("cat"))
                .map(|i| i.piped_from.as_deref())
                .collect();
            assert_eq!(actual, producers, "{program}");
        }
    }

    #[test]
    fn ssh_options_control_stdin_independently_of_the_session() {
        for options in [
            "-n",
            "-f",
            "-o ForkAfterAuthentication=yes -o StdinNull=no",
            "-o 'StdinNull=\"yes\"'",
            "-o 'StdinNull yes # noninteractive'",
        ] {
            let w = run(&format!("printf hello | ssh {options} h cat"), "/s");
            let reader = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.piped_from, None, "{options}");
            assert_eq!(reader.stdin, None, "{options}");
        }
        for options in [
            "-N",
            "-qN",
            "-o SessionType=none",
            "-o 'SessionType \"none\" # tunnel'",
        ] {
            for command in [" cat", ""] {
                let w = run(&format!("ssh {options} h{command} <<<'printf hello'"), "/s");
                assert_eq!(w.invocations.len(), 1, "{options}{command}");
                assert!(w.unresolved.is_empty(), "{options}{command}");
            }
        }
        for options in [
            "-o SessionType=default -o SessionType=none",
            "-o ForkAfterAuthentication=no -o ForkAfterAuthentication=yes",
            "-o \"StdinNull 'no'\" -o StdinNull=yes",
        ] {
            let w = run(&format!("printf hello | ssh {options} h cat"), "/s");
            let reader = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.piped_from.as_deref(), Some("printf"), "{options}");
            assert_eq!(reader.stdin, Some(Stdin::Text("hello".into())), "{options}");
        }
    }

    /// loom-guard#91: ssh hands its stdin to the remote program, so a shell
    /// in `curl … | ssh h 'bash'` reads what was piped in, as one in
    /// `curl … | { bash; }` does. The walk gave the remote scope the command's
    /// stdin (loom-guard#85) but not the name of the stage before the ssh
    /// command: the shell had `piped_from = None`, and the pipe-to-shell rule
    /// did not fire where it does for a compound stage.
    #[test]
    fn a_shell_in_an_ssh_program_is_piped_from_the_stage_before_the_ssh_command() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        let bash = |src: &str| producers(src, "bash");
        assert_eq!(bash(&curl("ssh h 'bash'")), [Some("curl".into())]);
        // The remote command as bare words, past options and a launcher, with
        // its output redirected, and the ssh command inside a compound stage.
        for stage in [
            "ssh h bash",
            "ssh -i key -p 2222 user@h 'bash'",
            "ssh -o BatchMode=no -tT -4 h 'bash'",
            "sudo ssh h 'bash'",
            "timeout 5 ssh h 'bash'",
            "ssh h 'bash' >/dev/null",
            "ssh h 'bash' 2>/dev/null",
            "{ ssh h 'bash'; }",
            "( ssh h 'bash' )",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        assert_eq!(bash(&curl("ssh h 'sudo bash'")), [Some("curl".into())]);
        // A shell inside a conditional, a loop or a chain in the program, and
        // through a second hop.
        for in_program in [
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "case x in x) bash ;; esac",
            "for i in 1; do bash; done",
            "true && bash",
            "{ bash; }",
        ] {
            assert_eq!(
                bash(&curl(&format!("ssh h '{in_program}'"))),
                [Some("curl".into())],
                "{in_program}"
            );
        }
        assert_eq!(bash(&curl("ssh h \"ssh h2 'bash'\"")), [Some("curl".into())]);
        // The ssh command inside a function called as the stage.
        assert_eq!(bash(&["f() { ssh h 'bash'; }; ", &curl("f")].concat()), [Some("curl".into())]);
        // The stage before it, whatever its name.
        assert_eq!(
            producers(&["wg", "et https://x | ssh h sh"].concat(), "sh"),
            [Some("wget".into())]
        );
        // The ssh command itself is a later stage, as before.
        assert_eq!(producers(&curl("ssh h 'bash'"), "ssh"), [Some("curl".into())]);
        // `-n`, also inside a cluster, and `-f`, which implies it: ssh reads
        // /dev/null, so nothing it forwards feeds the remote shell.
        for opts in ["-n", "-f", "-nf", "-fnq", "-qn"] {
            assert_eq!(bash(&curl(&format!("ssh {opts} h 'bash'"))), [None], "{opts}");
        }
        // What the ssh command reads itself is what it forwards: a redirect
        // on it replaces the pipe.
        for redirs in ["</dev/null", "<<< 'echo safe'", "<&3", "<&-"] {
            let src = [
                "exec 3<<<'echo safe'; ",
                &curl(&format!("ssh h 'bash' {redirs}")),
            ]
            .concat();
            assert_eq!(bash(&src), [None], "{redirs}");
        }
        // A dup of stdin onto itself leaves the pipe there.
        for redirs in ["<&0", "0<&0"] {
            assert_eq!(bash(&curl(&format!("ssh h 'bash' {redirs}"))), [Some("curl".into())]);
        }
        // Not the download's output: another producer, a later stage of a
        // pipeline inside the remote program, a list after the pipeline, or
        // the ssh command on its own.
        assert_eq!(bash("echo hi | ssh h 'bash'"), [Some("echo".into())]);
        assert_eq!(bash(&curl("ssh h 'echo hi | bash'")), [Some("echo".into())]);
        assert_eq!(bash(&curl("true && ssh h 'bash'")), [None]);
        // The first stage of a pipeline in the remote program reads the pipe
        // as it does with no second stage.
        assert_eq!(producers("printf hello | ssh h 'cat'", "cat"), [Some("printf".into())]);
        assert_eq!(producers("printf hello | ssh h 'cat | wc'", "cat"), [Some("printf".into())]);
        assert_eq!(producers("printf hello | ssh h 'cat | wc'", "wc"), [Some("cat".into())]);
        assert_eq!(bash(&curl("ssh h 'bash | cat'")), [Some("curl".into())]);
        // fd 0 replaced inside the program: the shell no longer reads the pipe.
        for in_program in [
            "bash </dev/null",
            "{ bash; } </dev/null",
            "f() { bash; }; f </dev/null",
            "exec </dev/null; bash",
            "exec </dev/null; { bash; }",
            "xargs bash",
        ] {
            assert_eq!(bash(&curl(&format!("ssh h '{in_program}'"))), [None], "{in_program}");
        }
        // ssh's own `StdinNull` is `-n`.
        for opts in [
            "-o StdinNull=yes",
            "-oStdinNull=true",
            "-o stdinnull=yes",
            "-o 'StdinNull = yes'",
            "-o'StdinNull\t=\tyes'",
            "-o 'StdinNull yes'",
        ] {
            assert_eq!(bash(&curl(&format!("ssh {opts} h 'bash'"))), [None], "{opts}");
        }
        assert_eq!(bash(&curl("ssh -o StdinNull=no h 'bash'")), [Some("curl".into())]);
        assert_eq!(bash(&curl("ssh h 'bash'; bash")), [Some("curl".into()), None]);
        assert_eq!(bash("ssh h 'bash'"), [None]);
        assert_eq!(bash("ssh h 'bash' <<< 'echo safe'"), [None]);
    }

    /// loom-guard#172: su hands its stdin to what it runs, so a shell in
    /// `curl … | su -c 'bash'` reads what was piped in, as one in
    /// `curl … | ssh h 'bash'` does. The walk gave the program the command's
    /// stdin (loom-guard#80) but not the name of the stage before the su
    /// command: the shell had `piped_from = None`, and the pipe-to-shell rule
    /// did not fire where it does for a compound stage.
    #[test]
    fn a_shell_in_an_su_program_is_piped_from_the_stage_before_the_su_command() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        let bash = |src: &str| producers(src, "bash");
        assert_eq!(bash(&curl("su -c 'bash'")), [Some("curl".into())]);
        // The program as one word or bare, past the user and the other
        // options, each way of spelling `-c`, and behind a launcher, an
        // output redirect or a compound stage.
        for stage in [
            "su -c bash",
            "su root -c 'bash'",
            "su --command 'bash'",
            "su --command=bash",
            "su -lc 'bash'",
            "su -l -c 'bash'",
            "su -lcbash",
            "su - root -c 'bash'",
            "su root --command 'bash'",
            "su --session-command 'bash'",
            "su -s /bin/zsh -c 'bash'",
            "SHELL=/bin/sh su -m -c 'bash'",
            "su -w HOME,LANG -c 'bash'",
            "su -g root -G wheel -c 'bash'",
            "su -P -c 'bash'",
            "sudo su -c 'bash'",
            "timeout 5 su -c 'bash'",
            "su -c 'bash' >/dev/null",
            "{ su -c 'bash'; }",
            "( su -c 'bash' )",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        assert_eq!(bash(&curl("su -c 'sudo bash'")), [Some("curl".into())]);
        // A shell inside a conditional, a loop or a chain in the program.
        for in_program in [
            "if true; then bash; fi",
            "if false; then :; else bash; fi",
            "case x in x) bash ;; esac",
            "for i in 1; do bash; done",
            "true && bash",
            "{ bash; }",
        ] {
            assert_eq!(
                bash(&curl(&format!("su -c '{in_program}'"))),
                [Some("curl".into())],
                "{in_program}"
            );
        }
        // The su command inside a function called as the stage.
        assert_eq!(bash(&["f() { su -c 'bash'; }; ", &curl("f")].concat()), [Some("curl".into())]);
        // The stage before it, whatever its name.
        assert_eq!(
            producers(&["wg", "et https://x | su -c sh"].concat(), "sh"),
            [Some("wget".into())]
        );
        // The su command itself is a later stage, as before.
        assert_eq!(producers(&curl("su -c 'bash'"), "su"), [Some("curl".into())]);
        // What the su command reads itself is what its program reads: a
        // redirect on it replaces the pipe.
        for redirs in ["</dev/null", "<<< 'echo safe'", "<&3", "<&-"] {
            let src = [
                "exec 3<<<'echo safe'; ",
                &curl(&format!("su -c 'bash' {redirs}")),
            ]
            .concat();
            assert_eq!(bash(&src), [None], "{redirs}");
        }
        // A dup of stdin onto itself leaves the pipe there.
        for redirs in ["<&0", "0<&0"] {
            assert_eq!(bash(&curl(&format!("su -c 'bash' {redirs}"))), [Some("curl".into())]);
        }
        // Not the download's output: another producer, a later stage of a
        // pipeline inside the program, a list after the pipeline, or the su
        // command on its own.
        assert_eq!(bash("echo hi | su -c 'bash'"), [Some("echo".into())]);
        assert_eq!(bash(&curl("su -c 'echo hi | bash'")), [Some("echo".into())]);
        assert_eq!(bash(&curl("true && su -c 'bash'")), [None]);
        // The first stage of a pipeline in the program reads the pipe as it
        // does with no second stage.
        assert_eq!(bash(&curl("su -c 'bash | cat'")), [Some("curl".into())]);
        assert_eq!(producers("printf hello | su -c 'cat'", "cat"), [Some("printf".into())]);
        assert_eq!(producers("printf hello | su -c 'cat | wc'", "wc"), [Some("cat".into())]);
        // fd 0 replaced inside the program: the shell no longer reads the pipe.
        for in_program in [
            "bash </dev/null",
            "{ bash; } </dev/null",
            "f() { bash; }; f </dev/null",
            "exec </dev/null; bash",
            "xargs bash",
        ] {
            assert_eq!(bash(&curl(&format!("su -c '{in_program}'"))), [None], "{in_program}");
        }
        // `--help`, `--version` and `-u`, which only runuser takes, end su
        // before it runs anything; a program the walk cannot read runs none
        // it can name.
        for stage in [
            "su --help -c 'bash'",
            "su -V -c bash",
            "su -lh root -c bash",
            "su -u root -c bash",
            "su -c \"$program\"",
        ] {
            assert_eq!(bash(&curl(stage)), [], "{stage}");
        }
        assert_eq!(bash("su -c 'bash'"), [None]);
        assert_eq!(bash("su -c 'bash' <<< 'echo safe'"), [None]);
    }

    /// loom-guard#172: with no `-c`, su starts the user's shell, which reads
    /// its program from stdin as `bash` does. The walk recorded only `su`,
    /// which no shell rule names, so `curl … | su` recorded `shell-stdin`
    /// without the pipe-to-shell rule. The shell su starts is now a command
    /// of its own, piped from the stage before the su command, as the root
    /// shell of `sudo -s` is.
    #[test]
    fn the_shell_su_starts_with_no_command_reads_its_program_from_stdin() {
        // The commands su starts: by `su`, not named on the command line.
        fn started(w: &Walk) -> Vec<&Invocation> {
            w.invocations
                .iter()
                .filter(|i| i.via.last() == Some(&"su"))
                .collect()
        }
        let piped = |src: &str| -> Vec<Option<String>> {
            let w = run(src, "/s");
            started(&w).iter().map(|i| i.piped_from.clone()).collect()
        };
        let argv = |src: &str| -> Vec<String> {
            let w = run(src, "/s");
            started(&w)
                .iter()
                .map(|i| {
                    std::iter::once(i.name().unwrap_or("?").to_owned())
                        .chain(
                            i.args()
                                .iter()
                                .map(|a| a.text.clone().unwrap_or("?".into())),
                        )
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        assert_eq!(piped(&curl("su")), [Some("curl".into())]);
        for stage in [
            "su -",
            "su -l",
            "su --login",
            "su root",
            "su - root",
            "su -l root",
            "SHELL=/bin/sh su -m",
            "SHELL=/bin/sh su -p",
            "SHELL=/bin/sh su --preserve-environment",
            "su -P",
            "su -g root",
            "su -w HOME,LANG",
            "su --whitelist-environment HOME,LANG",
            "su --group root --supp-group wheel",
            "sudo su",
            "sudo su -",
            "timeout 5 su",
            "{ su; }",
            "( su - )",
            "su >/dev/null",
        ] {
            assert_eq!(piped(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        assert_eq!(piped(&["wg", "et https://x | su"].concat()), [Some("wget".into())]);
        // The shell the options name: `-s`, and `$SHELL` where the
        // environment is kept; a login shell ignores the latter.
        assert_eq!(argv("su -s /bin/zsh"), ["zsh"]);
        assert_eq!(argv("su --shell=/bin/dash"), ["dash"]);
        assert_eq!(argv("su -s/bin/ksh"), ["ksh"]);
        assert_eq!(argv("su -s /bin/cat"), ["cat"]);
        assert_eq!(argv("SHELL=/bin/zsh su -p"), ["zsh"]);
        assert_eq!(argv("export SHELL=/bin/zsh; su -m"), ["zsh"]);
        assert_eq!(argv("SHELL=/bin/zsh su"), ["sh"]);
        assert_eq!(argv("SHELL=/bin/zsh su -lp"), ["sh"]);
        assert_eq!(argv("su"), ["sh"]);
        // A long option's operand is not the user.
        for options in [
            "--group root",
            "--supp-group wheel",
            "--whitelist-environment HOME,LANG",
        ] {
            assert_eq!(argv(&format!("su {options} root a.sh")), ["sh a.sh"], "{options}");
        }
        // What `-s` names is recorded as it is, walked as a shell only if it is one.
        let w = run(&curl("su -s /bin/cat"), "/s");
        assert_eq!(names(&w), ["curl https://x", "/bin/cat", "su -s /bin/cat"]);
        assert!(w.unresolved.is_empty(), "{:?}", w.unresolved);
        // The words after the user are the shell's own arguments.
        assert_eq!(argv("su -- root -x"), ["sh -x"]);
        assert_eq!(argv("su -- root -c 'bash'"), ["sh -c bash"]);
        assert_eq!(argv("su -- root script.sh a b"), ["sh script.sh a b"]);
        // A feed the guard cannot read is the shell's unknown stdin.
        let w = run(&curl("su"), "/s");
        assert_eq!(names(&w), ["curl https://x", "sh", "su"]);
        assert_eq!(started(&w)[0].stdin, Some(Stdin::Unknown));
        assert_eq!(w.unresolved, ["shell-stdin"], "{:?}", w.unresolved);
        // A feed it can read is the shell's program, which reads nothing of it.
        let w = run("echo 'touch a' | su", "/s");
        assert!(names(&w).contains(&"touch a".to_owned()), "{:?}", names(&w));
        assert_eq!(started(&w)[0].stdin, Some(Stdin::Text("touch a\n".into())));
        assert!(!w.unresolved.contains(&"shell-stdin"), "{:?}", w.unresolved);
        // What the su command reads itself is what the shell reads: a
        // redirect on it replaces the pipe.
        for stage in ["su </dev/null", "su <<< 'echo safe'", "{ su; } </dev/null"] {
            assert_eq!(piped(&curl(stage)), [None], "{stage}");
        }
        let src = ["exec 3<<<'echo safe'; ", &curl("su <&3")].concat();
        assert_eq!(piped(&src), [None]);
        // A dup of stdin onto itself leaves the pipe there.
        for redirs in ["<&0", "0<&0"] {
            assert_eq!(piped(&curl(&format!("su {redirs}"))), [Some("curl".into())]);
        }
        // Not the download's output.
        assert_eq!(piped("echo hi | su"), [Some("echo".into())]);
        assert_eq!(piped(&curl("true && su")), [None]);
        assert_eq!(piped("su"), [None]);
        // `--help` and `--version` end su before it starts a shell.
        for stage in ["su --help", "su -V", "su -h", "su -u root"] {
            assert_eq!(piped(&curl(stage)), [], "{stage}");
        }
    }

    /// loom-guard#171: with no remote command, `curl … | ssh h` feeds the
    /// download to the login shell ssh starts. The walk read the forwarded
    /// input as that shell's program but recorded no shell for it, so the
    /// pipe-to-shell rule, which takes a shell piped from a download, did not
    /// fire where it does for `curl … | bash` and `curl … | ssh h 'bash'`.
    #[test]
    fn an_ssh_login_shell_is_piped_from_the_stage_before_the_ssh_command() {
        let login = |src: &str| {
            run(src, "/s")
                .invocations
                .into_iter()
                .find(|i| i.name() == Some("sh"))
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        let reader = login(&curl("ssh h")).unwrap();
        assert_eq!(reader.piped_from.as_deref(), Some("curl"));
        assert_eq!(reader.stdin, Some(Stdin::Unknown));
        assert_eq!(reader.cwd, None);
        assert!(reader.args().is_empty());
        // Past options and a launcher, inside a compound stage, through a
        // function called as the stage, through a second hop, and with the
        // option letters of an identity filename as data.
        for stage in [
            "ssh -p 2222 h",
            "ssh -i key user@h",
            "sudo ssh h",
            "timeout 5 ssh h",
            "{ ssh h; }",
            "( ssh h )",
            "ssh -o StdinNull=no h",
            "ssh -qi keyGnf h",
            "ssh -- h",
            "ssh h --",
            "ssh h \"ssh h2\"",
            "ssh h 'ssh h2'",
        ] {
            let reader = login(&curl(stage)).unwrap_or_else(|| panic!("{stage}"));
            assert_eq!(reader.piped_from.as_deref(), Some("curl"), "{stage}");
        }
        let producer = |src: &str| login(src).map(|i| i.piped_from);
        // The ssh command inside a function called as the stage.
        assert_eq!(
            producer(&["f() { ssh h; }; ", &curl("f")].concat())
                .flatten()
                .as_deref(),
            Some("curl")
        );
        // The stage before it, whatever its name.
        assert_eq!(
            producer(&["wg", "et https://x | ssh h"].concat())
                .flatten()
                .as_deref(),
            Some("wget")
        );
        // `-n`, and `-f` which implies it: ssh reads /dev/null and starts no
        // shell on the pipe. Nor with a sessionless or inspection-only run.
        for stage in [
            "ssh -n h",
            "ssh -f h",
            "ssh -nf h",
            "ssh -fnq h",
            "ssh -qn h",
            "ssh -o StdinNull=yes h",
            "ssh -o ForkAfterAuthentication=yes h",
            "ssh -N h",
            "ssh -o SessionType=none h",
            "ssh -G h",
            "ssh h -G",
        ] {
            assert!(login(&curl(stage)).is_none(), "{stage}");
        }
        // A dup of stdin onto itself leaves the pipe there.
        for redirs in ["<&0", "0<&0"] {
            let reader = login(&curl(&format!("ssh h {redirs}"))).unwrap();
            assert_eq!(reader.piped_from.as_deref(), Some("curl"), "{redirs}");
        }
        // What the ssh command reads itself is what the login shell reads: a
        // redirect on it replaces the pipe.
        for redirs in ["</dev/null", "<<< 'echo safe'", "<&3", "<&-"] {
            let src = ["exec 3<<<'echo safe'; ", &curl(&format!("ssh h {redirs}"))].concat();
            let reader = login(&src).unwrap_or_else(|| panic!("{redirs}"));
            assert_eq!(reader.piped_from, None, "{redirs}");
        }
        for src in [
            curl("{ ssh h; } </dev/null"),
            ["f() { ssh h; }; ", &curl("f </dev/null")].concat(),
        ] {
            let reader = login(&src).unwrap_or_else(|| panic!("{src}"));
            assert_eq!(reader.piped_from, None, "{src}");
        }
        // Not the download's output: another producer, or not a pipeline stage.
        assert_eq!(producer("echo hello | ssh h").flatten().as_deref(), Some("echo"));
        assert_eq!(producer("ssh h").flatten().as_deref(), None);
        assert_eq!(producer(&curl("true && ssh h")).flatten().as_deref(), None);
        assert!(login("ssh h").is_some());
        assert!(login(&curl("true && ssh h")).is_some());
    }

    /// loom-guard#170: a later stage of a pipeline inside the stage can read
    /// the outer pipe through a descriptor an earlier command saved from it
    /// (`{ exec 3<&0; echo x | bash <&3; }`). The walker knew that fd 3 read
    /// a pipe, but at a later stage of the inner pipeline it marked every
    /// inherited descriptor as no longer reading one, because a flag cannot
    /// say which pipe a descriptor reads once the stage has its own. The
    /// producer now travels with the binding, so the shell keeps the outer
    /// one where it reads the saved pipe and the inner one where it reads
    /// the stage's feed.
    #[test]
    fn a_saved_descriptor_keeps_its_producer_through_a_later_pipeline_stage() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        let bash = |src: &str| producers(src, "bash");
        // A descriptor saved from the outer pipe, in each kind of stage.
        for stage in [
            "{ exec 3<&0; echo inner | bash <&3; }",
            "( exec 3<&0; echo inner | bash <&3 )",
            "{ echo inner | bash <&3; } 3<&0",
            "ssh h 'exec 3<&0; echo inner | bash <&3'",
            "ssh h 'exec 3<&0; ( echo inner | bash <&3 )'",
            "if true; then exec 3<&0; echo inner | bash <&3; fi",
            "for i in 1; do exec 3<&0; echo inner | bash <&3; done",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        assert_eq!(
            bash(&["f() { echo inner | bash <&3; }; ", &curl("f 3<&0")].concat()),
            [Some("curl".into())]
        );
        // The stage before it, whatever its name, and the shell too.
        assert_eq!(
            producers(&["wg", "et https://x | { exec 3<&0; echo inner | sh <&3; }"].concat(), "sh"),
            [Some("wget".into())]
        );
        // The controls that already fired.
        for stage in [
            "{ exec 3<&0; bash <&3; }",
            "ssh h 'exec 3<&0; bash <&3'",
            "{ exec 3<&0; bash <&3 | cat; }",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        // Through a function: one that reads the saved pipe, and a call that
        // hands it to a body reading fd 0. A body on the call's own stdin
        // reads the stage's feed.
        for src in [
            [
                "f() { bash <&3; }; ",
                &curl("{ exec 3<&0; echo inner | f; }"),
            ]
            .concat(),
            [
                "f() { bash; }; ",
                &curl("{ exec 3<&0; echo inner | f <&3; }"),
            ]
            .concat(),
            [
                "f() { bash; }; ",
                &curl("{ exec 3<&0; echo inner | f 0<&3; }"),
            ]
            .concat(),
        ] {
            assert_eq!(bash(&src), [Some("curl".into())], "{src}");
        }
        assert_eq!(
            bash(&["f() { bash; }; ", &curl("{ exec 3<&0; echo inner | f; }")].concat()),
            [Some("echo".into())]
        );
        // A background shell's own redirect restores the saved pipe.
        assert_eq!(
            bash(&curl("{ exec 3<&0; echo inner | { bash <&3 & }; }")),
            [Some("curl".into())]
        );
        // One reachable path still reads the saved pipe, and none does once
        // every reachable path rebinds it.
        for stage in [
            "{ if check; then exec 3<&0; else exec 3</dev/null; fi; echo inner | bash <&3; }",
            "{ exec 3<&0; false && exec 3</dev/null; echo inner | bash <&3; }",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        for stage in [
            "{ exec 3<&0; true && exec 3</dev/null; echo inner | bash <&3; }",
            "{ if check; then exec 3</dev/null; else exec 3<&-; fi; echo inner | bash <&3; }",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("echo".into())], "{stage}");
        }
        // A descriptor saved from the stage's own feed reads that pipe, in
        // the stage that saved it and in a later one.
        for stage in [
            "{ exec 3<&0; echo inner | { exec 4<&0; echo b | bash <&4; }; }",
            "{ exec 3<&0; echo inner | { exec 4<&0; bash <&4 | cat; }; }",
            "ssh h 'exec 3<&0; echo inner | { exec 4<&0; bash <&4; }'",
            "ssh h 'echo inner | { exec 3<&0; bash <&3; }'",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("echo".into())], "{stage}");
        }
        // The outer pipe again under a second saved descriptor.
        assert_eq!(
            bash(&curl("{ exec 3<&0; echo a | { exec 4<&0; echo b | bash <&3; }; }")),
            [Some("curl".into())]
        );
        // A later stage of the inner pipeline reading fd 0 is piped from the
        // stage before it, as before, including by a descriptor it saves
        // from the feed on the same command.
        assert_eq!(bash(&curl("{ echo inner | bash; }")), [Some("echo".into())]);
        assert_eq!(bash(&curl("{ echo inner | bash <&0; }")), [Some("echo".into())]);
        assert_eq!(
            bash(&curl("{ exec 3<&0; echo inner | bash 3<&0 <&3; }")),
            [Some("echo".into())]
        );
        assert_eq!(
            bash(&curl("{ exec 3<&0; echo inner | bash 0<&0 <&3; }")),
            [Some("curl".into())]
        );
        // Not the saved pipe: another producer, or the descriptor bound to
        // something else, or a redirect that makes the shell's final fd 0
        // another input. A local stage keeps the producer written before it
        // (#76), so these name `echo` rather than nothing.
        assert_eq!(
            bash("printf hello | { exec 3<&0; echo inner | bash <&3; }"),
            [Some("printf".into())]
        );
        for stage in [
            "{ exec 3</dev/null; echo inner | bash <&3; }",
            "{ exec 3<&0; echo inner | bash <&3 </dev/null; }",
            "{ exec 3<&0; echo inner | bash 0<&3 </dev/null; }",
            "{ exec 3<&0; echo inner | bash <&3 <<< 'echo safe'; }",
            "{ exec 3<&0; echo inner | bash <&3 <&-; }",
        ] {
            assert_eq!(bash(&curl(stage)), [Some("echo".into())], "{stage}");
        }
        // An ssh command in the later stage forwards what it reads: the
        // saved pipe, or the stage's feed.
        assert_eq!(
            producers(&curl("{ exec 3<&0; echo inner | { exec <&3; ssh h bash; }; }"), "bash"),
            [Some("curl".into())]
        );
        assert_eq!(
            producers(&curl("{ exec 3<&0; echo inner | { exec 4<&0; ssh h bash <&4; }; }"), "bash"),
            [Some("echo".into())]
        );
        // Through a second hop when the inner ssh command reads the saved
        // pipe itself; a descriptor does not cross an ssh hop.
        assert_eq!(
            producers(&curl("ssh h \"exec 3<&0; ssh h2 'bash' <&3\""), "bash"),
            [Some("curl".into())]
        );
        assert_eq!(
            producers(&curl("ssh h \"exec 3<&0; echo inner | ssh h2 'bash <&3'\""), "bash"),
            [None]
        );
        // The stage before it, whatever its name, behind ssh too.
        assert_eq!(
            bash("printf hello | ssh h 'exec 3<&0; echo inner | bash <&3'"),
            [Some("printf".into())]
        );
    }

    /// The producer stays on the descriptor for every reader of it
    /// (loom-guard#170): a command substitution, a child shell's program and
    /// an input process substitution inherit the pipe as a saved descriptor
    /// does. An output process substitution can read it through a saved fd.
    #[test]
    fn a_descriptor_with_a_producer_names_it_for_every_reader() {
        let producers = |src: &str, cmd: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some(cmd))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l https://x | ", stage].concat();
        for stage in [
            "{ echo \"$(bash)\"; }",
            "{ x=$(bash); }",
            "{ eval 'bash'; }",
            "{ cat <(bash); }",
            "{ cat < <(bash); }",
            "{ exec 3<&0; tee >(bash <&3); }",
            "{ exec 3<&0; echo x | tee >(bash <&3); }",
            "{ exec 3<&0; echo x | echo \"$(bash <&3)\"; }",
            "{ exec 3<&0; echo x | eval 'bash <&3'; }",
            "ssh h 'echo \"$(bash)\"'",
            "ssh h 'eval bash'",
            "ssh h 'cat <(bash)'",
            "ssh h 'exec 3<&0; tee >(bash <&3)'",
            "ssh h 'exec 3<&0; echo x | tee >(bash <&3)'",
        ] {
            assert_eq!(producers(&curl(stage), "bash"), [Some("curl".into())], "{stage}");
        }
        // The program a child shell runs reads its command's stdin: the pipe,
        // the stage's feed, or a redirect on the child. The shell in the
        // program is recorded before the command that runs it.
        assert_eq!(
            producers(&curl("{ bash -c 'bash'; }"), "bash"),
            [Some("curl".into()), Some("curl".into())]
        );
        assert_eq!(
            producers(&curl("{ exec 3<&0; echo x | bash -c 'bash'; }"), "bash"),
            [Some("echo".into()), Some("echo".into())]
        );
        assert_eq!(
            producers(&curl("{ exec 3<&0; echo x | bash -c 'bash <&3'; }"), "bash"),
            [Some("curl".into()), Some("echo".into())]
        );
        assert_eq!(
            producers(&curl("{ bash -c 'bash' </dev/null; }"), "bash"),
            [None, Some("curl".into())]
        );
        assert_eq!(
            producers(&curl("{ exec 3<&0; echo x | bash -c 'bash' </dev/null; }"), "bash"),
            [None, Some("echo".into())]
        );
        // Output substitutions keep the #76 attribution. Behind ssh the
        // last redirect determines which pipe the shell reads.
        for stage in [
            "{ tee >(bash); }",
            "{ cat >(bash); }",
            "ssh h 'tee >(bash)'",
        ] {
            assert_eq!(producers(&curl(stage), "bash"), [None], "{stage}");
        }
        assert_eq!(
            producers(&curl("ssh h 'exec 3<<<\"echo safe\"; echo x | bash <&3'"), "bash"),
            [None]
        );
        assert_eq!(
            producers(&curl("ssh h 'exec 3<<<\"echo safe\"; echo x | bash 4<&0 <&3 <&4'"), "bash"),
            [Some("echo".into())]
        );
    }

    #[test]
    fn pipeline_stage_expansions_inherit_the_stage_input_before_its_redirects() {
        for stage in [
            r#"echo "$(cat)" </dev/null"#,
            r#"value=$(cat) echo done </dev/null"#,
            r#"echo done >"$(cat)""#,
            r#"echo done <<<"$(cat)""#,
        ] {
            let src = format!("printf outer | {{ echo inner | {stage}; }}");
            let walk = run(&src, "/s");
            let reader = walk
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.piped_from.as_deref(), Some("echo"), "{stage}");
            assert_eq!(reader.stdin, Some(Stdin::Text("inner\n".into())), "{stage}");
        }

        let walk =
            run(r#"printf outer | { echo inner | echo done </dev/null <<<"$(cat)"; }"#, "/s");
        let reader = walk
            .invocations
            .iter()
            .find(|i| i.name() == Some("cat"))
            .unwrap();
        assert_eq!(reader.piped_from, None);
        assert_eq!(reader.stdin, Some(Stdin::Unknown));
    }

    #[test]
    fn payloads_read_command_descriptors_and_restore_them_on_return() {
        for command in ["sh -c 'cat <&3'", "eval 'cat <&3'"] {
            let src = format!("printf outer | {{ exec 3<&0; {command} 3</dev/null; cat <&3; }}");
            let walk = run(&src, "/s");
            let readers: Vec<_> = walk
                .invocations
                .iter()
                .filter(|i| i.name() == Some("cat"))
                .collect();
            assert_eq!(readers.len(), 2, "{command}");
            assert_eq!(readers[0].piped_from, None, "{command}");
            assert_eq!(readers[0].stdin, Some(Stdin::Unknown), "{command}");
            assert_eq!(readers[1].piped_from.as_deref(), Some("printf"), "{command}");
            assert_eq!(readers[1].stdin, Some(Stdin::Text("outer".into())), "{command}");
        }

        let walk = run(
            "f() { eval 'exec 4<&3; return 1' 3<&0; }; \
             printf outer | { exec 3<<<original; f || { cat <&3; cat <&4; }; }",
            "/s",
        );
        let inputs: Vec<_> = walk
            .invocations
            .iter()
            .filter(|i| i.name() == Some("cat"))
            .map(|i| i.stdin.as_ref().unwrap().texts()[0].as_str())
            .collect();
        assert_eq!(inputs, ["original", "outer"]);
    }

    #[test]
    fn function_body_uses_the_call_input_and_the_written_stage_fallback() {
        let walk = run(
            "f() { cat; cat </dev/null; }; printf outer | { exec 3<&0; echo inner | f <&3; }",
            "/s",
        );
        let actual: Vec<_> = walk
            .invocations
            .iter()
            .filter(|i| i.name() == Some("cat"))
            .map(|i| i.piped_from.as_deref())
            .collect();
        assert_eq!(actual, [Some("printf"), Some("echo")]);
    }

    #[test]
    fn reachable_producer_join_is_independent_of_branch_order() {
        for (yes, no) in [(0, 3), (3, 0)] {
            let src = format!(
                "printf outer | {{ exec 3<&0; echo inner | {{ \
                 if check; then exec 4<&{yes}; else exec 4<&{no}; fi; cat <&4; }}; }}"
            );
            let walk = run(&src, "/s");
            let reader = walk
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.pipe_producers().collect::<Vec<_>>(), ["echo", "printf"], "{src}");
            let mut inputs = reader.stdin.as_ref().unwrap().texts().to_vec();
            inputs.sort_unstable();
            assert_eq!(inputs, ["inner\n", "outer"], "{src}");
        }
    }

    #[test]
    fn only_input_process_substitution_inherits_the_incoming_pipe() {
        for stage in ["cat <(cat)", "cat < <(cat)"] {
            let src = format!("printf outer | {{ echo inner | {stage}; }}");
            let walk = run(&src, "/s");
            let reader = walk
                .invocations
                .iter()
                .find(|i| i.name() == Some("cat"))
                .unwrap();
            assert_eq!(reader.piped_from.as_deref(), Some("echo"), "{stage}");
            assert_eq!(reader.stdin, Some(Stdin::Text("inner\n".into())), "{stage}");
        }
        let walk = run("printf outer | { echo inner | echo >(cat); }", "/s");
        let reader = walk
            .invocations
            .iter()
            .find(|i| i.name() == Some("cat"))
            .unwrap();
        assert_eq!(reader.piped_from, None);
        assert_eq!(reader.stdin, Some(Stdin::Unknown));

        let walk = run("printf outer | { tee >(cat) <<< replacement; }", "/s");
        let reader = walk
            .invocations
            .iter()
            .find(|i| i.name() == Some("cat"))
            .unwrap();
        assert_eq!(reader.piped_from, None);
        assert_eq!(reader.stdin, Some(Stdin::Text("replacement".into())));
    }

    /// #169: redirecting the call's fd 0 preserves the producer on fd 3.
    /// Rebinding fd 3 for one call also restores it for the next call.
    #[test]
    fn a_function_body_that_reads_a_saved_pipe_keeps_its_producer() {
        let producers = |src: &str| -> Vec<Option<String>> {
            run(src, "/s")
                .invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .map(|i| i.piped_from.clone())
                .collect()
        };
        let curl = |stage: &str| ["cur", "l --version | ", stage].concat();
        let saved = "exec 3<&0; f() { bash <&3; };";
        let remote = |program: &str| curl(&format!("ssh h '{program}'"));
        // The call's own fd 0 is not the pipe; the body reads it on fd 3.
        for call in [
            "f </dev/null",
            "f <<< x",
            "f <&-",
            "exec </dev/null; f",
            "exec <<< x; f",
            // Saved again before the call, and read through the copy.
            "exec 4<&3; f </dev/null 3<&4",
            // fd 3 reads the pipe on one reachable path only.
            "if check; then exec 3</dev/null; fi; f </dev/null",
            // The pipe is written before the descriptor is closed.
            "f </dev/null; exec 3</dev/null",
            // The call is a background command: its fd 0 is /dev/null.
            "f </dev/null & wait",
        ] {
            assert_eq!(
                producers(&remote(&format!("{saved} {call}"))),
                [Some("curl".into())],
                "{call}"
            );
        }
        // A call rebinds fd 3 for its body only: the next call reads the pipe.
        assert_eq!(
            producers(&remote(&format!("{saved} f 3</dev/null; f </dev/null"))),
            [None, Some("curl".into())]
        );
        assert_eq!(
            producers(&remote(&format!("{saved} f </dev/null; f 3</dev/null"))),
            [Some("curl".into()), None]
        );
        assert_eq!(
            producers(&remote(&format!("{saved} if check; then f 3</dev/null; fi; f </dev/null"))),
            [None, Some("curl".into())]
        );
        // The same call as the first stage of a nested local pipeline.
        assert_eq!(
            producers(&curl(&format!("{{ {saved} f </dev/null | cat; }}"))),
            [Some("curl".into())]
        );
        // The producer is the stage before the pipeline, whatever its name.
        let wg = |stage: &str| ["wg", "et --version | ", stage].concat();
        let via_wget = wg(&format!("ssh h '{saved} f </dev/null'"));
        assert_eq!(producers(&via_wget), [Some("wget".into())]);
        // Not the pipe: the body reads the fd 0 the call replaced, the call
        // rebinds the saved descriptor, or nothing saved the pipe.
        for program in [
            format!("{saved} f 3</dev/null"),
            format!("{saved} f 0<&3 3</dev/null"),
            format!("{saved} {{ f </dev/null; }} 3</dev/null"),
            "exec 3<&0; f() { bash; }; f </dev/null".to_owned(),
            // The body saved its own fd 0, which the call replaced.
            "f() { exec 3<&0; }; f </dev/null; bash <&3".to_owned(),
            "bash </dev/null".to_owned(),
        ] {
            assert_eq!(producers(&remote(&program)), [None], "{program}");
        }
        // Unchanged: a call and a body that read the pipe on fd 0.
        for program in [
            format!("{saved} f"),
            "exec 3<&0; bash <&3".to_owned(),
            "exec 3<&0; { bash <&3; } </dev/null".to_owned(),
        ] {
            assert_eq!(producers(&remote(&program)), [Some("curl".into())], "{program}");
        }
        assert_eq!(
            producers(&curl(&format!("{{ {saved} f </dev/null; }}"))),
            [Some("curl".into())]
        );
        // A local stage is piped from the stage written before it, as before.
        assert_eq!(
            producers(&curl(&format!("{{ {saved} f 3</dev/null; }}"))),
            [Some("curl".into())]
        );
        // A program the remote shell runs by `eval` or in a command
        // substitution is walked with no producer of its own: a shell in it
        // that reads fd 0 finds the forwarded one there.
        for stage in [r#"ssh h "eval 'bash'""#, "ssh h 'echo $(bash)'"] {
            assert_eq!(producers(&curl(stage)), [Some("curl".into())], "{stage}");
        }
        assert_eq!(producers(&curl(r#"ssh h "eval 'bash </dev/null'""#)), [None]);
    }
}
