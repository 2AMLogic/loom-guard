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
//! - a function body is judged where it is called, with the caller's cwd.
//!
//! String payloads that the shell would run (`bash -c '…'`, `eval …`, a
//! heredoc fed to `sh`, `echo … | bash`, `ssh host '…'`, a script written by a
//! heredoc earlier in the same command and then run) are parsed again, to a
//! bounded depth.
//!
//! Nothing here guesses. A word built from something the walk cannot know
//! (an unset variable, a command substitution's output) stays unresolved, and
//! the construct is recorded so the verdict can say so.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::parse::{self, Fall, Join, Node, Part, Redirect, RedirectOp, Simple, Word};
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
}

impl Arg {
    pub fn lit(s: &str) -> Self {
        Arg {
            text: Some(s.to_owned()),
            raw: s.to_owned(),
            glob: false,
        }
    }

    pub fn unknown(raw: &str) -> Self {
        Arg {
            text: None,
            raw: raw.to_owned(),
            glob: false,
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

/// Stdin and function definitions that can reach the next command.
#[derive(Clone)]
struct FlowState {
    stdin: Option<Stdin>,
    functions: FunctionDefs,
}

impl FlowState {
    fn from_scope(sc: &Scope) -> Self {
        Self {
            stdin: sc.stdin(),
            functions: sc.functions.clone(),
        }
    }

    fn join(self, other: Self) -> Self {
        Self {
            stdin: Stdin::join([self.stdin, other.stdin]),
            functions: FunctionDefs::join([&self.functions, &other.functions]),
        }
    }
}

/// State on the reachable successful and failed exits of a short-circuit chain.
struct ChainExits {
    success: Option<FlowState>,
    failure: Option<FlowState>,
}

impl ChainExits {
    fn after(state: FlowState, success: Option<bool>) -> Self {
        Self {
            success: (success != Some(false)).then(|| state.clone()),
            failure: (success != Some(true)).then_some(state),
        }
    }

    fn record(&mut self, join: Join, next: Self) {
        let combine = |a: Option<FlowState>, b: Option<FlowState>| match (a, b) {
            (Some(a), Some(b)) => Some(a.join(b)),
            (a, b) => a.or(b),
        };
        match join {
            Join::And => {
                self.success = next.success;
                self.failure = combine(self.failure.take(), next.failure);
            }
            Join::Or => {
                self.success = combine(self.success.take(), next.success);
                self.failure = next.failure;
            }
        }
    }
}

/// What the walker knows about a command's exit status and a failed cd's
/// target, which is used to judge a guarded command from a speculative cwd.
#[derive(Default)]
struct CommandOutcome {
    status: Option<bool>,
    failed_cd: Option<String>,
}

impl CommandOutcome {
    fn join(self, other: Self) -> Self {
        Self {
            status: self.status.filter(|_| self.status == other.status),
            failed_cd: self
                .failed_cd
                .filter(|target| other.failed_cd.as_ref() == Some(target)),
        }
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
    /// The previous pipeline stage's command name, if this command runs in a
    /// later stage: as that stage itself, or inside a compound stage or a
    /// function called as one.
    pub piped_from: Option<String>,
    /// Other reachable producer names when the preceding stage may dispatch
    /// to either a function or a peeled command.
    pub piped_from_alternatives: Vec<String>,
    /// Whether argv carries input only known at run time (`xargs`, `find
    /// -exec`'s `{}`), beyond the unresolved words themselves.
    pub runtime_args: bool,
    /// Text `xargs` reads its arguments from, when known.
    pub xargs_input: Option<String>,
    /// Judged from the alternate cwd of a failed-cd chain (`Scope::maybe_cwd`):
    /// a directory the walk only suspects, so it may log but never enforce.
    pub speculative: bool,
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
            piped_from_alternatives: Vec::new(),
            runtime_args: false,
            xargs_input: None,
            speculative: false,
        }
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
}

/// Everything the walk found.
#[derive(Debug, Default)]
pub struct Walk {
    pub invocations: Vec<Invocation>,
    /// Construct classes the walk could not resolve, in order, deduplicated.
    pub unresolved: Vec<&'static str>,
}

impl Walk {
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
    }
}

/// Possible bodies for each function and the names whose definition can be skipped.
#[derive(Debug, Clone, Default)]
struct FunctionDefs {
    bodies: HashMap<String, Vec<Rc<Node>>>,
    optional: HashSet<String>,
}

impl FunctionDefs {
    /// A name is definite only when every incoming path defines it.
    fn join<'a>(paths: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut paths = paths.into_iter();
        let Some(first) = paths.next() else {
            return Self::default();
        };
        let mut joined = first.clone();
        for path in paths {
            for name in joined.bodies.keys() {
                if !path.bodies.contains_key(name) {
                    joined.optional.insert(name.clone());
                }
            }
            joined.optional.extend(path.optional.iter().cloned());
            for (name, bodies) in &path.bodies {
                if !joined.bodies.contains_key(name) {
                    joined.optional.insert(name.clone());
                }
                let combined = joined.bodies.entry(name.clone()).or_default();
                for body in bodies {
                    if !combined.iter().any(|other| Rc::ptr_eq(other, body)) {
                        combined.push(Rc::clone(body));
                    }
                }
            }
        }
        joined
    }
}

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
    readonly: HashSet<String>,
    dirstack: Vec<Option<String>>,
    functions: FunctionDefs,
    /// Files this command wrote with known content (`cat > x.sh <<EOF`).
    files: HashMap<String, String>,
    /// After a chain whose `cd` has a missing target: `(entry, target)`. The
    /// cwd is still `entry`, but if something the walk cannot see created
    /// `target` the chain moved there, so later commands are judged from both.
    /// Counts only while `cwd` still equals `entry`.
    maybe_cwd: Option<(String, String)>,
    /// Open descriptors with tracked input: a compound command's stdin
    /// and bindings a bare `exec` keeps for the rest of the shell.
    fds: HashMap<i32, Stdin>,
}

impl Scope {
    /// Where a `cd` operand is joined: the spelled cwd while it still holds.
    fn cd_base(&self) -> Option<&str> {
        match (&self.spelled, &self.cwd) {
            (Some((spelled, phys)), Some(c)) if phys == c => Some(spelled),
            _ => self.cwd.as_deref(),
        }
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
        match value {
            Some(v) => self.vars.insert(name.to_owned(), v),
            None => self.vars.remove(name),
        };
    }

    /// Install a command's temporary stdin, then restore the enclosing fd 0.
    /// Changes to the rest of the shell scope still take effect.
    fn with_stdin<T>(&mut self, stdin: Option<Stdin>, run: impl FnOnce(&mut Self) -> T) -> T {
        let saved = self.fds.remove(&0);
        self.set_stdin(stdin);
        let result = run(self);
        self.set_stdin(saved);
        result
    }

    fn stdin(&self) -> Option<Stdin> {
        self.fds.get(&0).cloned()
    }

    fn set_stdin(&mut self, stdin: Option<Stdin>) {
        if let Some(input) = stdin {
            self.fds.insert(0, input);
        } else {
            self.fds.remove(&0);
        }
    }

    /// Merge outcomes that can leave the entry scope unchanged.
    fn merge(&mut self, outcomes: Vec<Scope>, stdin: Option<Stdin>) {
        self.functions = FunctionDefs::join(
            std::iter::once(&self.functions).chain(outcomes.iter().map(|o| &o.functions)),
        );
        self.merge_effects(outcomes, stdin);
    }

    /// Keep the conservative treatment of other state. Stdin and function
    /// definitions are joined by the caller using the reachable exits.
    fn merge_effects(&mut self, outcomes: Vec<Scope>, stdin: Option<Stdin>) {
        for o in outcomes {
            if o.cwd != self.cwd || o.maybe_cwd != self.maybe_cwd {
                // A cwd that is one of two candidates in some outcome and
                // definite in another is unknown.
                self.cwd = None;
            }
            if o.maybe_cwd != self.maybe_cwd || self.cwd.is_none() {
                self.maybe_cwd = None;
            }
            self.vars.retain(|k, v| o.vars.get(k) == Some(v));
            self.fds.retain(|k, v| *k == 0 || o.fds.get(k) == Some(v));
            if o.dirstack != self.dirstack {
                self.dirstack.clear();
            }
            for (k, f) in o.files {
                self.files.entry(k).or_insert(f);
            }
            self.readonly.extend(o.readonly);
        }
        self.set_stdin(stdin);
    }
}

/// Whether a loop body names `break` or `continue`, so that the loop can end
/// or restart with fd 0 as it was before the body's last redirect.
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

/// Only recognize status when the syntax names one of these builtins without
/// expansions or redirects, and a function does not shadow it.
fn known_status(node: &Node, sc: &Scope) -> Option<bool> {
    match node {
        Node::Seq(nodes) if nodes.len() == 1 => known_status(&nodes[0], sc),
        Node::Negated(node) => known_status(node, sc).map(|success| !success),
        Node::Function(..) => Some(true),
        Node::Simple(s)
            if s.assigns.is_empty() && s.redirects.is_empty() && s.procsubs.is_empty() =>
        {
            match s.words.as_slice() {
                [word] if !sc.functions.bodies.contains_key(&word.raw) => match word.raw.as_str() {
                    ":" | "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// Walk a parsed program from `cwd` (absolute) with `home`. `exists` tells
/// whether a path exists (a `cd` to a missing directory fails), and
/// `enterable` whether it is a directory the process can enter (a `cd` to
/// any other path that exists fails too). `physical` resolves the symlinks
/// in a directory a `cd` enters, for resolving relative paths as the kernel
/// does. The `cd` builtin itself is logical: `cd ..` pops the spelled path.
pub fn walk(
    root: &Node,
    cwd: Option<&str>,
    home: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
    enterable: &dyn Fn(&str) -> bool,
    physical: &dyn Fn(&str) -> String,
) -> Walk {
    let mut scope = Scope {
        cwd: cwd.map(repo::normalize),
        ..Scope::default()
    };
    if let Some(h) = home {
        scope.vars.insert("HOME".to_owned(), h.to_owned());
    }
    let mut w = Walker {
        out: Walk::default(),
        depth: 0,
        exists,
        enterable,
        physical,
        created: HashSet::new(),
        cd_chained: false,
        outcome: CommandOutcome::default(),
        missing_cd: false,
        last_missing: None,
    };
    w.node(root, &mut scope, &[]);
    w.out
}

struct Walker<'a> {
    out: Walk,
    depth: usize,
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
    /// Set by a failed `cd`, or by `eval` and `source` for their payload.
    /// Consumed as soon as the invocation finishes.
    outcome: CommandOutcome,
    /// A `cd` in the chain being walked has a target that does not exist.
    missing_cd: bool,
    /// The target of the most recent such `cd`.
    last_missing: Option<String>,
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
/// output process substitution) and its possible producer names.
type Feed = Option<(Stdin, Vec<String>)>;

impl Walker<'_> {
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
        Some(s)
    }

    /// A compound pipeline stage keeps its stdin in the scope's fd 0.
    /// `from` names its preceding stage for the invocations inside it.
    /// Returns the reachable exit status and any failed-cd target.
    fn node(&mut self, n: &Node, sc: &mut Scope, from: &[String]) -> CommandOutcome {
        match n {
            Node::Simple(s) => {
                let status = known_status(n, sc);
                let mut outcome = self.simple(s, sc, None, from).1;
                outcome.status = outcome.status.or(status);
                outcome
            }
            Node::Seq(v) => {
                let mut last = CommandOutcome::default();
                let mut known = true;
                for c in v {
                    last = self.node(c, sc, from);
                    known &= last.status.is_some();
                }
                // A command of unknown status could leave a function early
                // (for instance via return). Keep the enclosing status open.
                if !known {
                    last.status = None;
                }
                last
            }
            Node::AndOr(first, rest) => {
                // A missing target: the rest of an `&&` chain is judged as if
                // the cd worked; the rest is judged from where it started.
                let outer_missing = std::mem::take(&mut self.missing_cd);
                self.cd_chained = matches!(first.as_ref(), Node::Simple(_));
                let mut last = self.node(first, sc, from);
                self.cd_chained = false;
                let mut exits = ChainExits::after(FlowState::from_scope(sc), last.status);
                let mut known = last.status.is_some();
                let mut path = sc.clone();
                let mut as_if = Self::as_if(&path, last.failed_cd.clone());
                for (i, (join, c)) in rest.iter().enumerate() {
                    self.cd_chained = i + 1 < rest.len() && matches!(c, Node::Simple(_));
                    let reachable = match join {
                        Join::And => &exits.success,
                        Join::Or => &exits.failure,
                    };
                    if let Some(mut speculative) = as_if.take().filter(|_| *join == Join::And) {
                        // Still judge a command gated by a failed cd from the
                        // target. If the target is missing it may be created,
                        // in which case these definitions can reach later calls.
                        if let Some(before) = reachable {
                            speculative.functions = before.functions.clone();
                        }
                        let status = known_status(c, &speculative);
                        self.node(c, &mut speculative, from);
                        if let Some(before) = reachable
                            .as_ref()
                            .filter(|_| matches!(c, Node::Function(..)))
                        {
                            let state = FlowState {
                                stdin: before.stdin.clone(),
                                functions: speculative.functions.clone(),
                            };
                            exits.record(*join, ChainExits::after(state, status));
                        }
                        self.cd_chained = false;
                        as_if = Some(speculative);
                        continue;
                    }
                    if let Some(before) = reachable {
                        path.set_stdin(before.stdin.clone());
                        path.functions = before.functions.clone();
                    }
                    let outcome = self.node(c, &mut path, from);
                    if reachable.is_some() {
                        exits.record(
                            *join,
                            ChainExits::after(FlowState::from_scope(&path), outcome.status),
                        );
                        known &= outcome.status.is_some();
                        last = outcome;
                    }
                    self.cd_chained = false;
                    as_if = Self::as_if(&path, last.failed_cd.clone());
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
                            path.cwd = None;
                            path.maybe_cwd = None;
                        }
                    }
                }
                // Keep the existing cwd analysis separately from the reachable
                // exits used for stdin and function definitions.
                sc.maybe_cwd = path.maybe_cwd.clone();
                last.status = match (known, exits.success.is_some(), exits.failure.is_some()) {
                    (true, true, false) => Some(true),
                    (true, false, true) => Some(false),
                    _ => None,
                };
                if last.status == Some(true) {
                    last.failed_cd = None;
                }
                let flow = exits
                    .success
                    .into_iter()
                    .chain(exits.failure)
                    .reduce(FlowState::join)
                    .expect("a chain has at least one reachable exit");
                sc.functions = flow.functions;
                sc.merge_effects(vec![path], flow.stdin);
                last
            }
            Node::Cond { arms, may_skip } => {
                let mut outcomes = Vec::new();
                let mut inputs = Vec::new();
                let mut definitions = Vec::new();
                if *may_skip {
                    inputs.push(sc.stdin());
                    definitions.push(sc.functions.clone());
                }
                let entry = sc.stdin();
                // A falling arm's outgoing fd 0 reaches the next arm, which a
                // matching pattern can also enter directly.
                let mut carried: Option<FlowState> = None;
                let mut retesting = None;
                for (i, (a, reachable, fall)) in arms.iter().enumerate() {
                    let mut inner = sc.clone();
                    let inherited = carried.take();
                    if let Some(prev) = &inherited {
                        inner.set_stdin(Stdin::join([entry.clone(), prev.stdin.clone()]));
                    }
                    let can_run = *reachable || inherited.is_some();
                    if can_run {
                        inner.functions = FunctionDefs::join(
                            reachable
                                .then_some(&sc.functions)
                                .into_iter()
                                .chain(inherited.iter().map(|prev| &prev.functions))
                                .chain(retesting.iter().filter(|_| *reachable)),
                        );
                    }
                    self.node(a, &mut inner, from);
                    let falls = *fall != Fall::No && i + 1 < arms.len();
                    if can_run && falls {
                        carried = Some(FlowState::from_scope(&inner));
                        if *fall == Fall::Test {
                            retesting = Some(FunctionDefs::join(
                                retesting.iter().chain(std::iter::once(&inner.functions)),
                            ));
                        }
                    }
                    // An unconditional fall-through reaches the exit only
                    // through a later arm.
                    if can_run && !(falls && *fall == Fall::Always) {
                        inputs.push(inner.stdin());
                        definitions.push(inner.functions.clone());
                    }
                    outcomes.push(inner);
                }
                sc.functions = FunctionDefs::join(&definitions);
                sc.merge_effects(outcomes, Stdin::join(inputs));
                CommandOutcome::default()
            }
            Node::If {
                condition,
                then,
                otherwise,
            } => {
                let status = known_status(condition, sc);
                self.node(condition, sc, from);
                let mut yes = sc.clone();
                self.node(then, &mut yes, from);
                let mut no = sc.clone();
                if let Some(otherwise) = otherwise {
                    self.node(otherwise, &mut no, from);
                }
                let stdin = match status {
                    Some(true) => yes.stdin(),
                    Some(false) => no.stdin(),
                    None => Stdin::join([yes.stdin(), no.stdin()]),
                };
                sc.functions = match status {
                    Some(true) => yes.functions.clone(),
                    Some(false) => no.functions.clone(),
                    None if otherwise.is_none() => {
                        FunctionDefs::join([&no.functions, &yes.functions])
                    }
                    None => FunctionDefs::join([&yes.functions, &no.functions]),
                };
                sc.merge_effects(vec![yes, no], stdin);
                CommandOutcome::default()
            }
            Node::Loop {
                condition,
                body,
                until,
            } => {
                let runs = known_status(condition, sc).map(|success| success != *until);
                self.node(condition, sc, from);
                let mut inner = sc.clone();
                self.node(body, &mut inner, from);
                let early = leaves_loop_early(body);
                let stdin = match runs {
                    Some(true) if !early => inner.stdin(),
                    Some(false) => sc.stdin(),
                    _ => Stdin::join([sc.stdin(), inner.stdin()]),
                };
                sc.merge(vec![inner], stdin);
                CommandOutcome::default()
            }
            Node::Negated(body) => CommandOutcome {
                status: self.node(body, sc, from).status.map(|success| !success),
                failed_cd: None,
            },
            Node::Async(c) => {
                let mut inner = sc.clone();
                self.node(c, &mut inner, from);
                CommandOutcome::default()
            }
            // A subshell's status is its last command's; its cwd is not kept.
            Node::Child(c) => {
                let mut inner = sc.clone();
                self.node(c, &mut inner, from)
            }
            Node::For { var, words, body } => {
                self.for_loop(var, words.as_deref(), body, sc, from);
                CommandOutcome::default()
            }
            Node::Pipeline(stages) => {
                let mut feed: Feed = None;
                for (i, st) in stages.iter().enumerate() {
                    let mut inner = sc.clone();
                    let (stdin, from) = match feed.take() {
                        Some((s, f)) => (Some(s), f),
                        None if i > 0 => (Some(Stdin::Unknown), Vec::new()),
                        None => (None, Vec::new()),
                    };
                    feed = match st {
                        Node::Simple(s) => self.simple(s, &mut inner, stdin, &from).0,
                        other => {
                            // Install the pipe at entry so a bare `exec` can
                            // replace fd 0 for the commands that follow it.
                            if let Some(stdin) = stdin {
                                inner.fds.insert(0, stdin);
                            }
                            self.node(other, &mut inner, &from);
                            None
                        }
                    };
                }
                CommandOutcome::default()
            }
            Node::Redirected(body, redirs) => {
                let r = self.redirects(redirs, sc, None);
                let start = self.out.invocations.len();
                // Only a redirection that binds fd 0 replaces the enclosing
                // input (a pipe, or an `exec`'d descriptor) for the body.
                let mut last = if let Some(input) = r.fds.get(&0).cloned() {
                    sc.with_stdin(Some(input), |sc| self.node(body, sc, from))
                } else {
                    self.node(body, sc, from)
                };
                for p in r.out_procsubs {
                    let mut inner = sc.clone();
                    inner.fds.insert(0, Stdin::Unknown);
                    self.node(&p, &mut inner, &[]);
                }
                // A group's redirect applies to every command in it; give it
                // to the first so a rule sees it once.
                if let Some(first) = self.out.invocations.get_mut(start) {
                    first.writes.extend(r.writes);
                } else if !r.writes.is_empty() {
                    let mut inv = Invocation::new(vec![Arg::lit(":")], sc.cwd.clone());
                    inv.writes = r.writes;
                    self.out.invocations.push(inv);
                }
                if r.fails {
                    last.status = None;
                }
                last
            }
            Node::Function(name, body) => {
                sc.functions
                    .bodies
                    .insert(name.clone(), vec![Rc::new((**body).clone())]);
                sc.functions.optional.remove(name);
                CommandOutcome {
                    status: Some(true),
                    ..CommandOutcome::default()
                }
            }
            Node::Opaque {
                construct: _,
                words,
            } => {
                for w in words {
                    self.word_subs(w, sc);
                }
                CommandOutcome::default()
            }
        }
    }

    fn for_loop(
        &mut self,
        var: &str,
        words: Option<&[Word]>,
        body: &Node,
        sc: &mut Scope,
        from: &[String],
    ) {
        let mut values: Option<Vec<String>> = Some(Vec::new());
        match words {
            None => values = None, // `for x; do`: the positional parameters
            Some(ws) => {
                for w in ws {
                    self.word_subs(w, sc);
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
        match values {
            Some(vals) if !vals.is_empty() && vals.len() <= MAX_FOR_VALUES => {
                let mut outcomes = Vec::new();
                let early = leaves_loop_early(body);
                let mut stdin = sc.stdin();
                // A `break` or `continue` can leave with fd 0 as it was
                // before any iteration's redirect: keep each possible one.
                let mut exits = vec![stdin.clone()];
                for v in &vals {
                    let mut inner = sc.clone();
                    inner.set_stdin(stdin);
                    inner.set(var, Some(v.clone()));
                    self.node(body, &mut inner, from);
                    stdin = inner.stdin();
                    exits.push(stdin.clone());
                    outcomes.push(inner);
                }
                if early {
                    stdin = Stdin::join(exits);
                }
                sc.merge(outcomes, stdin);
                sc.set(var, vals.last().cloned());
            }
            Some(vals) if vals.is_empty() => {}
            _ => {
                sc.set(var, None);
                let mut inner = sc.clone();
                self.node(body, &mut inner, from);
                let stdin = if values.is_some() && !leaves_loop_early(body) {
                    inner.stdin()
                } else {
                    Stdin::join([sc.stdin(), inner.stdin()])
                };
                sc.merge(vec![inner], stdin);
                sc.set(var, None);
            }
        }
    }

    /// Parse and walk a payload the shell would run. `same_shell`: `eval`,
    /// `source` (cwd changes stick) vs. a child shell. Returns what
    /// [`Walker::node`] does for a payload run in this shell, `None` for a
    /// child shell's.
    fn payload(
        &mut self,
        src: &str,
        sc: &mut Scope,
        same_shell: bool,
        class: &'static str,
    ) -> CommandOutcome {
        if self.depth >= MAX_DEPTH {
            self.out.note("nesting-depth");
            return CommandOutcome::default();
        }
        match crate::normalize_heredoc_delimiters_all(src) {
            crate::NormalizedHeredocs::Single(norm) => match parse::parse_program_raw(&norm) {
                Ok(n) => {
                    self.depth += 1;
                    let last = if same_shell {
                        self.node(&n, sc, &[])
                    } else {
                        let mut inner = sc.clone();
                        self.node(&n, &mut inner, &[]);
                        CommandOutcome::default()
                    };
                    self.depth -= 1;
                    last
                }
                Err(_) => {
                    self.out.note(class);
                    CommandOutcome::default()
                }
            },
            crate::NormalizedHeredocs::Ambiguous(candidates) => {
                self.out.note("heredoc-locale-delim");
                self.depth += 1;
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
                        self.node(&n, &mut inner, &[]);
                        if same_shell {
                            outcomes.push(inner);
                        }
                    }
                }
                self.depth -= 1;
                if !any_parsed {
                    self.out.note(class);
                } else if same_shell {
                    let stdin = Stdin::join(outcomes.iter().map(Scope::stdin));
                    let mut it = outcomes.into_iter();
                    if let Some(first) = it.next() {
                        *sc = first;
                        sc.merge(it.collect(), stdin);
                    }
                }
                CommandOutcome::default()
            }
        }
    }

    /// Walk the command substitutions inside a word.
    fn word_subs(&mut self, w: &Word, sc: &mut Scope) {
        match &w.parts {
            Some(parts) => self.parts_subs(parts, sc),
            None => self.out.note("nested-parse-error"),
        }
    }

    fn parts_subs(&mut self, parts: &[Part], sc: &mut Scope) {
        for p in parts {
            if let Part::CmdSub(src) = p {
                self.payload(src, sc, false, "nested-parse-error");
            }
            if let Part::VarOr {
                default: Some(d), ..
            } = p
            {
                if d.contains("$(") || d.contains('`') {
                    if let Some(parts) = parse::parse_word(d) {
                        self.parts_subs(&parts, sc);
                    }
                }
            }
        }
    }

    /// Expand one word to argument(s). Only a bare unquoted `$VAR` whose
    /// value is known is field-split; anything else that would split is
    /// unresolved.
    fn expand(&mut self, w: &Word, sc: &Scope) -> Vec<Arg> {
        if let Some([Part::Var(n, false)]) = w.parts.as_deref() {
            if let Some(v) = sc.vars.get(n) {
                return v.split_whitespace().map(Arg::lit).collect();
            }
        }
        if let Some(words) = brace_alternatives(w) {
            return words.iter().flat_map(|w| self.expand(w, sc)).collect();
        }
        vec![self.resolve(w, sc)]
    }

    fn resolve(&mut self, w: &Word, sc: &Scope) -> Arg {
        let Some(parts) = &w.parts else {
            return Arg::unknown(&w.raw);
        };
        let mut text = String::new();
        let mut glob = false;
        for (i, p) in parts.iter().enumerate() {
            let piece: Option<&str> = match p {
                Part::Lit { text: t, quoted } => {
                    if !quoted && t.contains(['*', '?', '[']) {
                        glob = true;
                    }
                    if !quoted && is_brace_expansion(t) {
                        self.out.note("brace-expansion");
                        return Arg::unknown(&w.raw);
                    }
                    Some(t)
                }
                Part::Tilde(None) if i == 0 => sc.vars.get("HOME").map(String::as_str),
                Part::Var(n, _) if n == "PWD" => sc.cwd.as_deref(),
                Part::Var(n, quoted) => {
                    let v = sc.vars.get(n).map(String::as_str);
                    if !quoted && v.is_some_and(|v| v.contains(char::is_whitespace)) {
                        self.out.note("word-splitting");
                        None
                    } else {
                        v
                    }
                }
                Part::VarOr { name, .. } => sc.vars.get(name).map(String::as_str),
                _ => None,
            };
            match piece {
                Some(t) => text.push_str(t),
                None => return Arg::unknown(&w.raw),
            }
        }
        Arg {
            text: Some(text),
            raw: w.raw.clone(),
            glob,
        }
    }

    fn abs(&self, a: &Arg, sc: &Scope) -> Option<String> {
        match a.as_str() {
            Some(t) if t.starts_with('/') => Some(repo::normalize(t)),
            Some(t) => sc.cwd.as_deref().map(|c| repo::join(c, t)),
            None => None,
        }
    }

    /// Resolve redirects. `stdin` is what the command reads before them: a
    /// pipe, or an enclosing group's document.
    fn redirects(&mut self, rs: &[Redirect], sc: &mut Scope, stdin: Option<&Stdin>) -> Redirs {
        let mut r = Redirs::default();
        // Track bindings whose descriptor number Bash allocates at runtime.
        let mut named_inputs: HashMap<&str, Stdin> = HashMap::new();
        for red in rs {
            let (var, red) = match red {
                Redirect::NamedFd { var, inner } => {
                    if let Some(sub) = &var.subscript {
                        self.word_subs(sub, sc);
                    }
                    (Some(var), inner.as_ref())
                }
                red => (None, red),
            };
            let mut dup = None;
            let (to, mut input) = match red {
                Redirect::File { fd, op, target } => {
                    self.word_subs(target, sc);
                    let target = self.resolve(target, sc);
                    let to = fd.unwrap_or(match op {
                        RedirectOp::Read | RedirectOp::ReadWrite => 0,
                        _ => 1,
                    });
                    if matches!(op, RedirectOp::Read) {
                        if var.is_none() && to == 0 {
                            if let Some(path) = self.abs(&target, sc) {
                                r.fails |= !(self.exists)(&path) && !sc.files.contains_key(&path);
                            }
                        }
                    } else {
                        self.record_redirect_write(&mut r, &target, sc);
                        if matches!(op, RedirectOp::WriteBoth | RedirectOp::AppendBoth) {
                            r.fds.insert(2, Stdin::Unknown);
                        }
                    }
                    (to, Stdin::Unknown)
                }
                Redirect::DupWord {
                    fd,
                    output,
                    target,
                    move_source,
                } => {
                    self.word_subs(target, sc);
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
                        let target = self.resolve(target, sc);
                        dup = target
                            .as_str()
                            .and_then(|text| parse::dup_from(text, *move_source))
                            .map(|from| (from, *move_source));
                        if dup.is_none() && *output && !move_source {
                            self.record_redirect_write(&mut r, &target, sc);
                            if matches!(fd, None | Some(1)) && var.is_none() {
                                // `>&file` and `1>&file` both redirect stdout and stderr.
                                r.fds.insert(2, Stdin::Unknown);
                            }
                        }
                        (to, Stdin::Unknown)
                    }
                }
                Redirect::FdDup {
                    to,
                    from,
                    close_from,
                } => {
                    dup = Some((*from, *close_from));
                    (*to, Stdin::Unknown)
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
                                self.parts_subs(parts, sc);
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
                    (fd.unwrap_or(0), text)
                }
                Redirect::HereString { fd, word } => {
                    self.word_subs(word, sc);
                    if var.is_some_and(|v| {
                        writes_scalar(v) == Some(false) || sc.readonly.contains(&v.name)
                    }) {
                        continue;
                    }
                    let text = self
                        .resolve(word, sc)
                        .text
                        .map_or(Stdin::Unknown, Stdin::Text);
                    (fd.unwrap_or(0), text)
                }
                Redirect::ProcSub { fd, node, output } => {
                    if *output {
                        r.out_procsubs.push((**node).clone());
                    } else {
                        let mut inner = sc.clone();
                        self.node(node, &mut inner, &[]);
                    }
                    (*fd, Stdin::Unknown)
                }
                Redirect::NamedFd { .. } => continue, // unwrapped above
            };

            let mut moved_from = None;
            if let Some((from, close_from)) = dup {
                if let Some(from) = from {
                    if var.is_none() && to == 0 && from == 0 {
                        // `0<&0`, `0<&0-`, or a copy whose source expands to
                        // 0: Bash makes no change to fd 0 (the move closes
                        // nothing). The command still reads it, but nothing
                        // arranges to restore it afterwards, so it is not a
                        // binding of its own. Keep any binding an earlier
                        // redirect in the list set.
                        if !r.fds.contains_key(&0) {
                            r.inherited = Some(r.held(0, sc, stdin));
                        }
                        continue;
                    }
                    input = r.held(from, sc, stdin);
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
                            r.fds.insert(fd, Stdin::Unknown);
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
                r.fds.insert(from, Stdin::Unknown);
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

    /// Walk one simple command. Returns what it feeds a following pipeline
    /// stage (its literal output if it is an `echo`/`printf`/`cat <<EOF`,
    /// else unknown) with its command name, and the target of a `cd` that
    /// cannot be entered when the command's status is its failure.
    fn simple(
        &mut self,
        s: &Simple,
        sc: &mut Scope,
        piped: Option<Stdin>,
        from: &[String],
    ) -> (Feed, CommandOutcome) {
        // After a failed-cd chain the cwd may be either of two directories:
        // judge the command from the other one too, on a scope that is
        // dropped afterwards.
        let alt = match (&sc.maybe_cwd, &sc.cwd) {
            (Some((entry, target)), Some(c)) if entry == c => Some(target.clone()),
            _ => None,
        };
        if let Some(target) = alt {
            let mut other = sc.clone();
            other.maybe_cwd = None;
            other.cwd = Some(target);
            other.spelled = None;
            let start = self.out.invocations.len();
            let (_, alternate) = self.simple_at(s, &mut other, piped.clone(), from);
            for inv in &mut self.out.invocations[start..] {
                inv.speculative = true;
            }
            let (feed, outcome) = self.simple_at(s, sc, piped, from);
            return (feed, outcome.join(alternate));
        }
        self.simple_at(s, sc, piped, from)
    }

    fn simple_at(
        &mut self,
        s: &Simple,
        sc: &mut Scope,
        piped: Option<Stdin>,
        from: &[String],
    ) -> (Feed, CommandOutcome) {
        // Substitutions run first, in the current cwd.
        for a in &s.assigns {
            if let Some(v) = &a.value {
                self.word_subs(v, sc);
            }
        }
        for w in &s.words {
            self.word_subs(w, sc);
        }
        for p in &s.procsubs {
            let mut inner = sc.clone();
            self.node(p, &mut inner, &[]);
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
        let mut r = self.redirects(&s.redirects, redirect_scope, piped.as_ref());
        if argv.is_empty() {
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
            return (None, CommandOutcome::default());
        }

        let local_stdin = r.fds.contains_key(&0) || piped.is_some();
        // Inherit the enclosing input or persistent stdin when fd 0 was left alone.
        let stdin = r
            .fds
            .get(&0)
            .cloned()
            .or(r.inherited.take())
            .or(piped)
            .or_else(|| sc.fds.get(&0).cloned());

        let mut inv = Invocation::new(argv, sc.cwd.clone());
        inv.assigns = assigns;
        inv.writes = std::mem::take(&mut r.writes);
        inv.stdin = stdin;
        inv.piped_from = from.first().cloned();
        inv.piped_from_alternatives = from.iter().skip(1).cloned().collect();
        let mut extra = Vec::new();
        // A function of that name runs before any launcher or builtin does,
        // with its arguments as they are. If its definition may not have run,
        // the peeled command is the other way the call can go.
        let direct = inv
            .argv
            .first()
            .and_then(Arg::as_str)
            .filter(|n| sc.functions.bodies.contains_key(*n))
            .map(str::to_owned);
        let mut alternative: Option<(Invocation, Scope)> = None;
        if let Some(n) = &direct {
            if sc.functions.optional.contains(n) {
                let mut alt = inv.clone();
                self.peel(&mut alt, &mut extra);
                self.out.invocations.push(alt.clone());
                alternative = Some((alt, sc.clone()));
            }
        } else {
            self.peel(&mut inv, &mut extra);
        }
        if inv.argv.first().is_some_and(|a| a.text.is_none()) {
            // `$CMD args`: anything could run, including a `cd`.
            self.out.note("computed-command");
        }
        let name = inv.name().map(str::to_owned);
        let func = inv
            .argv
            .first()
            .and_then(Arg::as_str)
            .filter(|_| inv.via.is_empty())
            .and_then(|n| sc.functions.bodies.get(n).cloned());
        let (mut feed, mut outcome) = self.invoke(&inv, sc, &r, local_stdin, func.as_deref(), from);
        let mut alternative_producer = None;
        // Apply both dispatch outcomes from the same starting scope, then
        // join their results before walking the next command: what the call
        // hands a pipeline, and whether it failed, hold only if both do.
        if let Some((alt, mut alt_sc)) = alternative {
            let (alt_feed, alt_outcome) =
                self.invoke(&alt, &mut alt_sc, &r, local_stdin, None, from);
            alternative_producer = alt
                .name()
                .filter(|n| Some(*n) != name.as_deref())
                .map(str::to_owned);
            feed = Stdin::join([feed, alt_feed]);
            outcome = outcome.join(alt_outcome);
            let fds = sc
                .fds
                .keys()
                .chain(alt_sc.fds.keys())
                .filter_map(|fd| {
                    Stdin::join([sc.fds.get(fd).cloned(), alt_sc.fds.get(fd).cloned()])
                        .map(|input| (*fd, input))
                })
                .collect();
            sc.merge(vec![alt_sc], None);
            sc.fds = fds;
        }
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
        for p in r.out_procsubs {
            let mut inner = sc.clone();
            inner.fds.insert(0, piped_out.clone());
            self.node(&p, &mut inner, &[]);
        }
        // The peeled name is first, as in the ordinary builtin path. Both
        // names travel with the joined stdin to the next pipeline stage.
        let producers: Vec<String> = alternative_producer.into_iter().chain(name).collect();
        let feed = (!producers.is_empty()).then(|| (feed.unwrap_or(Stdin::Unknown), producers));
        (feed, outcome)
    }

    fn invoke(
        &mut self,
        inv: &Invocation,
        sc: &mut Scope,
        redirects: &Redirs,
        local_stdin: bool,
        function: Option<&[Rc<Node>]>,
        from: &[String],
    ) -> (Option<Stdin>, CommandOutcome) {
        let mut run = |sc: &mut Scope| {
            if redirects.fails && matches!(inv.name(), Some("cd" | "pushd" | "popd")) {
                // An unavailable redirect stops the command. Its cwd effect
                // is uncertain if the redirect becomes available.
                self.out.note("cd-target");
                sc.cwd = None;
                (None, CommandOutcome::default())
            } else if let Some(bodies) = function {
                (None, self.call(bodies, sc, from))
            } else {
                let feed = self.semantics(inv, sc);
                (feed, std::mem::take(&mut self.outcome))
            }
        };
        // A command with stdin of its own, a pipe or a redirect on it, runs
        // what it walks (a function body, a child shell's program, `eval`, a
        // script it wrote) on that input, whether or not the caller tracks
        // fd 0: the caller's own is back when the command returns. Any other
        // command shadows tracked stdin only when it replaces it. A peeled
        // xargs has already taken stdin for its arguments.
        let temporary_stdin =
            local_stdin || (sc.fds.contains_key(&0) && inv.via.contains(&"xargs"));
        let (feed, mut outcome) = if temporary_stdin {
            sc.with_stdin(inv.stdin.clone(), run)
        } else {
            run(sc)
        };
        // A bare exec builtin keeps redirects in this shell, including when
        // dispatched through `command`. `builtin` restores them afterwards.
        if function.is_none()
            && inv.argv.first().and_then(Arg::as_str) == Some("exec")
            && inv.via.iter().all(|v| *v == "command")
        {
            sc.fds
                .extend(redirects.fds.iter().map(|(fd, input)| (*fd, input.clone())));
        }
        if redirects.fails {
            outcome.status = None;
        }
        (feed, outcome)
    }

    /// Run a shell function's body in the caller's shell, where it reads
    /// what a pipeline hands the call: `from` names the stage before it.
    /// Returns what [`Walker::node`] does for the body.
    fn call(&mut self, bodies: &[Rc<Node>], sc: &mut Scope, from: &[String]) -> CommandOutcome {
        if self.depth >= MAX_DEPTH {
            self.out.note("function-recursion");
            return CommandOutcome::default();
        }
        self.depth += 1;
        let last = if let [body] = bodies {
            self.node(body, sc, from)
        } else {
            let mut outcomes = Vec::new();
            for b in bodies {
                let mut inner = sc.clone();
                self.node(b, &mut inner, from);
                outcomes.push(inner);
            }
            let stdin =
                Stdin::join(std::iter::once(sc.stdin()).chain(outcomes.iter().map(Scope::stdin)));
            sc.merge(outcomes, stdin);
            CommandOutcome::default()
        };
        self.depth -= 1;
        last
    }

    /// Apply what the shell itself does with this command: `cd`, variable
    /// builtins, `eval`, shells fed code, interpreters fed code. Returns
    /// the literal text the command prints, for a following pipe stage.
    fn semantics(&mut self, inv: &Invocation, sc: &mut Scope) -> Option<Stdin> {
        let name = inv.name()?.to_owned();
        let args = inv.args();
        let in_shell = inv.in_shell();
        match name.as_str() {
            "cd" | "pushd" | "popd" if in_shell => self.cd(&name, args, &inv.assigns, sc),
            "export" | "declare" | "typeset" | "local" | "readonly" if in_shell => {
                let nameref = args.iter().any(|a| {
                    a.as_str()
                        .is_some_and(|t| t.starts_with('-') && t.contains('n'))
                });
                for a in args.iter().filter(|a| !a.is_option()) {
                    let raw = a.as_str().unwrap_or(&a.raw);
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
                for a in args.iter().filter(|a| !a.is_option()) {
                    match a.as_str() {
                        Some(t) => sc.set(t.split('[').next().unwrap_or(t), None),
                        None => self.out.note("unset-computed"),
                    }
                }
            }
            "read" | "mapfile" | "readarray" | "getopts" | "printf" if in_shell => {
                return self.assigning_builtin(&name, inv, sc);
            }
            "source" | "." if in_shell => {
                let script = args.first().and_then(|a| inv.path(a));
                match script.and_then(|p| sc.files.get(&p).cloned()) {
                    // The payload runs in this shell: its last command decides the status.
                    Some(src) => self.outcome = self.payload(&src, sc, true, "shell-payload"),
                    None => {
                        // An unread file can set any variable.
                        self.out.note("source");
                        let home = sc.vars.get("HOME").cloned();
                        sc.vars.clear();
                        if let Some(h) = home {
                            sc.vars.insert("HOME".to_owned(), h);
                        }
                    }
                }
            }
            "eval" => {
                if args.iter().all(|a| a.text.is_some()) {
                    let src: Vec<&str> = args.iter().filter_map(Arg::as_str).collect();
                    self.outcome = self.payload(&src.join(" "), sc, true, "eval-payload");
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
                return Some(words.map_or(Stdin::Unknown, |w| Stdin::Text(w.join(" ") + "\n")));
            }
            "cat" if args.is_empty() || args.iter().all(|a| a.is("-")) => {
                return inv.stdin.clone();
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
            "ssh" => self.ssh(inv, sc),
            "su" => {
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    if a.is("-c") || a.is("--command") {
                        match it.next().and_then(Arg::as_str) {
                            Some(src) => {
                                self.payload(src, sc, false, "shell-payload");
                            }
                            None => self.out.note("shell-payload-computed"),
                        }
                        return None;
                    }
                }
                self.stdin_payload(inv, sc);
            }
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
                let first = inv.argv.first()?;
                if first.as_str().is_some_and(|t| t.contains('/')) {
                    if let Some(src) = inv.path(first).and_then(|p| sc.files.get(&p).cloned()) {
                        if src.starts_with("#!")
                            && !src.lines().next().is_some_and(|l| l.contains("sh"))
                        {
                            self.out.note("interpreter-payload");
                        } else {
                            self.payload(&src, sc, false, "shell-payload");
                        }
                    }
                }
            }
        }
        None
    }

    fn cd(&mut self, name: &str, args: &[Arg], assigns: &[(String, Arg)], sc: &mut Scope) {
        // `NAME=value cd`: bash applies the assignment to the builtin it
        // precedes, so it wins over the shell's own variable.
        let var = |n: &str| -> Option<String> {
            match assigns.iter().rev().find(|(k, _)| k == n) {
                Some((_, v)) => v.text.clone(),
                None => sc.vars.get(n).cloned(),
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
                        sc.cwd = None;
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
        if ops.len() > 1 {
            return; // bash: too many arguments; nothing changes
        }
        let target = match ops.first() {
            None if name == "cd" => var("HOME"),
            None => {
                // `pushd` alone swaps the top two entries.
                let top = sc.dirstack.pop();
                if let Some(t) = top {
                    let cur = sc.definite_pwd();
                    sc.dirstack.push(cur);
                    self.restore(sc, t);
                }
                return;
            }
            Some(a) if a.is("-") && name == "cd" => var("OLDPWD"),
            Some(a)
                if name == "pushd"
                    && a.as_str()
                        .is_some_and(|t| t.starts_with('+') || t.starts_with('-')) =>
            {
                // Rotation: the new cwd is some stack entry.
                sc.cwd = None;
                self.out.note("dirstack");
                return;
            }
            Some(a) => {
                let p = match a.as_str() {
                    Some(t) if !t.starts_with('/') => sc.cd_base().map(|c| repo::join(c, t)),
                    _ => self.abs(a, sc),
                };
                if p.is_none() {
                    self.out.note("cd-target");
                    sc.cwd = None;
                    return;
                }
                p
            }
        };
        let Some(target) = target else {
            self.out.note("cd-target");
            sc.cwd = None;
            return;
        };
        if !self.can_enter(&target) {
            if self.dir_exists(&target) {
                // Not a directory, or one this process cannot enter: bash's
                // cd fails and keeps the cwd.
                self.outcome = CommandOutcome {
                    status: Some(false),
                    failed_cd: Some(target),
                };
                return;
            }
            if !self.cd_chained {
                // It may fail, or something this walk cannot see may create it.
                self.out.note("cd-target");
                sc.cwd = None;
                return;
            }
            // In a chain, what follows `&&` runs only if the cd worked, and
            // is judged from the target. What follows `||` runs where the
            // session still is, and so does what follows the chain, unless
            // something this walk cannot see created the target: the chain
            // leaves the cwd unknown.
            self.last_missing = Some(target.clone());
            self.outcome = CommandOutcome {
                status: None,
                failed_cd: Some(target),
            };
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
                sc.cwd = None;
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
            _ => {
                // read / mapfile / readarray: every non-option operand, and
                // the operand of -a.
                let with_arg = [
                    "-d", "-n", "-N", "-p", "-t", "-u", "-i", "-C", "-c", "-O", "-s",
                ];
                let mut it = args.iter();
                let mut named = false;
                while let Some(a) = it.next() {
                    match a.as_str() {
                        Some("-a") => {
                            if let Some(t) = it.next().and_then(Arg::as_str) {
                                sc.set(t, None);
                                named = true;
                            }
                        }
                        Some(t) if with_arg.contains(&t) => {
                            it.next();
                        }
                        Some(t) if t.starts_with('-') && t.len() > 1 => {
                            if t.ends_with('a') {
                                if let Some(v) = it.next().and_then(Arg::as_str) {
                                    sc.set(v, None);
                                    named = true;
                                }
                            }
                        }
                        Some(t) => {
                            sc.set(t, None);
                            named = true;
                        }
                        None => self.out.note("read-target"),
                    }
                }
                if !named {
                    sc.set(if name == "read" { "REPLY" } else { "MAPFILE" }, None);
                }
            }
        }
        None
    }

    /// `bash -c '…'`, `sh <<EOF`, `echo … | bash`, `bash x.sh` (written
    /// earlier in this command).
    fn shell(&mut self, inv: &Invocation, sc: &mut Scope) {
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
            self.payload(src, &mut inner, true, "shell-payload");
        }
        if input.has_unknown() {
            self.out.note("shell-stdin");
        }
    }

    /// `ssh host 'cmd'` / `ssh host <<EOF`: a shell on another machine. Its
    /// cwd and variables are unknown. ssh forwards its stdin to the remote
    /// side, unless `-n`, or `-f` which implies it, reads `/dev/null`.
    fn ssh(&mut self, inv: &Invocation, _sc: &mut Scope) {
        let args = inv.args();
        let with_arg = [
            "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o",
            "-p", "-Q", "-R", "-S", "-W", "-w", "-B",
        ];
        let mut i = 0;
        let mut forwards = true;
        while i < args.len() {
            let Some(t) = args[i].as_str() else { break };
            if with_arg.contains(&t) {
                i += 2;
            } else if t.starts_with('-') && t.len() > 1 {
                if nulls_stdin(t, &with_arg) {
                    forwards = false;
                }
                i += 1;
            } else {
                break;
            }
        }
        let rest = args.get(i + 1..).unwrap_or(&[]);
        let mut remote = Scope::default();
        if rest.is_empty() {
            // `ssh h <<EOF`: a login shell reading its program from stdin.
            if forwards {
                self.stdin_payload(inv, &mut remote);
            }
            return;
        }
        // The remote command reads what this one does.
        if forwards {
            remote.set_stdin(inv.stdin.clone());
        }
        let words: Option<Vec<&str>> = rest.iter().map(Arg::as_str).collect();
        match words {
            Some(w) => {
                self.payload(&w.join(" "), &mut remote, true, "shell-payload");
            }
            None => self.out.note("shell-payload-computed"),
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
                        inv.runtime_args = true;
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
                e.runtime_args = true;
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
    /// `> >(cmd)`: walked after the command, fed its output.
    out_procsubs: Vec<Node>,
    /// What each descriptor a redirect binds holds: the text of a `<<` or
    /// `<<<` on it, or unknown. An absent entry leaves the fd inherited.
    /// A later `<&N` on the same command copies
    /// it, and a bare `exec` keeps it for the rest of the shell.
    fds: HashMap<i32, Stdin>,
    /// What the command reads after `0<&0`: fd 0 as it already was, which
    /// is not a binding to restore, so it stays out of `fds`.
    inherited: Option<Stdin>,
}

impl Redirs {
    /// A copy reads the latest binding, falling back to the incoming pipe
    /// for fd 0 or a descriptor kept open by exec.
    fn held(&self, fd: i32, sc: &Scope, stdin: Option<&Stdin>) -> Stdin {
        self.fds
            .get(&fd)
            .or(if fd == 0 { stdin } else { None })
            .or_else(|| sc.fds.get(&fd))
            .cloned()
            .unwrap_or(Stdin::Unknown)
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

/// Whether an ssh option word is `-n` or `-f`, which stop it forwarding its
/// stdin: a lone flag, or a letter of a cluster (`-nq`) before the first
/// one that takes an operand (`-o`, the rest of the word being that operand).
fn nulls_stdin(word: &str, with_arg: &[&str]) -> bool {
    let Some(short) = word.strip_prefix('-') else {
        return false;
    };
    for c in short.chars() {
        match c {
            'n' | 'f' => return true,
            c if with_arg.iter().any(|o| o.len() == 2 && o.ends_with(c)) => return false,
            _ => {}
        }
    }
    false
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

    #[test]
    fn cd_flows_through_lists_not_subshells() {
        let w = run("cd /a && (cd b; touch x) && rm y", "/start");
        assert_eq!(cwd_of(&w, "touch x").as_deref(), Some("/a/b"));
        assert_eq!(cwd_of(&w, "rm y").as_deref(), Some("/a"));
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
        // shell, a body not called, or a branch or chain that may not have run.
        for src in [
            "3<<<'touch a'; bash <&3",
            "builtin exec 3<<<'touch a'; bash <&3",
            "(exec 3<<<'touch a'); bash <&3",
            "exec 3<<<'touch a' & bash <&3",
            "f() { exec 3<<<'touch a'; }; bash <&3",
            "if true; then exec 3<<<'touch a'; fi; bash <&3",
            "true && exec 3<<<'touch a'; bash <&3",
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

    /// loom-guard#75: bash runs a function's body with the stdin of its call
    /// — a pipe, or a redirect on the call — for as long as the call lasts
    /// (checked with an inert payload on bash 5.2.21). The walk installed
    /// that input at function entry only when the caller already tracked fd
    /// 0: with none tracked, a shell in the body read nothing, so what the
    /// call fed it went unjudged with `parse=understood`.
    #[test]
    fn a_function_body_reads_the_stdin_of_its_call() {
        let shells = |w: &Walk| -> Vec<(String, Option<Stdin>)> {
            w.invocations
                .iter()
                .filter(|i| i.name().is_some_and(|n| SHELLS.contains(&n)))
                .map(|i| {
                    let argv = i
                        .argv
                        .iter()
                        .map(|a| a.as_str().unwrap_or("?"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    (argv, i.stdin.clone())
                })
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        let fed = |src: &str, body: &str| {
            let w = run(src, "/s");
            let got = shells(&w);
            assert_eq!(got, [("bash".to_owned(), text(body))], "{src:?}");
            assert!(names(&w).contains(&"touch a".to_string()), "{src:?}: {:?}", names(&w));
            assert!(!w.unresolved.contains(&"shell-stdin"), "{src:?}: {:?}", w.unresolved);
        };
        for (call, body) in [
            ("echo 'touch a' | f", "touch a\n"),
            ("f <<< 'touch a'", "touch a"),
            ("f <<'EOF'\ntouch a\nEOF\n", "touch a\n"),
        ] {
            // The caller tracks no fd 0.
            fed(&format!("f() {{ bash; }}; {call}"), body);
            // A consumer inside a conditional, a loop or a chain in the body.
            for in_body in [
                "if true; then bash; fi",
                "if false; then :; else bash; fi",
                "case x in x) bash ;; esac",
                "for i in 1; do bash; done",
                "true && bash",
                "{ bash; }",
            ] {
                fed(&format!("f() {{ {in_body}; }}; {call}"), body);
            }
            // The caller tracks fd 0: the call's input is what the body reads.
            fed(&format!("exec <<<'touch outer'; f() {{ bash; }}; {call}"), body);
        }
        // Called inside a compound pipeline stage.
        fed("f() { bash; }; echo 'touch a' | { f; }", "touch a\n");
        // Every candidate body, from a definition in a branch that may not
        // have run.
        let w = run(
            "f() { bash; }; if condition; then f() { bash -s; }; fi; echo 'touch a' | f",
            "/s",
        );
        assert_eq!(
            shells(&w),
            [
                ("bash".to_owned(), text("touch a\n")),
                ("bash -s".to_owned(), text("touch a\n")),
            ]
        );
        // A feed the guard cannot read is the shell's unknown stdin.
        let w = run("f() { bash; }; cat /etc/hostname | f", "/s");
        assert_eq!(shells(&w), [("bash".to_owned(), Some(Stdin::Unknown))]);
        assert_eq!(w.unresolved, ["shell-stdin"], "{:?}", w.unresolved);
    }

    /// loom-guard#75: inside the body, a redirect on stdin or a pipe still
    /// replaces the input of the call, and the call leaves the caller's fd 0
    /// as it was, tracked or not.
    #[test]
    fn a_function_call_leaves_the_callers_stdin_as_it_was() {
        let inputs = |w: &Walk, name: &str| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some(name))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        for call in ["echo 'touch outer' | f", "f <<< 'touch outer'"] {
            // What a command in the body reads itself wins there.
            for (body, stdin) in [
                ("bash <<<'touch inner'", text("touch inner")),
                ("bash </dev/null", Some(Stdin::Unknown)),
                ("echo 'touch inner' | bash", text("touch inner\n")),
            ] {
                let src = format!("f() {{ {body}; }}; {call}");
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "bash"), [stdin], "{src}");
                assert!(!names(&w).contains(&"touch outer".to_string()), "{src}: {:?}", names(&w));
            }
            // After the call the caller reads what it read before: nothing
            // tracked, or its own input.
            for body in ["cat", "exec <<<'touch inner'; cat"] {
                let src = format!("f() {{ {body}; }}; {call}; bash");
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "bash"), [None], "{src}");
                assert!(!names(&w).contains(&"touch outer".to_string()), "{src}: {:?}", names(&w));
                let src = format!("exec <<<'touch outer'; f() {{ {body}; }}; {call}; bash");
                let w = run(&src, "/s");
                assert_eq!(inputs(&w, "bash"), [text("touch outer")], "{src}");
            }
        }
        // A redirect the body's `exec` keeps replaces the call's input after
        // it, inside the body only.
        let w = run("f() { exec <<<'touch inner'; cat; }; f <<< 'touch feed'", "/s");
        assert_eq!(inputs(&w, "cat"), [text("touch inner")]);
        let w = run("f() { cat; }; f <<< 'touch feed'", "/s");
        assert_eq!(inputs(&w, "cat"), [text("touch feed")]);
    }

    /// A function named `exec` is not the builtin: the redirect on its call
    /// is the call's own, and the caller's fd 0 is back after it.
    #[test]
    fn a_function_named_exec_does_not_keep_the_redirects_of_its_call() {
        let inputs = |w: &Walk| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        // No tracked fd 0 before the call.
        let w = run("exec() { bash; }; exec <<<'touch feed'; bash", "/s");
        assert_eq!(inputs(&w), [text("touch feed"), None]);
        // The caller's own fd 0 is tracked before the call.
        let w = run("exec <<<'touch caller'; exec() { bash; }; exec <<<'touch feed'; bash", "/s");
        assert_eq!(inputs(&w), [text("touch feed"), text("touch caller")]);
        // The bare builtin keeps its redirect, also through `command`.
        for call in ["exec <<<'touch feed'", "command exec <<<'touch feed'"] {
            let w = run(&format!("{call}; bash"), "/s");
            assert_eq!(inputs(&w), [text("touch feed")], "{call}");
        }
    }

    /// A definition that may not have run does not hide the builtin `exec`:
    /// a definitely skipped one leaves the redirect, an unknown condition
    /// keeps both outcomes for the reader after it.
    #[test]
    fn a_skipped_exec_definition_keeps_the_builtins_redirect() {
        let inputs = |w: &Walk| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        let w = run("if false; then exec() { :; }; fi; exec <<<'touch feed'; bash", "/s");
        assert_eq!(inputs(&w), [text("touch feed")]);
        let w = run("if true; then exec() { :; }; fi; exec <<<'touch feed'; bash", "/s");
        assert_eq!(inputs(&w), [None]);
        let w = run("if [ -e /x ]; then exec() { :; }; fi; exec <<<'touch feed'; bash", "/s");
        let got = inputs(&w);
        assert_eq!(got.len(), 1);
        let held = got[0].as_ref().expect("both outcomes are kept");
        assert!(held.has_unknown(), "{held:?}");
        assert!(format!("{held:?}").contains("touch feed"), "{held:?}");
    }

    /// A function named like a launcher is called, with its argument, before
    /// the launcher is peeled; `builtin exec` still names the builtin.
    #[test]
    fn a_function_named_exec_is_called_with_arguments() {
        let w = run("exec() { read x; }; exec foo <<<'touch feed'", "/s");
        assert_eq!(
            w.invocations
                .iter()
                .filter(|i| i.name() == Some("read"))
                .map(|i| i.stdin.clone())
                .collect::<Vec<_>>(),
            [Some(Stdin::Text("touch feed".to_owned()))]
        );
        let w = run("exec() { :; }; builtin exec touch a", "/s");
        assert!(w.invocations.iter().any(|i| i.name() == Some("touch")));
    }

    /// A function is looked up by the exact command word, so a path-qualified
    /// launcher with a defined function's basename is still peeled.
    #[test]
    fn a_path_qualified_launcher_is_not_the_function_of_its_basename() {
        let shells = |w: &Walk| {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .count()
        };
        let w = run("env() { :; }; env bash", "/s");
        assert_eq!(shells(&w), 0, "{:?}", names(&w));
        let w = run("env() { :; }; /usr/bin/env bash", "/s");
        assert_eq!(shells(&w), 1, "{:?}", names(&w));
    }

    /// A function that may not be defined leaves both ways of the call
    /// open: the next command's cwd is not the function's alone.
    #[test]
    fn an_optional_function_definition_keeps_both_calls_effects() {
        let cwd = |src: &str| {
            let w = run(src, "/");
            w.invocations
                .iter()
                .rev()
                .find(|i| i.name() == Some("touch"))
                .and_then(|i| i.cwd.clone())
        };
        assert_eq!(cwd("command() { :; }; command cd /tmp; touch a"), Some("/".to_owned()));
        assert_eq!(cwd("if [ -e /x ]; then command() { :; }; fi; command cd /tmp; touch a"), None);
    }

    /// Either way the call can go, what it leaves is kept: a function that
    /// fails its `cd` does not make the call fail when the builtin runs.
    #[test]
    fn an_optional_function_that_fails_leaves_the_builtins_success_reachable() {
        let w = run(
            "exec <<<caller; if condition; then command() { cd /unenterable; }; fi; \
             command true && exec() { :; }; exec <<<feed; read after",
            "/s",
        );
        let read = w
            .invocations
            .iter()
            .find(|i| i.name() == Some("read"))
            .unwrap();
        let input = read.stdin.as_ref().unwrap();
        assert!(input.texts().iter().any(|t| t == "caller"), "{input:?}");
    }

    #[test]
    fn a_functions_exit_status_comes_from_the_command_that_runs() {
        for (body, expected) in [
            ("! cd /unenterable", "entry"),
            ("true || cd /unenterable", "entry"),
            ("cd /unenterable", "fallback"),
            ("false && cd /unenterable", "fallback"),
        ] {
            for call in ["f", "true && f"] {
                let src = format!(
                    "exec <<<entry; f() {{ {body}; }}; {call} || exec <<<fallback; read after"
                );
                let w = run(&src, "/s");
                let read = w
                    .invocations
                    .iter()
                    .find(|i| i.name() == Some("read"))
                    .unwrap();
                assert_eq!(read.stdin, Some(Stdin::Text(expected.into())), "{src}");
            }
        }
    }

    #[test]
    fn an_uncertain_function_exit_preserves_both_inputs() {
        for body in [
            "condition || cd /unenterable",
            "return 1; true",
            "return 1 || true",
        ] {
            let src =
                format!("exec <<<entry; f() {{ {body}; }}; f || exec <<<fallback; read after");
            let w = run(&src, "/s");
            let read = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("read"))
                .unwrap();
            assert_eq!(read.stdin.as_ref().unwrap().texts(), ["entry", "fallback"], "{src}");
        }
    }

    /// A pipeline fed by an optional function keeps the builtin's text next to
    /// the function's silence.
    #[test]
    fn an_optional_function_keeps_the_builtins_output_for_a_pipeline() {
        for stage in ["read after", "{ read after; }", "f"] {
            let w = run(
                &format!("f() {{ read after; }}; if condition; then command() {{ :; }}; fi; command echo sample | {stage}"),
                "/s",
            );
            let read = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("read"))
                .unwrap();
            let input = read.stdin.as_ref().unwrap();
            assert!(input.texts().iter().any(|t| t.starts_with("sample")), "{input:?}");
            assert!(input.has_unknown(), "{input:?}");
            assert_eq!(read.piped_from.as_deref(), Some("echo"), "{stage}");
            assert_eq!(read.piped_from_alternatives, ["command"], "{stage}");
        }
    }

    #[test]
    fn an_optional_command_function_keeps_the_builtins_redirect() {
        let w = run(
            "exec <<<caller; if condition; then command() { :; }; fi; command exec <<<feed; read after",
            "/s",
        );
        let read = w
            .invocations
            .iter()
            .find(|i| i.name() == Some("read"))
            .unwrap();
        let input = read.stdin.as_ref().unwrap();
        assert_eq!(input.texts(), ["caller", "feed"]);
        assert!(!input.has_unknown());
    }

    #[test]
    fn only_reachable_paths_determine_whether_a_function_is_defined() {
        for (definition, expected) in [
            ("case x in y) :;; x) exec() { :; };; *) :;; esac", "caller"),
            ("case x in y) exec() { :; };; *) :;; esac", "feed"),
            ("true && exec() { :; }", "caller"),
            ("false && exec() { :; }", "feed"),
            ("false || exec() { :; }", "caller"),
            ("true || exec() { :; }", "feed"),
            ("true && exec() { :; } || :", "caller"),
            ("false && exec() { :; } || :", "feed"),
        ] {
            let w = run(&format!("exec <<<caller; {definition}; exec <<<feed; read after"), "/s");
            let read = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("read"))
                .unwrap();
            assert_eq!(read.stdin, Some(Stdin::Text(expected.into())), "{definition}");
        }
    }

    #[test]
    fn uncertain_short_circuit_and_case_definitions_keep_both_inputs() {
        for definition in [
            "condition && exec() { :; }",
            "case $value in x) exec() { :; };; esac",
        ] {
            let w = run(&format!("exec <<<caller; {definition}; exec <<<feed; read after"), "/s");
            let read = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("read"))
                .unwrap();
            let input = read.stdin.as_ref().unwrap();
            assert_eq!(input.texts(), ["caller", "feed"], "{definition}");
            assert!(!input.has_unknown(), "{definition}");
        }
    }

    /// A function defined by every arm of a conditional is definite after it.
    #[test]
    fn a_function_defined_in_every_arm_is_definite() {
        let inputs = |w: &Walk| -> Vec<Option<Stdin>> {
            w.invocations
                .iter()
                .filter(|i| i.name() == Some("bash"))
                .map(|i| i.stdin.clone())
                .collect()
        };
        let text = |t: &str| Some(Stdin::Text(t.to_owned()));
        let defs = "if [ -e /x ]; then exec() { :; }; else exec() { :; }; fi";
        let w = run(&format!("{defs}; exec <<<'touch feed'; bash"), "/s");
        assert_eq!(inputs(&w), [None]);
        let w = run(&format!("exec <<<'touch caller'; {defs}; exec <<<'touch feed'; bash"), "/s");
        assert_eq!(inputs(&w), [text("touch caller")]);
        let w = run(
            "case $x in a) exec() { :; };; *) exec() { :; };; esac; exec <<<'touch feed'; bash",
            "/s",
        );
        assert_eq!(inputs(&w), [None]);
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
    /// with `-n` it reads nothing either.
    #[test]
    fn an_ssh_login_shell_reads_its_program_from_stdin() {
        for (src, before) in [
            ("ssh h <<'EOF'\ntouch a\nEOF\n", 0),
            ("ssh h <<< 'touch a'", 0),
            ("echo 'touch a' | ssh h", 1),
        ] {
            let w = run(src, "/s");
            let n = names(&w);
            assert!(n.contains(&"touch a".to_owned()), "{src:?}: {n:?}");
            assert!(n.contains(&"ssh h".to_owned()), "{src:?}: {n:?}");
            assert_eq!(n.len(), before + 2, "{src:?}: {n:?}");
            let touch = w
                .invocations
                .iter()
                .find(|i| i.name() == Some("touch"))
                .unwrap();
            assert_eq!(touch.cwd, None, "{src:?}");
            assert!(touch.stdin.is_none(), "{src:?}");
            assert!(w.unresolved.is_empty(), "{src:?}: {:?}", w.unresolved);
        }
        for src in [
            "ssh -n h <<'EOF'\ntouch a\nEOF\n",
            "ssh -nf h <<< 'touch a'",
            "echo 'touch a' | ssh -f h",
        ] {
            let w = run(src, "/s");
            assert!(!names(&w).iter().any(|n| n.starts_with("touch")), "{src:?}: {:?}", names(&w));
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
}
