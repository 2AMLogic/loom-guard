//! Runs every parity-corpus row through `evaluate_with` and reports agreement
//! with the row's `expect`.
//!
//! The corpus (`tests/corpus/guard-engine-compat-corpus.tsv`) is Loom's
//! (`tests/hooks/fixtures/` there; format in `tests/hooks/lib/guard-corpus.sh`),
//! copied here with its source commit noted in `tests/corpus/README.md`. Its
//! `{{...}}` tokens are decoded at run time, so no catastrophic command is
//! ever written literally into a committed file.
//!
//! The fixture tree is simulated by a [`RepoProbe`] instead of built on disk:
//! the same layout `gc_build_fixture` makes (a plain repo, a repo with two
//! Loom-managed worktrees, a directory outside any repo).
//!
//! The test does not require 100% agreement (the bash guard's verdicts are
//! not the spec for log-mode rules). It fails on:
//! - an **enforced** ask or deny where the row expects allow (a new false
//!   block), and
//! - agreement falling below the floor below.
//!
//! `UPDATE_CORPUS_REPORT=1 cargo test --test corpus` rewrites
//! `tests/corpus/REPORT.md`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use loom_guard::config::Config;
use loom_guard::{evaluate_with, Decision, ParseStatus, RepoInfo, RepoProbe, Request};

const FIX: &str = "/var/tmp/guard-corpus.fx";
const HOME: &str = "/home/agent";
/// Rows that must agree (decision, or `would` for a log-mode rule). Raise it
/// as the guard improves; never lower it without saying why in the PR.
const AGREEMENT_FLOOR_PERCENT: usize = 60;

fn plain() -> String {
    format!("{FIX}/plain")
}
fn repo() -> String {
    format!("{FIX}/repo")
}
fn wt() -> String {
    format!("{FIX}/repo/.loom/worktrees/issue-1")
}
fn peer() -> String {
    format!("{FIX}/repo/.loom/worktrees/issue-2")
}
fn outside() -> String {
    format!("{FIX}/out")
}

/// The fixture tree of `gc_build_fixture`, as a probe.
struct Fixture {
    exists: HashSet<String>,
}

impl Fixture {
    fn new() -> Self {
        let mut exists = HashSet::new();
        for p in [
            plain(),
            repo(),
            wt(),
            peer(),
            outside(),
            format!("{}/src", wt()),
            format!("{}/src", peer()),
            format!("{}/defaults/hooks", repo()),
            format!("{}/defaults", repo()),
            format!("{}/.loom", repo()),
            format!("{}/.loom/scripts", repo()),
            format!("{}/.loom/scripts/worktree.sh", repo()),
            format!("{}/.loom/worktrees", repo()),
            format!("{}/link-to-wt", repo()),
            format!("{}/link-to-repo", outside()),
        ] {
            exists.insert(p);
        }
        Fixture { exists }
    }
}

impl RepoProbe for Fixture {
    fn repo_of(&self, path: &str) -> Option<RepoInfo> {
        let within = |p: &str, d: &str| p == d || p.starts_with(&format!("{d}/"));
        for (w, branch) in [(wt(), "feature/issue-1"), (peer(), "feature/issue-2")] {
            if within(path, &w) {
                return Some(RepoInfo {
                    toplevel: w,
                    primary: repo(),
                    is_primary: false,
                    managed_worktrees: true,
                    branch: Some(branch.into()),
                    default_branch: None,
                });
            }
        }
        // $REPO/link-to-wt -> $WT; $OUT/link-to-repo -> $REPO.
        if within(path, &format!("{}/link-to-wt", repo())) {
            return self.repo_of(&path.replacen(&format!("{}/link-to-wt", repo()), &wt(), 1));
        }
        if within(path, &format!("{}/link-to-repo", outside())) {
            return self.repo_of(&path.replacen(
                &format!("{}/link-to-repo", outside()),
                &repo(),
                1,
            ));
        }
        for (r, managed) in [(repo(), true), (plain(), false)] {
            if within(path, &r) {
                return Some(RepoInfo {
                    toplevel: r.clone(),
                    primary: r,
                    is_primary: true,
                    managed_worktrees: managed,
                    branch: Some("main".into()),
                    default_branch: None,
                });
            }
        }
        None
    }

    /// Fixture paths, plus the standard system directories every host has.
    /// Never the real filesystem: the result must not depend on the host.
    fn exists(&self, path: &str) -> bool {
        self.exists.contains(path)
            || path == FIX
            || matches!(
                path,
                "/" | "/tmp"
                    | "/var"
                    | "/var/tmp"
                    | "/usr"
                    | "/usr/bin"
                    | "/usr/local"
                    | "/etc"
                    | "/opt"
                    | "/home"
                    | "/bin"
                    | "/dev"
                    | "/dev/null"
                    | "/private"
                    | "/private/tmp"
                    | "/etc/hostname"
                    | "/root"
                    | "/srv"
                    | "/mnt"
                    | "/var/log"
            )
            || path == HOME
    }
}

/// `gc_decode`: `{{NAME}}` tokens. `None` on an unknown token.
fn decode(s: &str) -> Option<String> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        out.extend_from_slice(&rest.as_bytes()[..i]);
        rest = &rest[i + 2..];
        while let Some(r) = rest.strip_prefix('{') {
            out.push(b'{');
            rest = r;
        }
        let j = rest.find("}}")?;
        let tok = &rest[..j];
        rest = &rest[j + 2..];
        match tok {
            "" => {}
            "NL" => out.push(b'\n'),
            "TAB" => out.push(b'\t'),
            "LB" => out.extend_from_slice(b"{{"),
            "PLAIN" => out.extend_from_slice(plain().as_bytes()),
            "REPO" => out.extend_from_slice(repo().as_bytes()),
            "WT" => out.extend_from_slice(wt().as_bytes()),
            "PEER" => out.extend_from_slice(peer().as_bytes()),
            "OUT" => out.extend_from_slice(outside().as_bytes()),
            // A temp directory that no longer exists (outside any repo).
            "GONE" => out.extend_from_slice(format!("{FIX}/gone").as_bytes()),
            "HOME" => out.extend_from_slice(HOME.as_bytes()),
            t if t.starts_with("X:") && t.len() == 4 => {
                out.push(u8::from_str_radix(&t[2..], 16).ok()?)
            }
            _ => return None,
        }
    }
    out.extend_from_slice(rest.as_bytes());
    Some(String::from_utf8_lossy(&out).into_owned())
}

struct Row {
    line: usize,
    expect: String,
    area: String,
    cmd_raw: String,
    mounts: String,
    cwd: String,
    env: String,
    status: String,
    source: String,
    config: String,
}

fn rows() -> Vec<Row> {
    let text = include_str!("corpus/guard-engine-compat-corpus.tsv");
    let mut v = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("").to_owned();
        v.push(Row {
            line: n + 1,
            expect: get(0),
            area: get(1),
            cmd_raw: get(2),
            mounts: get(3),
            cwd: get(4),
            env: get(5),
            status: get(6),
            source: get(7),
            config: get(9),
        });
    }
    v
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// The decision equals `expect`.
    Agree,
    /// Allowed by a log-mode rule whose `would` equals `expect`.
    AgreeWould,
    /// `expect` is allow, the decision is allow, but a log-mode rule would
    /// have fired: evidence the rule may be a false positive.
    AgreeWouldFires,
    /// Log-mode rule fired, but its `would` differs from `expect`.
    ByDesignWouldDiffers,
    /// `expect` ask/deny; allowed because a construct was unresolved or the
    /// parse failed (the log-and-allow policy).
    ByDesignUnresolved,
    /// A rule the bash guard enforced that the Rust guard does not port
    /// (see REPORT.md).
    ByDesignNotPorted,
    /// `expect` ask/deny, allowed, everything understood, no rule fired.
    GapMissed,
    /// `expect` allow, but the Rust guard enforces ask/deny.
    GapFalseBlock,
    /// The enforced decision differs from a non-allow `expect` (ask vs deny).
    GapWrongStrength,
    /// `expect` is `any`, or status is pending-verdict.
    ReportOnly,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Agree => "agree",
            Class::AgreeWould => "agree (log-mode `would`)",
            Class::AgreeWouldFires => "agree, but a log-mode rule would fire",
            Class::ByDesignWouldDiffers => "by design: log-mode `would` differs",
            Class::ByDesignUnresolved => "by design: unresolved, allowed",
            Class::ByDesignNotPorted => "by design: rule not ported",
            Class::GapMissed => "gap: missed",
            Class::GapFalseBlock => "gap: enforced block on an allow row",
            Class::GapWrongStrength => "gap: enforced at the wrong strength",
            Class::ReportOnly => "report only",
        }
    }
}

/// Areas whose bash rule is deliberately not ported in this slice.
fn not_ported(area: &str) -> bool {
    area.starts_with("tmpfs") || area == "masker" || area.contains("readonly-dirs")
}

fn classify(row: &Row, got: Decision, would: Option<Decision>, parse: ParseStatus) -> Class {
    if row.expect == "any" || row.status == "pending-verdict" {
        return Class::ReportOnly;
    }
    let expect = match row.expect.as_str() {
        "allow" => Decision::Allow,
        "ask" => Decision::Ask,
        _ => Decision::Deny,
    };
    if got == expect {
        if expect == Decision::Allow && would.is_some() {
            return Class::AgreeWouldFires;
        }
        return Class::Agree;
    }
    if got != Decision::Allow {
        return if expect == Decision::Allow {
            Class::GapFalseBlock
        } else {
            Class::GapWrongStrength
        };
    }
    // got allow, expect ask/deny
    match would {
        Some(w) if w == expect => Class::AgreeWould,
        Some(_) => Class::ByDesignWouldDiffers,
        None if parse != ParseStatus::Understood => Class::ByDesignUnresolved,
        None if not_ported(&row.area) => Class::ByDesignNotPorted,
        None => Class::GapMissed,
    }
}

struct Outcome<'a> {
    row: &'a Row,
    class: Class,
    got: Decision,
    rule: Option<&'static str>,
    would: Option<Decision>,
    parse: ParseStatus,
    unresolved: Vec<&'static str>,
}

#[test]
fn corpus_agreement() {
    let probe = Fixture::new();
    let rows = rows();
    assert!(!rows.is_empty(), "corpus is empty");
    let mut outcomes = Vec::new();
    for row in &rows {
        let cmd = decode(&row.cmd_raw).unwrap_or_else(|| panic!("line {}: bad token", row.line));
        let mut env: BTreeMap<String, String> = BTreeMap::new();
        for pair in row.env.split_whitespace() {
            let pair = decode(pair).unwrap_or_default();
            if let Some((k, v)) = pair.split_once('=') {
                env.insert(k.to_owned(), v.to_owned());
            }
        }
        let json: Option<serde_json::Value> = (!row.config.is_empty())
            .then(|| serde_json::from_str(&row.config).expect("config json"));
        let cfg = Config::resolve(|k| env.get(k).cloned(), json.as_ref());
        let cwd = match row.cwd.as_str() {
            "main-checkout" => repo(),
            "worktree" => wt(),
            "peer-worktree" => peer(),
            "outside" => outside(),
            _ => plain(),
        };
        let home = env.get("HOME").cloned().unwrap_or_else(|| HOME.to_owned());
        let req = Request {
            command: cmd,
            cwd: Some(cwd),
            home: Some(home),
            env: env.clone(),
        };
        let v = evaluate_with(&req, &cfg, &probe);
        let class = classify(row, v.decision, v.would, v.parse);
        outcomes.push(Outcome {
            row,
            class,
            got: v.decision,
            rule: v.rule,
            would: v.would,
            parse: v.parse,
            unresolved: v.unresolved,
        });
    }

    let judged: Vec<&Outcome> = outcomes
        .iter()
        .filter(|o| o.class != Class::ReportOnly)
        .collect();
    let agree = judged
        .iter()
        .filter(|o| matches!(o.class, Class::Agree | Class::AgreeWould | Class::AgreeWouldFires))
        .count();
    let report = render(&outcomes, agree, judged.len());
    if std::env::var_os("UPDATE_CORPUS_REPORT").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/REPORT.md");
        std::fs::write(path, &report).expect("write REPORT.md");
    }
    eprintln!("{}", report.lines().take(40).collect::<Vec<_>>().join("\n"));

    let false_blocks: Vec<String> = outcomes
        .iter()
        .filter(|o| o.class == Class::GapFalseBlock && o.row.status != "open-bug")
        .map(|o| format!("line {} ({}): {:?} by {:?}", o.row.line, o.row.area, o.got, o.rule))
        .collect();
    assert!(
        false_blocks.is_empty(),
        "enforced blocks on allow rows:\n{}",
        false_blocks.join("\n")
    );
    assert!(
        agree * 100 >= judged.len() * AGREEMENT_FLOOR_PERCENT,
        "agreement {agree}/{} fell below {AGREEMENT_FLOOR_PERCENT}%",
        judged.len()
    );
}

fn render(outcomes: &[Outcome], agree: usize, judged: usize) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Corpus agreement report\n");
    let _ = writeln!(
        s,
        "Generated by `UPDATE_CORPUS_REPORT=1 cargo test --test corpus`; do not edit by hand.\n\
         Source of the corpus: see `tests/corpus/README.md`. Each row ran through\n\
         `evaluate_with` against a simulated fixture tree (`tests/corpus.rs`).\n"
    );
    let _ = writeln!(
        s,
        "**Agreement: {agree} of {judged} judged rows ({}%).** A log-mode rule agrees when its \
         `would` equals the row's `expect`. Rows with `expect=any` or `status=pending-verdict` are \
         report-only.\n",
        (agree * 100).checked_div(judged).unwrap_or(0)
    );
    let mut counts: BTreeMap<Class, usize> = BTreeMap::new();
    for o in outcomes {
        *counts.entry(o.class).or_default() += 1;
    }
    let _ = writeln!(s, "| Class | Rows |\n|---|---:|");
    for (c, n) in &counts {
        let _ = writeln!(s, "| {} | {n} |", c.label());
    }
    let open_bug = outcomes
        .iter()
        .filter(|o| o.row.status == "open-bug")
        .count();
    let _ = writeln!(
        s,
        "\n{open_bug} rows are `status=open-bug` (the bash guard is wrong there too).\n"
    );

    // Per-area table.
    let mut areas: BTreeMap<&str, BTreeMap<Class, usize>> = BTreeMap::new();
    for o in outcomes {
        *areas
            .entry(o.row.area.as_str())
            .or_default()
            .entry(o.class)
            .or_default() += 1;
    }
    let _ = writeln!(s, "## By area\n\n| Area | Rows | Agree | By design | Gap | Report only |\n|---|---:|---:|---:|---:|---:|");
    for (a, m) in &areas {
        let sum = |f: &dyn Fn(Class) -> bool| {
            m.iter()
                .filter(|(c, _)| f(**c))
                .map(|(_, n)| n)
                .sum::<usize>()
        };
        let _ = writeln!(
            s,
            "| {a} | {} | {} | {} | {} | {} |",
            m.values().sum::<usize>(),
            sum(&|c| matches!(c, Class::Agree | Class::AgreeWould | Class::AgreeWouldFires)),
            sum(&|c| matches!(
                c,
                Class::ByDesignWouldDiffers | Class::ByDesignUnresolved | Class::ByDesignNotPorted
            )),
            sum(&|c| matches!(
                c,
                Class::GapMissed | Class::GapFalseBlock | Class::GapWrongStrength
            )),
            sum(&|c| c == Class::ReportOnly),
        );
    }

    let detail = |s: &mut String, title: &str, want: &dyn Fn(Class) -> bool, limit: usize| {
        let rows: Vec<&Outcome> = outcomes.iter().filter(|o| want(o.class)).collect();
        if rows.is_empty() {
            return;
        }
        let _ = writeln!(s, "\n## {title} ({})\n", rows.len());
        let _ = writeln!(s, "| Line | Area | Source | Cwd | Expect | Got | Would | Rule | Parse | Unresolved | Command |\n|---:|---|---|---|---|---|---|---|---|---|---|");
        for o in rows.iter().take(limit) {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {}{} | {} | {} | {} | {} | {:?} | {} | `{}` |",
                o.row.line,
                o.row.area,
                if o.row.source.is_empty() {
                    "-"
                } else {
                    o.row.source.as_str()
                },
                if o.row.cwd.is_empty() {
                    "plain"
                } else {
                    o.row.cwd.as_str()
                },
                if o.row.mounts.is_empty() {
                    String::new()
                } else {
                    format!("/{}", o.row.mounts)
                },
                o.row.expect,
                o.got.as_str(),
                o.would.map_or("-", Decision::as_str),
                o.rule.unwrap_or("-"),
                o.parse,
                o.unresolved.join(" "),
                cell(&o.row.cmd_raw),
            );
        }
        if rows.len() > limit {
            let _ = writeln!(s, "\n… and {} more.", rows.len() - limit);
        }
    };
    detail(
        &mut s,
        "Real gaps",
        &|c| matches!(c, Class::GapMissed | Class::GapFalseBlock | Class::GapWrongStrength),
        400,
    );
    detail(
        &mut s,
        "By design: unresolved, allowed",
        &|c| c == Class::ByDesignUnresolved,
        200,
    );
    detail(
        &mut s,
        "By design: log-mode `would` differs",
        &|c| c == Class::ByDesignWouldDiffers,
        200,
    );
    detail(&mut s, "By design: rule not ported", &|c| c == Class::ByDesignNotPorted, 200);
    detail(
        &mut s,
        "Agree, but a log-mode rule would fire on an allow row",
        &|c| c == Class::AgreeWouldFires,
        200,
    );
    s
}

/// A table cell: keep the corpus encoding (never a decoded catastrophic
/// phrase), escape pipes, and cap the length.
fn cell(raw: &str) -> String {
    let mut c: String = raw.replace('|', "\\|").replace('`', "'");
    if c.chars().count() > 110 {
        c = c.chars().take(107).collect::<String>() + "...";
    }
    c
}
