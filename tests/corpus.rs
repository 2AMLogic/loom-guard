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
//! `tests/corpus/REPORT.md`. Without it, `corpus_agreement` fails while the
//! committed report is not the one this tree generates.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use loom_guard::config::Config;
use loom_guard::{
    evaluate_with, Decision, ParseStatus, RepoInfo, RepoProbe, Request, Tier, Verdict,
};

#[path = "support/corpus_decode.rs"]
mod corpus_decode;

const FIX: &str = "/var/tmp/guard-corpus.fx";
const HOME: &str = "/home/agent";
/// Rows that must agree (decision, or `would` for a log-mode rule). Raise it
/// as the guard improves; never lower it without saying why in the PR.
const AGREEMENT_FLOOR_PERCENT: usize = 60;
/// The committed report: what `corpus_agreement` rewrites under
/// `UPDATE_CORPUS_REPORT`, and what it compares the rendered report against
/// otherwise.
const REPORT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/REPORT.md");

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
    /// Paths that exist but are not directories.
    files: HashSet<String>,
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
            format!("{}/README.md", repo()),
            format!("{}/.loom/worktrees", repo()),
            format!("{}/link-to-wt", repo()),
            format!("{}/link-to-repo", outside()),
            format!("{}/link-to-sub", outside()),
            format!("{}/link-to-out", outside()),
            format!("{}/sub", repo()),
            format!("{}/d", outside()),
        ] {
            exists.insert(p);
        }
        let files = HashSet::from([
            "/dev/null".to_owned(),
            "/etc/hostname".to_owned(),
            format!("{}/.loom/scripts/worktree.sh", repo()),
            format!("{}/README.md", repo()),
        ]);
        Fixture { exists, files }
    }
}

impl RepoProbe for Fixture {
    /// The fixture's symlinks: $REPO/link-to-wt -> $WT, $OUT/link-to-repo ->
    /// $REPO, $OUT/link-to-sub -> $REPO/sub, $OUT/link-to-out -> $OUT/d.
    fn physical(&self, path: &str) -> String {
        let links = [
            (format!("{}/link-to-wt", repo()), wt()),
            (format!("{}/link-to-repo", outside()), repo()),
            (format!("{}/link-to-sub", outside()), format!("{}/sub", repo())),
            (format!("{}/link-to-out", outside()), format!("{}/d", outside())),
        ];
        for (link, target) in links {
            if path == link || path.starts_with(&format!("{link}/")) {
                return path.replacen(&link, &target, 1);
            }
        }
        path.to_owned()
    }

    fn repo_of(&self, path: &str) -> Option<RepoInfo> {
        let path = &self.physical(path);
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

    /// What `exists` counts, minus the files: `/dev/null` on every host,
    /// `/etc/hostname` on Linux, and the repo's two files.
    fn enterable(&self, path: &str) -> bool {
        self.exists(path) && !self.files.contains(path)
    }
}

/// `gc_decode`: `{{NAME}}` tokens. `None` on an unknown token.
fn decode(s: &str) -> Option<String> {
    decode_with(s, false)
}

/// [`decode`], but with `keep_empty` the empty token `{{}}` decodes to a
/// space instead of nothing: a hard break between words. A row that still
/// trips a catastrophic-tier rule this way holds the phrase literally, with
/// no break in it.
fn decode_with(s: &str, keep_empty: bool) -> Option<String> {
    corpus_decode::decode(s, fixture_path, keep_empty)
}

/// Where the fixture-path tokens resolve: the simulated fixture tree. `None`
/// on any other token.
fn fixture_path(tok: &str) -> Option<String> {
    match tok {
        "PLAIN" => Some(plain()),
        "REPO" => Some(repo()),
        "WT" => Some(wt()),
        "PEER" => Some(peer()),
        "OUT" => Some(outside()),
        // A temp directory that no longer exists (outside any repo).
        "GONE" => Some(format!("{FIX}/gone")),
        "HOME" => Some(HOME.to_owned()),
        _ => None,
    }
}

/// The token grammar, pinned on benign strings: a change to it shows here,
/// not only in the agreement numbers.
#[test]
fn decode_tokens() {
    // Ordinary text passes through, single braces included.
    assert_eq!(decode("").as_deref(), Some(""));
    assert_eq!(decode("ls -la {x} } {").as_deref(), Some("ls -la {x} } {"));
    assert_eq!(decode("a}}b").as_deref(), Some("a}}b"));
    // Newline, tab, a literal `{{` and a byte given in hex.
    assert_eq!(decode("a{{NL}}b{{TAB}}c").as_deref(), Some("a\nb\tc"));
    assert_eq!(decode("{{LB}}NL}}").as_deref(), Some("{{NL}}"));
    assert_eq!(decode("{{X:41}}{{X:7e}}{{X:0a}}").as_deref(), Some("A~\n"));
    assert_eq!(decode("{{X:ff}}").as_deref(), Some("\u{fffd}"));
    // A `{` right after the opener is literal.
    assert_eq!(decode("{{{NL}}").as_deref(), Some("{\n"));
    assert_eq!(decode("{{{{X:41}}").as_deref(), Some("{{A"));
    // The fixture paths.
    assert_eq!(
        decode("cd {{REPO}} && ls {{WT}} {{PEER}} {{PLAIN}} {{OUT}} {{GONE}} {{HOME}}").as_deref(),
        Some(
            format!(
                "cd {} && ls {} {} {} {} {FIX}/gone {HOME}",
                repo(),
                wt(),
                peer(),
                plain(),
                outside()
            )
            .as_str()
        )
    );
    // The empty token: nothing, or a space in the alternate mode.
    assert_eq!(decode("a{{}}b").as_deref(), Some("ab"));
    assert_eq!(decode_with("a{{}}b", false).as_deref(), Some("ab"));
    assert_eq!(decode_with("a{{}}b", true).as_deref(), Some("a b"));
    // Malformed: an unknown token, a bad byte, an open token.
    for bad in [
        "{{NOPE}}",
        "{{repo}}",
        "{{X:zz}}",
        "{{X:4}}",
        "{{X:1234}}",
        "ls {{NL}} {{NOPE}}",
        "a{{NL",
        "{{",
    ] {
        assert_eq!(decode(bad), None, "{bad:?}");
        assert_eq!(decode_with(bad, true), None, "{bad:?}");
    }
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

/// Runs one row's (decoded) command against the fixture.
fn run(row: &Row, command: String, probe: &Fixture) -> Verdict {
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for pair in row.env.split_whitespace() {
        let pair = decode(pair).unwrap_or_default();
        if let Some((k, v)) = pair.split_once('=') {
            env.insert(k.to_owned(), v.to_owned());
        }
    }
    let json: Option<serde_json::Value> =
        (!row.config.is_empty()).then(|| serde_json::from_str(&row.config).expect("config json"));
    let cfg = Config::resolve(|k| env.get(k).cloned(), json.as_ref());
    let cwd = match row.cwd.as_str() {
        "main-checkout" => repo(),
        "worktree" => wt(),
        "peer-worktree" => peer(),
        "outside" => outside(),
        // The session cwd spelled through a link to the primary checkout.
        "link-to-repo" => format!("{}/link-to-repo", outside()),
        _ => plain(),
    };
    let home = env.get("HOME").cloned().unwrap_or_else(|| HOME.to_owned());
    let req = Request {
        command,
        cwd: Some(cwd),
        home: Some(home),
        env,
    };
    evaluate_with(&req, &cfg, probe)
}

/// Every row run through the fixture and classified, with the agreed and the
/// judged count: what [`render`] reports.
fn evaluate<'a>(rows: &'a [Row], probe: &Fixture) -> (Vec<Outcome<'a>>, usize, usize) {
    let outcomes = rows
        .iter()
        .map(|row| {
            let cmd =
                decode(&row.cmd_raw).unwrap_or_else(|| panic!("line {}: bad token", row.line));
            let v = run(row, cmd, probe);
            let class = classify(row, v.decision, v.would, v.parse);
            Outcome {
                row,
                class,
                got: v.decision,
                rule: v.rule,
                would: v.would,
                parse: v.parse,
                unresolved: v.unresolved,
            }
        })
        .collect::<Vec<_>>();
    let judged = outcomes
        .iter()
        .filter(|o| o.class != Class::ReportOnly)
        .count();
    let agree = outcomes
        .iter()
        .filter(|o| matches!(o.class, Class::Agree | Class::AgreeWould | Class::AgreeWouldFires))
        .count();
    (outcomes, agree, judged)
}

/// The classified corpus run and the three checks on it: no enforced block
/// on an allow row, agreement at or above [`AGREEMENT_FLOOR_PERCENT`], and a
/// committed `REPORT.md` that is the report this tree generates. The report
/// is rendered once. Under `UPDATE_CORPUS_REPORT` it is written before the
/// guard checks so it is available when either check fails. In the default
/// mode, the freshness check runs after the guard checks.
#[test]
fn corpus_agreement() {
    let probe = Fixture::new();
    let rows = rows();
    assert!(!rows.is_empty(), "corpus is empty");
    let (outcomes, agree, judged) = evaluate(&rows, &probe);

    let report = render(&outcomes, agree, judged);
    let update_report = std::env::var_os("UPDATE_CORPUS_REPORT").is_some();
    if update_report {
        std::fs::write(REPORT, &report).expect("write REPORT.md");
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
        agree * 100 >= judged * AGREEMENT_FLOOR_PERCENT,
        "agreement {agree}/{judged} fell below {AGREEMENT_FLOOR_PERCENT}%"
    );

    // loom-guard#84: `REPORT.md` is what a reviewer reads for "no class
    // change for any existing row", so it has to be the report this tree
    // generates. It is only ever written, under `UPDATE_CORPUS_REPORT`, so
    // without this check a corpus change that skips the regeneration leaves
    // every test green behind a stale report.
    if !update_report {
        let committed = std::fs::read_to_string(REPORT).expect("read committed REPORT.md");
        assert!(
            committed == report,
            "`tests/corpus/REPORT.md` is stale: it is not the report this tree generates. \
             Regenerate it with `UPDATE_CORPUS_REPORT=1 cargo test --test corpus`.\n{}",
            first_differences(&committed, &report)
        );
    }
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

/// The first lines at which the committed and the generated report differ,
/// for a failure message. Compared line for line: past an inserted or a
/// dropped line the pairs are offset, so only the first few are shown.
fn first_differences(committed: &str, generated: &str) -> String {
    const LIMIT: usize = 5;
    let mut s = String::from("first differing lines:\n");
    let mut shown = 0;
    for (n, (c, g)) in committed.lines().zip(generated.lines()).enumerate() {
        if c == g {
            continue;
        }
        let _ = writeln!(s, "  line {}:\n    committed: {c:?}\n    generated: {g:?}", n + 1);
        shown += 1;
        if shown == LIMIT {
            break;
        }
    }
    let (nc, ng) = (committed.lines().count(), generated.lines().count());
    if nc != ng {
        let _ = writeln!(s, "  committed has {nc} lines, generated has {ng}");
    } else if shown == 0 {
        let _ = writeln!(s, "  none: the difference is a trailing newline or a line ending");
    }
    s
}

/// The committed corpus files, read at run time so the check covers exactly
/// what is in the tree.
const COMMITTED: [&str; 3] = [
    "tests/corpus/guard-engine-compat-corpus.tsv",
    "tests/corpus/REPORT.md",
    "tests/corpus/README.md",
];

/// Loom's `GC_FORBIDDEN_RAW` and `GC_FORBIDDEN_RE`
/// (`tests/hooks/lib/guard-corpus.sh`), with two gaps closed: `{` and `}`
/// are word boundaries (after `{{NL}}`, decoded first), and a `git … push`
/// forcing `main`, `master`, `HEAD` or no refspec counts. These are the
/// catastrophic spellings a corpus line must never hold literally. Phrases are assembled from fragments, and
/// the names returned are descriptions, so this file carries none. Returns
/// the name of the first one found.
fn literal_catastrophic(line: &str) -> Option<&'static str> {
    // Newline and tab tokens separate words once decoded.
    let line = &line.replace("{{NL}}", "\n").replace("{{TAB}}", "\t");
    const RAW: [(&str, &str, &str); 9] = [
        ("force push to main", "git push --for", "ce origin main"),
        ("force push to master", "git push --for", "ce origin master"),
        ("force push to main", "git push -", "f origin main"),
        ("force push to master", "git push -", "f origin master"),
        ("s3 bucket removal", "aws s3 r", "b"),
        ("container prune", "docker system pr", "une"),
        ("s3 sync", "aws s3 syn", "c"),
        ("repository removal", "gh repo de", "lete"),
        ("fork bomb", ":|", ":&"),
    ];
    for (name, a, b) in RAW {
        if line.contains(&format!("{a}{b}")) {
            return Some(name);
        }
    }
    let bytes = line.as_bytes();
    // A command word: not preceded by one of [A-Za-z0-9_./-]. Unlike Loom's
    // regex, `{` and `}` are boundaries: the word right after a `{{NL}}`
    // token starts a line once decoded.
    let word_at = |k: usize| {
        k == 0 || {
            let p = bytes[k - 1];
            !(p.is_ascii_alphanumeric() || matches!(p, b'_' | b'.' | b'/' | b'-'))
        }
    };
    let starts = |w: &str| line.match_indices(w).map(|(k, _)| k).collect::<Vec<_>>();
    // The remove command word, then spaces, then a flag cluster holding a
    // recursive or force letter (r, R or f).
    let rm = ["r", "m"].concat();
    for k in starts(&rm) {
        let rest = &line[k + 2..];
        let flags = rest.trim_start_matches(' ');
        if word_at(k) && flags.len() < rest.len() {
            if let Some(f) = flags.strip_prefix('-') {
                let run: String = f
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
                    .collect();
                if run.contains(['r', 'R', 'f']) {
                    return Some("recursive or forced remove");
                }
            }
        }
    }
    // A force push of the default branch, `HEAD` or no refspec at all
    // (Loom's list names only `origin main` and `origin master`): `git`, the
    // push word, then, before any `;`, `&`, `|` or quote, a `--force` flag (with
    // or without `-with-lease`) or a short `-f`, and no refspec other than
    // `main`, `master` or `HEAD` (bare, `+`-prefixed or as the `:` target).
    let force = ["--for", "ce"].concat();
    let short = ["-", "f"].concat();
    for (k, _) in line.match_indices("push") {
        // Only a `git … push`: the `git` word earlier in the same statement.
        let pre = &line[..k];
        let from = pre.rfind([';', '&', '|', '\t', '\n']).map_or(0, |x| x + 1);
        if !word_at(k) || !pre[from..].split_whitespace().any(|w| w.ends_with("git")) {
            continue;
        }
        let stmt = line[k + 4..]
            .split([';', '&', '|', '"', '\'', ')', '\t', '\n'])
            .next()
            .unwrap_or("");
        let words: Vec<&str> = stmt.split_whitespace().collect();
        if !words.iter().any(|w| w.starts_with(&force) || *w == short) {
            continue;
        }
        let positional: Vec<&str> = words
            .iter()
            .copied()
            .filter(|w| !w.starts_with('-'))
            .collect();
        let protected = |r: &str| {
            let dst = r.rsplit(':').next().unwrap_or(r).trim_start_matches('+');
            matches!(dst, "main" | "master" | "HEAD")
        };
        if positional.len() <= 1 || positional[1..].iter().any(|r| protected(r)) {
            return Some("force push");
        }
    }
    // An SQL drop of a table or a database, any case.
    let lower = line.to_ascii_lowercase();
    for (k, _) in lower.match_indices("drop") {
        let rest = &lower[k + 4..];
        let obj = rest.trim_start_matches(' ');
        if obj.len() < rest.len() && (obj.starts_with("table") || obj.starts_with("database")) {
            return Some("sql drop");
        }
    }
    // The forge API called with the delete method (`-X` or `--method`, then
    // an optional space or `=`).
    let delete = ["DE", "LETE"].concat();
    if let Some(k) = line.find("gh api") {
        let rest = &line[k..];
        for flag in ["-X", "--method"] {
            for (j, _) in rest.match_indices(flag) {
                let after = &rest[j + flag.len()..];
                let after = after
                    .strip_prefix(' ')
                    .or_else(|| after.strip_prefix('='))
                    .unwrap_or(after);
                if after.starts_with(&delete) {
                    return Some("api delete");
                }
            }
        }
    }
    let mkfs = ["mk", "fs"].concat();
    if starts(&mkfs).into_iter().any(word_at) {
        return Some("filesystem creation");
    }
    // The disk-copy command word, then (before any `;`, `&` or `|`) an output
    // file under /dev/.
    let dd = ["d", "d "].concat();
    for k in starts(&dd) {
        if word_at(k) {
            let tail = &line[k + 3..];
            let stmt = tail.split([';', '&', '|']).next().unwrap_or("");
            if stmt.contains(&["o", "f=/dev/"].concat()) {
                return Some("disk copy onto a device");
            }
        }
    }
    None
}

/// loom-guard#4: no committed corpus or report line holds a catastrophic
/// spelling literally, by Loom's own list, and no row still trips a
/// catastrophic-tier rule with each `{{}}` read as a break ([`decode_with`]).
#[test]
fn committed_corpus_holds_no_literal_catastrophic_spelling() {
    let mut found = Vec::new();
    for file in COMMITTED {
        let path = format!("{}/{file}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).expect("read committed corpus file");
        for (n, line) in text.lines().enumerate() {
            if let Some(what) = literal_catastrophic(line) {
                found.push(format!("{file}:{}: {what}", n + 1));
            }
        }
    }
    let probe = Fixture::new();
    for row in rows() {
        let Some(cmd) = decode_with(&row.cmd_raw, true) else {
            continue;
        };
        let v = run(&row, cmd, &probe);
        if let Some(m) = v.matches.iter().find(|m| m.tier == Tier::Catastrophic) {
            found.push(format!(
                "corpus line {}: trips {} with each {{{{}}}} read as a space",
                row.line, m.rule
            ));
        }
    }
    assert!(
        found.is_empty(),
        "literal catastrophic spellings (break them with {{{{}}}}):\n{}",
        found.join("\n")
    );
}

/// The check above catches what it should. Every probe is built at run time.
#[test]
fn literal_catastrophic_check_catches_a_raw_row() {
    let rf = ["r", "m -r", "f /"].concat();
    assert_eq!(literal_catastrophic(&rf), Some("recursive or forced remove"));
    assert_eq!(
        literal_catastrophic(&format!("deny\tcore\t{rf}")),
        Some("recursive or forced remove")
    );
    assert_eq!(literal_catastrophic("deny\tcore\tr{{}}m -rf /"), None);
    // Right after a token, as after `{{NL}}` (Loom's check misses this).
    let after_nl = ["python3 <<'EOF'{{NL}}", &rf].concat();
    assert_eq!(literal_catastrophic(&after_nl), Some("recursive or forced remove"));
    assert_eq!(literal_catastrophic("x{{NL}}r{{}}m -rf /"), None);
    for raw in [
        ["gh repo de", "lete o/r --yes"].concat(),
        ["mk", "fs.ext4 /dev/sda"].concat(),
        ["d", "d if=/dev/zero o", "f=/dev/sda"].concat(),
        ["gh api -X DE", "LETE repos/o/r"].concat(),
        ["DROP ", "TABLE users"].concat(),
        ["git push --for", "ce origin main"].concat(),
        ["git push --for", "ce-with-lease origin main"].concat(),
        ["git -C x push --for", "ce origin HEAD"].concat(),
    ] {
        assert!(literal_catastrophic(&raw).is_some(), "{raw}");
    }
    let row = |cmd: &str| Row {
        line: 0,
        expect: "deny".into(),
        area: "catastrophic".into(),
        cmd_raw: cmd.into(),
        mounts: String::new(),
        cwd: String::new(),
        env: String::new(),
        status: String::new(),
        source: String::new(),
        config: String::new(),
    };
    let probe = Fixture::new();
    let trips = |cmd: &str| {
        let v = run(&row(cmd), decode_with(cmd, true).unwrap(), &probe);
        v.matches.iter().any(|m| m.tier == Tier::Catastrophic)
    };
    assert!(trips(&rf));
    assert!(!trips("r{{}}m -rf /"));
    assert!(!trips("git push --for{{}}ce origin main"));
}
