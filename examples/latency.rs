//! Cold-process latency of the hook binary over the parity corpus.
//!
//! Each sample spawns a fresh `loom-guard` process, writes one corpus row's
//! hook JSON to its stdin and waits for it to exit: the same wall time a
//! `PreToolUse` hook costs, process start included (the budget in
//! `CLAUDE.md`: p99 ≤ 5 ms on a Linux fleet host). The same is measured for
//! `/usr/bin/true` (or `true` on PATH) as the floor process start costs.
//!
//! The fixture tree (`.git` dirs and worktree `.git` files, no `git` needed)
//! is built under the temp dir so the repo probe does real `stat`s.
//!
//! Usage (build the binary first, release profile):
//!   cargo build --release && cargo run --release --example latency -- [passes] [binary]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

fn decode(s: &str, fx: &Path) -> Option<String> {
    let p = |rel: &str| fx.join(rel).to_string_lossy().into_owned();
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
            "PLAIN" => out.extend_from_slice(p("plain").as_bytes()),
            "REPO" => out.extend_from_slice(p("repo").as_bytes()),
            "WT" => out.extend_from_slice(p("repo/.loom/worktrees/issue-1").as_bytes()),
            "PEER" => out.extend_from_slice(p("repo/.loom/worktrees/issue-2").as_bytes()),
            "OUT" => out.extend_from_slice(p("out").as_bytes()),
            "GONE" => out.extend_from_slice(p("gone").as_bytes()),
            "HOME" => out.extend_from_slice(p("home").as_bytes()),
            t if t.starts_with("X:") && t.len() == 4 => {
                out.push(u8::from_str_radix(&t[2..], 16).ok()?)
            }
            _ => return None,
        }
    }
    out.extend_from_slice(rest.as_bytes());
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn build_fixture(fx: &Path) -> std::io::Result<()> {
    for repo in ["plain", "repo"] {
        let g = fx.join(repo).join(".git");
        std::fs::create_dir_all(g.join("refs/heads"))?;
        std::fs::write(g.join("HEAD"), "ref: refs/heads/main\n")?;
    }
    for wt in ["issue-1", "issue-2"] {
        let dir = fx.join("repo/.loom/worktrees").join(wt);
        let gd = fx.join("repo/.git/worktrees").join(wt);
        std::fs::create_dir_all(dir.join("src"))?;
        std::fs::create_dir_all(&gd)?;
        std::fs::write(gd.join("HEAD"), format!("ref: refs/heads/feature/{wt}\n"))?;
        std::fs::write(dir.join(".git"), format!("gitdir: {}\n", gd.display()))?;
    }
    std::fs::create_dir_all(fx.join("out"))?;
    Ok(())
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i]
}

fn measure(bin: &Path, cases: &[(String, String)], passes: usize) -> Vec<f64> {
    let mut ms = Vec::with_capacity(cases.len() * passes);
    for _ in 0..passes {
        for (cmd, cwd) in cases {
            let json = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd})
                .to_string();
            let t = Instant::now();
            let mut child = Command::new(bin)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn");
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(json.as_bytes());
            }
            let _ = child.wait();
            ms.push(t.elapsed().as_secs_f64() * 1e3);
        }
    }
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    ms
}

fn main() {
    let mut args = std::env::args().skip(1);
    let passes: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(3);
    let bin: PathBuf = args.next().map(PathBuf::from).unwrap_or_else(|| {
        let exe = std::env::current_exe().expect("exe");
        // target/<profile>/examples/latency → target/<profile>/loom-guard
        exe.parent()
            .and_then(Path::parent)
            .expect("profile dir")
            .join("loom-guard")
    });
    assert!(
        bin.exists(),
        "binary not found: {} (cargo build --release first)",
        bin.display()
    );

    let fx = std::env::temp_dir().join(format!("loom-guard-latency-{}", std::process::id()));
    build_fixture(&fx).expect("fixture");
    let corpus = include_str!("../tests/corpus/guard-engine-compat-corpus.tsv");
    let mut cases = Vec::new();
    for line in corpus.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let Some(cmd) = f.get(2).and_then(|c| decode(c, &fx)) else {
            continue;
        };
        let cwd = match f.get(4).copied().unwrap_or("") {
            "main-checkout" => "repo",
            "worktree" => "repo/.loom/worktrees/issue-1",
            "peer-worktree" => "repo/.loom/worktrees/issue-2",
            "outside" => "out",
            _ => "plain",
        };
        cases.push((cmd, fx.join(cwd).to_string_lossy().into_owned()));
    }

    let guard = measure(&bin, &cases, passes);
    let true_bin = ["/usr/bin/true", "/bin/true"]
        .iter()
        .map(Path::new)
        .find(|p| p.exists());
    println!("corpus rows: {}  passes: {passes}  samples: {}", cases.len(), guard.len());
    println!("platform: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    println!(
        "loom-guard  p50 {:.2} ms  p90 {:.2} ms  p99 {:.2} ms  max {:.2} ms",
        pct(&guard, 0.5),
        pct(&guard, 0.9),
        pct(&guard, 0.99),
        guard[guard.len() - 1]
    );
    if let Some(t) = true_bin {
        let base = measure(t, &cases, passes);
        println!(
            "true (floor) p50 {:.2} ms  p90 {:.2} ms  p99 {:.2} ms  max {:.2} ms",
            pct(&base, 0.5),
            pct(&base, 0.9),
            pct(&base, 0.99),
            base[base.len() - 1]
        );
    }
    let _ = std::fs::remove_dir_all(&fx);
}
