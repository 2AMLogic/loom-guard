//! What the guard needs to know about the git checkout a path is in.
//!
//! This is the only filesystem access evaluation makes: a few `stat`s walking
//! up from a path, and reading the small `.git` / `HEAD` files. No `git`
//! process is spawned (the bash guard's `git rev-parse` calls were a large
//! share of its latency). Callers can supply their own [`RepoProbe`], which is
//! how the tests run without a disk fixture.

use std::fs;
use std::path::{Path, PathBuf};

/// The checkout a path lies in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInfo {
    /// Toplevel of the checkout containing the path (a worktree's own root
    /// for a linked worktree). A physical path (symlinks resolved), unlike
    /// the operands a command spells: compare through `RepoProbe::physical`.
    pub toplevel: String,
    /// Toplevel of the primary checkout (equal to `toplevel` there). Physical,
    /// like `toplevel`.
    pub primary: String,
    /// Whether `toplevel` is the primary checkout.
    pub is_primary: bool,
    /// The primary checkout has Loom-managed worktrees (`.loom/worktrees/*`).
    pub managed_worktrees: bool,
    /// Current branch of this checkout, if `HEAD` names one.
    pub branch: Option<String>,
    /// The repository's default branch, from `refs/remotes/origin/HEAD`
    /// when that is set (`None`: fall back to `main`/`master`).
    pub default_branch: Option<String>,
}

impl RepoInfo {
    /// Whether `branch` is the default branch: `origin/HEAD`'s target when
    /// known, else `main` or `master`.
    pub fn is_default(&self, branch: &str) -> bool {
        match &self.default_branch {
            Some(d) => branch == d,
            None => branch == "main" || branch == "master",
        }
    }
}

/// Answers "which checkout is this path in?".
pub trait RepoProbe {
    /// `path` is absolute and lexically normalized; it need not exist. The
    /// returned `toplevel` and `primary` are physical paths, whatever way
    /// `path` is spelled.
    fn repo_of(&self, path: &str) -> Option<RepoInfo>;

    /// Whether `path` exists (used to tell `git checkout <path>` from
    /// `git checkout <branch>`, and a file operand of `sed -i ''` from a
    /// script word).
    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    /// `path` with the symlinks in its deepest existing ancestor resolved, as
    /// the kernel would resolve it when the command runs. Whatever follows
    /// that ancestor (a file about to be created) is kept as spelled. A path
    /// nothing of which can be resolved comes back unchanged: never a guess.
    fn physical(&self, path: &str) -> String {
        path.to_owned()
    }

    /// Whether `path` is a directory the process can enter: a `cd` to it
    /// would succeed. Asking for `path/.` lets the kernel answer for this
    /// process's own credentials: the lookup needs search permission on
    /// every directory in the path, as `chdir` does, and fails on anything
    /// that is not a directory (`/dev/null`) or cannot be searched.
    fn enterable(&self, path: &str) -> bool {
        fs::metadata(Path::new(path).join(".")).is_ok()
    }

    /// Whether the final component names a symlink, without following it.
    fn is_symlink(&self, path: &str) -> bool {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink())
    }
}

/// The real probe: reads the filesystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsProbe;

impl RepoProbe for FsProbe {
    fn physical(&self, path: &str) -> String {
        // One `realpath` for an existing path; a write target that does not
        // exist yet costs one more per missing component.
        let mut tail: Vec<&str> = Vec::new();
        let mut cur = path;
        loop {
            if let Ok(real) = fs::canonicalize(cur) {
                let mut out = real.to_string_lossy().into_owned();
                for seg in tail.iter().rev() {
                    if !out.ends_with('/') {
                        out.push('/');
                    }
                    out.push_str(seg);
                }
                return out;
            }
            match cur.rsplit_once('/') {
                Some((head, seg)) if !seg.is_empty() => {
                    tail.push(seg);
                    cur = if head.is_empty() { "/" } else { head };
                }
                _ => return path.to_owned(),
            }
        }
    }

    fn repo_of(&self, path: &str) -> Option<RepoInfo> {
        let physical = self.physical(path);
        let mut cur = Path::new(&physical);
        loop {
            let dotgit = cur.join(".git");
            if let Ok(meta) = fs::symlink_metadata(&dotgit) {
                let top = cur.to_string_lossy().into_owned();
                if meta.is_dir() {
                    return Some(RepoInfo {
                        branch: read_branch(&dotgit.join("HEAD")),
                        managed_worktrees: has_managed_worktrees(cur),
                        default_branch: read_default_branch(&dotgit),
                        primary: top.clone(),
                        is_primary: true,
                        toplevel: top,
                    });
                }
                // A linked worktree: `.git` is a file `gitdir: <common>/worktrees/<name>`.
                let gitdir = fs::read_to_string(&dotgit).ok()?;
                let gitdir = gitdir.strip_prefix("gitdir:")?.trim();
                let gitdir = if Path::new(gitdir).is_absolute() {
                    Path::new(gitdir).to_path_buf()
                } else {
                    cur.join(gitdir)
                };
                let branch = read_branch(&gitdir.join("HEAD"));
                // <primary>/.git/worktrees/<name> → <primary>
                let primary_path = gitdir.parent()?.parent()?.parent()?;
                let primary = primary_path.to_string_lossy().into_owned();
                return Some(RepoInfo {
                    toplevel: top,
                    managed_worktrees: has_managed_worktrees(primary_path),
                    default_branch: read_default_branch(&primary_path.join(".git")),
                    primary,
                    is_primary: false,
                    branch,
                });
            }
            cur = cur.parent()?;
        }
    }
}

fn read_branch(head: &Path) -> Option<String> {
    let s = fs::read_to_string(head).ok()?;
    s.trim().strip_prefix("ref: refs/heads/").map(str::to_owned)
}

fn read_default_branch(common_dir: &Path) -> Option<String> {
    let s = fs::read_to_string(common_dir.join("refs/remotes/origin/HEAD")).ok()?;
    s.trim()
        .strip_prefix("ref: refs/remotes/origin/")
        .filter(|b| !b.is_empty())
        .map(str::to_owned)
}

fn has_managed_worktrees(primary: &Path) -> bool {
    fs::read_dir(primary.join(".loom/worktrees"))
        .map(|mut d| d.any(|e| e.is_ok_and(|e| e.path().is_dir())))
        .unwrap_or(false)
}

/// Lexical normalization of an absolute path: collapse `//`, `.` and `..`,
/// drop a trailing slash. No symlink resolution.
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let mut out = String::with_capacity(path.len());
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Join `rel` onto absolute `base` and normalize. An absolute `rel` wins.
pub fn join(base: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        normalize(rel)
    } else {
        normalize(&format!("{base}/{rel}"))
    }
}

/// Join a path to its base while retaining components the kernel must resolve.
pub(crate) fn absolute_operand(base: Option<&str>, path: &str) -> Option<String> {
    if path.is_empty() {
        None
    } else if path.starts_with('/') {
        Some(path.to_owned())
    } else {
        Some(format!("{}/{path}", base?.trim_end_matches('/')))
    }
}

/// Resolve each `..` from the directory it leaves, following links in that
/// prefix. The final component is left for the caller to inspect or follow.
pub(crate) fn resolve_parents(
    path: &str,
    enterable: impl Fn(&str) -> bool,
    physical: impl Fn(&str) -> String,
) -> Option<String> {
    let root = Path::new("/");
    let mut resolved = PathBuf::from(root);
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if resolved != root {
                    let dir = resolved.to_str()?;
                    if !enterable(dir) {
                        return None;
                    }
                    resolved = physical(dir).into();
                    resolved.pop();
                }
            }
            name => resolved.push(name),
        }
    }
    resolved.into_os_string().into_string().ok()
}

/// `path` is `dir` or below it.
pub fn is_within(path: &str, dir: &str) -> bool {
    path == dir || (dir == "/" && path.starts_with('/')) || path.starts_with(&format!("{dir}/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn default_branch_comes_from_origin_head() {
        let dir = std::env::temp_dir().join(format!("loom-guard-repo-{}", std::process::id()));
        let refs = dir.join(".git/refs/remotes/origin");
        fs::create_dir_all(&refs).unwrap();
        fs::write(dir.join(".git/HEAD"), "ref: refs/heads/trunk\n").unwrap();
        let top = dir.to_string_lossy().into_owned();

        let info = FsProbe.repo_of(&top).unwrap();
        assert_eq!(info.default_branch, None);
        assert!(info.is_default("main") && info.is_default("master"));

        fs::write(refs.join("HEAD"), "ref: refs/remotes/origin/trunk\n").unwrap();
        let info = FsProbe.repo_of(&top).unwrap();
        assert_eq!(info.default_branch.as_deref(), Some("trunk"));
        assert!(info.is_default("trunk") && !info.is_default("main"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enterable_is_a_directory_the_process_can_search() {
        let dir = std::env::temp_dir().join(format!("loom-guard-enter-{}", std::process::id()));
        fs::create_dir_all(dir.join("d")).unwrap();
        fs::write(dir.join("f"), "x").unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();

        assert!(FsProbe.enterable(&p("d")));
        assert!(FsProbe.enterable("/"));
        // Exists, but not a directory.
        assert!(FsProbe.exists("/dev/null") && !FsProbe.enterable("/dev/null"));
        assert!(!FsProbe.enterable(&p("f")));
        assert!(!FsProbe.enterable(&p("missing")));
        // A directory without search permission: root enters it, the
        // session's user does not. Ask the kernel which one this process is.
        let locked = p("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(FsProbe.exists(&locked));
        assert_eq!(FsProbe.enterable(&locked), fs::read_dir(&locked).is_ok());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(FsProbe.enterable(&locked));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn normalizes() {
        assert_eq!(normalize("/a//b/./c/.."), "/a/b");
        assert_eq!(normalize("/tmp/.."), "/");
        assert_eq!(normalize("/../../etc"), "/etc");
        assert_eq!(join("/a/b", "../c"), "/a/c");
        assert_eq!(join("/a", "/x/"), "/x");
        assert!(is_within("/a/b", "/a"));
        assert!(!is_within("/ab", "/a"));
    }
}
