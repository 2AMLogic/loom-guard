//! What the guard needs to know about the git checkout a path is in.
//!
//! This is the only filesystem access evaluation makes: a few `stat`s walking
//! up from a path and reading local Git metadata. A lease that might expect
//! a null object ID also needs the object format from the common Git config.
//! No `git` process is spawned (the bash guard's `git rev-parse` calls were a large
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

/// Ref metadata for a push, which can run with or without a worktree.
pub struct PushRepo {
    pub branch: Option<String>,
    pub default_branch: Option<String>,
    /// Full object ID width in hex digits, when the format is known.
    pub oid_hex_len: Option<usize>,
    /// Absent on a checkout-only probe, which models short names as branches.
    refs: Option<PushRefs>,
}

impl PushRepo {
    pub fn new(
        branch: Option<String>,
        default_branch: Option<String>,
        oid_hex_len: Option<usize>,
    ) -> Self {
        Self {
            branch,
            default_branch,
            oid_hex_len,
            refs: None,
        }
    }

    /// The full local ref named by a source-only push operand. A real ref
    /// named HEAD wins over the HEAD pseudoref, and @ expands to HEAD.
    /// Ok(None) means a detached HEAD; an unresolved source is Err.
    pub(crate) fn source_ref(&self, source: &str) -> Result<Option<String>, ()> {
        let head = matches!(source, "HEAD" | "@");
        if let Some(refs) = &self.refs {
            let name = if head { "HEAD" } else { source };
            if let Some(full_ref) = refs.lookup(name)? {
                return Ok(Some(full_ref));
            }
            if !head {
                return Err(());
            }
        }
        if head {
            Ok(self.branch.as_ref().map(|b| format!("refs/heads/{b}")))
        } else {
            modeled_source_ref(source).map(Some).ok_or(())
        }
    }

    fn from_directory(dir: &Path, read_oid_width: bool) -> Option<Self> {
        // Git recognizes a Git directory by HEAD, objects and refs. Linked
        // worktrees keep the last two in their common directory.
        if !valid_head(&dir.join("HEAD")) {
            return None;
        }
        let commondir = dir.join("commondir");
        let common = match fs::metadata(&commondir) {
            Ok(meta) if meta.is_file() => dir.join(fs::read_to_string(commondir).ok()?.trim_end()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => dir.to_path_buf(),
            _ => return None,
        };
        if !common.join("objects").is_dir() || !common.join("refs").is_dir() {
            return None;
        }
        let refs = PushRefs { common };
        Some(Self {
            branch: read_branch(&dir.join("HEAD"))
                .and_then(|b| refs.resolve_symbolic(format!("refs/heads/{b}")))
                .and_then(|r| r.strip_prefix("refs/heads/").map(str::to_owned)),
            default_branch: read_default_branch(&refs.common),
            oid_hex_len: read_oid_width.then(|| oid_hex_len(&refs.common)).flatten(),
            refs: Some(refs),
        })
    }
}

impl From<RepoInfo> for PushRepo {
    fn from(info: RepoInfo) -> Self {
        Self::new(info.branch, info.default_branch, Some(40))
    }
}

/// Refs in the common Git directory, including packed refs. Do not use a
/// fabricated branch name when a short source actually names a tag.
struct PushRefs {
    common: PathBuf,
}

impl PushRefs {
    /// Match local refnames as Git does, including the shorthand namespaces
    /// even when the operand itself starts with refs/. Multiple candidates
    /// are uncertain; only a single resolved ref can reserve a destination.
    fn lookup(&self, source: &str) -> Result<Option<String>, ()> {
        if !valid_ref_path(source) {
            return Err(());
        }
        let mut names = Vec::new();
        if source.starts_with("refs/") {
            names.push(source.to_owned());
        }
        names.extend([
            format!("refs/{source}"),
            format!("refs/heads/{source}"),
            format!("refs/tags/{source}"),
            format!("refs/remotes/{source}"),
            format!("refs/remotes/{source}/HEAD"),
        ]);
        let packed_path = self.common.join("packed-refs");
        let packed = match fs::metadata(&packed_path) {
            Ok(meta) if meta.is_file() => fs::read_to_string(packed_path).map_err(|_| ())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            _ => return Err(()),
        };
        let mut found = None;
        for name in names {
            let loose = match fs::symlink_metadata(self.common.join(&name)) {
                Ok(meta) => meta.is_file() || meta.is_symlink(),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    false
                }
                Err(_) => return Err(()),
            };
            let present = loose
                || packed
                    .lines()
                    .any(|line| line.split_once(' ').is_some_and(|(_, r)| r == name));
            if present && found.replace(name).is_some() {
                return Err(());
            }
        }
        match found {
            Some(name) => self.resolve_symbolic(name).map(Some).ok_or(()),
            None => Ok(None),
        }
    }

    fn resolve_symbolic(&self, mut name: String) -> Option<String> {
        // Follow symbolic refs, bounded by Git's symbolic-ref depth limit.
        for _ in 0..5 {
            if !name.starts_with("refs/") || !valid_ref_path(&name) {
                return None;
            }
            let path = self.common.join(&name);
            if let Ok(link) = fs::read_link(&path) {
                if let Some(target) = link.to_str().filter(|r| r.starts_with("refs/")) {
                    name = target.to_owned();
                    continue;
                }
            }
            match fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {}
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(name),
                Err(_) => return None,
            }
            match fs::read_to_string(path) {
                Ok(text) => match text.strip_prefix("ref:") {
                    Some(target) => {
                        let target = target.trim();
                        if !target.starts_with("refs/") || !valid_ref_path(target) {
                            return None;
                        }
                        name = target.to_owned();
                    }
                    None if matches!(text.trim().len(), 40 | 64)
                        && text.trim().bytes().all(|b| b.is_ascii_hexdigit()) =>
                    {
                        return Some(name);
                    }
                    None => return None,
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(name),
                Err(_) => return None,
            }
        }
        None
    }
}

/// Only read within the ref namespace, even for untrusted operand text.
fn valid_ref_path(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && !name.contains("@{")
        && !name
            .chars()
            .any(|c| c.is_control() || " ~^:?*[\\".contains(c))
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// The abstract probes do not model individual refs. Preserve their branch
/// model and recognize explicitly qualified ref namespaces.
pub(crate) fn modeled_source_ref(source: &str) -> Option<String> {
    if !valid_ref_path(source) || matches!(source, "HEAD" | "@") {
        return None;
    }
    if source.starts_with("refs/") {
        Some(source.to_owned())
    } else if ["heads/", "tags/", "remotes/"]
        .iter()
        .any(|p| source.starts_with(p))
    {
        Some(format!("refs/{source}"))
    } else {
        Some(format!("refs/heads/{source}"))
    }
}

/// Answers "which checkout is this path in?".
pub trait RepoProbe {
    /// `path` is absolute and lexically normalized; it need not exist. The
    /// returned `toplevel` and `primary` are physical paths, whatever way
    /// `path` is spelled.
    fn repo_of(&self, path: &str) -> Option<RepoInfo>;

    /// Ref metadata for the repository Git discovers at `path`. Checkout-only
    /// probes model a SHA-1 repository unless they supply another format.
    /// The caller only requests an OID width for a possible null lease expectation.
    fn push_repo(&self, path: &str, _read_oid_width: bool) -> Option<PushRepo> {
        self.repo_of(path).map(Into::into)
    }

    /// Ref metadata from an explicitly selected Git directory. This must
    /// inspect that directory itself, without searching its ancestors.
    fn push_repo_from_git_dir(&self, _path: &str, _read_oid_width: bool) -> Option<PushRepo> {
        None
    }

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
        let git = GitDir::discover(&self.physical(path))?;
        let top = git.root.to_string_lossy().into_owned();
        // <primary>/.git/worktrees/<name> → <primary>
        let primary = if git.linked {
            git.dir.parent()?.parent()?.parent()?
        } else {
            &git.root
        };
        Some(RepoInfo {
            branch: read_branch(&git.dir.join("HEAD")),
            default_branch: read_default_branch(&primary.join(".git")),
            primary: primary.to_string_lossy().into_owned(),
            managed_worktrees: has_managed_worktrees(primary),
            is_primary: !git.linked,
            toplevel: top,
        })
    }

    fn push_repo(&self, path: &str, read_oid_width: bool) -> Option<PushRepo> {
        for root in Path::new(&self.physical(path)).ancestors() {
            let dotgit = root.join(".git");
            if dotgit.is_file() {
                // An invalid gitfile stops Git discovery.
                return self.push_repo_from_git_dir(dotgit.to_str()?, read_oid_width);
            }
            if let Some(repo) = PushRepo::from_directory(&dotgit, read_oid_width) {
                return Some(repo);
            }
            if let Some(repo) = PushRepo::from_directory(root, read_oid_width) {
                return Some(repo);
            }
        }
        None
    }

    fn push_repo_from_git_dir(&self, path: &str, read_oid_width: bool) -> Option<PushRepo> {
        let path = Path::new(path);
        if path.is_file() {
            let pointer = fs::read_to_string(path).ok()?;
            let dir = path.parent()?.join(pointer.strip_prefix("gitdir:")?.trim());
            PushRepo::from_directory(&dir, read_oid_width)
        } else {
            PushRepo::from_directory(path, read_oid_width)
        }
    }
}

struct GitDir {
    root: PathBuf,
    dir: PathBuf,
    linked: bool,
}

impl GitDir {
    fn discover(physical: &str) -> Option<Self> {
        for root in Path::new(physical).ancestors() {
            let dotgit = root.join(".git");
            if let Ok(meta) = fs::symlink_metadata(&dotgit) {
                let linked = !meta.is_dir();
                let dir = if linked {
                    let pointer = fs::read_to_string(dotgit).ok()?;
                    root.join(pointer.strip_prefix("gitdir:")?.trim())
                } else {
                    dotgit
                };
                return Some(Self {
                    root: root.into(),
                    dir,
                    linked,
                });
            }
        }
        None
    }
}

fn valid_head(path: &Path) -> bool {
    path.is_file()
        && fs::read_to_string(path).is_ok_and(|s| {
            let head = s.trim_end();
            head.strip_prefix("ref:")
                .is_some_and(|r| r.trim_start().starts_with("refs/"))
                || (matches!(head.len(), 40 | 64) && head.bytes().all(|c| c.is_ascii_hexdigit()))
        })
}

fn oid_hex_len(common: &Path) -> Option<usize> {
    // Git reads the repository format from the common config itself, without
    // following includes. SHA-1 is the default when no format is declared.
    let path = common.join("config");
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(40),
        _ => return None,
    }
    let bytes = fs::read(path).ok()?;
    config_oid_hex_len(&String::from_utf8_lossy(&bytes))
}

fn config_oid_hex_len(config: &str) -> Option<usize> {
    let mut extensions = false;
    let mut width = Some(40);
    let mut logical = String::new();
    let mut quoted = false;
    for part in config.trim_start_matches('\u{feff}').lines() {
        // A trailing unescaped backslash continues a value across lines.
        // Comments end a line even if the comment itself ends in a backslash.
        let mut escaped = false;
        for c in part.chars() {
            if escaped {
                logical.push('\\');
                logical.push(c);
                escaped = false;
            } else {
                match c {
                    '\\' => escaped = true,
                    '#' | ';' if !quoted => break,
                    '"' => {
                        quoted = !quoted;
                        logical.push(c);
                    }
                    _ => logical.push(c),
                }
            }
        }
        if escaped {
            continue;
        }
        let mut assignment = logical.trim_start();
        if let Some(header) = assignment.strip_prefix('[') {
            let (name, rest) = header.split_once(']')?;
            extensions = name.eq_ignore_ascii_case("extensions");
            assignment = rest.trim_start();
        }
        if extensions {
            if let Some((key, value)) = assignment.split_once('=') {
                if key.trim_end().eq_ignore_ascii_case("objectformat") {
                    width = match value.trim().replace('"', "").as_str() {
                        "sha1" => Some(40),
                        "sha256" => Some(64),
                        _ => None,
                    };
                }
            }
        }
        logical.clear();
    }
    width
}

fn read_branch(head: &Path) -> Option<String> {
    let s = fs::read_to_string(head).ok()?;
    s.trim()
        .strip_prefix("ref:")?
        .trim_start()
        .strip_prefix("refs/heads/")
        .map(str::to_owned)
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

/// `path` is `dir` or below it.
pub fn is_within(path: &str, dir: &str) -> bool {
    path == dir || (dir == "/" && path.starts_with('/')) || path.starts_with(&format!("{dir}/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn object_format_comes_from_the_extensions_section() {
        assert_eq!(config_oid_hex_len("[remote \"extensions\"]\nobjectFormat = sha256"), Some(40));
        assert_eq!(config_oid_hex_len("[EXTENSIONS] objectFormat = \"sha256\" # note"), Some(64));
        assert_eq!(
            config_oid_hex_len("# comment\\\n[extensions]\nobjectformat = sha\\\n256"),
            Some(64)
        );
        assert_eq!(config_oid_hex_len("[extensions]\nobjectformat=unknown"), None);
    }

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
