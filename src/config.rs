//! Guard configuration: environment override, then `.loom/config.json`
//! `guards.<name>`, then the shipped default.
//!
//! Every knob is read under both spellings: Loom's (`LOOM_GUARD_*`,
//! `LOOM_RM_SCOPE`, `LOOM_FORCE_SCOPE`) and Repo Skills' (`REPO_GUARD_*`,
//! `REPO_RM_SCOPE`, `REPO_FORCE_SCOPE`). When both are set, the `REPO_`
//! spelling wins.
//!
//! [`Config::resolve`] is pure (it takes an env lookup and the parsed JSON);
//! [`load_config_json`] is the one file read, for callers that want it.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::rules::Mode;

/// `guards.forceScope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceScope {
    /// Every force op is flagged (the bash default).
    All,
    /// Only force ops on a protected branch (`main`, `master`, the
    /// repository's default branch or `LOOM_DEFAULT_BRANCH`) or on a
    /// detached/unknown target.
    Protected,
    Off,
}

/// A rule family that can be switched off as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    WorktreeIsolation,
    CloudCli,
    RmScope,
    StashScope,
    Sql,
    ReversibleGh,
    PrimaryCheckoutMutation,
    GitReadTree,
    CargoClean,
}

impl Family {
    /// (config key under `guards.`, Loom env, Repo Skills env, default on).
    fn keys(self) -> (&'static str, &'static str, &'static str, bool) {
        match self {
            Family::WorktreeIsolation => (
                "worktreeIsolation",
                "LOOM_GUARD_WORKTREE_ISOLATION",
                "REPO_GUARD_WORKTREE_ISOLATION",
                true,
            ),
            Family::CloudCli => ("cloudCli", "LOOM_GUARD_CLOUD", "REPO_GUARD_CLOUD", true),
            Family::RmScope => ("rmScope", "LOOM_RM_SCOPE", "REPO_RM_SCOPE", true),
            Family::StashScope => {
                ("stashScope", "LOOM_GUARD_STASH_SCOPE", "REPO_GUARD_STASH_SCOPE", true)
            }
            Family::Sql => ("sqlDdl", "LOOM_GUARD_SQL", "REPO_GUARD_SQL", true),
            Family::ReversibleGh => {
                ("reversibleGh", "LOOM_GUARD_REVERSIBLE_GH", "REPO_GUARD_REVERSIBLE_GH", false)
            }
            Family::PrimaryCheckoutMutation => (
                "primaryCheckoutMutation",
                "LOOM_GUARD_PRIMARY_CHECKOUT_MUTATION",
                "REPO_GUARD_PRIMARY_CHECKOUT_MUTATION",
                true,
            ),
            Family::GitReadTree => {
                ("gitReadTree", "LOOM_GUARD_GIT_READ_TREE", "REPO_GUARD_GIT_READ_TREE", true)
            }
            Family::CargoClean => {
                ("cargoCleanScope", "LOOM_GUARD_CARGO_CLEAN", "REPO_GUARD_CARGO_CLEAN", true)
            }
        }
    }

    pub const ALL: [Family; 9] = [
        Family::WorktreeIsolation,
        Family::CloudCli,
        Family::RmScope,
        Family::StashScope,
        Family::Sql,
        Family::ReversibleGh,
        Family::PrimaryCheckoutMutation,
        Family::GitReadTree,
        Family::CargoClean,
    ];
}

/// The resolved configuration one evaluation uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    enabled: HashMap<Family, bool>,
    pub force_scope: ForceScope,
    /// Per-rule mode overrides (`guards.modes.<rule-id>`,
    /// `LOOM_GUARD_MODE_<RULE_ID>`). Catastrophic-tier rules ignore an
    /// override that would weaken them.
    pub modes: HashMap<String, Mode>,
}

impl Default for Config {
    fn default() -> Self {
        Config::resolve(|_| None, None)
    }
}

impl Config {
    /// Whether a family is on.
    pub fn enabled(&self, f: Family) -> bool {
        self.enabled.get(&f).copied().unwrap_or(f.keys().3)
    }

    /// Build from an env lookup and the parsed `.loom/config.json`.
    pub fn resolve(env: impl Fn(&str) -> Option<String>, json: Option<&Value>) -> Config {
        let guards = json.and_then(|j| j.get("guards"));
        let get_env = |loom: &str, repo: &str| env(repo).or_else(|| env(loom));
        let mut enabled = HashMap::new();
        for f in Family::ALL {
            let (key, loom, repo, default) = f.keys();
            let from_env = get_env(loom, repo).and_then(|v| parse_toggle(f, &v));
            let from_json = guards.and_then(|g| g.get(key)).and_then(|v| match v {
                Value::Bool(b) => Some(*b),
                Value::String(s) => parse_toggle(f, s),
                _ => None,
            });
            enabled.insert(f, from_env.or(from_json).unwrap_or(default));
        }
        let force_raw = get_env("LOOM_FORCE_SCOPE", "REPO_FORCE_SCOPE").or_else(|| {
            guards
                .and_then(|g| g.get("forceScope"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        let force_scope = match force_raw.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("protected") => ForceScope::Protected,
            Some("off" | "0" | "false" | "no") => ForceScope::Off,
            _ => ForceScope::All,
        };
        let mut modes = HashMap::new();
        if let Some(Value::Object(m)) = guards.and_then(|g| g.get("modes")) {
            for (k, v) in m {
                if let Some(mode) = v.as_str().and_then(Mode::parse) {
                    modes.insert(k.clone(), mode);
                }
            }
        }
        for rule in crate::rules::RULES {
            let suffix = env_suffix(rule.id);
            let v =
                get_env(&format!("LOOM_GUARD_MODE_{suffix}"), &format!("REPO_GUARD_MODE_{suffix}"));
            if let Some(mode) = v.as_deref().and_then(Mode::parse) {
                modes.insert(rule.id.to_owned(), mode);
            }
        }
        Config {
            enabled,
            force_scope,
            modes,
        }
    }
}

/// `force-op:all` → `FORCE_OP_ALL`.
pub fn env_suffix(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn parse_toggle(f: Family, v: &str) -> Option<bool> {
    let v = v.trim().to_ascii_lowercase();
    if f == Family::RmScope {
        // A string knob: only an explicit opt-out disables it.
        return Some(!matches!(v.as_str(), "off" | "permissive" | "0" | "no" | "false"));
    }
    match v.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Read `<dir>/.loom/config.json`, if it exists and parses.
pub fn load_config_json(dir: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(dir.join(".loom/config.json")).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn precedence_env_repo_then_loom_then_json() {
        let j = json!({"guards": {"cloudCli": false, "stashScope": false, "modes": {"ask:kubectl-delete": "ask"}}});
        let env = |k: &str| match k {
            "LOOM_GUARD_CLOUD" => Some("1".to_owned()),
            "REPO_GUARD_STASH_SCOPE" => Some("1".to_owned()),
            "LOOM_GUARD_STASH_SCOPE" => Some("0".to_owned()),
            _ => None,
        };
        let c = Config::resolve(env, Some(&j));
        assert!(c.enabled(Family::CloudCli));
        assert!(c.enabled(Family::StashScope));
        assert!(!c.enabled(Family::ReversibleGh));
        assert_eq!(c.modes.get("ask:kubectl-delete"), Some(&Mode::Ask));
    }

    #[test]
    fn mode_env_suffix() {
        assert_eq!(env_suffix("force-op:all"), "FORCE_OP_ALL");
        let c = Config::resolve(
            |k| (k == "LOOM_GUARD_MODE_FORCE_OP_ALL").then(|| "deny".to_owned()),
            None,
        );
        assert_eq!(c.modes.get("force-op:all"), Some(&Mode::Deny));
    }
}
