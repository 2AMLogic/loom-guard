//! loom-guard: the destructive-command guard shared by Loom and Repo Skills.
//!
//! The library is pure: [`evaluate`] takes a [`Request`] and returns a
//! [`Verdict`]. It records nothing. The caller (`loom-daemon`, or the
//! standalone binary) decides what to emit. See `CLAUDE.md` for the rules
//! every change follows, and loom#17177 for the plan.

use serde::{Deserialize, Serialize};

/// What the guard decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

/// How far the parser got with the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    /// Parsed, and every target the rules needed was resolved.
    Understood,
    /// Parsed, but some target could not be resolved (computed path, eval).
    Unresolved,
    /// The parser rejected the command. The verdict is allow.
    Failed,
}

/// One evaluation request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Request {
    /// The Bash command text.
    pub command: String,
    /// The working directory the command runs in.
    #[serde(default)]
    pub cwd: Option<String>,
}

/// The guard's answer, with everything the caller needs to record it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    /// Stable rule id of the rule that decided, if any (see `CLAUDE.md`).
    pub rule: Option<&'static str>,
    /// What a rule in `log` mode would have done, if it fired.
    pub would: Option<Decision>,
    pub parse: ParseStatus,
    /// Reason shown to the agent on ask or deny.
    pub reason: Option<String>,
}

impl Verdict {
    fn allow(parse: ParseStatus) -> Self {
        Verdict {
            decision: Decision::Allow,
            rule: None,
            would: None,
            parse,
            reason: None,
        }
    }
}

/// Evaluate one command. Skeleton: no rules yet, so everything is allowed.
pub fn evaluate(_req: &Request) -> Verdict {
    Verdict::allow(ParseStatus::Understood)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_command_is_allowed() {
        let v = evaluate(&Request::default());
        assert_eq!(v.decision, Decision::Allow);
        assert!(v.rule.is_none());
    }
}
