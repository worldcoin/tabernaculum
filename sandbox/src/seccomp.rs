//! The worker's seccomp policy: a reviewed default that consumers adjust per syscall.
//!
//! Adjustments are code in the measured enclave binary, never runtime input, so the
//! untrusted host cannot widen the policy.

use std::fmt::Write;

/// The reviewed default policy, embedded in the measured binary.
const DEFAULT_POLICY: &str = include_str!("../worker.policy");

/// Entries that hold the sandbox's launch, IPC and process model together.
const LOCKED: [&str; 5] = ["execveat", "getsockname", "getpeername", "clone", "clone3"];

/// An adjustment the policy rejects; reported by [`SeccompPolicyBuilder::build`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SeccompPolicyError {
    /// The entry belongs to the sandbox model and cannot change.
    #[error("seccomp entry {0} is locked")]
    Locked(String),
    /// Not a syscall name.
    #[error("invalid syscall name {0:?}")]
    InvalidSyscall(String),
    /// Empty or multi-line rule.
    #[error("invalid seccomp rule for {0}")]
    InvalidRule(String),
    /// Denying a syscall the policy does not allow, usually a typo.
    #[error("seccomp entry {0} is not in the policy")]
    Unknown(String),
    /// A syscall listed twice.
    #[error("duplicate seccomp entry {0}")]
    Duplicate(String),
}

/// A validated seccomp policy in Minijail's policy syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeccompPolicy {
    rendered: String,
}

impl SeccompPolicy {
    /// The reviewed policy every worker starts from.
    ///
    /// # Panics
    /// Never: the embedded default is checked by this crate's tests.
    #[must_use]
    pub fn default_worker() -> Self {
        Self::builder()
            .build()
            .expect("embedded default seccomp policy is valid")
    }

    /// Starts a builder pre-populated with the reviewed default policy.
    ///
    /// # Panics
    /// Never: the embedded default is checked by this crate's tests.
    #[must_use]
    pub fn builder() -> SeccompPolicyBuilder {
        SeccompPolicyBuilder::parse(DEFAULT_POLICY)
            .expect("embedded default seccomp policy is valid")
    }

    /// The rendered Minijail policy text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }
}

/// Adjusts the reviewed default policy before freezing it into a [`SeccompPolicy`].
#[derive(Clone, Debug)]
pub struct SeccompPolicyBuilder {
    state: Result<Vec<(String, String)>, SeccompPolicyError>,
}

impl SeccompPolicyBuilder {
    /// Adds or replaces one syscall's rule, e.g. `allow("sched_getaffinity", "1")`.
    #[must_use]
    pub fn allow(mut self, syscall: &str, rule: &str) -> Self {
        let Ok(entries) = &mut self.state else {
            return self;
        };
        if let Err(error) = check_change(syscall).and_then(|()| check_rule(syscall, rule)) {
            self.state = Err(error);
            return self;
        }
        match entries.iter_mut().find(|(name, _)| name == syscall) {
            Some(entry) => entry.1 = rule.to_owned(),
            None => entries.push((syscall.to_owned(), rule.to_owned())),
        }
        self
    }

    /// Removes one syscall, so calling it kills the worker.
    #[must_use]
    pub fn deny(mut self, syscall: &str) -> Self {
        let Ok(entries) = &mut self.state else {
            return self;
        };
        if let Err(error) = check_change(syscall) {
            self.state = Err(error);
            return self;
        }
        let before = entries.len();
        entries.retain(|(name, _)| name != syscall);
        if entries.len() == before {
            self.state = Err(SeccompPolicyError::Unknown(syscall.to_owned()));
        }
        self
    }

    /// Validates all adjustments and freezes the policy for Minijail.
    ///
    /// # Errors
    /// Returns the first rejected adjustment.
    pub fn build(self) -> Result<SeccompPolicy, SeccompPolicyError> {
        let entries = self.state?;
        let mut rendered = String::new();
        for (name, rule) in entries {
            let _ = writeln!(rendered, "{name}: {rule}");
        }
        Ok(SeccompPolicy { rendered })
    }

    fn parse(text: &str) -> Result<Self, SeccompPolicyError> {
        let mut entries: Vec<(String, String)> = Vec::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, rule) = line
                .split_once(':')
                .ok_or_else(|| SeccompPolicyError::InvalidRule(line.to_owned()))?;
            let (name, rule) = (name.trim(), rule.trim());
            check_name(name)?;
            check_rule(name, rule)?;
            if entries.iter().any(|(existing, _)| existing == name) {
                return Err(SeccompPolicyError::Duplicate(name.to_owned()));
            }
            entries.push((name.to_owned(), rule.to_owned()));
        }
        Ok(Self { state: Ok(entries) })
    }
}

fn check_change(syscall: &str) -> Result<(), SeccompPolicyError> {
    check_name(syscall)?;
    if LOCKED.contains(&syscall) {
        return Err(SeccompPolicyError::Locked(syscall.to_owned()));
    }
    Ok(())
}

fn check_name(syscall: &str) -> Result<(), SeccompPolicyError> {
    let valid = !syscall.is_empty()
        && syscall
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(SeccompPolicyError::InvalidSyscall(syscall.to_owned()))
    }
}

fn check_rule(syscall: &str, rule: &str) -> Result<(), SeccompPolicyError> {
    if rule.trim().is_empty() || rule.contains(['\n', '\r', '#']) {
        return Err(SeccompPolicyError::InvalidRule(syscall.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_POLICY, SeccompPolicy, SeccompPolicyBuilder, SeccompPolicyError};

    /// Today's rules, comments and blank lines dropped.
    fn default_rules() -> Vec<String> {
        DEFAULT_POLICY
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn the_rendered_default_matches_the_reviewed_policy_rule_for_rule() {
        let policy = SeccompPolicy::default_worker();
        assert_eq!(policy.as_str().lines().collect::<Vec<_>>(), default_rules());
    }

    #[test]
    fn allow_adds_or_replaces_and_deny_removes_single_entries() {
        let policy = SeccompPolicy::builder()
            .allow("sched_setaffinity", "1")
            .allow("getrandom", "1")
            .deny("pause")
            .build()
            .unwrap();
        let lines: Vec<_> = policy.as_str().lines().collect();
        assert!(lines.contains(&"sched_setaffinity: 1"));
        assert!(lines.contains(&"getrandom: 1"));
        assert!(!lines.iter().any(|line| line.starts_with("pause:")));
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("getrandom:"))
                .count(),
            1
        );
        assert_eq!(lines.len(), default_rules().len());
    }

    #[test]
    fn locked_invalid_and_unknown_adjustments_fail_building() {
        for (builder, expected) in [
            (
                SeccompPolicy::builder().allow("execveat", "1"),
                SeccompPolicyError::Locked("execveat".into()),
            ),
            (
                SeccompPolicy::builder().deny("getsockname"),
                SeccompPolicyError::Locked("getsockname".into()),
            ),
            (
                SeccompPolicy::builder().allow("clone3", "1"),
                SeccompPolicyError::Locked("clone3".into()),
            ),
            (
                SeccompPolicy::builder().allow("Read", "1"),
                SeccompPolicyError::InvalidSyscall("Read".into()),
            ),
            (
                SeccompPolicy::builder().allow("read", ""),
                SeccompPolicyError::InvalidRule("read".into()),
            ),
            (
                SeccompPolicy::builder().allow("read", "1\nexecve: 1"),
                SeccompPolicyError::InvalidRule("read".into()),
            ),
            (
                SeccompPolicy::builder().deny("sched_setafinity"),
                SeccompPolicyError::Unknown("sched_setafinity".into()),
            ),
        ] {
            assert_eq!(builder.build(), Err(expected));
        }
    }

    #[test]
    fn the_first_rejected_adjustment_is_kept() {
        let builder = SeccompPolicy::builder()
            .allow("execveat", "1")
            .deny("missing");
        assert_eq!(
            builder.build(),
            Err(SeccompPolicyError::Locked("execveat".into()))
        );
    }

    #[test]
    fn parsing_rejects_duplicates_and_malformed_lines() {
        assert_eq!(
            SeccompPolicyBuilder::parse("read: 1\nread: 1\n").unwrap_err(),
            SeccompPolicyError::Duplicate("read".into())
        );
        assert!(SeccompPolicyBuilder::parse("read 1\n").is_err());
    }
}
