//! Core types shared across Phylax: severities, posture status and (from M0) the
//! configuration model, event model and rules engine.

pub mod config;
pub mod parse;
pub mod paths;
pub mod roles;
pub mod roots;
pub mod rules;
pub mod users;

use std::fmt;

/// Phylax version, taken from the workspace manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How serious an event is. Ordered from least to most serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Recorded only; no notification.
    Info,
    /// Worth a look; notification without urgency.
    Low,
    /// Likely unwanted; notification.
    Medium,
    /// Typical of malware persistence; urgent notification.
    High,
    /// Almost never legitimate (for example any change to `ld.so.preload`).
    Critical,
}

impl Severity {
    /// The lowercase name used in rules, logs and D-Bus replies.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The severity named `name` (lowercase, as [`Severity::as_str`] writes it).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::Info,
            Self::Low,
            Self::Medium,
            Self::High,
            Self::Critical,
        ]
        .into_iter()
        .find(|s| s.as_str() == name)
    }
}

/// Traffic-light result of a posture check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Fine as it is.
    Green,
    /// Should be looked at.
    Amber,
    /// Needs action.
    Red,
    /// Shown for information; no judgement.
    Info,
    /// The check could not determine the state.
    Unknown,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Green => "green",
            Self::Amber => "amber",
            Self::Red => "red",
            Self::Info => "info",
            Self::Unknown => "unknown",
        };
        f.pad(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn status_displays_lowercase() {
        assert_eq!(Status::Amber.to_string(), "amber");
    }
}
