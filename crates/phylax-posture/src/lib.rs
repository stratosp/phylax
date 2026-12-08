//! Posture checks: small, fast functions that each return a traffic-light status, a
//! one-line detail and a suggested fix.
//!
//! Checks read the system directly where that is cheaper than spawning a tool (see the
//! "integrate or absorb" table in `docs/ARCHITECTURE.md`). Every check takes its
//! filesystem roots from a [`Roots`] value (`phylax_core::roots`) so tests can point it at fixture directories.
//!
//! Milestone: M0. Implemented so far: Secure Boot.

use phylax_core::Status;
use phylax_core::roots::Roots;

pub mod secure_boot;

/// The outcome of one posture check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Stable identifier, for example `secure-boot`.
    pub id: &'static str,
    /// Human-readable name.
    pub title: &'static str,
    /// Traffic-light status.
    pub status: Status,
    /// One line explaining the status.
    pub detail: String,
    /// What to do about it, when there is something to do.
    pub fix: Option<String>,
}

/// Runs every implemented check against the given roots.
#[must_use]
pub fn run_all(roots: &Roots) -> Vec<CheckResult> {
    vec![secure_boot::check(roots)]
}
