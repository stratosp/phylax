//! Posture checks: small, fast functions that each return a traffic-light status, a
//! plain-language summary, a technical detail and a suggested fix.
//!
//! Checks read the system directly where that is cheaper than spawning a tool (see the
//! "integrate or absorb" table in `docs/ARCHITECTURE.md`). Every check takes its
//! filesystem roots, its configuration and the current time from a [`Context`], so tests
//! can point it at fixture directories and a fixed clock. `CHECKS.md` explains how to add
//! one.
//!
//! Milestone: M0. Implemented so far: Secure Boot, BPF-LSM, disk encryption, snapshots, network listeners, SSH keys, Flatpak access, companion tools, system updates.

use std::fmt::Display;
use std::time::SystemTime;

use phylax_core::Status;
use phylax_core::config::Config;
use phylax_core::roots::Roots;

pub use references::{Reference, Strategy};

pub mod asd;
pub mod bpf_lsm;
pub mod companions;
pub mod disk_encryption;
pub mod flatpak;
pub mod listeners;
pub mod references;
pub mod secure_boot;
pub mod snapshots;
pub mod ssh_keys;
mod text;
mod time;
pub mod updates;
mod users;

/// Everything a check may read: where the system lives, how the user configured Phylax and
/// what time it is. Injected so tests control all three.
#[derive(Debug, Clone)]
pub struct Context {
    /// Filesystem roots; tests use [`Roots::under`].
    pub roots: Roots,
    /// The loaded configuration (thresholds, allow lists).
    pub config: Config,
    /// The current time. Time-based checks must use this, never `SystemTime::now()`.
    pub now: SystemTime,
}

impl Context {
    /// A context for the given roots and configuration, with `now` set to the real clock.
    #[must_use]
    pub fn new(roots: Roots, config: Config) -> Self {
        Self {
            roots,
            config,
            now: SystemTime::now(),
        }
    }
}

/// One posture check.
///
/// A check must never panic. Anything that goes wrong while reading the system is reported
/// as [`Status::Unknown`] with the error in `detail`; [`CheckResult::from_outcome`] does
/// that mapping for a check that works with `Result` internally.
pub trait Check {
    /// Stable identifier, for example `secure-boot`. Unique across the registry.
    fn id(&self) -> &'static str;
    /// Human-readable name.
    fn title(&self) -> &'static str;
    /// The guidance this check supports (ISM controls, ASD hardening sections, Essential Eight
    /// strategies). Required, so a new check cannot skip it: return `&[]` with a comment
    /// saying why if nothing applies.
    fn references(&self) -> &'static [Reference];
    /// Runs the check against `ctx`.
    fn run(&self, ctx: &Context) -> CheckResult;
}

/// The outcome of one posture check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Stable identifier, for example `secure-boot`.
    pub id: &'static str,
    /// Human-readable name.
    pub title: &'static str,
    /// Traffic-light status.
    pub status: Status,
    /// One plain-language line a non-expert can act on (ADR 0004, decision 1).
    pub summary: String,
    /// The technical explanation: what was read and what it said.
    pub detail: String,
    /// What to do about it, when there is something to do.
    pub fix: Option<String>,
}

impl CheckResult {
    /// A result without a fix.
    #[must_use]
    pub fn new(
        id: &'static str,
        title: &'static str,
        status: Status,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            title,
            status,
            summary: summary.into(),
            detail: detail.into(),
            fix: None,
        }
    }

    /// Adds a suggested fix.
    #[must_use]
    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }

    /// The result for a check that could not determine its state: [`Status::Unknown`], with
    /// `detail` saying why.
    #[must_use]
    pub fn unknown(check: &dyn Check, detail: impl Into<String>) -> Self {
        Self::new(
            check.id(),
            check.title(),
            Status::Unknown,
            format!("Phylax could not check: {}.", check.title()),
            detail,
        )
    }

    /// Passes a successful outcome through and turns an error into [`CheckResult::unknown`]
    /// carrying the error's message.
    #[must_use]
    pub fn from_outcome<E: Display>(check: &dyn Check, outcome: Result<Self, E>) -> Self {
        outcome.unwrap_or_else(|e| Self::unknown(check, e.to_string()))
    }
}

/// Every check, in the fixed order they are displayed. Add new checks here.
#[must_use]
pub fn registry() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(secure_boot::SecureBoot),
        Box::new(bpf_lsm::BpfLsm),
        Box::new(disk_encryption::DiskEncryption),
        Box::new(snapshots::Snapshots),
        Box::new(listeners::Listeners),
        Box::new(ssh_keys::SshKeys),
        Box::new(flatpak::Flatpak),
        Box::new(companions::Companions),
        Box::new(updates::Updates),
    ]
}

/// The references of the check with id `id`, or an empty slice if there is no such check.
#[must_use]
pub fn references_for(id: &str) -> &'static [Reference] {
    registry()
        .iter()
        .find(|c| c.id() == id)
        .map_or(&[], |c| c.references())
}

/// Runs the given checks in order.
#[must_use]
pub fn run_checks(checks: &[Box<dyn Check>], ctx: &Context) -> Vec<CheckResult> {
    checks.iter().map(|c| c.run(ctx)).collect()
}

/// Runs every registered check against `ctx`, in display order.
#[must_use]
pub fn run_all(ctx: &Context) -> Vec<CheckResult> {
    run_checks(&registry(), ctx)
}
