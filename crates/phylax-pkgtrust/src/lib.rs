//! Package trust: which packages can be trusted, and which package a change came from.
//!
//! Phylax does not analyse PKGBUILDs itself. This crate:
//! - answers "which package owns this file?" from pacman's local database ([`PackageIndex`]);
//! - checks installed files against the checksums pacman recorded ([`verify`]);
//! - tells foreign (AUR or local) packages from repository ones ([`SyncDatabases`]);
//! - detects an installed AUR scanner (aur-scanner or pkgwatch) and reads its verdicts;
//! - compares foreign packages (`pacman -Qm`) with community blocklists of known-malicious
//!   AUR packages (the lists are fetched by the CLI, as the user, opt-in);
//! - attributes persistence events to the package that owns the file, using the pacman
//!   transaction window.
//!
//! Milestone: M2 (provenance helpers start in M1).

mod index;
mod parse;
mod sync;
mod tar;
pub mod transaction;
pub mod verify;

pub use index::{BuildReport, Error, Options, PackageIndex, PackageRef};
pub use sync::{Problem, ProblemKind, SyncDatabases, SyncOptions, SyncPackage};
