//! D-Bus contract shared by every Phylax process.
//!
//! This crate is the interface between `phylaxd`, `phylax-actiond`, `phylax-notify`, the CLI
//! and the GUI. It holds names, wire types and the client [`DaemonProxy`]; it contains no
//! daemon logic. Conversions from `phylax_core` and `phylax_posture` types live in the crates
//! that own them, so this crate stays small and depends on neither.
//!
//! # Versioning
//!
//! The interface is `io.github.stratosp.Phylax1.Daemon`. Within `Phylax1` changes are
//! additive only: new methods, new signals and new properties may appear, but an existing
//! method, signal or wire type is never changed or removed. Anything incompatible becomes
//! `Phylax2` with its own names. The wire signatures of [`StatusInfo`] and [`PostureItem`] are
//! pinned by a test.
//!
//! # Wire conventions
//!
//! D-Bus has no optional values, so an absent string is the empty string
//! (see [`PostureItem::fix`]). Timestamps are Unix seconds, with `0` meaning "never".

use serde::{Deserialize, Serialize};
use zbus::zvariant::Type;

/// Well-known name `phylaxd` owns on the system bus.
pub const DAEMON_BUS_NAME: &str = "io.github.stratosp.Phylax1";

/// Well-known name `phylax-actiond` owns on the system bus (D-Bus activated).
pub const ACTIOND_BUS_NAME: &str = "io.github.stratosp.Phylax1.Action";

/// Object path of the daemon's main object.
pub const DAEMON_OBJECT_PATH: &str = "/io/github/stratosp/Phylax1";

/// Interface name of the daemon's main object.
pub const DAEMON_INTERFACE: &str = "io.github.stratosp.Phylax1.Daemon";

/// [`StatusInfo::protection_mode`]: BPF-LSM programs are loaded and blocking writes.
pub const PROTECTION_BLOCKING: &str = "blocking";

/// [`StatusInfo::protection_mode`]: BPF-LSM is unavailable; alert-and-revert is used.
pub const PROTECTION_FALLBACK: &str = "fallback";

/// [`StatusInfo::protection_mode`]: the persistence monitor is switched off.
pub const PROTECTION_OFF: &str = "off";

/// Every valid [`StatusInfo::protection_mode`] value.
pub const PROTECTION_MODES: [&str; 3] = [PROTECTION_BLOCKING, PROTECTION_FALLBACK, PROTECTION_OFF];

/// Every valid [`PostureItem::status`] value: the lowercase `Display` strings of
/// `phylax_core::Status`.
pub const STATUS_VALUES: [&str; 5] = ["green", "amber", "red", "info", "unknown"];

/// Overall state of the daemon, returned by `GetStatus`. Wire signature `(ssa(sb)t)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct StatusInfo {
    /// Daemon version, for example `0.0.1`.
    pub version: String,
    /// One of [`PROTECTION_MODES`].
    pub protection_mode: String,
    /// Each module name (`posture`, `persistence`, `package_trust`, `targeted_scans`,
    /// `behaviour`) and whether it is switched on.
    pub modules: Vec<(String, bool)>,
    /// When the posture checks last ran, in Unix seconds; `0` means never.
    pub last_posture_run: u64,
}

/// The result of one posture check, returned by `GetPosture`. Wire signature `(ssssss)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct PostureItem {
    /// Stable check identifier, for example `secure-boot`.
    pub id: String,
    /// Human-readable name of the check.
    pub title: String,
    /// One of [`STATUS_VALUES`].
    pub status: String,
    /// One plain-language line for non-experts.
    pub summary: String,
    /// The technical explanation.
    pub detail: String,
    /// What to do about it; the empty string when there is nothing to do.
    pub fix: String,
}

/// Client proxy for the daemon's main object.
///
/// Defaults to the daemon's bus name, object path and interface, so
/// `DaemonProxy::new(&connection)` is enough on the system bus.
#[zbus::proxy(
    interface = "io.github.stratosp.Phylax1.Daemon",
    default_service = "io.github.stratosp.Phylax1",
    default_path = "/io/github/stratosp/Phylax1",
    gen_blocking = false
)]
pub trait Daemon {
    /// Overall state: version, protection mode, modules and last posture run.
    fn get_status(&self) -> zbus::Result<StatusInfo>;

    /// The latest result of every posture check, in display order.
    fn get_posture(&self) -> zbus::Result<Vec<PostureItem>>;

    /// Re-runs the posture checks. Emits [`posture_changed`](Self::receive_posture_changed)
    /// when the results are ready.
    fn refresh_posture(&self) -> zbus::Result<()>;

    /// Emitted when the posture results have changed.
    #[zbus(signal)]
    fn posture_changed(&self) -> zbus::Result<()>;
}
