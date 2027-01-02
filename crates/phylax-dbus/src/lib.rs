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
//! # Who may call what (M1)
//!
//! The D-Bus policy file, polkit and each method's own check enforce this table. The daemon
//! and the helper identify a caller by its **system bus name** and the uid behind it, never
//! by a PID (T12).
//!
//! | Method or signal | Caller |
//! | --- | --- |
//! | `GetStatus`, `GetPosture`, `RefreshPosture` | any local user (unchanged from M0) |
//! | `ListEvents` | a user sees events about their own files; `wheel` also sees system events |
//! | `EventRaised`, `ProtectionChanged`, `PostureChanged` | broadcast; carries no paths or contents |
//! | `BeginTransaction`, `EndTransaction` | root only, from a pacman hook (T09) |
//! | `Reload`, `UnblockAll` (daemon) | `phylax-actiond` only (it owns [`ACTIOND_BUS_NAME`]) |
//! | `Action.Allow`, `Revert`, `KeepBlocked` | the owner of the event's file; `wheel` for system events; polkit `auth_admin_keep` |
//! | `Action.UnblockAll` | `wheel` only; polkit `auth_admin` |
//!
//! Action methods take **event ids, never paths** (T14). No method or field returns file
//! contents (T16). Sizes are bounded: see [`MAX_LIST_LIMIT`] and the `MAX_*_BYTES` constants
//! (T17).
//!
//! # Wire conventions
//!
//! D-Bus has no optional values, so an absent string is the empty string
//! (see [`PostureItem::fix`]). Timestamps are Unix seconds, with `0` meaning "never".

use serde::{Deserialize, Serialize};
use zbus::zvariant::Type;

mod events;

pub use events::{
    DEFAULT_LIST_LIMIT, EventInfo, MAX_DETAIL_BYTES, MAX_KIND_BYTES, MAX_LIST_LIMIT,
    MAX_PACKAGE_BYTES, MAX_PATH_BYTES, MAX_SEVERITY_BYTES, MAX_STATE_BYTES, MAX_SUMMARY_BYTES,
    MAX_TIER_BYTES, clamp_list_limit, sanitise_text,
};

/// Well-known name `phylaxd` owns on the system bus.
pub const DAEMON_BUS_NAME: &str = "io.github.stratosp.Phylax1";

/// Well-known name `phylax-actiond` owns on the system bus (D-Bus activated).
pub const ACTIOND_BUS_NAME: &str = "io.github.stratosp.Phylax1.Action";

/// Object path of the daemon's main object.
pub const DAEMON_OBJECT_PATH: &str = "/io/github/stratosp/Phylax1";

/// Interface name of the daemon's main object.
pub const DAEMON_INTERFACE: &str = "io.github.stratosp.Phylax1.Daemon";

/// Interface name of the action helper's object (`phylax-actiond`).
pub const ACTION_INTERFACE: &str = "io.github.stratosp.Phylax1.Action";

/// Object path of the action helper's object.
pub const ACTION_OBJECT_PATH: &str = "/io/github/stratosp/Phylax1/Action";

/// [`ActionProxy::allow`] scope: the next matching write only.
pub const SCOPE_ONCE: &str = "once";

/// [`ActionProxy::allow`] scope: every matching write until removed.
pub const SCOPE_ALWAYS: &str = "always";

/// Every valid [`ActionProxy::allow`] scope.
pub const ALLOW_SCOPES: [&str; 2] = [SCOPE_ONCE, SCOPE_ALWAYS];

/// [`StatusInfo::protection_mode`]: BPF-LSM programs are loaded and blocking writes.
pub const PROTECTION_BLOCKING: &str = "blocking";

/// [`StatusInfo::protection_mode`]: BPF-LSM is unavailable; alert-and-revert is used. This is
/// the "alert" mode: `ProtectionChanged` uses the same three names as `GetStatus`.
pub const PROTECTION_FALLBACK: &str = "fallback";

/// [`StatusInfo::protection_mode`]: BPF-LSM programs are loaded and record what they would
/// refuse, but block nothing.
pub const PROTECTION_AUDIT: &str = "audit";
/// [`StatusInfo::protection_mode`]: the persistence monitor is switched off.
pub const PROTECTION_OFF: &str = "off";

/// Every valid [`StatusInfo::protection_mode`] value.
pub const PROTECTION_MODES: [&str; 4] = [
    PROTECTION_BLOCKING,
    PROTECTION_AUDIT,
    PROTECTION_FALLBACK,
    PROTECTION_OFF,
];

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
    default_path = "/io/github/stratosp/Phylax1"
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

    /// Events the caller may see, newest first: those at or after `since` (Unix seconds), at
    /// most `limit` of them (`0` means [`DEFAULT_LIST_LIMIT`], more than [`MAX_LIST_LIMIT`] is
    /// clamped; see [`clamp_list_limit`]). A user sees events about their own files; `wheel`
    /// also sees system events.
    fn list_events(&self, since: u64, limit: u32) -> zbus::Result<Vec<EventInfo>>;

    /// Opens the pacman transaction window. Root only (T09). Fails with
    /// [`ERROR_NOT_AUTHORIZED`] for anyone else.
    fn begin_transaction(&self) -> zbus::Result<()>;

    /// Closes the window. Root only. Fails with [`ERROR_WINDOW_NOT_OPEN`] if none is open.
    fn end_transaction(&self) -> zbus::Result<()>;

    /// Asks the daemon to re-read its allow rules. Only `phylax-actiond` may call it.
    fn reload(&self) -> zbus::Result<()>;

    /// Stops the daemon refusing any write until it next starts (T07). Only `phylax-actiond`
    /// may call it; people use [`ActionProxy::unblock_all`].
    fn unblock_all(&self) -> zbus::Result<()>;

    /// A new event was recorded. Carries no path: fetch the event with `ListEvents`, which
    /// applies the caller's visibility (T15).
    #[zbus(signal)]
    fn event_raised(&self, id: u64, severity: &str, summary: &str) -> zbus::Result<()>;

    /// The protection mode changed. `mode` is one of [`PROTECTION_MODES`]; `reason` is one
    /// plain-language line (for example why BPF-LSM could not load).
    #[zbus(signal)]
    fn protection_changed(&self, mode: &str, reason: &str) -> zbus::Result<()>;
}

/// Client proxy for the action helper (`phylax-actiond`, D-Bus activated, polkit-gated).
///
/// Every method takes an **event id**, never a path (T14): the helper looks the event up in
/// the store and resolves the path itself.
#[zbus::proxy(
    interface = "io.github.stratosp.Phylax1.Action",
    default_service = "io.github.stratosp.Phylax1.Action",
    default_path = "/io/github/stratosp/Phylax1/Action"
)]
pub trait Action {
    /// Allows the write behind an event: `scope` is [`SCOPE_ONCE`] or [`SCOPE_ALWAYS`].
    /// Fails with [`ERROR_UNKNOWN_EVENT`], [`ERROR_ALREADY_RESOLVED`], [`ERROR_NOT_AUTHORIZED`]
    /// or [`ERROR_INVALID_ARGUMENT`] (a scope that is neither).
    fn allow(&self, event_id: u64, scope: &str) -> zbus::Result<()>;

    /// Restores the previous version of the file an event concerns.
    fn revert(&self, event_id: u64) -> zbus::Result<()>;

    /// Keeps a blocked write blocked and records the decision, so it is not asked again.
    fn keep_blocked(&self, event_id: u64) -> zbus::Result<()>;

    /// Switches blocking off until the daemon next starts, for when a block stops updates or
    /// login (T07). Allow rules are kept. `wheel` only.
    fn unblock_all(&self) -> zbus::Result<()>;
}

/// Error name: the caller may not do this.
pub const ERROR_NOT_AUTHORIZED: &str = "io.github.stratosp.Phylax1.Error.NotAuthorized";
/// Error name: no event has this id, or the caller may not see it (the two are not told apart).
pub const ERROR_UNKNOWN_EVENT: &str = "io.github.stratosp.Phylax1.Error.UnknownEvent";
/// Error name: the event was already allowed, reverted or kept blocked.
pub const ERROR_ALREADY_RESOLVED: &str = "io.github.stratosp.Phylax1.Error.AlreadyResolved";
/// Error name: `EndTransaction` without an open window.
pub const ERROR_WINDOW_NOT_OPEN: &str = "io.github.stratosp.Phylax1.Error.WindowNotOpen";
/// Error name: an argument is outside the contract (for example an unknown scope).
pub const ERROR_INVALID_ARGUMENT: &str = "io.github.stratosp.Phylax1.Error.InvalidArgument";

/// The failures a daemon or helper method can return, with their D-Bus error names.
///
/// Servers return these; clients read them from [`zbus::Error::MethodError`] by name, or with
/// [`ContractError::from_zbus`]. Messages are plain language and never contain file contents.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.stratosp.Phylax1.Error")]
pub enum ContractError {
    /// Any other D-Bus failure.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The caller may not do this.
    NotAuthorized(String),
    /// No event has this id, or the caller may not see it.
    UnknownEvent(String),
    /// The event was already resolved.
    AlreadyResolved(String),
    /// No transaction window is open.
    WindowNotOpen(String),
    /// An argument is outside the contract.
    InvalidArgument(String),
}

/// The contract's failure cases, as a client sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// [`ERROR_NOT_AUTHORIZED`].
    NotAuthorized,
    /// [`ERROR_UNKNOWN_EVENT`].
    UnknownEvent,
    /// [`ERROR_ALREADY_RESOLVED`].
    AlreadyResolved,
    /// [`ERROR_WINDOW_NOT_OPEN`].
    WindowNotOpen,
    /// [`ERROR_INVALID_ARGUMENT`].
    InvalidArgument,
}

impl Failure {
    /// Recognises a contract error in a client-side [`zbus::Error`].
    #[must_use]
    pub fn from_zbus(error: &zbus::Error) -> Option<Self> {
        let zbus::Error::MethodError(name, _, _) = error else {
            return None;
        };
        match name.as_str() {
            ERROR_NOT_AUTHORIZED => Some(Self::NotAuthorized),
            ERROR_UNKNOWN_EVENT => Some(Self::UnknownEvent),
            ERROR_ALREADY_RESOLVED => Some(Self::AlreadyResolved),
            ERROR_WINDOW_NOT_OPEN => Some(Self::WindowNotOpen),
            ERROR_INVALID_ARGUMENT => Some(Self::InvalidArgument),
            _ => None,
        }
    }
}
