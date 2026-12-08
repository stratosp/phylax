//! D-Bus contract shared by every Phylax process.
//!
//! This crate is written first: it is the interface between `phylaxd`, `phylax-actiond`,
//! `phylax-notify`, the CLI and the GUI. Method and signal definitions are added in M0.

/// Well-known name `phylaxd` owns on the system bus.
pub const DAEMON_BUS_NAME: &str = "io.github.stratosp.Phylax1";

/// Well-known name `phylax-actiond` owns on the system bus (D-Bus activated).
pub const ACTIOND_BUS_NAME: &str = "io.github.stratosp.Phylax1.Action";

/// Object path of the daemon's main object.
pub const DAEMON_OBJECT_PATH: &str = "/io/github/stratosp/Phylax1";

/// Interface name of the daemon's main object.
pub const DAEMON_INTERFACE: &str = "io.github.stratosp.Phylax1.Daemon";
