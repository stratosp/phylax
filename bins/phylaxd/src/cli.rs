//! Command-line definition.

use std::path::PathBuf;

use clap::Parser;

/// Phylax core daemon: runs the posture checks and answers D-Bus clients.
#[derive(Debug, Parser)]
#[command(name = "phylaxd", version)]
pub struct Args {
    /// Configuration file. Defaults to /etc/phylax/phylax.toml; a missing file means defaults.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Directory for the state database. Must exist. Defaults to /var/lib/phylax.
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    /// Own the daemon's name on the session bus instead of the system bus (development and
    /// CI only).
    #[arg(long)]
    pub session_bus: bool,

    /// Read system files from this directory instead of `/` (for tests only). Moves the
    /// default config and state paths under it too.
    #[arg(long, hide = true, value_name = "DIR")]
    pub roots: Option<PathBuf>,

    /// Seconds between posture re-runs (for tests only; the default is one day).
    #[arg(
        long,
        hide = true,
        value_name = "SECONDS",
        default_value_t = 86_400,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub interval_secs: u64,
}
