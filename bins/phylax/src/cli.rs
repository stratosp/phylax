//! Command-line definition.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Persistence monitor for Arch Linux and CachyOS.
#[derive(Debug, Parser)]
#[command(name = "phylax", version)]
pub struct Cli {
    /// What to do. Without a command, prints this help.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Run the checks in this process instead of asking the daemon.
    #[arg(long, global = true, conflicts_with = "session_bus")]
    pub local: bool,

    /// Ask a daemon on the session bus instead of the system bus (for development).
    #[arg(long, global = true)]
    pub session_bus: bool,

    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    pub json: bool,

    /// Read system files from this directory instead of `/` (for tests only). Affects only
    /// local runs.
    #[arg(long, global = true, hide = true, value_name = "DIR")]
    pub roots: Option<PathBuf>,
}

/// A subcommand.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show whether protection is on, which modules are enabled and when posture last ran.
    Status,
    /// Show the security posture checks.
    Posture {
        /// Show only coverage of ASD's "Hardening Linux workstations and servers" guide:
        /// how many of its recommendations each section has checked.
        #[arg(long)]
        asd: bool,
    },
}
