//! Command-line definition.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Persistence monitor for Arch Linux and CachyOS.
#[derive(Debug, Parser)]
#[command(name = "phylax-monitor", version)]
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
    /// List what Phylax has seen change in startup locations, or show one event.
    Events {
        /// The event to show in full.
        id: Option<u64>,
        /// Include system events (administrators).
        #[arg(long, conflicts_with = "id")]
        all: bool,
    },
    /// Accept the change or write behind an event. Asks for a password.
    Allow {
        /// The event.
        id: u64,
        /// Just this time (the default).
        #[arg(long)]
        once: bool,
        /// Also from now on, for the same program.
        #[arg(long, conflicts_with = "once")]
        always: bool,
    },
    /// Put back what was there before an event's change.
    Revert {
        /// The event.
        id: u64,
    },
    /// Leave a refused write refused, and stop asking about it.
    Keep {
        /// The event.
        id: u64,
    },
    /// Emergency: switch blocking off until the daemon restarts (administrators).
    #[command(
        long_about = "Emergency: switch blocking off until the daemon restarts, for \
        when a block stops updates or login. Administrators only.\n\n\
        If there is no desktop to ask for a password, use a text console \
        (Ctrl+Alt+F3), log in and run:\n\n  sudo phylax-monitor unblock-all\n\n\
        If that does not work, stop the daemon, which drops all blocking:\n\n  \
        sudo systemctl stop phylaxd\n\n\
        If you cannot log in at all, add systemd.mask=phylaxd.service to the kernel \
        command line in the boot menu, or from a rescue system run:\n\n  \
        systemctl --root=/mnt disable phylaxd.service"
    )]
    UnblockAll,
    /// Tell the daemon that pacman is starting or has finished a transaction.
    #[command(
        hide = true,
        long_about = "Tell the daemon that pacman is starting or has finished a transaction.\n\n\
            Run by Phylax's alpm hooks, not by hand: the daemon refuses anyone but pacman \
            running a hook. Between `begin` and `end`, what the transaction installs is \
            accepted as pacman's, and anything else it changed in startup locations is \
            judged, or put up for review if an unsigned or foreign package's scripts ran.\n\n\
            This command never fails a transaction: if the daemon is not running, or \
            refuses, it prints a warning and exits 0."
    )]
    Txn {
        /// Which end of the transaction this is.
        #[arg(value_enum)]
        step: Step,
    },
}

/// An end of a pacman transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Step {
    /// Before pacman changes anything.
    Begin,
    /// After pacman has finished.
    End,
}
