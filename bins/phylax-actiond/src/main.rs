//! Privileged action helper, D-Bus activated: the only Phylax process that may change the
//! system, and it asks polkit first (threats T12, T13, T14). Exits after 60 seconds idle.
//!
//! Milestone: M1. Revert and Keep blocked (#72), Allow (#75) and Unblock all (#79) work;
//! nothing is blocked yet, so Unblock all has nothing to detach until the loader (#68).

mod allow;
mod authz;
mod fsops;
mod idle;
mod polkit;
mod revert;
mod service;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use phylax_core::roots::Roots;
use phylax_dbus::{ACTION_OBJECT_PATH, ACTIOND_BUS_NAME};
use tokio::signal::unix::{SignalKind, signal};
use zbus::connection;

use idle::Activity;
use service::Service;

#[derive(Parser)]
#[command(version, about = "Phylax privileged action helper (started by D-Bus)")]
struct Args {
    /// Use the session bus instead of the system bus (for tests).
    #[arg(long, hide = true)]
    session_bus: bool,
    /// Read the system from under this directory (for tests).
    #[arg(long, hide = true)]
    roots: Option<PathBuf>,
    /// Where `state.db` is.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Exit after this many seconds without a call.
    #[arg(long, default_value_t = 60)]
    idle_secs: u64,
}

fn main() -> ExitCode {
    // The helper's own child, doing one change as the file's owner.
    if std::env::args().nth(1).as_deref() == Some(revert::CHILD_ARGUMENT) {
        revert::child();
        return ExitCode::SUCCESS;
    }
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .without_time()
        .with_writer(std::io::stderr)
        .init();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))
        .and_then(|runtime| runtime.block_on(serve(args)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            tracing::error!("{message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(args: Args) -> Result<(), String> {
    let roots = args
        .roots
        .as_deref()
        .map_or_else(Roots::default, Roots::under);
    let state_dir = args
        .state_dir
        .unwrap_or_else(|| roots.var.join("lib/phylax"));
    let mut term =
        signal(SignalKind::terminate()).map_err(|e| format!("cannot handle SIGTERM: {e}"))?;
    let activity = Activity::new();
    let service = Service::new(roots, state_dir.join("state.db"), activity.clone());
    let builder = if args.session_bus {
        connection::Builder::session()
    } else {
        connection::Builder::system()
    };
    let conn = builder
        .serve_at(ACTION_OBJECT_PATH, service)
        .name(ACTIOND_BUS_NAME)
        .build()
        .await
        .map_err(|e| format!("cannot own {ACTIOND_BUS_NAME}: {e}"))?;
    let limit = Duration::from_secs(args.idle_secs);
    tokio::select! {
        () = activity.idle_for(limit) => tracing::info!("idle; exiting"),
        _ = term.recv() => tracing::info!("received SIGTERM"),
    }
    // Give the name up first, so later calls start a fresh helper, then let a call that had
    // already arrived finish.
    if let Err(e) = conn.release_name(ACTIOND_BUS_NAME).await {
        tracing::warn!("cannot release the bus name: {e}");
    }
    activity.idle_for(Duration::from_millis(200)).await;
    Ok(())
}
