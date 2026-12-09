//! Phylax core daemon: always on, read-only, no network. Exports the `Phylax1` D-Bus interface,
//! runs the posture checks at start-up, on request and once a day, and keeps their history in
//! `state.db`.
//!
//! Milestone: M0. The persistence monitor, baseline and events arrive with M1.

mod cli;
mod engine;
mod service;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::Parser;
use phylax_core::config::Config;
use phylax_core::roots::Roots;
use phylax_dbus::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use phylax_store::Store;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tracing::{error, info, warn};
use zbus::connection;
use zbus::object_server::SignalEmitter;

use cli::Args;
use engine::Engine;
use service::Service;

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e) => {
            // Help and --version print to stdout and succeed; real errors are usage errors.
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 2 } else { 0 });
        }
    };
    init_logging();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            error!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Logs to stderr, which systemd sends to the journal. `PHYLAXD_LOG` raises or lowers the
/// level (`error`, `warn`, `info`, `debug`, `trace`).
fn init_logging() {
    let level = std::env::var("PHYLAXD_LOG")
        .ok()
        .and_then(|v| v.parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_ansi(false)
        .without_time()
        .with_writer(std::io::stderr)
        .init();
}

fn run(args: Args) -> Result<(), String> {
    let roots = args
        .roots
        .as_deref()
        .map_or_else(Roots::default, Roots::under);
    let config_path = args
        .config
        .unwrap_or_else(|| roots.etc.join("phylax/phylax.toml"));
    // A bad configuration stops the daemon rather than silently running on defaults.
    let config = Config::load(&config_path).map_err(|e| e.to_string())?;

    let state_dir: PathBuf = args
        .state_dir
        .unwrap_or_else(|| roots.var.join("lib/phylax"));
    if !state_dir.is_dir() {
        return Err(format!(
            "state directory {} does not exist; create it first (systemd's StateDirectory= does)",
            state_dir.display()
        ));
    }
    let db_path = state_dir.join("state.db");
    let store =
        Store::open(&db_path).map_err(|e| format!("cannot open {}: {e}", db_path.display()))?;

    let engine = Arc::new(Engine::new(roots, config, store));
    if engine.posture_enabled() {
        engine
            .run_posture(SystemTime::now())
            .map_err(|e| format!("start-up posture run failed: {e}"))?;
        info!("posture checks ran at start-up");
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    runtime.block_on(serve(
        engine,
        args.session_bus,
        Duration::from_secs(args.interval_secs),
    ))
}

/// Owns the bus name, serves requests and re-runs the checks every `period`, until SIGTERM or
/// SIGINT.
async fn serve(engine: Arc<Engine>, session_bus: bool, period: Duration) -> Result<(), String> {
    let mut term =
        signal(SignalKind::terminate()).map_err(|e| format!("cannot handle SIGTERM: {e}"))?;
    let mut int =
        signal(SignalKind::interrupt()).map_err(|e| format!("cannot handle SIGINT: {e}"))?;

    let bus = if session_bus { "session" } else { "system" };
    let builder = if session_bus {
        connection::Builder::session()
    } else {
        connection::Builder::system()
    };
    let conn = builder
        .and_then(|b| b.name(DAEMON_BUS_NAME))
        .and_then(|b| b.serve_at(DAEMON_OBJECT_PATH, Service::new(engine.clone())))
        .map_err(|e| format!("cannot set up the {bus} bus connection: {e}"))?
        .build()
        .await
        .map_err(|e| format!("cannot own {DAEMON_BUS_NAME} on the {bus} bus: {e}"))?;
    info!("ready on the {bus} bus as {DAEMON_BUS_NAME}");
    if engine.posture_enabled() {
        notify_changed(&conn).await;
    }

    // A timer future, not a loop that wakes up: the process sleeps until the next tick.
    let mut timer = interval_at(Instant::now() + period, period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = timer.tick() => {
                if engine.posture_enabled() {
                    match engine.run_posture(SystemTime::now()) {
                        Ok(_) => {
                            info!("scheduled posture run finished");
                            notify_changed(&conn).await;
                        }
                        Err(e) => warn!("scheduled posture run failed: {e}"),
                    }
                }
            }
            _ = term.recv() => { info!("received SIGTERM"); break; }
            _ = int.recv() => { info!("received SIGINT"); break; }
        }
    }
    info!("shutting down");
    drop(conn);
    Ok(())
}

/// Emits `PostureChanged`; a failure is logged, not fatal.
async fn notify_changed(conn: &zbus::Connection) {
    let result = match SignalEmitter::new(conn, DAEMON_OBJECT_PATH) {
        Ok(emitter) => Service::posture_changed(&emitter).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        warn!("cannot emit PostureChanged: {e}");
    }
}
