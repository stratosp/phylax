//! Phylax core daemon: always on, read-only, no network. Exports the `Phylax1` D-Bus interface,
//! runs the posture checks at start-up, on request and once a day, and keeps their history in
//! `state.db`.
//!
//! Milestone: M0. The persistence monitor, baseline and events arrive with M1.

mod block;
mod bpf;
mod cli;
mod engine;
mod events;
mod monitor;
mod refusals;
mod service;
mod transaction;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{Receiver as RefreshReceiver, Sender as RefreshSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use phylax_core::config::{Config, Watch};
use phylax_core::roots::Roots;
use phylax_dbus::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH, PROTECTION_AUDIT, PROTECTION_FALLBACK};
use phylax_sensors::watch::{Options, Scope, Target, Watcher};
use phylax_store::Store;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tracing::{error, info, warn};
use zbus::connection;
use zbus::object_server::SignalEmitter;

use block::BlockGate;
use bpf::hooks::Records;
use bpf::refresh::Refresh;
use cli::Args;
use engine::Engine;
use events::Events;
use monitor::{Monitor, Notice};
use phylax_bpf_abi::mode;
use refusals::{Locations, Recorder};
use service::Service;
use transaction::{PacmanGate, Window};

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

    // The monitor is best effort: without it the posture checks still run.
    let (notice_tx, notices) = mpsc::channel(256);
    let (refresh_tx, refresh_rx) = std::sync::mpsc::channel();
    let monitor = if config.modules.persistence {
        start_monitor(&roots, &config, &state_dir, &notice_tx, &refresh_tx)
            .map_err(|e| warn!("the persistence monitor is off: {e}"))
            .ok()
    } else {
        None
    };

    let events = Events::open(&roots, &db_path)
        .map_err(|e| format!("cannot open {}: {e}", db_path.display()))?;
    let timeout =
        Duration::from_secs(60 * u64::from(config.transaction.timeout_minutes.clamp(1, 120)));
    let gate = Arc::new(PacmanGate::default());
    let installed_tx = refresh_tx.clone();
    let blocking = Arc::new(BlockGate::default());
    let unblocking = blocking.clone();
    let window_setup = monitor.as_ref().map(|p| {
        let monitor = p.monitor.clone();
        (
            monitor,
            notice_tx.clone(),
            refresh_tx,
            gate.clone(),
            timeout,
        )
    });
    let service_roots = roots.clone();
    let protection = monitor
        .is_some()
        .then(|| (roots.clone(), config.watch.clone(), state_dir.clone()));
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
    // With a monitor, changes are at least reported; the programs may improve on that.
    let (protection_tx, protection_rx) = mpsc::channel(4);
    if let Some((roots, watch, state_dir)) = protection {
        engine.set_protection(PROTECTION_FALLBACK);
        // Its own thread, not the runtime's: checking programs takes a while, and shutting
        // down must not wait for it.
        let announce = notice_tx.clone();
        std::thread::spawn(move || {
            protect(
                &roots,
                &watch,
                &state_dir,
                &protection_tx,
                &refresh_rx,
                announce,
                (&gate, installed_tx, &blocking),
            );
        });
    }

    runtime.block_on(serve(
        engine,
        Interface {
            events,
            roots: service_roots,
            window: window_setup,
            unblocking,
        },
        args.session_bus,
        Duration::from_secs(args.interval_secs),
        monitor,
        Incoming {
            notices,
            protection: protection_rx,
        },
    ))
}

/// The thread that owns the kernel programs: loads them, then waits for reasons to bring
/// their maps up to date. It ends when nothing can ask any more, which detaches them.
fn protect(
    roots: &Roots,
    watch: &Watch,
    state_dir: &Path,
    out: &mpsc::Sender<(&'static str, String)>,
    asked: &RefreshReceiver<Refresh>,
    announce: mpsc::Sender<Notice>,
    handles: (&Arc<PacmanGate>, RefreshSender<Refresh>, &BlockGate),
) {
    let (gate, installed, blocking) = handles;
    let mut protection = match bpf::start::attach(roots, watch, state_dir) {
        Ok(protection) => protection,
        Err(reason) => {
            let _ = out.blocking_send((PROTECTION_FALLBACK, reason));
            return;
        }
    };
    if let Some((records, places)) = protection.take_records()
        && let Err(e) = record(roots, state_dir, records, places, announce)
    {
        warn!("what would be blocked is not recorded: {e}");
    }
    gate.connect(protection.pacman_switch());
    if let Err(e) = blocking.connect(mode::AUDIT, protection.mode_switch()) {
        warn!("cannot stop the kernel programs refusing: {e}");
    }
    // Kept for as long as requests are served.
    let _log = follow_pacman_log(roots, gate, installed)
        .map_err(|e| warn!("programs installed by an update are listed only at its end: {e}"))
        .ok();
    let reason = "the kernel programs are recording; nothing is blocked".to_owned();
    let _ = out.blocking_send((PROTECTION_AUDIT, reason));
    while let Ok(mut what) = asked.recv() {
        // Several requests that arrived meanwhile are one piece of work.
        for more in asked.try_iter() {
            what = what.max(more);
        }
        protection.refresh(what);
    }
}

/// Asks for the programs of just-installed packages each time pacman writes to its log during
/// a transaction (issue #137). The wait is short: a package's install script runs right after
/// its log line.
fn follow_pacman_log(
    roots: &Roots,
    gate: &Arc<PacmanGate>,
    refresh: RefreshSender<Refresh>,
) -> std::io::Result<Watcher> {
    let log = Target::new(roots.var.join(bpf::start::PACMAN_LOG), Scope::File);
    let options = Options {
        debounce: Duration::from_millis(5),
        max_age: Duration::from_millis(20),
        ..Options::default()
    };
    let gate = gate.clone();
    Watcher::start(vec![log], options, move |_| {
        if gate.is_open() {
            let _ = refresh.send(Refresh::Installed);
        }
    })
}

/// Starts the thread that turns what the programs report into events: recording reads files
/// and writes the database.
fn record(
    roots: &Roots,
    state_dir: &Path,
    records: Records,
    places: Arc<Mutex<Locations>>,
    announce: mpsc::Sender<Notice>,
) -> Result<(), String> {
    let recorder = Recorder::open(roots, state_dir)?;
    std::thread::spawn(move || {
        if let Err(e) = refusals::serve(records, recorder, &places, &announce) {
            warn!("no longer recording what would be blocked: {e}");
        }
    });
    Ok(())
}

/// What reaches the serving loop from other threads.
struct Incoming {
    notices: mpsc::Receiver<Notice>,
    /// The mode changed, with why.
    protection: mpsc::Receiver<(&'static str, String)>,
}

/// What the transaction window is made from, and how long one may stay open.
type WindowSetup = (
    Arc<Mutex<Monitor>>,
    mpsc::Sender<Notice>,
    RefreshSender<Refresh>,
    Arc<PacmanGate>,
    Duration,
);

/// What the D-Bus object is made from, besides the engine.
struct Interface {
    events: Events,
    roots: Roots,
    /// For the transaction window; `None` when the persistence monitor is off.
    window: Option<WindowSetup>,
    unblocking: Arc<BlockGate>,
}

/// The watcher, and the monitor its changes go to.
struct Persistence {
    monitor: Arc<Mutex<Monitor>>,
    _watcher: Watcher,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Starts watching, then looks at everything once: what changed while the daemon was down
/// becomes events, and nothing written between the two is missed.
fn start_monitor(
    roots: &Roots,
    config: &Config,
    state_dir: &std::path::Path,
    notices: &mpsc::Sender<Notice>,
    refresh: &RefreshSender<Refresh>,
) -> Result<Persistence, String> {
    let (monitor, rules) = Monitor::new(roots, &config.watch, state_dir)?;
    for p in &rules.problems {
        warn!("rule file {}: {}", p.file.display(), p.message);
    }
    info!("{} persistence rules loaded", rules.loaded);
    let targets = monitor.targets();
    let monitor = Arc::new(Mutex::new(monitor));
    // Held until the first scan is done, so reports wait for it.
    let mut first = monitor.lock().unwrap_or_else(PoisonError::into_inner);
    let watcher = {
        let monitor = monitor.clone();
        let notices = notices.clone();
        let refresh = refresh.clone();
        Watcher::start(targets, Options::default(), move |report| {
            // A replaced file has a new identity. Nobody listens when the programs are off.
            let _ = refresh.send(Refresh::Watch);
            let found = monitor
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .report(report, now());
            for n in found {
                // A full channel only loses the announcement; the event is stored.
                let _ = notices.try_send(n);
            }
        })
        .map_err(|e| format!("cannot watch for changes: {e}"))?
    };
    for n in first.scan(now()) {
        let _ = notices.try_send(n);
    }
    drop(first);
    info!("watching {} directories", watcher.watch_count());
    Ok(Persistence {
        monitor,
        _watcher: watcher,
    })
}

/// Owns the bus name, serves requests and re-runs the checks every `period`, until SIGTERM or
/// SIGINT.
async fn serve(
    engine: Arc<Engine>,
    interface: Interface,
    session_bus: bool,
    period: Duration,
    persistence: Option<Persistence>,
    mut incoming: Incoming,
) -> Result<(), String> {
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
    let Interface {
        events,
        roots,
        window,
        unblocking,
    } = interface;
    let window = window.map(|(monitor, notices, refresh, gate, timeout)| {
        let window = Window::new(monitor, notices, refresh, gate, timeout);
        window.resume(now());
        window
    });
    // zbus records the first error while the builder is chained and returns it from build().
    let conn = builder
        .name(DAEMON_BUS_NAME)
        .serve_at(
            DAEMON_OBJECT_PATH,
            Service::new(engine.clone(), events, roots, window, unblocking),
        )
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
            // A closed channel (monitor off) disables this branch.
            Some(n) = incoming.notices.recv() => notify_event(&conn, &n).await,
            Some((mode, reason)) = incoming.protection.recv() => {
                info!("protection: {mode}: {reason}");
                engine.set_protection(mode);
                notify_protection(&conn, mode, &reason).await;
            }
            _ = timer.tick() => {
                if let Some(p) = &persistence {
                    p.monitor.lock().unwrap_or_else(PoisonError::into_inner).prune(now());
                }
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
    drop(persistence);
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

/// Emits `ProtectionChanged`; a failure is logged, not fatal.
async fn notify_protection(conn: &zbus::Connection, mode: &str, reason: &str) {
    let result = match SignalEmitter::new(conn, DAEMON_OBJECT_PATH) {
        Ok(emitter) => Service::protection_changed(&emitter, mode, reason).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        warn!("cannot emit ProtectionChanged: {e}");
    }
}

/// Emits `EventRaised`; a failure is logged, not fatal.
async fn notify_event(conn: &zbus::Connection, n: &Notice) {
    let result = match SignalEmitter::new(conn, DAEMON_OBJECT_PATH) {
        Ok(emitter) => Service::event_raised(&emitter, n.id, n.severity, &n.title).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        warn!("cannot emit EventRaised: {e}");
    }
}
