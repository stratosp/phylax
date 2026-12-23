//! End-to-end tests of the running daemon: start the real `phylaxd` on a session bus with
//! fixture roots and a temporary state directory, and call it through `DaemonProxy`.
//!
//! These need a session bus. Run `dbus-run-session -- cargo test -p phylaxd`. Without one they
//! are skipped, unless `PHYLAX_REQUIRE_BUS` is set (CI sets it), in which case they fail.
//! Everything is one test, run in order, because only one process may own the daemon's bus
//! name at a time.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use phylax_dbus::{DAEMON_BUS_NAME, DaemonProxy, PostureItem};
use phylax_store::Store;

/// Start-up resident memory allowed. A release build, which is what ships, must meet the M0
/// exit criterion of 15 MB. A debug build is larger only because its code is not optimised,
/// so it is held to the 25 MB hard rule of AGENTS.md instead. CI runs both.
const RSS_LIMIT_KB: u64 = if cfg!(debug_assertions) {
    25 * 1024
} else {
    15 * 1024
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A fresh temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylaxd-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every file under `dir`, relative, for "nothing else was written" checks.
fn files_under(dir: &Path) -> BTreeSet<PathBuf> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                out.insert(p.strip_prefix(base).unwrap().to_path_buf());
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, &mut out);
    out
}

/// A running daemon process, killed on drop if a test fails half way.
struct Daemon {
    child: Child,
}

impl Daemon {
    fn start(fixture_name: &str, state: &Path, extra: &[&str]) -> Self {
        let root = fixture(fixture_name);
        let child = Command::new(env!("CARGO_BIN_EXE_phylaxd"))
            .args(["--session-bus", "--roots", root.to_str().unwrap()])
            .args(["--state-dir", state.to_str().unwrap()])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start phylaxd");
        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends SIGTERM and waits (up to 10 s) for the exit status and the log.
    fn terminate(mut self) -> (ExitStatus, String) {
        let killed = Command::new("kill")
            .args(["-TERM", &self.pid().to_string()])
            .status()
            .expect("run kill");
        assert!(killed.success());
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "phylaxd did not exit after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut log = String::new();
        std::io::Read::read_to_string(self.child.stderr.as_mut().unwrap(), &mut log).unwrap();
        (status, log)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resident memory of a process in kB, from `/proc/<pid>/status`.
fn vm_rss_kb(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .expect("VmRSS line");
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

async fn name_has_owner(conn: &zbus::Connection) -> bool {
    zbus::fdo::DBusProxy::new(conn)
        .await
        .unwrap()
        .name_has_owner(DAEMON_BUS_NAME.try_into().unwrap())
        .await
        .unwrap()
}

/// Waits (up to 10 s) for the daemon to own its bus name, failing early if it exits.
async fn wait_for_name(conn: &zbus::Connection, daemon: &mut Daemon) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !name_has_owner(conn).await {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            panic!("phylaxd exited before owning its name: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "phylaxd never owned {DAEMON_BUS_NAME}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn next_signal(stream: &mut (impl StreamExt + Unpin), within: Duration) -> bool {
    tokio::time::timeout(within, stream.next())
        .await
        .is_ok_and(|s| s.is_some())
}

/// All three methods, the signal, memory, SIGTERM and what was written.
async fn serves_stays_small_and_shuts_down(client: &zbus::Connection) {
    let state = TempDir::new("state");
    let root = fixture("configured");
    let root_files_before = files_under(&root);
    let started = unix_now();
    let mut daemon = Daemon::start("configured", &state.0, &[]);
    wait_for_name(client, &mut daemon).await;
    let proxy = DaemonProxy::new(client).await.unwrap();

    let status = proxy.get_status().await.unwrap();
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        status.protection_mode, "fallback",
        "the fixture has no BPF-LSM, so changes are only reported"
    );
    let modules: Vec<(&str, bool)> = status
        .modules
        .iter()
        .map(|(n, on)| (n.as_str(), *on))
        .collect();
    assert_eq!(
        modules,
        [
            ("posture", true),
            ("persistence", true),
            ("package_trust", false),
            ("targeted_scans", true),
            ("behaviour", true),
        ],
        "modules come from the fixture's phylax.toml"
    );
    assert!(
        status.last_posture_run >= started,
        "the daemon ran the checks at start-up: {} < {started}",
        status.last_posture_run
    );

    let posture = proxy.get_posture().await.unwrap();
    assert_eq!(
        posture.len(),
        phylax_posture::registry().len(),
        "{posture:?}"
    );
    assert_eq!(posture[0].id, "secure-boot");
    assert_eq!(posture[0].title, "Secure Boot");
    assert_eq!(posture[0].status, "green");
    assert_ne!(posture[0].summary, "");
    assert_eq!(posture[0].fix, "");

    let mut changed = proxy.receive_posture_changed().await.unwrap();
    proxy.refresh_posture().await.unwrap();
    assert!(
        next_signal(&mut changed, Duration::from_secs(5)).await,
        "PostureChanged after RefreshPosture"
    );

    let rss = vm_rss_kb(daemon.pid());
    eprintln!("phylaxd VmRSS after start-up: {rss} kB (limit {RSS_LIMIT_KB} kB)");
    assert!(
        rss < RSS_LIMIT_KB,
        "VmRSS {rss} kB is above the {RSS_LIMIT_KB} kB budget"
    );

    let (exit, log) = daemon.terminate();
    assert!(exit.success(), "clean exit on SIGTERM, got {exit}: {log}");
    assert!(log.contains("shutting down"), "{log}");
    assert!(
        !name_has_owner(client).await,
        "the bus name is released on shutdown"
    );

    let written: Vec<String> = files_under(&state.0)
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert!(
        written.iter().all(|n| n.starts_with("state.db")),
        "only the database files in the state dir: {written:?}"
    );
    assert_eq!(
        files_under(&root),
        root_files_before,
        "the fixture roots are never written"
    );

    // The results were stored where the store crate expects them.
    let store = Store::open(state.0.join("state.db")).unwrap();
    let (ts, rows) = store.latest_posture().unwrap().expect("a stored run");
    assert!(ts >= started);
    assert_eq!(rows.len(), phylax_posture::registry().len());
    assert_eq!(
        (rows[0].check_id.as_str(), rows[0].status.as_str()),
        ("secure-boot", "green")
    );
    drop(store);
}

/// The daily timer re-runs the checks and emits `PostureChanged` (sped up).
async fn timer_reruns_the_checks(client: &zbus::Connection) {
    let state = TempDir::new("timer");
    let mut daemon = Daemon::start("default", &state.0, &["--interval-secs", "1"]);
    wait_for_name(client, &mut daemon).await;
    let proxy = DaemonProxy::new(client).await.unwrap();
    let mut changed = proxy.receive_posture_changed().await.unwrap();
    // The start-up signal may or may not arrive after we subscribe; two signals within 8 s
    // can only happen if the timer fired.
    assert!(next_signal(&mut changed, Duration::from_secs(8)).await);
    assert!(
        next_signal(&mut changed, Duration::from_secs(8)).await,
        "the timer emits PostureChanged on its own"
    );
    let (exit, _) = daemon.terminate();
    assert!(exit.success());
}

/// With the posture module off nothing is checked or stored.
async fn posture_module_off(client: &zbus::Connection) {
    let state = TempDir::new("noposture");
    let mut daemon = Daemon::start("no-posture", &state.0, &[]);
    wait_for_name(client, &mut daemon).await;
    let proxy = DaemonProxy::new(client).await.unwrap();
    assert_eq!(
        proxy.get_posture().await.unwrap(),
        Vec::<PostureItem>::new()
    );
    let status = proxy.get_status().await.unwrap();
    assert_eq!(status.last_posture_run, 0, "never ran");
    assert!(status.modules.contains(&("posture".to_owned(), false)));
    let (exit, _) = daemon.terminate();
    assert!(exit.success());
}

#[tokio::test]
async fn the_daemon_serves_the_interface_stays_small_and_shuts_down_cleanly() {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "no session bus; run under `dbus-run-session`"
        );
        eprintln!("skipped: no session bus (run under `dbus-run-session`)");
        return;
    }
    let client = zbus::Connection::session().await.unwrap();
    serves_stays_small_and_shuts_down(&client).await;
    timer_reruns_the_checks(&client).await;
    posture_module_off(&client).await;
}
