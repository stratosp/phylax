//! The persistence monitor end to end (#60): the real `phylaxd` on a session bus, watching a
//! temporary system tree. Needs a session bus, like `daemon.rs`.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use futures_util::StreamExt;
use phylax_dbus::{DAEMON_BUS_NAME, DaemonProxy};
use phylax_store::{EventQuery, Store, Viewer};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn status_kib(pid: u32) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").parse().ok())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_startup_unit_raises_an_event() {
    let Ok(conn) = zbus::Connection::session().await else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    };
    let tree = Tree(std::env::temp_dir().join(format!("phylaxd-e2e-{}", std::process::id())));
    let root = &tree.0;
    let units = root.join("etc/systemd/system");
    for d in [
        &units,
        &root.join("state"),
        &root.join("var/lib/pacman/local"),
        &root.join("usr/share/phylax/rules/persistence"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/bash\n").unwrap();
    fs::write(
        root.join("usr/share/phylax/rules/persistence/startup-entries.yaml"),
        include_str!("../../../rules/persistence/startup-entries.yaml"),
    )
    .unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_phylaxd"))
        .args(["--session-bus", "--roots", root.to_str().unwrap()])
        .args(["--state-dir", root.join("state").to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let daemon = Daemon(child);

    // Wait for the name, then listen.
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    let name = zbus::names::BusName::try_from(DAEMON_BUS_NAME).unwrap();
    for _ in 0..200 {
        if dbus.name_has_owner(name.clone()).await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let proxy = DaemonProxy::new(&conn).await.unwrap();
    let mut raised = proxy.receive_event_raised().await.unwrap();
    println!("idle RSS: {} KiB", status_kib(daemon.0.id()));

    fs::write(units.join("evil.service"), "[Service]\nExecStart=/tmp/x\n").unwrap();
    let signal = tokio::time::timeout(Duration::from_secs(10), raised.next())
        .await
        .expect("no EventRaised")
        .unwrap();
    let args = signal.args().unwrap();
    assert_eq!(args.severity, "high");
    // Broadcast to everyone, so no path at all (T15).
    assert!(!args.summary.contains('/'), "{}", args.summary);
    assert!(
        !args.summary.contains("evil"),
        "no file names on the signal"
    );

    let store = Store::open(root.join("state/state.db")).unwrap();
    let events = store
        .list_events(Viewer::All, &EventQuery::default())
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(u64::try_from(events[0].id).unwrap(), args.id);
    assert_eq!(events[0].record.path, "/etc/systemd/system/evil.service");

    // 1,000 more events, then memory again.
    for n in 0..1000 {
        fs::write(
            units.join(format!("n{n}.service")),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
    }
    let all = EventQuery {
        limit: 1000,
        ..EventQuery::default()
    };
    for _ in 0..600 {
        if store.list_events(Viewer::All, &all).unwrap().len() >= 1000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(store.list_events(Viewer::All, &all).unwrap().len() >= 1000);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let rss = status_kib(daemon.0.id());
    println!("RSS after 1,000 events: {rss} KiB");
    assert!(rss < 25 * 1024, "over the 25 MB budget: {rss} KiB");
}
