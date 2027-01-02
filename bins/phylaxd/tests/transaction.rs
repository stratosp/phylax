//! The transaction window over the bus: the real daemon, the real `/proc` caller check, and a
//! copy of the shell called `pacman` to stand in for pacman running a hook (#62; T09, T10).
//!
//! Needs a session bus and `busctl`; skipped without a bus unless `PHYLAX_REQUIRE_BUS` is set.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use phylax_dbus::{DAEMON_BUS_NAME, DaemonProxy, Failure};
use phylax_store::{EventQuery, Store, Viewer};

struct Tree(PathBuf);

impl Tree {
    fn write(&self, path: &str, content: &str) {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn install(&self, name: &str, files: &str) {
        let dir = format!("var/lib/pacman/local/{name}-1-1");
        self.write(
            &format!("{dir}/desc"),
            &format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%VALIDATION%\nnone\n\n"),
        );
        self.write(&format!("{dir}/files"), &format!("%FILES%\n{files}\n"));
        self.write(&format!("{dir}/install"), "post_install() { :; }\n");
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Calls `member` as a child of a process named `pacman`, as a hook does.
fn hook(pacman: &Path, member: &str) -> bool {
    Command::new(pacman)
        .arg("-c")
        // `; r=$?` keeps the shell from replacing itself with busctl.
        .arg(format!(
            "busctl --user call {DAEMON_BUS_NAME} /io/github/stratosp/Phylax1 \
             {DAEMON_BUS_NAME}.Daemon {member}; r=$?; exit $r"
        ))
        .status()
        .unwrap()
        .success()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pacman_hook_opens_the_window_and_nothing_else_can() {
    let Ok(conn) = zbus::Connection::session().await else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    };
    let t = Tree(std::env::temp_dir().join(format!("phylaxd-txn-{}", std::process::id())));
    let _ = fs::remove_dir_all(&t.0);
    for d in [
        "etc/systemd/system",
        "var/lib/pacman/local",
        "state",
        "root",
        "bin",
    ] {
        fs::create_dir_all(t.0.join(d)).unwrap();
    }
    t.write("etc/passwd", "root:x:0:0::/root:/bin/sh\n");
    t.write("var/lib/pacman/db.lck", "");
    // The caller check reads the real processes.
    symlink("/proc", t.0.join("proc")).unwrap();
    let pacman = t.0.join("bin/pacman");
    fs::copy("/bin/sh", &pacman).unwrap();

    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_phylaxd"))
            .args(["--session-bus", "--roots", t.0.to_str().unwrap()])
            .args(["--state-dir", t.0.join("state").to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    for _ in 0..100 {
        if dbus
            .name_has_owner(DAEMON_BUS_NAME.try_into().unwrap())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // This test process is not pacman.
    let proxy = DaemonProxy::new(&conn).await.unwrap();
    for e in [
        proxy.begin_transaction().await.unwrap_err(),
        proxy.end_transaction().await.unwrap_err(),
    ] {
        assert_eq!(Failure::from_zbus(&e), Some(Failure::NotAuthorized), "{e}");
    }
    // Only phylax-actiond may tell the daemon to reload.
    let e = proxy.reload().await.unwrap_err();
    assert_eq!(Failure::from_zbus(&e), Some(Failure::NotAuthorized), "{e}");
    // Nor ask it to stop blocking (T07).
    let e = proxy.unblock_all().await.unwrap_err();
    assert_eq!(Failure::from_zbus(&e), Some(Failure::NotAuthorized), "{e}");
    // The helper, which owns its name, may. With no programs loaded there is nothing to stop.
    conn.request_name(phylax_dbus::ACTIOND_BUS_NAME)
        .await
        .unwrap();
    proxy.unblock_all().await.unwrap();
    conn.release_name(phylax_dbus::ACTIOND_BUS_NAME)
        .await
        .unwrap();
    assert!(!hook(&pacman, "EndTransaction"), "no window is open yet");

    assert!(hook(&pacman, "BeginTransaction"));
    t.write(
        "etc/systemd/system/listed.service",
        "[Service]\nExecStart=/usr/bin/true\n",
    );
    t.write(
        "etc/systemd/system/dropped.service",
        "[Service]\nExecStart=/usr/bin/true\n",
    );
    t.install("aurthing", "etc/systemd/system/listed.service");
    assert!(hook(&pacman, "EndTransaction"));

    let events = Store::open(t.0.join("state/state.db"))
        .unwrap()
        .list_events(Viewer::All, &EventQuery::default())
        .unwrap();
    let paths: Vec<&str> = events.iter().map(|e| e.record.path.as_str()).collect();
    assert_eq!(paths, ["/etc/systemd/system/dropped.service"]);
    assert_eq!(events[0].record.package.as_deref(), Some("aurthing"));
}
