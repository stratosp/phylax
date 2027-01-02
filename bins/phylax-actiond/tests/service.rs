//! The real `phylax-actiond` on a session bus: it refuses what it cannot or should not do and
//! exits when idle. Needs a session bus, like `phylaxd`'s tests. Everything is one test because
//! only one process may own the name at a time.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use phylax_dbus::{ACTIOND_BUS_NAME, ActionProxy, Failure};
use phylax_store::{NewEvent, Store};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(root: &std::path::Path) -> Helper {
    Helper(
        Command::new(env!("CARGO_BIN_EXE_phylax-actiond"))
            .args(["--session-bus", "--idle-secs", "2"])
            .args(["--roots", root.to_str().unwrap()])
            .args(["--state-dir", root.join("state").to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

async fn owned(conn: &zbus::Connection) -> bool {
    let dbus = zbus::fdo::DBusProxy::new(conn).await.unwrap();
    dbus.name_has_owner(ACTIOND_BUS_NAME.try_into().unwrap())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn it_checks_the_request_then_exits_when_idle() {
    let Ok(conn) = zbus::Connection::session().await else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    };
    let tree = Tree(std::env::temp_dir().join(format!("phylax-actiond-{}", std::process::id())));
    fs::create_dir_all(tree.0.join("state")).unwrap();
    let store = Store::open(tree.0.join("state/state.db")).unwrap();
    let id = store
        .record_event(&NewEvent {
            ts: 1,
            kind: "persistence".into(),
            path: "/etc/profile".into(),
            severity: "low".into(),
            summary: "s".into(),
            detail_json: "{}".into(),
            state: "new".into(),
            uid: Some(0),
            program: None,
            package: None,
            tier: None,
            blocked: false,
            prev_snapshot: None,
        })
        .unwrap();
    let id = u64::try_from(id).unwrap();

    let mut helper = start(&tree.0);
    for _ in 0..100 {
        if owned(&conn).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let proxy = ActionProxy::new(&conn).await.unwrap();

    let e = proxy.revert(id + 99).await.unwrap_err();
    assert_eq!(Failure::from_zbus(&e), Some(Failure::UnknownEvent));
    let e = proxy.allow(id, "sometimes").await.unwrap_err();
    assert_eq!(Failure::from_zbus(&e), Some(Failure::InvalidArgument));
    for result in [
        proxy.allow(id, "always").await,
        // Not a blocked write, and nothing recorded about what was there before.
        proxy.keep_blocked(id).await,
        proxy.revert(id).await,
    ] {
        // Whoever runs the test is root or not; either way nothing is done.
        result.unwrap_err();
    }
    // With no daemon, nothing can be blocking, so for root there is nothing to do. Anyone else
    // in this made-up system is not an administrator.
    let unblocked = proxy.unblock_all().await;
    if std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap()) == 0 {
        unblocked.unwrap();
    } else {
        assert_eq!(
            Failure::from_zbus(&unblocked.unwrap_err()),
            Some(Failure::NotAuthorized)
        );
    }
    // The event is untouched.
    let event = store
        .get_event(i64::try_from(id).unwrap(), phylax_store::Viewer::All)
        .unwrap()
        .unwrap();
    assert_eq!(event.record.state, "new");

    let start = Instant::now();
    while helper.0.try_wait().unwrap().is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "did not idle out"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(helper.0.try_wait().unwrap().unwrap().success());
    assert!(!owned(&conn).await);
}
