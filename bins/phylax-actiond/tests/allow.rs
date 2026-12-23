//! Allow through the real `phylax-actiond` on a session bus, for a file in a home (#75; T13).
//! A stand-in polkit answers. Run as root, root needs no password and the file is read by a
//! real change of user; run as an ordinary user, polkit is asked for their own password.

// The `#[interface]` macro reads the parameters it is given and documents none of them.
#![allow(missing_docs, clippy::used_underscore_binding)]

use std::fs;
use std::os::unix::fs::{MetadataExt, chown};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phylax_dbus::{ACTIOND_BUS_NAME, ActionProxy, Failure};
use phylax_store::{NewEvent, Store, Viewer};
use zbus::{Variant, connection, interface};

struct Polkit(Arc<Mutex<Vec<String>>>);

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Polkit {
    fn check_authorization(
        &self,
        _subject: (String, std::collections::HashMap<String, Variant<'_>>),
        action_id: String,
        _details: std::collections::HashMap<String, String>,
        _flags: u32,
        _cancellation_id: String,
    ) -> (bool, bool, std::collections::HashMap<String, String>) {
        self.0.lock().unwrap().push(action_id);
        (true, false, std::collections::HashMap::new())
    }
}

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

// One scenario from start to end.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_accepts_a_change_to_their_own_file() {
    let Ok(conn) = zbus::Connection::session().await else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    };
    let asked = Arc::new(Mutex::new(Vec::new()));
    let _polkit = connection::Builder::session()
        .name("org.freedesktop.PolicyKit1")
        .serve_at(
            "/org/freedesktop/PolicyKit1/Authority",
            Polkit(asked.clone()),
        )
        .build()
        .await
        .unwrap();

    let t = Tree(std::env::temp_dir().join(format!("phylax-allow-home-{}", std::process::id())));
    let _ = fs::remove_dir_all(&t.0);
    fs::create_dir_all(t.0.join("home/alice")).unwrap();
    fs::create_dir_all(t.0.join("etc")).unwrap();
    fs::create_dir_all(t.0.join("state")).unwrap();
    let me = fs::metadata(&t.0).unwrap();
    let (uid, gid) = if me.uid() == 0 {
        (1000, 1000)
    } else {
        (me.uid(), me.gid())
    };
    fs::write(
        t.0.join("etc/passwd"),
        format!("alice:x:{uid}:{gid}::/home/alice:/bin/sh\n"),
    )
    .unwrap();
    let bashrc = t.0.join("home/alice/.bashrc");
    fs::write(&bashrc, "alias ll=ls\n").unwrap();
    for p in [&t.0.join("home/alice"), &bashrc] {
        chown(p, Some(uid), Some(gid)).unwrap();
    }
    let store = Store::open(t.0.join("state/state.db")).unwrap();
    let id = store
        .record_event(&NewEvent {
            ts: 1,
            kind: "persistence".into(),
            path: "/home/alice/.bashrc".into(),
            severity: "low".into(),
            summary: "s".into(),
            detail_json: format!(
                r#"{{"blake3":"{}"}}"#,
                blake3::hash(b"alias ll=ls\n").to_hex()
            ),
            state: "new".into(),
            uid: Some(uid),
            program: None,
            package: None,
            tier: Some("alert".into()),
            blocked: false,
            prev_snapshot: None,
        })
        .unwrap();

    let _helper = Helper(
        Command::new(env!("CARGO_BIN_EXE_phylax-actiond"))
            .args(["--session-bus", "--idle-secs", "30"])
            .args(["--roots", t.0.to_str().unwrap()])
            .args(["--state-dir", t.0.join("state").to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    for _ in 0..100 {
        if dbus
            .name_has_owner(ACTIOND_BUS_NAME.try_into().unwrap())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let proxy = ActionProxy::new(&conn).await.unwrap();
    let id_u = u64::try_from(id).unwrap();
    proxy.allow(id_u, "once").await.unwrap();

    let event = store.get_event(id, Viewer::All).unwrap().unwrap();
    assert_eq!(event.record.state, "allowed");
    assert!(
        store
            .baseline_hash("/home/alice/.bashrc")
            .unwrap()
            .is_some()
    );
    assert_eq!(fs::read_to_string(&bashrc).unwrap(), "alias ll=ls\n");
    let expected: &[&str] = if me.uid() == 0 {
        &[]
    } else {
        &["io.github.stratosp.phylax.allow-home"]
    };
    assert_eq!(*asked.lock().unwrap(), expected);

    let e = proxy.allow(id_u, "once").await.unwrap_err();
    assert_eq!(
        Failure::from_zbus(&e),
        Some(Failure::AlreadyResolved),
        "{e}"
    );
}
