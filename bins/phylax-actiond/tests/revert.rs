//! Revert and Keep blocked through the real `phylax-actiond` on a session bus (#72; T13, T14).
//! Home files are changed by its child running as the home's owner: run as root, that is a
//! real change of user. Needs a session bus, like `service.rs`.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use phylax_dbus::{ACTIOND_BUS_NAME, ActionProxy, Failure};
use phylax_store::{FileMeta, NewEvent, Seen, Snapshots, Store, Viewer};

struct Tree {
    root: PathBuf,
    /// Who owns the home, and their group.
    owner: (u32, u32),
    store: Store,
    snapshots: Snapshots,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Tree {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("phylax-revert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("state")).unwrap();
        let me = fs::metadata(&root).unwrap();
        let owner = if me.uid() == 0 {
            (1000, 1000)
        } else {
            (me.uid(), me.gid())
        };
        for d in [
            "home/alice/.config/autostart",
            "home/decoy",
            "etc/profile.d",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(
            root.join("etc/passwd"),
            format!("alice:x:{}:{}::/home/alice:/bin/sh\n", owner.0, owner.1),
        )
        .unwrap();
        let store = Store::open(root.join("state/state.db")).unwrap();
        let snapshots = Snapshots::open(root.join("state/snapshots")).unwrap();
        Self {
            root,
            owner,
            store,
            snapshots,
        }
    }

    fn path(&self, logical: &str) -> PathBuf {
        self.root.join(logical.trim_start_matches('/'))
    }

    /// A file as the home's owner would have it.
    fn put(&self, logical: &str, content: &str) {
        let p = self.path(logical);
        fs::write(&p, content).unwrap();
        for p in p.ancestors().take_while(|p| *p != self.root.join("home")) {
            if logical.starts_with("/home/") {
                chown(p, Some(self.owner.0), Some(self.owner.1)).unwrap();
            }
        }
    }

    fn event(&self, logical: &str, before: Option<&str>, existed: bool, blocked: bool) -> u64 {
        let uid = if logical.starts_with("/home/") {
            self.owner.0
        } else {
            0
        };
        let previous = serde_json_meta(self.owner);
        let id = self
            .store
            .record_event(&NewEvent {
                ts: 1,
                kind: "persistence".into(),
                path: logical.into(),
                severity: "low".into(),
                summary: "s".into(),
                detail_json: format!(r#"{{"existed":{existed},"previous":{previous}}}"#),
                state: "new".into(),
                uid: Some(uid),
                program: None,
                package: None,
                tier: None,
                blocked,
                prev_snapshot: before.map(|b| self.snapshots.write(b.as_bytes()).unwrap()),
            })
            .unwrap();
        u64::try_from(id).unwrap()
    }

    fn state(&self, id: u64) -> String {
        self.store
            .get_event(i64::try_from(id).unwrap(), Viewer::All)
            .unwrap()
            .unwrap()
            .record
            .state
    }
}

fn serde_json_meta((uid, gid): (u32, u32)) -> String {
    format!(r#"{{"mode":{},"uid":{uid},"gid":{gid}}}"#, 0o640)
}

fn mode_and_owner(p: &Path) -> (u32, u32) {
    let m = fs::metadata(p).unwrap();
    (m.permissions().mode() & 0o7777, m.uid())
}

// One scenario after another on one helper: only one process may own its name.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread")]
async fn reverting_puts_things_back_and_nothing_else() {
    let Ok(conn) = zbus::Connection::session().await else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    };
    let t = Tree::new();
    let bashrc = "/home/alice/.bashrc";
    let autostart = "/home/alice/.config/autostart/evil.desktop";
    let _helper = Helper(
        Command::new(env!("CARGO_BIN_EXE_phylax-actiond"))
            .args(["--session-bus", "--idle-secs", "30"])
            .args(["--roots", t.root.to_str().unwrap()])
            .args(["--state-dir", t.root.join("state").to_str().unwrap()])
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

    // A changed file goes back, with its mode and owner, and a private copy is kept.
    t.put(bashrc, "evil\n");
    t.store
        .put_seen(
            bashrc,
            &Seen {
                blake3: "bad".into(),
                snapshot: None,
                meta: None,
            },
        )
        .unwrap();
    let id = t.event(bashrc, Some("good\n"), true, false);
    proxy.revert(id).await.unwrap();
    assert_eq!(fs::read_to_string(t.path(bashrc)).unwrap(), "good\n");
    assert_eq!(mode_and_owner(&t.path(bashrc)), (0o640, t.owner.0));
    assert_eq!(t.state(id), "reverted");
    let copy = t
        .store
        .removed_copy(i64::try_from(id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(t.snapshots.read(&copy).unwrap().unwrap(), b"evil\n");
    assert_eq!(mode_and_owner(&t.snapshots.dir().join(&copy)).0, 0o600);
    // The daemon will find what it is told is there, which is still not accepted.
    let seen = t.store.seen(bashrc).unwrap().unwrap();
    assert_eq!(seen.blake3, blake3::hash(b"good\n").to_hex().to_string());
    assert_eq!(
        seen.meta,
        Some(FileMeta {
            mode: 0o640,
            uid: t.owner.0,
            gid: t.owner.1
        })
    );
    assert_eq!(t.store.baseline_hash(bashrc).unwrap(), None);

    // Again: nothing to do, said clearly.
    let e = proxy.revert(id).await.unwrap_err();
    assert_eq!(
        Failure::from_zbus(&e),
        Some(Failure::AlreadyResolved),
        "{e}"
    );

    // A created file is removed.
    t.put(autostart, "[Desktop Entry]\n");
    let id = t.event(autostart, None, false, false);
    proxy.revert(id).await.unwrap();
    assert!(!t.path(autostart).exists());
    assert!(
        t.store
            .removed_copy(i64::try_from(id).unwrap())
            .unwrap()
            .is_some()
    );

    // Without an earlier copy nothing is touched.
    let id = t.event(bashrc, None, true, false);
    let e = proxy.revert(id).await.unwrap_err();
    assert!(
        e.to_string().contains("no copy of the earlier version"),
        "{e}"
    );
    assert_eq!(fs::read_to_string(t.path(bashrc)).unwrap(), "good\n");
    assert_eq!(t.state(id), "new");

    // A folder swapped for a link to somewhere else: refused, and the decoy is untouched.
    t.put("/home/decoy/evil.desktop", "precious");
    let id = t.event(autostart, None, false, false);
    fs::remove_dir(t.path("/home/alice/.config/autostart")).unwrap();
    symlink(
        t.path("/home/decoy"),
        t.path("/home/alice/.config/autostart"),
    )
    .unwrap();
    proxy.revert(id).await.unwrap_err();
    assert_eq!(
        fs::read_to_string(t.path("/home/decoy/evil.desktop")).unwrap(),
        "precious"
    );
    assert_eq!(t.state(id), "new");

    // A refused write has nothing to undo; keeping it blocked is only recorded.
    let id = t.event(bashrc, Some("x"), true, true);
    let e = proxy.revert(id).await.unwrap_err();
    assert_eq!(
        Failure::from_zbus(&e),
        Some(Failure::InvalidArgument),
        "{e}"
    );
    let pending = t
        .store
        .add_pending(i64::try_from(id).unwrap(), t.owner.0, 1);
    pending.unwrap();
    proxy.keep_blocked(id).await.unwrap();
    assert_eq!(t.state(id), "kept-blocked");
    assert_eq!(t.store.list_pending(Viewer::All).unwrap().len(), 0);
    assert_eq!(fs::read_to_string(t.path(bashrc)).unwrap(), "good\n");

    // A system file: root may; anyone else needs polkit, and there is none here.
    let profile = "/etc/profile.d/evil.sh";
    t.put(profile, "evil");
    let id = t.event(profile, None, false, false);
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        proxy.revert(id).await.unwrap();
        assert!(!t.path(profile).exists());
    } else {
        let e = proxy.revert(id).await.unwrap_err();
        assert!(matches!(
            Failure::from_zbus(&e),
            Some(Failure::NotAuthorized | Failure::UnknownEvent)
        ));
        assert!(t.path(profile).exists());
    }
}
