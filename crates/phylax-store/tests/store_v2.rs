//! Schema v2 (#52): allow rules, event provenance, snapshots, pending approvals and
//! transactions. Threats T06, T09, T15, T16.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use phylax_core::config::Watch;
use phylax_core::paths::WatchedPaths;
use phylax_core::users::Home;
use phylax_store::{
    AllowKey, EVENT_RETENTION_SECS, EventQuery, NewAllowRule, NewEvent, SCHEMA_VERSION, Scope,
    Snapshots, Store, Viewer,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylax-store2-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("state.db")
    }
    fn snaps(&self) -> PathBuf {
        self.0.join("snapshots")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn event(ts: u64, path: &str, uid: Option<u32>) -> NewEvent {
    NewEvent {
        ts,
        kind: "persistence".into(),
        path: path.into(),
        severity: "high".into(),
        summary: format!("{path} changed"),
        detail_json: "{}".into(),
        state: "new".into(),
        uid,
        program: Some("/usr/bin/curl".into()),
        package: None,
        tier: Some("blocked".into()),
        blocked: true,
        prev_snapshot: None,
    }
}

fn key(path: &str) -> AllowKey {
    AllowKey {
        path: path.into(),
        blake3: "aa".repeat(32),
        owner_uid: 1000,
        program: "/usr/bin/vim".into(),
        program_blake3: "bb".repeat(32),
    }
}

fn rule(key: AllowKey, scope: Scope) -> NewAllowRule {
    NewAllowRule {
        key,
        scope,
        created_by_uid: 1000,
        created_at: 100,
    }
}

// ---- migration --------------------------------------------------------------------------

#[test]
fn a_fresh_database_reaches_v2_with_the_new_tables() {
    let dir = TempDir::new("fresh");
    let store = Store::open(dir.db()).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_eq!(SCHEMA_VERSION, 4);
    drop(store);
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    let cols = |table: &str| -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        cols("event"),
        [
            "id",
            "ts",
            "kind",
            "path",
            "severity",
            "summary",
            "detail_json",
            "state",
            "uid",
            "program",
            "package",
            "tier",
            "blocked",
            "prev_snapshot",
            "removed_snapshot"
        ]
    );
    assert_eq!(
        cols("allow_rule"),
        [
            "id",
            "path",
            "blake3",
            "owner_uid",
            "program",
            "program_blake3",
            "scope",
            "created_by_uid",
            "created_at",
            "used_at"
        ]
    );
    assert_eq!(
        cols("pending_approval"),
        [
            "id",
            "event_id",
            "uid",
            "created_at",
            "resolved_at",
            "resolution"
        ]
    );
    assert_eq!(cols("txn"), ["id", "opened_at", "closed_at", "opener_uid"]);
}

#[test]
fn upgrading_a_v1_database_keeps_every_row() {
    let dir = TempDir::new("upgrade");
    {
        // Build a genuine v1 database from the shipped v1 migration.
        let conn = rusqlite::Connection::open(dir.db()).unwrap();
        conn.execute_batch(include_str!("../migrations/0001_init.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO posture_run (id, started_at) VALUES (1, 50)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO posture_result VALUES (1, 'secure-boot', 'green', 's', 'd', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO baseline VALUES ('/etc/profile', 'ff', 'bash', 'blocked', 5, 'pacman')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO event (id, ts, kind, path, severity, summary, detail_json, state) \
             VALUES (7, 60, 'persistence', '/etc/profile', 'high', 'old', '{}', 'allowed')",
            [],
        )
        .unwrap();
    }
    let store = Store::open(dir.db()).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_eq!(store.latest_posture().unwrap().unwrap().1.len(), 1);
    let old = store
        .get_event(7, Viewer::All)
        .unwrap()
        .expect("v1 event survives");
    assert_eq!(old.record.summary, "old");
    assert_eq!(old.record.state, "allowed");
    // v1 rows carry no provenance: unknown owner, not blocked.
    assert_eq!(old.record.uid, None);
    assert!(!old.record.blocked);
    assert_eq!(old.record.prev_snapshot, None);
    drop(store);
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM baseline", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
}

// ---- events -----------------------------------------------------------------------------

#[test]
fn events_round_trip_with_provenance() {
    let dir = TempDir::new("events");
    let store = Store::open(dir.db()).unwrap();
    let mut e = event(1_000, "/home/alice/.bashrc", Some(1000));
    e.package = Some("bash".into());
    e.prev_snapshot = Some("0123456789abcdef".into());
    let id = store.record_event(&e).unwrap();
    let got = store.get_event(id, Viewer::Uid(1000)).unwrap().unwrap();
    assert_eq!(got.id, id);
    assert_eq!(got.record, e);
}

#[test]
fn the_uid_filter_hides_other_peoples_events() {
    let dir = TempDir::new("uid");
    let store = Store::open(dir.db()).unwrap();
    let alice = store
        .record_event(&event(10, "/home/alice/.bashrc", Some(1000)))
        .unwrap();
    let bob = store
        .record_event(&event(20, "/home/bob/.bashrc", Some(1001)))
        .unwrap();
    let system = store
        .record_event(&event(30, "/etc/profile", Some(0)))
        .unwrap();
    let unknown = store.record_event(&event(40, "/etc/x", None)).unwrap();

    let ids = |v: Viewer| -> Vec<i64> {
        store
            .list_events(v, &EventQuery::default())
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect()
    };
    assert_eq!(ids(Viewer::Uid(1000)), [alice], "alice sees only her own");
    assert_eq!(ids(Viewer::Uid(1001)), [bob]);
    assert_eq!(ids(Viewer::Uid(4242)).len(), 0);
    assert_eq!(
        ids(Viewer::All),
        [unknown, system, bob, alice],
        "newest first"
    );
    // A direct fetch by id obeys the same filter.
    assert!(store.get_event(bob, Viewer::Uid(1000)).unwrap().is_none());
    assert!(
        store
            .get_event(system, Viewer::Uid(1000))
            .unwrap()
            .is_none()
    );
    assert!(store.get_event(bob, Viewer::All).unwrap().is_some());
}

#[test]
fn queries_filter_by_time_state_and_limit() {
    let dir = TempDir::new("query");
    let store = Store::open(dir.db()).unwrap();
    for ts in 1..=5 {
        store
            .record_event(&event(ts * 10, "/etc/profile", Some(0)))
            .unwrap();
    }
    let q = EventQuery {
        since: Some(30),
        ..EventQuery::default()
    };
    assert_eq!(store.list_events(Viewer::All, &q).unwrap().len(), 3);
    let q = EventQuery {
        limit: 2,
        ..EventQuery::default()
    };
    let two = store.list_events(Viewer::All, &q).unwrap();
    assert_eq!(
        two.iter().map(|e| e.record.ts).collect::<Vec<_>>(),
        [50, 40]
    );
    let first = store
        .list_events(Viewer::All, &EventQuery::default())
        .unwrap();
    assert!(store.set_event_state(first[0].id, "reverted").unwrap());
    let q = EventQuery {
        state: Some("reverted".into()),
        ..EventQuery::default()
    };
    assert_eq!(store.list_events(Viewer::All, &q).unwrap().len(), 1);
    // A limit of zero or a huge one is clamped, not honoured.
    let q = EventQuery {
        limit: 0,
        ..EventQuery::default()
    };
    assert_eq!(store.list_events(Viewer::All, &q).unwrap().len(), 5);
    let q = EventQuery {
        limit: usize::MAX,
        ..EventQuery::default()
    };
    assert_eq!(store.list_events(Viewer::All, &q).unwrap().len(), 5);
}

#[test]
fn updating_the_state_of_a_missing_event_reports_false() {
    let dir = TempDir::new("state");
    let store = Store::open(dir.db()).unwrap();
    assert!(!store.set_event_state(99, "allowed").unwrap());
    let id = store
        .record_event(&event(1, "/etc/profile", Some(0)))
        .unwrap();
    assert!(store.set_event_state(id, "allowed").unwrap());
    assert_eq!(
        store
            .get_event(id, Viewer::All)
            .unwrap()
            .unwrap()
            .record
            .state,
        "allowed"
    );
}

#[test]
fn prune_removes_events_older_than_90_days_with_their_snapshots_and_approvals() {
    let dir = TempDir::new("prune");
    let store = Store::open(dir.db()).unwrap();
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    let now = 10 * EVENT_RETENTION_SECS;
    assert_eq!(EVENT_RETENTION_SECS, 90 * 24 * 3600);

    let old_snap = snaps.write(b"export OLD=1\n").unwrap();
    let new_snap = snaps.write(b"export NEW=1\n").unwrap();
    let mut old = event(
        now - EVENT_RETENTION_SECS - 1,
        "/home/a/.bashrc",
        Some(1000),
    );
    old.prev_snapshot = Some(old_snap.clone());
    let mut fresh = event(
        now - EVENT_RETENTION_SECS + 60,
        "/home/a/.bashrc",
        Some(1000),
    );
    fresh.prev_snapshot = Some(new_snap.clone());
    let old_id = store.record_event(&old).unwrap();
    let fresh_id = store.record_event(&fresh).unwrap();
    store.add_pending(old_id, 1000, 1).unwrap();

    assert_eq!(store.prune_events(now, &snaps).unwrap(), 1);
    assert!(store.get_event(old_id, Viewer::All).unwrap().is_none());
    assert!(store.get_event(fresh_id, Viewer::All).unwrap().is_some());
    assert!(
        !snaps.dir().join(&old_snap).exists(),
        "the snapshot goes with its event"
    );
    assert!(snaps.dir().join(&new_snap).exists());
    assert!(
        store.list_pending(Viewer::All).unwrap().is_empty(),
        "approvals cascade"
    );
    assert_eq!(store.prune_events(now, &snaps).unwrap(), 0);
}

// ---- allow rules ------------------------------------------------------------------------

#[test]
fn an_always_rule_matches_every_time_and_is_never_consumed() {
    let dir = TempDir::new("always");
    let store = Store::open(dir.db()).unwrap();
    let id = store
        .add_allow_rule(&rule(key("/home/a/.bashrc"), Scope::Always))
        .unwrap();
    for now in [200, 300] {
        let hit = store
            .consume_allow_rule(&key("/home/a/.bashrc"), now)
            .unwrap()
            .unwrap();
        assert_eq!(hit.id, id);
        assert_eq!(hit.used_at, None);
    }
    assert!(
        store
            .find_allow_rule(&key("/home/a/.bashrc"))
            .unwrap()
            .is_some()
    );
    // Adding the same always rule again does not duplicate it.
    assert_eq!(
        store
            .add_allow_rule(&rule(key("/home/a/.bashrc"), Scope::Always))
            .unwrap(),
        id
    );
    assert_eq!(store.list_allow_rules(Viewer::All).unwrap().len(), 1);
}

#[test]
fn a_once_rule_is_consumed_exactly_once() {
    let dir = TempDir::new("once");
    let store = Store::open(dir.db()).unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/.bashrc"), Scope::Once))
        .unwrap();
    assert!(
        store
            .find_allow_rule(&key("/home/a/.bashrc"))
            .unwrap()
            .is_some()
    );
    let first = store
        .consume_allow_rule(&key("/home/a/.bashrc"), 500)
        .unwrap()
        .unwrap();
    assert_eq!(first.scope, Scope::Once);
    assert_eq!(first.used_at, Some(500));
    assert!(
        store
            .consume_allow_rule(&key("/home/a/.bashrc"), 501)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_allow_rule(&key("/home/a/.bashrc"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn two_once_rules_allow_two_operations() {
    let dir = TempDir::new("twice");
    let store = Store::open(dir.db()).unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/x"), Scope::Once))
        .unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/x"), Scope::Once))
        .unwrap();
    assert!(
        store
            .consume_allow_rule(&key("/home/a/x"), 1)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .consume_allow_rule(&key("/home/a/x"), 2)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .consume_allow_rule(&key("/home/a/x"), 3)
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_always_rule_is_preferred_over_spending_a_once_rule() {
    let dir = TempDir::new("prefer");
    let store = Store::open(dir.db()).unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/x"), Scope::Once))
        .unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/x"), Scope::Always))
        .unwrap();
    assert_eq!(
        store
            .consume_allow_rule(&key("/home/a/x"), 1)
            .unwrap()
            .unwrap()
            .scope,
        Scope::Always
    );
    // The once rule is still there for later.
    assert_eq!(
        store
            .list_allow_rules(Viewer::All)
            .unwrap()
            .iter()
            .filter(|r| r.used_at.is_none())
            .count(),
        2
    );
}

#[test]
fn a_rule_only_matches_the_exact_path_hash_owner_and_program() {
    let dir = TempDir::new("exact");
    let store = Store::open(dir.db()).unwrap();
    store
        .add_allow_rule(&rule(key("/home/a/.bashrc"), Scope::Always))
        .unwrap();
    let base = key("/home/a/.bashrc");
    let variants = [
        AllowKey {
            path: "/home/a/.bash_profile".into(),
            ..base.clone()
        },
        AllowKey {
            path: "/home/a/.bashrc/".into(),
            ..base.clone()
        },
        AllowKey {
            blake3: "cc".repeat(32),
            ..base.clone()
        }, // the file was swapped (T06)
        AllowKey {
            owner_uid: 1001,
            ..base.clone()
        },
        AllowKey {
            program: "/usr/bin/nano".into(),
            ..base.clone()
        },
        AllowKey {
            program_blake3: "dd".repeat(32),
            ..base.clone()
        }, // the program was swapped
    ];
    for v in variants {
        assert!(store.find_allow_rule(&v).unwrap().is_none(), "{v:?}");
        assert!(store.consume_allow_rule(&v, 1).unwrap().is_none(), "{v:?}");
    }
    assert!(store.find_allow_rule(&base).unwrap().is_some());
}

#[test]
fn rules_can_be_listed_by_owner_and_deleted() {
    let dir = TempDir::new("list");
    let store = Store::open(dir.db()).unwrap();
    let a = store
        .add_allow_rule(&rule(key("/home/a/x"), Scope::Always))
        .unwrap();
    let other = AllowKey {
        owner_uid: 1001,
        ..key("/home/b/x")
    };
    store.add_allow_rule(&rule(other, Scope::Always)).unwrap();
    assert_eq!(store.list_allow_rules(Viewer::Uid(1000)).unwrap().len(), 1);
    assert_eq!(store.list_allow_rules(Viewer::All).unwrap().len(), 2);
    assert!(store.delete_allow_rule(a).unwrap());
    assert!(!store.delete_allow_rule(a).unwrap());
    assert!(store.find_allow_rule(&key("/home/a/x")).unwrap().is_none());
}

#[test]
fn allow_rules_reject_an_unknown_scope_in_the_database() {
    let dir = TempDir::new("scope");
    drop(Store::open(dir.db()).unwrap());
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    let r = conn.execute(
        "INSERT INTO allow_rule (path, blake3, owner_uid, program, program_blake3, scope, \
         created_by_uid, created_at) VALUES ('/x', 'a', 1, '/p', 'b', 'forever', 1, 1)",
        [],
    );
    assert!(r.is_err(), "the CHECK constraint refuses it");
}

// ---- pending approvals ------------------------------------------------------------------

#[test]
fn pending_approvals_are_listed_and_resolved_by_the_right_person() {
    let dir = TempDir::new("pending");
    let store = Store::open(dir.db()).unwrap();
    let e1 = store
        .record_event(&event(1, "/home/alice/.bashrc", Some(1000)))
        .unwrap();
    let e2 = store
        .record_event(&event(2, "/home/bob/.bashrc", Some(1001)))
        .unwrap();
    let p1 = store.add_pending(e1, 1000, 10).unwrap();
    let p2 = store.add_pending(e2, 1001, 11).unwrap();

    let mine = store.list_pending(Viewer::Uid(1000)).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(
        (
            mine[0].id,
            mine[0].event_id,
            mine[0].uid,
            mine[0].created_at
        ),
        (p1, e1, 1000, 10)
    );
    assert_eq!(store.list_pending(Viewer::All).unwrap().len(), 2);

    // Bob cannot resolve Alice's approval.
    assert!(
        !store
            .resolve_pending(p1, Viewer::Uid(1001), "allowed", 20)
            .unwrap()
    );
    assert_eq!(store.list_pending(Viewer::Uid(1000)).unwrap().len(), 1);
    assert!(
        store
            .resolve_pending(p1, Viewer::Uid(1000), "allowed", 20)
            .unwrap()
    );
    assert!(
        store.list_pending(Viewer::Uid(1000)).unwrap().is_empty(),
        "resolved ones are not listed"
    );
    assert!(
        !store
            .resolve_pending(p1, Viewer::Uid(1000), "denied", 21)
            .unwrap(),
        "only once"
    );
    assert!(
        store
            .resolve_pending(p2, Viewer::All, "denied", 22)
            .unwrap()
    );
    assert_eq!(store.list_pending(Viewer::All).unwrap().len(), 0);
}

#[test]
fn a_pending_approval_needs_a_real_event() {
    let dir = TempDir::new("pending-fk");
    let store = Store::open(dir.db()).unwrap();
    assert!(store.add_pending(12345, 1000, 1).is_err());
}

// ---- transactions -----------------------------------------------------------------------

#[test]
fn a_transaction_window_survives_a_restart_and_closes() {
    let dir = TempDir::new("txn");
    let id = {
        let store = Store::open(dir.db()).unwrap();
        assert!(store.current_txn().unwrap().is_none());
        store.open_txn(0, 1_000).unwrap()
    };
    let store = Store::open(dir.db()).unwrap();
    let open = store
        .current_txn()
        .unwrap()
        .expect("still open after reopening");
    assert_eq!(
        (open.id, open.opened_at, open.opener_uid, open.closed_at),
        (id, 1_000, 0, None)
    );
    assert!(store.close_txn(id, 1_050).unwrap());
    assert!(store.current_txn().unwrap().is_none());
    assert!(
        !store.close_txn(id, 1_060).unwrap(),
        "closing twice is a no-op"
    );
    assert!(!store.close_txn(999, 1_060).unwrap());
}

#[test]
fn a_window_left_open_is_closed_after_the_timeout() {
    let dir = TempDir::new("txn-timeout");
    let store = Store::open(dir.db()).unwrap();
    let id = store.open_txn(0, 1_000).unwrap();
    assert_eq!(store.expire_txns(1_000 + 299, 300).unwrap(), 0);
    assert!(store.current_txn().unwrap().is_some());
    assert_eq!(store.expire_txns(1_000 + 300, 300).unwrap(), 1);
    assert!(store.current_txn().unwrap().is_none());
    let _ = id;
}

// ---- snapshots --------------------------------------------------------------------------

fn watched() -> WatchedPaths {
    let home = Home {
        shown: "/home/alice".into(),
        real: PathBuf::from("/nonexistent"),
    };
    WatchedPaths::from_homes(&[home], &Watch::default())
}

fn mode(p: &std::path::Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn snapshots_are_0600_files_in_a_0700_directory() {
    let dir = TempDir::new("snap-mode");
    // A pre-existing, too-open directory is tightened.
    fs::create_dir_all(dir.snaps()).unwrap();
    fs::set_permissions(dir.snaps(), fs::Permissions::from_mode(0o755)).unwrap();
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    assert_eq!(mode(snaps.dir()), 0o700);
    let name = snaps.write(b"alias ls=ls\n").unwrap();
    assert_eq!(mode(&snaps.dir().join(&name)), 0o600);
    assert!(
        name.chars().all(|c| c.is_ascii_hexdigit()) && name.len() >= 16,
        "{name}"
    );
    assert_eq!(snaps.read(&name).unwrap().unwrap(), b"alias ls=ls\n");
}

#[test]
fn a_new_snapshot_never_overwrites_an_old_one() {
    let dir = TempDir::new("snap-unique");
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    let a = snaps.write(b"one").unwrap();
    let b = snaps.write(b"one").unwrap();
    assert_ne!(a, b);
}

#[test]
fn only_watched_small_text_files_are_captured() {
    let dir = TempDir::new("snap-capture");
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    let w = watched();
    let text = b"export PATH=$PATH:/opt/bin\n";

    let name = snaps
        .capture(&w, "/home/alice/.bashrc", text)
        .unwrap()
        .expect("watched text");
    assert_eq!(snaps.read(&name).unwrap().unwrap(), text);

    // Not a watched path.
    assert!(
        snaps
            .capture(&w, "/home/alice/Documents/notes.txt", text)
            .unwrap()
            .is_none()
    );
    assert!(snaps.capture(&w, "/tmp/x", text).unwrap().is_none());
    // Relative or unresolved paths are not watched either.
    assert!(
        snaps
            .capture(&w, "home/alice/.bashrc", text)
            .unwrap()
            .is_none()
    );
    assert!(
        snaps
            .capture(&w, "/home/alice/../alice/.bashrc", text)
            .unwrap()
            .is_none()
    );
    // Binary content.
    assert!(
        snaps
            .capture(&w, "/home/alice/.bashrc", b"\x7fELF\0\0\0")
            .unwrap()
            .is_none()
    );
    assert!(
        snaps
            .capture(&w, "/home/alice/.bashrc", &[0xff, 0xfe, b'a'])
            .unwrap()
            .is_none()
    );
    // Size: 64 KiB is the limit.
    let limit = vec![b'a'; 64 * 1024];
    assert!(
        snaps
            .capture(&w, "/home/alice/.bashrc", &limit)
            .unwrap()
            .is_some()
    );
    let over = vec![b'a'; 64 * 1024 + 1];
    assert!(
        snaps
            .capture(&w, "/home/alice/.bashrc", &over)
            .unwrap()
            .is_none()
    );
    // Nothing but the one accepted snapshot and the 64 KiB one were written.
    assert_eq!(fs::read_dir(snaps.dir()).unwrap().count(), 2);
}

#[test]
fn snapshot_names_cannot_escape_the_directory() {
    let dir = TempDir::new("snap-names");
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    fs::write(dir.0.join("secret"), "top secret").unwrap();
    for bad in [
        "../secret",
        "/etc/shadow",
        "..",
        ".",
        "",
        "a/b",
        "ABCDEF0123456789zz",
        "0123456789abcdef\0",
    ] {
        assert!(snaps.read(bad).unwrap().is_none(), "{bad:?}");
        assert!(!snaps.remove(bad).unwrap(), "{bad:?}");
    }
    assert!(dir.0.join("secret").exists());
}

#[test]
fn a_snapshot_is_only_readable_through_an_event_the_caller_may_see() {
    let dir = TempDir::new("snap-viewer");
    let store = Store::open(dir.db()).unwrap();
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    let name = snaps.write(b"export TOKEN=hunter2\n").unwrap();
    let mut e = event(1, "/home/alice/.bashrc", Some(1000));
    e.prev_snapshot = Some(name);
    let id = store.record_event(&e).unwrap();
    let no_snapshot = store
        .record_event(&event(2, "/home/alice/.profile", Some(1000)))
        .unwrap();

    assert_eq!(
        store
            .read_snapshot(&snaps, id, Viewer::Uid(1000))
            .unwrap()
            .unwrap(),
        b"export TOKEN=hunter2\n"
    );
    assert!(
        store
            .read_snapshot(&snaps, id, Viewer::All)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .read_snapshot(&snaps, id, Viewer::Uid(1001))
            .unwrap()
            .is_none(),
        "T15"
    );
    assert!(
        store
            .read_snapshot(&snaps, no_snapshot, Viewer::Uid(1000))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .read_snapshot(&snaps, 424_242, Viewer::All)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_poisoned_snapshot_name_in_the_database_reads_nothing() {
    let dir = TempDir::new("snap-poison");
    let store = Store::open(dir.db()).unwrap();
    let snaps = Snapshots::open(dir.snaps()).unwrap();
    let mut e = event(1, "/home/alice/.bashrc", Some(1000));
    e.prev_snapshot = Some("../../../etc/shadow".into());
    let id = store.record_event(&e).unwrap();
    assert!(
        store
            .read_snapshot(&snaps, id, Viewer::All)
            .unwrap()
            .is_none()
    );
    // Pruning it must not delete anything outside the directory either.
    fs::write(dir.0.join("keep"), "x").unwrap();
    e.prev_snapshot = Some("../keep".into());
    e.ts = 1;
    store.record_event(&e).unwrap();
    store
        .prune_events(10 * EVENT_RETENTION_SECS, &snaps)
        .unwrap();
    assert!(dir.0.join("keep").exists());
}

#[test]
fn only_an_unresolved_event_changes_state_or_content() {
    let dir = TempDir::new("states");
    let store = Store::open(dir.db()).unwrap();
    let e = event(10, "/etc/profile", Some(0));
    let id = store.record_event(&e).unwrap();
    let open = |s: &Store| s.open_event(&e.path, e.program.as_deref()).unwrap();
    assert_eq!(open(&store).unwrap().id, id);
    assert!(store.update_open_event(id, &e).unwrap());
    assert!(!store.set_event_state(id, "new").unwrap());
    assert!(store.set_event_state(id, "allowed").unwrap());
    assert!(
        !store.set_event_state(id, "reverted").unwrap(),
        "already resolved"
    );
    assert!(!store.update_open_event(id, &e).unwrap());
    assert!(open(&store).is_none());
}

#[test]
fn a_kept_copy_takes_any_content_and_goes_with_its_event() {
    use phylax_store::{FileMeta, MAX_KEPT_BYTES, Seen, Snapshots, Store};

    let dir = std::env::temp_dir().join(format!("phylax-store-kept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let snapshots = Snapshots::open(dir.join("snapshots")).unwrap();
    let store = Store::open(dir.join("state.db")).unwrap();
    let name = snapshots.keep(b"\0binary").unwrap();
    assert_eq!(snapshots.read(&name).unwrap().unwrap(), b"\0binary");
    snapshots.keep(&vec![0; MAX_KEPT_BYTES + 1]).unwrap_err();

    let id = store
        .record_event(&NewEvent {
            ts: 1,
            kind: "persistence".into(),
            path: "/etc/x".into(),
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
    assert_eq!(store.removed_copy(id).unwrap(), None);
    store.set_reverted(id, Some(&name)).unwrap();
    assert_eq!(
        store.removed_copy(id).unwrap().as_deref(),
        Some(name.as_str())
    );
    store
        .prune_events(EVENT_RETENTION_SECS + 2, &snapshots)
        .unwrap();
    assert_eq!(snapshots.read(&name).unwrap(), None);

    let seen = Seen {
        blake3: "h".into(),
        snapshot: None,
        meta: Some(FileMeta {
            mode: 0o600,
            uid: 1000,
            gid: 100,
        }),
    };
    store.put_seen("/etc/x", &seen).unwrap();
    assert_eq!(store.seen("/etc/x").unwrap(), Some(seen));
    std::fs::remove_dir_all(&dir).unwrap();
}
