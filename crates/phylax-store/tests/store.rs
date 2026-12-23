//! Tests for `phylax_store::Store`, run against a temporary directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use phylax_store::{ResultRow, SCHEMA_VERSION, Store, StoreError};

/// A fresh, empty temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylax-store-{name}-{}-{}",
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
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn row(id: &str, status: &str, fix: Option<&str>) -> ResultRow {
    ResultRow {
        check_id: id.into(),
        status: status.into(),
        summary: format!("{id} summary"),
        detail: format!("{id} detail"),
        fix: fix.map(Into::into),
    }
}

fn rows() -> Vec<ResultRow> {
    vec![
        row("secure-boot", "amber", Some("enable it")),
        row("snapshots", "green", None),
        row("listeners", "red", Some("close port 23")),
    ]
}

/// Queries one value from the database with a separate connection.
fn query_i64(path: &Path, sql: &str) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn fresh_open_creates_the_current_schema_in_wal_mode() {
    let dir = TempDir::new("fresh");
    let store = Store::open(dir.db()).unwrap();
    assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 4);
    drop(store);

    assert_eq!(query_i64(&dir.db(), "PRAGMA user_version"), 4);
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    for table in ["posture_run", "posture_result", "baseline", "event"] {
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "missing table {table}");
    }
}

#[test]
fn connection_enforces_foreign_keys() {
    let dir = TempDir::new("fk");
    let store = Store::open(dir.db()).unwrap();
    assert!(store.foreign_keys_enabled().unwrap());
}

#[test]
fn reopen_does_not_migrate_again_and_keeps_data() {
    let dir = TempDir::new("reopen");
    let mut store = Store::open(dir.db()).unwrap();
    store.record_posture(100, &rows()).unwrap();
    drop(store);

    // A second migration run would fail on CREATE TABLE or lose the data.
    let store = Store::open(dir.db()).unwrap();
    assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    let (ts, back) = store
        .latest_posture()
        .unwrap()
        .expect("data survives reopen");
    assert_eq!(ts, 100);
    assert_eq!(back, rows());
}

#[test]
fn empty_v0_database_migrates_to_the_current_version() {
    let dir = TempDir::new("v0");
    // A database that exists but has never been migrated: user_version 0, no tables.
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    assert_eq!(
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(conn);

    let store = Store::open(dir.db()).unwrap();
    assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(store.latest_posture().unwrap(), None);
}

#[test]
fn database_from_a_newer_phylax_is_refused() {
    let dir = TempDir::new("newer");
    let conn = rusqlite::Connection::open(dir.db()).unwrap();
    conn.pragma_update(None, "user_version", 99).unwrap();
    drop(conn);

    let err = Store::open(dir.db()).unwrap_err();
    assert!(
        matches!(err, StoreError::SchemaTooNew { found: 99, .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("99"), "{err}");
}

#[test]
fn record_and_read_back_latest_in_order() {
    let dir = TempDir::new("record");
    let mut store = Store::open(dir.db()).unwrap();
    assert_eq!(store.latest_posture().unwrap(), None);

    let first = store
        .record_posture(100, &[row("old", "green", None)])
        .unwrap();
    let second = store.record_posture(200, &rows()).unwrap();
    assert!(second > first);

    let (ts, back) = store.latest_posture().unwrap().unwrap();
    assert_eq!(ts, 200);
    assert_eq!(
        back,
        rows(),
        "rows come back in the order they were recorded"
    );
    assert_eq!(back[1].fix, None);
    assert_eq!(back[0].fix.as_deref(), Some("enable it"));
}

#[test]
fn recording_an_empty_run_is_allowed() {
    let dir = TempDir::new("empty-run");
    let mut store = Store::open(dir.db()).unwrap();
    store.record_posture(5, &[]).unwrap();
    assert_eq!(store.latest_posture().unwrap(), Some((5, Vec::new())));
}

#[test]
fn a_failed_record_leaves_nothing_behind() {
    let dir = TempDir::new("atomic");
    let mut store = Store::open(dir.db()).unwrap();
    // The same check twice in one run violates the (run_id, check_id) key.
    let dup = vec![row("a", "green", None), row("a", "red", None)];
    assert!(store.record_posture(1, &dup).is_err());
    assert_eq!(store.latest_posture().unwrap(), None);
    drop(store);
    assert_eq!(query_i64(&dir.db(), "SELECT count(*) FROM posture_run"), 0);
}

#[test]
fn prune_keeps_only_the_newest_runs_and_their_results() {
    let dir = TempDir::new("prune");
    let mut store = Store::open(dir.db()).unwrap();
    for t in 1..=5 {
        store.record_posture(t * 10, &rows()).unwrap();
    }
    assert_eq!(store.prune_posture(2).unwrap(), 3);
    let (ts, _) = store.latest_posture().unwrap().unwrap();
    assert_eq!(ts, 50);
    drop(store);

    assert_eq!(query_i64(&dir.db(), "SELECT count(*) FROM posture_run"), 2);
    assert_eq!(
        query_i64(&dir.db(), "SELECT count(*) FROM posture_result"),
        6,
        "results of pruned runs are deleted with them (2 runs x 3 rows)"
    );
    assert_eq!(
        query_i64(&dir.db(), "SELECT min(started_at) FROM posture_run"),
        40
    );
}

#[test]
fn prune_with_nothing_to_prune_is_a_no_op() {
    let dir = TempDir::new("prune-noop");
    let mut store = Store::open(dir.db()).unwrap();
    store.record_posture(1, &rows()).unwrap();
    assert_eq!(store.prune_posture(10).unwrap(), 0);
    assert_eq!(store.prune_posture(1).unwrap(), 0);
    assert!(store.latest_posture().unwrap().is_some());
}

#[test]
fn prune_zero_removes_everything() {
    let dir = TempDir::new("prune-zero");
    let mut store = Store::open(dir.db()).unwrap();
    store.record_posture(1, &rows()).unwrap();
    assert_eq!(store.prune_posture(0).unwrap(), 1);
    assert_eq!(store.latest_posture().unwrap(), None);
}

#[test]
fn nothing_is_written_outside_the_database_files() {
    let dir = TempDir::new("confined");
    let mut store = Store::open(dir.db()).unwrap();
    store.record_posture(1, &rows()).unwrap();
    store.prune_posture(0).unwrap();
    drop(store);

    // SQLite's WAL mode adds `-wal` and `-shm` next to the database; nothing else may appear.
    let mut names: Vec<String> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert!(
        names.iter().all(|n| n.starts_with("state.db")),
        "unexpected files: {names:?}"
    );
}

#[test]
fn open_does_not_create_missing_parent_directories() {
    let dir = TempDir::new("no-mkdir");
    let path = dir.0.join("missing/state.db");
    assert!(Store::open(&path).is_err());
    assert!(!dir.0.join("missing").exists());
}

#[test]
fn baseline_and_event_tables_have_the_documented_columns() {
    let dir = TempDir::new("columns");
    drop(Store::open(dir.db()).unwrap());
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
        cols("baseline"),
        [
            "path",
            "blake3",
            "owner_pkg",
            "tier",
            "accepted_at",
            "accepted_by"
        ]
    );
    // The v1 columns keep their order; v2 appends (see tests/store_v2.rs for the full list).
    assert_eq!(
        cols("event")[..8],
        [
            "id",
            "ts",
            "kind",
            "path",
            "severity",
            "summary",
            "detail_json",
            "state"
        ]
    );
    assert_eq!(
        cols("posture_result"),
        ["run_id", "check_id", "status", "summary", "detail", "fix"]
    );
    assert_eq!(cols("posture_run"), ["id", "started_at"]);
}
