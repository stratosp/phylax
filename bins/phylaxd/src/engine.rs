//! The daemon's logic, independent of D-Bus: run posture checks, store the results and
//! answer questions about them.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use phylax_core::config::Config;
use phylax_core::roots::Roots;
use phylax_dbus::{PROTECTION_OFF, PostureItem, StatusInfo};
use phylax_posture::{CheckResult, Context};
use phylax_store::{ResultRow, Store, StoreError};

/// How many posture runs are kept: about three months of daily runs.
pub const KEEP_RUNS: usize = 90;

/// A failure reading or writing the state database.
#[derive(Debug)]
pub struct EngineError(StoreError);

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for EngineError {}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> Self {
        Self(e)
    }
}

/// Runs posture checks against `roots` and keeps their history in the store.
pub struct Engine {
    roots: Roots,
    config: Config,
    store: Mutex<Store>,
    keep_runs: usize,
    /// What `GetStatus` reports.
    protection: Mutex<&'static str>,
}

impl Engine {
    /// An engine that keeps [`KEEP_RUNS`] runs of history.
    pub fn new(roots: Roots, config: Config, store: Store) -> Self {
        Self {
            roots,
            config,
            store: Mutex::new(store),
            keep_runs: KEEP_RUNS,
            protection: Mutex::new(PROTECTION_OFF),
        }
    }

    /// Overrides how many runs are kept (for tests).
    #[cfg(test)]
    pub fn with_keep_runs(mut self, keep_runs: usize) -> Self {
        self.keep_runs = keep_runs;
        self
    }

    /// Whether the posture module is switched on in the configuration.
    pub fn posture_enabled(&self) -> bool {
        self.config.modules.posture
    }

    /// Records the protection mode `GetStatus` reports: one of `phylax_dbus`'s
    /// `PROTECTION_*` names. It is `off` until this is called.
    pub fn set_protection(&self, mode: &'static str) {
        *self.protection() = mode;
    }

    fn protection(&self) -> MutexGuard<'_, &'static str> {
        self.protection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs every posture check as of `now`, stores the run, prunes old runs and returns the
    /// results. With the posture module off nothing runs and nothing is stored.
    pub fn run_posture(&self, now: SystemTime) -> Result<Vec<PostureItem>, EngineError> {
        if !self.posture_enabled() {
            return Ok(Vec::new());
        }
        let mut ctx = Context::new(self.roots.clone(), self.config.clone());
        ctx.now = now;
        let rows: Vec<ResultRow> = phylax_posture::run_all(&ctx)
            .iter()
            .map(row_from_result)
            .collect();
        let mut store = self.store();
        store.record_posture(unix_secs(now), &rows)?;
        store.prune_posture(self.keep_runs)?;
        Ok(rows.iter().map(item_from_row).collect())
    }

    /// The latest stored results; if none are stored yet, runs the checks as of `now`.
    pub fn posture(&self, now: SystemTime) -> Result<Vec<PostureItem>, EngineError> {
        if !self.posture_enabled() {
            return Ok(Vec::new());
        }
        let latest = self.store().latest_posture()?;
        match latest {
            Some((_, rows)) => Ok(rows.iter().map(item_from_row).collect()),
            None => self.run_posture(now),
        }
    }

    /// The daemon's state: version, protection mode, modules and the last posture run.
    pub fn status(&self) -> Result<StatusInfo, EngineError> {
        let m = &self.config.modules;
        let last_posture_run = self.store().latest_posture()?.map_or(0, |(ts, _)| ts);
        Ok(StatusInfo {
            version: phylax_core::VERSION.to_owned(),
            protection_mode: (*self.protection()).to_owned(),
            modules: [
                ("posture", m.posture),
                ("persistence", m.persistence),
                ("package_trust", m.package_trust),
                ("targeted_scans", m.targeted_scans),
                ("behaviour", m.behaviour),
            ]
            .into_iter()
            .map(|(name, on)| (name.to_owned(), on))
            .collect(),
            last_posture_run,
        })
    }
}

/// Seconds since the Unix epoch (0 for a clock before it).
fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Converts a stored row to its wire form. The store keeps no title, so it comes from the
/// check registry (falling back to the id for a check that no longer exists); no fix becomes
/// the empty string.
pub fn item_from_row(row: &ResultRow) -> PostureItem {
    let title = phylax_posture::registry()
        .iter()
        .find(|c| c.id() == row.check_id)
        .map_or_else(|| row.check_id.clone(), |c| c.title().to_owned());
    PostureItem {
        id: row.check_id.clone(),
        title,
        status: row.status.clone(),
        summary: row.summary.clone(),
        detail: row.detail.clone(),
        fix: row.fix.clone().unwrap_or_default(),
    }
}

/// Converts a check result to a stored row.
pub fn row_from_result(r: &CheckResult) -> ResultRow {
    ResultRow {
        check_id: r.id.to_owned(),
        status: r.status.to_string(),
        summary: r.summary.clone(),
        detail: r.detail.clone(),
        fix: r.fix.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use phylax_core::Status;

    use super::*;

    /// A fresh temporary directory, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "phylaxd-engine-{}-{}",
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

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn engine(dir: &TempDir, config: Config) -> Engine {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/default");
        let store = Store::open(dir.0.join("state.db")).unwrap();
        Engine::new(Roots::under(&root), config, store)
    }

    /// How many posture runs are stored (and, as a side effect, deletes them all).
    fn drain_runs(e: &Engine) -> usize {
        e.store.lock().unwrap().prune_posture(0).unwrap()
    }

    #[test]
    fn run_posture_checks_the_fixture_and_stores_the_result() {
        let dir = TempDir::new();
        let e = engine(&dir, Config::default());
        let items = e.run_posture(at(1_000)).unwrap();
        assert_eq!(items.len(), phylax_posture::registry().len());
        assert_eq!(items[0].id, "secure-boot");
        assert_eq!(items[0].title, "Secure Boot");
        assert_eq!(items[0].status, "green");
        assert_ne!(items[0].summary, "");
        assert_eq!(items[0].fix, "");
        assert_eq!(e.status().unwrap().last_posture_run, 1_000);
        assert_eq!(
            e.posture(at(2_000)).unwrap(),
            items,
            "reads back what was stored"
        );
    }

    #[test]
    fn posture_runs_the_checks_only_when_nothing_is_stored() {
        let dir = TempDir::new();
        let e = engine(&dir, Config::default());
        let first = e.posture(at(500)).unwrap();
        assert_eq!(first.len(), phylax_posture::registry().len());
        assert_eq!(e.status().unwrap().last_posture_run, 500);
        let _ = e.posture(at(900)).unwrap();
        assert_eq!(e.status().unwrap().last_posture_run, 500, "no second run");
        assert_eq!(drain_runs(&e), 1);
    }

    #[test]
    fn old_runs_are_pruned() {
        let dir = TempDir::new();
        let e = engine(&dir, Config::default()).with_keep_runs(2);
        for t in 1..=5 {
            e.run_posture(at(t * 10)).unwrap();
        }
        assert_eq!(e.status().unwrap().last_posture_run, 50);
        assert_eq!(drain_runs(&e), 2);
    }

    #[test]
    fn the_default_retention_is_90_runs() {
        assert_eq!(KEEP_RUNS, 90);
    }

    #[test]
    fn with_the_posture_module_off_nothing_is_checked_or_stored() {
        let dir = TempDir::new();
        let mut config = Config::default();
        config.modules.posture = false;
        let e = engine(&dir, config);
        assert_eq!(e.run_posture(at(1)).unwrap(), Vec::<PostureItem>::new());
        assert_eq!(e.posture(at(2)).unwrap(), Vec::<PostureItem>::new());
        assert_eq!(e.status().unwrap().last_posture_run, 0);
        assert_eq!(drain_runs(&e), 0);
    }

    #[test]
    fn status_reports_version_modules_and_no_protection_yet() {
        let dir = TempDir::new();
        let mut config = Config::default();
        config.modules.package_trust = false;
        config.modules.behaviour = true;
        let s = engine(&dir, config).status().unwrap();
        assert_eq!(s.version, phylax_core::VERSION);
        assert_eq!(s.protection_mode, "off");
        assert_eq!(s.last_posture_run, 0);
        let modules: Vec<_> = s.modules.iter().map(|(n, on)| (n.as_str(), *on)).collect();
        assert_eq!(
            modules,
            [
                ("posture", true),
                ("persistence", true),
                ("package_trust", false),
                ("targeted_scans", true),
                ("behaviour", true),
            ]
        );
    }

    #[test]
    fn rows_convert_to_items_with_titles_from_the_registry() {
        let row = ResultRow {
            check_id: "secure-boot".into(),
            status: "amber".into(),
            summary: "s".into(),
            detail: "d".into(),
            fix: Some("f".into()),
        };
        let item = item_from_row(&row);
        assert_eq!(
            (
                item.id.as_str(),
                item.title.as_str(),
                item.status.as_str(),
                item.fix.as_str()
            ),
            ("secure-boot", "Secure Boot", "amber", "f")
        );
        let none = ResultRow {
            fix: None,
            ..row.clone()
        };
        assert_eq!(item_from_row(&none).fix, "");
        let removed = ResultRow {
            check_id: "long-gone".into(),
            ..row
        };
        assert_eq!(
            item_from_row(&removed).title,
            "long-gone",
            "falls back to the id"
        );
    }

    #[test]
    fn results_convert_to_rows() {
        let r = CheckResult::new("a", "A", Status::Red, "sum", "det").with_fix("do it");
        let row = row_from_result(&r);
        assert_eq!(
            (
                row.check_id.as_str(),
                row.status.as_str(),
                row.summary.as_str(),
                row.detail.as_str(),
                row.fix.as_deref()
            ),
            ("a", "red", "sum", "det", Some("do it"))
        );
        assert_eq!(
            row_from_result(&CheckResult::new("b", "B", Status::Green, "s", "d")).fix,
            None
        );
    }
}
