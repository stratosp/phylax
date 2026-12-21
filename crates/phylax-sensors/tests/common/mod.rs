//! Shared helpers: a temp directory and a collector for watcher reports.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use phylax_sensors::watch::{Options, Report, Target, Watcher};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("phylax-watch-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Resolve symlinks so paths compare equal to what the watcher reports.
        Self(std::fs::canonicalize(&dir).unwrap())
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn fast() -> Options {
    Options {
        debounce: Duration::from_millis(100),
        max_age: Duration::from_millis(800),
        max_pending: 4096,
    }
}

pub struct Run {
    pub watcher: Watcher,
    pub rx: Receiver<Report>,
}

pub fn run(targets: Vec<Target>, opts: Options) -> Run {
    let (tx, rx) = channel();
    let watcher = Watcher::start(targets, opts, move |r| {
        let _ = tx.send(r);
    })
    .unwrap();
    Run { watcher, rx }
}

impl Run {
    /// Collects reports until none arrives for `quiet`.
    pub fn settle(&self, quiet: Duration) -> Vec<Report> {
        let mut out = Vec::new();
        while let Ok(r) = self.rx.recv_timeout(quiet) {
            out.push(r);
        }
        out
    }

    /// Waits up to 5 s for a report matching `f`.
    pub fn wait_for(&self, mut f: impl FnMut(&Report) -> bool) -> Option<Report> {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let left = end.checked_duration_since(Instant::now())?;
            match self.rx.recv_timeout(left) {
                Ok(r) if f(&r) => return Some(r),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}

pub fn changes(reports: &[Report], path: &Path) -> Vec<phylax_sensors::watch::Kind> {
    reports
        .iter()
        .filter_map(|r| match r {
            Report::Change(c) if c.path == path => Some(c.kind),
            _ => None,
        })
        .collect()
}
