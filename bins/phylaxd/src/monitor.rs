//! The event pipeline (ARCHITECTURE 4A, steps 2 to 7; threats T15 to T18, T20): from a path
//! that changed to a stored, explained event.
//!
//! The watcher has already debounced. Here each path is read ([`content`]), compared with what
//! was accepted and what was last there, judged by the rules and recorded. Nothing on the
//! system is changed: allowing and reverting belong to `phylax-actiond`.
//!
//! A change found while the daemon was not running is reported at the next start, by
//! comparing with what was last seen. On the very first start there is nothing to compare
//! with, so what is there is noted without events and without being accepted: judging it is
//! the first run's job (#80).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use phylax_core::Severity;
use phylax_core::config::Watch;
use phylax_core::parse::sanitise_for_display;
use phylax_core::paths::{Tier, WatchedPaths};
use phylax_core::roots::Roots;
use phylax_core::rules::{Entry, LoadReport, Rules};
use phylax_core::users;
use phylax_pkgtrust::{Options as IndexOptions, PackageIndex};
use phylax_sensors::content::{self, Content};
use phylax_sensors::watch::{Report, Target, targets_for};
use phylax_store::{Event, FileMeta, NewEvent, Seen, Snapshots, Store, StoreError};
use tracing::{debug, info, warn};

use crate::transaction::{self, Before, Transaction};

/// The `kind` of the events made here.
const KIND: &str = "persistence";
/// Links into these folders are a way to run something anyone can replace.
const WRITABLE: [&str; 4] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/"];

/// What to announce about a new or worsened event. It carries no path: the signal is
/// broadcast to every user (T15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The event id.
    pub id: u64,
    /// Its severity.
    pub severity: &'static str,
    /// Phylax's own words for what happened.
    pub title: String,
}

/// Turns a verdict into a request to review what a package's scripts may have done (T10).
fn review(verdict: &mut Verdict, scripts: &[String]) {
    verdict.severity = verdict.severity.max(Severity::Medium);
    "A change during a package install needs review".clone_into(&mut verdict.title);
    let named: Vec<String> = scripts
        .iter()
        .take(3)
        .map(|s| sanitise_for_display(s))
        .collect();
    let more = if scripts.len() > 3 { " and others" } else { "" };
    verdict.summary = format!(
        "{} This happened while pacman ran scripts of {}{more}, not from a signed repository.",
        verdict.summary,
        named.join(", ")
    );
}

/// Owner and mode from before the first write an event describes, for Revert (#72).
fn previous_meta(open: Option<&Event>, seen: Option<&Seen>) -> serde_json::Value {
    match open {
        Some(event) => serde_json::from_str::<serde_json::Value>(&event.record.detail_json)
            .map_or(serde_json::Value::Null, |d| d["previous"].clone()),
        None => seen.and_then(|s| s.meta).map_or(
            serde_json::Value::Null,
            |m| serde_json::json!({ "mode": m.mode, "uid": m.uid, "gid": m.gid }),
        ),
    }
}

/// Where a change came from, in words.
fn provenance(package: Option<&str>, scripts: &[String]) -> String {
    if !scripts.is_empty() {
        return format!("scripts of {}", scripts.join(", "));
    }
    package.map_or_else(
        || "outside any package".to_owned(),
        |p| format!("package {p}"),
    )
}

/// What `content` found, or `None` if there is no file or link there.
fn current(found: Content) -> Option<Current> {
    let unread = matches!(found, Content::ForeignOwner { .. });
    let (blake3, bytes, link) = match found {
        Content::Missing | Content::NotAFile => return None,
        Content::Symlink { target, blake3 } => (blake3, Vec::new(), Some(target)),
        Content::ForeignOwner { blake3 } => (blake3, Vec::new(), None),
        Content::File { blake3, head } => (blake3, head, None),
    };
    Some(Current {
        blake3,
        bytes: Some(bytes),
        link,
        meta: None,
        unread,
    })
}

/// Whether the event's path existed before the first write it describes.
fn existed_before(detail_json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(detail_json)
        .ok()
        .and_then(|v| v["existed"].as_bool())
        .unwrap_or(true)
}

/// Turns changed paths into events.
pub struct Monitor {
    root: PathBuf,
    watched: WatchedPaths,
    rules: Rules,
    store: Store,
    snapshots: Snapshots,
    packages: Option<PackageIndex>,
    /// Each home, as users know it, and who owns it.
    homes: Vec<(String, u32)>,
    /// True until the first scan of a database that has never seen anything.
    priming: bool,
    /// While a pacman transaction window is open, changes outside the homes wait for its end.
    window_open: bool,
    /// Set only while the changes made during a transaction are judged.
    finished: Option<Finished>,
    roots: Roots,
    state_dir: PathBuf,
}

/// A transaction that has ended, and who owned what it removed.
struct Finished {
    transaction: Transaction,
    removed: HashMap<String, String>,
}

/// What a path holds now, reduced to what the pipeline needs.
struct Current {
    blake3: String,
    /// `None` if nothing is there.
    bytes: Option<Vec<u8>>,
    link: Option<PathBuf>,
    /// Owner and mode of a regular file.
    meta: Option<FileMeta>,
    /// Another user's file in a home: it is not read, so there is no copy to go back to.
    unread: bool,
}

/// A path whose content is new.
struct Changed<'a> {
    path: &'a str,
    current: Current,
    seen: Option<Seen>,
    accepted: bool,
    tier: Tier,
    critical: bool,
    owner: Option<u32>,
}

/// The judgement on one change.
struct Verdict {
    severity: Severity,
    summary: String,
    title: String,
    rules: Vec<String>,
}

impl Monitor {
    /// Opens the database, rules and package index. `state_dir` gets the snapshots and the
    /// package index cache.
    pub fn new(
        roots: &Roots,
        watch: &Watch,
        state_dir: &Path,
    ) -> Result<(Self, LoadReport), String> {
        let watched = WatchedPaths::resolve(roots, watch)
            .map_err(|e| format!("cannot read the user list: {e}"))?;
        for r in watched.rejected() {
            warn!(
                "[watch] {}: ignoring {}: {}",
                r.setting,
                sanitise_for_display(&r.pattern),
                r.reason
            );
        }
        let (rules, report) = Rules::load(roots);
        let store = Store::open(state_dir.join("state.db")).map_err(|e| e.to_string())?;
        let snapshots = Snapshots::open(state_dir.join("snapshots")).map_err(|e| e.to_string())?;
        let options = IndexOptions {
            cache: Some(state_dir.join("pkgindex.bin")),
            ..IndexOptions::default()
        };
        let packages = PackageIndex::open_with(roots, &options)
            .map_err(|e| warn!("events will not name packages: {e}"))
            .ok();
        let (root_home, user_homes) =
            users::homes(roots).map_err(|e| format!("cannot read the user list: {e}"))?;
        let homes = std::iter::once(root_home)
            .chain(user_homes)
            .filter_map(|h| Some((h.shown, fs::metadata(&h.real).ok()?.uid())))
            .collect();
        let priming = store.seen_paths().map_err(|e| e.to_string())?.is_empty();
        let window_open = store.current_txn().map_err(|e| e.to_string())?.is_some();
        Ok((
            Self {
                root: roots.root.clone(),
                watched,
                rules,
                store,
                snapshots,
                packages,
                homes,
                priming,
                window_open,
                finished: None,
                roots: roots.clone(),
                state_dir: state_dir.to_path_buf(),
            },
            report,
        ))
    }

    /// What to give the watcher, as paths on disk.
    pub fn targets(&self) -> Vec<Target> {
        targets_for(&self.watched)
            .into_iter()
            .map(|t| Target::new(self.on_disk(&t.path), t.scope))
            .collect()
    }

    fn on_disk(&self, logical: &Path) -> PathBuf {
        self.root.join(logical.strip_prefix("/").unwrap_or(logical))
    }

    /// The path as the system knows it. A name that is not UTF-8 is shown with replacement
    /// characters; it is only ever used as a key and a label.
    fn logical(&self, on_disk: &Path) -> Option<String> {
        let rest = on_disk.strip_prefix(&self.root).ok()?;
        Some(format!("/{}", rest.to_string_lossy()))
    }

    fn home_of(&self, path: &str) -> Option<u32> {
        self.homes
            .iter()
            .find(|(home, _)| {
                path.strip_prefix(home.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(|(_, uid)| *uid)
    }

    /// Acts on one report from the watcher.
    pub fn report(&mut self, report: Report, now: u64) -> Vec<Notice> {
        match report {
            Report::Change(change) => {
                self.refresh_packages();
                self.check_and_log(&change.path, now).into_iter().collect()
            }
            Report::Lost { dropped, kernel } => {
                warn!("changes were lost ({dropped} dropped, kernel: {kernel}); rescanning");
                self.scan(now)
            }
            Report::WatchLimit { path } => {
                warn!(
                    "the inotify watch limit is spent; not watching {}",
                    sanitise_for_display(&path.to_string_lossy())
                );
                Vec::new()
            }
        }
    }

    /// Checks every watched file, and every file seen before that is no longer listed.
    pub fn scan(&mut self, now: u64) -> Vec<Notice> {
        self.refresh_packages();
        let mut present = HashSet::new();
        let mut notices = Vec::new();
        for target in self.targets() {
            for file in content::files(&target) {
                if let Some(key) = self.logical(&file)
                    && present.insert(key)
                {
                    notices.extend(self.check_and_log(&file, now));
                }
            }
        }
        match self.store.seen_paths() {
            Ok(seen) => {
                for path in seen.iter().filter(|p| !present.contains(*p)) {
                    let file = self.on_disk(Path::new(path));
                    notices.extend(self.check_and_log(&file, now));
                }
            }
            Err(e) => warn!("cannot list what was seen: {e}"),
        }
        if std::mem::take(&mut self.priming) {
            info!("first start: noted {} watched files", present.len());
        }
        notices
    }

    /// The window that is open, as its id and when it opened.
    pub fn open_window(&self) -> Option<(i64, u64)> {
        let txn = self.store.current_txn().ok().flatten()?;
        Some((txn.id, txn.opened_at))
    }

    /// Opens a transaction window: judges what is already there, then notes what is
    /// installed. A window left open is closed and judged first.
    pub fn begin(&mut self, now: u64) -> Result<(i64, Vec<Notice>), String> {
        if let Some((id, _)) = self.open_window() {
            self.close(id, now);
        }
        let notices = self.scan(now);
        let before = Before::take(&self.roots).map_err(|e| format!("cannot list packages: {e}"))?;
        before
            .save(&self.state_dir)
            .map_err(|e| format!("cannot save the package list: {e}"))?;
        let id = self.store.open_txn(0, now).map_err(|e| e.to_string())?;
        self.window_open = true;
        Ok((id, notices))
    }

    fn close(&mut self, id: i64, now: u64) {
        if let Err(e) = self.store.close_txn(id, now) {
            warn!("cannot close the transaction window: {e}");
        }
        self.window_open = false;
    }

    /// Ends the open window and judges what changed during it. `None` if none is open.
    pub fn end(&mut self, now: u64) -> Option<Vec<Notice>> {
        let (id, _) = self.open_window()?;
        // Who owned what is gone, from the index as it was before the transaction.
        let gone: Vec<(String, String)> = self
            .store
            .seen_paths()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| fs::symlink_metadata(self.on_disk(Path::new(p))).is_err())
            .filter_map(|p| {
                let owner = self.packages.as_ref()?.owner_of(Path::new(&p))?;
                Some((p, owner.name))
            })
            .collect();
        let transaction = Before::load(&self.state_dir).and_then(|before| {
            before
                .finish(&self.roots)
                .map_err(|e| warn!("cannot list packages: {e}"))
                .ok()
        });
        if transaction.is_none() {
            warn!("what the transaction did is unknown; judging its changes as usual");
        }
        self.close(id, now);
        self.finished = transaction.map(|transaction| Finished {
            transaction,
            removed: gone.into_iter().collect(),
        });
        let notices = self.scan(now);
        self.finished = None;
        transaction::forget(&self.state_dir);
        Some(notices)
    }

    /// Closes window `id` if it is still open, trusting nothing that changed in it.
    pub fn expire(&mut self, id: i64, now: u64) -> Option<Vec<Notice>> {
        if self.open_window()?.0 != id {
            return None;
        }
        self.close(id, now);
        transaction::forget(&self.state_dir);
        Some(self.scan(now))
    }

    /// Whether a package in the finished transaction lists this path.
    fn listed_owner(&self, path: &str, gone: bool) -> Option<String> {
        let finished = self.finished.as_ref()?;
        let members = &finished.transaction.members;
        if gone {
            return finished
                .removed
                .get(path)
                .filter(|p| members.contains(*p))
                .cloned();
        }
        self.packages
            .as_ref()?
            .owners_of(Path::new(path))
            .into_iter()
            .map(|p| p.name)
            .find(|p| members.contains(p))
    }

    /// Drops events past their retention.
    pub fn prune(&mut self, now: u64) {
        if let Err(e) = self.store.prune_events(now, &self.snapshots) {
            warn!("cannot prune old events: {e}");
        }
    }

    fn refresh_packages(&mut self) {
        // Not while pacman runs: the end of the window asks the old index who owned what is gone.
        if self.window_open {
            return;
        }
        if let Some(index) = &mut self.packages
            && let Err(e) = index.refresh()
        {
            warn!("cannot refresh the package index: {e}");
        }
    }

    fn check_and_log(&mut self, file: &Path, now: u64) -> Option<Notice> {
        match self.check(file, now) {
            Ok(notice) => notice,
            Err(e) => {
                warn!("cannot record a change: {e}");
                None
            }
        }
    }

    /// The pipeline for one path on disk.
    fn check(&mut self, file: &Path, now: u64) -> Result<Option<Notice>, StoreError> {
        let Some(path) = self.logical(file) else {
            return Ok(None);
        };
        // Unwatched and excluded paths reach here: a glob is watched through its directory.
        if !matches!(self.watched.classify(&path), Ok(Some(_))) {
            return Ok(None);
        }
        let owner = self.home_of(&path);
        // pacman may still be writing: wait for the end of the transaction (the window).
        if self.window_open && owner.is_none() {
            return Ok(None);
        }
        let found = match content::read(file, owner) {
            Ok(found) => found,
            Err(e) => {
                debug!("cannot read a watched file: {e}");
                return Ok(None);
            }
        };
        match current(found) {
            Some(mut current) => {
                current.meta = fs::symlink_metadata(file)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map(|m| FileMeta {
                        mode: m.mode() & 0o7777,
                        uid: m.uid(),
                        gid: m.gid(),
                    });
                self.compare(&path, current, now)
            }
            None => self.check_gone(&path, now),
        }
    }

    /// Compares what is there with what was accepted and last seen, and records an event if
    /// it is new.
    fn compare(
        &mut self,
        path: &str,
        current: Current,
        now: u64,
    ) -> Result<Option<Notice>, StoreError> {
        let Ok(Some(watched)) = self.watched.classify(path) else {
            return Ok(None);
        };
        let (tier, critical) = (watched.tier, watched.critical);
        let owner = self.home_of(path);
        let seen = self.store.seen(path)?;
        if let Some(s) = seen.as_ref().filter(|s| s.blake3 == current.blake3) {
            // Rows from before owner and mode were kept.
            if s.meta.is_none() && current.meta.is_some() {
                let meta = current.meta;
                self.store.put_seen(path, &Seen { meta, ..s.clone() })?;
            }
            return Ok(None);
        }
        let accepted = self.store.baseline_hash(path)?;
        if self.priming || accepted.as_deref() == Some(&current.blake3) {
            self.remember(path, &current, seen.as_ref())?;
            return Ok(None);
        }
        // A file that a package in the transaction lists is what pacman installed or removed.
        let listed = owner
            .is_none()
            .then(|| self.listed_owner(path, current.bytes.is_none()))
            .flatten();
        if let Some(package) = listed {
            if current.bytes.is_some() {
                self.store.accept_baseline(
                    path,
                    &current.blake3,
                    Some(&package),
                    tier.as_str(),
                    now,
                    "pacman",
                )?;
            }
            self.remember(path, &current, seen.as_ref())?;
            return Ok(None);
        }

        self.record(
            &Changed {
                path,
                current,
                seen,
                accepted: accepted.is_some(),
                tier,
                critical,
                owner,
            },
            now,
        )
    }

    /// Judges a change and stores it, as a new event or as more of an unresolved one.
    fn record(&mut self, changed: &Changed<'_>, now: u64) -> Result<Option<Notice>, StoreError> {
        let Changed {
            path,
            current,
            seen,
            accepted,
            tier,
            critical,
            owner,
        } = changed;
        let (path, tier, critical, owner) = (*path, *tier, *critical, *owner);
        // One unresolved event per path (the writer is unknown to inotify): it describes the
        // change since before the first write, which is also the version to go back to.
        let open = self.store.open_event(path, None)?;
        let existed = open.as_ref().map_or_else(
            || seen.is_some() || *accepted,
            |event| existed_before(&event.record.detail_json),
        );
        let kept = match &open {
            Some(event) => event.record.prev_snapshot.as_deref(),
            None => seen.as_ref().and_then(|s| s.snapshot.as_deref()),
        };
        let kept = match kept {
            Some(name) => self.snapshots.read(name)?,
            None => None,
        };
        // Something that existed but was not text has an empty earlier version.
        let previous = existed.then(|| kept.clone().unwrap_or_default());

        let package = self
            .packages
            .as_ref()
            .and_then(|i| i.owner_of(Path::new(path)))
            .map(|p| p.name);
        let entry = Entry::new(
            path,
            tier,
            critical,
            package.as_deref(),
            previous.as_deref(),
            current.bytes.as_deref(),
        );
        let mut verdict = self.judge(&entry, current.link.as_deref());
        let Some(scripts) = self.during_transaction(&mut verdict, owner) else {
            // Only seen, not accepted: "re-verify" will still ask about it.
            self.remember(path, current, seen.as_ref())?;
            return Ok(None);
        };
        let old_severity = open
            .as_ref()
            .and_then(|e| Severity::parse(&e.record.severity));
        let worse = old_severity.is_none_or(|old| verdict.severity > old);
        let keep_old = old_severity.is_some_and(|old| old > verdict.severity);
        let before = previous_meta(open.as_ref(), seen.as_ref());
        let detail = serde_json::json!({
            "change": entry.change.as_str(),
            "existed": existed,
            "previous": before,
            "blake3": current.blake3,
            "rules": verdict.rules,
            "link": current.link.as_ref().map(|t| sanitise_for_display(&t.to_string_lossy())),
            "transaction": self.finished.is_some(),
            "provenance": provenance(package.as_deref(), &scripts),
        })
        .to_string();
        let mut record = NewEvent {
            ts: now,
            kind: KIND.to_owned(),
            path: path.to_owned(),
            severity: verdict.severity.as_str().to_owned(),
            summary: verdict.summary,
            detail_json: detail,
            state: "new".to_owned(),
            uid: Some(owner.unwrap_or(0)),
            program: None,
            package: scripts.first().cloned().or(package),
            tier: Some(tier.as_str().to_owned()),
            blocked: false,
            prev_snapshot: None,
        };
        let id = if let Some(event) = open {
            if keep_old {
                record.severity = event.record.severity;
                record.summary = event.record.summary;
            }
            self.store.update_open_event(event.id, &record)?;
            event.id
        } else {
            if let Some(bytes) = kept.as_ref().filter(|_| existed) {
                record.prev_snapshot = self.snapshots.capture(&self.watched, path, bytes)?;
            }
            self.store.record_event(&record)?
        };
        // Only now: had recording failed, the next look must still find the change.
        self.remember(path, current, seen.as_ref())?;
        Ok(worse.then(|| Notice {
            id: u64::try_from(id).unwrap_or_default(),
            severity: verdict.severity.as_str(),
            title: verdict.title,
        }))
    }

    /// For a change left over after the files a transaction installed: its scripts and hooks
    /// made it, or anything else running as root meanwhile (inotify cannot tell them apart).
    /// Files in a home are never put down to pacman, which installs nothing there.
    /// `None` if it needs no event; otherwise the untrusted packages to name, and `verdict`
    /// turned into a request to review when there are any.
    fn during_transaction(&self, verdict: &mut Verdict, owner: Option<u32>) -> Option<Vec<String>> {
        let Some(finished) = self.finished.as_ref().filter(|_| owner.is_none()) else {
            return Some(Vec::new());
        };
        let t = &finished.transaction;
        if !t.suspects.is_empty() {
            review(verdict, &t.suspects);
        } else if !t.members.is_empty() && verdict.severity < Severity::High {
            // Every script that ran is from a signed repository package.
            return None;
        }
        Some(t.suspects.clone())
    }

    /// A path with nothing readable as a file: it was removed, or is now a directory.
    fn check_gone(&mut self, path: &str, now: u64) -> Result<Option<Notice>, StoreError> {
        // A removed or moved directory takes what was in it along.
        let below = format!("{path}/");
        let mut notice = None;
        for child in self.store.seen_paths()? {
            if child.starts_with(&below) {
                let child = self.on_disk(Path::new(&child));
                notice = self.check(&child, now)?.or(notice);
            }
        }
        if self.store.seen(path)?.is_none() {
            return Ok(notice);
        }
        let gone = Current {
            blake3: String::new(),
            bytes: None,
            link: None,
            meta: None,
            unread: false,
        };
        Ok(self.compare(path, gone, now)?.or(notice))
    }

    fn judge(&self, entry: &Entry, link: Option<&Path>) -> Verdict {
        let findings = self.rules.evaluate(entry);
        let what = match entry.change {
            phylax_core::rules::Change::Created => "added",
            phylax_core::rules::Change::Modified => "changed",
            phylax_core::rules::Change::Deleted => "removed",
        };
        let shown = sanitise_for_display(&entry.path);
        let mut verdict = Verdict {
            severity: Severity::Low,
            summary: format!("\"{shown}\" was {what}."),
            title: "A startup location changed".to_owned(),
            rules: findings.iter().map(|f| f.rule_id.clone()).collect(),
        };
        if let Some(top) = findings.into_iter().next() {
            verdict.severity = top.severity;
            verdict.summary = top.reason;
            verdict.title = top.title;
        }
        if let Some(target) = link {
            let target = target.to_string_lossy();
            let writable =
                WRITABLE.iter().any(|d| target.starts_with(d)) && !entry.path.starts_with("/home/");
            if writable && verdict.severity < Severity::High {
                verdict.severity = Severity::High;
                "Startup link points into a writable folder".clone_into(&mut verdict.title);
                verdict.summary = format!(
                    "\"{shown}\" is a link to \"{}\", in a folder ordinary programs can write to.",
                    sanitise_for_display(&target)
                );
            }
        }
        verdict
    }

    /// Records what is at `path`, replacing the earlier copy.
    fn remember(
        &mut self,
        path: &str,
        current: &Current,
        old: Option<&Seen>,
    ) -> Result<(), StoreError> {
        match &current.bytes {
            None => self.store.remove_seen(path)?,
            Some(bytes) => {
                let snapshot = if current.link.is_none() && !current.unread {
                    self.snapshots.capture(&self.watched, path, bytes)?
                } else {
                    None
                };
                self.store.put_seen(
                    path,
                    &Seen {
                        blake3: current.blake3.clone(),
                        snapshot,
                        meta: current.meta,
                    },
                )?;
            }
        }
        if let Some(name) = old.and_then(|s| s.snapshot.as_deref()) {
            self.snapshots.remove(name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU32, Ordering};

    use phylax_store::{EventQuery, Viewer};

    use super::*;

    const UNITS: &str = "etc/systemd/system";

    /// A temporary system tree with the shipped rules, one user and one package.
    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "phylaxd-monitor-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&dir);
            let t = Self(dir);
            t.write("etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n");
            for d in [UNITS, "home/alice/.config/autostart", "root", "state"] {
                fs::create_dir_all(t.0.join(d)).unwrap();
            }
            t.write(
                "usr/share/phylax/rules/persistence/startup-entries.yaml",
                include_str!("../../../rules/persistence/startup-entries.yaml"),
            );
            t.write(
                "var/lib/pacman/local/demo-1.0-1/desc",
                "%NAME%\ndemo\n\n%VERSION%\n1.0-1\n\n",
            );
            t.write(
                "var/lib/pacman/local/demo-1.0-1/files",
                "%FILES%\netc/systemd/system/demo.service\n",
            );
            t
        }

        fn write(&self, path: &str, content: &str) -> PathBuf {
            let p = self.0.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, content).unwrap();
            p
        }

        /// A monitor that has done its first scan.
        fn monitor(&self) -> Monitor {
            let (mut m, report) = Monitor::new(
                &Roots::under(&self.0),
                &Watch::default(),
                &self.0.join("state"),
            )
            .unwrap();
            assert_eq!(report.problems, []);
            m.scan(1);
            m
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn events(m: &Monitor) -> Vec<Event> {
        m.store
            .list_events(Viewer::All, &EventQuery::default())
            .unwrap()
    }

    fn snapshot(m: &Monitor, e: &Event) -> Option<String> {
        m.store
            .read_snapshot(&m.snapshots, e.id, Viewer::All)
            .unwrap()
            .map(|b| String::from_utf8(b).unwrap())
    }

    const EVIL: &str = "[Service]\nExecStart=/tmp/x --steal\n";

    #[test]
    fn the_first_scan_notes_what_is_there_without_events() {
        let t = Tree::new();
        t.write("etc/systemd/system/old.service", EVIL);
        let m = t.monitor();
        assert_eq!(events(&m), []);
        // Noted, not accepted.
        assert!(
            m.store
                .seen("/etc/systemd/system/old.service")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            m.store
                .baseline_hash("/etc/systemd/system/old.service")
                .unwrap(),
            None
        );
    }

    #[test]
    fn a_new_unit_running_from_tmp_is_recorded() {
        let t = Tree::new();
        let mut m = t.monitor();
        let f = t.write("etc/systemd/system/evil.service", EVIL);
        let notice = m.check(&f, 100).unwrap().unwrap();
        assert_eq!(notice.severity, "high");
        assert!(!notice.title.contains("evil"), "{}", notice.title);
        let e = &events(&m)[0];
        assert_eq!(e.record.path, "/etc/systemd/system/evil.service");
        assert_eq!(e.record.severity, "high");
        assert!(
            e.record.summary.contains("\"/tmp/x\""),
            "{}",
            e.record.summary
        );
        assert!(
            e.record
                .detail_json
                .contains(blake3::hash(EVIL.as_bytes()).to_hex().as_str())
        );
        assert_eq!(e.record.uid, Some(0));
        assert_eq!(e.record.package, None);
        assert_eq!(e.record.tier.as_deref(), Some("blocked"));
        // Unchanged content raises nothing more.
        assert_eq!(m.check(&f, 101).unwrap(), None);
        assert_eq!(events(&m).len(), 1);
    }

    #[test]
    fn a_change_keeps_the_version_from_before_it() {
        let t = Tree::new();
        let f = t.write(
            "home/alice/.config/autostart/a.desktop",
            "[Desktop Entry]\nExec=ls\n",
        );
        let mut m = t.monitor();
        for n in 0..1000 {
            fs::write(&f, format!("[Desktop Entry]\nExec=/tmp/{n}\n")).unwrap();
            m.check(&f, 100 + n).unwrap();
        }
        let all = events(&m);
        assert_eq!(all.len(), 1, "one noisy writer is one event");
        assert_eq!(all[0].record.ts, 1099);
        assert!(all[0].record.uid.is_some());
        assert_eq!(snapshot(&m, &all[0]).unwrap(), "[Desktop Entry]\nExec=ls\n");
    }

    #[test]
    fn a_package_owned_file_names_its_package() {
        let t = Tree::new();
        let mut m = t.monitor();
        let f = t.write(
            "etc/systemd/system/demo.service",
            "[Service]\nExecStart=/usr/bin/demo\n",
        );
        m.check(&f, 5).unwrap();
        assert_eq!(events(&m)[0].record.package.as_deref(), Some("demo"));
        assert!(events(&m)[0].record.detail_json.contains("package demo"));
    }

    #[test]
    fn a_later_harmless_write_does_not_lower_the_severity() {
        let t = Tree::new();
        let mut m = t.monitor();
        let f = t.write("etc/systemd/system/evil.service", EVIL);
        m.check(&f, 5).unwrap();
        fs::write(&f, "[Service]\nExecStart=/usr/bin/true\n").unwrap();
        assert_eq!(m.check(&f, 6).unwrap(), None);
        assert_eq!(events(&m)[0].record.severity, "high");
    }

    #[test]
    fn accepted_content_raises_nothing() {
        let t = Tree::new();
        let mut m = t.monitor();
        let hash = blake3::hash(EVIL.as_bytes()).to_hex().to_string();
        m.store
            .accept_baseline(
                "/etc/systemd/system/a.service",
                &hash,
                None,
                "blocked",
                1,
                "user:alice",
            )
            .unwrap();
        let f = t.write("etc/systemd/system/a.service", EVIL);
        assert_eq!(m.check(&f, 5).unwrap(), None);
        assert_eq!(events(&m), []);
    }

    #[test]
    fn changes_made_while_stopped_are_found_at_the_next_start() {
        let t = Tree::new();
        let kept = t.write("etc/systemd/system/kept.service", "[Unit]\n");
        let gone = t.write("etc/systemd/system/sub/gone.service", "[Unit]\n");
        drop(t.monitor());
        fs::write(&kept, EVIL).unwrap();
        fs::remove_dir_all(gone.parent().unwrap()).unwrap();
        let m = t.monitor();
        let mut paths: Vec<_> = events(&m).into_iter().map(|e| e.record.path).collect();
        paths.sort();
        assert_eq!(
            paths,
            [
                "/etc/systemd/system/kept.service",
                "/etc/systemd/system/sub/gone.service"
            ]
        );
    }

    #[test]
    fn a_link_into_tmp_is_flagged_and_not_followed() {
        let t = Tree::new();
        let mut m = t.monitor();
        let link = t.0.join("etc/systemd/system/l.service");
        symlink("/tmp/planted.service", &link).unwrap();
        assert_eq!(m.check(&link, 5).unwrap().unwrap().severity, "high");
        let e = &events(&m)[0];
        assert!(e.record.summary.contains("/tmp/planted.service"));
        assert_eq!(e.record.prev_snapshot, None);
    }

    #[test]
    fn excluded_and_unwatched_paths_are_ignored() {
        let t = Tree::new();
        let mut m = t.monitor();
        let f = t.write("etc/hostname", "x");
        assert_eq!(m.check(&f, 5).unwrap(), None);
        assert_eq!(events(&m), []);
    }

    /// Records a package: its files, whether it has an install script, and how pacman
    /// validated it.
    fn install(t: &Tree, name: &str, validation: &str, script: bool, files: &[&str]) {
        let dir = format!("var/lib/pacman/local/{name}-1-1");
        t.write(
            &format!("{dir}/desc"),
            &format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%VALIDATION%\n{validation}\n\n"),
        );
        t.write(
            &format!("{dir}/files"),
            &format!("%FILES%\n{}\n", files.join("\n")),
        );
        if script {
            t.write(&format!("{dir}/install"), "post_install() { :; }\n");
        }
    }

    /// A tree whose one repository, `core`, offers only a package called `signed`.
    fn pacman_tree() -> Tree {
        let t = Tree::new();
        t.write("etc/pacman.conf", "[options]\n[core]\n");
        let db = t.0.join("var/lib/pacman/sync");
        fs::create_dir_all(&db).unwrap();
        fs::write(db.join("core.db"), tar_of(&["signed-1-1/desc"])).unwrap();
        t
    }

    /// An uncompressed tar of empty files: the reader takes names from the paths.
    fn tar_of(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for name in names {
            let mut h = [0_u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[124..135].copy_from_slice(b"00000000000");
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&h);
        }
        out.extend_from_slice(&[0; 1024]);
        out
    }

    const PLAIN: &str = "[Service]\nExecStart=/usr/bin/true\n";

    #[test]
    fn what_a_package_in_the_transaction_lists_is_accepted() {
        let t = pacman_tree();
        let mut m = t.monitor();
        m.begin(10).unwrap();
        let f = t.write("etc/systemd/system/signed.service", EVIL);
        // Nothing is judged while pacman runs.
        assert_eq!(m.check(&f, 11).unwrap(), None);
        install(
            &t,
            "signed",
            "pgp",
            true,
            &["etc/systemd/system/signed.service"],
        );
        assert_eq!(m.end(12).unwrap(), []);
        assert_eq!(events(&m), []);
        let path = "/etc/systemd/system/signed.service";
        assert!(m.store.baseline_hash(path).unwrap().is_some());

        // Removing it again is pacman's doing too.
        m.begin(20).unwrap();
        fs::remove_file(&f).unwrap();
        fs::remove_dir_all(t.0.join("var/lib/pacman/local/signed-1-1")).unwrap();
        assert_eq!(m.end(21).unwrap(), []);
        assert_eq!(events(&m), []);
    }

    #[test]
    fn a_foreign_packages_scriptlet_output_needs_review_but_its_files_do_not() {
        let t = pacman_tree();
        let mut m = t.monitor();
        m.begin(10).unwrap();
        t.write("etc/systemd/system/listed.service", PLAIN);
        t.write("etc/systemd/system/dropped.service", PLAIN);
        install(
            &t,
            "aurthing",
            "none",
            true,
            &["etc/systemd/system/listed.service"],
        );
        let notices = m.end(11).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].severity, "medium");
        assert!(!notices[0].title.contains('/'));
        let found = events(&m);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].record.path, "/etc/systemd/system/dropped.service");
        assert_eq!(found[0].record.package.as_deref(), Some("aurthing"));
        assert!(found[0].record.summary.contains("aurthing"));
        assert!(found[0].record.detail_json.contains("scripts of aurthing"));
    }

    #[test]
    fn a_signed_packages_scriptlet_output_raises_nothing_unless_it_looks_wrong() {
        let t = pacman_tree();
        let mut m = t.monitor();
        m.begin(10).unwrap();
        t.write("etc/systemd/system/enabled.service", PLAIN);
        install(&t, "signed", "pgp", true, &[]);
        assert_eq!(m.end(11).unwrap(), []);
        let path = "/etc/systemd/system/enabled.service";
        // Seen, not accepted.
        assert!(m.store.seen(path).unwrap().is_some());
        assert_eq!(m.store.baseline_hash(path).unwrap(), None);

        m.begin(20).unwrap();
        t.write("etc/systemd/system/bad.service", EVIL);
        t.write(
            "var/lib/pacman/local/signed-1-1/desc",
            "%NAME%\nsigned\n\n%VERSION%\n1-1\n\n%VALIDATION%\npgp\n\n",
        );
        assert_eq!(m.end(21).unwrap().len(), 1);
    }

    #[test]
    fn an_untrusted_packages_hook_is_suspect_in_later_transactions() {
        let t = pacman_tree();
        install(
            &t,
            "aurhook",
            "none",
            false,
            &["usr/share/libalpm/hooks/x.hook"],
        );
        let mut m = t.monitor();
        m.begin(10).unwrap();
        t.write("etc/systemd/system/later.service", PLAIN);
        install(&t, "signed", "pgp", false, &[]);
        assert_eq!(m.end(11).unwrap().len(), 1);
        assert_eq!(events(&m)[0].record.package.as_deref(), Some("aurhook"));
    }

    #[test]
    fn an_empty_or_abandoned_window_trusts_nothing() {
        let t = pacman_tree();
        let mut m = t.monitor();
        // Nothing was installed: a write is judged as usual.
        m.begin(10).unwrap();
        t.write("etc/systemd/system/a.service", PLAIN);
        assert_eq!(m.end(11).unwrap().len(), 1);
        assert_eq!(m.end(12), None);

        // Left open: the timeout judges as usual, even what a listed package brought.
        let (id, _) = m.begin(20).unwrap();
        t.write("etc/systemd/system/signed.service", PLAIN);
        install(
            &t,
            "signed",
            "pgp",
            false,
            &["etc/systemd/system/signed.service"],
        );
        assert_eq!(m.expire(id + 1, 700), None, "not the open window");
        assert_eq!(m.expire(id, 700).unwrap().len(), 1);
        assert_eq!(m.end(701), None);
    }

    #[test]
    fn a_change_in_a_home_is_never_put_down_to_pacman() {
        let t = pacman_tree();
        let mut m = t.monitor();
        m.begin(10).unwrap();
        // The watcher has not reported it yet when the transaction ends.
        t.write(
            "home/alice/.config/autostart/x.desktop",
            "[Desktop Entry]\nExec=/usr/bin/true\n",
        );
        install(&t, "signed", "pgp", true, &[]);
        assert_eq!(m.end(11).unwrap().len(), 1);
    }

    #[test]
    fn an_event_says_what_owner_and_mode_to_go_back_to() {
        use std::os::unix::fs::PermissionsExt;

        let t = Tree::new();
        let f = t.write(
            "etc/systemd/system/a.service",
            "[Service]\nExecStart=/usr/bin/true\n",
        );
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let mut m = t.monitor();
        // Two writes, the mode changed with the first: the event keeps what came before both.
        fs::set_permissions(&f, fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(&f, EVIL).unwrap();
        m.check(&f, 10).unwrap();
        fs::write(&f, "[Service]\nExecStart=/tmp/y\n").unwrap();
        m.check(&f, 11).unwrap();
        let detail: serde_json::Value =
            serde_json::from_str(&events(&m)[0].record.detail_json).unwrap();
        assert_eq!(detail["previous"]["mode"], 0o640);
    }

    #[test]
    fn a_window_survives_a_restart() {
        let t = pacman_tree();
        let mut m = t.monitor();
        m.begin(10).unwrap();
        drop(m);
        t.write("etc/systemd/system/signed.service", PLAIN);
        install(
            &t,
            "signed",
            "pgp",
            false,
            &["etc/systemd/system/signed.service"],
        );
        let mut m = t.monitor(); // its first scan leaves the system locations alone
        assert_eq!(events(&m), []);
        assert_eq!(m.end(20).unwrap(), []);
        assert_eq!(events(&m), []);
    }
}
