//! The inotify watcher behind the alert tier and fallback mode (threats T04, T17).
//!
//! It watches [`Target`]s, coalesces bursts of events on one path into a single [`Change`]
//! after a quiet period, and reports through a callback. It knows nothing about hashes, rules
//! or the store.
//!
//! # How it stays cheap
//!
//! Two threads, both asleep in the kernel when nothing happens: one blocks reading the
//! inotify descriptor, the other waits on a condition variable until the earliest debounce
//! deadline. There is no polling loop.
//!
//! # Directories that do not exist yet, and moved ancestors (T04)
//!
//! A watch follows an inode, not a name, so a directory that is renamed away keeps sending
//! events under a path that is no longer true. The watcher therefore also watches every
//! existing ancestor of every target (cheaply: only create, delete and move events), and
//! when one of them changes the name on the way to a target it recomputes that target's
//! watches by path, comparing inodes. A target that is missing is covered by its nearest
//! existing ancestor and picked up when it appears; whatever is already inside it at that
//! point is reported as created, because the files may have landed before the watch did.
//!
//! # Limits (T17)
//!
//! At most [`Options::max_pending`] distinct paths wait for the debounce. A path already
//! waiting just has its change merged. A new path past the limit is dropped and counted, and
//! the loss is reported as [`Report::Lost`] so the consumer can rescan. The kernel's own queue
//! overflow is reported the same way. When the kernel refuses a watch because
//! `fs.inotify.max_user_watches` is spent, [`Report::WatchLimit`] says which path went
//! unwatched.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask, Watches};
use phylax_core::paths::{Shape, WatchedPaths};

/// How much of a path a [`Target`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Exactly this path. A file that is replaced (renamed over) is noticed.
    File,
    /// This directory and its direct entries.
    Dir,
    /// This directory and everything below it. Symbolic links are not followed.
    Tree,
}

/// One thing to watch.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// Absolute path. It need not exist yet.
    pub path: PathBuf,
    /// What it covers.
    pub scope: Scope,
}

impl Target {
    /// Builds a target.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, scope: Scope) -> Self {
        Self {
            path: path.into(),
            scope,
        }
    }
}

/// The targets for a resolved watch table.
///
/// A glob becomes a [`Scope::Dir`] watch on the directory in front of its first wildcard when
/// the wildcard sits in the last component (`/etc/cron*`), otherwise a [`Scope::Tree`] watch
/// on that directory. Deciding which names the glob matches is left to
/// [`WatchedPaths::classify`], which the consumer calls on every change.
#[must_use]
pub fn targets_for(paths: &WatchedPaths) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    for entry in paths.entries() {
        let target = match entry.shape {
            Shape::File => Target::new(&entry.path, Scope::File),
            Shape::Tree => Target::new(&entry.path, Scope::Tree),
            Shape::Glob => {
                let parts: Vec<&str> = entry.path.split('/').collect();
                let first = parts
                    .iter()
                    .position(|p| p.contains(['*', '?']))
                    .unwrap_or(parts.len());
                let prefix = parts[..first].join("/");
                let prefix = if prefix.is_empty() { "/" } else { &prefix };
                let scope = if first + 1 == parts.len() {
                    Scope::Dir
                } else {
                    Scope::Tree
                };
                Target::new(prefix, scope)
            }
        };
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// What happened to a path, after coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The path appeared (created, or moved in).
    Created,
    /// Its content changed.
    Modified,
    /// Its metadata changed (mode, owner, times).
    Attrib,
    /// It went away (deleted, or moved out).
    Removed,
}

impl Kind {
    /// What a burst amounts to when `self` was followed by `next`.
    fn then(self, next: Kind) -> Kind {
        match (self, next) {
            (_, Kind::Removed) | (Kind::Removed, Kind::Modified | Kind::Attrib) => Kind::Removed,
            (Kind::Created, _) => Kind::Created,
            (Kind::Attrib, Kind::Attrib) => Kind::Attrib,
            // Replaced, written to, or written and touched: the content may differ.
            _ => Kind::Modified,
        }
    }
}

/// One coalesced change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The path that changed.
    pub path: PathBuf,
    /// What happened.
    pub kind: Kind,
    /// When the last event of the burst arrived.
    pub at: SystemTime,
}

/// What the watcher tells its consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// A path changed.
    Change(Change),
    /// Events were lost, so the consumer should rescan what it protects. `dropped` counts the
    /// changes the queue refused; `kernel` is set when the kernel's own queue overflowed (or
    /// reading from it failed), in which case the count is unknown.
    Lost {
        /// Changes dropped because too many distinct paths were waiting.
        dropped: u64,
        /// The kernel overflowed or the descriptor failed.
        kernel: bool,
    },
    /// The kernel refused a watch because the per-user limit is spent. This path (or its
    /// subtree) is not covered until watches are freed or the limit is raised.
    WatchLimit {
        /// The directory or file that could not be watched.
        path: PathBuf,
    },
}

/// Tuning. [`Options::default`] is what the daemon uses; tests shorten the times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// A path is reported once it has been quiet this long.
    pub debounce: Duration,
    /// A path that keeps changing is reported at the latest this long after its first event.
    pub max_age: Duration,
    /// How many distinct paths may wait at once.
    pub max_pending: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(300),
            max_age: Duration::from_secs(3),
            max_pending: 4096,
        }
    }
}

const STRUCTURAL: WatchMask = WatchMask::CREATE
    .union(WatchMask::DELETE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::DELETE_SELF)
    .union(WatchMask::MOVE_SELF);

const CONTENT: WatchMask = STRUCTURAL
    .union(WatchMask::MODIFY)
    .union(WatchMask::CLOSE_WRITE)
    .union(WatchMask::ATTRIB);

/// Why a path is watched. A path wanted for both reasons gets the wider mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// An ancestor of a target: only creations, deletions and moves matter.
    Structural,
    /// Inside a target: everything matters.
    Content,
}

impl Role {
    fn mask(self) -> WatchMask {
        match self {
            Role::Structural => STRUCTURAL,
            Role::Content => CONTENT,
        }
    }
}

#[derive(Debug)]
struct Pending {
    kind: Kind,
    first: Instant,
    last: Instant,
    at: SystemTime,
}

#[derive(Debug, Default)]
struct Queue {
    pending: HashMap<PathBuf, Pending>,
    notices: VecDeque<Report>,
    dropped: u64,
    stop: bool,
}

#[derive(Debug)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    opts: Options,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn change(&self, path: PathBuf, kind: Kind) {
        let now = Instant::now();
        let mut q = self.lock();
        if let Some(p) = q.pending.get_mut(&path) {
            p.kind = p.kind.then(kind);
            p.last = now;
            p.at = SystemTime::now();
        } else if q.pending.len() >= self.opts.max_pending {
            q.dropped += 1;
        } else {
            q.pending.insert(
                path,
                Pending {
                    kind,
                    first: now,
                    last: now,
                    at: SystemTime::now(),
                },
            );
        }
        drop(q);
        self.wake.notify_one();
    }

    fn notice(&self, report: Report) {
        self.lock().notices.push_back(report);
        self.wake.notify_one();
    }
}

#[derive(Debug)]
struct Node {
    path: PathBuf,
    ident: (u64, u64),
    mask: WatchMask,
}

#[derive(Debug)]
struct State {
    watches: Watches,
    targets: Vec<Target>,
    /// What each target wants watched, same order as `targets`.
    wanted: Vec<HashMap<PathBuf, Role>>,
    nodes: HashMap<WatchDescriptor, Node>,
    by_path: HashMap<PathBuf, WatchDescriptor>,
    reported_limit: HashSet<PathBuf>,
}

fn ident(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// The watches a target needs given what exists on disk right now.
fn desired(target: &Target) -> HashMap<PathBuf, Role> {
    let mut want: HashMap<PathBuf, Role> = HashMap::new();
    for ancestor in target.path.ancestors().skip(1) {
        if std::fs::metadata(ancestor).is_ok_and(|m| m.is_dir()) {
            want.insert(ancestor.to_path_buf(), Role::Structural);
        }
    }
    let Ok(meta) = std::fs::metadata(&target.path) else {
        return want;
    };
    want.insert(target.path.clone(), Role::Content);
    if meta.is_dir() && target.scope == Scope::Tree {
        let mut stack = vec![(target.path.clone(), 0_u32)];
        while let Some((dir, depth)) = stack.pop() {
            if depth >= MAX_DEPTH {
                continue;
            }
            let Ok(read) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    let p = entry.path();
                    want.insert(p.clone(), Role::Content);
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    want
}

const MAX_DEPTH: u32 = 32;
/// Most times [`State::settle`] looks again: more than the depth of any chain it can follow.
const MAX_SETTLE_PASSES: u32 = MAX_DEPTH + 8;

fn in_scope(target: &Target, path: &Path) -> bool {
    match target.scope {
        Scope::File => path == target.path,
        Scope::Dir => path == target.path || path.parent() == Some(&target.path),
        Scope::Tree => path.starts_with(&target.path),
    }
}

fn related(target: &Target, path: &Path) -> bool {
    target.path.starts_with(path) || path.starts_with(&target.path)
}

impl State {
    fn role_of(&self, path: &Path) -> Option<Role> {
        let mut found = None;
        for w in &self.wanted {
            match w.get(path) {
                Some(Role::Content) => return Some(Role::Content),
                Some(Role::Structural) => found = Some(Role::Structural),
                None => {}
            }
        }
        found
    }

    fn forget(&mut self, wd: &WatchDescriptor) {
        if let Some(node) = self.nodes.remove(wd)
            && self.by_path.get(&node.path) == Some(wd)
        {
            self.by_path.remove(&node.path);
        }
    }

    fn unwatch(&mut self, path: &Path) {
        if let Some(wd) = self.by_path.remove(path) {
            self.nodes.remove(&wd);
            let _ = self.watches.remove(wd);
        }
    }

    /// Brings the watches for `paths` in line with `wanted` and the disk. With `announce`,
    /// whatever a newly watched directory already holds is reported as created.
    fn sync(&mut self, paths: &HashSet<PathBuf>, shared: &Shared, announce: bool) {
        for path in paths {
            let Some(role) = self.role_of(path) else {
                self.unwatch(path);
                continue;
            };
            let Some(id) = ident(path) else {
                self.unwatch(path);
                continue;
            };
            let mask = role.mask();
            if let Some(wd) = self.by_path.get(path)
                && let Some(node) = self.nodes.get(wd)
                && node.ident == id
                && node.mask == mask
            {
                continue;
            }
            let replaced = self
                .by_path
                .get(path)
                .is_some_and(|wd| self.nodes.get(wd).is_some_and(|n| n.ident != id));
            if replaced {
                self.unwatch(path);
            }
            match self.watches.add(path, mask) {
                Ok(wd) => {
                    let fresh = self
                        .nodes
                        .insert(
                            wd.clone(),
                            Node {
                                path: path.clone(),
                                ident: id,
                                mask,
                            },
                        )
                        .is_none();
                    self.by_path.insert(path.clone(), wd);
                    if announce && fresh && role == Role::Content {
                        announce_existing(path, shared);
                    }
                }
                Err(e) if e.raw_os_error() == Some(28) => {
                    if self.reported_limit.insert(path.clone()) {
                        shared.notice(Report::WatchLimit { path: path.clone() });
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Recomputes the watches of every target related to `path`.
    fn rearm(&mut self, path: &Path, shared: &Shared, announce: bool) {
        let mut touched: HashSet<PathBuf> = HashSet::new();
        let mut related_to_path = Vec::new();
        for i in 0..self.targets.len() {
            if !related(&self.targets[i], path) {
                continue;
            }
            let new = desired(&self.targets[i]);
            touched.extend(self.wanted[i].keys().cloned());
            touched.extend(new.keys().cloned());
            self.wanted[i] = new;
            related_to_path.push(i);
        }
        self.sync(&touched, shared, announce);
        self.settle(&related_to_path, shared, announce);
    }

    /// Looks at the disk again after watches were added. A directory created between the
    /// first look and its parent's watch sends no event, so this is the only way to find it;
    /// one created later does send one. Repeats while it finds something new, a bounded number
    /// of times so that a program creating directories without end cannot hold the reader.
    fn settle(&mut self, targets: &[usize], shared: &Shared, announce: bool) {
        for _ in 0..MAX_SETTLE_PASSES {
            let mut found: HashSet<PathBuf> = HashSet::new();
            for &i in targets {
                let new = desired(&self.targets[i]);
                if new == self.wanted[i] {
                    continue;
                }
                found.extend(self.wanted[i].keys().cloned());
                found.extend(new.keys().cloned());
                self.wanted[i] = new;
            }
            if found.is_empty() {
                return;
            }
            self.sync(&found, shared, announce);
        }
    }
}

/// Reports a directory (or file) that was only just watched, and what is directly inside it.
fn announce_existing(path: &Path, shared: &Shared) {
    shared.change(path.to_path_buf(), Kind::Created);
    if let Ok(read) = std::fs::read_dir(path) {
        for entry in read.flatten() {
            shared.change(entry.path(), Kind::Created);
        }
    }
}

/// A running watcher. Dropping it stops both threads.
#[derive(Debug)]
pub struct Watcher {
    state: Arc<Mutex<State>>,
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    dispatcher: Option<JoinHandle<()>>,
}

impl Watcher {
    /// Starts watching `targets` and reports through `callback`, which runs on the watcher's
    /// dispatcher thread and must not block for long.
    ///
    /// # Errors
    /// If inotify cannot be initialised (for example the per-user instance limit is spent) or
    /// a thread cannot be spawned. Individual targets that cannot be watched are reported
    /// through the callback instead.
    pub fn start(
        targets: Vec<Target>,
        options: Options,
        callback: impl FnMut(Report) + Send + 'static,
    ) -> io::Result<Self> {
        let inotify = Inotify::init()?;
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            opts: options,
        });
        let wanted = targets.iter().map(desired).collect();
        let mut state = State {
            watches: inotify.watches(),
            targets,
            wanted,
            nodes: HashMap::new(),
            by_path: HashMap::new(),
            reported_limit: HashSet::new(),
        };
        let all: HashSet<PathBuf> = state
            .wanted
            .iter()
            .flat_map(HashMap::keys)
            .cloned()
            .collect();
        state.sync(&all, &shared, false);
        // What appeared while the watches were being set up is new: announce it.
        let every: Vec<usize> = (0..state.targets.len()).collect();
        state.settle(&every, &shared, true);
        let state = Arc::new(Mutex::new(state));
        let stop = Arc::new(AtomicBool::new(false));

        let dispatcher = {
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("phylax-debounce".into())
                .spawn(move || dispatch(&shared, callback))?
        };
        let reader = {
            let (state, shared, stop) =
                (Arc::clone(&state), Arc::clone(&shared), Arc::clone(&stop));
            std::thread::Builder::new()
                .name("phylax-inotify".into())
                .spawn(move || read_loop(inotify, &state, &shared, &stop))?
        };
        Ok(Self {
            state,
            shared,
            stop,
            reader: Some(reader),
            dispatcher: Some(dispatcher),
        })
    }

    /// How many inotify watches are in use, ancestors included.
    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .nodes
            .len()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let mut q = self.shared.lock();
            q.stop = true;
        }
        self.shared.wake.notify_all();
        // The reader sleeps in the kernel. Removing every watch makes the kernel send an
        // IN_IGNORED for each, which wakes it; watching `/` first guarantees at least one.
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = st.watches.add("/", WatchMask::DELETE_SELF);
            let wds: Vec<WatchDescriptor> = st.nodes.keys().cloned().collect();
            for wd in wds {
                let _ = st.watches.remove(wd);
            }
            st.nodes.clear();
            st.by_path.clear();
        }
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        if let Some(h) = self.dispatcher.take() {
            let _ = h.join();
        }
    }
}

fn dispatch(shared: &Shared, mut callback: impl FnMut(Report)) {
    let opts = shared.opts;
    let mut q = shared.lock();
    loop {
        if q.stop {
            return;
        }
        let mut out: Vec<Report> = q.notices.drain(..).collect();
        if q.dropped > 0 {
            out.push(Report::Lost {
                dropped: std::mem::take(&mut q.dropped),
                kernel: false,
            });
        }
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        let mut due: Vec<PathBuf> = Vec::new();
        for (path, p) in &q.pending {
            let at = (p.last + opts.debounce).min(p.first + opts.max_age);
            if at <= now {
                due.push(path.clone());
            } else {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
        }
        let mut changes: Vec<Change> = due
            .into_iter()
            .filter_map(|path| {
                q.pending.remove(&path).map(|p| Change {
                    path,
                    kind: p.kind,
                    at: p.at,
                })
            })
            .collect();
        changes.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.path.cmp(&b.path)));
        out.extend(changes.into_iter().map(Report::Change));
        if out.is_empty() {
            q = match next {
                Some(at) => {
                    shared
                        .wake
                        .wait_timeout(q, at.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0
                }
                None => shared
                    .wake
                    .wait(q)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            };
        } else {
            drop(q);
            for r in out {
                callback(r);
            }
            q = shared.lock();
        }
    }
}

struct Raw {
    wd: WatchDescriptor,
    mask: EventMask,
    name: Option<OsString>,
}

fn read_loop(mut inotify: Inotify, state: &Mutex<State>, shared: &Shared, stop: &AtomicBool) {
    let mut buf = vec![0_u8; 16 * 1024];
    loop {
        let raws: Vec<Raw> = match inotify.read_events_blocking(&mut buf) {
            Ok(events) => events
                .map(|e| Raw {
                    wd: e.wd,
                    mask: e.mask,
                    name: e
                        .name
                        .map(|n| OsString::from_vec(n.as_encoded_bytes().to_vec())),
                })
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if !stop.load(Ordering::SeqCst) {
                    shared.notice(Report::Lost {
                        dropped: 0,
                        kernel: true,
                    });
                }
                return;
            }
        };
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let mut st = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for raw in raws {
            handle(&mut st, shared, &raw);
        }
    }
}

fn handle(st: &mut State, shared: &Shared, raw: &Raw) {
    if raw.mask.contains(EventMask::Q_OVERFLOW) {
        shared.notice(Report::Lost {
            dropped: 0,
            kernel: true,
        });
        return;
    }
    let Some(node_path) = st.nodes.get(&raw.wd).map(|n| n.path.clone()) else {
        return;
    };
    if raw.mask.contains(EventMask::IGNORED) {
        st.forget(&raw.wd);
        st.rearm(&node_path, shared, true);
        return;
    }
    if raw
        .mask
        .intersects(EventMask::DELETE_SELF | EventMask::MOVE_SELF)
    {
        st.rearm(&node_path, shared, true);
        return;
    }
    let path = raw
        .name
        .as_ref()
        .map_or_else(|| node_path.clone(), |n| node_path.join(n));
    let kind = if raw.mask.intersects(EventMask::CREATE | EventMask::MOVED_TO) {
        Kind::Created
    } else if raw
        .mask
        .intersects(EventMask::DELETE | EventMask::MOVED_FROM)
    {
        Kind::Removed
    } else if raw
        .mask
        .intersects(EventMask::MODIFY | EventMask::CLOSE_WRITE)
    {
        Kind::Modified
    } else if raw.mask.contains(EventMask::ATTRIB) {
        Kind::Attrib
    } else {
        return;
    };
    let inside = st.targets.iter().any(|t| in_scope(t, &path));
    if inside {
        shared.change(path.clone(), kind);
    }
    let structural = raw.name.is_some()
        && raw.mask.intersects(
            EventMask::CREATE | EventMask::MOVED_TO | EventMask::DELETE | EventMask::MOVED_FROM,
        );
    if structural {
        let on_chain = st
            .targets
            .iter()
            .any(|t| t.path != path && t.path.starts_with(&path));
        let is_target = st.targets.iter().any(|t| t.path == path);
        let new_dir = inside && raw.mask.contains(EventMask::ISDIR);
        if on_chain || is_target || new_dir {
            st.rearm(&path, shared, true);
        }
    }
}
