//! What the kernel programs report, made into stored, explained events (issue #69; threats
//! T17, T19, T20).
//!
//! A record names identities: the program as a device and inode, the target as a watched
//! identity and a name. Here they become a path, a program, a package and one plain sentence.
//! Repeats by one program on one path are one event with a counter; the kernel already sends
//! at most one record a second for each program and location, and the ring buffer is the only
//! queue, so a flood costs no memory. Nothing that was to be written is read.
//!
//! In audit mode nothing was refused: the event says what would have been, has the state
//! `observed` and offers no action.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use phylax_bpf_abi::{Event as Record, RecentKey, culprit_kind, flags, hook, verdict};
use phylax_core::Severity;
use phylax_core::parse::sanitise_for_display;
use phylax_core::roots::Roots;
use phylax_core::users;
use phylax_pkgtrust::{Options as IndexOptions, PackageIndex};
use phylax_store::{NewEvent, Store, StoreError};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use tracing::{debug, warn};

use crate::bpf::devs::Mounts;
use crate::bpf::hooks::Records;
use crate::monitor::Notice;

/// The `kind` of an event for a write that was refused.
const BLOCKED: &str = "blocked";
/// The `kind` of an event for a write that would have been refused.
const AUDIT: &str = "audit";
/// The state of an audit event: there is nothing to decide.
const OBSERVED: &str = "observed";
/// New events in one hour before further ones are dropped and counted (T17).
const NEW_PER_HOUR: u32 = 200;
/// Open events remembered for adding repeats to.
const REMEMBERED: usize = 1000;
/// How long after a record the kernel's counter is read again, to count what it did not send.
const RECOUNT_AFTER: Duration = Duration::from_secs(2);
/// The largest program that is hashed for an approval (as in `phylax-actiond`).
const MAX_PROGRAM_BYTES: u64 = 512 << 20;

/// Where each watched identity is, kept up to date by the thread that fills the maps. The
/// previous set is kept too: a record can arrive after the file it names was replaced.
#[derive(Debug, Default)]
pub struct Locations {
    current: BTreeMap<(u32, u64), String>,
    previous: BTreeMap<(u32, u64), String>,
}

impl Locations {
    /// Takes the paths of a new plan.
    pub fn replace(&mut self, paths: BTreeMap<(u32, u64), String>) {
        self.previous = std::mem::replace(&mut self.current, paths);
    }

    /// The path a record is about.
    fn target(&self, record: &Record) -> String {
        let key = (record.target_dev, record.target_ino);
        let name = String::from_utf8_lossy(record.name_bytes()).into_owned();
        let Some(at) = self.current.get(&key).or_else(|| self.previous.get(&key)) else {
            return name;
        };
        // The record names the watched identity itself, or something under it.
        if name.is_empty() || Path::new(at).file_name().is_some_and(|n| *n == *name) {
            return at.clone();
        }
        // The names of the directories in between are not in the record.
        let between = if record.depth > 0 { "/…" } else { "" };
        format!("{}{between}/{name}", at.trim_end_matches('/'))
    }
}

/// What a record says, with what only the kernel's maps know.
#[derive(Debug, Clone, Copy)]
pub struct Seen<'a> {
    /// The record.
    pub record: &'a Record,
    /// The path the program was started by, if the kernel noted it.
    pub exec_name: Option<&'a str>,
    /// How often the kernel reached this decision, if it still remembers.
    pub attempts: Option<u64>,
}

/// What makes a repeat: the path, the program and whether it was refused.
type Key = (String, String, &'static str);

/// The event that repeats are added to.
struct Open {
    id: i64,
    event: NewEvent,
    attempts: u64,
}

/// A kernel counter: how far it has been added to events, and to which one.
struct Counted {
    seen: u64,
    open: Key,
}

/// Turns records into events.
pub struct Recorder {
    roots: Roots,
    store: Store,
    cache: PathBuf,
    homes: Vec<(String, u32)>,
    open: HashMap<Key, Open>,
    counted: HashMap<[u8; size_of::<RecentKey>()], Counted>,
    hour: (u64, u32),
    dropped: u64,
}

/// The kernel's key for the counter behind a record.
#[must_use]
pub fn counter_key(record: &Record) -> RecentKey {
    RecentKey {
        dev: record.culprit.dev,
        watch_id: record.watch_id,
        ino: record.culprit.ino,
        hook: u32::from(record.hook),
        pad: 0,
    }
}

fn verb(hook_id: u8) -> &'static str {
    match hook_id {
        hook::INODE_CREATE
        | hook::INODE_MKDIR
        | hook::INODE_MKNOD
        | hook::INODE_SYMLINK
        | hook::INODE_LINK => "create",
        hook::INODE_UNLINK | hook::INODE_RMDIR => "delete",
        hook::INODE_RENAME => "move or replace",
        _ => "change",
    }
}

/// Who did it, in words. The path is the program's own choice, so it is quoted (T20).
fn who(name: Option<&str>, package: Option<&str>, kind: u8) -> String {
    // A trusted program, stopped because of what it tried to change or write.
    if kind == culprit_kind::NONE || kind == culprit_kind::BROKER {
        return name.map_or_else(
            || "a trusted program".to_owned(),
            |name| format!("“{}”", sanitise_for_display(name)),
        );
    }
    let Some(name) = name else {
        return "a program that could not be identified".to_owned();
    };
    let name = sanitise_for_display(name);
    if kind == culprit_kind::INTERPRETER {
        return format!("“{name}”, running a command or a script it was given,");
    }
    match package {
        Some(package) => format!(
            "“{name}” (from package {}, which is not trusted)",
            sanitise_for_display(package)
        ),
        None => format!("“{name}” (not from any package)"),
    }
}

fn summary(event: &NewEvent, sentence: &str, attempts: u64) -> String {
    let start = if event.kind == BLOCKED {
        "Blocked"
    } else {
        "Would have been blocked"
    };
    if attempts > 1 {
        format!("{start} ({attempts} times): {sentence}")
    } else {
        format!("{start}: {sentence}")
    }
}

/// Writes the count into an event's summary and detail.
fn count(event: &mut NewEvent, attempts: u64) {
    let mut detail: serde_json::Value =
        serde_json::from_str(&event.detail_json).unwrap_or_default();
    let sentence = detail["sentence"].as_str().unwrap_or_default().to_owned();
    detail["attempts"] = attempts.into();
    event.detail_json = detail.to_string();
    event.summary = summary(event, &sentence, attempts);
}

/// The hex BLAKE3 of the program at `path`, if that is the very file that was blamed.
fn hash_program(roots: &Roots, path: &str) -> Option<String> {
    let on_disk = roots.root.join(path.strip_prefix('/')?);
    if !fs::symlink_metadata(&on_disk).ok()?.is_file() {
        return None;
    }
    let mut file = File::open(on_disk).ok()?.take(MAX_PROGRAM_BYTES);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(hasher.finalize().to_hex().to_string()),
            n => hasher.update(&buffer[..n]),
        };
    }
}

/// The path of a program that was running before the programs attached, from the command line
/// of the writer or of a parent. An argument counts only if it names the very file the kernel
/// blamed, so it cannot be faked (T02).
#[must_use]
pub fn path_from_proc(roots: &Roots, tgid: u32, dev: u32, ino: u64) -> Option<String> {
    let mounts = Mounts::read(&roots.proc).ok()?;
    let mut pid = tgid;
    for _ in 0..8 {
        let dir = roots.proc.join(pid.to_string());
        let line = fs::read(dir.join("cmdline")).unwrap_or_default();
        let found = line.split(|&b| b == 0).take(8).find_map(|arg| {
            let arg = std::str::from_utf8(arg).ok()?;
            let on_disk = roots.root.join(arg.strip_prefix('/')?);
            let meta = fs::metadata(&on_disk).ok()?;
            let found = mounts.device(&on_disk, meta.dev()).map(|d| d.id);
            (meta.ino() == ino && found == Some(dev)).then(|| arg.to_owned())
        });
        if found.is_some() {
            return found;
        }
        let stat = fs::read_to_string(dir.join("stat")).ok()?;
        let after_name = &stat[stat.rfind(')')? + 1..];
        pid = after_name.split_whitespace().nth(1)?.parse().ok()?;
        if pid <= 1 {
            break;
        }
    }
    None
}

impl Recorder {
    /// Opens the database. `state_dir` holds it and the package index cache.
    pub fn open(roots: &Roots, state_dir: &Path) -> Result<Self, String> {
        let store = Store::open(state_dir.join("state.db")).map_err(|e| e.to_string())?;
        let (root_home, user_homes) =
            users::homes(roots).map_err(|e| format!("cannot read the user list: {e}"))?;
        let homes = std::iter::once(root_home)
            .chain(user_homes)
            .filter_map(|h| Some((h.shown, fs::metadata(&h.real).ok()?.uid())))
            .collect();
        Ok(Self {
            roots: roots.clone(),
            store,
            cache: state_dir.join("pkgindex.bin"),
            homes,
            open: HashMap::new(),
            counted: HashMap::new(),
            hour: (0, 0),
            dropped: 0,
        })
    }

    /// Whose file a path is: the owner of the home it is in, otherwise root.
    fn owner_of(&self, path: &str) -> u32 {
        self.homes
            .iter()
            .find(|(home, _)| {
                path.strip_prefix(home.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .map_or(0, |(_, uid)| *uid)
    }

    fn package_of(&self, program: &str) -> Option<String> {
        let options = IndexOptions {
            cache: Some(self.cache.clone()),
            ..IndexOptions::default()
        };
        // Opened per new event and dropped again: events are few, memory is not.
        let index = PackageIndex::open_with(&self.roots, &options)
            .map_err(|e| debug!("cannot read the package index: {e}"))
            .ok()?;
        index.owner_of(Path::new(program)).map(|p| p.name)
    }

    /// Records one record. Returns what to announce: only a refusal is.
    pub fn record(&mut self, seen: Seen<'_>, places: &Locations, now: u64) -> Option<Notice> {
        match self.store_record(seen, places, now) {
            Ok(notice) => notice,
            Err(e) => {
                warn!("cannot record a refusal: {e}");
                None
            }
        }
    }

    fn store_record(
        &mut self,
        seen: Seen<'_>,
        places: &Locations,
        now: u64,
    ) -> Result<Option<Notice>, StoreError> {
        let record = seen.record;
        let kind = match record.verdict {
            verdict::REFUSED => BLOCKED,
            verdict::AUDIT_WOULD_REFUSE => AUDIT,
            // Writes by an approval or by a package transaction are not refusals.
            _ => return Ok(None),
        };
        let path = places.target(record);
        let program = seen.exec_name.map(str::to_owned).or_else(|| {
            let file = record.culprit;
            path_from_proc(&self.roots, record.tgid, file.dev, file.ino)
        });
        let identity = program
            .clone()
            .unwrap_or_else(|| format!("{}:{}", record.culprit.dev, record.culprit.ino));
        let key = (path.clone(), identity, kind);

        // What the kernel counted since this counter was last added to an event.
        let counter = counter_key(record).to_bytes();
        let before = self.counted.get(&counter).map_or(0, |c| c.seen);
        let total = seen.attempts.unwrap_or(0);
        let new_attempts = total.saturating_sub(before).max(1);
        if self.counted.len() >= REMEMBERED {
            self.counted.clear();
        }
        self.counted.insert(
            counter,
            Counted {
                seen: total,
                open: key.clone(),
            },
        );

        if let Some(open) = self.open.get_mut(&key) {
            open.attempts += new_attempts;
            open.event.ts = now;
            count(&mut open.event, open.attempts);
            if self.store.update_event_in_state(open.id, &open.event)? {
                return Ok(None);
            }
            // It was decided meanwhile; this is a new event.
            self.open.remove(&key);
        }

        if now.saturating_sub(self.hour.0) >= 3600 {
            self.hour = (now, 0);
        }
        if self.hour.1 >= NEW_PER_HOUR {
            if self.dropped == 0 {
                warn!("too many different refusals; further new ones are only counted");
            }
            self.dropped += 1;
            return Ok(None);
        }
        self.hour.1 += 1;
        self.new_event(record, key, program, new_attempts, now)
    }

    /// Stores the first of what may be many repeats.
    fn new_event(
        &mut self,
        record: &Record,
        key: Key,
        program: Option<String>,
        attempts: u64,
        now: u64,
    ) -> Result<Option<Notice>, StoreError> {
        let (path, kind) = (key.0.clone(), key.2);
        let package = program.as_deref().and_then(|p| self.package_of(p));
        let sentence = format!(
            "{} tried to {} “{}”{}.",
            who(program.as_deref(), package.as_deref(), record.culprit_kind),
            verb(record.hook),
            sanitise_for_display(&path),
            match record.culprit_kind {
                culprit_kind::NONE => ", which only the package manager may change",
                culprit_kind::BROKER => ", as a link to a file that no package ships",
                _ => "",
            }
        );
        let critical = record.flags & flags::CRITICAL != 0;
        let severity = match (kind == BLOCKED, critical) {
            (true, true) => Severity::High,
            (true, false) | (false, true) => Severity::Medium,
            (false, false) => Severity::Low,
        };
        let mut detail = serde_json::json!({
            "change": verb(record.hook),
            "sentence": sentence,
        });
        // An approval is only possible for a refusal, and needs to know the program again.
        if kind == BLOCKED
            && let Some(hash) = program
                .as_deref()
                .and_then(|p| hash_program(&self.roots, p))
        {
            detail["program_blake3"] = hash.into();
        }
        let uid = self.owner_of(&path);
        let mut event = NewEvent {
            ts: now,
            kind: kind.to_owned(),
            path,
            severity: severity_name(severity).to_owned(),
            summary: String::new(),
            detail_json: detail.to_string(),
            state: if kind == BLOCKED { "new" } else { OBSERVED }.to_owned(),
            uid: Some(uid),
            program,
            package,
            tier: Some("blocked".to_owned()),
            blocked: kind == BLOCKED,
            prev_snapshot: None,
        };
        count(&mut event, attempts);
        let id = self.store.record_event(&event)?;
        // Someone who is not logged in decides later (ADR 0004 section 7).
        if kind == BLOCKED && uid != 0 && !self.roots.run.join(format!("user/{uid}")).exists() {
            self.store.add_pending(id, uid, now)?;
        }
        if self.open.len() >= REMEMBERED {
            self.open.clear();
        }
        self.open.insert(
            key,
            Open {
                id,
                event,
                attempts,
            },
        );
        Ok((kind == BLOCKED).then(|| Notice {
            id: u64::try_from(id).unwrap_or_default(),
            severity: severity_name(severity),
            title: "A program was stopped from changing a startup location".to_owned(),
        }))
    }

    /// Adds what the kernel counted without sending a record, once a burst has passed.
    pub fn recount(&mut self, key: &RecentKey, total: u64) {
        let Some(counted) = self.counted.get_mut(&key.to_bytes()) else {
            return;
        };
        let more = total.saturating_sub(counted.seen);
        counted.seen = counted.seen.max(total);
        if more == 0 {
            return;
        }
        let Some(open) = self.open.get_mut(&counted.open) else {
            return;
        };
        open.attempts += more;
        count(&mut open.event, open.attempts);
        if let Err(e) = self.store.update_event_in_state(open.id, &open.event) {
            warn!("cannot update a refusal: {e}");
        }
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reads records for as long as the ring buffer can be waited on. Run it on a thread of its
/// own: recording reads files and writes the database. The thread sleeps in `poll` until the
/// kernel has something or a counter is due to be read again; it never wakes to look.
///
/// # Errors
/// If the ring buffer cannot be waited on.
pub fn serve(
    mut records: Records,
    mut recorder: Recorder,
    places: &Mutex<Locations>,
    announce: &tokio::sync::mpsc::Sender<Notice>,
) -> std::io::Result<()> {
    let mut due: HashMap<[u8; size_of::<RecentKey>()], (Instant, RecentKey)> = HashMap::new();
    loop {
        let wait = due
            .values()
            .map(|(at, _)| at.saturating_duration_since(Instant::now()))
            .min()
            .and_then(|d| Timespec::try_from(d).ok());
        match poll(&mut [PollFd::new(&records, PollFlags::IN)], wait.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        for record in records.drain() {
            let key = counter_key(&record);
            let name = records.exec_name(record.culprit.dev, record.culprit.ino);
            let seen = Seen {
                record: &record,
                exec_name: name.as_deref(),
                attempts: records.attempts(&key),
            };
            let places = places.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(notice) = recorder.record(seen, &places, now()) {
                // A full channel only loses the announcement; the event is stored.
                let _ = announce.try_send(notice);
            }
            if due.len() < REMEMBERED {
                due.entry(key.to_bytes())
                    .or_insert((Instant::now() + RECOUNT_AFTER, key));
            }
        }
        let at = Instant::now();
        due.retain(|_, (when, key)| {
            if *when > at {
                return true;
            }
            if let Some(total) = records.attempts(key) {
                recorder.recount(key, total);
            }
            false
        });
    }
}

#[cfg(test)]
mod tests;
