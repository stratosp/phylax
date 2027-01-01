//! Stored approvals, made into kernel allow rules (issue #68; ADR 0007 section 5; T06).
//!
//! A stored rule names a path, an owner, a program and the program's hash. The kernel matches
//! a program's identity at a watched location, so a rule is loaded only while the program on
//! disk still has that hash, and covers the location that holds the path.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use phylax_bpf_abi::{AllowKey, FileId, kind};
use phylax_core::roles::{Role, role};
use phylax_core::roots::Roots;
use phylax_store::{AllowRule, Scope};

use super::devs::Mounts;
use super::watchmap::Plan;

/// How long "allow once" lasts, in seconds.
pub const ONCE_SECS: u64 = 5 * 60;
/// The largest program that is hashed (as in `phylax-actiond`).
const MAX_PROGRAM_BYTES: u64 = 512 << 20;

/// A kernel rule that should exist.
#[derive(Debug)]
pub struct Wanted<'a> {
    /// The kernel's key.
    pub key: AllowKey,
    /// The user who may use it.
    pub uid: u32,
    /// The stored rule it comes from.
    pub rule: &'a AllowRule,
    /// Seconds left of an "allow once"; `None` for "always".
    pub expires_in: Option<u64>,
}

/// The watched location that holds `path`: the longest that is the path or a folder above it.
#[must_use]
pub fn watch_id(plan: &Plan, path: &str) -> Option<u32> {
    let watched = plan
        .watch
        .iter()
        .filter(|(_, val)| val.kind != kind::ANCESTOR)
        .filter_map(|(key, val)| Some((plan.paths.get(key)?.clone(), val.id)));
    let missing = plan.missing.iter().filter_map(|((dev, ino, name), val)| {
        let dir = plan.paths.get(&(*dev, *ino))?.trim_end_matches('/');
        Some((format!("{dir}/{}", String::from_utf8_lossy(name)), val.id))
    });
    watched
        .chain(missing)
        .filter(|(at, _)| {
            path.strip_prefix(at.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
        .max_by_key(|(at, _)| at.len())
        .map(|(_, id)| id)
}

/// The kernel identity of the program at `path`, if it still has the hash `blake3`.
#[must_use]
pub fn identify(roots: &Roots, mounts: &Mounts, path: &str, blake3: &str) -> Option<FileId> {
    let on_disk = roots.root.join(path.strip_prefix('/')?);
    let before = fs::symlink_metadata(&on_disk).ok()?;
    if !before.is_file() || before.len() > MAX_PROGRAM_BYTES || hash(&on_disk)? != blake3 {
        return None;
    }
    // A file changed while it was hashed is not the file that was approved (ADR 0007).
    let after = fs::symlink_metadata(&on_disk).ok()?;
    if (after.ino(), after.ctime(), after.ctime_nsec())
        != (before.ino(), before.ctime(), before.ctime_nsec())
    {
        return None;
    }
    Some(FileId {
        dev: mounts.device(&on_disk, after.dev())?.id,
        ino: after.ino(),
        ctime_sec: after.ctime(),
        ctime_nsec: u32::try_from(after.ctime_nsec()).ok()?,
        size: after.len(),
        ..FileId::default()
    })
}

fn hash(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?.take(MAX_PROGRAM_BYTES);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(hasher.finalize().to_hex().to_string()),
            n => hasher.update(&buffer[..n]),
        };
    }
}

/// An interpreter stands for whatever script it is given, so it is never allowed for good.
fn interpreter(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(role)
        == Some(Role::Interpreter)
}

/// The kernel rules the stored `rules` call for at `now` (Unix seconds): one for each program
/// and location, "always" before "once". `identify` is given a program's path and hash.
pub fn wanted<'a>(
    rules: &'a [AllowRule],
    plan: &Plan,
    mut identify: impl FnMut(&str, &str) -> Option<FileId>,
    now: u64,
) -> Vec<Wanted<'a>> {
    let mut found: BTreeMap<[u8; AllowKey::SIZE], Wanted<'a>> = BTreeMap::new();
    for rule in rules {
        let expires_in = match rule.scope {
            Scope::Always if !interpreter(&rule.key.program) => None,
            Scope::Always => continue,
            Scope::Once => {
                let left = (rule.created_at + ONCE_SECS).saturating_sub(now);
                if rule.used_at.is_some() || left == 0 {
                    continue;
                }
                Some(left.min(ONCE_SECS))
            }
        };
        let Some(id) = watch_id(plan, &rule.key.path) else {
            continue;
        };
        let Some(file) = identify(&rule.key.program, &rule.key.program_blake3) else {
            continue;
        };
        let key = AllowKey::new(file, id);
        let wanted = Wanted {
            key,
            uid: rule.key.owner_uid,
            rule,
            expires_in,
        };
        let entry = found.entry(key.to_bytes());
        match entry {
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(wanted);
            }
            std::collections::btree_map::Entry::Occupied(mut taken) => {
                if wanted.expires_in.is_none() {
                    taken.insert(wanted);
                }
            }
        }
    }
    found.into_values().collect()
}

#[cfg(test)]
mod tests;
