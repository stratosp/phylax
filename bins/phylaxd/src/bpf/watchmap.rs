//! What goes into the kernel's `WATCH` and `MISSING` maps (issue #68; ADR 0007 section 6;
//! threats T04 and T05).
//!
//! The programs know files by device and inode, never by path, so this turns the watched
//! paths into identities as they are on disk now:
//!
//! - an existing watched file or directory is watched as itself;
//! - every directory above it is watched as an ancestor, so that renaming it away is judged;
//! - for a watched name that does not exist yet, the first missing name is listed in the
//!   deepest directory that does exist, so that creating it is judged;
//! - a symlink on the way (a `~/.config` kept among dotfiles) is watched itself, and followed.
//!
//! Only the blocked tier is decided in the kernel; the alert tier stays with inotify.
//! A pattern such as `/etc/cron*` covers the names that match now. A new matching name cannot
//! be expressed as a map key: those are listed in [`Plan::uncovered`].

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use phylax_bpf_abi::{WatchKey, WatchVal, flags, kind, tier};
use phylax_core::paths::{Shape, Tier, WatchedPath, WatchedPaths};
use phylax_core::roots::Roots;

use super::devs::Mounts;

/// Symlinks followed for one path before giving up.
const MAX_LINKS: usize = 16;

/// The entries for the two maps.
#[derive(Debug, Default)]
pub struct Plan {
    /// By device and inode, as `(dev, ino)`.
    pub watch: BTreeMap<(u32, u64), WatchVal>,
    /// The path of each identity in `watch`, for events.
    pub paths: BTreeMap<(u32, u64), String>,
    /// By directory and missing name, as `(dev, ino, name)`.
    pub missing: BTreeMap<(u32, u64, Vec<u8>), WatchVal>,
    /// The `s_dev` of every file system with something in `watch`.
    pub filesystems: BTreeSet<u32>,
    /// Watched paths the kernel does not fully cover, with why. For the log; inotify still
    /// sees them.
    pub uncovered: Vec<(String, &'static str)>,
}

/// Where a watched path leads on disk.
enum Found {
    /// It exists.
    Present(PathBuf),
    /// `dir` is the deepest directory there is; `name` is the first name missing in it.
    Absent { dir: PathBuf, name: OsString },
}

struct Builder<'a> {
    roots: &'a Roots,
    mounts: &'a Mounts,
    plan: Plan,
}

impl Builder<'_> {
    fn key(&mut self, on_disk: &Path) -> Option<(u32, u64)> {
        let meta = fs::symlink_metadata(on_disk).ok()?;
        let device = self.mounts.device(on_disk, meta.dev())?;
        self.plan.filesystems.insert(device.fs);
        let key = WatchKey::new(device.id, meta.ino());
        Some((key.dev, key.ino))
    }

    /// Adds an identity. A watched file or directory wins over an ancestor, and critical
    /// sticks.
    fn add(&mut self, on_disk: &Path, val: WatchVal) -> bool {
        let Some(key) = self.key(on_disk) else {
            return false;
        };
        let below = on_disk.strip_prefix(&self.roots.root).unwrap_or(on_disk);
        self.plan
            .paths
            .entry(key)
            .or_insert_with(|| format!("/{}", below.to_string_lossy()));
        let entry = self.plan.watch.entry(key).or_insert(val);
        let critical = (entry.flags | val.flags) & flags::CRITICAL;
        if entry.kind == kind::ANCESTOR && val.kind != kind::ANCESTOR {
            *entry = val;
        }
        entry.flags |= critical;
        true
    }

    fn ancestor(&mut self, on_disk: &Path, val: WatchVal) {
        if on_disk != self.roots.root {
            self.add(
                on_disk,
                WatchVal {
                    kind: kind::ANCESTOR,
                    flags: 0,
                    ..val
                },
            );
        }
    }

    /// Walks `logical` one name at a time, marking the directories passed as ancestors.
    fn walk(&mut self, logical: &Path, val: WatchVal) -> Option<Found> {
        let mut left: Vec<OsString> = names(logical);
        left.reverse();
        let mut at = self.roots.root.clone();
        let mut links = 0;
        while let Some(name) = left.pop() {
            if name == ".." {
                if at != self.roots.root {
                    at.pop();
                }
                continue;
            }
            let next = at.join(&name);
            let Ok(meta) = fs::symlink_metadata(&next) else {
                self.ancestor(&at, val);
                return Some(Found::Absent { dir: at, name });
            };
            self.ancestor(&at, val);
            if meta.file_type().is_symlink() {
                links += 1;
                if links > MAX_LINKS {
                    return None;
                }
                // The link itself: replacing it changes what the path means.
                self.add(&next, val_of(val, kind::ANCESTOR));
                let target = fs::read_link(&next).ok()?;
                if target.is_absolute() {
                    at.clone_from(&self.roots.root);
                }
                let mut more = names(&target);
                more.reverse();
                left.extend(more);
                continue;
            }
            at = next;
        }
        Some(Found::Present(at))
    }

    fn path(&mut self, logical: &str, val: WatchVal) {
        match self.walk(Path::new(logical), val) {
            Some(Found::Present(on_disk)) => {
                let kind = if on_disk.is_dir() {
                    kind::DIR
                } else {
                    kind::FILE
                };
                if !self.add(&on_disk, val_of(val, kind)) {
                    self.skip(logical, "its device is not known");
                }
            }
            Some(Found::Absent { dir, name }) => match self.key(&dir) {
                Some((dev, ino)) => {
                    let name = name.as_bytes().to_vec();
                    self.plan.missing.entry((dev, ino, name)).or_insert(val);
                }
                None => self.skip(logical, "its device is not known"),
            },
            None => self.skip(logical, "too many symlinks"),
        }
    }

    fn skip(&mut self, logical: &str, why: &'static str) {
        self.plan.uncovered.push((logical.to_owned(), why));
    }

    /// The names that match a pattern now.
    fn glob(&mut self, watched: &WatchedPaths, entry: &WatchedPath, val: WatchVal) {
        let parts: Vec<&str> = entry.path.split('/').collect();
        let first = parts
            .iter()
            .position(|p| p.contains(['*', '?']))
            .unwrap_or(parts.len());
        self.skip(&entry.path, "only the names that exist now are covered");
        if first + 1 != parts.len() {
            return;
        }
        let prefix = parts[..first].join("/");
        let Some(Found::Present(dir)) = self.walk(Path::new(&prefix), val) else {
            return;
        };
        self.ancestor(&dir, val);
        let Ok(children) = fs::read_dir(&dir) else {
            return;
        };
        for child in children.flatten() {
            let Some(name) = child.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let path = format!("{prefix}/{name}");
            let matched = watched
                .classify(&path)
                .ok()
                .flatten()
                .is_some_and(|m| m.tier == Tier::Blocked);
            if matched {
                self.path(&path, val);
            }
        }
    }
}

fn names(path: &Path) -> Vec<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

fn val_of(val: WatchVal, kind: u8) -> WatchVal {
    WatchVal { kind, ..val }
}

/// Plans the maps for the blocked tier of `watched`. A location's id is its place in
/// [`WatchedPaths::entries`], counted from one.
#[must_use]
pub fn plan(roots: &Roots, watched: &WatchedPaths, mounts: &Mounts) -> Plan {
    let mut builder = Builder {
        roots,
        mounts,
        plan: Plan::default(),
    };
    for (id, entry) in (1..).zip(watched.entries()) {
        if entry.tier != Tier::Blocked {
            continue;
        }
        let val = WatchVal {
            id,
            tier: tier::BLOCKED,
            kind: kind::FILE,
            flags: if entry.critical { flags::CRITICAL } else { 0 },
            pad: 0,
        };
        if entry.shape == Shape::Glob {
            builder.glob(watched, entry, val);
        } else {
            builder.path(&entry.path, val);
        }
    }
    builder.plan
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU32, Ordering};

    use phylax_core::config::Watch;
    use phylax_core::users::Home;

    use super::*;

    const DEV: u32 = 35;

    struct Tree(PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Tree {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "phylax-watchmap-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn dir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel)).unwrap();
        }

        fn file(&self, rel: &str) {
            self.dir(Path::new(rel).parent().unwrap().to_str().unwrap());
            fs::write(self.0.join(rel), "x").unwrap();
        }

        fn plan(&self) -> Plan {
            let home = Home {
                shown: "/home/alice".into(),
                real: self.0.join("home/alice"),
            };
            let watched = WatchedPaths::from_homes(&[home], &Watch::default());
            let mounts = Mounts::parse(&format!("1 0 0:{DEV} / / rw - ext4 x rw\n"));
            plan(&Roots::under(&self.0), &watched, &mounts)
        }

        fn key(&self, rel: &str) -> (u32, u64) {
            (DEV, fs::symlink_metadata(self.0.join(rel)).unwrap().ino())
        }

        fn kind(&self, plan: &Plan, rel: &str) -> Option<u8> {
            plan.watch.get(&self.key(rel)).map(|v| v.kind)
        }

        fn is_missing(&self, plan: &Plan, dir: &str, name: &str) -> bool {
            let (dev, ino) = self.key(dir);
            plan.missing
                .contains_key(&(dev, ino, name.as_bytes().to_vec()))
        }
    }

    #[test]
    fn a_file_replaced_by_rename_is_a_new_entry_and_the_old_one_is_gone() {
        // T04: how editors save. The refresh must follow the file to its new identity.
        let t = Tree::new();
        t.file("etc/ld.so.preload");
        let before = t.plan();
        let old = t.key("etc/ld.so.preload");
        t.file("etc/new");
        fs::rename(t.0.join("etc/new"), t.0.join("etc/ld.so.preload")).unwrap();
        let after = t.plan();
        let new = t.key("etc/ld.so.preload");
        assert_ne!(old, new);
        assert!(after.watch.contains_key(&new));
        assert!(crate::bpf::refresh::gone(&before.watch, &after.watch).contains(&old));
    }

    #[test]
    fn what_exists_is_watched_and_what_is_above_it_cannot_be_moved_away() {
        let t = Tree::new();
        t.dir("etc/systemd/system");
        t.file("etc/sudoers");
        let plan = t.plan();
        assert_eq!(t.kind(&plan, "etc/systemd/system"), Some(kind::DIR));
        assert_eq!(t.kind(&plan, "etc/systemd"), Some(kind::ANCESTOR));
        assert_eq!(t.kind(&plan, "etc"), Some(kind::ANCESTOR));
        assert_eq!(plan.watch.get(&t.key("etc")).unwrap().flags, 0);
        let sudoers = plan.watch[&t.key("etc/sudoers")];
        assert_eq!((sudoers.kind, sudoers.tier), (kind::FILE, tier::BLOCKED));
        assert_eq!(sudoers.flags, flags::CRITICAL);
        assert!(!plan.watch.contains_key(&t.key("")), "the root itself");
    }

    #[test]
    fn a_missing_name_is_listed_in_the_deepest_directory_there_is() {
        let t = Tree::new();
        t.dir("home/alice");
        t.dir("etc");
        let plan = t.plan();
        assert!(t.is_missing(&plan, "home/alice", ".config"));
        assert!(t.is_missing(&plan, "home/alice", ".ssh"));
        assert!(t.is_missing(&plan, "etc", "sudoers"));
        assert_eq!(t.kind(&plan, "home/alice"), Some(kind::ANCESTOR));
    }

    #[test]
    fn the_alert_tier_stays_out_of_the_kernel() {
        let t = Tree::new();
        t.file("home/alice/.bashrc");
        let plan = t.plan();
        assert_eq!(t.kind(&plan, "home/alice/.bashrc"), None);
    }

    #[test]
    fn a_symlinked_folder_is_watched_as_link_and_followed() {
        let t = Tree::new();
        t.dir("home/alice/dotfiles/autostart");
        t.dir("home/alice/.config");
        symlink(
            "../dotfiles/autostart",
            t.0.join("home/alice/.config/autostart"),
        )
        .unwrap();
        t.dir("srv/env.d");
        t.dir("etc");
        // Absolute targets are inside the system being looked at, not the host.
        symlink("/srv/env.d", t.0.join("etc/environment.d")).unwrap();
        let plan = t.plan();
        assert_eq!(
            t.kind(&plan, "home/alice/.config/autostart"),
            Some(kind::ANCESTOR)
        );
        assert_eq!(
            t.kind(&plan, "home/alice/dotfiles/autostart"),
            Some(kind::DIR)
        );
        assert_eq!(t.kind(&plan, "srv/env.d"), Some(kind::DIR));
    }

    #[test]
    fn a_symlink_loop_is_reported_not_followed_for_ever() {
        let t = Tree::new();
        t.dir("etc");
        symlink("sudoers", t.0.join("etc/sudoers")).unwrap();
        let plan = t.plan();
        assert!(
            plan.uncovered
                .contains(&("/etc/sudoers".into(), "too many symlinks"))
        );
    }

    #[test]
    fn a_pattern_covers_what_matches_now_and_says_so() {
        let t = Tree::new();
        t.dir("etc/cron.d");
        t.file("etc/crontab");
        t.file("etc/ssh/sshd_config");
        t.file("etc/ssh/moduli");
        let plan = t.plan();
        assert_eq!(t.kind(&plan, "etc/cron.d"), Some(kind::DIR));
        assert_eq!(t.kind(&plan, "etc/crontab"), Some(kind::FILE));
        assert_eq!(t.kind(&plan, "etc/ssh/sshd_config"), Some(kind::FILE));
        assert_eq!(t.kind(&plan, "etc/ssh/moduli"), None);
        assert_eq!(t.kind(&plan, "etc/ssh"), Some(kind::ANCESTOR));
        assert!(plan.uncovered.iter().any(|(p, _)| p == "/etc/cron*"));
    }
}
