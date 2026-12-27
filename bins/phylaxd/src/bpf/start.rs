//! Loading the programs when the daemon starts, in audit mode (issue #68; ADR 0007 sections 2
//! and 7). Nothing here ever enforces: every write is allowed.
//!
//! The work runs on its own thread because checking every package program reads a lot of
//! disk. The programs detach when the returned [`Hooks`] are dropped or the process exits
//! (T08): nothing is pinned.
//!
//! Afterwards [`Protection::refresh`] keeps the maps true (see [`super::refresh`]).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use phylax_bpf_abi::{exec_flag, mode};
use phylax_core::config::Watch;
use phylax_core::paths::WatchedPaths;
use phylax_core::roles::{Role, role};
use phylax_core::roots::Roots;
use phylax_pkgtrust::verify::Verifier;
use phylax_pkgtrust::{Options, PackageIndex, PackageRef, SyncDatabases};
use tracing::{info, warn};

use super::devs::Mounts;
use super::hooks::Records;
use super::hooks::{Hooks, load};
use super::refresh::{Ledger, Refresh, gone};
use super::watchmap::{self, Plan};
use crate::refusals::Locations;

/// Where the package installs the kernel programs, under the root.
const OBJECT: &str = "usr/lib/phylax/phylax-bpf.o";

/// Whether the kernel can run the programs at all, and they are installed.
fn check(roots: &Roots) -> Result<PathBuf, String> {
    let list = fs::read_to_string(roots.sys.join("kernel/security/lsm"))
        .map_err(|e| format!("cannot read the list of kernel security modules: {e}"))?;
    if !list.trim().split(',').any(|m| m.trim() == "bpf") {
        return Err("the kernel does not list bpf among its active security modules".into());
    }
    let object = roots.root.join(OBJECT);
    if !object.is_file() {
        return Err(format!("{} is not installed", object.display()));
    }
    Ok(object)
}

/// The attached programs and what is in their maps. Dropping it detaches them (T08).
pub struct Protection {
    hooks: Hooks,
    roots: Roots,
    watch: Watch,
    state_dir: PathBuf,
    /// What the watch maps hold.
    plan: Plan,
    /// What the trusted set holds.
    ledger: Ledger,
    /// Paths already reported as not fully covered.
    reported: BTreeSet<String>,
    /// Where the watched identities are, shared with the recorder.
    places: Arc<Mutex<Locations>>,
}

/// Loads the programs, fills the watch maps and the trusted set, and only then attaches in
/// audit mode. Processes already running get their trust from the kernel programs, by their
/// parents, the first time it matters. The package index cache goes in `state_dir`.
///
/// # Errors
/// One plain line saying why blocking cannot work here. Nothing stays attached.
pub fn attach(roots: &Roots, watch: &Watch, state_dir: &Path) -> Result<Protection, String> {
    let object = check(roots)?;
    let hooks = load(&object, &roots.sys.join("kernel/btf/vmlinux"))
        .map_err(|e| format!("the kernel programs did not load: {e}"))?;
    if !hooks.btrfs
        && Mounts::read(&roots.proc)
            .map_err(|e| format!("cannot read the mount table: {e}"))?
            .has_btrfs()
    {
        return Err(
            "the kernel gives no type information for btrfs, so files in different \
                    subvolumes cannot be told apart"
                .into(),
        );
    }
    let mut protection = Protection {
        hooks,
        roots: roots.clone(),
        watch: watch.clone(),
        state_dir: state_dir.to_owned(),
        plan: Plan::default(),
        ledger: Ledger::default(),
        reported: BTreeSet::new(),
        places: Arc::default(),
    };
    protection.refresh_watch()?;
    // Without a trusted set every program counts as untrusted; audit mode refuses nothing.
    if let Err(e) = protection.refresh_trusted() {
        warn!("cannot list the trusted programs: {e}");
    }
    let hooks = &mut protection.hooks;
    hooks
        .set_mode(mode::AUDIT)
        .map_err(|e| format!("cannot switch to audit mode: {e}"))?;
    hooks
        .attach()
        .map_err(|e| format!("the kernel programs did not attach: {e}"))?;
    for (hook, why) in &hooks.skipped {
        info!("optional hook {hook} is not available: {why}");
    }
    info!(
        "audit mode: watching {} files and folders and {} names not yet created",
        protection.plan.watch.len(),
        protection.plan.missing.len()
    );
    Ok(protection)
}

impl Protection {
    /// What the programs report, and where the watched identities are: for the recorder.
    /// `None` after the first call.
    pub fn take_records(&mut self) -> Option<(Records, Arc<Mutex<Locations>>)> {
        Some((self.hooks.take_records()?, self.places.clone()))
    }

    /// How to open and close the pacman window in the kernel.
    pub fn pacman_switch(&self) -> impl FnMut(bool) + Send + 'static {
        self.hooks.pacman_switch()
    }

    /// Brings the maps up to date. A failure is logged; what was there stays.
    pub fn refresh(&mut self, what: Refresh) {
        if let Err(e) = self.refresh_watch() {
            warn!("cannot refresh what is watched: {e}");
        }
        if what == Refresh::All
            && let Err(e) = self.refresh_trusted()
        {
            warn!("cannot refresh the trusted programs: {e}");
        }
    }

    /// Makes the watch maps match the files as they are now.
    fn refresh_watch(&mut self) -> Result<(), String> {
        let watched = WatchedPaths::resolve(&self.roots, &self.watch)
            .map_err(|e| format!("cannot read the list of users: {e}"))?;
        let mounts = Mounts::read(&self.roots.proc)
            .map_err(|e| format!("cannot read the mount table: {e}"))?;
        let plan = watchmap::plan(&self.roots, &watched, &mounts);
        let removed = gone(&self.plan.watch, &plan.watch);
        let added = gone(&plan.watch, &self.plan.watch).len();
        // Not at start-up, when everything is new and the summary line says so.
        if !self.plan.watch.is_empty() && (added > 0 || !removed.is_empty()) {
            info!(
                "watched set updated: {added} added, {} removed",
                removed.len()
            );
        }
        // Removing first makes room; an entry already gone is no problem.
        for (dev, ino) in removed {
            let _ = self.hooks.unwatch(dev, ino);
        }
        for (dev, ino, name) in gone(&self.plan.missing, &plan.missing) {
            let _ = self.hooks.unwatch_missing(dev, ino, &name);
        }
        let failed = |e| format!("cannot fill the watch map: {e}");
        for fs in &plan.filesystems {
            self.hooks.watch_filesystem(*fs).map_err(failed)?;
        }
        for ((dev, ino), val) in &plan.watch {
            if self.plan.watch.get(&(*dev, *ino)) != Some(val) {
                self.hooks.watch(*dev, *ino, *val).map_err(failed)?;
            }
        }
        for (key, val) in &plan.missing {
            if self.plan.missing.get(key) != Some(val) {
                self.hooks
                    .watch_missing(key.0, key.1, &key.2, *val)
                    .map_err(failed)?;
            }
        }
        for (path, why) in &plan.uncovered {
            if self.reported.insert(path.clone()) {
                info!("{path}: {why}");
            }
        }
        self.places
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(plan.paths.clone());
        self.plan = plan;
        Ok(())
    }

    /// Lists in the kernel every program of a repository package that is still as installed,
    /// and takes out what no package has any more. Foreign (AUR and local) packages are left
    /// out. Only new and reinstalled packages are read again.
    ///
    /// # Errors
    /// One line saying what could not be read. The programs already listed stay.
    fn refresh_trusted(&mut self) -> Result<(), String> {
        let options = Options {
            cache: Some(self.state_dir.join("trustindex.bin")),
            ..Options::default()
        };
        let index = PackageIndex::open_with(&self.roots, &options).map_err(|e| e.to_string())?;
        let sync = SyncDatabases::load(&self.roots).map_err(|e| e.to_string())?;
        let mounts = Mounts::read(&self.roots.proc)
            .map_err(|e| format!("cannot read the mount table: {e}"))?;
        let verifier = Verifier::new(&self.roots, &index);
        let local = self.roots.var.join("lib/pacman/local");
        let mut foreign = 0_u32;
        let mut current = Vec::new();
        for package in index.packages() {
            if sync.is_foreign(&package.name) {
                foreign += 1;
                continue;
            }
            let record = local
                .join(format!("{}-{}", package.name, package.version))
                .join("mtree");
            let stamp =
                fs::metadata(record).map_or((0, 0, 0), |m| (m.mtime(), m.mtime_nsec(), m.ino()));
            current.push(((package.name.clone(), package.version.clone()), stamp));
        }
        let roots = &self.roots;
        let mut now_verified = HashSet::new();
        let delta = self.ledger.update(current, |(name, version)| {
            let package = PackageRef {
                name: name.clone(),
                version: version.clone(),
            };
            verifier
                .trusted_programs(&package)
                .into_iter()
                .filter_map(|program| {
                    let on_disk = roots
                        .root
                        .join(program.strip_prefix("/").unwrap_or(&program));
                    let meta = fs::metadata(&on_disk).ok()?;
                    let dev = mounts.device(&on_disk, meta.dev())?.id;
                    now_verified.insert((
                        dev,
                        meta.ino(),
                        meta.ctime(),
                        u32::try_from(meta.ctime_nsec()).ok()?,
                        meta.len(),
                    ));
                    Some(((dev, meta.ino()), flags_of(&program)))
                })
                .collect()
        });
        for (dev, ino) in &delta.remove {
            let _ = self.hooks.untrust_exec(*dev, *ino);
        }
        for ((dev, ino), flags) in &delta.add {
            if let Err(e) = self.hooks.trust_exec(*dev, *ino, *flags, 0) {
                warn!("the trusted set is full or cannot be written: {e}");
                break;
            }
        }
        info!(
            "{} trusted programs ({} added, {} removed); {foreign} foreign packages left out",
            self.ledger.len(),
            delta.add.len(),
            delta.remove.len()
        );
        // Processes that ran a new program before it was listed (systemd, after its own
        // upgrade) are judged again. At start-up there are no records yet.
        match self.hooks.rejudge(&now_verified) {
            Ok(0) => {}
            Ok(n) => info!("{n} processes will be judged again: their program is now verified"),
            Err(e) => warn!("cannot judge processes again: {e}"),
        }
        Ok(())
    }
}

/// The kernel flags for a program, from its file name.
fn flags_of(program: &Path) -> u32 {
    let name = program.file_name().and_then(|n| n.to_str());
    match name.and_then(role) {
        Some(Role::Interpreter) => exec_flag::INTERP,
        Some(Role::Trampoline) => exec_flag::TRAMPOLINE,
        Some(Role::Broker) => exec_flag::BROKER,
        Some(Role::Terminal) => exec_flag::TERMINAL,
        Some(Role::Pacman) => exec_flag::PACMAN,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tree(PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn why(lsm: Option<&str>, name: &str) -> String {
        let tree =
            Tree(std::env::temp_dir().join(format!("phylax-start-{name}-{}", std::process::id())));
        fs::create_dir_all(tree.0.join("sys/kernel/security")).unwrap();
        if let Some(lsm) = lsm {
            fs::write(tree.0.join("sys/kernel/security/lsm"), lsm).unwrap();
        }
        check(&Roots::under(&tree.0)).unwrap_err()
    }

    #[test]
    fn without_the_bpf_module_or_the_object_nothing_is_loaded_and_the_reason_says_which() {
        assert!(why(None, "nofile").contains("cannot read"));
        assert!(why(Some("capability,landlock\n"), "nobpf").contains("does not list bpf"));
        assert!(why(Some("capability,bpf\n"), "noobject").contains("is not installed"));
    }

    #[test]
    fn flags_follow_the_file_name() {
        assert_eq!(flags_of(Path::new("/usr/bin/bash")), exec_flag::INTERP);
        assert_eq!(flags_of(Path::new("/usr/bin/env")), exec_flag::TRAMPOLINE);
        assert_eq!(flags_of(Path::new("/usr/bin/cp")), 0);
    }
}
