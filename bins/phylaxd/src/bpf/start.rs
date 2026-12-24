//! Loading the programs when the daemon starts, in audit mode (issue #68; ADR 0007 sections 2
//! and 7). Nothing here ever enforces: every write is allowed.
//!
//! The work runs on its own thread because checking every package program reads a lot of
//! disk. The programs detach when the returned [`Hooks`] are dropped or the process exits
//! (T08): nothing is pinned.
//!
//! Not yet: the trusted set is not updated after a package transaction.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use phylax_bpf_abi::{exec_flag, mode};
use phylax_core::config::Watch;
use phylax_core::paths::WatchedPaths;
use phylax_core::roles::{Role, role};
use phylax_core::roots::Roots;
use phylax_pkgtrust::verify::Verifier;
use phylax_pkgtrust::{Options, PackageIndex, SyncDatabases};
use tracing::{info, warn};

use super::devs::Mounts;
use super::hooks::{Hooks, load};
use super::watchmap;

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

/// Loads the programs, fills the watch maps and the trusted set, and only then attaches in
/// audit mode. Processes already running get their trust from the kernel programs, by their
/// parents, the first time it matters. The package index cache goes in `state_dir`.
///
/// # Errors
/// One plain line saying why blocking cannot work here. Nothing stays attached.
pub fn attach(roots: &Roots, watch: &Watch, state_dir: &Path) -> Result<Hooks, String> {
    let object = check(roots)?;
    let mut hooks = load(&object, &roots.sys.join("kernel/btf/vmlinux"))
        .map_err(|e| format!("the kernel programs did not load: {e}"))?;
    let watched = WatchedPaths::resolve(roots, watch)
        .map_err(|e| format!("cannot read the list of users: {e}"))?;
    let mounts =
        Mounts::read(&roots.proc).map_err(|e| format!("cannot read the mount table: {e}"))?;
    let plan = watchmap::plan(roots, &watched, &mounts);
    for ((dev, ino), val) in &plan.watch {
        hooks
            .watch(*dev, *ino, *val)
            .map_err(|e| format!("cannot fill the watch map: {e}"))?;
    }
    for ((dev, ino, name), val) in &plan.missing {
        hooks
            .watch_missing(*dev, *ino, name, *val)
            .map_err(|e| format!("cannot fill the watch map: {e}"))?;
    }
    for (path, why) in &plan.uncovered {
        info!("{path}: {why}");
    }
    // Without a trusted set every program counts as untrusted; audit mode refuses nothing.
    if let Err(e) = trust_programs(roots, state_dir, &mut hooks) {
        warn!("cannot list the trusted programs: {e}");
    }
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
        plan.watch.len(),
        plan.missing.len()
    );
    Ok(hooks)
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

/// Lists in the kernel every program of a repository package that is still as installed.
/// Foreign (AUR and local) packages are left out. The index cache goes in `state_dir`.
///
/// # Errors
/// One line saying what could not be read or written. The programs already listed stay.
fn trust_programs(roots: &Roots, state_dir: &Path, hooks: &mut Hooks) -> Result<(), String> {
    let options = Options {
        cache: Some(state_dir.join("trustindex.bin")),
        ..Options::default()
    };
    let index = PackageIndex::open_with(roots, &options).map_err(|e| e.to_string())?;
    let sync = SyncDatabases::load(roots).map_err(|e| e.to_string())?;
    let mounts =
        Mounts::read(&roots.proc).map_err(|e| format!("cannot read the mount table: {e}"))?;
    let verifier = Verifier::new(roots, &index);
    let (mut listed, mut foreign) = (0_u32, 0_u32);
    for package in index.packages() {
        if sync.is_foreign(&package.name) {
            foreign += 1;
            continue;
        }
        for program in verifier.trusted_programs(package) {
            let on_disk = roots
                .root
                .join(program.strip_prefix("/").unwrap_or(&program));
            let (Ok(meta), Some(dev)) = (fs::metadata(&on_disk), mounts.kernel_dev(&on_disk))
            else {
                continue;
            };
            if let Err(e) = hooks.trust_exec(dev, meta.ino(), flags_of(&program), 0) {
                warn!("the trusted set is full or cannot be written: {e}");
                return Ok(());
            }
            listed += 1;
        }
    }
    info!("{listed} trusted programs; {foreign} foreign packages left out");
    Ok(())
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
