//! Loading the programs when the daemon starts, in audit mode (issue #68; ADR 0007 sections 2
//! and 7). Nothing here ever enforces: every write is allowed.
//!
//! The work runs on its own thread because checking every package program reads a lot of
//! disk. The programs detach when the returned [`Hooks`] are dropped or the process exits
//! (T08): nothing is pinned.
//!
//! Afterwards [`Protection::refresh`] keeps the maps true (see [`super::refresh`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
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
use super::installed::{LogTail, from_repositories};
use super::refresh::{Identity, Ledger, Program, Refresh, both_names, gone};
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
    /// What pacman has logged since the trusted set was last brought up to date.
    log: LogTail,
    /// Paths already reported as not fully covered.
    reported: BTreeSet<String>,
    /// Where the watched identities are, shared with the recorder.
    places: Arc<Mutex<Locations>>,
}

/// pacman's log, under `/var`.
pub const PACMAN_LOG: &str = "log/pacman.log";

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
        log: LogTail::new(roots.var.join(PACMAN_LOG)),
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
        let trusted = match what {
            Refresh::Watch => Ok(()),
            Refresh::Installed => self.trust_installed(),
            Refresh::All => self.refresh_trusted(),
        };
        if let Err(e) = trusted {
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
            programs_of(roots, &mounts, &verifier, &package, &mut now_verified)
        });
        // Everything logged so far is covered by this.
        self.log.skip_to_end();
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
        self.rejudge(&now_verified);
        Ok(())
    }

    /// While a transaction is open, lists the programs of the repository packages pacman has
    /// just installed, so that one that runs before the end (systemd, re-executing itself)
    /// counts as what it is. Only adds: the end of the transaction settles the rest.
    ///
    /// # Errors
    /// One line saying what could not be read.
    fn trust_installed(&mut self) -> Result<(), String> {
        let names = self.log.installed();
        if names.is_empty() {
            return Ok(());
        }
        let options = Options {
            cache: Some(self.state_dir.join("trustindex.bin")),
            ..Options::default()
        };
        let index = PackageIndex::open_with(&self.roots, &options).map_err(|e| e.to_string())?;
        let sync = SyncDatabases::load(&self.roots).map_err(|e| e.to_string())?;
        let mounts = Mounts::read(&self.roots.proc)
            .map_err(|e| format!("cannot read the mount table: {e}"))?;
        let verifier = Verifier::new(&self.roots, &index);
        let installed = index
            .packages()
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str()));
        let packages = from_repositories(&names, installed, &sync);
        let mut now_verified = HashSet::new();
        let mut listed: BTreeMap<(u32, u64), u32> = BTreeMap::new();
        for package in &packages {
            let programs = programs_of(&self.roots, &mounts, &verifier, package, &mut now_verified);
            for (id, flags) in programs {
                listed
                    .entry(id)
                    .and_modify(|known| *known = both_names(*known, flags))
                    .or_insert(flags);
            }
        }
        for ((dev, ino), flags) in &listed {
            self.hooks
                .trust_exec(*dev, *ino, *flags, 0)
                .map_err(|e| format!("the trusted set is full or cannot be written: {e}"))?;
        }
        if !listed.is_empty() {
            info!(
                "{} programs of just-installed packages listed",
                listed.len()
            );
        }
        self.rejudge(&now_verified);
        Ok(())
    }

    /// Processes that ran a new program before it was listed are judged again. At start-up
    /// there are no records yet.
    fn rejudge(&mut self, now_verified: &HashSet<Identity>) {
        match self.hooks.rejudge(now_verified) {
            Ok(0) => {}
            Ok(n) => info!("{n} processes will be judged again: their program is now verified"),
            Err(e) => warn!("cannot judge processes again: {e}"),
        }
    }
}

/// The programs of `package` that may be trusted, with their kernel flags. Their identities
/// are added to `seen`.
fn programs_of(
    roots: &Roots,
    mounts: &Mounts,
    verifier: &Verifier<'_>,
    package: &PackageRef,
    seen: &mut HashSet<Identity>,
) -> Vec<Program> {
    verifier
        .trusted_programs(package)
        .into_iter()
        .filter_map(|program| {
            let on_disk = roots
                .root
                .join(program.strip_prefix("/").unwrap_or(&program));
            let meta = fs::metadata(&on_disk).ok()?;
            let dev = mounts.device(&on_disk, meta.dev())?.id;
            seen.insert((
                dev,
                meta.ino(),
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).ok()?,
                meta.len(),
            ));
            Some(((dev, meta.ino()), flags_of(&program)))
        })
        .collect()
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
    use std::fmt::Write as _;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{ChildStdin, Command, Stdio};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest as _, Sha256};

    use phylax_bpf_abi::{TaskState, task_flag, trust};

    use super::super::hooks::tests::{BTF, SERIAL, object_path, skip_reason};
    use super::super::seed::start_ticks_of;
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

    /// An uncompressed tar with one empty member: the reader takes names from the paths.
    fn sync_database(member: &str) -> Vec<u8> {
        let mut header = [0_u8; 512];
        header[..member.len()].copy_from_slice(member.as_bytes());
        header[124..135].copy_from_slice(b"00000000000");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        [&header[..], &[0; 1024]].concat()
    }

    /// Installs `systemd` at `version`, owning `usr/bin/manager` with these bytes, as pacman
    /// does: the program, then the record.
    fn install_manager(root: &Path, version: &str, bytes: &[u8]) {
        let local = root.join("var/lib/pacman/local");
        let _ = fs::remove_dir_all(&local);
        let program = root.join("usr/bin/manager");
        // A new file, not a change to the one that may be running.
        let _ = fs::remove_file(&program);
        fs::write(&program, bytes).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = local.join(format!("systemd-{version}"));
        fs::create_dir_all(&dir).unwrap();
        let mut mtree = GzEncoder::new(Vec::new(), Compression::fast());
        let hash = Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            });
        writeln!(
            mtree,
            "#mtree\n./usr/bin/manager type=file uid=0 gid=0 mode=755 size={} sha256digest={hash}",
            bytes.len()
        )
        .unwrap();
        fs::write(dir.join("mtree"), mtree.finish().unwrap()).unwrap();
        fs::write(
            dir.join("desc"),
            format!("%NAME%\nsystemd\n\n%VERSION%\n{version}\n\n%VALIDATION%\npgp\n\n"),
        )
        .unwrap();
        fs::write(dir.join("files"), "%FILES%\nusr/bin/manager\n").unwrap();
    }

    /// Lists the program of this process and of every parent of it.
    fn trust_ancestors(hooks: &mut Hooks, roots: &Roots) {
        let mut pid = std::process::id();
        while pid > 0 {
            let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap();
            let meta = fs::metadata(&exe).unwrap();
            let dev = Mounts::read(&roots.proc)
                .unwrap()
                .device(&exe, meta.dev())
                .unwrap()
                .id;
            hooks.trust_exec(dev, meta.ino(), 0, 0).unwrap();
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            let after_name = &stat[stat.rfind(')').unwrap() + 2..];
            pid = after_name.split(' ').nth(1).unwrap().parse().unwrap();
        }
    }

    #[test]
    fn an_upgraded_program_is_not_refused_once_pacman_has_logged_it() {
        // T07, T10: issue #137. Privileged, as the tests in `hooks` are.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(why) = skip_reason() {
            assert!(
                std::env::var_os("PHYLAX_REQUIRE_BPF").is_none(),
                "PHYLAX_REQUIRE_BPF is set but: {why}"
            );
            eprintln!("skipping: {why}");
            return;
        }
        let tree = Tree(
            std::env::var_os("PHYLAX_TEST_DIR")
                .map_or_else(std::env::temp_dir, PathBuf::from)
                .join(format!("phylax-upgrade-{}", std::process::id())),
        );
        let root = tree.0.clone();
        let _ = fs::remove_dir_all(&root);
        for dir in [
            "etc/profile.d",
            "usr/bin",
            "var/lib/pacman/sync",
            "var/log",
            "state",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::write(root.join("etc/pacman.conf"), "[options]\n[core]\n").unwrap();
        fs::write(
            root.join("var/lib/pacman/sync/core.db"),
            sync_database("systemd-2-1/desc"),
        )
        .unwrap();
        let shell = fs::read("/bin/sh").unwrap();
        install_manager(&root, "1-1", &shell);
        let mut roots = Roots::under(&root);
        roots.proc = "/proc".into();

        let mut protection = Protection {
            hooks: load(&object_path(), Path::new(BTF)).unwrap(),
            roots: roots.clone(),
            watch: Watch::default(),
            state_dir: root.join("state"),
            plan: Plan::default(),
            ledger: Ledger::default(),
            log: LogTail::new(roots.var.join(PACMAN_LOG)),
            reported: BTreeSet::new(),
            places: Arc::default(),
        };
        protection.refresh_watch().unwrap();
        protection.refresh_trusted().unwrap();
        // This process counts as a login session, which the program it starts inherits. Its
        // program and its parents' are listed too: judging again reads what each one runs.
        trust_ancestors(&mut protection.hooks, &roots);
        let pid = std::process::id();
        let ticks = start_ticks_of(Path::new("/proc"), pid).unwrap();
        let session = TaskState {
            trust: trust::TRUSTED,
            flags: task_flag::TERMINAL,
            ..TaskState::default()
        };
        protection.hooks.seed_task(pid, ticks, session).unwrap();
        protection.hooks.set_mode(mode::ENFORCE).unwrap();
        protection.hooks.attach().unwrap();
        let mut window = protection.hooks.pacman_switch();

        let manager = root.join("usr/bin/manager");
        let mut child = Command::new(&manager)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut orders = child.stdin.take().unwrap();
        let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut write = |orders: &mut ChildStdin, name: &str| {
            let path = root.join("etc/profile.d").join(name);
            writeln!(orders, "echo > {}; echo done", path.display()).unwrap();
            answers.next().unwrap().unwrap();
            path.exists()
        };
        assert!(write(&mut orders, "before"), "the old program is trusted");

        window(true);
        install_manager(&root, "2-1", &[&shell[..], b"new"].concat());
        writeln!(orders, "exec {}", manager.display()).unwrap();
        // The shell must not read the next order before it has run itself again.
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(!write(&mut orders, "early"), "not listed yet");

        fs::write(
            root.join("var/log/pacman.log"),
            "[2027-01-01T08:32:21+0000] [ALPM] upgraded systemd (1-1 -> 2-1)\n",
        )
        .unwrap();
        protection.refresh(Refresh::Installed);
        let allowed = write(&mut orders, "listed");
        // Open the gate before anything can fail.
        protection.hooks.set_mode(mode::OFF).unwrap();
        drop(orders);
        child.wait().unwrap();
        assert!(allowed, "the upgraded program counts as what it is");
    }
}
