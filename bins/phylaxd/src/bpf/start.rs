//! Loading the programs when the daemon starts, in audit mode (issue #68; ADR 0007 sections 2
//! and 7). Nothing here ever enforces: every write is allowed.
//!
//! The work runs on its own thread because checking every package program reads a lot of
//! disk. The programs detach when the returned [`Hooks`] are dropped or the process exits
//! (T08): nothing is pinned.
//!
//! Afterwards [`Protection::refresh`] keeps the maps true (see [`super::refresh`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use phylax_bpf_abi::{AllowKey, AllowVal, SINGLE_USE, UNLIMITED_USES, exec_flag, mode};
use phylax_core::config::Watch;
use phylax_core::paths::WatchedPaths;
use phylax_core::roles::{Role, role};
use phylax_core::roots::Roots;
use phylax_pkgtrust::verify::Verifier;
use phylax_pkgtrust::{Options, PackageIndex, PackageRef, SyncDatabases};
use phylax_store::{Store, Viewer};
use rustix::time::{ClockId, clock_gettime};
use tracing::{info, warn};

use super::devs::Mounts;
use super::hooks::Records;
use super::hooks::{Hooks, load};
use super::installed::{LogTail, from_repositories};
use super::refresh::{Identity, Ledger, Program, Refresh, both_names, gone};
use super::rules;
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
    /// The "always" approvals in the kernel.
    always: HashMap<[u8; AllowKey::SIZE], AllowKey>,
    /// The "allow once" approvals handed to the kernel, with when each ends.
    once: HashMap<[u8; AllowKey::SIZE], u64>,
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
        always: HashMap::new(),
        once: HashMap::new(),
        reported: BTreeSet::new(),
        places: Arc::default(),
    };
    protection.refresh_watch()?;
    // Without a trusted set every program counts as untrusted; audit mode refuses nothing.
    if let Err(e) = protection.refresh_trusted() {
        warn!("cannot list the trusted programs: {e}");
    }
    protection.refresh_rules();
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

    /// How to set the programs' mode.
    pub fn mode_switch(&self) -> impl FnMut(u32) -> Result<(), String> + Send + 'static {
        self.hooks.mode_switch()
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
        self.refresh_rules();
    }

    /// Makes the kernel's approvals match the stored ones. A failure is logged.
    fn refresh_rules(&mut self) {
        if let Err(e) = self.load_rules() {
            warn!("cannot load the approvals: {e}");
        }
    }

    /// Loads the stored approvals that still apply and takes out "always" ones that no longer
    /// do. An "allow once" is marked used as it is handed over, so it is given only once.
    fn load_rules(&mut self) -> Result<(), String> {
        let store = Store::open(self.state_dir.join("state.db")).map_err(|e| e.to_string())?;
        let rules = store
            .list_allow_rules(Viewer::All)
            .map_err(|e| e.to_string())?;
        let mounts = Mounts::read(&self.roots.proc)
            .map_err(|e| format!("cannot read the mount table: {e}"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let ticks = clock_gettime(ClockId::Monotonic);
        let monotonic = u64::try_from(ticks.tv_sec).unwrap_or(0) * 1_000_000_000
            + u64::try_from(ticks.tv_nsec).unwrap_or(0);
        let roots = &self.roots;
        let wanted = rules::wanted(
            &rules,
            &self.plan,
            |program, hash| rules::identify(roots, &mounts, program, hash),
            now,
        );
        let mut always = HashMap::new();
        for w in wanted {
            let bytes = w.key.to_bytes();
            let mut val = AllowVal {
                uid: w.uid,
                uses_left: UNLIMITED_USES,
                expires_ns: 0,
            };
            if let Some(left) = w.expires_in {
                // One is already waiting: this one stays for later.
                let waiting = self.once.get(&bytes).is_some_and(|&end| end > monotonic);
                if waiting && self.hooks.has_allow(w.key) {
                    continue;
                }
                if store
                    .consume_allow_rule(&w.rule.key, now)
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    continue;
                }
                val.uses_left = SINGLE_USE;
                val.expires_ns = monotonic + left * 1_000_000_000;
                self.once.insert(bytes, val.expires_ns);
            } else {
                always.insert(bytes, w.key);
            }
            self.hooks
                .allow(w.key, val)
                .map_err(|e| format!("cannot write an approval: {e}"))?;
        }
        for (bytes, key) in &self.always {
            if !always.contains_key(bytes) {
                self.hooks.disallow(*key);
            }
        }
        self.always = always;
        Ok(())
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
    use std::io::Lines;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest as _, Sha256};

    use phylax_bpf_abi::{TaskState, culprit_kind, task_flag, trust};
    use phylax_store::{AllowKey as StoreKey, NewAllowRule, Scope};

    use super::super::hooks::tests::{BTF, SERIAL, object_path, skip_reason};
    use super::super::seed::start_ticks_of;
    use super::*;
    use crate::block::BlockGate;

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

    /// Why the privileged tests cannot run here; a failure if they are required.
    fn cannot_run() -> bool {
        let Some(why) = skip_reason() else {
            return false;
        };
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BPF").is_none(),
            "PHYLAX_REQUIRE_BPF is set but: {why}"
        );
        eprintln!("skipping: {why}");
        true
    }

    /// A tree with the folders a guarded system needs, and one repository offering `systemd`.
    fn system_tree(name: &str) -> (Tree, Roots) {
        let tree = Tree(
            std::env::var_os("PHYLAX_TEST_DIR")
                .map_or_else(std::env::temp_dir, PathBuf::from)
                .join(format!("phylax-{name}-{}", std::process::id())),
        );
        let root = tree.0.clone();
        let _ = fs::remove_dir_all(&root);
        for dir in [
            "etc/profile.d",
            "usr/bin",
            "var/lib/pacman/sync",
            "var/lib/pacman/local",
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
        let mut roots = Roots::under(&root);
        roots.proc = "/proc".into();
        (tree, roots)
    }

    /// The loaded programs guarding `roots` in enforce mode, with this test counting as a
    /// login session.
    fn guard(roots: &Roots) -> Protection {
        let mut protection = Protection {
            hooks: load(&object_path(), Path::new(BTF)).unwrap(),
            roots: roots.clone(),
            watch: Watch::default(),
            state_dir: roots.root.join("state"),
            plan: Plan::default(),
            ledger: Ledger::default(),
            log: LogTail::new(roots.var.join(PACMAN_LOG)),
            always: HashMap::new(),
            once: HashMap::new(),
            reported: BTreeSet::new(),
            places: Arc::default(),
        };
        protection.refresh_watch().unwrap();
        protection.refresh_trusted().unwrap();
        // This process counts as a login session, which the programs it starts inherit. Its
        // program and its parents' are listed too: judging again reads what each one runs.
        trust_ancestors(&mut protection.hooks, roots);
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
        protection
    }

    /// A shell, run from a path in the tree, that writes where it is told.
    struct Writer {
        child: Child,
        orders: ChildStdin,
        answers: Lines<BufReader<ChildStdout>>,
        watched: PathBuf,
    }

    impl Writer {
        fn run(program: &Path, roots: &Roots) -> Self {
            let mut child = Command::new(program)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            Self {
                orders: child.stdin.take().unwrap(),
                answers: BufReader::new(child.stdout.take().unwrap()).lines(),
                child,
                watched: roots.etc.join("profile.d"),
            }
        }

        /// Whether it could create `name` in the watched folder.
        fn writes(&mut self, name: &str) -> bool {
            let path = self.watched.join(name);
            writeln!(self.orders, "echo > {}; echo done", path.display()).unwrap();
            self.answers.next().unwrap().unwrap();
            path.exists()
        }

        fn stop(mut self) {
            drop(self.orders);
            self.child.wait().unwrap();
        }
    }

    #[test]
    fn a_stored_approval_lets_its_program_write_and_taking_it_away_stops_it() {
        // T06: issue #68. Privileged, as the tests in `hooks` are.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("approval");
        let shell = fs::read("/bin/sh").unwrap();
        let program = roots.root.join("usr/bin/app");
        fs::write(&program, &shell).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let mut protection = guard(&roots);
        let store = Store::open(roots.root.join("state/state.db")).unwrap();
        let rule = |scope| NewAllowRule {
            key: StoreKey {
                path: "/etc/profile.d/wanted".into(),
                blake3: String::new(),
                owner_uid: 0,
                program: "/usr/bin/app".into(),
                program_blake3: blake3::hash(&shell).to_hex().to_string(),
            },
            scope,
            created_by_uid: 0,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };

        let mut app = Writer::run(&program, &roots);
        let refused = !app.writes("before");
        let id = store.add_allow_rule(&rule(Scope::Always)).unwrap();
        protection.refresh(Refresh::Watch);
        let always = app.writes("one") && app.writes("two");
        store.delete_allow_rule(id).unwrap();
        protection.refresh(Refresh::Watch);
        let taken_away = !app.writes("after");

        store.add_allow_rule(&rule(Scope::Once)).unwrap();
        protection.refresh(Refresh::Watch);
        let first = app.writes("once");
        let second = !app.writes("twice");
        protection.refresh(Refresh::Watch);
        let not_again = !app.writes("reloaded");

        // Open the gate before anything can fail.
        protection.hooks.set_mode(mode::OFF).unwrap();
        app.stop();
        assert!(refused, "nothing approved yet");
        assert!(always, "always allow");
        assert!(taken_away, "the rule was removed");
        assert!(first, "allow once");
        assert!(second, "once is once");
        assert!(not_again, "a reload does not give it again");
    }

    /// Puts a copy of `from` at `name` in the tree and lists it with `flags`.
    fn listed(protection: &mut Protection, name: &str, from: &str, flags: u32) -> PathBuf {
        let program = protection.roots.root.join(name);
        fs::copy(from, &program).unwrap();
        let meta = fs::metadata(&program).unwrap();
        let dev = Mounts::read(&protection.roots.proc)
            .unwrap()
            .device(&program, meta.dev())
            .unwrap()
            .id;
        protection
            .hooks
            .trust_exec(dev, meta.ino(), flags, 0)
            .unwrap();
        program
    }

    #[test]
    fn a_broker_may_not_link_a_startup_folder_to_an_unpackaged_file() {
        // T01: issue #81. Privileged, as the tests in `hooks` are.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("broker");
        let mut protection = guard(&roots);
        let broker = listed(
            &mut protection,
            "usr/bin/systemd",
            "/bin/ln",
            exec_flag::BROKER,
        );
        let plain = listed(&mut protection, "usr/bin/ln", "/bin/ln", 0);
        let links = |program: &Path, target: &str, name: &str| {
            Command::new(program)
                .arg("-s")
                .arg(target)
                .arg(roots.etc.join("profile.d").join(name))
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };

        let foreign = links(&broker, "/tmp/x.service", "foreign");
        let climbing = links(&broker, "/usr/share/../../tmp/x", "climbing");
        let shipped = links(&broker, "/usr/lib/systemd/system/a.service", "shipped");
        let masked = links(&broker, "/dev/null", "masked");
        let own = links(&plain, "/tmp/x.service", "own");

        // Open the gate before anything can fail.
        protection.hooks.set_mode(mode::OFF).unwrap();
        let blamed: Vec<u8> = protection
            .hooks
            .drain_events()
            .iter()
            .map(|e| e.culprit_kind)
            .collect();
        assert!(
            !blamed.is_empty() && blamed.iter().all(|&k| k == culprit_kind::BROKER),
            "a refused link is put down to the broker as one: {blamed:?}"
        );
        assert!(!foreign, "a link to a file nobody packaged");
        assert!(!climbing, "a path that climbs out");
        assert!(shipped, "a link to a packaged unit");
        assert!(masked, "a mask");
        assert!(own, "only brokers are judged on the target");
    }

    #[test]
    fn a_broker_already_running_is_judged_like_one_started_later() {
        // T01: issue #81. The systemd managers are older than the programs.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("running");
        let broker = roots.root.join("usr/bin/systemd");
        fs::copy("/usr/bin/perl", &broker).unwrap();
        let link = roots.etc.join("profile.d/link");
        let mut running = Command::new(&broker)
            .arg("-e")
            .arg("<STDIN>; print symlink($ARGV[0], $ARGV[1]) ? 'made' : 'refused'")
            .arg("/tmp/x.service")
            .arg(&link)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));

        let mut protection = guard(&roots);
        let meta = fs::metadata(&broker).unwrap();
        let dev = Mounts::read(&roots.proc)
            .unwrap()
            .device(&broker, meta.dev())
            .unwrap()
            .id;
        protection
            .hooks
            .trust_exec(dev, meta.ino(), exec_flag::BROKER, 0)
            .unwrap();
        writeln!(running.stdin.take().unwrap()).unwrap();
        let said = running.wait_with_output().unwrap();

        protection.hooks.set_mode(mode::OFF).unwrap();
        assert_eq!(String::from_utf8_lossy(&said.stdout), "refused");
    }

    #[test]
    fn what_a_broker_starts_is_not_a_broker() {
        // T01: issue #81. systemd starts nearly everything.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("child");
        let mut protection = guard(&roots);
        let broker = listed(
            &mut protection,
            "usr/bin/systemd",
            "/usr/bin/env",
            exec_flag::BROKER | exec_flag::TRAMPOLINE,
        );
        let plain = listed(&mut protection, "usr/bin/ln", "/bin/ln", 0);

        let made = Command::new(&broker)
            .arg(&plain)
            .args(["-s", "/tmp/x.service"])
            .arg(roots.etc.join("profile.d/child"))
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();

        protection.hooks.set_mode(mode::OFF).unwrap();
        assert!(made, "a program a broker started is judged as itself");
    }

    #[test]
    fn after_unblocking_nothing_is_refused_even_after_a_refresh() {
        // T07: issue #68. Privileged, as the tests in `hooks` are.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("unblock");
        let program = roots.root.join("usr/bin/app");
        fs::copy("/bin/sh", &program).unwrap();
        let mut protection = guard(&roots);
        let gate = BlockGate::default();
        gate.connect(mode::ENFORCE, protection.mode_switch())
            .unwrap();

        let mut app = Writer::run(&program, &roots);
        let refused = !app.writes("before");
        let was_blocking = gate.unblock().unwrap();
        let let_through = app.writes("after");
        protection.refresh(Refresh::All);
        let still = app.writes("later");

        // Open the gate before anything can fail.
        protection.hooks.set_mode(mode::OFF).unwrap();
        app.stop();
        assert!(refused, "an unlisted program is refused");
        assert!(was_blocking);
        assert!(let_through, "unblocked");
        assert!(still, "a refresh does not block again");
    }

    #[test]
    fn an_upgraded_program_is_not_refused_once_pacman_has_logged_it() {
        // T07, T10: issue #137. Privileged, as the tests in `hooks` are.
        let _guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        if cannot_run() {
            return;
        }
        let (_tree, roots) = system_tree("upgrade");
        let shell = fs::read("/bin/sh").unwrap();
        install_manager(&roots.root, "1-1", &shell);
        let mut protection = guard(&roots);
        let mut window = protection.hooks.pacman_switch();

        let manager = roots.root.join("usr/bin/manager");
        let mut running = Writer::run(&manager, &roots);
        let old = running.writes("before");

        window(true);
        install_manager(&roots.root, "2-1", &[&shell[..], b"new"].concat());
        writeln!(running.orders, "exec {}", manager.display()).unwrap();
        // The shell must not read the next order before it has run itself again.
        std::thread::sleep(std::time::Duration::from_secs(3));
        let early = running.writes("early");

        fs::write(
            roots.var.join(PACMAN_LOG),
            "[2027-01-01T08:32:21+0000] [ALPM] upgraded systemd (1-1 -> 2-1)\n",
        )
        .unwrap();
        protection.refresh(Refresh::Installed);
        let listed = running.writes("listed");
        // Open the gate before anything can fail.
        protection.hooks.set_mode(mode::OFF).unwrap();
        running.stop();
        assert!(old, "the old program is trusted");
        assert!(!early, "not listed yet");
        assert!(listed, "the upgraded program counts as what it is");
    }
}
