//! The file-operation hooks: loading the object, attaching it and talking to its maps.
//!
//! [`load`] resolves the kernel struct offsets from BTF, loads the object, attaches every hook
//! in `phylax_bpf_abi::hook::ALL` (skipping, and recording, the optional ones the kernel does
//! not have), and returns a [`Hooks`] that owns the maps. It uses only safe `aya` calls
//! (AGENTS.md rule 4); map entries are exchanged as the fixed byte arrays that
//! `phylax-bpf-abi` defines.
//!
//! Threat T08: the programs detach when the [`Hooks`] value is dropped or the process exits.
//! That is deliberate (fail open). The mode starts at `OFF`, so a freshly loaded object allows
//! everything until the owner of the value calls [`Hooks::set_mode`].

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::Lsm;
use aya::{Btf as AyaBtf, Ebpf, EbpfLoader};
use phylax_bpf_abi::{
    AllowKey, AllowVal, CFG_MODE, CFG_PACMAN, EXEC_NAME_BYTES, Event, ExecKey, ExecVal, MissingKey,
    RecentKey, RecentVal, SeedKey, TaskRecord, TaskState, WatchKey, WatchVal, hook, name_hash,
};

use std::sync::{Arc, Mutex, PoisonError};

use tracing::warn;

use super::args;
use super::btf::{Btf, BtfError};
use super::offsets::{BTRFS_FIELDS, FIELDS, ResolveError, resolve};
use super::refresh::{Identity, judge_again};

/// Why the programs could not be loaded or attached. Messages name paths, fields and kernel
/// error codes only, never file contents.
#[derive(Debug)]
pub enum LoadError {
    /// A file could not be read.
    Read(std::io::Error),
    /// The kernel's BTF could not be parsed.
    Btf(BtfError),
    /// A kernel struct offset was not found; blocking is unavailable on this kernel.
    Offset(ResolveError),
    /// `aya` or the kernel refused to load, attach or use something. For a program the text
    /// includes the verifier's log.
    Aya(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "cannot read file: {e}"),
            Self::Btf(e) => e.fmt(f),
            Self::Offset(e) => e.fmt(f),
            Self::Aya(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for LoadError {}

fn aya_err(e: &dyn fmt::Display) -> LoadError {
    LoadError::Aya(e.to_string())
}

/// A loaded object, its hooks (attached by [`Hooks::attach`]) and the maps to steer it.
pub struct Hooks {
    /// Keeps the programs (and so their attachments) alive.
    ebpf: Ebpf,
    /// Programs loaded and waiting to be attached, with whether each is required.
    pending: Vec<(&'static str, String, bool)>,
    /// Hooks that were attached.
    pub attached: Vec<&'static str>,
    /// Optional hooks the kernel does not have, with the reason.
    pub skipped: Vec<(&'static str, String)>,
    /// Whether btrfs subvolumes can be told apart: false only if the kernel showed no btrfs
    /// type information when the programs were loaded.
    pub btrfs: bool,
    /// Shared with the pacman window, which is opened from another thread.
    config: Arc<Mutex<Array<MapData, u32>>>,
    watch: HashMap<MapData, [u8; WatchKey::SIZE], [u8; WatchVal::SIZE]>,
    watch_devs: HashMap<MapData, u32, u8>,
    missing: HashMap<MapData, [u8; MissingKey::SIZE], [u8; WatchVal::SIZE]>,
    allow: HashMap<MapData, [u8; AllowKey::SIZE], [u8; AllowVal::SIZE]>,
    tasks: HashMap<MapData, u64, [u8; TaskRecord::SIZE]>,
    trusted_exec: HashMap<MapData, [u8; ExecKey::SIZE], [u8; ExecVal::SIZE]>,
    seed: HashMap<MapData, [u8; SeedKey::SIZE], [u8; TaskState::SIZE]>,
    /// What the programs report; `None` once handed to the recorder.
    records: Option<Records>,
    counters: PerCpuArray<MapData, u64>,
}

/// The btrfs offsets, from the kernel's own BTF if btrfs is built in, or else from the BTF of
/// the loaded module at `module`. `None` if there is neither.
fn btrfs_offsets(
    kernel: &Btf,
    module: &Path,
) -> Result<Option<Vec<(&'static str, u32)>>, LoadError> {
    let offsets = match kernel.member_offset("btrfs_root", "anon_dev") {
        Err(BtfError::NoStruct(_)) => {
            let data = match std::fs::read(module) {
                Ok(data) => data,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(LoadError::Read(e)),
            };
            let both = kernel.with_module(data).map_err(LoadError::Btf)?;
            resolve(&both, BTRFS_FIELDS)
        }
        _ => resolve(kernel, BTRFS_FIELDS),
    };
    offsets.map(Some).map_err(LoadError::Offset)
}

fn set_config(
    config: &Mutex<Array<MapData, u32>>,
    index: u32,
    value: u32,
) -> Result<(), LoadError> {
    config
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .set(index, &value, 0)
        .map_err(|e| aya_err(&e))
}

/// Loads `object`, resolving offsets from the BTF at `kernel_btf`. Nothing is attached yet:
/// fill the maps first, then call [`Hooks::attach`], so that no decision is made on a half
/// filled trusted set (ADR 0007 section 7).
///
/// # Errors
/// [`LoadError`] naming the first step that failed. If an offset cannot be resolved nothing is
/// loaded; if a required hook cannot be loaded, the error carries the verifier log.
pub fn load(object: &Path, kernel_btf: &Path) -> Result<Hooks, LoadError> {
    let btf =
        Btf::parse(std::fs::read(kernel_btf).map_err(LoadError::Read)?).map_err(LoadError::Btf)?;
    let mut offsets = resolve(&btf, FIELDS).map_err(LoadError::Offset)?;
    let btrfs = btrfs_offsets(&btf, &kernel_btf.with_file_name("btrfs"))?;
    let has_btrfs = btrfs.is_some();
    offsets.extend(btrfs.into_iter().flatten());
    // Which program fits each hook's arguments on this kernel, decided while the BTF is here.
    let programs: Vec<(&'static str, bool, Result<String, String>)> = hook::ALL
        .iter()
        .map(|&(_, name, required)| (name, required, args::program(&btf, name)))
        .collect();
    drop(btf);

    // Parsed once and shared: the table is some 15 MiB of small allocations, and a second copy
    // made the daemon keep about 20 MiB it no longer used (issue #68).
    let kernel = AyaBtf::from_sys_fs().map_err(|e| aya_err(&e))?;
    let mut loader = EbpfLoader::new();
    loader.btf(&kernel);
    for (global, offset) in &offsets {
        loader.override_global(global, offset, true);
    }
    let mut ebpf = loader.load_file(object).map_err(|e| aya_err(&e))?;

    let mut pending = Vec::new();
    let mut skipped = Vec::new();
    for (name, required, fits) in programs {
        let outcome = (|| -> Result<String, String> {
            let symbol = fits?;
            let program: &mut Lsm = ebpf
                .program_mut(&symbol)
                .ok_or_else(|| "the object has no such program".to_owned())?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            // Debug, not Display: the verifier log is only in the Debug form.
            program.load(name, &kernel).map_err(|e| format!("{e:?}"))?;
            Ok(symbol)
        })();
        match outcome {
            Ok(symbol) => pending.push((name, symbol, required)),
            Err(why) if required => return Err(LoadError::Aya(format!("hook {name}: {why}"))),
            Err(why) => skipped.push((name, why.lines().next().unwrap_or("").to_owned())),
        }
    }

    let mut take = |name: &str| {
        ebpf.take_map(name)
            .ok_or_else(|| LoadError::Aya(format!("object has no map {name}")))
    };
    let config = Array::try_from(take("CONFIG")?).map_err(|e| aya_err(&e))?;
    let watch = HashMap::try_from(take("WATCH")?).map_err(|e| aya_err(&e))?;
    let watch_devs = HashMap::try_from(take("WATCH_DEVS")?).map_err(|e| aya_err(&e))?;
    let missing = HashMap::try_from(take("MISSING")?).map_err(|e| aya_err(&e))?;
    let allow = HashMap::try_from(take("ALLOW")?).map_err(|e| aya_err(&e))?;
    let tasks = HashMap::try_from(take("TASKS")?).map_err(|e| aya_err(&e))?;
    let trusted_exec = HashMap::try_from(take("TRUSTED_EXEC")?).map_err(|e| aya_err(&e))?;
    let seed = HashMap::try_from(take("SEED")?).map_err(|e| aya_err(&e))?;
    let records = Records {
        ring: RingBuf::try_from(take("EVENTS")?).map_err(|e| aya_err(&e))?,
        names: HashMap::try_from(take("EXEC_NAMES")?).map_err(|e| aya_err(&e))?,
        recent: HashMap::try_from(take("RECENT")?).map_err(|e| aya_err(&e))?,
    };
    let counters = PerCpuArray::try_from(take("COUNTERS")?).map_err(|e| aya_err(&e))?;
    Ok(Hooks {
        ebpf,
        pending,
        attached: Vec::new(),
        skipped,
        btrfs: has_btrfs,
        config: Arc::new(Mutex::new(config)),
        watch,
        watch_devs,
        missing,
        allow,
        tasks,
        trusted_exec,
        seed,
        records: Some(records),
        counters,
    })
}

impl Hooks {
    /// Attaches every loaded program. From here on the kernel calls them, in the mode that was
    /// set.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if a required hook cannot be attached; drop the value to detach the
    /// others.
    pub fn attach(&mut self) -> Result<(), LoadError> {
        for (name, symbol, required) in std::mem::take(&mut self.pending) {
            let outcome = (|| -> Result<(), String> {
                let program: &mut Lsm = self
                    .ebpf
                    .program_mut(&symbol)
                    .ok_or_else(|| "the object has no such program".to_owned())?
                    .try_into()
                    .map_err(|e| format!("{e}"))?;
                program.attach().map_err(|e| format!("{e:?}"))?;
                Ok(())
            })();
            match outcome {
                Ok(()) => self.attached.push(name),
                Err(why) if required => {
                    return Err(LoadError::Aya(format!("hook {name}: {why}")));
                }
                Err(why) => self
                    .skipped
                    .push((name, why.lines().next().unwrap_or("").to_owned())),
            }
        }
        Ok(())
    }

    /// Sets the protection mode (`phylax_bpf_abi::mode`).
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn set_mode(&mut self, mode: u32) -> Result<(), LoadError> {
        set_config(&self.config, CFG_MODE, mode)
    }

    /// [`Hooks::set_mode`], for another thread to hold.
    pub fn mode_switch(&self) -> impl FnMut(u32) -> Result<(), String> + Send + 'static {
        let config = self.config.clone();
        move |mode| set_config(&config, CFG_MODE, mode).map_err(|e| e.to_string())
    }

    /// Turns judging on for the file system with this `s_dev`. Without it nothing watched on
    /// that file system is looked at.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn watch_filesystem(&mut self, fs: u32) -> Result<(), LoadError> {
        self.watch_devs
            .insert(&fs, &1u8, 0)
            .map_err(|e| aya_err(&e))
    }

    /// Watches the file or directory with this identity (`dev` as [`super::devs::Device::id`]).
    ///
    /// # Errors
    /// [`LoadError::Aya`] if a map cannot be written.
    pub fn watch(&mut self, dev: u32, ino: u64, val: WatchVal) -> Result<(), LoadError> {
        self.watch
            .insert(&WatchKey::new(dev, ino).to_bytes(), &val.to_bytes(), 0)
            .map_err(|e| aya_err(&e))
    }

    /// Watches a name that does not exist yet inside the directory `(dev, ino)`.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn watch_missing(
        &mut self,
        dev: u32,
        ino: u64,
        name: &[u8],
        val: WatchVal,
    ) -> Result<(), LoadError> {
        let key = MissingKey::new(dev, ino, name_hash(name));
        self.missing
            .insert(&key.to_bytes(), &val.to_bytes(), 0)
            .map_err(|e| aya_err(&e))
    }

    /// Stops watching an identity that is no longer there. The file system stays in the quick
    /// filter, which only costs a lookup.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if it was not watched.
    pub fn unwatch(&mut self, dev: u32, ino: u64) -> Result<(), LoadError> {
        self.watch
            .remove(&WatchKey::new(dev, ino).to_bytes())
            .map_err(|e| aya_err(&e))
    }

    /// Stops watching a name that did not exist.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if it was not watched.
    pub fn unwatch_missing(&mut self, dev: u32, ino: u64, name: &[u8]) -> Result<(), LoadError> {
        let key = MissingKey::new(dev, ino, name_hash(name));
        self.missing
            .remove(&key.to_bytes())
            .map_err(|e| aya_err(&e))
    }

    /// Adds an approval.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn allow(&mut self, key: AllowKey, val: AllowVal) -> Result<(), LoadError> {
        self.allow
            .insert(&key.to_bytes(), &val.to_bytes(), 0)
            .map_err(|e| aya_err(&e))
    }

    /// Removes an approval; none there is no problem.
    pub fn disallow(&mut self, key: AllowKey) {
        let _ = self.allow.remove(&key.to_bytes());
    }

    /// Whether an approval is still in the map (single-use rules are deleted when used).
    #[must_use]
    pub fn has_allow(&self, key: AllowKey) -> bool {
        self.allow.get(&key.to_bytes(), 0).is_ok()
    }

    /// Lists an executable as trusted: a file of a verified package (ADR 0007 section 2).
    /// `flags` are `phylax_bpf_abi::exec_flag` bits. `generation` is the inode generation if the
    /// caller knows it, else zero; the kernel re-checks owner, mode and link count either way.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn trust_exec(
        &mut self,
        dev: u32,
        ino: u64,
        flags: u32,
        generation: u32,
    ) -> Result<(), LoadError> {
        let val = ExecVal { flags, generation };
        self.trusted_exec
            .insert(&ExecKey::new(dev, ino).to_bytes(), &val.to_bytes(), 0)
            .map_err(|e| aya_err(&e))
    }

    /// Removes an executable from the trusted set.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn untrust_exec(&mut self, dev: u32, ino: u64) -> Result<(), LoadError> {
        self.trusted_exec
            .remove(&ExecKey::new(dev, ino).to_bytes())
            .map_err(|e| aya_err(&e))
    }

    /// Gives the trust of a process that already existed. It takes effect the first time one
    /// of its threads needs a decision, if that thread has no record yet. `start_ticks` comes
    /// from [`super::seed::start_ticks_of`].
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn seed_task(
        &mut self,
        tgid: u32,
        start_ticks: u64,
        state: TaskState,
    ) -> Result<(), LoadError> {
        self.seed
            .insert(
                &SeedKey::new(tgid, start_ticks).to_bytes(),
                &state.to_bytes(),
                0,
            )
            .map_err(|e| aya_err(&e))
    }

    /// Opens or closes the package-transaction window.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be written.
    pub fn set_pacman_window(&mut self, open: bool) -> Result<(), LoadError> {
        set_config(&self.config, CFG_PACMAN, u32::from(open))
    }

    /// The same, for another thread to hold.
    pub fn pacman_switch(&self) -> impl FnMut(bool) + Send + 'static {
        let config = self.config.clone();
        move |open| {
            if let Err(e) = set_config(&config, CFG_PACMAN, u32::from(open)) {
                warn!("cannot tell the kernel programs about the pacman window: {e}");
            }
        }
    }

    /// The trust records the kernel holds, keyed by `task_struct` address. For tests and
    /// diagnostics: the key says nothing user space can look up.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be read.
    pub fn task_records(&self) -> Result<Vec<(u64, TaskRecord)>, LoadError> {
        self.tasks
            .iter()
            .map(|entry| {
                entry
                    .map(|(task, bytes)| (task, TaskRecord::from_bytes(bytes)))
                    .map_err(|e| aya_err(&e))
            })
            .collect()
    }

    /// Forgets the trust record of every process that [`judge_again`] picks, so the kernel
    /// works it out afresh, from the programs it and its parents run now, the next time it
    /// matters. Call after adding `verified` to the trusted set. Returns how many records
    /// were dropped.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the records cannot be read.
    pub fn rejudge(&mut self, verified: &HashSet<Identity>) -> Result<usize, LoadError> {
        let mut dropped = BTreeSet::new();
        // A child copied from its parent's record while we work is caught by the next pass.
        for _ in 0..3 {
            let picked: Vec<u64> = self
                .task_records()?
                .into_iter()
                .filter(|(_, record)| judge_again(&record.cur, verified))
                .map(|(task, _)| task)
                .collect();
            if picked.is_empty() {
                break;
            }
            for task in picked {
                // An error means the task has exited, and its record with it.
                if self.tasks.remove(&task).is_ok() {
                    dropped.insert(task);
                }
            }
        }
        Ok(dropped.len())
    }

    /// Hands over what the programs report, so it can be read while the maps are steered.
    pub fn take_records(&mut self) -> Option<Records> {
        self.records.take()
    }

    /// Every event waiting in the ring buffer, oldest first; none once
    /// [`Hooks::take_records`] has been called.
    pub fn drain_events(&mut self) -> Vec<Event> {
        self.records.as_mut().map_or_else(Vec::new, Records::drain)
    }

    /// A counter slot (`COUNT_*` in the kernel crate: 0 dropped events, 1 rate-limited events,
    /// 2 operations judged), summed over CPUs.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be read.
    pub fn counter(&self, slot: u32) -> Result<u64, LoadError> {
        let per_cpu = self.counters.get(&slot, 0).map_err(|e| aya_err(&e))?;
        Ok(per_cpu.iter().sum())
    }
}

/// What the programs report: the events, and the maps that say more about them.
pub struct Records {
    ring: RingBuf<MapData>,
    names: HashMap<MapData, [u8; ExecKey::SIZE], [u8; EXEC_NAME_BYTES]>,
    recent: HashMap<MapData, [u8; size_of::<RecentKey>()], [u8; RecentVal::SIZE]>,
}

impl AsFd for Records {
    /// The ring buffer's descriptor: readable when an event is waiting.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.ring.as_fd()
    }
}

impl Records {
    /// Every event waiting in the ring buffer, oldest first.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(item) = self.ring.next() {
            if let Some(event) = Event::from_bytes(&item) {
                out.push(event);
            }
        }
        out
    }

    /// The path the program with this identity was started by, if the kernel noted it.
    pub fn exec_name(&self, dev: u32, ino: u64) -> Option<String> {
        let bytes = self.names.get(&ExecKey::new(dev, ino).to_bytes(), 0).ok()?;
        let used = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        (used > 0).then(|| String::from_utf8_lossy(&bytes[..used]).into_owned())
    }

    /// How often the decision was reached for a (program, location, hook), sent or not.
    pub fn attempts(&self, key: &RecentKey) -> Option<u64> {
        let bytes = self.recent.get(&key.to_bytes(), 0).ok()?;
        Some(RecentVal::from_bytes(bytes).attempts)
    }
}

/// Counter slot: events lost because the ring buffer was full.
pub const COUNT_DROPPED: u32 = 0;
/// Counter slot: events skipped by the one-a-second limit.
pub const COUNT_SUPPRESSED: u32 = 1;
/// Counter slot: operations that reached the decision.
pub const COUNT_JUDGED: u32 = 2;

#[cfg(test)]
pub(super) mod tests {
    //! Privileged tests: they load the real object into the kernel, so they need root, the `bpf`
    //! LSM and a built object (`crates/phylax-bpf/build.sh`). Without those they skip, unless
    //! `PHYLAX_REQUIRE_BPF=1` turns a skip into a failure. They deliberately read the host's
    //! `/sys` and use a temporary directory as the watched tree (AGENTS.md rule 7 exception).
    use super::super::devs::{Device, Mounts};
    use super::*;
    use phylax_bpf_abi::{
        FileId, UNLIMITED_USES, culprit_kind, exec_flag, flags, kind, mode, task_flag, tier, trust,
        verdict,
    };
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    /// One object in the kernel at a time: the tests share the maps' name space.
    pub(in super::super) static SERIAL: Mutex<()> = Mutex::new(());

    pub(in super::super) const BTF: &str = "/sys/kernel/btf/vmlinux";

    pub(in super::super) fn object_path() -> PathBuf {
        std::env::var_os("PHYLAX_BPF_OBJECT").map_or_else(
            || {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../crates/phylax-bpf/target/bpfel-unknown-none/release/phylax-bpf")
            },
            PathBuf::from,
        )
    }

    pub(in super::super) fn skip_reason() -> Option<String> {
        if !Path::new(BTF).exists() {
            return Some("no kernel BTF".into());
        }
        let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if !lsm.split(',').any(|m| m == "bpf") {
            return Some("the bpf LSM is not active".into());
        }
        if fs::metadata("/proc/self").map(|m| m.uid()).ok() != Some(0) {
            return Some("not root".into());
        }
        if !object_path().exists() {
            return Some(format!("object {} not built", object_path().display()));
        }
        None
    }

    /// Runs `body` with a loaded object and a fixture tree, or skips.
    fn with_fixture(body: impl FnOnce(&mut Fixture)) {
        let _guard = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(why) = skip_reason() {
            assert!(
                std::env::var_os("PHYLAX_REQUIRE_BPF").is_none(),
                "PHYLAX_REQUIRE_BPF is set but: {why}"
            );
            eprintln!("skipping: {why}");
            return;
        }
        let mut fixture = Fixture::new();
        body(&mut fixture);
    }

    /// Watched ids.
    const W_DIR: u32 = 1;
    const W_FILE: u32 = 2;
    const W_ANC: u32 = 3;
    const W_MISSING: u32 = 4;

    struct Fixture {
        hooks: Hooks,
        root: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Open the gate before removing the tree, whatever the test did.
            let _ = self.hooks.set_mode(mode::OFF);
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// The device the daemon works out for a path: what the kernel programs see.
    fn device(path: &Path) -> Device {
        let m = fs::metadata(path).expect("fixture path exists");
        let canonical = fs::canonicalize(path).expect("fixture path resolves");
        Mounts::read(Path::new("/proc"))
            .expect("the mount table is readable")
            .device(&canonical, m.dev())
            .expect("the path is on a mount")
    }

    fn ident(path: &Path) -> (u32, u64) {
        (device(path).id, fs::metadata(path).unwrap().ino())
    }

    fn val(id: u32, kind: u8) -> WatchVal {
        WatchVal {
            id,
            tier: tier::BLOCKED,
            kind,
            flags: 0,
            pad: 0,
        }
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::var_os("PHYLAX_TEST_DIR")
                .map_or_else(std::env::temp_dir, PathBuf::from)
                .join(format!("phylax-hooks-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            for d in ["w/sub", "f", "a", "u"] {
                fs::create_dir_all(root.join(d)).unwrap();
            }
            for f in [
                "w/existing",
                "f/watched",
                "f/outside",
                "f/outside2",
                "u/free",
            ] {
                fs::write(root.join(f), b"inert").unwrap();
            }
            let mut hooks = load(&object_path(), Path::new(BTF)).unwrap_or_else(|e| {
                panic!("load failed:\n{e}");
            });
            hooks
                .attach()
                .unwrap_or_else(|e| panic!("attach failed:\n{e}"));
            hooks.watch_filesystem(device(&root).fs).unwrap();
            let (d, i) = ident(&root.join("w"));
            hooks.watch(d, i, val(W_DIR, kind::DIR)).unwrap();
            let (d, i) = ident(&root.join("f/watched"));
            hooks.watch(d, i, val(W_FILE, kind::FILE)).unwrap();
            let (d, i) = ident(&root.join("a"));
            hooks.watch(d, i, val(W_ANC, kind::ANCESTOR)).unwrap();
            hooks
                .watch_missing(d, i, b"child", val(W_MISSING, kind::FILE))
                .unwrap();
            hooks.set_mode(mode::ENFORCE).unwrap();
            hooks.drain_events();
            Self { hooks, root }
        }

        fn watch_path(&mut self, path: &Path, val: WatchVal) {
            let (d, i) = ident(path);
            self.hooks.watch(d, i, val).unwrap();
        }

        fn p(&self, rel: &str) -> PathBuf {
            self.root.join(rel)
        }

        /// Asserts `r` failed with EPERM, without looking for an event: the kernel sends one
        /// event a second per (program, location, hook), so a repeat attempt may have none.
        fn eperm<T: std::fmt::Debug>(r: std::io::Result<T>) {
            let err = r.expect_err("the operation must be refused");
            assert_eq!(err.raw_os_error(), Some(phylax_bpf_abi::EPERM), "{err}");
        }

        /// Waits out the event rate limit, so the next refusal of the same kind reports again.
        fn next_window() {
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }

        /// Asserts `r` was refused with EPERM and returns the matching event.
        fn refused<T: std::fmt::Debug>(&mut self, r: std::io::Result<T>, hook: u8) -> Event {
            let err = r.expect_err("the operation must be refused");
            assert_eq!(err.raw_os_error(), Some(phylax_bpf_abi::EPERM), "{err}");
            let events = self.hooks.drain_events();
            let e = events
                .into_iter()
                .find(|e| e.hook == hook && e.verdict == verdict::REFUSED)
                .unwrap_or_else(|| panic!("no REFUSED event for hook {hook}"));
            assert_eq!(e.tgid, std::process::id());
            e
        }

        fn judged(&self) -> u64 {
            self.hooks.counter(COUNT_JUDGED).unwrap()
        }

        /// The key that approves the program in `event` at watch `id`.
        fn key(event: &Event, id: u32) -> AllowKey {
            AllowKey::new(event.culprit, id)
        }
    }

    #[test]
    fn creating_inside_a_watched_directory_is_refused() {
        with_fixture(|f| {
            let r = fs::write(f.p("w/new"), b"x");
            let e = f.refused(r, hook::INODE_CREATE);
            assert_eq!(e.watch_id, W_DIR);
            assert_eq!(e.name_bytes(), b"new");
            assert!(!f.p("w/new").exists());
            let r = fs::create_dir(f.p("w/dir"));
            f.refused(r, hook::INODE_MKDIR);
            let r = symlink("target", f.p("w/link"));
            f.refused(r, hook::INODE_SYMLINK);
            let r = fs::hard_link(f.p("f/outside"), f.p("w/hl"));
            f.refused(r, hook::INODE_LINK);
        });
    }

    #[test]
    fn changing_an_existing_watched_entry_is_refused() {
        with_fixture(|f| {
            let r = fs::remove_file(f.p("w/existing"));
            f.refused(r, hook::INODE_UNLINK);
            let r = fs::remove_dir(f.p("w/sub"));
            f.refused(r, hook::INODE_RMDIR);
            let r = fs::set_permissions(f.p("w/existing"), fs::Permissions::from_mode(0o777));
            f.refused(r, hook::INODE_SETATTR);
            let r = fs::OpenOptions::new().append(true).open(f.p("w/existing"));
            f.refused(r, hook::FILE_OPEN);
            let r = fs::OpenOptions::new().append(true).open(f.p("f/watched"));
            let e = f.refused(r, hook::FILE_OPEN);
            assert_eq!(e.watch_id, W_FILE);
            assert!(f.p("w/existing").exists());
            assert_eq!(fs::read(f.p("w/existing")).unwrap(), b"inert");
        });
    }

    #[test]
    fn renames_into_out_of_and_over_the_watched_set_are_refused() {
        with_fixture(|f| {
            let r = fs::rename(f.p("f/outside"), f.p("w/in"));
            f.refused(r, hook::INODE_RENAME);
            Fixture::next_window();
            let r = fs::rename(f.p("w/existing"), f.p("u/out"));
            f.refused(r, hook::INODE_RENAME);
            Fixture::next_window();
            let r = fs::rename(f.p("f/outside"), f.p("f/watched"));
            f.refused(r, hook::INODE_RENAME);
            // Moving the ancestor of a watched directory moves the watch out from under us.
            Fixture::next_window();
            let r = fs::rename(f.p("a"), f.p("u/a"));
            f.refused(r, hook::INODE_RENAME);
        });
    }

    #[test]
    fn what_is_no_longer_watched_can_be_written() {
        with_fixture(|f| {
            let (dev, ino) = ident(&f.p("w"));
            f.hooks.unwatch(dev, ino).unwrap();
            fs::write(f.p("w/after"), b"x").unwrap();
        });
    }

    #[test]
    fn a_record_says_how_far_below_the_watched_folder_it_happened() {
        with_fixture(|f| {
            let deep = fs::write(f.p("w/sub/new"), b"x");
            assert_eq!(f.refused(deep, hook::INODE_CREATE).depth, 1);
            // One event a second for one program and folder.
            Fixture::next_window();
            let direct = fs::write(f.p("w/new"), b"x");
            assert_eq!(f.refused(direct, hook::INODE_CREATE).depth, 0);
        });
    }

    #[test]
    fn fifty_tries_by_an_untrusted_script_are_one_event_that_names_it() {
        // Issue #69's acceptance case, through the real ring buffer and maps (T17, T19).
        with_fixture(|f| {
            let Some(sh) = bin("sh") else { return };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            let target = f.p("w/unit");
            let try_it = script(
                f,
                "u/try.sh",
                &format!(
                    "#!{}\ni=0\nwhile [ $i -lt 50 ]; do echo x > {}; i=$((i+1)); done\n",
                    sh.display(),
                    target.display()
                ),
            );
            let _ = succeeded(&mut Command::new(&try_it));
            assert!(!target.exists());
            let mut records = f.hooks.take_records().expect("records are taken once");
            let events = records.drain();
            let first = events.first().expect("a refusal").to_owned();
            let name = records
                .exec_name(first.culprit.dev, first.culprit.ino)
                .expect("the kernel noted the script");
            assert_eq!(Path::new(&name), try_it);
            let key = crate::refusals::counter_key(&first);
            assert_eq!(records.attempts(&key), Some(50));

            fs::create_dir_all(f.p("etc")).unwrap();
            fs::create_dir_all(f.p("state")).unwrap();
            fs::write(f.p("etc/passwd"), "").unwrap();
            let roots = phylax_core::roots::Roots::under(&f.root);
            let mut recorder = crate::refusals::Recorder::open(&roots, &f.p("state")).unwrap();
            let mut places = crate::refusals::Locations::default();
            places.replace([(ident(&f.p("w")), "/w".to_owned())].into());
            for record in &events {
                let seen = crate::refusals::Seen {
                    record,
                    exec_name: Some(&name),
                    attempts: records.attempts(&key),
                };
                recorder.record(seen, &places, 1000);
            }
            let store = phylax_store::Store::open(f.p("state/state.db")).unwrap();
            let stored = store
                .list_events(
                    phylax_store::Viewer::All,
                    &phylax_store::EventQuery::default(),
                )
                .unwrap();
            assert_eq!(stored.len(), 1, "{stored:?}");
            let e = &stored[0].record;
            assert_eq!(e.program.as_deref(), Some(name.as_str()));
            assert!(e.summary.contains("(50 times)"), "{}", e.summary);
            assert!(e.summary.contains("not from any package"), "{}", e.summary);
        });
    }

    #[test]
    fn a_name_that_does_not_exist_yet_is_watched_by_its_hash() {
        with_fixture(|f| {
            let r = fs::write(f.p("a/child"), b"x");
            let e = f.refused(r, hook::INODE_CREATE);
            assert_eq!(e.watch_id, W_MISSING);
            // A sibling in the same ancestor is not watched.
            fs::write(f.p("a/other"), b"x").unwrap();
            assert_eq!(f.hooks.drain_events().len(), 0);
        });
    }

    #[test]
    fn a_writable_descriptor_opened_before_the_watch_is_stopped_at_write_time() {
        with_fixture(|f| {
            f.hooks.set_mode(mode::OFF).unwrap();
            let file = fs::OpenOptions::new()
                .write(true)
                .open(f.p("f/watched"))
                .unwrap();
            f.hooks.set_mode(mode::ENFORCE).unwrap();
            let r = file.set_len(0);
            f.refused(r, hook::FILE_TRUNCATE);
            assert_eq!(fs::read(f.p("f/watched")).unwrap(), b"inert");
        });
    }

    #[test]
    fn operations_outside_the_watched_set_are_untouched() {
        with_fixture(|f| {
            let before = f.judged();
            fs::write(f.p("u/new"), b"x").unwrap();
            fs::write(f.p("u/free"), b"y").unwrap();
            fs::rename(f.p("u/new"), f.p("u/moved")).unwrap();
            fs::remove_file(f.p("u/moved")).unwrap();
            fs::create_dir(f.p("u/d")).unwrap();
            // Reading a watched file is fine, and so is a write to another file in `f/`.
            assert_eq!(fs::read(f.p("f/watched")).unwrap(), b"inert");
            fs::write(f.p("f/outside"), b"z").unwrap();
            assert_eq!(f.hooks.drain_events().len(), 0);
            assert_eq!(f.judged(), before);
        });
    }

    #[test]
    fn a_single_use_approval_lets_exactly_one_write_through() {
        with_fixture(|f| {
            // One operation: `fs::write` would be a create and then an open, two approvals.
            let r = fs::create_dir(f.p("w/one"));
            let e = f.refused(r, hook::INODE_MKDIR);
            let key = Fixture::key(&e, W_DIR);
            let rule = AllowVal {
                uid: 0,
                uses_left: phylax_bpf_abi::SINGLE_USE,
                expires_ns: 0,
            };
            f.hooks.allow(key, rule).unwrap();
            assert!(f.hooks.has_allow(key));
            fs::create_dir(f.p("w/one")).unwrap();
            assert!(!f.hooks.has_allow(key), "single-use rule must be consumed");
            let allowed: Vec<_> = f.hooks.drain_events();
            assert!(
                allowed
                    .iter()
                    .any(|e| e.verdict == verdict::ALLOWED_BY_RULE)
            );
            Fixture::eperm(fs::create_dir(f.p("w/two")));
        });
    }

    #[test]
    fn an_approval_is_bound_to_its_watch_user_and_lifetime() {
        with_fixture(|f| {
            let r = fs::write(f.p("w/n"), b"x");
            let e = f.refused(r, hook::INODE_CREATE);
            let forever = AllowVal {
                uid: 0,
                uses_left: UNLIMITED_USES,
                expires_ns: 0,
            };

            // Wrong watch id.
            f.hooks.allow(Fixture::key(&e, W_FILE), forever).unwrap();
            Fixture::eperm(fs::write(f.p("w/n"), b"x"));

            // Wrong user.
            let other = AllowVal {
                uid: 4_242,
                ..forever
            };
            f.hooks.allow(Fixture::key(&e, W_DIR), other).unwrap();
            Fixture::eperm(fs::write(f.p("w/n"), b"x"));

            // Already expired (monotonic clock, 1 ns after boot).
            let expired = AllowVal {
                expires_ns: 1,
                ..forever
            };
            f.hooks.allow(Fixture::key(&e, W_DIR), expired).unwrap();
            Fixture::eperm(fs::write(f.p("w/n"), b"x"));

            // Unlimited and current: every write passes and the rule stays.
            f.hooks.allow(Fixture::key(&e, W_DIR), forever).unwrap();
            fs::write(f.p("w/n"), b"x").unwrap();
            fs::write(f.p("w/n2"), b"x").unwrap();
            assert!(f.hooks.has_allow(Fixture::key(&e, W_DIR)));
        });
    }

    #[test]
    fn audit_mode_reports_without_blocking_and_off_mode_is_silent() {
        with_fixture(|f| {
            f.hooks.set_mode(mode::AUDIT).unwrap();
            fs::write(f.p("w/audited"), b"x").unwrap();
            let events = f.hooks.drain_events();
            assert!(
                events
                    .iter()
                    .any(|e| e.verdict == verdict::AUDIT_WOULD_REFUSE)
            );
            f.hooks.set_mode(mode::OFF).unwrap();
            fs::write(f.p("w/quiet"), b"x").unwrap();
            assert_eq!(f.hooks.drain_events().len(), 0);
        });
    }

    #[test]
    fn repeated_attempts_are_rate_limited_per_program_and_place() {
        with_fixture(|f| {
            for _ in 0..200 {
                let _ = fs::write(f.p("w/spam"), b"x");
            }
            let events = f.hooks.drain_events();
            assert_ne!(events.len(), 0);
            assert!(events.len() < 20, "{} events for one program", events.len());
            assert!(f.hooks.counter(COUNT_SUPPRESSED).unwrap() > 0);
        });
    }

    #[test]
    fn events_carry_names_and_identities_never_contents() {
        with_fixture(|f| {
            let r = fs::write(f.p("w/secret-name"), b"TOPSECRET-CONTENT");
            let e = f.refused(r, hook::INODE_CREATE);
            assert_eq!(e.name_bytes(), b"secret-name");
            assert_ne!(e.culprit.ino, 0);
            // The event layout has no field that could hold file contents (T18).
            assert!(e.name_bytes().len() <= phylax_bpf_abi::NAME_MAX_BYTES);
        });
    }

    /// Not a test: keeps the hooks loaded, enforcing, with one unrelated directory watched, until
    /// the file named by `PHYLAX_BENCH_STOP` appears. `scripts/bpf-bench.sh` runs it (ignored by
    /// default, and it polls only because it is a throw-away benchmark helper, not the daemon).
    #[test]
    #[ignore = "benchmark helper, run by scripts/bpf-bench.sh"]
    fn hold_the_hooks_for_the_benchmark() {
        with_fixture(|f| {
            let stop = PathBuf::from(std::env::var_os("PHYLAX_BENCH_STOP").expect("stop file"));
            let ready = f.p("ready");
            fs::write(&ready, b"").unwrap();
            if let Some(path) = std::env::var_os("PHYLAX_BENCH_READY") {
                fs::write(path, b"").unwrap();
            }
            while !stop.exists() {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("judged {} operations", f.judged());
        });
    }

    // ---- Process-chain trust (issue #67, ADR 0007; threats T02 and T03) ----

    /// A system program by name, resolved through symlinks, or `None` (the test then skips).
    fn bin(name: &str) -> Option<PathBuf> {
        ["/usr/bin", "/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find_map(|path| fs::canonicalize(path).ok())
    }

    impl Fixture {
        /// Lists `path` as a trusted executable with the given `exec_flag` bits.
        fn trust(&mut self, path: &Path, flags: u32) {
            let (dev, ino) = ident(path);
            self.hooks.trust_exec(dev, ino, flags, 0).unwrap();
        }

        /// Gives this process (and so the threads and children it starts from now on) the state
        /// of a login session: trusted, descended from a terminal. Must come before anything in
        /// the test spawns a process, because a record, once made, is not reseeded.
        fn trust_self(&mut self) {
            let pid = std::process::id();
            let ticks = super::super::seed::start_ticks_of(Path::new("/proc"), pid).unwrap();
            let state = TaskState {
                trust: trust::TRUSTED,
                flags: task_flag::TERMINAL,
                ..TaskState::default()
            };
            self.hooks.seed_task(pid, ticks, state).unwrap();
        }

        /// The first refusal in the ring buffer.
        fn first_refusal(&mut self) -> Event {
            self.hooks
                .drain_events()
                .into_iter()
                .find(|e| e.verdict == verdict::REFUSED)
                .expect("a refusal in the ring buffer")
        }

        /// Lists the program of this process and of every parent of it, without flags, so a
        /// shell among them needs no terminal.
        fn trust_ancestors(&mut self) {
            let mut pid = std::process::id();
            while pid > 0 {
                let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap();
                self.trust(&exe, 0);
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
                let after_name = &stat[stat.rfind(')').unwrap() + 2..];
                pid = after_name.split(' ').nth(1).unwrap().parse().unwrap();
            }
        }

        fn id_of(path: &Path) -> (u32, u64) {
            ident(path)
        }
    }

    fn succeeded(command: &mut Command) -> bool {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    /// Two btrfs subvolumes in the fixture tree, holding the same names in the same order so
    /// that their inode numbers collide. `None` if the tree is not on btrfs.
    fn twins(f: &Fixture, names: &[&str]) -> Option<(PathBuf, PathBuf)> {
        let made = ["one", "two"].map(|n| {
            Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(f.p(n))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        if made != [true, true] {
            assert!(
                std::env::var_os("PHYLAX_REQUIRE_BTRFS").is_none(),
                "PHYLAX_REQUIRE_BTRFS is set but no subvolume could be made"
            );
            eprintln!("skipping: the test directory is not on btrfs");
            return None;
        }
        for name in names {
            for top in ["one", "two"] {
                fs::write(f.p(top).join(name), b"inert").unwrap();
            }
        }
        let (one, two) = (f.p("one"), f.p("two"));
        for name in names {
            let ino = |d: &Path| fs::metadata(d.join(name)).unwrap().ino();
            assert_eq!(
                ino(&one),
                ino(&two),
                "the numbers must collide for this test"
            );
        }
        Some((one, two))
    }

    #[test]
    fn a_file_with_the_same_number_in_another_subvolume_is_not_watched() {
        // T04: issue #129.
        with_fixture(|f| {
            let Some((one, two)) = twins(f, &["target"]) else {
                return;
            };
            f.watch_path(&one.join("target"), val(W_FILE, kind::FILE));
            fs::write(two.join("target"), b"changed").unwrap();
            assert_eq!(f.hooks.drain_events().len(), 0);
            let r = fs::write(one.join("target"), b"changed");
            f.refused(r, hook::FILE_OPEN);
        });
    }

    #[test]
    fn a_subvolume_inside_a_watched_directory_is_watched() {
        // T04: a new subvolume must not be a way around the watched set.
        with_fixture(|f| {
            let Some((one, _)) = twins(f, &[]) else {
                return;
            };
            fs::create_dir(one.join("dir")).unwrap();
            assert!(succeeded(
                Command::new("btrfs")
                    .args(["subvolume", "create"])
                    .arg(one.join("dir/nested"))
            ));
            f.watch_path(&one.join("dir"), val(W_DIR, kind::DIR));
            let r = fs::write(one.join("dir/nested/new"), b"x");
            f.refused(r, hook::INODE_CREATE);
        });
    }

    #[test]
    fn a_program_with_the_same_number_in_another_subvolume_is_not_trusted() {
        // T02: trust must not carry over to another file.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            // Before `twins`, which starts processes: a record, once made, is not reseeded.
            f.trust_self();
            let Some((one, two)) = twins(f, &[]) else {
                return;
            };
            let (listed, other) = (one.join("cp"), two.join("cp"));
            fs::copy(&cp, &listed).unwrap();
            fs::copy(&cp, &other).unwrap();
            assert_eq!(
                fs::metadata(&listed).unwrap().ino(),
                fs::metadata(&other).unwrap().ino()
            );
            f.trust(&listed, 0);
            assert!(succeeded(
                Command::new(&listed).arg(f.p("u/free")).arg(f.p("w/a"))
            ));
            assert!(!succeeded(
                Command::new(&other).arg(f.p("u/free")).arg(f.p("w/b"))
            ));
            let e = f.first_refusal();
            assert_blames(&e, &other, culprit_kind::EXECUTABLE);
        });
    }

    fn assert_blames(event: &Event, culprit: &Path, kind: u8) {
        let (dev, ino) = Fixture::id_of(culprit);
        assert_eq!(
            (event.culprit.dev, event.culprit.ino, event.culprit_kind),
            (dev, ino, kind),
            "culprit {}",
            culprit.display()
        );
    }

    /// Writes an executable script and returns its path.
    fn script(f: &Fixture, name: &str, body: &str) -> PathBuf {
        let path = f.p(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn a_package_binary_run_by_a_trusted_chain_writes_freely() {
        // T02
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust_self();
            f.trust(&cp, 0);
            assert!(succeeded(
                Command::new(&cp).arg(f.p("u/free")).arg(f.p("w/copied"))
            ));
            assert!(f.p("w/copied").exists());
            assert_eq!(f.hooks.drain_events().len(), 0);
        });
    }

    #[test]
    fn a_process_nobody_saw_start_is_untrusted_if_its_parents_are() {
        // T02, appendix case 21: listing `cp` does not help when what runs it is not listed;
        // the blame goes to the unlisted program nearest the root, here the first process.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust(&cp, 0);
            assert!(!succeeded(
                Command::new(&cp).arg(f.p("u/free")).arg(f.p("w/copied"))
            ));
            assert!(!f.p("w/copied").exists());
            let e = f.first_refusal();
            let first = fs::canonicalize("/proc/1/exe").unwrap();
            assert_blames(&e, &first, culprit_kind::EXECUTABLE);
        });
    }

    #[test]
    fn a_process_nobody_saw_start_is_trusted_if_it_and_its_parents_are() {
        // ADR 0007 section 7: trust is worked out in the kernel from the parents' programs.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust(&cp, 0);
            f.trust_ancestors();
            assert!(succeeded(
                Command::new(&cp).arg(f.p("u/free")).arg(f.p("w/copied"))
            ));
            assert!(f.p("w/copied").exists());
        });
    }

    #[test]
    fn what_one_walk_up_the_parents_found_does_not_colour_the_next() {
        // T07: the walk keeps its findings in a per-CPU slot, so pin to one CPU. A culprit
        // found for one process made every later one on that CPU untrusted, with no reason.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            let mut one = rustix::thread::CpuSet::new();
            one.set(0);
            rustix::thread::sched_setaffinity(None, &one).unwrap();
            f.trust(&cp, 0);
            let copy = |f: &Fixture, to: &str| {
                succeeded(Command::new(&cp).arg(f.p("u/free")).arg(f.p(to)))
            };
            // The parents are not listed yet: this walk finds a culprit.
            assert!(!copy(f, "w/first"));

            f.trust_ancestors();
            for (task, _) in f.hooks.task_records().unwrap() {
                let _ = f.hooks.tasks.remove(&task);
            }
            assert!(copy(f, "w/second"), "judged by what an earlier walk found");
        });
    }

    #[test]
    fn a_process_that_ran_before_its_program_was_listed_is_judged_again() {
        // T02: after an upgrade the new program can run before it is listed.
        with_fixture(|f| {
            let Some(sh) = bin("sh") else { return };
            f.trust_self();
            // What the walk finds above the program once its record is dropped.
            f.trust_ancestors();
            let early = f.p("u/early");
            fs::copy(&sh, &early).unwrap();
            let mut child = Command::new(&early)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut orders = child.stdin.take().unwrap();
            let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
            // Paths are made first, so the closure does not hold the fixture.
            let [before, listed_only, after] = ["w/before", "w/listed", "w/after"].map(|n| f.p(n));
            let mut tries = |path: &Path| {
                writeln!(orders, "echo > {}; echo done", path.display()).unwrap();
                answers.next().unwrap().unwrap();
            };
            tries(&before);
            assert!(!before.exists());

            f.trust(&early, 0);
            let (dev, ino) = ident(&early);
            let meta = fs::metadata(&early).unwrap();
            let listed = (
                dev,
                ino,
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap(),
                meta.len(),
            );
            // Listing it alone changes nothing: a record is kept until it is dropped.
            tries(&listed_only);
            assert!(!listed_only.exists());
            assert_eq!(f.hooks.rejudge(&HashSet::new()).unwrap(), 0);
            assert!(f.hooks.rejudge(&HashSet::from([listed])).unwrap() >= 1);
            tries(&after);
            assert!(after.exists());
            drop(orders);
            child.wait().unwrap();
        });
    }

    /// Marks `f/watched` critical: only the package manager may write it.
    fn critical(f: &mut Fixture) {
        let mut v = val(W_FILE, kind::FILE);
        v.flags = flags::CRITICAL;
        f.watch_path(&f.p("f/watched"), v);
    }

    #[test]
    fn a_trusted_program_may_not_write_a_critical_file() {
        // T05, T07, appendix case 11: issue #134.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust_self();
            f.trust(&cp, 0);
            critical(f);
            let (free, target, program) = (f.p("u/free"), f.p("f/watched"), cp.clone());
            let write = move || succeeded(Command::new(&program).arg(&free).arg(&target));

            assert!(!write());
            assert_eq!(fs::read(f.p("f/watched")).unwrap(), b"inert");
            let e = f.first_refusal();
            assert_blames(&e, &cp, culprit_kind::NONE);
            assert_eq!(e.flags & flags::CRITICAL, flags::CRITICAL);
            // It has exited, so only the kernel can still say what it was called.
            let records = f.hooks.take_records().expect("records are taken once");
            let name = records.exec_name(e.culprit.dev, e.culprit.ino);
            assert_eq!(name.as_deref(), cp.to_str());
            // Other blocked places are as before.
            assert!(succeeded(
                Command::new(&cp).arg(f.p("u/free")).arg(f.p("w/fine"))
            ));

            f.hooks.set_mode(mode::AUDIT).unwrap();
            Fixture::next_window();
            let mut records = records;
            records.drain();
            assert!(write());
            let events = records.drain();
            assert!(
                events
                    .iter()
                    .any(|e| e.verdict == verdict::AUDIT_WOULD_REFUSE)
            );
        });
    }

    #[test]
    fn a_package_transaction_may_write_a_critical_file() {
        // Appendix cases 12 and 14, with a chain that is trusted all the way.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust_self();
            let pacman = f.p("u/pacman");
            fs::copy(&cp, &pacman).unwrap();
            f.trust(&pacman, exec_flag::PACMAN);
            critical(f);
            let (free, target, program) = (f.p("u/free"), f.p("f/watched"), pacman.clone());
            let write = move || succeeded(Command::new(&program).arg(&free).arg(&target));

            assert!(!write(), "no transaction is running");
            f.hooks.set_pacman_window(true).unwrap();
            f.hooks.drain_events();
            assert!(write());
            let events = f.hooks.drain_events();
            assert!(events.iter().any(|e| e.verdict == verdict::ALLOWED_PACMAN));
        });
    }

    #[test]
    fn a_copied_binary_is_untrusted_whatever_it_is_called() {
        // T02: identity is the inode, not the name or the contents.
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust_self();
            f.trust(&cp, 0);
            let copy = f.p("u/renamed");
            fs::copy(&cp, &copy).unwrap();
            assert!(!succeeded(
                Command::new(&copy).arg(f.p("u/free")).arg(f.p("w/c"))
            ));
            let e = f.first_refusal();
            assert_blames(&e, &copy, culprit_kind::EXECUTABLE);
        });
    }

    #[test]
    fn an_interpreter_run_directly_is_untrusted() {
        // T03: `sh -c`, and `sh script` (the script is not what the kernel sees).
        with_fixture(|f| {
            let Some(sh) = bin("sh") else { return };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            let dash_c = format!("echo > {}", f.p("w/c").display());
            assert!(!succeeded(Command::new(&sh).args(["-c", &dash_c])));
            let e = f.first_refusal();
            assert_blames(&e, &sh, culprit_kind::INTERPRETER);

            let file = script(
                f,
                "u/by-hand.sh",
                &format!("echo > {}\n", f.p("w/d").display()),
            );
            Fixture::next_window();
            assert!(!succeeded(Command::new(&sh).arg(&file)));
            let e = f.first_refusal();
            assert_blames(&e, &sh, culprit_kind::INTERPRETER);
            assert!(!f.p("w/c").exists() && !f.p("w/d").exists());
        });
    }

    #[test]
    fn a_shell_reading_a_pipe_is_not_interactive() {
        // T03: `curl | sh`. The interactive row needs a terminal on standard input.
        with_fixture(|f| {
            let Some(sh) = bin("sh") else { return };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            let mut child = Command::new(&sh)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let line = format!("echo > {}\n", f.p("w/piped").display());
            child
                .stdin
                .take()
                .unwrap()
                .write_all(line.as_bytes())
                .unwrap();
            assert!(!child.wait().unwrap().success());
            let e = f.first_refusal();
            assert_blames(&e, &sh, culprit_kind::INTERPRETER);
        });
    }

    #[test]
    fn a_child_of_an_untrusted_parent_stays_untrusted_and_the_parent_is_blamed() {
        // T02, appendix case 3: malware running `cp` is blamed, not `cp`.
        with_fixture(|f| {
            let (Some(sh), Some(cp)) = (bin("sh"), bin("cp")) else {
                return;
            };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            f.trust(&cp, 0);
            let line = format!(
                // `|| exit 1` makes the shell fail when `cp` does, and keeps it from replacing
                // itself with `cp`, so the parent really is the one that ran a command.
                "{} {} {} || exit 1; true",
                cp.display(),
                f.p("u/free").display(),
                f.p("w/z").display()
            );
            assert!(!succeeded(Command::new(&sh).args(["-c", &line])));
            assert!(!f.p("w/z").exists());
            let e = f.first_refusal();
            assert_blames(&e, &sh, culprit_kind::INTERPRETER);
        });
    }

    #[test]
    fn an_untrusted_script_is_blamed_and_a_trusted_one_runs() {
        // T03, appendix cases 8 and 9.
        with_fixture(|f| {
            let root = f.root.clone();
            let (Some(sh), Some(cp)) = (bin("sh"), bin("cp")) else {
                return;
            };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            f.trust(&cp, 0);
            let body = |name: &str| {
                format!(
                    "#!{}\n{} {} {}\n",
                    sh.display(),
                    cp.display(),
                    root.join("u/free").display(),
                    root.join(name).display()
                )
            };
            let bad = script(f, "u/install.sh", &body("w/bad"));
            assert!(!succeeded(&mut Command::new(&bad)));
            assert!(!f.p("w/bad").exists());
            let e = f.first_refusal();
            assert_blames(&e, &bad, culprit_kind::SCRIPT);

            let good = script(f, "u/packaged.sh", &body("w/good"));
            f.trust(&good, 0);
            assert!(succeeded(&mut Command::new(&good)));
            assert!(f.p("w/good").exists());
        });
    }

    #[test]
    fn env_carries_the_script_it_was_started_for() {
        // T03: `#!/usr/bin/env sh`. The script is judged, not `env` and not `sh -c`.
        with_fixture(|f| {
            let root = f.root.clone();
            let (Some(sh), Some(cp), Some(env)) = (bin("sh"), bin("cp"), bin("env")) else {
                return;
            };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            f.trust(&cp, 0);
            f.trust(&env, exec_flag::TRAMPOLINE);
            let body = |name: &str| {
                format!(
                    "#!{} sh\n{} {} {}\n",
                    env.display(),
                    cp.display(),
                    root.join("u/free").display(),
                    root.join(name).display()
                )
            };
            let good = script(f, "u/env-good.sh", &body("w/env-good"));
            f.trust(&good, 0);
            assert!(succeeded(&mut Command::new(&good)));
            assert!(f.p("w/env-good").exists());

            let bad = script(f, "u/env-bad.sh", &body("w/env-bad"));
            assert!(!succeeded(&mut Command::new(&bad)));
            let e = f.first_refusal();
            assert_blames(&e, &bad, culprit_kind::SCRIPT);

            // Typed directly there is no script, so `env sh -c` is an interpreter run directly.
            Fixture::next_window();
            let line = format!("echo > {}", f.p("w/env-c").display());
            assert!(!succeeded(Command::new(&env).arg(&sh).args(["-c", &line])));
            let e = f.first_refusal();
            assert_blames(&e, &sh, culprit_kind::INTERPRETER);
        });
    }

    #[test]
    fn a_deleted_executable_is_untrusted() {
        // T02, appendix case 22 (a `memfd` is the same: no name on disk).
        with_fixture(|f| {
            let Some(cp) = bin("cp") else { return };
            f.trust_self();
            let copy = f.p("u/doomed");
            fs::copy(&cp, &copy).unwrap();
            f.trust(&copy, 0);
            // While it still has a name, the listing works.
            assert!(succeeded(
                Command::new(&copy).arg(f.p("u/free")).arg(f.p("w/alive"))
            ));
            let held = fs::File::open(&copy).unwrap();
            fs::remove_file(&copy).unwrap();
            let via_proc = format!("/proc/{}/fd/{}", std::process::id(), held.as_raw_fd());
            assert!(!succeeded(
                Command::new(via_proc)
                    .arg(f.p("u/free"))
                    .arg(f.p("w/ghost"))
            ));
            assert!(!f.p("w/ghost").exists());
            let e = f.first_refusal();
            assert_eq!(e.culprit_kind, culprit_kind::EXECUTABLE);
        });
    }

    #[test]
    fn records_die_with_their_tasks_so_a_reused_address_inherits_nothing() {
        // T02: records are keyed by task address and removed in task_free. `task_alloc` runs for
        // every task on the machine, so other processes may add a few records meanwhile; what
        // must not happen is one record left behind per child.
        with_fixture(|f| {
            let Some(truth) = bin("true") else { return };
            f.trust_self();
            assert!(succeeded(&mut Command::new(&truth)));
            let baseline = f.hooks.task_records().unwrap().len();
            for _ in 0..40 {
                assert!(succeeded(&mut Command::new(&truth)));
            }
            let allowed = baseline + 10;
            let mut left = f.hooks.task_records().unwrap().len();
            for _ in 0..30 {
                if left <= allowed {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
                left = f.hooks.task_records().unwrap().len();
            }
            assert!(
                left <= allowed,
                "{left} records after 40 children, {baseline} before"
            );
        });
    }

    #[test]
    fn an_untrusted_task_reaching_into_a_trusted_one_taints_it() {
        // T02, appendix case 23: /proc/<pid>/mem is a ptrace-class access.
        with_fixture(|f| {
            let (Some(sh), Some(dd), Some(mkfifo)) = (bin("sh"), bin("dd"), bin("mkfifo")) else {
                return;
            };
            f.trust_self();
            f.trust(&sh, 0);
            let intruder = f.p("u/intruder");
            fs::copy(&dd, &intruder).unwrap();
            let release = |fifo: &Path| {
                let mut w = fs::OpenOptions::new().write(true).open(fifo).unwrap();
                w.write_all(b"go\n").unwrap();
            };
            let target = |f: &Fixture, fifo: &Path, out: &str| {
                let line = format!(
                    "read x < {}; echo hi > {}",
                    fifo.display(),
                    f.p(out).display()
                );
                Command::new(&sh)
                    .args(["-c", &line])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap()
            };

            // Control: nobody touches the target, so it writes.
            let fifo = f.p("u/fifo1");
            assert!(succeeded(Command::new(&mkfifo).arg(&fifo)));
            let mut calm = target(f, &fifo, "w/calm");
            release(&fifo);
            assert!(calm.wait().unwrap().success());
            assert!(f.p("w/calm").exists());

            // An untrusted program opens the target's memory for writing first.
            let fifo = f.p("u/fifo2");
            assert!(succeeded(Command::new(&mkfifo).arg(&fifo)));
            let mut victim = target(f, &fifo, "w/tainted");
            let mem = format!("of=/proc/{}/mem", victim.id());
            let _ = succeeded(Command::new(&intruder).args([
                "if=/dev/null",
                &mem,
                "count=0",
                "conv=notrunc",
            ]));
            release(&fifo);
            assert!(!victim.wait().unwrap().success());
            assert!(!f.p("w/tainted").exists());
            let e = f.first_refusal();
            assert_blames(&e, &intruder, culprit_kind::EXECUTABLE);
        });
    }

    #[test]
    fn descendants_of_an_open_package_transaction_may_write_and_it_is_reported() {
        // Appendix cases 12 and 14.
        with_fixture(|f| {
            let root = f.root.clone();
            let (Some(sh), Some(env)) = (bin("sh"), bin("env")) else {
                return;
            };
            f.trust_self();
            f.trust(&sh, exec_flag::INTERP);
            let pacman = f.p("u/pacman");
            fs::copy(&env, &pacman).unwrap();
            f.trust(&pacman, exec_flag::PACMAN);
            let line = |name: &str| format!("echo > {}", root.join(name).display());

            // Window closed: judged normally, and a hook script is an interpreter run directly.
            assert!(!succeeded(
                Command::new(&pacman)
                    .arg(&sh)
                    .args(["-c", &line("w/closed")])
            ));
            assert!(!f.p("w/closed").exists());
            f.hooks.drain_events();

            let gate = crate::transaction::PacmanGate::default();
            gate.connect(f.hooks.pacman_switch());
            gate.set(true);
            assert!(succeeded(
                Command::new(&pacman).arg(&sh).args(["-c", &line("w/open")])
            ));
            assert!(f.p("w/open").exists());
            let events = f.hooks.drain_events();
            assert!(events.iter().any(|e| e.verdict == verdict::ALLOWED_PACMAN));

            gate.set(false);
            Fixture::next_window();
            assert!(!succeeded(
                Command::new(&pacman)
                    .arg(&sh)
                    .args(["-c", &line("w/closed-again")])
            ));
        });
    }

    #[test]
    fn a_transaction_started_by_an_untrusted_chain_gets_no_allowance() {
        // Appendix case 13: the test process is unseeded, so `pacman` never gains the flag.
        with_fixture(|f| {
            let (Some(sh), Some(env)) = (bin("sh"), bin("env")) else {
                return;
            };
            f.trust(&sh, exec_flag::INTERP);
            let pacman = f.p("u/pacman");
            fs::copy(&env, &pacman).unwrap();
            f.trust(&pacman, exec_flag::PACMAN);
            f.hooks.set_pacman_window(true).unwrap();
            let line = format!("echo > {}", f.p("w/sneaky").display());
            assert!(!succeeded(
                Command::new(&pacman).arg(&sh).args(["-c", &line])
            ));
            assert!(!f.p("w/sneaky").exists());
            let _ = f.first_refusal();
        });
    }

    #[test]
    fn the_untouched_default_task_state_is_unknown() {
        assert_eq!(TaskState::default().trust, trust::UNKNOWN);
        assert_eq!(FileId::default().ino, 0);
    }

    #[test]
    fn a_missing_object_or_btf_is_an_error_not_a_panic() {
        let e = load(
            Path::new("/nonexistent/object"),
            Path::new("/nonexistent/btf"),
        );
        assert!(matches!(e, Err(LoadError::Read(_))));
    }
}
