//! The maps `phylaxd` fills and the programs read (ADR 0007). Key and value layouts are in
//! `phylax-bpf-abi`.

use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
};
use phylax_bpf_abi::{
    AllowKey, AllowVal, CFG_LEN, EXEC_NAME_BYTES, ExecKey, ExecVal, MissingKey, RecentKey,
    RecentVal, SeedKey, TaskRecord, TaskState, WatchKey, WatchVal,
};

/// Settings. Index [`phylax_bpf_abi::CFG_MODE`] is the protection mode; zero is "off".
#[map]
pub static CONFIG: Array<u32> = Array::with_max_entries(CFG_LEN, 0);

/// Watched files, directories and ancestors, by device and inode.
#[map]
pub static WATCH: HashMap<WatchKey, WatchVal> = HashMap::with_max_entries(8192, 0);

/// File systems (`s_dev`, the same for every btrfs subvolume) that hold anything in `WATCH`: a cheap first test so operations on other file
/// systems (tmpfs, proc, other disks) cost one lookup.
#[map]
pub static WATCH_DEVS: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Watched names that do not exist yet, by parent directory and name hash.
#[map]
pub static MISSING: HashMap<MissingKey, WatchVal> = HashMap::with_max_entries(4096, 0);

/// Approvals: which program may write at which watched location.
#[map]
pub static ALLOW: HashMap<AllowKey, AllowVal> = HashMap::with_max_entries(4096, 0);

/// When an event was last sent for a (program, location) pair, so a loop retrying a refused
/// write sends one event a second, not thousands (T17), and how often it tried.
#[map]
pub static RECENT: LruHashMap<RecentKey, RecentVal> = LruHashMap::with_max_entries(1024, 0);

/// Events for `phylaxd`: 256 KiB, about 2,000 records.
#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// The path each program was last started by, by device and inode, so that an
/// event can name it even after it has exited.
#[map]
pub static EXEC_NAMES: LruHashMap<ExecKey, [u8; EXEC_NAME_BYTES]> =
    LruHashMap::with_max_entries(1024, 0);

/// One buffer per CPU to read a path into: it does not fit on the stack.
#[map]
pub static NAME_SCRATCH: PerCpuArray<[u8; EXEC_NAME_BYTES]> = PerCpuArray::with_max_entries(1, 0);

/// `BPF_F_NO_PREALLOC`: allocate entries when they are added, not when the map is created.
const NO_PREALLOC: u32 = 1;

/// The trust of every task the programs have seen, by `task_struct` address (ADR 0007
/// section 1). `task_alloc` adds a child with its parent's state and `task_free` removes it, so
/// a reused address cannot inherit an old record; a task with no record is untrusted for the
/// blocked tier. If the map is full an insert fails and the task stays without a record, which
/// also fails closed.
#[map]
pub static TASKS: HashMap<u64, TaskRecord> = HashMap::with_max_entries(32768, NO_PREALLOC);

/// Executables that count as package files, by device and inode; `phylaxd` fills it.
#[map]
pub static TRUSTED_EXEC: HashMap<ExecKey, ExecVal> =
    HashMap::with_max_entries(65536, NO_PREALLOC);

/// States for processes that existed before the programs attached, by thread group id and
/// start time. A task with no record adopts its entry the first time it needs one.
#[map]
pub static SEED: HashMap<SeedKey, TaskState> = HashMap::with_max_entries(8192, NO_PREALLOC);

/// One record per CPU to build new `TASKS` entries in (see `trust::scratch`).
#[map]
pub static SCRATCH: PerCpuArray<TaskRecord> = PerCpuArray::with_max_entries(1, 0);

/// Counters, one slot each, summed over CPUs by the reader.
#[map]
pub static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

/// `COUNTERS` slot: events lost because the ring buffer was full.
pub const COUNT_DROPPED: u32 = 0;
/// `COUNTERS` slot: events skipped by the one-a-second limit.
pub const COUNT_SUPPRESSED: u32 = 1;
/// `COUNTERS` slot: operations judged (watched hits that reached the decision).
pub const COUNT_JUDGED: u32 = 2;

/// Whether the symlink this CPU is about to judge points outside what packages ship. Set by
/// the `inode_symlink` programs just before the decision reads it.
#[map(name = "LINK_FOREIGN")]
pub static LINK_FOREIGN: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);
