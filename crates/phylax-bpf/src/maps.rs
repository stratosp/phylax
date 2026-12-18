//! The maps `phylaxd` fills and the programs read (ADR 0007). Key and value layouts are in
//! `phylax-bpf-abi`.

use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
};
use phylax_bpf_abi::{
    AllowKey, AllowVal, CFG_LEN, MissingKey, RecentKey, WatchKey, WatchVal,
};

/// Settings. Index [`phylax_bpf_abi::CFG_MODE`] is the protection mode; zero is "off".
#[map]
pub static CONFIG: Array<u32> = Array::with_max_entries(CFG_LEN, 0);

/// Watched files, directories and ancestors, by device and inode.
#[map]
pub static WATCH: HashMap<WatchKey, WatchVal> = HashMap::with_max_entries(8192, 0);

/// Devices that hold anything in `WATCH`: a cheap first test so operations on other file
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
/// write sends one event a second, not thousands (T17).
#[map]
pub static RECENT: LruHashMap<RecentKey, u64> = LruHashMap::with_max_entries(1024, 0);

/// Events for `phylaxd`: 256 KiB, about 2,000 records.
#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Counters, one slot each, summed over CPUs by the reader.
#[map]
pub static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

/// `COUNTERS` slot: events lost because the ring buffer was full.
pub const COUNT_DROPPED: u32 = 0;
/// `COUNTERS` slot: events skipped by the one-a-second limit.
pub const COUNT_SUPPRESSED: u32 = 1;
/// `COUNTERS` slot: operations judged (watched hits that reached the decision).
pub const COUNT_JUDGED: u32 = 2;
