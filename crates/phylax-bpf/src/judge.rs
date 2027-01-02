//! Which operations are about a watched location, and what to do about them (ADR 0007, 6).
//!
//! The matching is by identity (device and inode) read from the dentry at hook time, never by
//! a path string (T04). An operation is **about** a watched location when:
//!
//! - its target is a watched file or directory ([`existing`]), or, for rename, unlink, rmdir
//!   and mounts, an ancestor of one;
//! - its target sits inside a watched directory, up to [`MAX_DEPTH`] levels down;
//! - it creates a name that does not exist yet and is listed in `MISSING` ([`new_entry`]).
//!
//! The decision ([`decide`]) then uses the trust state. Until issue #67 puts a trust record on
//! every task, no task has one, and a task with no record is untrusted for the blocked tier
//! (ADR 0007, section 8), so every operation about a blocked location is refused unless an
//! allow rule matches. That is the "trusts nothing" stub the hooks are built and tested with.

use aya_ebpf::helpers::{
    bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    bpf_probe_read_kernel_str_bytes,
};
use phylax_bpf_abi::{
    AllowKey, AllowVal, CFG_MODE, CFG_PACMAN, EPERM, Event, MAX_DEPTH, MissingKey, NAME_HASH_INIT,
    NAME_MAX_BYTES, RecentKey, RecentVal, UNLIMITED_USES, WatchKey, WatchVal, flags, kind, mode,
    name_hash_finish, name_hash_step, tier, verdict, culprit_kind, hook, packaged_link_target,
};

use crate::kread::{self, Identity, dentry_inode, identity, ptr_field, u32_at};
use crate::trust;
use crate::maps::{
    ALLOW, CONFIG, COUNT_DROPPED, COUNT_JUDGED, COUNT_SUPPRESSED, COUNTERS, EVENTS, LINK_FOREIGN,
    MISSING, NAME_SCRATCH, RECENT, WATCH, WATCH_DEVS,
};
use crate::offsets::{self as off, get};

/// A watched location an operation is about.
#[derive(Clone, Copy)]
pub struct Hit {
    /// What the map says about it.
    pub val: WatchVal,
    /// Device of the identity that matched.
    pub dev: u32,
    /// Inode of the identity that matched.
    pub ino: u64,
    /// Directories between the watched one that matched and the target.
    pub depth: u8,
}

/// One event a second per (program, location, hook).
const EVENT_INTERVAL_NS: u64 = 1_000_000_000;

/// The current protection mode; [`mode::OFF`] if the map has not been set.
#[inline(always)]
pub fn current_mode() -> u32 {
    match CONFIG.get(CFG_MODE) {
        Some(m) => *m,
        None => mode::OFF,
    }
}

/// What `WATCH` says about `(dev, ino)`, or an all-zero value (`kind` 0, which no entry has)
/// if nothing. It is not an `Option` on purpose: the compiler leaves the payload of a `None`
/// undefined and may still store it, using a register a call has clobbered, which the verifier
/// rejects. A plain value is defined on every path.
#[inline(always)]
fn lookup(dev: u32, ino: u64) -> WatchVal {
    let key = WatchKey::new(dev, ino);
    match WATCH.get_ptr(&key) {
        // SAFETY: the pointer comes from a map lookup that returned it as valid for this
        // program run; WatchVal is plain bytes, read by copy.
        Some(p) => unsafe { *p },
        None => NOT_WATCHED,
    }
}

/// The value of "no entry": `kind` 0.
const NOT_WATCHED: WatchVal = WatchVal { id: 0, tier: 0, kind: 0, flags: 0, pad: 0 };

#[inline(always)]
fn on_watched_filesystem(fs: u32) -> bool {
    WATCH_DEVS.get_ptr(&fs).is_some()
}

/// Climbs from `dentry` through at most [`MAX_DEPTH`] parents looking for a watched directory.
#[inline(always)]
fn climb(dentry: u64) -> Option<Hit> {
    let mut current = dentry;
    for depth in 0..MAX_DEPTH {
        let parent = ptr_field(current, &off::OFF_DENTRY_D_PARENT)?;
        if parent == current {
            return None; // the root of the file system
        }
        // Read for every parent: climbing out of a btrfs subvolume changes the device.
        let Identity { dev, ino, .. } = identity(dentry_inode(parent)?)?;
        let val = lookup(dev, ino);
        if val.kind == kind::DIR {
            return Some(Hit { val, dev, ino, depth: depth as u8 });
        }
        current = parent;
    }
    None
}

/// Is an operation on the existing object `dentry` about a watched location? With
/// `ancestors`, an ancestor directory counts too (rename, unlink, rmdir, mount).
#[inline(never)]
pub fn existing(dentry: u64, ancestors: bool, out: &mut Hit) -> bool {
    let Some(inode) = dentry_inode(dentry) else { return false };
    let Some(Identity { dev, fs, ino }) = identity(inode) else { return false };
    if !on_watched_filesystem(fs) {
        return false;
    }
    let val = lookup(dev, ino);
    if val.kind != 0 && (val.kind != kind::ANCESTOR || ancestors) {
        *out = Hit { val, dev, ino, depth: 0 };
        return true;
    }
    match climb(dentry) {
        Some(hit) => {
            *out = hit;
            true
        }
        None => false,
    }
}

/// The hash of `dentry`'s name, computed as `phylax_bpf_abi::name_hash` does.
#[inline(always)]
fn name_hash_of(dentry: u64) -> Option<u64> {
    let qstr = dentry.checked_add(get(&off::OFF_DENTRY_D_NAME))?;
    let name = ptr_field(qstr, &off::OFF_QSTR_NAME)?;
    let full_len = u32_at(qstr.checked_add(get(&off::OFF_QSTR_LEN))?)?;
    let mut buf = [0u8; NAME_MAX_BYTES + 1];
    // SAFETY: the kernel helper copies at most buf.len() bytes and stops at the NUL; an
    // invalid pointer is an `Err`.
    let bytes = unsafe { bpf_probe_read_kernel_str_bytes(name as *const u8, &mut buf) }.ok()?;
    let used = bytes.len();
    let mut hash = NAME_HASH_INIT;
    let mut i = 0;
    while i < NAME_MAX_BYTES {
        if i >= used {
            break;
        }
        hash = name_hash_step(hash, buf[i]);
        i += 1;
    }
    Some(name_hash_finish(hash, full_len))
}

/// Is creating `dentry` (a new name) inside directory `dir` about a watched location?
#[inline(never)]
pub fn new_entry(dir: u64, dentry: u64, out: &mut Hit) -> bool {
    let Some(Identity { dev, fs, ino }) = identity(dir) else { return false };
    if !on_watched_filesystem(fs) {
        return false;
    }
    let val = lookup(dev, ino);
    if val.kind != 0 {
        if val.kind == kind::DIR {
            *out = Hit { val, dev, ino, depth: 0 };
            return true;
        }
        if val.kind == kind::ANCESTOR
            && let Some(hash) = name_hash_of(dentry)
        {
            let key = MissingKey::new(dev, ino, hash);
            let found = match MISSING.get_ptr(&key) {
                // SAFETY: the pointer comes from a map lookup and is valid for this program run.
                Some(p) => unsafe { *p },
                None => NOT_WATCHED,
            };
            if found.kind != 0 {
                *out = Hit { val: found, dev, ino, depth: 0 };
                return true;
            }
        }
    }
    match climb(dentry) {
        Some(hit) => {
            *out = hit;
            true
        }
        None => false,
    }
}

/// Is the open file's own inode watched (no climb)? The cheap test `file_permission` uses on
/// every write.
#[inline(always)]
pub fn inode_only(inode: u64, out: &mut Hit) -> bool {
    let Some(Identity { dev, fs, ino }) = identity(inode) else { return false };
    if !on_watched_filesystem(fs) {
        return false;
    }
    let val = lookup(dev, ino);
    if val.kind != 0 && val.kind != kind::ANCESTOR {
        *out = Hit { val, dev, ino, depth: 0 };
        return true;
    }
    false
}

/// Does the rule at `rule` (found under `key`) allow this write? A rule must be for `uid` and
/// not expired. A single-use rule is deleted as it is used: deleting from a hash map is atomic
/// and fails for the loser of a race, so two threads cannot both use "allow once". (The BPF
/// target has no atomic integers, so a counter cannot be decremented safely; rules are
/// therefore either single-use or unlimited.)
#[inline(always)]
fn rule_allows(key: &AllowKey, rule: *mut AllowVal, uid: u32, now: u64) -> bool {
    // SAFETY: `rule` comes from a map lookup and is valid for this program run.
    let (rule_uid, expires, uses) = unsafe { ((*rule).uid, (*rule).expires_ns, (*rule).uses_left) };
    if rule_uid != uid || (expires != 0 && now > expires) {
        return false;
    }
    if uses == UNLIMITED_USES {
        return true;
    }
    ALLOW.remove(key).is_ok()
}

/// Looks at the target of the symlink being made, for [`decide`]. One that cannot be read is
/// not a packaged one.
#[inline(never)]
pub fn note_link(target: u64) {
    let (Some(slot), Some(foreign)) = (NAME_SCRATCH.get_ptr_mut(0), LINK_FOREIGN.get_ptr_mut(0))
    else {
        return;
    };
    // SAFETY: this CPU's slot, a live map value for this program run.
    let buf = unsafe { &mut *slot };
    // SAFETY: the helper copies at most `buf.len()` bytes and stops at the NUL; a bad address
    // is an `Err`.
    let read = unsafe { bpf_probe_read_kernel_str_bytes(target as *const u8, buf) }.is_ok();
    let packaged = read && packaged_link_target(buf);
    // SAFETY: this CPU's slot, as above.
    unsafe { *foreign = u32::from(!packaged) };
}

#[inline(always)]
fn link_is_foreign() -> bool {
    // A missing value counts as foreign: fail closed.
    !matches!(LINK_FOREIGN.get(0), Some(foreign) if *foreign == 0)
}

/// Decides one operation that is about the watched location `hit`; returns 0 to allow or
/// `-EPERM` to refuse. `dentry` names the object for the event.
#[inline(never)]
pub fn decide(hook: u8, hit: &Hit, dentry: u64) -> i32 {
    // The alert tier is handled in user space (inotify); the kernel never refuses it.
    if hit.val.tier != tier::BLOCKED {
        return 0;
    }
    let mode = current_mode();
    if mode == mode::OFF {
        return 0;
    }
    count(COUNT_JUDGED);

    let task = trust::current_task();
    let mut culprit = phylax_bpf_abi::FileId::default();
    let window = matches!(CONFIG.get(CFG_PACMAN), Some(open) if *open != 0);
    let critical = hit.val.flags & flags::CRITICAL != 0;
    let standing = trust::standing(task, window, critical, &mut culprit);
    let allowed = standing & 0xff;
    let mut ckind = (standing >> 8) as u8;
    if allowed == trust::ALLOW_TRUSTED {
        // A broker writes for whoever asked, so its chain says nothing: a link is judged by
        // where it points (T01).
        if hook != hook::INODE_SYMLINK || !trust::is_broker(task) || !link_is_foreign() {
            return 0;
        }
        culprit = kread::current_exe(task);
        ckind = culprit_kind::EXECUTABLE;
    }
    let uid = bpf_get_current_uid_gid() as u32;
    // SAFETY: a plain helper call with no arguments.
    let now = unsafe { bpf_ktime_get_ns() };
    if allowed == trust::ALLOW_PACMAN {
        emit(hook, verdict::ALLOWED_PACMAN, hit, dentry, &culprit, ckind, uid, now, true);
        return 0;
    }

    let key = AllowKey::new(culprit, hit.val.id);
    if let Some(rule) = ALLOW.get_ptr_mut(&key)
        && rule_allows(&key, rule, uid, now)
    {
        emit(hook, verdict::ALLOWED_BY_RULE, hit, dentry, &culprit, ckind, uid, now, false);
        return 0;
    }
    if mode == mode::ENFORCE {
        emit(hook, verdict::REFUSED, hit, dentry, &culprit, ckind, uid, now, true);
        -EPERM
    } else {
        emit(hook, verdict::AUDIT_WOULD_REFUSE, hit, dentry, &culprit, ckind, uid, now, true);
        0
    }
}

#[inline(always)]
fn count(slot: u32) {
    if let Some(c) = COUNTERS.get_ptr_mut(slot) {
        // SAFETY: the pointer comes from the map lookup for this CPU's slot; a program is not
        // preempted on its CPU, so nothing else writes it.
        unsafe { *c += 1 };
    }
}

/// Sends an event to the ring buffer. Refusals and audit records are limited to one a second
/// per (program, location, hook); an allowed-by-rule record is always sent.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit(
    hook: u8,
    outcome: u8,
    hit: &Hit,
    dentry: u64,
    culprit: &phylax_bpf_abi::FileId,
    ckind: u8,
    uid: u32,
    now: u64,
    limited: bool,
) {
    if limited {
        let key = RecentKey {
            dev: culprit.dev,
            watch_id: hit.val.id,
            ino: culprit.ino,
            hook: u32::from(hook),
            pad: 0,
        };
        if let Some(seen) = RECENT.get_ptr_mut(&key) {
            // SAFETY: pointer from the map lookup, valid for this program run. There are no
            // atomics on this target: two threads at once may count as one.
            unsafe { (*seen).attempts += 1 };
            // SAFETY: as above.
            if now.wrapping_sub(unsafe { (*seen).last_ns }) < EVENT_INTERVAL_NS {
                count(COUNT_SUPPRESSED);
                return;
            }
            // SAFETY: as above.
            unsafe { (*seen).last_ns = now };
        } else {
            let _ = RECENT.insert(&key, &RecentVal { last_ns: now, attempts: 1 }, 0);
        }
    }
    let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
        count(COUNT_DROPPED);
        return;
    };
    let pid_tgid = bpf_get_current_pid_tgid();
    let mut event = Event {
        ts_ns: now,
        pid: pid_tgid as u32,
        tgid: (pid_tgid >> 32) as u32,
        uid,
        hook,
        verdict: outcome,
        tier: hit.val.tier,
        flags: hit.val.flags,
        watch_id: hit.val.id,
        target_dev: hit.dev,
        target_ino: hit.ino,
        culprit: *culprit,
        name_len: 0,
        culprit_kind: ckind,
        depth: hit.depth,
        pad1: [0; 5],
        name: [0; 64],
    };
    if let Some(name_ptr) = dentry
        .checked_add(get(&off::OFF_DENTRY_D_NAME))
        .and_then(|qstr| ptr_field(qstr, &off::OFF_QSTR_NAME))
    {
        // SAFETY: the kernel helper copies at most the slice length and stops at the NUL; an
        // invalid pointer is an `Err`.
        if let Ok(bytes) = unsafe {
            bpf_probe_read_kernel_str_bytes(name_ptr as *const u8, &mut event.name[..NAME_MAX_BYTES])
        } {
            event.name_len = bytes.len() as u8;
        }
    }
    entry.write(event);
    entry.submit(0);
}
