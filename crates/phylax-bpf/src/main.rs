//! Phylax kernel-side programs.
//!
//! This is the skeleton from issue #65: one LSM program on `file_open` that counts opens of a
//! single watched inode. It exists to prove the whole path (build, load, attach, read a kernel
//! struct field, count) before the real hooks of #66 are written.
//!
//! **No CO-RE.** `rustc` cannot emit BTF field relocations (ADR 0006, addendum), so this program
//! does not know where `file->f_inode` lives. The loader reads the offsets from the running
//! kernel's BTF and writes them into the `OFF_*` read-only globals below before the program is
//! loaded (ADR 0006, option A). The list in `bins/phylaxd/src/bpf/offsets.rs` must name exactly
//! these globals; a test there compares the two.
//!
//! Threat IDs: T08 (the program detaches when its loader exits; fail open is deliberate).

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_probe_read_kernel,
    macros::{lsm, map},
    maps::PerCpuArray,
    programs::LsmContext,
};
use core::ptr::read_volatile;

/// Byte offset of `struct file::f_inode`, set by the loader from the kernel's BTF.
// SAFETY: `no_mangle` only fixes the symbol name so the loader can find the global; no other
// item in this object uses the name.
#[unsafe(no_mangle)]
static OFF_FILE_F_INODE: u32 = 0;

/// Byte offset of `struct inode::i_ino`, set by the loader from the kernel's BTF.
// SAFETY: `no_mangle` only fixes the symbol name so the loader can find the global; no other
// item in this object uses the name.
#[unsafe(no_mangle)]
static OFF_INODE_I_INO: u32 = 0;

/// The inode number whose opens are counted, set by the loader.
// SAFETY: `no_mangle` only fixes the symbol name so the loader can find the global; no other
// item in this object uses the name.
#[unsafe(no_mangle)]
static WATCHED_INO: u64 = 0;

/// One counter per CPU, so the program needs no atomics. The loader sums them.
#[map]
static OPENS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Reads a pointer-sized field at `base + offset` from kernel memory.
///
/// Returns 0 when the read fails, so a bad pointer never stops the hook.
fn read_ptr(base: u64, offset: u32) -> u64 {
    // SAFETY: `bpf_probe_read_kernel` is the helper meant for arbitrary kernel addresses: the
    // kernel checks the address and returns an error instead of faulting, so no address can
    // make this read unsound.
    unsafe { bpf_probe_read_kernel((base + u64::from(offset)) as *const u64) }.unwrap_or(0)
}

/// `file_open`: counts opens of the watched inode. Never blocks.
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    // SAFETY: the loader rewrites these read-only globals before the program is loaded and
    // the kernel freezes them, so a volatile read cannot race with a write. Volatile stops
    // the compiler from folding the load-time zero into the code.
    let (off_inode, off_ino, watched) = unsafe {
        (
            read_volatile(&raw const OFF_FILE_F_INODE),
            read_volatile(&raw const OFF_INODE_I_INO),
            read_volatile(&raw const WATCHED_INO),
        )
    };
    // Argument 0 of `security_file_open` is the `struct file *`.
    let file: u64 = ctx.arg::<u64>(0);
    let inode = read_ptr(file, off_inode);
    if inode != 0
        && read_ptr(inode, off_ino) == watched
        && let Some(count) = OPENS.get_ptr_mut(0)
    {
        // SAFETY: the pointer comes from the map lookup, which returned a valid slot for this
        // CPU; BPF programs are not preempted on a CPU, so nothing else writes it.
        unsafe { *count += 1 };
    }
    // The skeleton never blocks. Blocking arrives with #66 and #67.
    0
}

/// Licence string the kernel checks before it allows GPL-only helpers.
// SAFETY: the kernel looks for the licence string in the section named `license`; the symbol
// is used by nothing else and the section holds only this constant.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // The verifier rejects any program with a path that does not end, so panics are
    // compiled out: there is no code that can reach here.
    loop {}
}
