//! Loads the kernel-side object, fills in its globals and attaches it.
//!
//! The skeleton program counts `file_open` calls on one inode. [`load_counter`] is the whole
//! path the real programs will follow: read the kernel's BTF, resolve the struct offsets,
//! write them into the object's read-only globals, load, attach, read a map. It uses only
//! safe `aya` calls (AGENTS.md rule 4).
//!
//! Threat T08: a BPF-LSM link lives as long as the process that holds it, so the program
//! detaches when `phylaxd` exits. That is deliberate (fail open); #70 reports it.

use std::fmt;
use std::path::Path;

use aya::maps::PerCpuArray;
use aya::programs::Lsm;
use aya::{Btf as AyaBtf, Ebpf, EbpfLoader};

use super::btf::{Btf, BtfError};
use super::offsets::{FIELDS, KernelField, ResolveError, resolve};

/// Why the programs could not be loaded or attached. Messages name paths, fields and
/// kernel error codes only, never file contents.
#[derive(Debug)]
pub enum LoadError {
    /// A file could not be read.
    Read(std::io::Error),
    /// The kernel's BTF could not be parsed.
    Btf(BtfError),
    /// A kernel struct offset was not found; blocking is unavailable on this kernel.
    Offset(ResolveError),
    /// `aya` or the kernel refused to load, attach or read the program.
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

/// A loaded and attached program. Dropping it detaches the program.
pub struct Counter {
    ebpf: Ebpf,
}

impl Counter {
    /// Opens of the watched inode seen so far, summed over all CPUs.
    ///
    /// # Errors
    /// [`LoadError::Aya`] if the map cannot be read.
    pub fn opens(&self) -> Result<u64, LoadError> {
        let aya = |e: &dyn fmt::Display| LoadError::Aya(e.to_string());
        let map = self
            .ebpf
            .map("OPENS")
            .ok_or_else(|| LoadError::Aya("object has no OPENS map".into()))?;
        let array: PerCpuArray<_, u64> = PerCpuArray::try_from(map).map_err(|e| aya(&e))?;
        let values = array.get(&0, 0).map_err(|e| aya(&e))?;
        Ok(values.iter().sum())
    }
}

/// Loads `object`, resolving offsets from the BTF at `kernel_btf`, and attaches the
/// `file_open` program counting opens of inode number `watched_ino`.
///
/// # Errors
/// [`LoadError`] naming the first step that failed. If an offset cannot be resolved nothing
/// is loaded.
pub fn load_counter(
    object: &Path,
    kernel_btf: &Path,
    watched_ino: u64,
) -> Result<Counter, LoadError> {
    load_counter_with(object, kernel_btf, watched_ino, FIELDS)
}

fn load_counter_with(
    object: &Path,
    kernel_btf: &Path,
    watched_ino: u64,
    fields: &[KernelField],
) -> Result<Counter, LoadError> {
    let aya = |e: &dyn fmt::Display| LoadError::Aya(e.to_string());
    let btf =
        Btf::parse(std::fs::read(kernel_btf).map_err(LoadError::Read)?).map_err(LoadError::Btf)?;
    let offsets = resolve(&btf, fields).map_err(LoadError::Offset)?;
    drop(btf);

    let mut loader = EbpfLoader::new();
    for (global, offset) in &offsets {
        loader.override_global(global, offset, true);
    }
    loader.override_global("WATCHED_INO", &watched_ino, true);
    let mut ebpf = loader.load_file(object).map_err(|e| aya(&e))?;

    let kernel = AyaBtf::from_sys_fs().map_err(|e| aya(&e))?;
    let program: &mut Lsm = ebpf
        .program_mut("file_open")
        .ok_or_else(|| LoadError::Aya("object has no file_open program".into()))?
        .try_into()
        .map_err(|e| aya(&e))?;
    program.load("file_open", &kernel).map_err(|e| aya(&e))?;
    // The link id is dropped on purpose: aya keeps the link until the program is dropped.
    program.attach().map_err(|e| aya(&e))?;
    Ok(Counter { ebpf })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    const KERNEL_BTF: &str = "/sys/kernel/btf/vmlinux";

    fn require() -> bool {
        std::env::var_os("PHYLAX_REQUIRE_BPF").is_some_and(|v| v == "1")
    }

    /// Why the smoke test cannot run here, or `None` if it can.
    fn skip_reason(object: &Path) -> Option<String> {
        if !object.exists() {
            return Some(format!(
                "{} not built (run crates/phylax-bpf/build.sh)",
                object.display()
            ));
        }
        if !Path::new(KERNEL_BTF).exists() {
            return Some("kernel has no BTF".into());
        }
        let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if !lsm.split(',').any(|l| l.trim() == "bpf") {
            return Some("bpf is not an active LSM".into());
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let euid_is_root = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1))
            == Some("0");
        if !euid_is_root {
            return Some("not running as root".into());
        }
        None
    }

    fn object_path() -> PathBuf {
        std::env::var_os("PHYLAX_BPF_OBJECT").map_or_else(
            || {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../crates/phylax-bpf/target/bpfel-unknown-none/release/phylax-bpf")
            },
            PathBuf::from,
        )
    }

    /// Loads the object on the real kernel, opens a watched and an unwatched file, and checks
    /// that only the watched one was counted. This proves the offsets read from BTF are right:
    /// a wrong `f_inode` or `i_ino` offset counts nothing, or everything.
    #[test]
    fn counts_opens_of_the_watched_inode_only() {
        let object = object_path();
        if let Some(why) = skip_reason(&object) {
            assert!(
                !require(),
                "PHYLAX_REQUIRE_BPF=1 but the smoke test cannot run: {why}"
            );
            eprintln!("skipped: {why}");
            return;
        }
        let dir = std::env::temp_dir().join(format!("phylax-bpf-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let watched = dir.join("watched");
        let other = dir.join("other");
        std::fs::write(&watched, "x").unwrap();
        std::fs::write(&other, "x").unwrap();
        let ino = std::fs::metadata(&watched).unwrap().ino();

        let counter = load_counter(&object, Path::new(KERNEL_BTF), ino).expect("load and attach");
        let before = counter.opens().unwrap();
        for _ in 0..3 {
            std::fs::File::open(&watched).unwrap();
            std::fs::File::open(&other).unwrap();
        }
        let after = counter.opens().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            after - before,
            3,
            "three opens of the watched file, none of the other"
        );
    }

    /// With a field that does not exist the loader must stop before touching the kernel.
    #[test]
    fn an_unresolvable_offset_stops_the_load() {
        let object = object_path();
        let btf = Path::new(KERNEL_BTF);
        if !btf.exists() {
            assert!(!require(), "PHYLAX_REQUIRE_BPF=1 but the kernel has no BTF");
            return;
        }
        let missing = [KernelField {
            global: "OFF_NOPE",
            strukt: "file",
            member: "no_such_member",
        }];
        let err = load_counter_with(&object, btf, 1, &missing)
            .err()
            .expect("must fail");
        assert!(matches!(err, LoadError::Offset(_)), "got {err}");
        assert!(err.to_string().contains("OFF_NOPE"));
    }

    /// The real kernel's BTF must resolve every field in the table; this is the check that
    /// would catch a kernel that renames or moves one.
    #[test]
    fn every_field_resolves_on_this_kernel() {
        let Ok(bytes) = std::fs::read(KERNEL_BTF) else {
            assert!(!require(), "PHYLAX_REQUIRE_BPF=1 but the kernel has no BTF");
            return;
        };
        let btf = Btf::parse(bytes).expect("kernel BTF parses");
        let offsets = resolve(&btf, FIELDS).expect("every field resolves");
        assert_eq!(offsets.len(), FIELDS.len());
    }
}
