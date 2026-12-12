//! Whether the root filesystem sits on an encrypted (LUKS) volume, worked out from
//! `<proc>/self/mountinfo` and the device tree in `<sys>`. No `lsblk` or `cryptsetup`.

use std::path::{Path, PathBuf};
use std::{fs, io};

use phylax_core::Status;

use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "disk-encryption";
const TITLE: &str = "Disk encryption";

/// The disk-encryption posture check.
#[derive(Debug, Clone, Copy)]
pub struct DiskEncryption;

impl Check for DiskEncryption {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[Reference::Ism("ISM-0459")]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

/// How deep the stack of block devices (LUKS under LVM under ...) may go. Real systems stop
/// at three or four; the limit only guards against a loop in a damaged tree.
const MAX_DEPTH: usize = 16;

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let mountinfo = fs::read_to_string(ctx.roots.proc.join("self/mountinfo"))?;
    let root =
        root_mount(&mountinfo).ok_or_else(|| invalid("mountinfo has no mount on /".to_string()))?;
    let dir = device_dir(&ctx.roots.sys, &root)?;

    if is_encrypted(&dir, 0)? {
        return Ok(CheckResult::new(
            ID,
            TITLE,
            Status::Green,
            "Your system disk is encrypted.",
            format!(
                "The root filesystem ({}) sits on a LUKS (dm-crypt) volume.",
                root.source
            ),
        ));
    }
    Ok(CheckResult::new(
        ID,
        TITLE,
        Status::Amber,
        "Your system disk is not encrypted.",
        format!(
            "The root filesystem ({}) is not on a LUKS volume, so anyone who has the computer \
             can read its files.",
            root.source
        ),
    )
    .with_fix(
        "Disk encryption cannot be switched on for an installed system without reformatting. \
         Back up your files and choose encryption (LUKS) when you next install, or move to a \
         new encrypted disk. Phylax changes nothing itself.",
    ))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// What `mountinfo` says about the filesystem mounted on `/`.
struct RootMount {
    /// `major:minor`; `0:n` for filesystems such as btrfs that have no single device.
    dev: String,
    /// The mount source, for example `/dev/mapper/cryptroot`.
    source: String,
}

/// The last mount on `/` (a later mount hides an earlier one).
fn root_mount(mountinfo: &str) -> Option<RootMount> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let sep = fields.iter().position(|f| *f == "-")?;
            if fields.get(4) != Some(&"/") {
                return None;
            }
            Some(RootMount {
                dev: (*fields.get(2)?).to_string(),
                source: unescape(fields.get(sep + 2)?),
            })
        })
        .next_back()
}

/// Decodes the `\040`-style octal escapes the kernel uses for spaces and the like.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|_| bytes[i] == b'\\')
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(byte) = octal {
            out.push(byte);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The directory in `<sys>` that describes the device holding the root filesystem.
fn device_dir(sys: &Path, root: &RootMount) -> Result<PathBuf, io::Error> {
    if !root.dev.starts_with("0:") {
        let dir = sys.join("dev/block").join(&root.dev);
        return if dir.is_dir() {
            Ok(dir)
        } else {
            Err(invalid(format!(
                "device {} (root filesystem on {}) is not in the sysfs device tree",
                root.dev, root.source
            )))
        };
    }
    // btrfs and similar report an anonymous device number: find the device by its name.
    let class = sys.join("class/block");
    if let Some(name) = root.source.strip_prefix("/dev/mapper/") {
        for entry in fs::read_dir(&class)? {
            let entry = entry?;
            if !entry.file_name().to_string_lossy().starts_with("dm-") {
                continue;
            }
            let dm_name = fs::read_to_string(entry.path().join("dm/name")).unwrap_or_default();
            if dm_name.trim() == name {
                return Ok(entry.path());
            }
        }
    } else if let Some(name) = root.source.strip_prefix("/dev/")
        && !name.contains('/')
    {
        let dir = class.join(name);
        if dir.is_dir() {
            return Ok(dir);
        }
    }
    Err(invalid(format!(
        "the root filesystem ({}) is not on a block device Phylax can find",
        root.source
    )))
}

/// Whether this device, or any device it is built on, is a LUKS volume.
fn is_encrypted(dir: &Path, depth: usize) -> Result<bool, io::Error> {
    if depth > MAX_DEPTH {
        return Err(invalid("the device stack is nested too deeply".to_string()));
    }
    match fs::read_to_string(dir.join("dm/uuid")) {
        Ok(uuid) if uuid.trim_start().starts_with("CRYPT-LUKS") => return Ok(true),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let slaves = match fs::read_dir(dir.join("slaves")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for entry in slaves {
        if is_encrypted(&entry?.path(), depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    fn run(case: &str) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/disk-encryption")
            .join(case);
        DiskEncryption.run(&Context::new(Roots::under(&base), Config::default()))
    }

    #[test]
    fn a_plain_partition_is_amber() {
        let r = run("plain");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "Your system disk is not encrypted.");
        assert!(r.fix.is_some());
    }

    #[test]
    fn luks_under_btrfs_is_green() {
        let r = run("luks-btrfs");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Your system disk is encrypted.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn luks_under_lvm_is_green() {
        assert_eq!(run("luks-lvm-ext4").status, Status::Green);
    }

    #[test]
    fn lvm_without_luks_is_amber() {
        assert_eq!(run("lvm-plain").status, Status::Amber);
    }

    #[test]
    fn the_last_mount_on_root_is_the_one_in_use() {
        assert_eq!(run("remounted").status, Status::Green);
    }

    #[test]
    fn a_root_device_that_cannot_be_found_is_unknown() {
        let r = run("unreadable");
        assert_eq!(r.status, Status::Unknown);
        assert!(r.detail.contains("253:9"), "{}", r.detail);
    }

    #[test]
    fn a_root_that_is_not_a_block_device_is_unknown() {
        assert_eq!(run("overlay").status, Status::Unknown);
    }

    #[test]
    fn missing_mountinfo_is_unknown() {
        assert_eq!(run("missing").status, Status::Unknown);
    }
}
