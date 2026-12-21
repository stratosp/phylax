//! The device number the kernel programs see for a path.
//!
//! The programs identify a file by `inode->i_sb->s_dev` and the inode number. `stat(2)` does not
//! always report that device: on btrfs it reports a per-subvolume device instead, and CachyOS
//! installs `/` and `/home` as btrfs subvolumes. `/proc/<pid>/mountinfo` prints `s_dev` for every
//! mount (field 3), so a path's kernel device is the device of the mount it lives under.

use std::io;
use std::path::{Path, PathBuf};

/// The mounts of a mount namespace, in `mountinfo` order (later mounts can cover earlier ones).
#[derive(Debug, Clone, Default)]
pub struct Mounts {
    /// Mount point and the kernel's `s_dev` for it.
    entries: Vec<(PathBuf, u32)>,
}

impl Mounts {
    /// Parses the text of a `mountinfo` file. Lines that do not parse are skipped.
    #[must_use]
    pub fn parse(mountinfo: &str) -> Self {
        let entries = mountinfo
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(' ');
                let (_id, _parent) = (fields.next()?, fields.next()?);
                let (major, minor) = fields.next()?.split_once(':')?;
                let (_root, point) = (fields.next()?, fields.next()?);
                let dev = (major.parse::<u32>().ok()? << 20) | minor.parse::<u32>().ok()?;
                Some((PathBuf::from(unescape(point)), dev))
            })
            .collect();
        Self { entries }
    }

    /// Reads `proc_root/self/mountinfo`.
    ///
    /// # Errors
    /// The I/O error if the file cannot be read.
    pub fn read(proc_root: &Path) -> io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(
            proc_root.join("self/mountinfo"),
        )?))
    }

    /// The kernel device of `path`, which must be absolute with its symlinks resolved: the
    /// device of the deepest mount point that contains it, the last one listed if several
    /// mounts share that point.
    #[must_use]
    pub fn kernel_dev(&self, path: &Path) -> Option<u32> {
        let mut best: Option<(usize, u32)> = None;
        for (point, dev) in &self.entries {
            if path.starts_with(point) {
                let depth = point.components().count();
                if best.is_none_or(|(d, _)| depth >= d) {
                    best = Some((depth, *dev));
                }
            }
        }
        best.map(|(_, dev)| dev)
    }
}

/// Undoes `mountinfo`'s octal escapes (`\040` for a space, `\011`, `\012`, `\134`).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&field[i + 1..i + 4], 8)
        {
            out.push(b);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // A CachyOS-like layout: btrfs subvolumes for / and /home on one file system (0:35), tmpfs
    // on /tmp, and a mount point with a space in its name.
    const MOUNTINFO: &str = "\
23 1 0:35 /@ / rw,noatime shared:1 - btrfs /dev/nvme0n1p2 rw,subvol=/@
24 23 0:22 / /proc rw,nosuid shared:5 - proc proc rw
30 23 0:35 /@home /home rw,noatime shared:20 - btrfs /dev/nvme0n1p2 rw,subvol=/@home
31 23 0:40 / /tmp rw,nosuid shared:21 - tmpfs tmpfs rw
32 30 8:17 / /home/me/My\\040Disk rw shared:22 - ext4 /dev/sdb1 rw
garbage line
";

    #[test]
    fn a_path_takes_the_device_of_its_deepest_mount() {
        let mounts = Mounts::parse(MOUNTINFO);
        assert_eq!(mounts.kernel_dev(Path::new("/usr/bin/cp")), Some(35));
        assert_eq!(mounts.kernel_dev(Path::new("/home/me/.config")), Some(35));
        assert_eq!(mounts.kernel_dev(Path::new("/tmp/x")), Some(40));
        assert_eq!(mounts.kernel_dev(Path::new("/proc/self")), Some(22));
    }

    #[test]
    fn components_not_string_prefixes_decide() {
        let mounts = Mounts::parse(MOUNTINFO);
        // `/tmpfoo` is not under `/tmp`.
        assert_eq!(mounts.kernel_dev(Path::new("/tmpfoo")), Some(35));
    }

    #[test]
    fn escaped_mount_points_and_large_device_numbers_are_decoded() {
        let mounts = Mounts::parse(MOUNTINFO);
        assert_eq!(
            mounts.kernel_dev(Path::new("/home/me/My Disk/file")),
            Some(8 * (1 << 20) + 17)
        );
    }

    #[test]
    fn the_last_mount_on_a_point_covers_the_earlier_ones() {
        let mounts =
            Mounts::parse("1 0 0:35 / / rw - btrfs x rw\n2 1 0:50 / / rw - overlay y rw\n");
        assert_eq!(mounts.kernel_dev(Path::new("/etc")), Some(50));
    }

    #[test]
    fn nothing_parsed_means_no_answer() {
        assert_eq!(Mounts::parse("").kernel_dev(Path::new("/")), None);
    }
}
