//! The device number the kernel programs see for a path.
//!
//! The programs identify a file by a device and an inode number. The device is the super
//! block's `s_dev`, which `/proc/<pid>/mountinfo` prints for every mount (field 3), except on
//! btrfs: there all subvolumes of a file system share `s_dev` but number their inodes
//! themselves, so the programs use the subvolume's device, which is what `stat(2)` reports
//! (issue #129). CachyOS installs `/`, `/home` and `/var/log` as btrfs subvolumes.

use std::io;
use std::path::{Path, PathBuf};

use phylax_bpf_abi::kernel_dev;

/// The mounts of a mount namespace, in `mountinfo` order (later mounts can cover earlier ones).
#[derive(Debug, Clone, Default)]
pub struct Mounts {
    /// Mount point, the kernel's `s_dev` for it, and whether it is btrfs.
    entries: Vec<(PathBuf, u32, bool)>,
}

/// The devices of one file, as the kernel programs see them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Device {
    /// The device in the file's identity.
    pub id: u32,
    /// The super block's `s_dev`: the file system, whichever subvolume the file is in.
    pub fs: u32,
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
                // The file system type is the first field after the "-" separator.
                let btrfs = fields.skip_while(|f| *f != "-").nth(1) == Some("btrfs");
                Some((PathBuf::from(unescape(point)), dev, btrfs))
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

    /// The devices of `path`, which must be absolute with its symlinks resolved. `st_dev` is
    /// what `stat` reports for it. The mount is the deepest mount point that contains the
    /// path, the last one listed if several share that point.
    #[must_use]
    pub fn device(&self, path: &Path, st_dev: u64) -> Option<Device> {
        let (fs, btrfs) = self.mount_of(path)?;
        let id = if btrfs { kernel_dev(st_dev) } else { fs };
        Some(Device { id, fs })
    }

    /// Whether anything is mounted from a btrfs file system.
    #[must_use]
    pub fn has_btrfs(&self) -> bool {
        self.entries.iter().any(|(_, _, btrfs)| *btrfs)
    }

    fn mount_of(&self, path: &Path) -> Option<(u32, bool)> {
        let mut best: Option<(usize, (u32, bool))> = None;
        for (point, dev, btrfs) in &self.entries {
            if path.starts_with(point) {
                let depth = point.components().count();
                if best.is_none_or(|(d, _)| depth >= d) {
                    best = Some((depth, (*dev, *btrfs)));
                }
            }
        }
        best.map(|(_, mount)| mount)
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

    fn fs_dev(mounts: &Mounts, path: &str) -> Option<u32> {
        mounts.device(Path::new(path), 0).map(|d| d.fs)
    }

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
        assert_eq!(fs_dev(&mounts, "/usr/bin/cp"), Some(35));
        assert_eq!(fs_dev(&mounts, "/home/me/.config"), Some(35));
        assert_eq!(fs_dev(&mounts, "/tmp/x"), Some(40));
        assert_eq!(fs_dev(&mounts, "/proc/self"), Some(22));
    }

    #[test]
    fn components_not_string_prefixes_decide() {
        let mounts = Mounts::parse(MOUNTINFO);
        // `/tmpfoo` is not under `/tmp`.
        assert_eq!(fs_dev(&mounts, "/tmpfoo"), Some(35));
    }

    #[test]
    fn escaped_mount_points_and_large_device_numbers_are_decoded() {
        let mounts = Mounts::parse(MOUNTINFO);
        assert_eq!(
            fs_dev(&mounts, "/home/me/My Disk/file"),
            Some(8 * (1 << 20) + 17)
        );
    }

    #[test]
    fn the_last_mount_on_a_point_covers_the_earlier_ones() {
        let mounts =
            Mounts::parse("1 0 0:35 / / rw - btrfs x rw\n2 1 0:50 / / rw - overlay y rw\n");
        assert_eq!(fs_dev(&mounts, "/etc"), Some(50));
    }

    #[test]
    fn nothing_parsed_means_no_answer() {
        assert_eq!(fs_dev(&Mounts::parse(""), "/"), None);
    }

    #[test]
    fn on_btrfs_each_subvolume_has_its_own_identity() {
        // T04: issue #129. `stat` reports the subvolume's own device, 0:44 and 0:62 here.
        let mounts = Mounts::parse(MOUNTINFO);
        let home = mounts.device(Path::new("/home/me/x"), 44).unwrap();
        let root = mounts.device(Path::new("/var/log/wtmp"), 62).unwrap();
        assert_eq!((home.id, home.fs), (44, 35));
        assert_eq!((root.id, root.fs), (62, 35));
    }

    #[test]
    fn elsewhere_the_super_blocks_device_is_the_identity() {
        let mounts = Mounts::parse(MOUNTINFO);
        let tmp = mounts.device(Path::new("/tmp/x"), 999).unwrap();
        assert_eq!((tmp.id, tmp.fs), (40, 40));
    }
}
