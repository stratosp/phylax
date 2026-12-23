//! The filesystem work of Revert, done on a held directory so that no swapped symlink can
//! send it elsewhere (threat T14).
//!
//! [`Target::open`] resolves the parent directory one name at a time, refusing symlinks and
//! anything outside the base. Every later step is relative to that handle, and
//! [`Target::apply`] resolves the path again first: if it no longer leads to the same
//! directory, or the file is no longer what was looked at, nothing is done.

use std::ffi::OsString;
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, CWD, FileType, Gid, Mode, OFlags, Uid};
use rustix::fs::{fchmod, fchown, fstat, openat, readlinkat, renameat, statat, unlinkat};
use rustix::io::Errno;

/// The largest file replaced or removed: a copy is kept first.
pub const MAX_BYTES: usize = phylax_store::MAX_KEPT_BYTES;

/// What is at the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// The content of a file, or the target of a link.
    pub bytes: Vec<u8>,
    /// Whether it is a symbolic link.
    pub link: bool,
    /// Permission bits.
    pub mode: u32,
    /// Owning user.
    pub uid: u32,
    /// Owning group.
    pub gid: u32,
}

/// What to do to the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Put a file there, replacing what is there without following it.
    Restore {
        /// Its content.
        content: Vec<u8>,
        /// Its permission bits; set-id and sticky bits are dropped.
        mode: u32,
        /// Its owner.
        uid: u32,
        /// Its group.
        gid: u32,
    },
    /// Remove what is there.
    Remove,
}

/// A file named by a base directory and a path below it.
#[derive(Debug)]
pub struct Target {
    base: PathBuf,
    parent_path: PathBuf,
    parent: OwnedFd,
    name: OsString,
}

fn failed(what: &str, e: Errno) -> io::Error {
    let e = io::Error::from(e);
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// The directory `below` under `base`, with no symlink on the way and no way out.
fn open_parent(base: &Path, below: &Path) -> io::Result<OwnedFd> {
    let dir = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    // The base itself is a home folder or `/`: only root can swap it.
    let base = openat(CWD, base, dir, Mode::empty()).map_err(|e| failed("cannot open", e))?;
    open_beneath(base, below, dir)
        .map_err(|e| failed("the folder cannot be opened without following a link", e))
}

/// Opens `below` under the directory `base`, following no symlink on the way or at the end
/// and accepting only plain names, so that nothing leads out of `base`.
///
/// This walks one name at a time rather than calling `openat2`: the unit's
/// `RestrictSUIDSGID=yes` makes that call fail with `ENOSYS`.
pub fn open_beneath(base: OwnedFd, below: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let step = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut names = below.components().peekable();
    let mut fd = base;
    while let Some(name) = names.next() {
        let Component::Normal(name) = name else {
            return Err(Errno::INVAL);
        };
        let how = if names.peek().is_some() {
            step
        } else {
            flags | OFlags::NOFOLLOW
        };
        fd = openat(&fd, name, how, Mode::empty())?;
    }
    Ok(fd)
}

impl Target {
    /// Resolves the parent of `relative` below `base`.
    pub fn open(base: &Path, relative: &Path) -> io::Result<Self> {
        let plain = relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        let (Some(name), Some(parent_path), true) =
            (relative.file_name(), relative.parent(), plain)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain path",
            ));
        };
        Ok(Self {
            base: base.to_path_buf(),
            parent: open_parent(base, parent_path)?,
            parent_path: parent_path.to_path_buf(),
            name: name.to_owned(),
        })
    }

    /// Looks at what is there. `None` if nothing is.
    pub fn current(&self) -> io::Result<Option<Current>> {
        let stat = match statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(failed("cannot look at the file", e)),
        };
        let mut found = Current {
            bytes: Vec::new(),
            link: false,
            mode: stat.st_mode & 0o7777,
            uid: stat.st_uid,
            gid: stat.st_gid,
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                found.link = true;
                found.bytes = readlinkat(&self.parent, &self.name, Vec::new())
                    .map_err(|e| failed("cannot read the link", e))?
                    .into_bytes();
            }
            FileType::RegularFile => {
                // NONBLOCK: it may have been swapped for a FIFO since.
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
                let fd = openat(&self.parent, &self.name, flags, Mode::empty())
                    .map_err(|e| failed("cannot open the file", e))?;
                let regular = fstat(&fd)
                    .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile);
                if !regular {
                    return Err(io::Error::other("this is not a file"));
                }
                File::from(fd)
                    .take(MAX_BYTES as u64 + 1)
                    .read_to_end(&mut found.bytes)?;
                if found.bytes.len() > MAX_BYTES {
                    return Err(io::Error::other(
                        "the file is too large to keep a copy of; remove it by hand",
                    ));
                }
            }
            _ => return Err(io::Error::other("this is not a file or a link")),
        }
        Ok(Some(found))
    }

    /// Makes `change`, if the path still leads to the same directory and still holds
    /// `expected`.
    pub fn apply(&self, expected: Option<&Current>, change: &Change) -> io::Result<()> {
        let now = open_parent(&self.base, &self.parent_path)?;
        let id = |fd: &OwnedFd| fstat(fd).map(|s| (s.st_dev, s.st_ino)).ok();
        if id(&now) != id(&self.parent) || self.current()?.as_ref() != expected {
            return Err(io::Error::other(
                "the file changed while it was being reverted; look at it again",
            ));
        }
        match change {
            Change::Remove => match unlinkat(&self.parent, &self.name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(e) => Err(failed("cannot remove the file", e)),
            },
            Change::Restore {
                content,
                mode,
                uid,
                gid,
            } => self.replace(content, *mode & 0o777, *uid, *gid),
        }
    }

    /// Writes a new file beside the old one and renames it over it.
    fn replace(&self, content: &[u8], mode: u32, uid: u32, gid: u32) -> io::Result<()> {
        let random = RandomState::new().hash_one(0_u8);
        let temporary = OsString::from_vec(format!(".phylax-revert-{random:016x}").into_bytes());
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let fd = openat(
            &self.parent,
            &temporary,
            flags | OFlags::CLOEXEC,
            Mode::RUSR,
        )
        .map_err(|e| failed("cannot write here", e))?;
        let mut file = File::from(fd);
        let written = (|| {
            file.write_all(content)?;
            // Mode first: after giving the file away it is no longer ours to change.
            fchmod(&file, Mode::from_raw_mode(mode)).map_err(|e| failed("cannot set mode", e))?;
            let written_as = fstat(&file).map_err(|e| failed("cannot look at the copy", e))?;
            if (written_as.st_uid, written_as.st_gid) != (uid, gid) {
                fchown(&file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
                    .map_err(|e| failed("cannot set the owner", e))?;
            }
            file.sync_all()?;
            renameat(&self.parent, &temporary, &self.parent, &self.name)
                .map_err(|e| failed("cannot put the file back", e))
        })();
        if written.is_err() {
            let _ = unlinkat(&self.parent, &temporary, AtFlags::empty());
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("phylax-fsops-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(d.join("base/units")).unwrap();
            fs::create_dir_all(d.join("decoy")).unwrap();
            fs::write(d.join("decoy/x.service"), "precious").unwrap();
            fs::write(d.join("base/units/x.service"), "bad").unwrap();
            Self(d)
        }

        fn target(&self) -> io::Result<Target> {
            Target::open(&self.0.join("base"), Path::new("units/x.service"))
        }

        fn read(&self, path: &str) -> String {
            fs::read_to_string(self.0.join(path)).unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn restore(d: &Dir, mode: u32) -> Change {
        let m = fs::metadata(&d.0).unwrap();
        Change::Restore {
            content: b"good".to_vec(),
            mode,
            uid: m.uid(),
            gid: m.gid(),
        }
    }

    #[test]
    fn restoring_sets_content_and_mode_without_set_id_bits() {
        let d = Dir::new("restore");
        let t = d.target().unwrap();
        let was = t.current().unwrap();
        t.apply(was.as_ref(), &restore(&d, 0o4754)).unwrap();
        assert_eq!(d.read("base/units/x.service"), "good");
        let mode = fs::metadata(d.0.join("base/units/x.service"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o754);
        assert_eq!(fs::read_dir(d.0.join("base/units")).unwrap().count(), 1);
    }

    #[test]
    fn a_folder_swapped_for_a_link_between_look_and_change_stops_it() {
        for change in [None, Some(Change::Remove)] {
            let d = Dir::new("swap");
            let t = d.target().unwrap();
            let was = t.current().unwrap();
            fs::rename(d.0.join("base/units"), d.0.join("base/moved")).unwrap();
            symlink(d.0.join("decoy"), d.0.join("base/units")).unwrap();
            let change = change.unwrap_or_else(|| restore(&d, 0o644));
            t.apply(was.as_ref(), &change).unwrap_err();
            assert_eq!(d.read("decoy/x.service"), "precious");
            assert_eq!(d.read("base/moved/x.service"), "bad");
        }
    }

    #[test]
    fn a_link_on_the_way_is_refused_and_a_link_at_the_end_is_not_followed() {
        let d = Dir::new("link");
        fs::remove_dir_all(d.0.join("base/units")).unwrap();
        symlink(d.0.join("decoy"), d.0.join("base/units")).unwrap();
        d.target().unwrap_err();

        fs::remove_file(d.0.join("base/units")).unwrap();
        fs::create_dir(d.0.join("base/units")).unwrap();
        symlink(
            d.0.join("decoy/x.service"),
            d.0.join("base/units/x.service"),
        )
        .unwrap();
        let t = d.target().unwrap();
        let was = t.current().unwrap();
        assert!(was.as_ref().unwrap().link);
        t.apply(was.as_ref(), &restore(&d, 0o644)).unwrap();
        assert_eq!(d.read("base/units/x.service"), "good");
        assert_eq!(d.read("decoy/x.service"), "precious");
    }

    #[test]
    fn a_file_changed_since_it_was_looked_at_is_left_alone() {
        let d = Dir::new("changed");
        let t = d.target().unwrap();
        let was = t.current().unwrap();
        fs::write(d.0.join("base/units/x.service"), "worse").unwrap();
        t.apply(was.as_ref(), &Change::Remove).unwrap_err();
        assert_eq!(d.read("base/units/x.service"), "worse");
    }

    #[test]
    fn paths_that_could_leave_the_base_are_refused() {
        let d = Dir::new("plain");
        for path in ["../decoy/x.service", "/etc/passwd", "units/..", ""] {
            Target::open(&d.0.join("base"), Path::new(path)).unwrap_err();
        }
    }
}
