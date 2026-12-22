//! Reading watched files without being led astray (threats T04, T16, T17).
//!
//! `phylaxd` reads with `CAP_DAC_READ_SEARCH`, at paths that other users control. So a
//! symbolic link is never followed (it is reported as a link), a FIFO or device is never
//! read, and a file found under a user's home must belong to that user: otherwise a link in a
//! parent directory, pointed at `/etc/shadow`, would copy it into Phylax's records.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

use crate::watch::{Scope, Target};

/// How much of a file is kept for parsing and snapshots: one byte more than the parsers
/// accept, so that "too large" is visible to them.
pub const HEAD_BYTES: usize = 64 * 1024 + 1;
/// How much of a file is hashed. Beyond it the length stands in for the rest.
const HASH_BYTES: u64 = 64 << 20;
/// Most files listed under one target.
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: u32 = 32;

/// What is at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Nothing.
    Missing,
    /// A directory, FIFO, socket or device.
    NotAFile,
    /// A symbolic link, not followed.
    Symlink {
        /// Where it points, as written.
        target: PathBuf,
        /// Hex BLAKE3 that changes when the target does.
        blake3: String,
    },
    /// A regular file that belongs to someone other than the home it sits in. Not read.
    ForeignOwner {
        /// Hex BLAKE3 that changes when the file is replaced or written.
        blake3: String,
    },
    /// A regular file.
    File {
        /// Hex BLAKE3 of the content.
        blake3: String,
        /// The first [`HEAD_BYTES`] bytes, or all of a shorter file.
        head: Vec<u8>,
    },
}

/// Reads `path`. With `owner`, a file not owned by that uid is not read.
///
/// # Errors
/// If the file exists but cannot be examined or read.
pub fn read(path: &Path, owner: Option<u32>) -> io::Result<Content> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if gone(&e) => return Ok(Content::Missing),
        Err(e) => return Err(e),
    };
    if meta.is_symlink() {
        let target = fs::read_link(path)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"symlink\0");
        hasher.update(target.as_os_str().as_encoded_bytes());
        return Ok(Content::Symlink {
            target,
            blake3: hasher.finalize().to_hex().to_string(),
        });
    }
    if !meta.is_file() {
        return Ok(Content::NotAFile);
    }
    // NOFOLLOW and NONBLOCK: the path may have been swapped for a link or a FIFO since.
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(e) => {
            let e = io::Error::from(e);
            return if gone(&e) {
                Ok(Content::Missing)
            } else {
                Err(e)
            };
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(Content::NotAFile);
    }
    if owner.is_some_and(|uid| uid != meta.uid()) {
        let id = format!(
            "foreign\0{} {} {} {}",
            meta.uid(),
            meta.ino(),
            meta.len(),
            meta.mtime()
        );
        return Ok(Content::ForeignOwner {
            blake3: blake3::hash(id.as_bytes()).to_hex().to_string(),
        });
    }
    let mut hasher = blake3::Hasher::new();
    let mut head = Vec::new();
    let mut reader = file.take(HASH_BYTES);
    let mut buf = vec![0_u8; 32 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let room = HEAD_BYTES - head.len();
        head.extend_from_slice(&buf[..n.min(room)]);
    }
    if meta.len() > HASH_BYTES {
        hasher.update(&meta.len().to_le_bytes());
    }
    Ok(Content::File {
        blake3: hasher.finalize().to_hex().to_string(),
        head,
    })
}

fn gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// The files and links a target covers now. Links are listed, not followed.
#[must_use]
pub fn files(target: &Target) -> Vec<PathBuf> {
    let Ok(meta) = fs::symlink_metadata(&target.path) else {
        return Vec::new();
    };
    // A target that is itself a link to a directory is walked, as the watcher watches it.
    let is_dir = fs::metadata(&target.path).is_ok_and(|m| m.is_dir());
    if !is_dir || (target.scope == Scope::File && !meta.is_dir()) {
        return vec![target.path.clone()];
    }
    let mut out = Vec::new();
    let mut stack = vec![(target.path.clone(), 0_u32)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            if out.len() >= MAX_FILES {
                return out;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                out.push(entry.path());
            } else if target.scope == Scope::Tree && depth < MAX_DEPTH {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("phylax-content-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_link_is_reported_not_followed() {
        let d = Dir::new("link");
        fs::write(d.0.join("secret"), "s3cret").unwrap();
        symlink(d.0.join("secret"), d.0.join("l")).unwrap();
        let Content::Symlink { target, .. } = read(&d.0.join("l"), None).unwrap() else {
            panic!("followed the link");
        };
        assert_eq!(target, d.0.join("secret"));
    }

    #[test]
    fn another_owners_file_is_not_read() {
        let d = Dir::new("owner");
        let f = d.0.join("f");
        fs::write(&f, "s3cret").unwrap();
        let me = fs::metadata(&f).unwrap().uid();
        assert!(matches!(
            read(&f, Some(me.wrapping_add(1))).unwrap(),
            Content::ForeignOwner { .. }
        ));
        assert!(matches!(read(&f, Some(me)).unwrap(), Content::File { .. }));
    }

    #[test]
    fn missing_things_and_directories_are_told_apart() {
        let d = Dir::new("kinds");
        assert_eq!(read(&d.0.join("no"), None).unwrap(), Content::Missing);
        assert_eq!(read(&d.0, None).unwrap(), Content::NotAFile);
    }

    #[test]
    fn a_big_file_keeps_only_its_head_but_hashes_it_all() {
        let d = Dir::new("big");
        let f = d.0.join("f");
        fs::write(&f, vec![b'a'; 3 * HEAD_BYTES]).unwrap();
        let Content::File { head, blake3 } = read(&f, None).unwrap() else {
            panic!("not a file");
        };
        assert_eq!(head.len(), HEAD_BYTES);
        assert_eq!(
            blake3,
            ::blake3::hash(&fs::read(&f).unwrap()).to_hex().as_str()
        );
    }
}
