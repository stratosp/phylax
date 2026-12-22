//! Snapshots of earlier file versions, kept on disk under `/var/lib/phylax/snapshots/`.
//!
//! The directory is mode 0700 and each file 0600 (T15). The database only stores a file's
//! name. This module never reads a file by path on the caller's behalf (T16): the daemon
//! hands it content it already holds, and [`Snapshots::read`] and [`Snapshots::remove`]
//! accept only names this module generates, so a poisoned name cannot reach outside the
//! directory.

use std::collections::hash_map::RandomState;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use phylax_core::paths::WatchedPaths;

/// The largest file kept, 64 KiB. Bigger files are not snapshotted.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;

/// The largest file [`Snapshots::keep`] takes, 16 MiB.
pub const MAX_KEPT_BYTES: usize = 16 * 1024 * 1024;

/// A snapshot name: 32 hex digits.
const NAME_LEN: usize = 32;

/// The snapshot directory.
#[derive(Debug, Clone)]
pub struct Snapshots {
    dir: PathBuf,
}

impl Snapshots {
    /// Opens the directory, creating it with mode 0700 if needed and tightening it to 0700 if
    /// it exists with wider permissions.
    ///
    /// # Errors
    /// If the directory cannot be created or its mode cannot be set.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Stores the earlier version of a watched file, if it qualifies: `path` is watched, the
    /// content is at most 64 KiB, and it is text (valid UTF-8, no NUL). Returns the name to
    /// record in the event, or `None` if the file does not qualify.
    ///
    /// # Errors
    /// If the file cannot be written.
    pub fn capture(
        &self,
        watched: &WatchedPaths,
        path: &str,
        content: &[u8],
    ) -> io::Result<Option<String>> {
        if !matches!(watched.classify(path), Ok(Some(_))) || !is_snapshot_text(content) {
            return Ok(None);
        }
        self.write(content).map(Some)
    }

    /// Writes `content` as a new snapshot (mode 0600, never overwriting) and returns its name.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if the content is over 64 KiB or is not text; otherwise
    /// the I/O error.
    pub fn write(&self, content: &[u8]) -> io::Result<String> {
        if !is_snapshot_text(content) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshots are limited to text files of at most 64 KiB",
            ));
        }
        self.store(content)
    }

    /// Keeps a copy of something about to be removed (mode 0600), whatever it holds, up to
    /// [`MAX_KEPT_BYTES`]. [`Snapshots::read`] does not return it if it is over 64 KiB.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidInput`] if it is larger; otherwise the I/O error.
    pub fn keep(&self, content: &[u8]) -> io::Result<String> {
        if content.len() > MAX_KEPT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too large to keep a copy of",
            ));
        }
        self.store(content)
    }

    fn store(&self, content: &[u8]) -> io::Result<String> {
        for _ in 0..8 {
            let name = fresh_name();
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.dir.join(&name));
            match opened {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
                        let _ = fs::remove_file(self.dir.join(&name));
                        return Err(e);
                    }
                    return Ok(name);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no unused snapshot name",
        ))
    }

    /// Reads a snapshot by name. `None` if the name is not one this module generates or the
    /// file is gone.
    ///
    /// # Errors
    /// An I/O error other than "not found".
    pub fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        if !valid_name(name) {
            return Ok(None);
        }
        let file = match File::open(self.dir.join(name)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut out)?;
        if out.len() > MAX_SNAPSHOT_BYTES {
            return Ok(None);
        }
        Ok(Some(out))
    }

    /// Deletes a snapshot by name. Returns whether a file was removed; a name that is not one
    /// this module generates, or is already gone, removes nothing.
    ///
    /// # Errors
    /// An I/O error other than "not found".
    pub fn remove(&self, name: &str) -> io::Result<bool> {
        if !valid_name(name) {
            return Ok(false);
        }
        match fs::remove_file(self.dir.join(name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn is_snapshot_text(content: &[u8]) -> bool {
    content.len() <= MAX_SNAPSHOT_BYTES
        && !content.contains(&0)
        && std::str::from_utf8(content).is_ok()
}

fn valid_name(name: &str) -> bool {
    name.len() == NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 128 random bits from the OS-seeded hasher, as lowercase hex.
fn fresh_name() -> String {
    let state = RandomState::new();
    format!("{:016x}{:016x}", state.hash_one(0_u8), state.hash_one(1_u8))
}
