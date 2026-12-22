//! What a pacman transaction changed, and whose scripts ran in it (#62; threats T09, T10).
//!
//! Take [`installed`] when the transaction begins and again when it ends: a package that is
//! new, gone or has a new record was part of it.

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::os::unix::fs::MetadataExt;

use phylax_core::roots::Roots;

use crate::parse;

/// Largest `desc` read, and most of a `files` list looked at.
const MAX_DESC_BYTES: u64 = 64 << 10;
const MAX_FILES_BYTES: u64 = 64 << 20;

/// An installed package, as a transaction sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Package name.
    pub name: String,
    /// Version with release.
    pub version: String,
    /// Identifies this record: pacman writes it anew when it installs or reinstalls.
    pub stamp: (i64, i64, u64),
    /// It has an install script or ships alpm hooks.
    pub runs_scripts: bool,
    /// It ships alpm hooks, which can run in any later transaction.
    pub ships_hooks: bool,
}

/// Every installed package, by name. A record that cannot be read is left out.
///
/// # Errors
/// If pacman's local database cannot be listed.
pub fn installed(roots: &Roots) -> std::io::Result<Vec<Installed>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(roots.var.join("lib/pacman/local"))? {
        let dir = entry?.path();
        let desc = dir.join("desc");
        let Ok(meta) = fs::metadata(&desc) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_DESC_BYTES {
            continue;
        }
        let Some((name, version)) = fs::read(&desc)
            .ok()
            .and_then(|d| parse::name_and_version(&d))
        else {
            continue;
        };
        let ships_hooks = ships_hooks(&dir.join("files"));
        found.push(Installed {
            name,
            version,
            stamp: (meta.mtime(), meta.mtime_nsec(), meta.ino()),
            runs_scripts: ships_hooks || dir.join("install").is_file(),
            ships_hooks,
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// Whether a `files` list names an alpm hook. A list that cannot be read counts as one that
/// does, which is the less trusting answer.
fn ships_hooks(files: &std::path::Path) -> bool {
    let Ok(meta) = fs::metadata(files) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_FILES_BYTES {
        return true;
    }
    let Ok(file) = File::open(files) else {
        return true;
    };
    let mut reader = BufReader::new(file.take(MAX_FILES_BYTES));
    let mut hooks = false;
    let read = parse::read_files(&mut reader, |path| {
        hooks |= path
            .strip_prefix(b"/usr/share/libalpm/hooks/".as_slice())
            .or_else(|| path.strip_prefix(b"usr/share/libalpm/hooks/".as_slice()))
            .is_some_and(|rest| !rest.is_empty());
        Ok::<(), std::convert::Infallible>(())
    });
    let Ok(read) = read;
    hooks || read.is_err()
}
