//! Packages that pacman has just installed (issue #137; ADR 0007; T07, T10).
//!
//! An upgraded program can run before the transaction ends: systemd re-executes itself from
//! its own install script. pacman logs each package after writing its files and its record,
//! and before that script runs, so the log says which programs to check and list early. The
//! log is only a hint: what gets listed passes the same checks as at the end.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use phylax_pkgtrust::{PackageRef, SyncDatabases};

/// The most that is read at once; more than this and the end of the transaction catches up.
const MAX_READ: u64 = 1 << 20;

/// Reads what pacman adds to its log.
pub struct LogTail {
    path: PathBuf,
    offset: u64,
}

impl LogTail {
    /// Starts at the end of the log as it is now.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        let mut tail = Self { path, offset: 0 };
        tail.skip_to_end();
        tail
    }

    /// Forgets what has not been read yet.
    pub fn skip_to_end(&mut self) {
        self.offset = fs::metadata(&self.path).map_or(0, |m| m.len());
    }

    /// The names of the packages logged as installed since the last call. Only whole lines
    /// are taken; the rest waits.
    pub fn installed(&mut self) -> Vec<String> {
        let new = read_from(&self.path, &mut self.offset).unwrap_or_default();
        let mut names: Vec<String> = String::from_utf8_lossy(&new)
            .lines()
            .filter_map(name_in)
            .map(str::to_owned)
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

fn read_from(path: &Path, offset: &mut u64) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    // Rotated or truncated: start again.
    if len < *offset {
        *offset = 0;
    }
    let start = (*offset).max(len.saturating_sub(MAX_READ));
    file.seek(SeekFrom::Start(start))?;
    let mut new = Vec::new();
    file.take(len - start).read_to_end(&mut new)?;
    let whole = new.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    new.truncate(whole);
    *offset = start + whole as u64;
    Ok(new)
}

/// The package a line such as `[…] [ALPM] upgraded systemd (262-1 -> 263-1)` installed.
fn name_in(line: &str) -> Option<&str> {
    // Only the source right after the time counts: script output is logged as text after it.
    let (_, entry) = line.split_once("] ")?;
    let message = entry.strip_prefix("[ALPM] ")?;
    let (verb, rest) = message.split_once(' ')?;
    if !matches!(
        verb,
        "installed" | "upgraded" | "reinstalled" | "downgraded"
    ) {
        return None;
    }
    rest.split_once(" (").map(|(name, _)| name)
}

/// Of the installed `packages`, those named in `names` that a repository offers. Foreign (AUR
/// and local) packages are never listed early or otherwise.
pub fn from_repositories<'a>(
    names: &[String],
    packages: impl IntoIterator<Item = (&'a str, &'a str)>,
    sync: &SyncDatabases,
) -> Vec<PackageRef> {
    packages
        .into_iter()
        .filter(|(name, _)| names.iter().any(|n| n == name) && !sync.is_foreign(name))
        .map(|(name, version)| PackageRef {
            name: name.to_owned(),
            version: version.to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
