//! Parsers for the files in `<var>/lib/pacman/local/<name>-<version>/` (threat T22).
//!
//! The database is root-owned, but the *contents* of a package's file list come from
//! whoever built the package, and AUR packages are written by strangers. Everything here is
//! safe Rust, bounds every read, and turns bad input into a skipped entry rather than a
//! panic, a loop or an unbounded allocation.

use std::io::{self, BufRead, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Longest path accepted, like `PATH_MAX`.
pub(crate) const MAX_PATH: usize = 4096;
/// Longest line read from a `files` list; a longer one is skipped.
const MAX_LINE: usize = MAX_PATH + 64;
/// Longest package name or version accepted.
const MAX_FIELD: usize = 255;

/// The name and version from a package's `desc` file.
pub(crate) fn name_and_version(desc: &[u8]) -> Option<(String, String)> {
    let mut name = None;
    let mut version = None;
    let mut lines = desc.split(|&b| b == b'\n');
    while let Some(line) = lines.next() {
        let slot = match line {
            b"%NAME%" => &mut name,
            b"%VERSION%" => &mut version,
            _ => continue,
        };
        if slot.is_none() {
            *slot = lines.next().and_then(field);
        }
    }
    Some((name?, version?))
}

/// Whether a `desc` file's `%VALIDATION%` block lists `pgp`: pacman checked a signature when
/// it installed the package. The block ends at the first empty line.
pub(crate) fn signature_checked(desc: &[u8]) -> bool {
    desc.split(|&b| b == b'\n')
        .skip_while(|&line| line != b"%VALIDATION%")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .any(|line| line == b"pgp")
}

/// A package name or version: UTF-8, short, no whitespace, control characters or `/`.
pub(crate) fn field(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let ok = !text.is_empty()
        && text.len() <= MAX_FIELD
        && !text.starts_with(['-', '.'])
        && !text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/');
    ok.then(|| text.to_owned())
}

/// Canonical form of an absolute path: components joined by single `/`, no `.`, no trailing
/// slash. Refuses relative paths, `..` (resolving it lexically would be wrong across
/// symlinks), NUL bytes and over-long paths.
pub(crate) fn normalise_absolute(path: &Path) -> Option<Vec<u8>> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') {
        return None;
    }
    normalise(bytes)
}

/// Canonical form of an entry from a `files` list. Entries are relative to `/`, so a leading
/// `/` marks a malformed list.
pub(crate) fn normalise_entry(entry: &[u8]) -> Option<Vec<u8>> {
    if entry.first() == Some(&b'/') {
        return None;
    }
    normalise(entry)
}

fn normalise(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > MAX_PATH || bytes.contains(&0) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    for part in bytes.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return None,
            _ => {
                out.push(b'/');
                out.extend_from_slice(part);
            }
        }
    }
    if out.is_empty() {
        out.push(b'/');
    }
    (out.len() <= MAX_PATH).then_some(out)
}

enum Line {
    Eof,
    Text,
    TooLong,
}

/// Read one line into `buf` (without the newline), never holding more than [`MAX_LINE`] bytes.
fn read_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<Line> {
    buf.clear();
    let n = reader
        .by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(Line::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Line::Text);
    }
    if buf.len() > MAX_LINE {
        buf.clear();
        reader.skip_until(b'\n')?;
        return Ok(Line::TooLong);
    }
    Ok(Line::Text)
}

/// Result of reading a `files` list.
pub(crate) struct FilesRead {
    /// The list had a `%FILES%` section.
    pub well_formed: bool,
    /// Entries refused: `..`, absolute, NUL, over-long.
    pub skipped: u64,
}

/// Stream the `%FILES%` section of a `files` list, calling `emit` with each canonical path.
///
/// Memory use is one line, however large the list. `%BACKUP%` and every other section are
/// ignored: backup entries repeat paths already listed under `%FILES%`.
pub(crate) fn read_files<R: BufRead, E>(
    reader: &mut R,
    mut emit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<Result<FilesRead, io::Error>, E> {
    let mut line = Vec::new();
    let mut in_files = false;
    let mut seen = false;
    let mut skipped = 0;
    loop {
        match read_line(reader, &mut line) {
            Err(e) => return Ok(Err(e)),
            Ok(Line::Eof) => break,
            Ok(Line::TooLong) => {
                skipped += u64::from(in_files);
                continue;
            }
            Ok(Line::Text) => {}
        }
        if line.is_empty() {
            in_files = false;
        } else if line.len() >= 2 && line.first() == Some(&b'%') && line.last() == Some(&b'%') {
            in_files = line == b"%FILES%";
            seen |= in_files;
        } else if in_files {
            match normalise_entry(&line) {
                Some(path) => emit(&path)?,
                None => skipped += 1,
            }
        }
    }
    Ok(Ok(FilesRead {
        well_formed: seen,
        skipped,
    }))
}
