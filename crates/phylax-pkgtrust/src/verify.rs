//! Whether an installed file still is what pacman installed (issue #55; threats T18, T22).
//!
//! Each package's `mtree` in the local database records, for every file, its type, size,
//! owner, permission bits and SHA-256, or the target of a link. This reads those records and compares
//! them with the disk; `pacman -Qkk` is never spawned.
//!
//! The answer fails closed: anything that cannot be checked (no record, an unreadable record,
//! only the old MD5, a file over the size limit) is [`Verdict::NoChecksum`], never a match.
//! Files are hashed in small pieces, and nothing here returns or logs their contents.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;
use phylax_core::roots::Roots;
use rustix::fs::{Advice, CWD, Mode, OFlags, fadvise, openat};
use sha2::{Digest, Sha256};

use crate::index::{Error, PackageIndex, PackageRef};
use crate::parse;

/// Largest decompressed `mtree` read.
const MAX_MTREE: u64 = 64 << 20;
/// Longest `mtree` line, with every byte of a path escaped.
const MAX_LINE: u64 = 4 * parse::MAX_PATH as u64 + 512;
/// Largest `files` list read for its `%BACKUP%` section.
const MAX_FILES_LIST: u64 = 16 << 20;
/// Largest file hashed, unless [`Verifier::max_file_bytes`] says otherwise.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 512 << 20;

/// The paths asked about that one package owns, each with its place in the question.
type Wanted = Vec<(Vec<u8>, usize)>;

/// What the check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Content (or link target), owner and permission bits are as installed.
    Match,
    /// Something differs.
    Modified,
    /// A configuration file the package declares as `backup`, which differs: expected.
    Backup,
    /// No installed package lists it.
    NotOwned,
    /// It cannot be checked, so it must not be trusted.
    NoChecksum,
    /// A package lists it and it is not there.
    Missing,
}

/// What `mtree` says about one path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Record {
    kind: Option<Vec<u8>>,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    sha256: Option<[u8; 32]>,
    link: Option<Vec<u8>>,
}

/// Checks files against the packages in `index`.
#[derive(Debug)]
pub struct Verifier<'a> {
    roots: &'a Roots,
    index: &'a PackageIndex,
    /// Files larger than this are not hashed.
    pub max_file_bytes: u64,
    /// The only owner a trusted program may have: root, except in tests.
    pub trusted_uid: u32,
}

impl<'a> Verifier<'a> {
    /// A verifier for the system under `roots`. Refresh `index` first if packages changed.
    #[must_use]
    pub fn new(roots: &'a Roots, index: &'a PackageIndex) -> Self {
        Self {
            roots,
            index,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            trusted_uid: 0,
        }
    }

    /// Checks one absolute path, written as packages list it.
    ///
    /// # Errors
    /// [`Error`] if the package index cannot be read.
    pub fn verify(&self, path: &Path) -> Result<Verdict, Error> {
        Ok(self.verify_all(&[path.to_path_buf()])?[0])
    }

    /// Checks many paths, reading each package's records once. The answers are in the order
    /// of `paths`.
    ///
    /// # Errors
    /// As [`Verifier::verify`].
    pub fn verify_all(&self, paths: &[PathBuf]) -> Result<Vec<Verdict>, Error> {
        let mut verdicts = vec![Verdict::NotOwned; paths.len()];
        let mut by_package: BTreeMap<(String, String), Wanted> = BTreeMap::new();
        for (i, path) in paths.iter().enumerate() {
            let Some(key) = parse::normalise_absolute(path) else {
                continue;
            };
            if let Some(PackageRef { name, version }) =
                self.index.try_owners_of(path)?.into_iter().next()
            {
                by_package
                    .entry((name, version))
                    .or_default()
                    .push((key, i));
            }
        }
        for ((name, version), wanted) in by_package {
            let dir = self.package_dir(&name, &version);
            let keys: HashSet<&[u8]> = wanted.iter().map(|(k, _)| k.as_slice()).collect();
            let records =
                records(&dir.join("mtree"), |key, _| keys.contains(key)).unwrap_or_default();
            let backups = backups(&dir.join("files"));
            for (key, i) in &wanted {
                let found = self.check(key, records.get(key));
                let differs = matches!(found, Verdict::Modified);
                verdicts[*i] = if differs && backups.contains(key) {
                    Verdict::Backup
                } else {
                    found
                };
            }
        }
        Ok(verdicts)
    }

    /// The programs a package installed that may be trusted to run (ADR 0007 section 2):
    /// executable regular files, owned by root, not writable by group or others, and still as
    /// installed. As on [`Verifier::verify`], whatever cannot be checked is left out. Whether
    /// the package comes from a repository is the caller's question.
    #[must_use]
    pub fn trusted_programs(&self, package: &PackageRef) -> Vec<PathBuf> {
        let dir = self.package_dir(&package.name, &package.version);
        let uid = self.trusted_uid;
        let programs = records(&dir.join("mtree"), |_, r| {
            r.kind.as_deref() == Some(b"file")
                && r.uid == Some(uid)
                && r.mode.is_some_and(|m| m & 0o111 != 0 && m & 0o022 == 0)
        });
        let mut found: Vec<PathBuf> = programs
            .unwrap_or_default()
            .into_iter()
            .filter(|(key, record)| self.check(key, Some(record)) == Verdict::Match)
            .map(|(key, _)| PathBuf::from(OsString::from_vec(key)))
            .collect();
        found.sort_unstable();
        found
    }

    fn package_dir(&self, name: &str, version: &str) -> PathBuf {
        self.roots
            .var
            .join("lib/pacman/local")
            .join(format!("{name}-{version}"))
    }

    fn check(&self, key: &[u8], record: Option<&Record>) -> Verdict {
        let relative = Path::new(std::ffi::OsStr::from_bytes(&key[1..]));
        let on_disk = self.roots.root.join(relative);
        let meta = match fs::symlink_metadata(&on_disk) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Verdict::Missing,
            Err(_) => return Verdict::NoChecksum,
        };
        let Some(record) = record else {
            return Verdict::NoChecksum;
        };
        if record.uid.is_some_and(|u| u != meta.uid())
            || record.gid.is_some_and(|g| g != meta.gid())
        {
            return Verdict::Modified;
        }
        match record.kind.as_deref() {
            Some(b"link") => match (&record.link, fs::read_link(&on_disk)) {
                (Some(want), Ok(got)) if got.as_os_str().as_bytes() == want => Verdict::Match,
                (Some(_), _) => Verdict::Modified,
                (None, _) => Verdict::NoChecksum,
            },
            Some(b"file") => self.check_file(&on_disk, &meta, record),
            // Folders have nothing to check.
            _ => Verdict::NoChecksum,
        }
    }

    fn check_file(&self, path: &Path, meta: &fs::Metadata, record: &Record) -> Verdict {
        if !meta.is_file()
            || record.size.is_some_and(|s| s != meta.len())
            || record.mode.is_some_and(|m| m != meta.mode() & 0o7777)
        {
            return Verdict::Modified;
        }
        let Some(want) = record.sha256 else {
            return Verdict::NoChecksum;
        };
        if meta.len() > self.max_file_bytes {
            return Verdict::NoChecksum;
        }
        match hash(path, meta, self.max_file_bytes) {
            Ok(Some(got)) if got == want => Verdict::Match,
            Ok(Some(_)) => Verdict::Modified,
            Ok(None) | Err(_) => Verdict::NoChecksum,
        }
    }
}

/// SHA-256 of the regular file that `meta` describes; `None` if it was swapped or grew past
/// `limit`.
fn hash(path: &Path, meta: &fs::Metadata, limit: u64) -> io::Result<Option<[u8; 32]>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = fs::File::from(openat(CWD, path, flags, Mode::empty())?);
    let now = file.metadata()?;
    if !now.is_file() || (now.dev(), now.ino()) != (meta.dev(), meta.ino()) {
        return Ok(None);
    }
    let mut reader = file.take(limit.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 << 10];
    let mut total = 0;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buffer[..n]);
    }
    // The daemon reads gigabytes this way at start-up, under a memory limit: do not leave
    // them in the page cache charged to it. Best effort.
    let _ = fadvise(reader.get_ref(), 0, None, Advice::DontNeed);
    Ok((total <= limit).then(|| hasher.finalize().into()))
}

/// The records `keep` chooses from a gzipped `mtree`. `None` if it cannot be read to
/// its end: half a list is not evidence.
fn records(path: &Path, keep: impl Fn(&[u8], &Record) -> bool) -> Option<HashMap<Vec<u8>, Record>> {
    let file = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(MultiGzDecoder::new(file).take(MAX_MTREE));
    let mut defaults = Record::default();
    let mut found = HashMap::new();
    let mut line = Vec::new();
    let mut total = 0;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)
            .ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if line.pop() != Some(b'\n') {
            // Over-long, cut off by the limit, or a file that does not end properly.
            return None;
        }
        let mut words = line.split(|&b| b == b' ').filter(|w| !w.is_empty());
        let Some(first) = words.next() else { continue };
        if first == b"/set" {
            words.for_each(|w| apply(&mut defaults, w));
        } else if first == b"/unset" {
            defaults = Record::default();
        } else if let Some(rest) = first.strip_prefix(b".") {
            let Some(key) =
                unescape(rest).and_then(|p| parse::normalise_entry(&p[1.min(p.len())..]))
            else {
                continue;
            };
            let mut record = defaults.clone();
            words.for_each(|w| apply(&mut record, w));
            if keep(&key, &record) {
                found.insert(key, record);
            }
        }
    }
    (total < MAX_MTREE).then_some(found)
}

fn apply(record: &mut Record, word: &[u8]) {
    let Some(at) = word.iter().position(|&b| b == b'=') else {
        return;
    };
    let (name, value) = (&word[..at], &word[at + 1..]);
    let text = std::str::from_utf8(value).ok();
    match name {
        b"type" => record.kind = Some(value.to_vec()),
        b"mode" => record.mode = text.and_then(|t| u32::from_str_radix(t, 8).ok()),
        b"uid" => record.uid = text.and_then(|t| t.parse().ok()),
        b"gid" => record.gid = text.and_then(|t| t.parse().ok()),
        b"size" => record.size = text.and_then(|t| t.parse().ok()),
        b"sha256digest" => record.sha256 = text.and_then(digest),
        b"link" => record.link = unescape(value),
        _ => {}
    }
}

fn digest(hex: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Undoes `mtree`'s `\ooo` escapes.
fn unescape(field: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' {
            let code = std::str::from_utf8(field.get(i + 1..i + 4)?).ok()?;
            out.push(u8::from_str_radix(code, 8).ok()?);
            i += 4;
        } else {
            out.push(field[i]);
            i += 1;
        }
    }
    Some(out)
}

/// The paths in the `%BACKUP%` section of a `files` list.
fn backups(path: &Path) -> Vec<Vec<u8>> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    BufReader::new(file.take(MAX_FILES_LIST))
        .split(b'\n')
        .map_while(Result::ok)
        .skip_while(|line| line != b"%BACKUP%")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| parse::normalise_entry(line.split(|&b| b == b'\t').next()?))
        .collect()
}
