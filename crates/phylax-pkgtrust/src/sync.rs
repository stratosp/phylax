//! Which packages do the sync repositories offer? (#54, ADR 0005, threats T10, T22.)
//!
//! An installed package that no configured repository lists is **foreign** (AUR or built
//! locally), the meaning of `pacman -Qm`. ADR 0005 trusts a repository package's scriptlets
//! and not a foreign one's.
//!
//! # Format notes
//!
//! `<var>/lib/pacman/sync/<repo>.db` is a tar archive, compressed with gzip (Arch) or zstd
//! (`repo-add` can use either; the file name does not say which, so the magic bytes do).
//! It holds one directory per package, `<name>-<pkgver>-<pkgrel>/`, with a `desc` file.
//! `pkgver` and `pkgrel` cannot contain `-`, so the name and version come from the
//! directory name and the `desc` contents are never read.
//!
//! Which databases count comes from the `[repo]` sections of `<etc>/pacman.conf`, following
//! `Include`. A `.db` file left behind by a removed repository is ignored, so its packages
//! are foreign, as they are to pacman.
//!
//! # When something is wrong
//!
//! A missing, damaged, truncated or oversized database is listed in
//! [`SyncDatabases::problems`], never a panic. Names read before the damage are kept; every
//! other package counts as foreign, which is the less trusting answer.
//!
//! # Limits of the name check
//!
//! Like `pacman -Qm`, [`SyncDatabases::is_foreign`] compares names only: a locally built
//! package that reuses a repository package's name is not reported as foreign. Use
//! [`SyncDatabases::scriptlets_trusted`] to decide trust.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;
use phylax_core::roots::Roots;
use ruzstd::decoding::StreamingDecoder;

use crate::parse;
use crate::tar::{self, TarError};
use crate::{Error, PackageRef};

/// Most configuration files followed through `Include`.
const MAX_CONF_FILES: usize = 128;
const MAX_CONF_BYTES: u64 = 256 << 10;
const MAX_INCLUDE_DEPTH: u32 = 4;
const MAX_REPOS: usize = 64;
/// Largest local `desc` file read.
const MAX_DESC_BYTES: u64 = 64 << 10;
/// Largest zstd window accepted; `repo-add` uses a few MiB.
const MAX_WINDOW: u64 = 32 << 20;

/// Limits. [`SyncOptions::default`] is right for the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOptions {
    /// Largest database file read.
    pub max_db_bytes: u64,
    /// Largest decompressed database.
    pub max_unpacked_bytes: u64,
    /// Most packages taken from all databases together.
    pub max_packages: usize,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            max_db_bytes: 256 << 20,
            max_unpacked_bytes: 512 << 20,
            max_packages: 200_000,
        }
    }
}

/// What was wrong with one repository's database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemKind {
    /// Configured, but there is no database file (never synced).
    Missing,
    /// It could not be read.
    Unreadable,
    /// Not gzip, zstd or plain tar.
    UnsupportedCompression,
    /// It ends early or does not decompress.
    Truncated,
    /// A tar header or record is not valid.
    Malformed,
    /// Over one of the [`SyncOptions`] limits.
    TooLarge,
}

/// A repository whose database is incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The repository name.
    pub repository: String,
    /// What was wrong.
    pub kind: ProblemKind,
}

/// A package as a repository offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPackage<'a> {
    /// The first configured repository that lists the name.
    pub repository: &'a str,
    /// The version offered there, with its release.
    pub version: &'a str,
}

/// A slice of the name arena.
#[derive(Debug, Clone, Copy)]
struct Record {
    off: u32,
    name_len: u16,
    version_len: u16,
    repo: u16,
}

#[derive(Debug, Default)]
struct Names {
    arena: String,
    records: Vec<Record>,
}

impl Names {
    fn name(&self, r: Record) -> &str {
        let start = r.off as usize;
        &self.arena[start..start + usize::from(r.name_len)]
    }

    fn version(&self, r: Record) -> &str {
        let start = r.off as usize + usize::from(r.name_len);
        &self.arena[start..start + usize::from(r.version_len)]
    }

    fn push(&mut self, name: &str, version: &str, repo: u16) -> Option<()> {
        let record = Record {
            off: u32::try_from(self.arena.len()).ok()?,
            name_len: u16::try_from(name.len()).ok()?,
            version_len: u16::try_from(version.len()).ok()?,
            repo,
        };
        self.arena.push_str(name);
        self.arena.push_str(version);
        self.records.push(record);
        Some(())
    }

    /// Sorts by name; of several repositories the one configured first wins.
    fn finish(&mut self) {
        let mut records = std::mem::take(&mut self.records);
        records.sort_by(|a, b| self.name(*a).cmp(self.name(*b)).then(a.repo.cmp(&b.repo)));
        records.dedup_by(|later, kept| self.name(*later) == self.name(*kept));
        records.shrink_to_fit();
        self.arena.shrink_to_fit();
        self.records = records;
    }
}

/// Identity of a file, to notice that it changed.
type Stamp = Option<(i64, i64, u64, u64)>;

fn stamp(path: &Path) -> Stamp {
    fs::metadata(path)
        .ok()
        .map(|m| (m.mtime(), m.mtime_nsec(), m.len(), m.ino()))
}

/// The package names the configured repositories offer. Held in memory: about 30 bytes a
/// package.
#[derive(Debug)]
pub struct SyncDatabases {
    roots: Roots,
    options: SyncOptions,
    repositories: Vec<String>,
    names: Names,
    problems: Vec<Problem>,
    stamps: Vec<(PathBuf, Stamp)>,
}

impl SyncDatabases {
    /// Reads `pacman.conf` and the database of every repository it names.
    ///
    /// # Errors
    /// If `pacman.conf` cannot be read. Trouble with one database is not an error: see
    /// [`SyncDatabases::problems`].
    pub fn load(roots: &Roots) -> Result<Self, Error> {
        Self::load_with(roots, SyncOptions::default())
    }

    /// [`SyncDatabases::load`] with other limits.
    ///
    /// # Errors
    /// As [`SyncDatabases::load`].
    pub fn load_with(roots: &Roots, options: SyncOptions) -> Result<Self, Error> {
        let mut conf = Conf::default();
        let main = roots.etc.join("pacman.conf");
        conf.read(roots, &main, 0).map_err(|source| Error::Io {
            path: main.clone(),
            source,
        })?;
        let mut stamps = conf.stamps;
        let mut names = Names::default();
        let mut problems = Vec::new();
        let dir = roots.var.join("lib/pacman/sync");
        for (index, repository) in (0_u16..).zip(&conf.repositories) {
            let path = dir.join(format!("{repository}.db"));
            stamps.push((path.clone(), stamp(&path)));
            if let Err(kind) = read_database(&path, index, &options, &mut names) {
                problems.push(Problem {
                    repository: repository.clone(),
                    kind,
                });
            }
        }
        names.finish();
        Ok(Self {
            roots: roots.clone(),
            options,
            repositories: conf.repositories,
            names,
            problems,
            stamps,
        })
    }

    /// Reloads if `pacman.conf`, an included file or a database changed. Returns whether it
    /// did. On error the old data is kept.
    ///
    /// # Errors
    /// As [`SyncDatabases::load`].
    pub fn refresh(&mut self) -> Result<bool, Error> {
        if self.stamps.iter().all(|(p, s)| stamp(p) == *s) {
            return Ok(false);
        }
        *self = Self::load_with(&self.roots, self.options)?;
        Ok(true)
    }

    fn find(&self, package: &str) -> Option<Record> {
        let records = &self.names.records;
        records
            .binary_search_by(|r| self.names.name(*r).cmp(package))
            .ok()
            .map(|i| records[i])
    }

    /// Whether no configured repository offers a package of this name. True for an unknown
    /// name, so ask about installed packages.
    #[must_use]
    pub fn is_foreign(&self, package: &str) -> bool {
        self.find(package).is_none()
    }

    /// Whether this installed package's scriptlets and hooks are trusted (ADR 0008, T10):
    /// a configured repository lists its name **and** pacman checked its signature when
    /// installing it. A missing, unreadable or unexpected record means no.
    ///
    /// pacman writes a package's record after extracting it, so during `pre_install` and
    /// `pre_upgrade` the answer for the new version is no. Ask once it is installed.
    #[must_use]
    pub fn scriptlets_trusted(&self, package: &PackageRef) -> bool {
        if self.is_foreign(&package.name) {
            return false;
        }
        // Both become part of a path.
        let (name, version) = (&package.name, &package.version);
        if [name, version]
            .iter()
            .any(|f| parse::field(f.as_bytes()).is_none())
        {
            return false;
        }
        let path = self
            .roots
            .var
            .join(format!("lib/pacman/local/{name}-{version}/desc"));
        let Some(desc) = read_desc(&path) else {
            return false;
        };
        parse::name_and_version(&desc).is_some_and(|(n, v)| n == *name && v == *version)
            && parse::signature_checked(&desc)
    }

    /// Where a package of this name comes from.
    #[must_use]
    pub fn lookup(&self, package: &str) -> Option<SyncPackage<'_>> {
        let record = self.find(package)?;
        Some(SyncPackage {
            repository: self.repositories.get(usize::from(record.repo))?,
            version: self.names.version(record),
        })
    }

    /// The configured repositories, in `pacman.conf` order.
    #[must_use]
    pub fn repositories(&self) -> &[String] {
        &self.repositories
    }

    /// Repositories whose database was missing or incomplete.
    #[must_use]
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// Number of distinct package names offered.
    #[must_use]
    pub fn package_count(&self) -> usize {
        self.names.records.len()
    }
}

#[derive(Debug, Default)]
struct Conf {
    repositories: Vec<String>,
    stamps: Vec<(PathBuf, Stamp)>,
}

impl Conf {
    fn read(&mut self, roots: &Roots, path: &Path, depth: u32) -> io::Result<()> {
        self.stamps.push((path.to_path_buf(), stamp(path)));
        let mut text = Vec::new();
        open_regular(path)?
            .take(MAX_CONF_BYTES)
            .read_to_end(&mut text)?;
        for line in String::from_utf8_lossy(&text).lines() {
            let line = line.trim();
            if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if section != "options"
                    && valid_repository(section)
                    && self.repositories.len() < MAX_REPOS
                    && !self.repositories.iter().any(|r| r == section)
                {
                    self.repositories.push(section.to_owned());
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key.trim() != "Include" || depth >= MAX_INCLUDE_DEPTH {
                continue;
            }
            for included in expand(roots, value.trim()) {
                if self.stamps.len() >= MAX_CONF_FILES {
                    return Ok(());
                }
                // pacman fails on an unreadable include; here the rest still counts.
                let _ = self.read(roots, &included, depth + 1);
            }
        }
        Ok(())
    }
}

fn valid_repository(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+@".contains(&b))
}

/// The files an `Include` value names, under `roots`. Wildcards are honoured in the last
/// component only.
fn expand(roots: &Roots, value: &str) -> Vec<PathBuf> {
    let Some(absolute) = value.strip_prefix('/') else {
        return Vec::new();
    };
    if absolute.split('/').any(|c| c == "..") {
        return Vec::new();
    }
    let path = match absolute.strip_prefix("etc/") {
        Some(rest) => roots.etc.join(rest),
        None => roots.root.join(absolute),
    };
    let Some(pattern) = path.file_name().map(|n| n.as_bytes().to_vec()) else {
        return Vec::new();
    };
    if !pattern.iter().any(|&b| b == b'*' || b == b'?') {
        return vec![path];
    }
    let Some(Ok(entries)) = path.parent().map(fs::read_dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| wildcard(&pattern, e.file_name().as_bytes()))
        .map(|e| e.path())
        .take(MAX_CONF_FILES)
        .collect();
    found.sort();
    found
}

/// `*` and `?` matching without recursion.
fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(&c) if c == b'?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => {
                let Some((sp, sn)) = star else {
                    return false;
                };
                p = sp + 1;
                n = sn + 1;
                star = Some((sp, n));
            }
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

/// A whole `desc` file, or nothing if it is unreadable or over the limit.
fn read_desc(path: &Path) -> Option<Vec<u8>> {
    let mut desc = Vec::new();
    open_regular(path)
        .ok()?
        .take(MAX_DESC_BYTES + 1)
        .read_to_end(&mut desc)
        .ok()?;
    (desc.len() as u64 <= MAX_DESC_BYTES).then_some(desc)
}

/// Opens a file, refusing anything but a regular file (a FIFO would block).
fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    File::open(path)
}

fn read_database(
    path: &Path,
    repo: u16,
    options: &SyncOptions,
    names: &mut Names,
) -> Result<(), ProblemKind> {
    let open = |e: io::Error| {
        if e.kind() == io::ErrorKind::NotFound {
            ProblemKind::Missing
        } else {
            ProblemKind::Unreadable
        }
    };
    let mut file = open_regular(path).map_err(open)?;
    if file.metadata().map_err(open)?.len() > options.max_db_bytes {
        return Err(ProblemKind::TooLarge);
    }
    let mut magic = [0_u8; 262];
    let mut read = 0;
    while read < magic.len() {
        match file.read(&mut magic[read..]).map_err(open)? {
            0 => break,
            n => read += n,
        }
    }
    file.rewind().map_err(open)?;
    let magic = &magic[..read];
    let reader = BufReader::new(file.take(options.max_db_bytes));
    if magic.starts_with(&[0x1f, 0x8b]) {
        collect(MultiGzDecoder::new(reader), repo, options, names)
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let decoder = StreamingDecoder::new_with_max_window_size(reader, MAX_WINDOW)
            .map_err(|_| ProblemKind::Malformed)?;
        collect(decoder, repo, options, names)
    } else if magic.get(257..262) == Some(b"ustar") {
        collect(reader, repo, options, names)
    } else {
        Err(ProblemKind::UnsupportedCompression)
    }
}

fn collect(
    reader: impl Read,
    repo: u16,
    options: &SyncOptions,
    names: &mut Names,
) -> Result<(), ProblemKind> {
    tar::for_each_name(reader, options.max_unpacked_bytes, |path| {
        let Some((name, version)) = package_of(path) else {
            return Ok(());
        };
        if names.records.len() >= options.max_packages {
            return Err(TarError::TooLarge);
        }
        names.push(&name, &version, repo).ok_or(TarError::TooLarge)
    })
    .map_err(|e| match e {
        TarError::Truncated => ProblemKind::Truncated,
        TarError::Malformed => ProblemKind::Malformed,
        TarError::TooLarge => ProblemKind::TooLarge,
    })
}

/// `(name, version)` from a `<name>-<pkgver>-<pkgrel>/desc` entry.
fn package_of(path: &[u8]) -> Option<(String, String)> {
    let path = path.strip_prefix(b"./").unwrap_or(path);
    let dir = parse::field(path.strip_suffix(b"/desc")?)?;
    let mut parts = dir.rsplitn(3, '-');
    let release = parts.next()?;
    let version = parts.next()?;
    let name = parts.next()?;
    (!name.is_empty() && !version.is_empty() && !release.is_empty())
        .then(|| (name.to_owned(), format!("{version}-{release}")))
}
