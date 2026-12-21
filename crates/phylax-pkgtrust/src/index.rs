//! A compact, disk-backed index of "which package owns this path".
//!
//! A desktop has about 1,500 packages and several hundred thousand owned paths. Holding
//! them in a `HashMap<String, _>` would cost tens of megabytes, which the daemon's 25 MB
//! idle budget does not allow. Instead the index is a file under `/var/lib/phylax`:
//!
//! ```text
//! header | path table | entries (sorted) | package table
//! ```
//!
//! * The path table holds each canonical path once per owner (`u16` length, bytes).
//! * An entry is 16 bytes: a keyed 64-bit hash of the path, the path's offset and the owner.
//!   Entries are sorted by hash, so a lookup is a binary search over the file with `pread`.
//!   The path is then compared byte for byte, so a hash collision can never misattribute.
//! * The package table (name, version) is small and is kept in memory.
//!
//! Only the header and the package table are resident; the rest lives in the page cache.
//! Building streams every `files` list line by line and holds the 16-byte entries (8 MB for
//! 500,000 paths) until they are sorted, then frees them.
//!
//! The hash is keyed with a random per-build key stored in the header, so a package author
//! cannot craft paths that collide and force long scans (threat T22). A scan is bounded
//! regardless.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use phylax_core::roots::Roots;

use crate::parse;

const MAGIC: u64 = u64::from_le_bytes(*b"PXPKGIX\x01");
const HEADER_WORDS: usize = 13;
const HEADER_LEN: u64 = (HEADER_WORDS * 8) as u64;
const ENTRY_LEN: u64 = 16;
/// Most entries with one hash that a lookup will examine.
const MAX_SCAN: u64 = 4096;
/// Sanity bound on the package table read back from the cache.
const MAX_PACKAGE_TABLE: u64 = 8 << 20;

/// Why the index could not be opened or queried.
#[derive(Debug)]
pub enum Error {
    /// `<var>/lib/pacman/local` does not exist or is not a directory.
    NoDatabase(PathBuf),
    /// Reading the database or the cache failed.
    Io {
        /// What was being read or written.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The cache file is inconsistent. It is rebuilt on open, so this only surfaces from a
    /// lookup on a file damaged while open.
    Corrupt(&'static str),
    /// The database is larger than the index format can address.
    TooLarge(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDatabase(p) => write!(f, "no pacman database at {}", p.display()),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Corrupt(what) => write!(f, "package index is corrupt: {what}"),
            Self::TooLarge(what) => write!(f, "package database too large: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// An installed package.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageRef {
    /// Package name, for example `bash`.
    pub name: String,
    /// Package version including the release, for example `5.2.037-2`.
    pub version: String,
}

/// Limits and locations. [`Options::default`] is right for the daemon.
#[derive(Debug, Clone)]
pub struct Options {
    /// Largest `desc` file read; a bigger one makes the package unusable.
    pub max_desc_bytes: u64,
    /// Largest `files` list read; a bigger one leaves the package installed but owning nothing.
    pub max_files_bytes: u64,
    /// Most packages indexed; the rest are counted as skipped.
    pub max_packages: usize,
    /// Where the index is cached. `None` means `<var>/lib/phylax/pkgindex.bin`.
    pub cache: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_desc_bytes: 64 << 10,
            max_files_bytes: 64 << 20,
            max_packages: 50_000,
            cache: None,
        }
    }
}

impl Options {
    /// The cache file for these roots.
    #[must_use]
    pub fn cache_path(&self, roots: &Roots) -> PathBuf {
        self.cache
            .clone()
            .unwrap_or_else(|| roots.var.join("lib/phylax/pkgindex.bin"))
    }
}

/// What the last build found. A package that is skipped or malformed is reported here
/// instead of failing the whole index: a hostile package must not blind the monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BuildReport {
    /// Packages indexed.
    pub packages: u64,
    /// Paths indexed, counting a path once per owner.
    pub files: u64,
    /// Package directories ignored: no usable `desc`, a name that does not match the
    /// directory, not a real directory, or over the package limit.
    pub skipped_packages: u64,
    /// Installed packages whose `files` list was missing, oversized or had no `%FILES%`.
    pub malformed_files: u64,
    /// Entries in `files` lists refused: `..`, absolute, NUL, over-long.
    pub skipped_paths: u64,
}

/// Identity of `<var>/lib/pacman/local` when the index was built. pacman adds, removes and
/// replaces package directories there, which changes the directory's mtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    secs: u64,
    nanos: u64,
    len: u64,
    ino: u64,
}

impl Stamp {
    fn of(dir: &Path) -> Result<Self, Error> {
        let meta = match fs::metadata(dir) {
            Ok(m) if m.is_dir() => m,
            Ok(_) => return Err(Error::NoDatabase(dir.to_path_buf())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::NoDatabase(dir.to_path_buf()));
            }
            Err(e) => return Err(io_err(dir)(e)),
        };
        Ok(Self {
            secs: meta.mtime().cast_unsigned(),
            nanos: meta.mtime_nsec().cast_unsigned(),
            len: meta.len(),
            ino: meta.ino(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Header {
    key: u64,
    stamp: Stamp,
    entries_off: u64,
    entries_n: u64,
    pkgs_off: u64,
    pkgs_n: u64,
    file_len: u64,
}

fn checksum(words: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for w in words {
        for b in w.to_le_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut words = vec![
            MAGIC,
            self.key,
            self.stamp.secs,
            self.stamp.nanos,
            self.stamp.len,
            self.stamp.ino,
            HEADER_LEN,
            self.entries_off,
            self.entries_n,
            self.pkgs_off,
            self.pkgs_n,
            self.file_len,
        ];
        words.push(checksum(&words));
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// Decode and validate against the real size of the file.
    fn decode(bytes: &[u8], actual_len: u64) -> Result<Self, Error> {
        if bytes.len() < HEADER_WORDS * 8 {
            return Err(Error::Corrupt("short header"));
        }
        let words: Vec<u64> = (0..HEADER_WORDS)
            .map(|i| {
                let mut w = [0; 8];
                w.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
                u64::from_le_bytes(w)
            })
            .collect();
        if words[0] != MAGIC {
            return Err(Error::Corrupt("bad magic"));
        }
        if checksum(&words[..HEADER_WORDS - 1]) != words[HEADER_WORDS - 1] {
            return Err(Error::Corrupt("bad header checksum"));
        }
        let h = Self {
            key: words[1],
            stamp: Stamp {
                secs: words[2],
                nanos: words[3],
                len: words[4],
                ino: words[5],
            },
            entries_off: words[7],
            entries_n: words[8],
            pkgs_off: words[9],
            pkgs_n: words[10],
            file_len: words[11],
        };
        let entries_end = h
            .entries_n
            .checked_mul(ENTRY_LEN)
            .and_then(|n| n.checked_add(h.entries_off));
        let consistent = words[6] == HEADER_LEN
            && h.file_len == actual_len
            && h.entries_off >= HEADER_LEN
            && entries_end == Some(h.pkgs_off)
            && h.pkgs_off <= h.file_len
            && h.file_len - h.pkgs_off <= MAX_PACKAGE_TABLE;
        if consistent {
            Ok(h)
        } else {
            Err(Error::Corrupt("inconsistent header"))
        }
    }
}

/// Keyed FNV-1a with a final avalanche. Not cryptographic: lookups compare the path itself.
fn hash(key: u64, bytes: &[u8]) -> u64 {
    let mut h = key ^ 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Index of the files owned by installed packages. See the module documentation.
#[derive(Debug)]
pub struct PackageIndex {
    local: PathBuf,
    cache: PathBuf,
    options: Options,
    file: File,
    header: Header,
    packages: Vec<PackageRef>,
    report: Option<BuildReport>,
}

impl PackageIndex {
    /// Open the index for the real or fixture system described by `roots`, building it first
    /// if it is missing, damaged or older than the pacman database.
    ///
    /// # Errors
    /// [`Error::NoDatabase`] if pacman's local database is absent; [`Error::Io`] if it or the
    /// cache under `<var>/lib/phylax` cannot be read or written.
    pub fn open(roots: &Roots) -> Result<Self, Error> {
        Self::open_with(roots, &Options::default())
    }

    /// [`PackageIndex::open`] with explicit limits and cache location.
    ///
    /// # Errors
    /// As [`PackageIndex::open`].
    pub fn open_with(roots: &Roots, options: &Options) -> Result<Self, Error> {
        let local = roots.var.join("lib/pacman/local");
        let cache = options.cache_path(roots);
        let stamp = Stamp::of(&local)?;
        if let Ok((file, header, packages)) = load(&cache, Some(stamp)) {
            return Ok(Self {
                local,
                cache,
                options: options.clone(),
                file,
                header,
                packages,
                report: None,
            });
        }
        let report = build(&local, &cache, options, stamp)?;
        let (file, header, packages) = load(&cache, None)?;
        Ok(Self {
            local,
            cache,
            options: options.clone(),
            file,
            header,
            packages,
            report: Some(report),
        })
    }

    /// Rebuild if pacman's database changed since the index was built. This is one `stat`;
    /// call it when a pacman transaction ends or before trusting an old answer, never in a loop.
    /// Returns whether it rebuilt.
    ///
    /// # Errors
    /// [`Error::NoDatabase`] if the database vanished; [`Error::Io`] on a failed rebuild, in
    /// which case the previous index stays in use.
    pub fn refresh(&mut self) -> Result<bool, Error> {
        let stamp = Stamp::of(&self.local)?;
        if stamp == self.header.stamp {
            return Ok(false);
        }
        let report = build(&self.local, &self.cache, &self.options, stamp)?;
        let (file, header, packages) = load(&self.cache, None)?;
        self.file = file;
        self.header = header;
        self.packages = packages;
        self.report = Some(report);
        Ok(true)
    }

    /// What the build that created this index found, or `None` if it was loaded from the
    /// cache unchanged.
    #[must_use]
    pub fn build_report(&self) -> Option<&BuildReport> {
        self.report.as_ref()
    }

    /// Installed packages, sorted by name then version.
    #[must_use]
    pub fn packages(&self) -> &[PackageRef] {
        &self.packages
    }

    /// Whether a package with this name is installed.
    #[must_use]
    pub fn is_installed(&self, name: &str) -> bool {
        let i = self.packages.partition_point(|p| p.name.as_str() < name);
        self.packages.get(i).is_some_and(|p| p.name == name)
    }

    /// Number of paths in the index, counting a path once per owner.
    #[must_use]
    pub fn path_count(&self) -> u64 {
        self.header.entries_n
    }

    /// The package that owns `path`, or `None` if none does.
    ///
    /// When several packages own it (directories, shared files) this is the first by name;
    /// use [`PackageIndex::owners_of`] for all. An unreadable index also answers `None`,
    /// which callers treat as "not trusted"; use [`PackageIndex::try_owners_of`] to see why.
    #[must_use]
    pub fn owner_of(&self, path: &Path) -> Option<PackageRef> {
        self.owners_of(path).into_iter().next()
    }

    /// Every package that owns `path`, in name order. Empty if none, or if `path` is relative
    /// or contains `..`.
    #[must_use]
    pub fn owners_of(&self, path: &Path) -> Vec<PackageRef> {
        self.try_owners_of(path).unwrap_or_default()
    }

    /// [`PackageIndex::owners_of`], reporting a damaged index instead of hiding it.
    ///
    /// # Errors
    /// [`Error::Io`] or [`Error::Corrupt`] if the cache file cannot be read consistently.
    pub fn try_owners_of(&self, path: &Path) -> Result<Vec<PackageRef>, Error> {
        let Some(key) = parse::normalise_absolute(path) else {
            return Ok(Vec::new());
        };
        let wanted = hash(self.header.key, &key);
        let n = self.header.entries_n;
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry(mid)?.0 < wanted {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut owners: Vec<u32> = Vec::new();
        let mut buf = vec![0; key.len() + 2];
        for i in lo..n.min(lo + MAX_SCAN) {
            let (h, off, pkg) = self.entry(i)?;
            if h != wanted {
                break;
            }
            if self.path_matches(off, &key, &mut buf)? && !owners.contains(&pkg) {
                owners.push(pkg);
            }
        }
        owners.sort_unstable();
        owners
            .into_iter()
            .map(|id| {
                self.packages
                    .get(id as usize)
                    .cloned()
                    .ok_or(Error::Corrupt("owner id"))
            })
            .collect()
    }

    fn read_at(&self, buf: &mut [u8], off: u64) -> Result<(), Error> {
        self.file
            .read_exact_at(buf, off)
            .map_err(io_err(&self.cache))
    }

    fn entry(&self, i: u64) -> Result<(u64, u32, u32), Error> {
        let mut b = [0; 16];
        self.read_at(&mut b, self.header.entries_off + i * ENTRY_LEN)?;
        let word = |r: std::ops::Range<usize>| b[r].try_into().unwrap_or([0; 8]);
        let h = u64::from_le_bytes(word(0..8));
        let off = u32::from_le_bytes(b[8..12].try_into().unwrap_or([0; 4]));
        let pkg = u32::from_le_bytes(b[12..16].try_into().unwrap_or([0; 4]));
        Ok((h, off, pkg))
    }

    /// Whether the stored path at `off` equals `key`. `buf` is `key.len() + 2` bytes.
    fn path_matches(&self, off: u32, key: &[u8], buf: &mut [u8]) -> Result<bool, Error> {
        let start = HEADER_LEN + u64::from(off);
        if start + buf.len() as u64 > self.header.entries_off {
            return Err(Error::Corrupt("path offset"));
        }
        self.read_at(buf, start)?;
        let stored_len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
        Ok(stored_len == key.len() && &buf[2..] == key)
    }
}

/// Open the cache file and validate it. With `expect`, the cache must also describe that
/// state of pacman's database.
fn load(cache: &Path, expect: Option<Stamp>) -> Result<(File, Header, Vec<PackageRef>), Error> {
    let file = File::open(cache).map_err(io_err(cache))?;
    let len = file.metadata().map_err(io_err(cache))?.len();
    let mut raw = [0; HEADER_WORDS * 8];
    file.read_exact_at(&mut raw, 0)
        .map_err(|_| Error::Corrupt("short file"))?;
    let header = Header::decode(&raw, len)?;
    if expect.is_some_and(|s| s != header.stamp) {
        return Err(Error::Corrupt("stale"));
    }
    let table_len = usize::try_from(header.file_len - header.pkgs_off)
        .map_err(|_| Error::Corrupt("package table"))?;
    let mut table = vec![0; table_len];
    file.read_exact_at(&mut table, header.pkgs_off)
        .map_err(io_err(cache))?;
    let packages = parse_packages(&table, header.pkgs_n)?;
    Ok((file, header, packages))
}

fn parse_packages(mut table: &[u8], count: u64) -> Result<Vec<PackageRef>, Error> {
    fn take_string(table: &mut &[u8]) -> Option<String> {
        let len = usize::from(u16::from_le_bytes([*table.first()?, *table.get(1)?]));
        let s = String::from_utf8(table.get(2..2 + len)?.to_vec()).ok()?;
        *table = &table[2 + len..];
        Some(s)
    }
    let bad = || Error::Corrupt("package table");
    let mut packages = Vec::new();
    for _ in 0..count {
        let name = take_string(&mut table).ok_or_else(bad)?;
        let version = take_string(&mut table).ok_or_else(bad)?;
        packages.push(PackageRef { name, version });
    }
    if table.is_empty() {
        Ok(packages)
    } else {
        Err(bad())
    }
}

/// A package directory with a readable `desc`.
struct Candidate {
    dir: PathBuf,
    package: PackageRef,
}

fn read_capped(path: &Path, max: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut out = Vec::new();
    File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

/// Scan `local/`, stream every `files` list into a new cache file and rename it into place.
fn build(
    local: &Path,
    cache: &Path,
    options: &Options,
    stamp: Stamp,
) -> Result<BuildReport, Error> {
    let mut report = BuildReport::default();

    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(local).map_err(io_err(local))? {
        let entry = entry.map_err(io_err(local))?;
        // `file_type` does not follow symlinks: a link planted among the packages is not a package.
        if entry.file_type().map_err(io_err(local))?.is_dir() {
            if let Ok(name) = entry.file_name().into_string() {
                dirs.push((name, entry.path()));
            } else {
                report.skipped_packages += 1;
            }
        }
    }
    dirs.sort();

    let mut candidates = Vec::new();
    for (dir_name, dir) in dirs {
        let package = read_capped(&dir.join("desc"), options.max_desc_bytes)
            .and_then(|d| parse::name_and_version(&d))
            .filter(|(n, v)| dir_name == format!("{n}-{v}"))
            .map(|(name, version)| PackageRef { name, version });
        match package {
            Some(package) if candidates.len() < options.max_packages => {
                candidates.push(Candidate { dir, package });
            }
            _ => report.skipped_packages += 1,
        }
    }
    candidates.sort_by(|a, b| {
        (&a.package.name, &a.package.version).cmp(&(&b.package.name, &b.package.version))
    });
    report.packages = candidates.len() as u64;

    let tmp = cache.with_extension("new");
    if let Some(parent) = cache.parent() {
        fs::create_dir_all(parent).map_err(io_err(parent))?;
    }
    let result = write_cache(&tmp, &candidates, options, stamp, &mut report)
        .and_then(|()| fs::rename(&tmp, cache).map_err(io_err(cache)));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| report)
}

fn write_cache(
    tmp: &Path,
    candidates: &[Candidate],
    options: &Options,
    stamp: Stamp,
    report: &mut BuildReport,
) -> Result<(), Error> {
    let key = RandomState::new().hash_one(0_u8);
    let file = File::create(tmp).map_err(io_err(tmp))?;
    let mut out = BufWriter::new(&file);
    let w = io_err(tmp);
    out.write_all(&[0; HEADER_WORDS * 8]).map_err(io_err(tmp))?;

    let mut entries: Vec<(u64, u32, u32)> = Vec::new();
    let mut blob_len: u64 = 0;
    for (id, candidate) in candidates.iter().enumerate() {
        let id = u32::try_from(id).map_err(|_| Error::TooLarge("packages"))?;
        let path = candidate.dir.join("files");
        let readable = fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && m.len() <= options.max_files_bytes);
        let mut files = None;
        if readable && let Ok(f) = File::open(&path) {
            files = Some(BufReader::new(f.take(options.max_files_bytes)));
        }
        let Some(mut reader) = files else {
            report.malformed_files += 1;
            continue;
        };
        let mut emitted = Vec::new();
        let read = parse::read_files(&mut reader, |p| {
            let off = u32::try_from(blob_len + emitted.len() as u64)
                .map_err(|_| Error::TooLarge("path table"))?;
            let len = u16::try_from(p.len()).map_err(|_| Error::TooLarge("path"))?;
            emitted.extend_from_slice(&len.to_le_bytes());
            emitted.extend_from_slice(p);
            entries.push((hash(key, p), off, id));
            // Flush in chunks so a huge list is never held whole.
            if emitted.len() >= 1 << 16 {
                out.write_all(&emitted).map_err(io_err(tmp))?;
                blob_len += emitted.len() as u64;
                emitted.clear();
            }
            Ok::<(), Error>(())
        })?;
        out.write_all(&emitted).map_err(io_err(tmp))?;
        blob_len += emitted.len() as u64;
        match read {
            Ok(r) if r.well_formed => report.skipped_paths += r.skipped,
            // No `%FILES%` section, or a read error mid-list: keep the package, own nothing more.
            _ => report.malformed_files += 1,
        }
    }
    drop(w);
    report.files = entries.len() as u64;

    entries.sort_unstable();
    for (h, off, pkg) in &entries {
        out.write_all(&h.to_le_bytes()).map_err(io_err(tmp))?;
        out.write_all(&off.to_le_bytes()).map_err(io_err(tmp))?;
        out.write_all(&pkg.to_le_bytes()).map_err(io_err(tmp))?;
    }
    let entries_off = HEADER_LEN + blob_len;
    let entries_n = entries.len() as u64;
    drop(entries);

    let mut table = Vec::new();
    for c in candidates {
        for s in [&c.package.name, &c.package.version] {
            let len = u16::try_from(s.len()).map_err(|_| Error::TooLarge("package field"))?;
            table.extend_from_slice(&len.to_le_bytes());
            table.extend_from_slice(s.as_bytes());
        }
    }
    out.write_all(&table).map_err(io_err(tmp))?;
    out.flush().map_err(io_err(tmp))?;
    drop(out);

    let pkgs_off = entries_off + entries_n * ENTRY_LEN;
    let header = Header {
        key,
        stamp,
        entries_off,
        entries_n,
        pkgs_off,
        pkgs_n: candidates.len() as u64,
        file_len: pkgs_off + table.len() as u64,
    };
    file.write_all_at(&header.encode(), 0)
        .map_err(io_err(tmp))?;
    file.sync_all().map_err(io_err(tmp))
}
