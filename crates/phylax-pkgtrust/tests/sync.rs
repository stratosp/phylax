//! Tests for the sync-database reader (#54; threats T10, T22). Fixtures are copied to a
//! temporary directory, so nothing reads the host's `/etc` or `/var`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use phylax_core::roots::Roots;
use phylax_pkgtrust::{PackageIndex, ProblemKind, SyncDatabases, SyncOptions};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sync")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

struct Sandbox {
    dir: PathBuf,
    roots: Roots,
}

impl Sandbox {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("phylax-sync-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        copy_tree(&fixtures(), &dir);
        Self {
            roots: Roots::under(&dir),
            dir,
        }
    }

    fn db(&self, repo: &str) -> PathBuf {
        self.roots.var.join(format!("lib/pacman/sync/{repo}.db"))
    }

    fn load(&self) -> SyncDatabases {
        SyncDatabases::load(&self.roots).unwrap()
    }

    fn problem(&self, repo: &str) -> Option<ProblemKind> {
        self.load()
            .problems()
            .iter()
            .find(|p| p.repository == repo)
            .map(|p| p.kind)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A tar header for a regular file or a record.
fn header(name: &str, size: u64, kind: u8) -> [u8; 512] {
    let mut h = [0_u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

/// An archive of one good package followed by `tail`.
fn with_tail(tail: &[u8]) -> Vec<u8> {
    let mut tar = header("good-1-1/desc", 0, b'0').to_vec();
    tar.extend_from_slice(tail);
    gzip(&tar)
}

#[test]
fn reads_gzip_and_zstd_databases_named_in_pacman_conf() {
    let sb = Sandbox::new();
    let db = sb.load();
    assert_eq!(db.problems(), []);
    assert_eq!(db.repositories(), ["cachyos-v3", "core"]);
    assert!(!db.is_foreign("filesystem"), "gzip");
    assert!(!db.is_foreign("linux-cachyos"), "zstd");
    assert_eq!(db.lookup("gtk3").unwrap().version, "1:3.24.51-1");
    let long = format!("a-very-long-package-name-{}", "x".repeat(90));
    assert!(!db.is_foreign(&long), "pax long name");
    assert_eq!(db.package_count(), 5);
}

#[test]
fn a_local_package_in_no_database_is_foreign() {
    let sb = Sandbox::new();
    let db = sb.load();
    let local = PackageIndex::open(&sb.roots).unwrap();
    assert!(local.is_installed("my-aur-helper") && local.is_installed("bash"));
    assert!(db.is_foreign("my-aur-helper"));
    assert!(!db.is_foreign("bash"));
}

#[test]
fn the_first_configured_repository_wins_and_the_version_does_not_matter() {
    // Local bash is 5.3.3-1; the first repository offers a newer release: still not foreign.
    let db = Sandbox::new().load();
    let bash = db.lookup("bash").unwrap();
    assert_eq!((bash.repository, bash.version), ("cachyos-v3", "5.3.3-1.1"));
}

#[test]
fn a_database_of_a_removed_repository_is_ignored() {
    let sb = Sandbox::new();
    assert!(sb.db("old-repo").is_file());
    assert!(sb.load().is_foreign("removed-repo-tool"));
}

#[test]
fn a_truncated_database_is_reported_and_the_others_still_count() {
    let sb = Sandbox::new();
    fs::copy(fixtures().join("truncated.db"), sb.db("core")).unwrap();
    assert_eq!(sb.problem("core"), Some(ProblemKind::Truncated));
    assert!(!sb.load().is_foreign("linux-cachyos"));
}

#[test]
fn every_truncation_point_is_handled() {
    let sb = Sandbox::new();
    for repo in ["core", "cachyos-v3"] {
        let whole = fs::read(sb.db(repo)).unwrap();
        for cut in (0..whole.len()).step_by(7) {
            fs::write(sb.db(repo), &whole[..cut]).unwrap();
            assert!(sb.problem(repo).is_some(), "{repo} cut at {cut}");
        }
        fs::write(sb.db(repo), whole).unwrap();
    }
}

#[test]
fn hostile_entries_are_refused_without_panic() {
    let sb = Sandbox::new();
    let cases: [(&str, Vec<u8>, ProblemKind); 5] = [
        (
            "a huge claimed size",
            with_tail(&header("big-1-1/desc", 0o7_777_777_777, b'0')),
            ProblemKind::TooLarge,
        ),
        (
            "a huge long-name record",
            with_tail(&header("x", 1 << 20, b'L')),
            ProblemKind::TooLarge,
        ),
        (
            "a bad checksum",
            with_tail(&{
                let mut h = header("bad-1-1/desc", 0, b'0');
                h[0] = b'c';
                h
            }),
            ProblemKind::Malformed,
        ),
        (
            "a broken pax record",
            with_tail(&[header("p", 8, b'x').as_slice(), &[b'9'; 512]].concat()),
            ProblemKind::Malformed,
        ),
        ("no end marker", with_tail(&[]), ProblemKind::Truncated),
    ];
    for (what, bytes, kind) in cases {
        fs::write(sb.db("core"), bytes).unwrap();
        assert_eq!(sb.problem("core"), Some(kind), "{what}");
        assert!(
            !sb.load().is_foreign("good"),
            "{what}: read before the damage"
        );
    }
}

#[test]
fn odd_entry_names_add_nothing() {
    let sb = Sandbox::new();
    let mut tar = Vec::new();
    for name in [
        "desc",
        "a/desc",
        "a-1/desc",
        "-1-1/desc",
        "../x-1-1/desc",
        "d/e-1-1/desc",
        "ok-1-1/files",
    ] {
        tar.extend_from_slice(&header(name, 0, b'0'));
    }
    tar.extend_from_slice(&[0; 1024]);
    fs::write(sb.db("core"), gzip(&tar)).unwrap();
    let db = sb.load();
    assert_eq!(db.problems(), []);
    assert_eq!(db.package_count(), 3, "only cachyos-v3's");
}

#[test]
fn limits_are_enforced() {
    let sb = Sandbox::new();
    for options in [
        SyncOptions {
            max_db_bytes: 16,
            ..SyncOptions::default()
        },
        SyncOptions {
            max_unpacked_bytes: 1024,
            ..SyncOptions::default()
        },
        SyncOptions {
            max_packages: 1,
            ..SyncOptions::default()
        },
    ] {
        let db = SyncDatabases::load_with(&sb.roots, options).unwrap();
        assert!(
            db.problems()
                .iter()
                .any(|p| p.kind == ProblemKind::TooLarge),
            "{options:?}: {:?}",
            db.problems()
        );
    }
}

#[test]
fn missing_and_unknown_databases_are_reported() {
    let sb = Sandbox::new();
    fs::remove_file(sb.db("core")).unwrap();
    assert_eq!(sb.problem("core"), Some(ProblemKind::Missing));
    fs::write(sb.db("core"), b"\xfd7zXZ\0nonsense").unwrap();
    assert_eq!(
        sb.problem("core"),
        Some(ProblemKind::UnsupportedCompression)
    );
    fs::remove_file(sb.db("core")).unwrap();
    fs::create_dir(sb.db("core")).unwrap();
    assert_eq!(sb.problem("core"), Some(ProblemKind::Unreadable));
}

#[test]
fn includes_may_use_wildcards_and_cannot_loop() {
    let sb = Sandbox::new();
    fs::write(
        sb.roots.etc.join("pacman.conf"),
        "[options]\nInclude = /etc/pacman.d/*.conf\nInclude = /etc/pacman.conf\n[core]\n",
    )
    .unwrap();
    assert_eq!(sb.load().repositories(), ["cachyos-v3", "core"]);
}

#[test]
fn without_pacman_conf_loading_fails() {
    let sb = Sandbox::new();
    fs::remove_file(sb.roots.etc.join("pacman.conf")).unwrap();
    assert!(SyncDatabases::load(&sb.roots).is_err());
}

#[test]
fn refresh_reloads_only_after_a_change() {
    let sb = Sandbox::new();
    let mut db = sb.load();
    assert!(!db.refresh().unwrap());
    let mut tar = header("fresh-1-1/desc", 0, b'0').to_vec();
    tar.extend_from_slice(&[0; 1024]);
    fs::write(sb.db("core"), gzip(&tar)).unwrap();
    assert!(db.refresh().unwrap());
    assert!(!db.is_foreign("fresh"));
    assert!(db.is_foreign("filesystem"));
}
