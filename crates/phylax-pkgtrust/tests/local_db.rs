//! Tests for the pacman local-database index (#53, threat T22).
//!
//! Every test copies a fixture tree into a fresh temporary directory and points a `Roots`
//! at it, so nothing reads the host's `/var`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use phylax_core::roots::Roots;
use phylax_pkgtrust::{Error, Options, PackageIndex};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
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
    fn new(fixture_name: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("phylax-pkgtrust-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        copy_tree(&fixture(fixture_name), &dir);
        let roots = Roots::under(&dir);
        let sb = Self { dir, roots };
        sb.set_local_mtime(1_000);
        sb
    }

    fn local(&self) -> PathBuf {
        self.roots.var.join("lib/pacman/local")
    }

    /// Pin the mtime of `local/` so tests do not depend on timestamp granularity.
    fn set_local_mtime(&self, secs: u64) {
        let f = fs::File::open(self.local()).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    fn add_package(&self, dir: &str, name: &str, version: &str, files: &[&str]) {
        let d = self.local().join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n{version}\n\n"),
        )
        .unwrap();
        let mut body = String::from("%FILES%\n");
        for f in files {
            body.push_str(f);
            body.push('\n');
        }
        fs::write(d.join("files"), body).unwrap();
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn names(owners: &[phylax_pkgtrust::PackageRef]) -> Vec<&str> {
    owners.iter().map(|p| p.name.as_str()).collect()
}

#[test]
fn finds_the_owner_of_a_file() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    let bash = idx.owner_of(Path::new("/usr/bin/bash")).unwrap();
    assert_eq!(bash.name, "bash");
    assert_eq!(bash.version, "5.2.037-2");
    assert_eq!(
        idx.owner_of(Path::new("/etc/bash.bashrc")).unwrap().name,
        "bash"
    );
    assert_eq!(
        idx.owner_of(Path::new("/usr/lib/systemd/system/sshd.service"))
            .unwrap()
            .name,
        "openssh"
    );
}

#[test]
fn unowned_files_have_no_owner() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert!(
        idx.owner_of(Path::new("/home/user/.config/autostart/x.desktop"))
            .is_none()
    );
    assert!(idx.owner_of(Path::new("/usr/bin/bas")).is_none());
    assert!(idx.owner_of(Path::new("/usr/bin/bashh")).is_none());
}

#[test]
fn directories_are_owned_with_or_without_a_trailing_slash() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert_eq!(
        idx.owner_of(Path::new("/usr/share/doc/bash")).unwrap().name,
        "bash"
    );
    assert_eq!(
        idx.owner_of(Path::new("/usr/share/doc/bash/"))
            .unwrap()
            .name,
        "bash"
    );
    assert_eq!(names(&idx.owners_of(Path::new("/etc/ssh"))), ["openssh"]);
}

#[test]
fn a_path_owned_by_two_packages_lists_both_in_name_order() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    let shared = idx.owners_of(Path::new("/usr/lib/shared-plugin.so"));
    assert_eq!(names(&shared), ["libbar", "libfoo"]);
    assert_eq!(
        idx.owner_of(Path::new("/usr/lib/shared-plugin.so"))
            .unwrap()
            .name,
        "libbar"
    );
    // `/usr` itself is shared by many packages.
    assert!(idx.owners_of(Path::new("/usr")).len() >= 5);
}

#[test]
fn query_paths_are_normalised() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    for p in ["/usr//bin/bash", "/usr/./bin/bash", "//usr/bin/bash/"] {
        assert_eq!(idx.owner_of(Path::new(p)).unwrap().name, "bash", "{p}");
    }
    // Relative paths and `..` are refused rather than resolved lexically (symlinks).
    assert!(idx.owner_of(Path::new("usr/bin/bash")).is_none());
    assert!(idx.owner_of(Path::new("/usr/lib/../bin/bash")).is_none());
    assert!(idx.owner_of(Path::new("")).is_none());
}

#[test]
fn is_installed_and_packages() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert!(idx.is_installed("bash"));
    assert!(
        idx.is_installed("broken"),
        "a package with a bad files list is still installed"
    );
    assert!(idx.is_installed("meta"));
    assert!(
        !idx.is_installed("nodesc"),
        "no desc, so not a usable package"
    );
    assert!(!idx.is_installed("bas"));
    let all: Vec<_> = idx.packages().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        all,
        [
            "bash", "broken", "hostile", "libbar", "libfoo", "meta", "openssh"
        ]
    );
}

#[test]
fn malformed_input_is_skipped_and_counted_without_panicking() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    let report = idx.build_report().expect("first open builds the index");
    assert_eq!(report.packages, 7);
    assert_eq!(
        report.skipped_packages, 2,
        "nodesc (no desc) and liar (name mismatch)"
    );
    assert_eq!(
        report.malformed_files, 2,
        "broken (garbage) and meta (no files file)"
    );
    assert_eq!(
        report.skipped_paths, 4,
        "`..`, absolute and NUL entries in hostile"
    );
    // The directory name lied about the package, so its claim is ignored.
    assert!(idx.owner_of(Path::new("/usr/bin/liar")).is_none());
    // Traversal and absolute entries never become owned paths.
    assert!(idx.owner_of(Path::new("/etc/passwd")).is_none());
    assert!(idx.owner_of(Path::new("/escape")).is_none());
    assert!(idx.owner_of(Path::new("/absolute/path")).is_none());
    // Odd but harmless entries are normalised.
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/dot")).unwrap().name,
        "hostile"
    );
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/double")).unwrap().name,
        "hostile"
    );
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/ok")).unwrap().name,
        "hostile"
    );
}

#[test]
fn backup_entries_do_not_become_extra_files() {
    let sb = Sandbox::new("basic");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    // The %BACKUP% line is "etc/bash.bashrc<TAB>md5": the path part is already in %FILES%.
    assert!(
        idx.owner_of(Path::new(
            "/etc/bash.bashrc\t0123456789abcdef0123456789abcdef"
        ))
        .is_none()
    );
    assert_eq!(
        idx.owner_of(Path::new("/etc/bash.bashrc")).unwrap().name,
        "bash"
    );
}

#[test]
fn an_empty_database_gives_an_empty_index() {
    let sb = Sandbox::new("empty");
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert_eq!(idx.packages().len(), 0);
    assert!(idx.owner_of(Path::new("/usr/bin/bash")).is_none());
    assert!(!idx.is_installed("bash"));
}

#[test]
fn a_missing_database_is_an_error_not_a_panic() {
    let dir = std::env::temp_dir().join(format!("phylax-pkgtrust-missing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let err = PackageIndex::open(&Roots::under(&dir)).unwrap_err();
    assert!(matches!(err, Error::NoDatabase(_)), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_index_is_cached_and_reused() {
    let sb = Sandbox::new("basic");
    let first = PackageIndex::open(&sb.roots).unwrap();
    assert!(first.build_report().is_some());
    drop(first);
    let second = PackageIndex::open(&sb.roots).unwrap();
    assert!(
        second.build_report().is_none(),
        "unchanged database: loaded, not rebuilt"
    );
    assert_eq!(
        second.owner_of(Path::new("/usr/bin/bash")).unwrap().name,
        "bash"
    );
}

#[test]
fn refresh_rebuilds_only_after_the_database_changes() {
    let sb = Sandbox::new("basic");
    let mut idx = PackageIndex::open(&sb.roots).unwrap();
    assert!(!idx.refresh().unwrap(), "nothing changed");
    assert!(idx.owner_of(Path::new("/usr/bin/newtool")).is_none());

    sb.add_package(
        "newtool-1.0-1",
        "newtool",
        "1.0-1",
        &["usr/", "usr/bin/", "usr/bin/newtool"],
    );
    sb.set_local_mtime(2_000);
    assert!(idx.refresh().unwrap(), "a package was added");
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/newtool")).unwrap().name,
        "newtool"
    );
    assert!(idx.is_installed("newtool"));
    assert!(!idx.refresh().unwrap());

    // An upgrade replaces the directory: the old owner and version go away.
    fs::remove_dir_all(sb.local().join("newtool-1.0-1")).unwrap();
    sb.add_package(
        "newtool-1.1-1",
        "newtool",
        "1.1-1",
        &["usr/", "usr/bin/", "usr/bin/newtool2"],
    );
    sb.set_local_mtime(3_000);
    assert!(idx.refresh().unwrap());
    assert!(idx.owner_of(Path::new("/usr/bin/newtool")).is_none());
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/newtool2"))
            .unwrap()
            .version,
        "1.1-1"
    );
}

#[test]
fn a_changed_database_is_noticed_when_the_index_is_reopened() {
    let sb = Sandbox::new("basic");
    drop(PackageIndex::open(&sb.roots).unwrap());
    sb.add_package("newtool-1.0-1", "newtool", "1.0-1", &["usr/bin/newtool"]);
    sb.set_local_mtime(2_000);
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert!(idx.build_report().is_some());
    assert!(idx.is_installed("newtool"));
}

#[test]
fn a_corrupt_or_truncated_cache_is_rebuilt() {
    let sb = Sandbox::new("basic");
    let opts = Options::default();
    drop(PackageIndex::open(&sb.roots).unwrap());
    let cache = opts.cache_path(&sb.roots);
    let bytes = fs::read(&cache).unwrap();
    for len in [0, 7, 40, bytes.len() / 2, bytes.len() - 1] {
        fs::write(&cache, &bytes[..len]).unwrap();
        let idx = PackageIndex::open(&sb.roots).unwrap();
        assert!(idx.build_report().is_some(), "truncated to {len}");
        assert_eq!(
            idx.owner_of(Path::new("/usr/bin/bash")).unwrap().name,
            "bash"
        );
    }
    // Garbage that keeps the right length.
    let mut garbled = bytes.clone();
    for b in garbled.iter_mut().skip(16) {
        *b ^= 0xa5;
    }
    fs::write(&cache, &garbled).unwrap();
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert_eq!(
        idx.owner_of(Path::new("/usr/bin/bash")).unwrap().name,
        "bash"
    );
    assert!(idx.owner_of(Path::new("/usr/bin/nothing")).is_none());
}

#[test]
fn oversized_files_lists_are_refused_not_read() {
    let sb = Sandbox::new("basic");
    let opts = Options {
        max_files_bytes: 64,
        ..Options::default()
    };
    let idx = PackageIndex::open_with(&sb.roots, &opts).unwrap();
    // bash's list is larger than 64 bytes, so it is installed but owns nothing.
    assert!(idx.is_installed("bash"));
    assert!(idx.owner_of(Path::new("/usr/bin/bash")).is_none());
    assert!(idx.build_report().unwrap().malformed_files >= 1);
}

#[test]
fn a_symlinked_package_directory_is_not_followed() {
    let sb = Sandbox::new("basic");
    std::os::unix::fs::symlink("/etc", sb.local().join("evil-1.0-1")).unwrap();
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert!(!idx.is_installed("evil"));
}

#[test]
fn random_and_hostile_lists_never_panic_or_hang() {
    let sb = Sandbox::new("empty");
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..40_u32 {
        let mut body = if round % 2 == 0 {
            b"%FILES%\n".to_vec()
        } else {
            Vec::new()
        };
        for _ in 0..2_000 {
            let r = next();
            match r % 8 {
                0 => body.extend_from_slice(b"\n"),
                1 => body.extend_from_slice(b"%FILES%\n"),
                2 => body.extend_from_slice(b"%BACKUP%\n"),
                3 => body.extend(std::iter::repeat_n(b'a', 9_000)),
                4 => body.extend_from_slice(b"../../..//./\n"),
                _ => body.extend((0..(r >> 40) % 40).map(|i| (next() >> (i % 7)).to_le_bytes()[0])),
            }
        }
        let d = sb.local().join(format!("fuzz{round}-1-1"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("desc"),
            format!("%NAME%\nfuzz{round}\n\n%VERSION%\n1-1\n\n"),
        )
        .unwrap();
        fs::write(d.join("files"), body).unwrap();
    }
    sb.set_local_mtime(5_000);
    let idx = PackageIndex::open(&sb.roots).unwrap();
    assert_eq!(idx.packages().len(), 40);
    assert!(idx.owner_of(Path::new("/etc/passwd")).is_none());
}
