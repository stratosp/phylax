//! Verifying installed files against pacman's records (#55; T18, T22). Everything is built in
//! a temporary directory.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use phylax_core::roots::Roots;
use phylax_pkgtrust::verify::{Verdict, Verifier};
use phylax_pkgtrust::{Options, PackageIndex};
use sha2::{Digest, Sha256};

struct Tree {
    dir: PathBuf,
    roots: Roots,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn hex(content: &str) -> String {
    Sha256::digest(content.as_bytes())
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn line(path: &str, content: &str) -> String {
    let hash = hex(content);
    format!(
        "./{path} time=1.0 size={} md5digest=00 sha256digest={hash}\n",
        content.len()
    )
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylax-verify-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/lib/pacman/local")).unwrap();
        fs::create_dir_all(dir.join("var/lib/phylax")).unwrap();
        let roots = Roots::under(&dir);
        Self { dir, roots }
    }

    fn file(&self, path: &str, content: &str, mode: u32) {
        let p = self.dir.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn package(&self, name: &str, files: &str, mtree: Option<&str>) {
        let dir = self.dir.join(format!("var/lib/pacman/local/{name}-1-1"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n\n"),
        )
        .unwrap();
        fs::write(dir.join("files"), files).unwrap();
        if let Some(mtree) = mtree {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            gz.write_all(mtree.as_bytes()).unwrap();
            fs::write(dir.join("mtree"), gz.finish().unwrap()).unwrap();
        }
    }

    fn index(&self) -> PackageIndex {
        PackageIndex::open_with(&self.roots, &Options::default()).unwrap()
    }

    /// A package `tool` with a program, a link, a configuration file and an MD5-only file.
    fn tool(&self) {
        // Owned by whoever runs the tests, as installed files are by root.
        let me = fs::metadata(&self.dir).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        let mtree = format!(
            "#mtree\n/set type=file uid={uid} gid={gid} mode=644\n./etc time=1.0 mode=755 type=dir\n{}\
             ./usr/bin/tool time=1.0 mode=755 size=7 sha256digest={}\n\
             ./usr/bin/t time=1.0 mode=777 type=link link=tool\n\
             {}./usr/share/old time=1.0 size=3 md5digest=00\n{}",
            line("etc/tool.conf", "a=1\n"),
            hex("program"),
            line("usr/share/with\\040space", "x"),
            line("usr/share/gone", "x"),
        );
        self.package(
            "tool",
            "%FILES%\netc/\netc/tool.conf\nusr/bin/tool\nusr/bin/t\nusr/share/old\n\
             usr/share/with space\nusr/share/gone\n\n%BACKUP%\netc/tool.conf\t0123\n",
            Some(&mtree),
        );
        self.file("etc/tool.conf", "a=1\n", 0o644);
        self.file("usr/bin/tool", "program", 0o755);
        symlink("tool", self.dir.join("usr/bin/t")).unwrap();
        self.file("usr/share/old", "old", 0o644);
        self.file("usr/share/with space", "x", 0o644);
    }
}

fn check(t: &Tree, path: &str) -> Verdict {
    let index = t.index();
    Verifier::new(&t.roots, &index)
        .verify(Path::new(path))
        .unwrap()
}

#[test]
fn what_is_as_installed_matches() {
    let t = Tree::new();
    t.tool();
    for path in [
        "/usr/bin/tool",
        "/usr/bin/t",
        "/etc/tool.conf",
        "/usr/share/with space",
    ] {
        assert_eq!(check(&t, path), Verdict::Match, "{path}");
    }
}

#[test]
fn changed_content_mode_or_link_is_modified() {
    let t = Tree::new();
    t.tool();
    // Same size, so only the hash tells.
    t.file("usr/bin/tool", "PROGRAM", 0o755);
    assert_eq!(check(&t, "/usr/bin/tool"), Verdict::Modified);
    t.file("usr/bin/tool", "program", 0o4755);
    assert_eq!(check(&t, "/usr/bin/tool"), Verdict::Modified);
    fs::remove_file(t.dir.join("usr/bin/t")).unwrap();
    symlink("/tmp/evil", t.dir.join("usr/bin/t")).unwrap();
    assert_eq!(check(&t, "/usr/bin/t"), Verdict::Modified);
    // A link where a file was is not followed.
    fs::remove_file(t.dir.join("usr/bin/tool")).unwrap();
    symlink("t", t.dir.join("usr/bin/tool")).unwrap();
    assert_eq!(check(&t, "/usr/bin/tool"), Verdict::Modified);
}

#[test]
fn an_edited_configuration_file_is_backup_not_modified() {
    let t = Tree::new();
    t.tool();
    t.file("etc/tool.conf", "a=2\n", 0o644);
    assert_eq!(check(&t, "/etc/tool.conf"), Verdict::Backup);
}

#[test]
fn what_cannot_be_checked_is_never_a_match() {
    let t = Tree::new();
    t.tool();
    assert_eq!(check(&t, "/usr/share/old"), Verdict::NoChecksum, "md5 only");
    assert_eq!(check(&t, "/usr/share/gone"), Verdict::Missing);
    assert_eq!(check(&t, "/usr/bin/other"), Verdict::NotOwned);
    assert_eq!(check(&t, "usr/bin/tool"), Verdict::NotOwned, "relative");

    t.package("bare", "%FILES%\nusr/bin/bare\n", None);
    t.file("usr/bin/bare", "x", 0o755);
    assert_eq!(check(&t, "/usr/bin/bare"), Verdict::NoChecksum);

    // A list cut off in the middle proves nothing.
    let mtree = t.dir.join("var/lib/pacman/local/tool-1-1/mtree");
    let bytes = fs::read(&mtree).unwrap();
    fs::write(&mtree, &bytes[..bytes.len() - 10]).unwrap();
    assert_eq!(check(&t, "/usr/bin/tool"), Verdict::NoChecksum);
}

#[test]
fn a_file_over_the_limit_is_not_read_and_not_trusted() {
    let t = Tree::new();
    t.tool();
    let index = t.index();
    let mut verifier = Verifier::new(&t.roots, &index);
    verifier.max_file_bytes = 6;
    assert_eq!(
        verifier.verify(Path::new("/usr/bin/tool")).unwrap(),
        Verdict::NoChecksum
    );
}

#[test]
fn many_paths_are_answered_in_order() {
    let t = Tree::new();
    t.tool();
    let index = t.index();
    let paths: Vec<PathBuf> = ["/usr/bin/tool", "/nothing", "/usr/share/gone"]
        .iter()
        .map(PathBuf::from)
        .collect();
    assert_eq!(
        Verifier::new(&t.roots, &index).verify_all(&paths).unwrap(),
        [Verdict::Match, Verdict::NotOwned, Verdict::Missing]
    );
}

#[test]
fn a_change_of_owner_is_modified() {
    let t = Tree::new();
    t.tool();
    let mtree = format!(
        "#mtree\n/set type=file uid=4242 mode=755\n{}",
        line("usr/bin/tool", "program")
    );
    t.package("tool", "%FILES%\nusr/bin/tool\n", Some(&mtree));
    assert_eq!(check(&t, "/usr/bin/tool"), Verdict::Modified);
}

#[test]
fn trusted_programs_are_unmodified_executables_of_the_right_owner() {
    let t = Tree::new();
    t.tool();
    let index = t.index();
    let mut verifier = Verifier::new(&t.roots, &index);
    let tool = index.packages()[0].clone();
    verifier.trusted_uid = fs::metadata(&t.dir).unwrap().uid();
    assert_eq!(
        verifier.trusted_programs(&tool),
        [PathBuf::from("/usr/bin/tool")]
    );
    verifier.trusted_uid += 1;
    assert_eq!(verifier.trusted_programs(&tool), Vec::<PathBuf>::new());
    verifier.trusted_uid -= 1;
    t.file("usr/bin/tool", "PROGRAM", 0o755);
    assert_eq!(verifier.trusted_programs(&tool), Vec::<PathBuf>::new());
}
