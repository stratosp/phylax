use std::io::Write as _;

use phylax_core::roots::Roots;

use super::*;

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tree(name: &str) -> Tree {
    let dir = std::env::temp_dir().join(format!("phylax-installed-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("var/log")).unwrap();
    Tree(dir)
}

fn add(path: &Path, text: &str) {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn line(source: &str, message: &str) -> String {
    format!("[2027-01-01T08:32:21+0000] [{source}] {message}\n")
}

#[test]
fn only_what_was_installed_since_the_start_is_named() {
    // T07: issue #137.
    let t = tree("since");
    let log = t.0.join("var/log/pacman.log");
    add(&log, &line("ALPM", "upgraded old (1-1 -> 2-1)"));
    let mut tail = LogTail::new(log.clone());
    assert_eq!(tail.installed(), Vec::<String>::new());
    for message in [
        "upgraded systemd (262-1 -> 263-1)",
        "installed fzf (0.77-1)",
        "reinstalled zsh (5.9-1)",
        "downgraded vim (9.2-1 -> 9.1-1)",
        "removed gone (1-1)",
        "transaction started",
    ] {
        add(&log, &line("ALPM", message));
    }
    add(&log, &line("ALPM-SCRIPTLET", "installed nothing (1)"));
    add(&log, &line("PACMAN", "installed nothing (1)"));
    // What a script prints is not pacman speaking.
    add(
        &log,
        &line("ALPM-SCRIPTLET", "x] [ALPM] installed nothing (1)"),
    );
    assert_eq!(tail.installed(), ["fzf", "systemd", "vim", "zsh"]);
    assert_eq!(tail.installed(), Vec::<String>::new());
}

#[test]
fn half_a_line_waits_and_a_rotated_log_is_read_from_its_start() {
    let t = tree("half");
    let log = t.0.join("var/log/pacman.log");
    let mut tail = LogTail::new(log.clone());
    assert_eq!(tail.installed(), Vec::<String>::new(), "no log yet");
    let whole = line("ALPM", "upgraded systemd (262-1 -> 263-1)");
    add(&log, &whole[..40]);
    assert_eq!(tail.installed(), Vec::<String>::new());
    add(&log, &whole[40..]);
    assert_eq!(tail.installed(), ["systemd"]);
    fs::write(&log, line("ALPM", "installed a (1-1)")).unwrap();
    assert_eq!(tail.installed(), ["a"]);
}

#[test]
fn a_foreign_package_is_never_listed_early() {
    // T10.
    let t = tree("foreign");
    let roots = Roots::under(&t.0);
    fs::create_dir_all(&roots.etc).unwrap();
    fs::write(roots.etc.join("pacman.conf"), "[options]\n[core]\n").unwrap();
    let db = roots.var.join("lib/pacman/sync");
    fs::create_dir_all(&db).unwrap();
    // An uncompressed tar with one empty member: the reader takes names from the paths.
    let mut header = [0_u8; 512];
    let member = b"systemd-263-1/desc";
    header[..member.len()].copy_from_slice(member);
    header[124..135].copy_from_slice(b"00000000000");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    fs::write(db.join("core.db"), [&header[..], &[0; 1024]].concat()).unwrap();
    let sync = SyncDatabases::load(&roots).unwrap();

    let installed = [("systemd", "263-1"), ("from-aur", "1-1"), ("other", "1-1")];
    let names = ["from-aur".to_owned(), "systemd".to_owned()];
    let listed = from_repositories(&names, installed, &sync);
    assert_eq!(
        listed,
        [PackageRef {
            name: "systemd".into(),
            version: "263-1".into()
        }]
    );
}
