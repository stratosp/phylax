//! Tests of how `phylaxd` starts and refuses to start. None of these reach the message bus:
//! every case fails (or exits) before connecting, so no session bus is needed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A fresh temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylaxd-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn phylaxd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_phylaxd"))
        .args(args)
        .output()
        .expect("run phylaxd")
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

#[test]
fn a_missing_state_directory_is_a_clear_error() {
    let root = fixture("default");
    let missing = std::env::temp_dir().join(format!("phylaxd-missing-{}", std::process::id()));
    let o = phylaxd(&[
        "--session-bus",
        "--roots",
        root.to_str().unwrap(),
        "--state-dir",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stderr(&o).contains(missing.to_str().unwrap()),
        "{}",
        stderr(&o)
    );
    assert!(
        !missing.exists(),
        "the daemon does not create the state directory"
    );
}

#[test]
fn an_invalid_config_refuses_to_start_and_names_the_key() {
    let state = TempDir::new("badconf");
    let root = fixture("bad-config");
    let o = phylaxd(&[
        "--session-bus",
        "--roots",
        root.to_str().unwrap(),
        "--state-dir",
        state.0.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stderr(&o).contains("behavior"), "{}", stderr(&o));
    assert!(
        fs::read_dir(&state.0).unwrap().next().is_none(),
        "nothing is written when the configuration is rejected"
    );
}

#[test]
fn an_explicit_config_path_wins_over_the_roots_default() {
    let state = TempDir::new("conf-path");
    let root = fixture("default");
    let bad = fixture("bad-config").join("etc/phylax/phylax.toml");
    let o = phylaxd(&[
        "--session-bus",
        "--roots",
        root.to_str().unwrap(),
        "--config",
        bad.to_str().unwrap(),
        "--state-dir",
        state.0.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stderr(&o).contains("behavior"), "{}", stderr(&o));
}

#[test]
fn usage_errors_exit_2_and_help_exits_0() {
    assert_eq!(phylaxd(&["--no-such-flag"]).status.code(), Some(2));
    let h = phylaxd(&["--help"]);
    assert_eq!(h.status.code(), Some(0));
    let help = String::from_utf8(h.stdout).unwrap();
    for flag in ["--config", "--state-dir", "--session-bus"] {
        assert!(help.contains(flag), "help mentions {flag}: {help}");
    }
    for hidden in ["--roots", "--interval-secs"] {
        assert!(!help.contains(hidden), "{hidden} is hidden: {help}");
    }
    let v = phylaxd(&["--version"]);
    assert_eq!(v.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(v.stdout).unwrap(),
        format!("phylaxd {}\n", env!("CARGO_PKG_VERSION"))
    );
}
