//! End-to-end tests of the `phylax-monitor` binary in `--local` mode, against fixture roots.
//!
//! The hidden `--roots <dir>` flag points the in-process checks (and the configuration
//! lookup) at a fixture tree, so nothing here reads the host's `/sys` or `/etc`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn phylax(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
        .args(args)
        // A stray terminal setting must not change what the tests see.
        .env_remove("NO_COLOR")
        .output()
        .expect("run phylax")
}

fn local(command: &str, fixture_name: &str, extra: &[&str]) -> Output {
    let root = fixture(fixture_name);
    let mut args = vec![command, "--local", "--roots", root.to_str().unwrap()];
    args.extend_from_slice(extra);
    phylax(&args)
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exited normally")
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(o)).expect("stdout is JSON")
}

#[test]
fn green_posture_leads_with_the_plain_language_summary_and_exits_0() {
    let o = local("posture", "secure-boot-on", &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.starts_with(
            "[green  ] Secure Boot: Only software signed by trusted keys can run at startup.\n"
        ),
        "{out}"
    );
    assert!(
        out.contains("\n          Secure Boot is enabled\n"),
        "{out}"
    );
    assert!(
        !out.contains('\x1b'),
        "no colour when stdout is not a terminal: {out:?}"
    );
    assert_eq!(stderr(&o), "", "no notice for an explicit --local");
}

#[test]
fn amber_posture_shows_the_fix_and_still_exits_0() {
    let o = local("posture", "secure-boot-off", &[]);
    assert_eq!(code(&o), 0);
    let out = stdout(&o);
    assert!(
        out.starts_with("[amber  ] Secure Boot: Secure Boot is off"),
        "{out}"
    );
    assert!(out.contains("          fix: Enrol your own keys"), "{out}");
}

#[test]
fn info_posture_exits_0() {
    let o = local("posture", "legacy-bios", &[]);
    assert_eq!(code(&o), 0);
    assert!(
        stdout(&o).starts_with("[info   ] Secure Boot:"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn an_undeterminable_check_exits_3() {
    let o = local("posture", "secure-boot-unreadable", &[]);
    assert_eq!(code(&o), 3);
    assert!(
        stdout(&o).starts_with("[unknown] Secure Boot:"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn posture_json_is_machine_readable() {
    let o = local("posture", "secure-boot-off", &["--json"]);
    assert_eq!(code(&o), 0);
    let v = json(&o);
    assert_eq!(v["source"], "local");
    let item = &v["items"][0];
    assert_eq!(item["id"], "secure-boot");
    assert_eq!(item["title"], "Secure Boot");
    assert_eq!(item["status"], "amber");
    assert!(
        item["summary"]
            .as_str()
            .unwrap()
            .contains("Secure Boot is off")
    );
    assert!(item["fix"].as_str().unwrap().contains("sbctl"));

    let green = json(&local("posture", "secure-boot-on", &["--json"]));
    assert!(
        green["items"][0]["fix"].is_null(),
        "no fix is null, not an empty string"
    );
}

#[test]
fn flags_work_before_or_after_the_command() {
    let root = fixture("secure-boot-on");
    let root = root.to_str().unwrap();
    let a = phylax(&["--local", "--json", "--roots", root, "posture"]);
    let b = phylax(&["posture", "--local", "--json", "--roots", root]);
    assert_eq!(stdout(&a), stdout(&b));
    assert_eq!(code(&a), 0);
}

#[test]
fn status_in_local_mode_says_the_daemon_is_not_involved() {
    let o = local("status", "with-config", &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("not running"), "{out}");
    assert!(out.contains("Protection:"), "{out}");
    assert!(out.contains("off"), "{out}");
    assert!(
        out.contains("posture off"),
        "config from the fixture: {out}"
    );
    assert!(
        out.contains("behaviour on"),
        "config from the fixture: {out}"
    );
    assert!(out.contains("Last posture run:  never"), "{out}");
}

#[test]
fn status_json_in_local_mode() {
    let v = json(&local("status", "with-config", &["--json"]));
    assert_eq!(v["source"], "local");
    assert_eq!(v["protection_mode"], "off");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["modules"]["posture"], false);
    assert_eq!(v["modules"]["behaviour"], true);
    assert_eq!(v["modules"]["persistence"], true);
    assert!(v["last_posture_run"].is_null(), "never is null");
}

#[test]
fn a_broken_config_warns_and_falls_back_to_defaults() {
    let o = local("status", "bad-config", &["--json"]);
    assert_eq!(code(&o), 0);
    assert!(
        stderr(&o).contains("default configuration"),
        "{}",
        stderr(&o)
    );
    assert!(
        stderr(&o).contains("behavior"),
        "names the bad key: {}",
        stderr(&o)
    );
    let v = json(&o);
    assert_eq!(v["modules"]["behaviour"], false, "defaults apply");
    assert_eq!(v["modules"]["posture"], true);
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(code(&phylax(&["frobnicate"])), 2);
    assert_eq!(code(&phylax(&["posture", "--no-such-flag"])), 2);
    assert_eq!(code(&phylax(&["posture", "--local", "--session-bus"])), 2);
}

#[test]
fn version_and_help_exit_0() {
    let v = phylax(&["--version"]);
    assert_eq!(code(&v), 0);
    assert_eq!(
        stdout(&v),
        format!("phylax-monitor {}\n", env!("CARGO_PKG_VERSION"))
    );
    let h = phylax(&["--help"]);
    assert_eq!(code(&h), 0);
    let help = stdout(&h);
    for word in ["status", "posture", "--local", "--json", "--session-bus"] {
        assert!(help.contains(word), "help mentions {word}: {help}");
    }
    assert!(!help.contains("--roots"), "--roots is hidden: {help}");
    assert_eq!(code(&phylax(&[])), 0, "no arguments prints the help");
}

#[test]
fn posture_json_carries_each_checks_references_and_the_asd_section() {
    let o = local("posture", "secure-boot-on", &["--json"]);
    let v = json(&o);
    let sb = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "secure-boot")
        .expect("secure-boot item");
    assert!(
        sb["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "ism" && r["id"] == "ISM-1745"),
        "{sb}"
    );
    assert!(v["asd_hardening"].is_array());
}

#[test]
fn posture_asd_prints_coverage_without_reading_the_host() {
    let o = local("posture", "secure-boot-on", &["--asd"]);
    assert!(stdout(&o).contains("ASD hardening") || stdout(&o).contains("No ASD hardening"));
    assert!(!stdout(&o).to_lowercase().contains("complian"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}
