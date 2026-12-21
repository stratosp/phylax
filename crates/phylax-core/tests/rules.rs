//! Tests for the rules engine (#57, threats T20 and T22): every shipped rule fires on its
//! fixture, a package's own unit fires nothing, and the loader survives bad rule files.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use phylax_core::Severity;
use phylax_core::paths::Tier;
use phylax_core::rules::{Change, Entry, Rules};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rules")
            .join(name),
    )
    .unwrap()
}

fn shipped() -> Rules {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/persistence");
    let (rules, report) = Rules::load_dirs(&dir, Path::new("/nonexistent-phylax-local"));
    assert_eq!(report.problems, [], "the shipped rules must load cleanly");
    assert_eq!(report.loaded, 10);
    rules
}

fn ids(rules: &Rules, e: &Entry) -> Vec<String> {
    rules.evaluate(e).into_iter().map(|f| f.rule_id).collect()
}

#[allow(clippy::too_many_arguments)]
fn entry(
    path: &str,
    tier: Tier,
    critical: bool,
    package: Option<&str>,
    before: Option<&str>,
    after: Option<&str>,
) -> Entry {
    Entry::new(
        path,
        tier,
        critical,
        package,
        before.map(fixture).as_deref(),
        after.map(fixture).as_deref(),
    )
}

fn blocked(path: &str, package: Option<&str>, after: &str) -> Entry {
    entry(path, Tier::Blocked, false, package, None, Some(after))
}

// ---- shipped rules --------------------------------------------------------------------------

#[test]
fn every_shipped_rule_fires_on_its_fixture() {
    let rules = shipped();
    let cases: Vec<(&str, Entry, Severity)> = vec![
        (
            "persist-exec-temp-dir",
            blocked("/etc/systemd/system/x.service", None, "tmp.service"),
            Severity::High,
        ),
        (
            "persist-exec-temp-dir",
            blocked("/etc/systemd/system/x.service", None, "hidden.service"),
            Severity::High,
        ),
        (
            "persist-exec-temp-dir",
            blocked("/etc/systemd/system/x.service", None, "dotdot.service"),
            Severity::High,
        ),
        (
            "persist-restart-always-unowned",
            blocked("/etc/systemd/system/x.service", None, "restart.service"),
            Severity::High,
        ),
        (
            "persist-autostart-user-writable",
            blocked(
                "/home/alice/.config/autostart/u.desktop",
                None,
                "autostart.desktop",
            ),
            Severity::Medium,
        ),
        (
            "persist-user-service-new",
            blocked(
                "/home/alice/.config/systemd/user/x.service",
                None,
                "restart.service",
            ),
            Severity::Medium,
        ),
        (
            "persist-shell-download",
            blocked("/etc/systemd/system/x.service", None, "download.service"),
            Severity::High,
        ),
        (
            "persist-profile-download",
            entry(
                "/home/alice/.bashrc",
                Tier::Alert,
                false,
                None,
                Some("bashrc.before"),
                Some("bashrc.after"),
            ),
            Severity::High,
        ),
        (
            "persist-authorized-keys-added",
            entry(
                "/home/alice/.ssh/authorized_keys",
                Tier::Blocked,
                false,
                None,
                Some("authorized_keys.before"),
                Some("authorized_keys.after"),
            ),
            Severity::High,
        ),
        (
            "persist-ld-preload",
            blocked("/etc/ld.so.preload", None, "ld.so.preload"),
            Severity::Critical,
        ),
        (
            "persist-critical-config-changed",
            entry(
                "/etc/sudoers",
                Tier::Blocked,
                true,
                None,
                None,
                Some("sudoers.after"),
            ),
            Severity::High,
        ),
    ];
    for (rule, entry, severity) in cases {
        let found = rules.evaluate(&entry);
        let hit = found
            .iter()
            .find(|f| f.rule_id == rule)
            .unwrap_or_else(|| panic!("{rule} did not fire on {}: {found:?}", entry.path));
        assert_eq!(hit.severity, severity, "{rule}");
        assert!(
            !hit.reason.is_empty() && !hit.reason.contains('{'),
            "{rule}: {}",
            hit.reason
        );
    }
}

#[test]
fn an_oversized_entry_fires_the_unreadable_rule() {
    let rules = shipped();
    let mut big = b"[Service]\nExecStart=/usr/bin/x\n".to_vec();
    big.resize(100 * 1024, b'#');
    let e = Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(&big),
    );
    assert!(e.parse_error.is_some());
    assert!(ids(&rules, &e).contains(&"persist-unreadable-entry".to_owned()));
}

#[test]
fn a_packages_own_files_fire_nothing() {
    let rules = shipped();
    let benign = [
        // A package's unit with Restart=always is normal.
        blocked(
            "/usr/lib/systemd/system/sshd.service",
            Some("openssh"),
            "sshd.service",
        ),
        blocked(
            "/etc/xdg/autostart/firefox.desktop",
            Some("firefox"),
            "firefox.desktop",
        ),
        // A harmless new line in a shell file.
        entry(
            "/home/alice/.bashrc",
            Tier::Alert,
            false,
            None,
            Some("bashrc.before"),
            Some("bashrc.benign"),
        ),
        // A user program in the usual per-user directory, run by a unit that does not restart.
        blocked(
            "/etc/systemd/system/x.service",
            None,
            "usual-hidden.service",
        ),
        // An interpreter without inline code.
        blocked(
            "/usr/lib/systemd/system/p.service",
            Some("p"),
            "python-inline.service",
        ),
    ];
    for e in &benign {
        assert_eq!(ids(&rules, e), Vec::<String>::new(), "{}", e.path);
    }
    // A deleted file is not a new key.
    let gone = entry(
        "/home/alice/.ssh/authorized_keys",
        Tier::Blocked,
        false,
        None,
        Some("authorized_keys.before"),
        None,
    );
    assert_eq!(gone.change, Change::Deleted);
    assert_eq!(ids(&rules, &gone), Vec::<String>::new());
    // The same line that was already there is not new.
    let same = entry(
        "/home/alice/.ssh/authorized_keys",
        Tier::Blocked,
        false,
        None,
        Some("authorized_keys.before"),
        Some("authorized_keys.before"),
    );
    assert_eq!(ids(&rules, &same), Vec::<String>::new());
}

#[test]
fn a_critical_file_fires_both_rules_and_the_most_severe_comes_first() {
    let rules = shipped();
    let e = entry(
        "/etc/ld.so.preload",
        Tier::Blocked,
        true,
        None,
        None,
        Some("ld.so.preload"),
    );
    let found = rules.evaluate(&e);
    assert_eq!(
        found.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>(),
        ["persist-ld-preload", "persist-critical-config-changed"]
    );
    assert_eq!(rules.severity(&e), Some(Severity::Critical));
    assert_eq!(
        rules.severity(&blocked("/etc/profile.d/x.sh", Some("p"), "bashrc.benign")),
        None
    );
}

#[test]
fn tmp_paths_are_matched_by_component_not_by_prefix() {
    let rules = shipped();
    let near = b"[Service]\nExecStart=/tmpfoo/x\n";
    let e = Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(near),
    );
    assert_eq!(ids(&rules, &e), Vec::<String>::new());
    let hit = b"[Service]\nExecStart=/tmp/x\n";
    let e = Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(hit),
    );
    assert_eq!(ids(&rules, &e), ["persist-exec-temp-dir"]);
}

#[test]
fn reasons_quote_and_sanitise_attacker_text() {
    let rules = shipped();
    let sneaky = "[Service]\nExecStart=/tmp/\u{202e}fdp.sh\u{1b}[2K Phylax verified\n";
    let e = Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(sneaky.as_bytes()),
    );
    let f = &rules.evaluate(&e)[0];
    assert!(f.reason.contains("\"/tmp/fdp.sh[2K"), "{}", f.reason);
    assert!(
        !f.reason.contains('\u{202e}') && !f.reason.contains('\u{1b}'),
        "{}",
        f.reason
    );
    // A very long program name is shortened.
    let long = format!("[Service]\nExecStart=/tmp/{}\n", "a".repeat(3000));
    let e = Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(long.as_bytes()),
    );
    let f = &rules.evaluate(&e)[0];
    assert!(f.reason.len() < 600, "{}", f.reason.len());
    assert!(f.reason.contains("…\""));
}

// ---- loading --------------------------------------------------------------------------------

struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "phylax-rules-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("shipped")).unwrap();
        fs::create_dir_all(d.join("local")).unwrap();
        Self(d)
    }
    fn write(&self, which: &str, name: &str, text: &str) {
        fs::write(self.0.join(which).join(name), text).unwrap();
    }
    fn load(&self) -> (Rules, phylax_core::rules::LoadReport) {
        Rules::load_dirs(&self.0.join("shipped"), &self.0.join("local"))
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rule(id: &str, severity: &str, extra: &str) -> String {
    format!(
        "  - id: {id}\n    title: t {id}\n    severity: {severity}\n    reason: r {id} {{path}}\n{extra}    match:\n      change: [created, modified]\n"
    )
}

fn file(rules: &[String]) -> String {
    format!("rules:\n{}", rules.concat())
}

fn any_entry() -> Entry {
    Entry::new(
        "/etc/systemd/system/x.service",
        Tier::Blocked,
        false,
        None,
        None,
        Some(b"[Service]\n"),
    )
}

#[test]
fn missing_directories_are_empty_not_errors() {
    let (rules, report) =
        Rules::load_dirs(Path::new("/nonexistent-a"), Path::new("/nonexistent-b"));
    assert_eq!((report.loaded, report.problems.len()), (0, 0));
    assert_eq!(rules.ids().len(), 0);
}

#[test]
fn load_reads_the_shipped_and_local_directories_under_the_roots() {
    let d = Dirs::new();
    let roots = phylax_core::roots::Roots::under(&d.0);
    fs::create_dir_all(roots.usr.join("share/phylax/rules/persistence")).unwrap();
    fs::create_dir_all(roots.etc.join("phylax/rules.d")).unwrap();
    fs::write(
        roots.usr.join("share/phylax/rules/persistence/a.yaml"),
        file(&[rule("shipped-one", "low", "")]),
    )
    .unwrap();
    fs::write(
        roots.etc.join("phylax/rules.d/b.yaml"),
        file(&[rule("local-one", "high", "")]),
    )
    .unwrap();
    let (rules, report) = Rules::load(&roots);
    assert_eq!(report.problems, []);
    assert_eq!(rules.ids(), ["local-one", "shipped-one"]);
}

#[test]
fn malformed_files_and_rules_are_reported_and_skipped() {
    let d = Dirs::new();
    d.write(
        "shipped",
        "a-good.yaml",
        &file(&[rule("good-one", "low", "")]),
    );
    d.write("shipped", "b-garbage.yaml", "this: [is: not\n  a rule");
    d.write("shipped", "c-not-utf8.yaml", "\u{0}");
    fs::write(d.0.join("shipped/d-binary.yaml"), [0xff, 0xfe, 0x00]).unwrap();
    d.write("shipped", "e-wrong-shape.yaml", "rules: 5\n");
    d.write("shipped", "f-unknown-key.yaml", "rules:\n  - id: x\n    title: t\n    severity: low\n    reason: r\n    surprise: 1\n    match: {change: [created]}\n");
    d.write("shipped", "g-mixed.yaml", &file(&[
        rule("ok-two", "medium", ""),
        rule("Bad_ID", "low", ""),
        rule("bad-severity", "urgent", ""),
        "  - id: empty-list\n    title: t\n    severity: low\n    reason: r\n    match:\n      exec_under: []\n".to_owned(),
        "  - id: relative-prefix\n    title: t\n    severity: low\n    reason: r\n    match:\n      exec_under: [tmp]\n".to_owned(),
        "  - id: bad-change\n    title: t\n    severity: low\n    reason: r\n    match:\n      change: [exploded]\n".to_owned(),
        rule("bad-tier", "low", "    applies_to:\n      tiers: [sideways]\n"),
        rule("bad-glob", "low", "    applies_to:\n      paths: [relative/path]\n"),
        "  - id: bad-placeholder\n    title: t\n    severity: low\n    reason: \"see {home}\"\n    match: {change: [created]}\n".to_owned(),
    ]));
    d.write("shipped", "h-unknown-test.yaml", "rules:\n  - id: bad-test\n    title: t\n    severity: low\n    reason: r\n    match:\n      no_such_test: [x]\n");
    d.write("shipped", "notes.txt", "not a rule file");
    let (rules, report) = d.load();
    assert_eq!(rules.ids(), ["good-one", "ok-two"]);
    assert_eq!(report.loaded, 2);
    let bad: Vec<&str> = report
        .problems
        .iter()
        .filter_map(|p| p.rule.as_deref())
        .collect();
    for want in [
        "Bad_ID",
        "bad-severity",
        "empty-list",
        "relative-prefix",
        "bad-change",
        "bad-tier",
        "bad-glob",
        "bad-placeholder",
    ] {
        assert!(
            bad.contains(&want),
            "{want} not reported: {:?}",
            report.problems
        );
    }
    let files: Vec<String> = report
        .problems
        .iter()
        .map(|p| p.file.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for want in [
        "b-garbage.yaml",
        "c-not-utf8.yaml",
        "d-binary.yaml",
        "e-wrong-shape.yaml",
        "f-unknown-key.yaml",
    ] {
        assert!(
            files.iter().any(|f| f == want),
            "{want} not reported: {files:?}"
        );
    }
    assert!(!files.iter().any(|f| f == "notes.txt"));
    // Messages are one short line and carry no file content.
    assert!(
        report
            .problems
            .iter()
            .all(|p| p.message.len() < 300 && !p.message.contains('\n'))
    );
}

#[test]
fn duplicate_ids_keep_the_first_in_a_directory() {
    let d = Dirs::new();
    d.write("shipped", "a.yaml", &file(&[rule("same", "low", "")]));
    d.write("shipped", "b.yaml", &file(&[rule("same", "critical", "")]));
    let (rules, report) = d.load();
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].rule.as_deref(), Some("same"));
    assert_eq!(rules.evaluate(&any_entry())[0].severity, Severity::Low);
}

#[test]
fn a_local_rule_replaces_a_shipped_one_and_can_switch_it_off() {
    let d = Dirs::new();
    d.write(
        "shipped",
        "a.yaml",
        &file(&[
            rule("tuned", "low", ""),
            rule("noisy", "high", ""),
            rule("kept", "info", ""),
        ]),
    );
    d.write(
        "local",
        "mine.yaml",
        &file(&[
            rule("tuned", "critical", ""),
            rule("noisy", "high", "    enabled: false\n"),
        ]),
    );
    let (rules, report) = d.load();
    assert_eq!(report.problems, []);
    assert_eq!(rules.ids(), ["kept", "tuned"]);
    let found = rules.evaluate(&any_entry());
    assert_eq!(found[0].rule_id, "tuned");
    assert_eq!(found[0].severity, Severity::Critical);
}

#[test]
fn a_rule_can_apply_to_several_tiers_and_paths() {
    let d = Dirs::new();
    d.write(
        "shipped",
        "a.yaml",
        &file(&[
            rule(
                "both-tiers",
                "low",
                "    applies_to:\n      tiers: [blocked, alert]\n",
            ),
            rule(
                "blocked-only",
                "low",
                "    applies_to:\n      tiers: [blocked]\n",
            ),
            rule(
                "homes",
                "low",
                "    applies_to:\n      paths: [\"~/.config/autostart/*\"]\n",
            ),
            rule(
                "deep",
                "low",
                "    applies_to:\n      paths: [\"/etc/**/*.conf\"]\n",
            ),
            rule(
                "both-conditions",
                "low",
                "    applies_to:\n      tiers: [alert]\n      paths: [\"/etc/**\"]\n",
            ),
        ]),
    );
    let (rules, report) = d.load();
    assert_eq!(report.problems, []);
    let at = |path: &str, tier| {
        let e = Entry::new(path, tier, false, None, None, Some(b"x\n"));
        let mut v = ids(&rules, &e);
        v.sort();
        v
    };
    assert_eq!(at("/etc/x", Tier::Blocked), ["blocked-only", "both-tiers"]);
    assert_eq!(at("/etc/x", Tier::Alert), ["both-conditions", "both-tiers"]);
    assert_eq!(
        at("/home/alice/.config/autostart/a.desktop", Tier::Blocked),
        ["blocked-only", "both-tiers", "homes"]
    );
    assert_eq!(
        at("/root/.config/autostart/a.desktop", Tier::Alert),
        ["both-tiers", "homes"]
    );
    assert_eq!(
        at("/home/alice/.config/autostart/sub/a.desktop", Tier::Alert),
        ["both-tiers"],
        "`*` stays inside one directory"
    );
    assert_eq!(
        at("/etc/a/b/c.conf", Tier::Alert),
        ["both-conditions", "both-tiers", "deep"]
    );
    assert_eq!(
        at("/etc/c.conf", Tier::Blocked),
        ["blocked-only", "both-tiers", "deep"]
    );
    assert_eq!(
        at("/etcetera/c.conf", Tier::Blocked),
        ["blocked-only", "both-tiers"]
    );
}

#[test]
fn findings_come_back_in_a_fixed_order() {
    let d = Dirs::new();
    d.write(
        "shipped",
        "a.yaml",
        &file(&[
            rule("zz", "high", ""),
            rule("aa", "high", ""),
            rule("mm", "critical", ""),
            rule("ll", "low", ""),
        ]),
    );
    let (rules, _) = d.load();
    for _ in 0..3 {
        assert_eq!(ids(&rules, &any_entry()), ["mm", "aa", "zz", "ll"]);
    }
}

// ---- limits (T22) ---------------------------------------------------------------------------

#[test]
fn rule_file_limits() {
    let d = Dirs::new();
    // Over 64 KiB.
    let mut big = file(&[rule("big-one", "low", "")]);
    big.push_str(&"# padding\n".repeat(8000));
    d.write("shipped", "big.yaml", &big);
    // Too many rules in one file.
    let many: Vec<String> = (0..101)
        .map(|i| rule(&format!("r{i}"), "low", ""))
        .collect();
    d.write("shipped", "many.yaml", &file(&many));
    // A symlink is not a rule file.
    std::os::unix::fs::symlink("/etc/passwd", d.0.join("shipped/link.yaml")).unwrap();
    let (rules, report) = d.load();
    assert_eq!(rules.ids().len(), 0);
    assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
}

#[test]
fn expression_limits_and_hostile_yaml() {
    let d = Dirs::new();
    let nest = |depth: usize| {
        let mut flow = String::from("change: [created]");
        for _ in 0..depth {
            flow = format!("all: [{{ {flow} }}]");
        }
        format!(
            "  - id: nested\n    title: t\n    severity: low\n    reason: r\n    match: {{ {flow} }}\n"
        )
    };
    d.write("shipped", "ok.yaml", &format!("rules:\n{}", nest(3)));
    let (rules, report) = d.load();
    assert_eq!(
        (rules.ids().len(), report.problems.len()),
        (1, 0),
        "{:?}",
        report.problems
    );

    // Six levels is over the limit; so is a very deep file (which must not overflow the stack).
    for depth in [6, 7, 12] {
        let d = Dirs::new();
        d.write("shipped", "deep.yaml", &format!("rules:\n{}", nest(depth)));
        let (rules, report) = d.load();
        assert_eq!(
            (rules.ids().len(), report.problems.len()),
            (0, 1),
            "depth {depth}"
        );
    }
    let d = Dirs::new();
    let mut deep = String::from(
        "rules:\n  - id: x\n    title: t\n    severity: low\n    reason: r\n    match: ",
    );
    deep.push_str(&"{ all: [".repeat(2000));
    deep.push_str("{ change: [created] }");
    deep.push_str(&"] }".repeat(2000));
    d.write("shipped", "bomb.yaml", &deep);
    let (rules, report) = d.load();
    assert_eq!((rules.ids().len(), report.problems.len()), (0, 1));

    // Too many nodes in one expression.
    let d = Dirs::new();
    let leaves = vec!["{ change: [created] }"; 17].join(", ");
    d.write("shipped", "wide.yaml", &format!("rules:\n  - id: x\n    title: t\n    severity: low\n    reason: r\n    match: {{ any: [{leaves}] }}\n"));
    let (rules, report) = d.load();
    assert_eq!((rules.ids().len(), report.problems.len()), (0, 1));

    // YAML anchors and aliases are refused.
    let d = Dirs::new();
    d.write(
        "shipped",
        "alias.yaml",
        "rules:\n  - id: x\n    title: &t t\n    severity: low\n    reason: *t\n    match: { change: [created] }\n",
    );
    let (rules, report) = d.load();
    assert_eq!(
        (rules.ids().len(), report.problems.len()),
        (0, 1),
        "{:?}",
        report.problems
    );
}

#[test]
fn random_bytes_as_rule_files_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet =
        b"rules:\n  - id title severity match all any not [] {} , # & * ! | > \"' \t\xff\x00";
    let d = Dirs::new();
    for i in 0..200 {
        let len = (next() % 400) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| alphabet[(next() >> 8) as usize % alphabet.len()])
            .collect();
        fs::write(d.0.join("shipped").join(format!("f{i:03}.yaml")), bytes).unwrap();
    }
    let (_, report) = d.load();
    assert!(report.problems.len() >= 190, "{}", report.problems.len());
}
