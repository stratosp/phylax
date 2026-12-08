//! Tests for `phylax_core::config`, run against fixture files in `tests/fixtures/config/`.

use std::path::{Path, PathBuf};

use phylax_core::config::{Config, ConfigError, ListenerAllow};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/config")
        .join(name)
}

fn example_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/phylax.toml.example")
}

#[test]
fn default_matches_documented_values() {
    let c = Config::default();
    assert!(c.general.online_checks);
    assert_eq!(c.posture.updates_amber_days, 7);
    assert_eq!(c.posture.updates_red_days, 30);
    assert_eq!(c.posture.snapshot_amber_days, 7);
    assert_eq!(c.posture.listener_allow, Vec::<ListenerAllow>::new());
    assert_eq!(c.watch.extra_blocked, Vec::<String>::new());
    assert_eq!(c.watch.extra_alert, Vec::<String>::new());
    assert_eq!(c.watch.exclude, Vec::<String>::new());
    assert!(c.modules.posture);
    assert!(c.modules.persistence);
    assert!(c.modules.package_trust);
    assert!(c.modules.targeted_scans);
    assert!(!c.modules.behaviour);
}

#[test]
fn missing_file_gives_defaults() {
    let c = Config::load(fixture("does-not-exist.toml")).expect("missing file is not an error");
    assert_eq!(c, Config::default());
}

#[test]
fn empty_file_gives_defaults() {
    let c = Config::load(fixture("empty.toml")).unwrap();
    assert_eq!(c, Config::default());
}

#[test]
fn partial_file_keeps_other_defaults() {
    let c = Config::load(fixture("partial.toml")).unwrap();
    assert!(!c.general.online_checks);
    assert_eq!(c.posture.updates_red_days, 60);
    assert_eq!(c.posture.updates_amber_days, 7);
    assert_eq!(c.posture.snapshot_amber_days, 7);
    assert_eq!(c.watch, Config::default().watch);
    assert_eq!(c.modules, Config::default().modules);
}

#[test]
fn full_fixture_sets_every_key() {
    let c = Config::load(fixture("full.toml")).unwrap();
    assert!(!c.general.online_checks);
    assert_eq!(c.posture.updates_amber_days, 3);
    assert_eq!(c.posture.updates_red_days, 14);
    assert_eq!(c.posture.snapshot_amber_days, 2);
    assert_eq!(
        c.posture.listener_allow,
        vec![
            ListenerAllow {
                port: 22,
                process: "sshd".into()
            },
            ListenerAllow {
                port: 631,
                process: "cupsd".into()
            },
        ]
    );
    assert_eq!(
        c.watch.extra_blocked,
        vec!["/etc/profile.d/*.sh".to_string()]
    );
    assert_eq!(
        c.watch.extra_alert,
        vec!["/home/*/.config/foo/*.conf".to_string()]
    );
    assert_eq!(
        c.watch.exclude,
        vec!["/home/*/.local/share/applications/wine-*".to_string()]
    );
    assert!(!c.modules.posture);
    assert!(!c.modules.persistence);
    assert!(!c.modules.package_trust);
    assert!(!c.modules.targeted_scans);
    assert!(c.modules.behaviour);
}

#[test]
fn unknown_key_is_an_error_naming_the_key() {
    let err = Config::load(fixture("unknown_key.toml")).unwrap_err();
    let ConfigError::Parse { line, column, .. } = &err else {
        panic!("expected a parse error, got {err:?}");
    };
    assert!(
        err.to_string().contains("updates_amber_dayz"),
        "error should name the key: {err}"
    );
    assert_eq!(*line, Some(5));
    assert_eq!(*column, Some(1));
}

#[test]
fn unknown_section_is_an_error_naming_it() {
    let err = Config::load(fixture("unknown_section.toml")).unwrap_err();
    assert!(matches!(err, ConfigError::Parse { .. }), "{err:?}");
    assert!(err.to_string().contains("telemetry"), "{err}");
}

#[test]
fn wrong_type_is_an_error_with_position() {
    let err = Config::load(fixture("wrong_type.toml")).unwrap_err();
    let ConfigError::Parse {
        path, line, column, ..
    } = &err
    else {
        panic!("expected a parse error, got {err:?}");
    };
    assert_eq!(path, &fixture("wrong_type.toml"));
    assert_eq!(*line, Some(5));
    assert_eq!(*column, Some(22));
    let msg = err.to_string();
    assert!(msg.contains("wrong_type.toml"), "{msg}");
    assert!(msg.contains("5:22"), "{msg}");
}

#[test]
fn unreadable_path_is_an_io_error() {
    // A directory exists but cannot be read as a file.
    let err = Config::load(fixture("")).unwrap_err();
    assert!(matches!(err, ConfigError::Io { .. }), "{err:?}");
}

/// The shipped example, with every commented-out setting enabled, must contain every key
/// with exactly its default value. This keeps the example and `Config::default()` in step.
#[test]
fn example_lists_every_key_with_its_default() {
    let text = std::fs::read_to_string(example_path()).unwrap();

    // As shipped (all settings commented out) it loads to the defaults.
    let as_shipped: Config = Config::from_toml_str(&text).unwrap();
    assert_eq!(as_shipped, Config::default());

    // Settings are written as `#key = value`; prose comments as `# text`.
    let enabled: String = text
        .lines()
        .map(|l| match l.strip_prefix('#') {
            Some(rest) if rest.starts_with(|ch: char| ch.is_ascii_lowercase()) => rest,
            _ => l,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let table: toml::Table = toml::from_str(&enabled).unwrap();
    let defaults = toml::Table::try_from(Config::default()).unwrap();
    assert_eq!(table, defaults);
}
