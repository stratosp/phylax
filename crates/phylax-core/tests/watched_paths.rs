//! `WatchedPaths::resolve` against a fixture system with a passwd file (no host paths).

use std::path::Path;

use phylax_core::config::Watch;
use phylax_core::paths::{Tier, WatchedPaths};
use phylax_core::roots::Roots;

fn fixture() -> Roots {
    Roots::under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/system"))
}

#[test]
fn expands_for_root_and_ordinary_users_only() {
    let paths = WatchedPaths::resolve(&fixture(), &Watch::default()).unwrap();
    let tier = |p: &str| paths.classify(p).unwrap().map(|m| m.tier);
    assert_eq!(
        tier("/root/.config/autostart/x.desktop"),
        Some(Tier::Blocked)
    );
    assert_eq!(tier("/home/alice/.bashrc"), Some(Tier::Alert));
    assert_eq!(
        tier("/home/bob/.ssh/authorized_keys"),
        Some(Tier::Blocked),
        "trailing slash in passwd"
    );
    // `daemon`, `svc` (home outside /home) and `evil` (home with ..) get no per-user entries.
    assert_eq!(tier("/srv/svc/.bashrc"), None);
    assert_eq!(tier("/sbin/.bashrc"), None);
    assert!(paths.entries().iter().all(|e| !e.path.contains("..")));
}

#[test]
fn a_missing_passwd_is_an_error() {
    let roots = Roots::under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nowhere"));
    assert!(WatchedPaths::resolve(&roots, &Watch::default()).is_err());
}

/// Expands `a/{b,c}/d` into `a/b/d` and `a/c/d`.
fn expand_braces(text: &str) -> Vec<String> {
    let Some(open) = text.find('{') else {
        return vec![text.to_owned()];
    };
    let Some(close) = text[open..].find('}').map(|i| i + open) else {
        return vec![text.to_owned()];
    };
    text[open + 1..close]
        .split(',')
        .flat_map(|alt| expand_braces(&format!("{}{alt}{}", &text[..open], &text[close + 1..])))
        .collect()
}

/// ARCHITECTURE section 4A must list every default path (AGENTS.md: docs match the code).
#[test]
fn architecture_section_4a_lists_every_default_path() {
    let doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ARCHITECTURE.md"),
    )
    .unwrap();
    let start = doc.find("### A. Persistence monitor").unwrap();
    let section = &doc[start..start + doc[start..].find("### B.").unwrap()];
    let documented: std::collections::BTreeSet<String> = section
        .split('`')
        .skip(1)
        .step_by(2)
        .flat_map(expand_braces)
        .collect();

    let home = phylax_core::users::Home {
        shown: "/home/u".into(),
        real: "/home/u".into(),
    };
    let paths = WatchedPaths::from_homes(&[home], &Watch::default());
    let missing: Vec<String> = paths
        .entries()
        .iter()
        .map(|e| e.path.replace("/home/u", "~"))
        .filter(|p| !documented.contains(p))
        .collect();
    assert!(
        missing.is_empty(),
        "not in ARCHITECTURE section 4A: {missing:?}"
    );
}
