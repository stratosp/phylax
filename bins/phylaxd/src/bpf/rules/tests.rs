use std::path::PathBuf;

use phylax_bpf_abi::{WatchVal, tier};
use phylax_store::AllowKey as StoreKey;

use super::*;

fn val(id: u32, kind: u8) -> WatchVal {
    WatchVal {
        id,
        tier: tier::BLOCKED,
        kind,
        flags: 0,
        pad: 0,
    }
}

/// `/etc` is an ancestor, `/etc/profile.d` a watched folder, `/etc/crontab` not there yet.
fn plan() -> Plan {
    let mut plan = Plan::default();
    for (ino, path, watch) in [
        (1, "/etc", val(9, kind::ANCESTOR)),
        (2, "/etc/profile.d", val(1, kind::DIR)),
    ] {
        plan.watch.insert((7, ino), watch);
        plan.paths.insert((7, ino), path.to_owned());
    }
    plan.missing
        .insert((7, 1, b"crontab".to_vec()), val(2, kind::FILE));
    plan
}

fn rule(path: &str, program: &str, scope: Scope, created_at: u64) -> AllowRule {
    AllowRule {
        id: 1,
        key: StoreKey {
            path: path.to_owned(),
            blake3: String::new(),
            owner_uid: 1000,
            program: program.to_owned(),
            program_blake3: "hash".to_owned(),
        },
        scope,
        created_by_uid: 1000,
        created_at,
        used_at: None,
    }
}

#[allow(clippy::unnecessary_wraps)] // The shape `wanted` asks for.
fn any(_: &str, _: &str) -> Option<FileId> {
    Some(FileId {
        dev: 7,
        ino: 50,
        ..FileId::default()
    })
}

#[test]
fn a_path_belongs_to_the_closest_watched_location() {
    let plan = plan();
    assert_eq!(watch_id(&plan, "/etc/profile.d/a.sh"), Some(1));
    assert_eq!(watch_id(&plan, "/etc/profile.d/…/a.sh"), Some(1));
    assert_eq!(watch_id(&plan, "/etc/crontab"), Some(2));
    // An ancestor is not a location, and a longer name is another path.
    assert_eq!(watch_id(&plan, "/etc/hostname"), None);
    assert_eq!(watch_id(&plan, "/etc/profile.deep/a"), None);
}

#[test]
fn a_rule_covers_its_program_at_the_location_of_its_path() {
    let rules = [rule(
        "/etc/profile.d/a.sh",
        "/usr/bin/app",
        Scope::Always,
        0,
    )];
    let found = wanted(&rules, &plan(), any, 1_000_000);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].key, AllowKey::new(any("", "").unwrap(), 1));
    assert_eq!((found[0].uid, found[0].expires_in), (1000, None));
    // A program that no longer matches its hash, or a path nothing watches, gives nothing.
    assert!(wanted(&rules, &plan(), |_, _| None, 0).is_empty());
    let elsewhere = [rule("/tmp/a", "/usr/bin/app", Scope::Always, 0)];
    assert!(wanted(&elsewhere, &plan(), any, 0).is_empty());
}

#[test]
fn allow_once_lasts_five_minutes_and_is_not_given_twice() {
    let mut rules = [rule("/etc/crontab", "/usr/bin/app", Scope::Once, 1000)];
    assert_eq!(wanted(&rules, &plan(), any, 1100)[0].expires_in, Some(200));
    assert!(wanted(&rules, &plan(), any, 1300).is_empty());
    rules[0].used_at = Some(1001);
    assert!(wanted(&rules, &plan(), any, 1100).is_empty());
}

#[test]
fn an_interpreter_or_a_broker_is_never_allowed_for_good() {
    // T06, and T01 for brokers.
    for program in [
        "/usr/bin/bash",
        "/usr/bin/python3.14",
        "/usr/lib/systemd/systemd",
    ] {
        let rules = [rule("/etc/crontab", program, Scope::Always, 0)];
        assert!(wanted(&rules, &plan(), any, 0).is_empty(), "{program}");
        let once = [rule("/etc/crontab", program, Scope::Once, 0)];
        assert_eq!(wanted(&once, &plan(), any, 0).len(), 1, "{program}");
    }
}

#[test]
fn always_wins_over_once_for_the_same_program_and_location() {
    let rules = [
        rule("/etc/profile.d/a.sh", "/usr/bin/app", Scope::Once, 0),
        rule("/etc/profile.d/b.sh", "/usr/bin/app", Scope::Always, 0),
    ];
    let found = wanted(&rules, &plan(), any, 0);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].expires_in, None);
}

#[test]
fn a_program_is_identified_only_while_it_has_the_approved_hash() {
    // T06: a swapped program is not the one that was approved.
    let dir = std::env::temp_dir().join(format!("phylax-rules-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("usr/bin")).unwrap();
    fs::write(dir.join("usr/bin/app"), b"approved").unwrap();
    let roots = Roots::under(&dir);
    let mounts = Mounts::read(&PathBuf::from("/proc")).unwrap();
    let approved = blake3::hash(b"approved").to_hex().to_string();
    let found = identify(&roots, &mounts, "/usr/bin/app", &approved).unwrap();
    assert_eq!(found.size, 8);
    assert_eq!(found.generation, 0);
    fs::write(dir.join("usr/bin/app"), b"swapped!").unwrap();
    assert!(identify(&roots, &mounts, "/usr/bin/app", &approved).is_none());
    assert!(identify(&roots, &mounts, "relative", &approved).is_none());
    let _ = fs::remove_dir_all(&dir);
}
