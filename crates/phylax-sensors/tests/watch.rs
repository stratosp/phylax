//! Watcher behaviour in a temp directory (threats T04, T17). Never touches the host's paths.

#![allow(clippy::assert_is_empty)]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use common::{TempDir, changes, fast, run};
use phylax_sensors::watch::{Kind, Options, Report, Scope, Target};

const QUIET: Duration = Duration::from_millis(500);

#[test]
fn a_created_file_is_reported() {
    let t = TempDir::new("create");
    let r = run(vec![Target::new(t.path(), Scope::Tree)], fast());
    let f = t.path().join("a.desktop");
    fs::write(&f, "x").unwrap();
    let reports = r.settle(QUIET);
    assert_eq!(changes(&reports, &f), [Kind::Created]);
}

#[test]
fn a_modified_file_is_reported() {
    let t = TempDir::new("modify");
    let f = t.path().join("a.conf");
    fs::write(&f, "one").unwrap();
    let r = run(vec![Target::new(&f, Scope::File)], fast());
    fs::write(&f, "two").unwrap();
    let reports = r.settle(QUIET);
    assert_eq!(changes(&reports, &f), [Kind::Modified]);
}

#[test]
fn a_burst_is_one_change() {
    let t = TempDir::new("burst");
    // Wider than usual: a loaded CI runner can stall between writes for most of a second,
    // and what is tested here is that they become one change, not how soon.
    let opts = Options {
        debounce: Duration::from_secs(2),
        max_age: Duration::from_secs(30),
        ..fast()
    };
    let r = run(vec![Target::new(t.path(), Scope::Dir)], opts);
    let f = t.path().join("burst");
    for i in 0..50 {
        fs::write(&f, format!("{i}")).unwrap();
    }
    let reports = r.settle(Duration::from_secs(4));
    assert_eq!(changes(&reports, &f).len(), 1, "{reports:?}");
}

#[test]
fn a_removed_file_is_reported() {
    let t = TempDir::new("remove");
    let f = t.path().join("gone");
    fs::write(&f, "x").unwrap();
    let r = run(vec![Target::new(t.path(), Scope::Dir)], fast());
    fs::remove_file(&f).unwrap();
    assert_eq!(changes(&r.settle(QUIET), &f), [Kind::Removed]);
}

#[test]
fn an_attribute_change_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new("attrib");
    let f = t.path().join("mode");
    fs::write(&f, "x").unwrap();
    let r = run(vec![Target::new(t.path(), Scope::Dir)], fast());
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(changes(&r.settle(QUIET), &f), [Kind::Attrib]);
}

#[test]
fn a_file_replaced_by_rename_is_reported_and_still_watched() {
    let t = TempDir::new("replace");
    let f = t.path().join("conf");
    fs::write(&f, "one").unwrap();
    let r = run(vec![Target::new(&f, Scope::File)], fast());
    let tmp = t.path().join("conf.tmp");
    fs::write(&tmp, "two").unwrap();
    fs::rename(&tmp, &f).unwrap();
    let first = r.settle(QUIET);
    assert!(!changes(&first, &f).is_empty(), "{first:?}");
    // The new inode is watched too.
    fs::write(&f, "three").unwrap();
    assert!(!changes(&r.settle(QUIET), &f).is_empty());
}

#[test]
fn unrelated_siblings_are_not_reported() {
    let t = TempDir::new("sibling");
    let f = t.path().join("watched");
    fs::write(&f, "x").unwrap();
    let r = run(vec![Target::new(&f, Scope::File)], fast());
    fs::write(t.path().join("other"), "y").unwrap();
    assert!(r.settle(QUIET).is_empty());
}

#[test]
fn a_directory_that_does_not_exist_yet_is_picked_up() {
    let t = TempDir::new("missing");
    let dir = t.path().join("a/b/autostart");
    let r = run(vec![Target::new(&dir, Scope::Tree)], fast());
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("evil.desktop");
    fs::write(&f, "x").unwrap();
    let reports = r.settle(QUIET);
    assert!(!changes(&reports, &dir).is_empty(), "{reports:?}");
    assert!(!changes(&reports, &f).is_empty(), "{reports:?}");
    // And it is watched from here on.
    fs::write(&f, "y").unwrap();
    assert!(!changes(&r.settle(QUIET), &f).is_empty());
}

#[test]
fn files_that_land_before_the_watch_are_announced() {
    let t = TempDir::new("race");
    let dir = t.path().join("late");
    let r = run(vec![Target::new(&dir, Scope::Tree)], fast());
    // The directory arrives with its content already inside (a move or an untar).
    let staged = t.path().join("staged");
    fs::create_dir(&staged).unwrap();
    fs::write(staged.join("x.service"), "x").unwrap();
    fs::rename(&staged, &dir).unwrap();
    let reports = r.settle(QUIET);
    assert!(
        !changes(&reports, &dir.join("x.service")).is_empty(),
        "{reports:?}"
    );
}

#[test]
fn an_ancestor_renamed_away_and_recreated_is_rearmed() {
    let t = TempDir::new("ancestor");
    let top = t.path().join("conf");
    let dir = top.join("autostart");
    fs::create_dir_all(&dir).unwrap();
    let r = run(vec![Target::new(&dir, Scope::Tree)], fast());

    // Move the whole ancestor away: writes under the old inode must no longer be reported
    // under the watched name.
    let away = t.path().join("conf.old");
    fs::rename(&top, &away).unwrap();
    r.settle(QUIET);
    fs::write(away.join("autostart").join("stale"), "x").unwrap();
    let stale = r.settle(QUIET);
    assert!(
        changes(&stale, &dir.join("stale")).is_empty(),
        "reported under a name that no longer exists: {stale:?}"
    );

    // Recreate it: the target is live again.
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("new.desktop");
    fs::write(&f, "x").unwrap();
    let reports = r.settle(QUIET);
    assert!(!changes(&reports, &f).is_empty(), "{reports:?}");
    fs::write(&f, "y").unwrap();
    assert!(!changes(&r.settle(QUIET), &f).is_empty());
}

#[test]
fn a_flood_of_distinct_paths_is_bounded_and_counted() {
    let t = TempDir::new("flood");
    let opts = Options {
        max_pending: 10,
        ..fast()
    };
    let r = run(vec![Target::new(t.path(), Scope::Dir)], opts);
    for i in 0..200 {
        fs::write(t.path().join(format!("f{i}")), "x").unwrap();
    }
    let reports = r.settle(QUIET);
    let reported = reports
        .iter()
        .filter(|x| matches!(x, Report::Change(_)))
        .count();
    let lost: u64 = reports
        .iter()
        .map(|x| match x {
            Report::Lost { dropped, .. } => *dropped,
            _ => 0,
        })
        .sum();
    assert!(reported <= 10 * 3, "queue grew past its bound: {reported}");
    assert!(lost > 0, "drops were not reported: {reports:?}");
}

#[test]
fn dropping_the_watcher_stops_its_threads() {
    let t = TempDir::new("drop");
    let r = run(vec![Target::new(t.path(), Scope::Tree)], fast());
    assert!(r.watcher.watch_count() >= 1);
    drop(r); // would hang here if the reader stayed blocked in the kernel
}

#[test]
fn watches_are_counted_and_shared_between_targets() {
    let t = TempDir::new("count");
    fs::create_dir_all(t.path().join("a/b")).unwrap();
    fs::create_dir_all(t.path().join("c")).unwrap();
    let r = run(vec![Target::new(t.path(), Scope::Tree)], fast());
    let one = r.watcher.watch_count();
    let r2 = run(
        vec![
            Target::new(t.path(), Scope::Tree),
            Target::new(t.path().join("a"), Scope::Tree),
        ],
        fast(),
    );
    // The overlapping target adds nothing.
    assert_eq!(r2.watcher.watch_count(), one);
}

#[test]
fn the_built_in_table_maps_to_targets() {
    use phylax_core::config::Watch;
    use phylax_core::paths::WatchedPaths;
    use phylax_core::users::Home;
    use phylax_sensors::watch::targets_for;

    let home = Home {
        shown: "/home/alice".into(),
        real: "/home/alice".into(),
    };
    let table = WatchedPaths::from_homes(&[home], &Watch::default());
    let targets = targets_for(&table);
    let has = |p: &str, s: Scope| {
        targets
            .iter()
            .any(|t| t.path.to_str() == Some(p) && t.scope == s)
    };
    assert!(has("/etc/ld.so.preload", Scope::File));
    assert!(has("/etc/systemd/system", Scope::Tree));
    assert!(has("/home/alice/.config/autostart", Scope::Tree));
    // `/etc/cron*` and `/etc/ssh/sshd_config*` watch the directory in front of the wildcard.
    assert!(has("/etc", Scope::Dir));
    assert!(has("/etc/ssh", Scope::Dir));
    // No duplicates.
    for (i, t) in targets.iter().enumerate() {
        assert!(!targets[i + 1..].contains(t), "{t:?} twice");
    }
}

// A directory chain made all at once: the parts created between looking at the disk and adding
// a watch send no event, and must still end up watched (T17 aside, this is a way past the
// monitor: make `~/.config/autostart` and drop an entry in it).
#[test]
fn a_chain_created_at_once_is_watched_to_the_end() {
    for round in 0..200 {
        let t = TempDir::new("chain");
        let dir = t.path().join("a/b/c/d/e/f/g/autostart");
        let r = run(vec![Target::new(&dir, Scope::Tree)], fast());
        // One watch per ancestor that exists now; the chain adds these eight.
        let wanted = r.watcher.watch_count() + 8;
        fs::create_dir_all(&dir).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while r.watcher.watch_count() < wanted && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            r.watcher.watch_count(),
            wanted,
            "round {round}: part of the chain is not watched"
        );
    }
}
