//! Idle cost: with nothing happening the watcher uses no CPU and both threads sleep in the
//! kernel. This file holds one test so no other test shares the process.

mod common;

use std::time::Duration;

use common::{TempDir, fast, run};
use phylax_sensors::watch::{Scope, Target};

/// utime + stime of the process in clock ticks.
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split(' ').collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

/// `(name, state)` of this process's threads.
fn threads() -> Vec<(String, char)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let stat = std::fs::read_to_string(e.path().join("stat")).unwrap();
        let open = stat.find('(').unwrap();
        let close = stat.rfind(')').unwrap();
        let state = stat[close + 2..].chars().next().unwrap();
        out.push((stat[open + 1..close].to_string(), state));
    }
    out
}

#[test]
fn idle_watcher_uses_no_cpu_and_sleeps_in_the_kernel() {
    let t = TempDir::new("idle");
    for i in 0..50 {
        std::fs::create_dir_all(t.path().join(format!("d{i}"))).unwrap();
    }
    let r = run(vec![Target::new(t.path(), Scope::Tree)], fast());
    std::thread::sleep(Duration::from_millis(500)); // let start-up settle
    let before = cpu_ticks();
    std::thread::sleep(Duration::from_secs(2));
    let used = cpu_ticks() - before;
    assert_eq!(used, 0, "the idle watcher burned {used} ticks");
    for name in ["phylax-inotify", "phylax-debounce"] {
        let t = threads();
        let found: Vec<_> = t.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(found.len(), 1, "{name} missing in {t:?}");
        assert_eq!(found[0].1, 'S', "{name} is not sleeping");
    }
    drop(r);
}
