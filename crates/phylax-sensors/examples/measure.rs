//! Measures the watcher's resident memory with N watches: `cargo run --release --example
//! measure -p phylax-sensors -- 2000`. Builds its tree in the temp directory.

use std::time::Duration;

use phylax_sensors::watch::{Options, Scope, Target, Watcher};

fn rss_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").trim().parse().ok())
        .unwrap()
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(2000);
    let root = std::env::temp_dir().join(format!("phylax-measure-{}", std::process::id()));
    for i in 0..n {
        std::fs::create_dir_all(root.join(format!("g{}/d{i}", i % 50))).unwrap();
    }
    let before = rss_kib();
    let w = Watcher::start(
        vec![Target::new(&root, Scope::Tree)],
        Options::default(),
        |_| {},
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let after = rss_kib();
    println!(
        "{} watches: RSS {before} KiB before, {after} KiB after (+{} KiB)",
        w.watch_count(),
        after.saturating_sub(before)
    );
    drop(w);
    let _ = std::fs::remove_dir_all(&root);
}
