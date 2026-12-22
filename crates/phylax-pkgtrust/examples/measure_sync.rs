//! Time and resident memory of [`SyncDatabases`]: `cargo run --release --example
//! measure_sync -p phylax-pkgtrust -- <root>`, where `<root>` holds `etc/` and `var/`.
//!
//! With `--foreign` it reads package names from stdin, one per line, and prints the foreign
//! ones, to compare with pacman: `pacman -Qq | … -- --foreign` against `pacman -Qmq`.

use std::path::Path;
use std::time::Instant;

use phylax_core::roots::Roots;
use phylax_pkgtrust::SyncDatabases;

fn status_kib(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.trim().trim_end_matches(" kB").parse().ok())
        .unwrap()
}

fn main() {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--foreign") {
        let db = SyncDatabases::load(&Roots::default()).unwrap();
        for name in std::io::stdin().lines().map(Result::unwrap) {
            if db.is_foreign(&name) {
                println!("{name}");
            }
        }
        return;
    }
    let roots = arg.map_or_else(Roots::default, |d| Roots::under(Path::new(&d)));
    let before = status_kib("VmRSS:");
    let start = Instant::now();
    let db = SyncDatabases::load(&roots).unwrap();
    println!(
        "{} packages from {:?} in {:?}; problems {:?}; RSS {before} -> {} KiB, peak {} KiB",
        db.package_count(),
        db.repositories(),
        start.elapsed(),
        db.problems(),
        status_kib("VmRSS:"),
        status_kib("VmHWM:")
    );
}
