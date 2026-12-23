//! Checks files on this system against pacman's records and counts the answers (#55).
//! Reads only; the index it builds goes in a temporary file, which is removed.
//!
//! `cargo run --release -p phylax-pkgtrust --example verify -- /usr/bin/*`
//!
//! With no paths it times what the daemon does at start-up: checking every program that
//! repository packages installed (#68).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use phylax_core::roots::Roots;
use phylax_pkgtrust::verify::{Verdict, Verifier};
use phylax_pkgtrust::{Options, PackageIndex, SyncDatabases};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let roots = Roots::default();
    let cache = std::env::temp_dir().join(format!("phylax-verify-{}.idx", std::process::id()));
    let options = Options {
        cache: Some(cache.clone()),
        ..Options::default()
    };
    let index = PackageIndex::open_with(&roots, &options)?;
    let started = Instant::now();
    if paths.is_empty() {
        let sync = SyncDatabases::load(&roots)?;
        let verifier = Verifier::new(&roots, &index);
        let (foreign, repo): (Vec<_>, Vec<_>) = index
            .packages()
            .iter()
            .partition(|p| sync.is_foreign(&p.name));
        let programs: usize = repo
            .iter()
            .map(|p| verifier.trusted_programs(p).len())
            .sum();
        let _ = std::fs::remove_file(cache);
        println!(
            "{programs} trusted programs from {} packages, {} foreign left out, in {:?}",
            repo.len(),
            foreign.len(),
            started.elapsed()
        );
        return Ok(());
    }
    let verdicts = Verifier::new(&roots, &index).verify_all(&paths);
    let elapsed = started.elapsed();
    let _ = std::fs::remove_file(cache);
    let mut counts = BTreeMap::new();
    for (path, verdict) in paths.iter().zip(verdicts?) {
        *counts.entry(format!("{verdict:?}")).or_insert(0_u32) += 1;
        if !matches!(verdict, Verdict::Match | Verdict::NotOwned) {
            println!("{verdict:?} {}", path.display());
        }
    }
    println!("{counts:?} in {elapsed:?}");
    Ok(())
}
