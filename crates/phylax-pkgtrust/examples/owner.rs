//! Prints the package that owns each path given on the command line.
//!
//! Usage: `cargo run -p phylax-pkgtrust --example owner -- /usr/bin/bash [--root DIR] ...`
//! `--root DIR` reads `DIR/var/lib/pacman/local` and caches under `DIR/var/lib/phylax`
//! instead of the real system, which is how the fixtures are exercised by hand.

use std::path::Path;

use phylax_core::roots::Roots;
use phylax_pkgtrust::PackageIndex;

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let mut roots = Roots::default();
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--root" {
            let Some(dir) = args.next() else {
                eprintln!("--root needs a directory");
                std::process::exit(2);
            };
            roots = Roots::under(Path::new(&dir));
        } else {
            paths.push(arg);
        }
    }
    let index = match PackageIndex::open(&roots) {
        Ok(index) => index,
        Err(e) => {
            eprintln!("cannot open the package index: {e}");
            std::process::exit(1);
        }
    };
    for path in paths {
        let owners = index.owners_of(Path::new(&path));
        if owners.is_empty() {
            println!("{path}: not owned by any package");
        } else {
            let list: Vec<String> = owners
                .iter()
                .map(|p| format!("{} {}", p.name, p.version))
                .collect();
            println!("{path}: {}", list.join(", "));
        }
    }
}
