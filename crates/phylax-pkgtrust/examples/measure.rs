//! Builds a synthetic pacman database (default 1,500 packages, 500,000 files) and reports the
//! index's size, build time and resident memory, so the budget in AGENTS.md can be checked.
//!
//! Usage: `cargo run --release -p phylax-pkgtrust --example measure -- [packages] [files]`

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Instant;

use phylax_core::roots::Roots;
use phylax_pkgtrust::PackageIndex;

fn rss_kb(field: &str) -> u64 {
    let status = fs::read_to_string(Roots::default().proc.join("self/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let packages: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(1_500);
    let files: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(500_000);

    let dir = std::env::temp_dir().join(format!("phylax-measure-{}", std::process::id()));
    let local = dir.join("var/lib/pacman/local");
    fs::create_dir_all(&local).unwrap();
    for p in 0..packages {
        let d = local.join(format!("pkg{p:05}-1.0-1"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("desc"),
            format!("%NAME%\npkg{p:05}\n\n%VERSION%\n1.0-1\n\n"),
        )
        .unwrap();
        let mut list = String::from("%FILES%\n");
        for f in (p * files / packages)..((p + 1) * files / packages) {
            writeln!(
                list,
                "usr/lib/python3.12/site-packages/pkg{p:05}/module_{f:07}.py"
            )
            .unwrap();
        }
        fs::write(d.join("files"), list).unwrap();
    }
    println!("synthetic database: {packages} packages, {files} files");
    println!("RSS before: {} kB", rss_kb("VmRSS:"));

    let roots = Roots::under(&dir);
    let t = Instant::now();
    let index = PackageIndex::open(&roots).unwrap();
    println!("build: {:?}", t.elapsed());
    println!(
        "RSS after build: {} kB (peak {} kB)",
        rss_kb("VmRSS:"),
        rss_kb("VmHWM:")
    );
    let cache = fs::metadata(dir.join("var/lib/phylax/pkgindex.bin"))
        .unwrap()
        .len();
    println!(
        "index file: {} kB for {} paths",
        cache / 1024,
        index.path_count()
    );

    let t = Instant::now();
    let mut found = 0;
    for f in (0..files).step_by(97) {
        let mut p = f * packages / files;
        while p * files / packages > f {
            p -= 1;
        }
        while (p + 1) * files / packages <= f {
            p += 1;
        }
        let path = format!("/usr/lib/python3.12/site-packages/pkg{p:05}/module_{f:07}.py");
        found += usize::from(index.owner_of(Path::new(&path)).is_some());
    }
    let queries = files.div_ceil(97);
    println!(
        "lookups: {found}/{queries} found, {:?} each",
        t.elapsed() / u32::try_from(queries).unwrap()
    );
    println!("RSS after lookups: {} kB", rss_kb("VmRSS:"));
    drop(index);

    let t = Instant::now();
    let reopened = PackageIndex::open(&roots).unwrap();
    println!(
        "reopen from cache: {:?}, RSS {} kB",
        t.elapsed(),
        rss_kb("VmRSS:")
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
