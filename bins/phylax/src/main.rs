//! `phylax` command-line interface.
//!
//! Implemented so far: `--version`, `posture`. Every other subcommand arrives with its
//! milestone (see `docs/ARCHITECTURE.md`).

use std::process::ExitCode;

use phylax_core::Status;
use phylax_core::roots::Roots;

const USAGE: &str = "\
Usage: phylax <command>

Commands:
  posture      Show the security posture checks
  --version    Show the version
  --help       Show this help";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("phylax {}", phylax_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("posture") => posture(),
        Some("--help" | "-h") | None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("phylax: unknown command '{other}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Prints every posture check; exits 1 if any check is red.
fn posture() -> ExitCode {
    let results = phylax_posture::run_all(&Roots::default());
    let mut any_red = false;
    for r in &results {
        any_red |= r.status == Status::Red;
        println!("[{:<7}] {}: {}", r.status, r.title, r.detail);
        if let Some(fix) = &r.fix {
            println!("          fix: {fix}");
        }
    }
    if any_red {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
