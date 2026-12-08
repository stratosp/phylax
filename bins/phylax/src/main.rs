//! `phylax` command-line interface.
//!
//! Implemented so far: `--version`, `posture`. Every other subcommand arrives with its
//! milestone (see `docs/ARCHITECTURE.md`).

use std::process::ExitCode;

use phylax_core::Status;
use phylax_core::config::{self, Config};
use phylax_core::roots::Roots;
use phylax_posture::Context;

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
    let config = Config::load(config::DEFAULT_PATH).unwrap_or_else(|e| {
        eprintln!("phylax: {e}; using the default configuration");
        Config::default()
    });
    let results = phylax_posture::run_all(&Context::new(Roots::default(), config));
    let mut any_red = false;
    for r in &results {
        any_red |= r.status == Status::Red;
        println!("[{:<7}] {}: {}", r.status, r.title, r.detail);
        println!("          {}", r.summary);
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
