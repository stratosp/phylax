//! `phylax` command-line interface.
//!
//! Implemented so far: `status` and `posture`. Both ask the daemon first (system bus, or the
//! session bus with `--session-bus`) and run in this process with `--local` or when no
//! daemon answers. Every other subcommand arrives with its milestone (see
//! `docs/ARCHITECTURE.md`).
//!
//! Exit codes: 0 fine, 1 any red check, 2 usage error, 3 cannot determine.

mod cli;
mod render;
mod source;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};
use phylax_core::config::Config;
use phylax_core::roots::Roots;
use phylax_posture::{Context, asd};

use cli::{Cli, Command};
use render::{EXIT_OK, EXIT_UNKNOWN, EXIT_USAGE};
use source::Bus;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and --version print to stdout and succeed; real errors are usage errors.
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { EXIT_USAGE } else { EXIT_OK });
        }
    };
    match cli.command {
        None => {
            let _ = Cli::command().print_help();
            println!();
            ExitCode::from(EXIT_OK)
        }
        Some(Command::Status) => status(&cli),
        Some(Command::Posture { asd }) => posture(&cli, asd),
    }
}

fn status(cli: &Cli) -> ExitCode {
    let roots = roots(cli);
    let resolved = source::resolve(bus(cli), source::daemon_status, || {
        source::local_status(&load_config(&roots))
    });
    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    if let Some(notice) = &resolved.notice {
        eprintln!("{notice}");
    }
    if cli.json {
        println!("{}", render::status_json(&resolved.value, resolved.source));
    } else {
        print!(
            "{}",
            render::status_text(&resolved.value, resolved.source, now(), use_color(cli))
        );
    }
    ExitCode::from(EXIT_OK)
}

fn posture(cli: &Cli, asd_only: bool) -> ExitCode {
    let roots = roots(cli);
    let resolved = source::resolve(bus(cli), source::daemon_posture, || {
        let config = load_config(&roots);
        source::local_posture(&Context::new(roots, config))
    });
    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    if let Some(notice) = &resolved.notice {
        eprintln!("{notice}");
    }
    let results: Vec<(String, String)> = resolved
        .value
        .iter()
        .map(|i| (i.id.clone(), i.status.clone()))
        .collect();
    let coverage = asd::coverage(&asd::Mapping::shipped(), &results);
    let color = use_color(cli);
    if cli.json {
        println!(
            "{}",
            render::posture_json(&resolved.value, &coverage, resolved.source)
        );
    } else if asd_only {
        print!("{}", render::asd_text(&coverage, color));
    } else {
        print!("{}", render::posture_text(&resolved.value, color));
        if !coverage.is_empty() {
            println!();
            print!("{}", render::asd_text(&coverage, color));
        }
    }
    ExitCode::from(render::posture_exit_code(&resolved.value))
}

/// Reports an error that stops the command and exits 3.
fn fail(message: &str) -> ExitCode {
    eprintln!("phylax: {message}");
    ExitCode::from(EXIT_UNKNOWN)
}

/// The bus to ask, or `None` for a local run.
fn bus(cli: &Cli) -> Option<Bus> {
    if cli.local {
        None
    } else if cli.session_bus {
        Some(Bus::Session)
    } else {
        Some(Bus::System)
    }
}

fn roots(cli: &Cli) -> Roots {
    cli.roots
        .as_deref()
        .map_or_else(Roots::default, Roots::under)
}

/// Loads `<etc>/phylax/phylax.toml` from the given roots; a bad file warns and gives the
/// defaults.
fn load_config(roots: &Roots) -> Config {
    let path: PathBuf = roots.etc.join("phylax/phylax.toml");
    Config::load(&path).unwrap_or_else(|e| {
        eprintln!("phylax: {e}; using the default configuration");
        Config::default()
    })
}

/// Colour only for text on a terminal, and never when `NO_COLOR` is set or the terminal is
/// `dumb`.
fn use_color(cli: &Cli) -> bool {
    !cli.json
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var_os("TERM").is_none_or(|t| t != "dumb")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
