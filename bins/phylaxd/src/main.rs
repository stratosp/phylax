//! Phylax core daemon: always on, read-only, no network. Runs the sensors, rules, baseline, posture checks and scan scheduling, and exports the D-Bus interface.
//!
//! Milestone: M0. This is a placeholder until then.

fn main() {
    eprintln!(
        "phylaxd {} is not implemented yet (M0)",
        phylax_core::VERSION
    );
    std::process::exit(1);
}
