//! Programs that are trusted only in a particular way (ADR 0007 sections 2 to 6). The daemon
//! finds them among the verified package files by name; the kernel never sees a name.

/// What kind of program a trusted executable is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Runs whatever it is given: trusted only with a trusted script, or interactively.
    Interpreter,
    /// `env`: hands the script it was started for to the next program.
    Trampoline,
    /// Writes on behalf of others.
    Broker,
    /// A terminal or login program, under which an interactive shell may be trusted.
    Terminal,
    /// The package manager.
    Pacman,
}

/// Names that may carry a version, as in `python3.14`.
const VERSIONED: &[&str] = &[
    "python", "perl", "ruby", "lua", "luajit", "tclsh", "php", "guile",
];
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ash", "ksh", "mksh", "csh", "tcsh", "busybox", "node",
    "deno", "bun", "awk", "gawk", "Rscript",
];
const BROKERS: &[&str] = &["systemd", "crontab", "dconf-service"];
const TERMINALS: &[&str] = &[
    "konsole",
    "yakuake",
    "alacritty",
    "kitty",
    "foot",
    "ghostty",
    "wezterm-gui",
    "ptyxis",
    "gnome-terminal-server",
    "kgx",
    "xterm",
    "login",
    "sshd",
    "sshd-session",
    "sudo",
    "su",
    "tmux",
    "screen",
];

/// Whether the program called `name` may only ever be allowed once: an interpreter runs whatever
/// it is given and a broker writes for whoever asks, so "always" would cover anyone (T06, T01).
#[must_use]
pub fn once_only(name: &str) -> bool {
    matches!(role(name), Some(Role::Interpreter | Role::Broker))
}

/// The role of the program called `name` (a file name, not a path), if it has one.
#[must_use]
pub fn role(name: &str) -> Option<Role> {
    let unversioned = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    // The dynamic loader runs any program it is given, without that program being executed.
    let loader = name == "ld.so" || name.starts_with("ld-linux");
    if loader || INTERPRETERS.contains(&name) || VERSIONED.contains(&unversioned) {
        Some(Role::Interpreter)
    } else if name == "env" {
        Some(Role::Trampoline)
    } else if BROKERS.contains(&name) || name.starts_with("xdg-desktop-portal") {
        Some(Role::Broker)
    } else if TERMINALS.contains(&name) {
        Some(Role::Terminal)
    } else if name == "pacman" {
        Some(Role::Pacman)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_that_run_other_text_are_interpreters_whatever_their_version() {
        for name in [
            "bash",
            "python",
            "python3.14",
            "lua5.1",
            "luajit-2.1.1795877850",
            "ld-linux-x86-64.so.2",
        ] {
            assert_eq!(role(name), Some(Role::Interpreter), "{name}");
        }
    }

    #[test]
    fn the_other_roles_are_by_exact_name() {
        assert_eq!(role("env"), Some(Role::Trampoline));
        assert_eq!(role("xdg-desktop-portal-kde"), Some(Role::Broker));
        assert_eq!(role("konsole"), Some(Role::Terminal));
        assert_eq!(role("pacman"), Some(Role::Pacman));
        for name in ["cp", "pacman-key", "environment", "shred", "python-config"] {
            assert_eq!(role(name), None, "{name}");
        }
    }
}
