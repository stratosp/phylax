//! Which paths the persistence monitor watches, and in which tier.
//!
//! One place answers "is this path watched, and how strictly" for a given system and set of
//! users (ARCHITECTURE section 4A, ADR 0007, threats T04 and T05). The kernel-side programs get
//! their watch map from [`WatchedPaths::entries`]; the inotify fallback and the rules engine
//! call [`WatchedPaths::classify`].
//!
//! Paths here are **resolved absolute paths as the kernel reports them**. [`WatchedPaths::classify`]
//! never normalises: `..`, `.`, empty components and magic links (`/proc/self/fd/...`) are
//! rejected, because silently cleaning them up would hide exactly the tricks T04 is about. A
//! caller that holds a dentry resolves it first.
//!
//! Matching is by path components, never by string prefix: `/etc/pam.d.bak` is not under
//! `/etc/pam.d`.

use std::fmt;
use std::io;

use crate::config::Watch;
use crate::roots::Roots;
use crate::users::{Home, homes};

/// How strictly a watched path is protected. Ordered: [`Tier::Blocked`] is the stricter one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// High-churn locations: a change is reported and can be reverted afterwards.
    Alert,
    /// Core startup locations: an untrusted write is refused as it happens (BPF-LSM).
    Blocked,
}

impl Tier {
    /// The name used in logs, the CLI and D-Bus replies.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Blocked => "blocked",
        }
    }
}

/// What an entry's path denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shape {
    /// Exactly this file.
    File,
    /// This path and everything below it (a directory tree; also fine for a file).
    Tree,
    /// A pattern with `*`, `?` or `**`; it covers what it matches and everything below.
    Glob,
}

/// Where an entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The built-in tables.
    Default,
    /// `[watch] extra_blocked` or `extra_alert` in the configuration.
    Config,
}

/// One watched path or pattern, for one user where it is per-user.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WatchedPath {
    /// Absolute path or pattern, `~` already expanded.
    pub path: String,
    /// What it denotes.
    pub shape: Shape,
    /// How strictly it is protected.
    pub tier: Tier,
    /// Even trusted programs are refused here unless pacman writes it (ADR 0007). Only ever
    /// set on [`Tier::Blocked`] entries.
    pub critical: bool,
    /// Where the entry came from.
    pub source: Source,
}

/// A configured pattern that was ignored, and why. The daemon logs these; nothing is
/// silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    /// The setting it came from: `extra_blocked`, `extra_alert` or `exclude`.
    pub setting: &'static str,
    /// The pattern as written.
    pub pattern: String,
    /// What is wrong with it.
    pub reason: &'static str,
}

/// Why a path could not be classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Not an absolute path.
    NotAbsolute,
    /// Contains a `.` or `..` component, an empty component (`//`), or a NUL byte.
    NotResolved,
    /// A path under `/proc` or `/dev/fd`, which can stand for any other file.
    MagicLink,
    /// Longer than the supported maximum.
    TooLong,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAbsolute => "path is not absolute",
            Self::NotResolved => "path is not resolved (., .., // or NUL)",
            Self::MagicLink => "path goes through /proc or /dev/fd, which can name any file",
            Self::TooLong => "path is too long",
        })
    }
}

impl std::error::Error for PathError {}

/// The result of [`WatchedPaths::classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match<'a> {
    /// The strictest tier of every entry that matched.
    pub tier: Tier,
    /// True if any matching entry is critical.
    pub critical: bool,
    /// The deciding entry: strictest tier, then critical, then most specific.
    pub entry: &'a WatchedPath,
}

/// The longest path and pattern accepted.
const MAX_LEN: usize = 4096;
/// Most wildcard components in one pattern; keeps matching cheap.
const MAX_WILDCARDS: usize = 8;

/// A validated pattern, split into components.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Pattern {
    parts: Vec<String>,
    shape: Shape,
}

impl Pattern {
    /// Validates an absolute path or pattern.
    fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_LEN {
            return Err("longer than 4096 bytes");
        }
        if !text.starts_with('/') {
            return Err("must start with / or ~/");
        }
        if text.contains(['\0', '[', ']', '{', '}', '\\']) {
            return Err("character classes, braces and escapes are not supported");
        }
        let trimmed = text.strip_suffix('/').unwrap_or(text);
        let parts: Vec<String> = trimmed.split('/').skip(1).map(str::to_owned).collect();
        if parts.is_empty() || parts.iter().any(String::is_empty) {
            return Err("empty path or empty component");
        }
        if parts.iter().any(|p| p == "." || p == "..") {
            return Err("contains . or ..");
        }
        let wild = |p: &String| p.contains(['*', '?']);
        if parts[0].contains(['*', '?']) {
            return Err("the first component must be literal");
        }
        if parts.iter().filter(|p| wild(p)).count() > MAX_WILDCARDS {
            return Err("too many wildcard components");
        }
        if parts.iter().any(|p| p.contains("**") && p != "**") {
            return Err("** must be a whole component");
        }
        let shape = if parts.iter().any(wild) {
            Shape::Glob
        } else {
            Shape::Tree
        };
        Ok(Self { parts, shape })
    }

    /// True if this pattern covers `path`: it matches the path or one of its ancestors.
    fn covers(&self, path: &[&str]) -> bool {
        match self.shape {
            Shape::File => {
                self.parts.len() == path.len() && self.parts.iter().zip(path).all(|(a, b)| a == b)
            }
            Shape::Tree => {
                path.len() >= self.parts.len() && self.parts.iter().zip(path).all(|(a, b)| a == b)
            }
            Shape::Glob => (1..=path.len()).any(|n| glob_components(&self.parts, &path[..n])),
        }
    }
}

/// Matches pattern components against path components. `**` matches zero or more components.
fn glob_components(pattern: &[String], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => {
            (0..=path.len()).any(|skip| glob_components(rest, &path[skip..]))
        }
        Some((first, rest)) => path.split_first().is_some_and(|(head, tail)| {
            glob_name(first.as_bytes(), head.as_bytes()) && glob_components(rest, tail)
        }),
    }
}

/// Matches one component: `*` is any run of bytes, `?` any one byte. Linear time.
fn glob_name(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) && pattern[p] != b'*'
        {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, n));
            p += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

/// A built-in table row: path with `~` for the user's home, shape, tier, critical.
type Row = (&'static str, Shape, Tier, bool);

const B: Tier = Tier::Blocked;
const A: Tier = Tier::Alert;
const NOT_CRITICAL: bool = false;
const CRITICAL: bool = true;

/// System-wide paths (ARCHITECTURE section 4A). Every row of the T05 list that was confirmed
/// against upstream documentation is here; see the table in `docs/ARCHITECTURE.md`.
const SYSTEM: &[Row] = &[
    ("/etc/systemd/system", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/systemd/user", Shape::Tree, B, NOT_CRITICAL),
    ("/usr/lib/systemd/system", Shape::Tree, B, NOT_CRITICAL),
    ("/usr/lib/systemd/user", Shape::Tree, B, NOT_CRITICAL),
    (
        "/etc/systemd/system-generators",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    ("/etc/systemd/user-generators", Shape::Tree, B, NOT_CRITICAL),
    (
        "/usr/lib/systemd/system-generators",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    (
        "/usr/lib/systemd/user-generators",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    ("/etc/ld.so.preload", Shape::File, B, CRITICAL),
    ("/etc/ld.so.conf", Shape::File, B, NOT_CRITICAL),
    ("/etc/ld.so.conf.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/cron*", Shape::Glob, B, NOT_CRITICAL),
    ("/var/spool/cron", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/sudoers", Shape::File, B, CRITICAL),
    ("/etc/sudoers.d", Shape::Tree, B, CRITICAL),
    ("/etc/profile.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/environment", Shape::File, B, NOT_CRITICAL),
    ("/etc/environment.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/pam.d", Shape::Tree, B, CRITICAL),
    ("/etc/xdg/autostart", Shape::Tree, B, NOT_CRITICAL),
    (
        "/etc/xdg/plasma-workspace/env",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    ("/etc/xprofile", Shape::File, B, NOT_CRITICAL),
    ("/etc/udev/rules.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/modules-load.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/modprobe.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/mkinitcpio.conf", Shape::File, B, NOT_CRITICAL),
    ("/etc/mkinitcpio.conf.d", Shape::Tree, B, NOT_CRITICAL),
    ("/etc/ssh/sshd_config*", Shape::Glob, B, CRITICAL),
];

/// Per-user paths, `~` standing for each home (root's included).
const PER_USER: &[Row] = &[
    ("~/.config/systemd/user", Shape::Tree, B, NOT_CRITICAL),
    ("~/.local/share/systemd/user", Shape::Tree, B, NOT_CRITICAL),
    ("~/.config/autostart", Shape::Tree, B, NOT_CRITICAL),
    ("~/.config/autostart-scripts", Shape::Tree, B, NOT_CRITICAL),
    (
        "~/.config/plasma-workspace/env",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    (
        "~/.config/plasma-workspace/shutdown",
        Shape::Tree,
        B,
        NOT_CRITICAL,
    ),
    ("~/.config/environment.d", Shape::Tree, B, NOT_CRITICAL),
    ("~/.config/fish/conf.d", Shape::Tree, B, NOT_CRITICAL),
    ("~/.ssh/authorized_keys", Shape::File, B, NOT_CRITICAL),
    // Alert tier: files people and installers edit often.
    ("~/.bashrc", Shape::File, A, NOT_CRITICAL),
    ("~/.bash_profile", Shape::File, A, NOT_CRITICAL),
    ("~/.bash_login", Shape::File, A, NOT_CRITICAL),
    ("~/.profile", Shape::File, A, NOT_CRITICAL),
    ("~/.zshenv", Shape::File, A, NOT_CRITICAL),
    ("~/.zprofile", Shape::File, A, NOT_CRITICAL),
    ("~/.zshrc", Shape::File, A, NOT_CRITICAL),
    ("~/.zlogin", Shape::File, A, NOT_CRITICAL),
    ("~/.xprofile", Shape::File, A, NOT_CRITICAL),
    ("~/.config/fish/config.fish", Shape::File, A, NOT_CRITICAL),
    ("~/.local/share/applications", Shape::Tree, A, NOT_CRITICAL),
    ("~/.ssh/config", Shape::File, A, NOT_CRITICAL),
];

/// Paths that are never watched by default. Flatpak writes its generated launchers under
/// its `exports` directories, outside every watched path today; they are listed so that a
/// future watched parent does not flood the user with them.
const DEFAULT_EXCLUDES: &[&str] = &["~/.local/share/flatpak/exports", "/var/lib/flatpak/exports"];

/// The watched paths for one system: built-in tables for root and each ordinary user, plus the
/// `[watch]` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedPaths {
    entries: Vec<WatchedPath>,
    /// Parsed form of each entry, same order.
    patterns: Vec<Pattern>,
    excludes: Vec<Pattern>,
    rejected: Vec<Rejected>,
}

impl WatchedPaths {
    /// Builds the table for the users in `<etc>/passwd` under `roots`.
    ///
    /// # Errors
    /// If `<etc>/passwd` cannot be read.
    pub fn resolve(roots: &Roots, watch: &Watch) -> Result<Self, io::Error> {
        let (root, users) = homes(roots)?;
        let mut all = vec![root];
        all.extend(users);
        Ok(Self::from_homes(&all, watch))
    }

    /// Builds the table for these homes. [`WatchedPaths::resolve`] without the file read.
    #[must_use]
    pub fn from_homes(homes: &[Home], watch: &Watch) -> Self {
        let mut entries = Vec::new();
        let mut excludes = Vec::new();
        let mut rejected = Vec::new();

        for (path, shape, tier, critical) in SYSTEM {
            entries.push(WatchedPath {
                path: (*path).to_owned(),
                shape: *shape,
                tier: *tier,
                critical: *critical,
                source: Source::Default,
            });
        }
        for home in homes {
            for (template, shape, tier, critical) in PER_USER {
                entries.push(WatchedPath {
                    path: expand(template, &home.shown),
                    shape: *shape,
                    tier: *tier,
                    critical: *critical,
                    source: Source::Default,
                });
            }
        }
        let homes_shown: Vec<&str> = homes.iter().map(|h| h.shown.as_str()).collect();
        for (setting, tier, list) in [
            ("extra_blocked", B, &watch.extra_blocked),
            ("extra_alert", A, &watch.extra_alert),
        ] {
            for pattern in list {
                for expanded in expand_all(pattern, &homes_shown) {
                    match Pattern::parse(&expanded) {
                        Ok(p) => entries.push(WatchedPath {
                            path: expanded,
                            shape: p.shape,
                            tier,
                            critical: false,
                            source: Source::Config,
                        }),
                        Err(reason) => rejected.push(Rejected {
                            setting,
                            pattern: pattern.clone(),
                            reason,
                        }),
                    }
                }
            }
        }
        let default_excludes = DEFAULT_EXCLUDES.iter().map(|s| (*s).to_owned());
        for pattern in default_excludes.chain(watch.exclude.iter().cloned()) {
            let configured = !DEFAULT_EXCLUDES.contains(&pattern.as_str());
            for expanded in expand_all(&pattern, &homes_shown) {
                match Pattern::parse(&expanded) {
                    Ok(p) => excludes.push(p),
                    Err(reason) if configured => {
                        rejected.push(Rejected {
                            setting: "exclude",
                            pattern: pattern.clone(),
                            reason,
                        });
                    }
                    Err(_) => {}
                }
            }
        }
        // The same entry can arrive twice (a config pattern equal to a default, or one that
        // expands to the same text for several users); keep the first.
        let mut seen = std::collections::HashSet::new();
        entries.retain(|e| seen.insert(e.clone()));
        let mut seen = Vec::new();
        rejected.retain(|r| {
            let new = !seen.contains(r);
            if new {
                seen.push(r.clone());
            }
            new
        });
        let patterns = entries
            .iter()
            .map(|e| {
                // Entries come from the tables and from validated configuration, so they parse.
                let mut pattern = Pattern::parse(&e.path).unwrap_or(Pattern {
                    parts: Vec::new(),
                    shape: Shape::File,
                });
                if e.shape == Shape::File {
                    pattern.shape = Shape::File;
                }
                pattern
            })
            .collect();
        Self {
            entries,
            patterns,
            excludes,
            rejected,
        }
    }

    /// Every watched entry, defaults first, for the kernel-side watch map and `phylax-monitor status`.
    #[must_use]
    pub fn entries(&self) -> &[WatchedPath] {
        &self.entries
    }

    /// Configured patterns that were ignored, with the reason.
    #[must_use]
    pub fn rejected(&self) -> &[Rejected] {
        &self.rejected
    }

    /// The tier and deciding entry for an absolute, resolved `path`, or `None` if it is not
    /// watched (or is excluded, which wins over both tiers).
    ///
    /// # Errors
    /// [`PathError`] if `path` is relative, not resolved, or goes through a magic link.
    pub fn classify(&self, path: &str) -> Result<Option<Match<'_>>, PathError> {
        let parts = split_resolved(path)?;
        if self.excludes.iter().any(|e| e.covers(&parts)) {
            return Ok(None);
        }
        let mut best: Option<(&WatchedPath, usize)> = None;
        let mut critical = false;
        let mut tier = Tier::Alert;
        for (entry, pattern) in self.entries.iter().zip(&self.patterns) {
            if pattern.parts.is_empty() || !pattern.covers(&parts) {
                continue;
            }
            critical |= entry.critical;
            tier = tier.max(entry.tier);
            let rank = (entry.tier, entry.critical, pattern.parts.len());
            if best.is_none_or(|(b, specificity)| rank > (b.tier, b.critical, specificity)) {
                best = Some((entry, pattern.parts.len()));
            }
        }
        Ok(best.map(|(entry, _)| Match {
            tier,
            critical,
            entry,
        }))
    }
}

/// Expands a leading `~` to `home`.
fn expand(template: &str, home: &str) -> String {
    template
        .strip_prefix('~')
        .map_or_else(|| template.to_owned(), |rest| format!("{home}{rest}"))
}

/// A `~/` pattern once per home; anything else once as written.
fn expand_all(pattern: &str, homes: &[&str]) -> Vec<String> {
    if pattern == "~" || pattern.starts_with("~/") {
        homes.iter().map(|h| expand(pattern, h)).collect()
    } else {
        vec![pattern.to_owned()]
    }
}

/// Splits an absolute path into components, refusing anything not already resolved.
fn split_resolved(path: &str) -> Result<Vec<&str>, PathError> {
    if path.len() > MAX_LEN {
        return Err(PathError::TooLong);
    }
    if !path.starts_with('/') {
        return Err(PathError::NotAbsolute);
    }
    let body = path.strip_suffix('/').unwrap_or(path);
    let parts: Vec<&str> = body.split('/').skip(1).collect();
    if path.contains('\0')
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(PathError::NotResolved);
    }
    let magic = parts.first() == Some(&"proc")
        || (parts.first() == Some(&"dev")
            && matches!(parts.get(1), Some(&("fd" | "stdin" | "stdout" | "stderr"))));
    if magic {
        return Err(PathError::MagicLink);
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(shown: &str) -> Home {
        Home {
            shown: shown.to_owned(),
            real: shown.into(),
        }
    }

    fn table(watch: &Watch) -> WatchedPaths {
        WatchedPaths::from_homes(
            &[home("/root"), home("/home/alice"), home("/home/bob")],
            watch,
        )
    }

    fn tier(t: &WatchedPaths, path: &str) -> Option<Tier> {
        t.classify(path).unwrap().map(|m| m.tier)
    }

    #[test]
    fn expands_per_user_paths_for_root_and_each_user() {
        let t = table(&Watch::default());
        for home in ["/root", "/home/alice", "/home/bob"] {
            assert_eq!(
                tier(&t, &format!("{home}/.config/autostart/x.desktop")),
                Some(Tier::Blocked),
                "{home}"
            );
            assert_eq!(
                tier(&t, &format!("{home}/.bashrc")),
                Some(Tier::Alert),
                "{home}"
            );
        }
        assert_eq!(tier(&t, "/home/carol/.config/autostart/x.desktop"), None);
    }

    #[test]
    fn system_paths_are_blocked_and_the_edits_by_users_are_alert_only() {
        let t = table(&Watch::default());
        for p in [
            "/etc/systemd/system/evil.service",
            "/usr/lib/systemd/user/evil.service",
            "/etc/ld.so.conf.d/evil.conf",
            "/etc/modprobe.d/x.conf",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/cron.d/job",
            "/etc/crontab",
            "/var/spool/cron/alice",
            "/etc/xdg/autostart/x.desktop",
            "/home/alice/.ssh/authorized_keys",
        ] {
            assert_eq!(tier(&t, p), Some(Tier::Blocked), "{p}");
        }
        for p in [
            "/home/alice/.zshrc",
            "/home/alice/.profile",
            "/home/alice/.ssh/config",
            "/home/alice/.local/share/applications/x.desktop",
        ] {
            assert_eq!(tier(&t, p), Some(Tier::Alert), "{p}");
        }
    }

    #[test]
    fn unwatched_paths_match_nothing() {
        let t = table(&Watch::default());
        for p in [
            "/",
            "/etc",
            "/etc/hostname",
            "/home/alice/Documents/a.txt",
            "/etc/pam.d.bak",
            "/etc/systemd/system.conf",
            "/tmp/x",
        ] {
            assert_eq!(tier(&t, p), None, "{p}");
        }
    }

    #[test]
    fn matching_is_by_component_not_by_string_prefix() {
        let t = table(&Watch::default());
        assert_eq!(tier(&t, "/etc/pam.d"), Some(Tier::Blocked));
        assert_eq!(tier(&t, "/etc/pam.d/system-auth"), Some(Tier::Blocked));
        assert_eq!(tier(&t, "/etc/pam.dx/system-auth"), None);
        // A File entry covers only itself.
        assert_eq!(tier(&t, "/home/alice/.bashrc"), Some(Tier::Alert));
        assert_eq!(tier(&t, "/home/alice/.bashrc/x"), None);
        assert_eq!(tier(&t, "/home/alice/.bashrc.bak"), None);
    }

    #[test]
    fn critical_paths_are_marked() {
        let t = table(&Watch::default());
        for p in [
            "/etc/ld.so.preload",
            "/etc/sudoers",
            "/etc/sudoers.d/90-x",
            "/etc/pam.d/su",
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/x.conf",
        ] {
            let m = t.classify(p).unwrap().unwrap();
            assert!(m.critical, "{p}");
            assert_eq!(m.tier, Tier::Blocked, "{p}");
        }
        assert!(
            !t.classify("/etc/systemd/system/x.service")
                .unwrap()
                .unwrap()
                .critical
        );
        assert!(
            !t.classify("/etc/ssh/ssh_config").is_ok_and(|m| m.is_some()),
            "client config is not watched"
        );
    }

    #[test]
    fn the_stricter_tier_wins_when_a_path_is_in_two() {
        let watch = Watch {
            extra_blocked: vec!["~/.bashrc".into()],
            extra_alert: vec!["/etc/pam.d".into()],
            exclude: vec![],
        };
        let t = table(&watch);
        let m = t.classify("/home/alice/.bashrc").unwrap().unwrap();
        assert_eq!(m.tier, Tier::Blocked);
        assert_eq!(m.entry.source, Source::Config);
        // Alert in config cannot weaken a default blocked, critical entry.
        let m = t.classify("/etc/pam.d/su").unwrap().unwrap();
        assert_eq!((m.tier, m.critical), (Tier::Blocked, true));
    }

    #[test]
    fn config_extras_support_home_expansion_and_globs() {
        let watch = Watch {
            extra_blocked: vec!["~/.config/myapp*".into(), "/opt/tool/**/hooks".into()],
            extra_alert: vec!["/srv/data".into()],
            exclude: vec![],
        };
        let t = table(&watch);
        assert_eq!(
            tier(&t, "/home/bob/.config/myapp-extra/a"),
            Some(Tier::Blocked)
        );
        assert_eq!(tier(&t, "/root/.config/myapp"), Some(Tier::Blocked));
        assert_eq!(tier(&t, "/opt/tool/a/b/hooks/pre"), Some(Tier::Blocked));
        assert_eq!(tier(&t, "/opt/tool/hooks"), Some(Tier::Blocked));
        assert_eq!(tier(&t, "/opt/tool/a/other"), None);
        assert_eq!(tier(&t, "/srv/data/x"), Some(Tier::Alert));
        assert_eq!(t.rejected(), []);
    }

    #[test]
    fn exclude_wins_over_both_tiers() {
        let watch = Watch {
            extra_blocked: vec![],
            extra_alert: vec![],
            exclude: vec![
                "~/.config/autostart/ignored".into(),
                "/etc/cron.hourly/*.keep".into(),
            ],
        };
        let t = table(&watch);
        assert_eq!(
            tier(&t, "/home/alice/.config/autostart/ignored/a.desktop"),
            None
        );
        assert_eq!(
            tier(&t, "/home/alice/.config/autostart/other.desktop"),
            Some(Tier::Blocked)
        );
        assert_eq!(tier(&t, "/etc/cron.hourly/a.keep"), None);
        assert_eq!(tier(&t, "/etc/cron.hourly/a"), Some(Tier::Blocked));
    }

    #[test]
    fn flatpak_exports_are_excluded_by_default() {
        let t = WatchedPaths::from_homes(
            &[home("/home/alice")],
            &Watch {
                extra_alert: vec!["/var/lib/flatpak".into()],
                ..Watch::default()
            },
        );
        assert_eq!(
            tier(&t, "/var/lib/flatpak/exports/share/applications/a.desktop"),
            None
        );
        assert_eq!(tier(&t, "/var/lib/flatpak/repo/x"), Some(Tier::Alert));
    }

    #[test]
    fn unusable_config_patterns_are_reported_not_applied() {
        let watch = Watch {
            extra_blocked: vec![
                "relative/path".into(),
                "/".into(),
                "/etc/../x".into(),
                "/*/bin".into(),
                "/a/[bc]".into(),
                "/a//b".into(),
                "/a/b**".into(),
            ],
            extra_alert: vec![],
            exclude: vec!["*".into()],
        };
        let t = table(&watch);
        assert_eq!(t.rejected().len(), 8, "{:?}", t.rejected());
        assert!(t.rejected().iter().any(|r| r.setting == "exclude"));
        assert!(t.entries().iter().all(|e| e.source == Source::Default));
        assert_eq!(
            tier(&t, "/etc/hostname"),
            None,
            "a rejected exclude must not exclude everything"
        );
    }

    #[test]
    fn inputs_that_are_not_resolved_are_rejected_not_normalised() {
        let t = table(&Watch::default());
        assert_eq!(t.classify("etc/pam.d/su"), Err(PathError::NotAbsolute));
        assert_eq!(t.classify(""), Err(PathError::NotAbsolute));
        assert_eq!(
            t.classify("/etc/pam.d/../pam.d/su"),
            Err(PathError::NotResolved)
        );
        assert_eq!(t.classify("/etc/./pam.d/su"), Err(PathError::NotResolved));
        assert_eq!(t.classify("/etc//pam.d/su"), Err(PathError::NotResolved));
        assert_eq!(
            t.classify("/etc/pam.d/su\0.txt"),
            Err(PathError::NotResolved)
        );
        assert_eq!(t.classify("/proc/self/fd/3"), Err(PathError::MagicLink));
        assert_eq!(
            t.classify("/proc/1234/root/etc/pam.d/su"),
            Err(PathError::MagicLink)
        );
        assert_eq!(t.classify("/dev/fd/4"), Err(PathError::MagicLink));
        assert_eq!(
            t.classify(&format!("/{}", "a/".repeat(3000))),
            Err(PathError::TooLong)
        );
        // A trailing slash is the same directory.
        assert_eq!(tier(&t, "/etc/pam.d/"), Some(Tier::Blocked));
    }

    #[test]
    fn the_match_names_the_deciding_entry() {
        let watch = Watch {
            extra_blocked: vec!["/etc/systemd/system/deep/er".into()],
            ..Watch::default()
        };
        let t = table(&watch);
        let m = t
            .classify("/etc/systemd/system/deep/er/x")
            .unwrap()
            .unwrap();
        assert_eq!(
            m.entry.path, "/etc/systemd/system/deep/er",
            "the most specific blocked entry"
        );
    }

    #[test]
    fn glob_names() {
        assert!(glob_name(b"sshd_config*", b"sshd_config"));
        assert!(glob_name(b"sshd_config*", b"sshd_config.d"));
        assert!(!glob_name(b"sshd_config*", b"ssh_config"));
        assert!(glob_name(b"a?c", b"abc"));
        assert!(!glob_name(b"a?c", b"ac"));
        assert!(glob_name(b"*", b""));
        assert!(glob_name(b"a*b*c", b"aXXbYYc"));
        assert!(!glob_name(b"a*b*c", b"aXXbYY"));
        // Many stars against a long non-matching name stays fast (no backtracking blow-up).
        let name = "a".repeat(5000);
        assert!(!glob_name(b"*a*a*a*a*a*a*a*a*b", name.as_bytes()));
    }

    #[test]
    fn every_default_row_parses_and_critical_means_blocked() {
        for (path, shape, tier, critical) in SYSTEM.iter().chain(PER_USER) {
            let p =
                Pattern::parse(&expand(path, "/home/u")).unwrap_or_else(|e| panic!("{path}: {e}"));
            if *shape == Shape::Glob {
                assert_eq!(p.shape, Shape::Glob, "{path}");
            }
            assert!(!critical || *tier == Tier::Blocked, "{path}");
        }
        assert!(
            DEFAULT_EXCLUDES
                .iter()
                .all(|e| Pattern::parse(&expand(e, "/home/u")).is_ok())
        );
    }
}
