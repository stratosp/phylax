//! The thing a rule judges: one startup entry, as the pipeline saw it.

use crate::parse::{DesktopEntry, ParseError, Unit};
use crate::paths::Tier;

/// What happened to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// The file did not exist before.
    Created,
    /// The file existed and its content changed.
    Modified,
    /// The file was removed.
    Deleted,
}

impl Change {
    /// The name used in rules.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// A startup entry that changed. Build it with [`Entry::new`]; it parses the content for you.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The resolved absolute path.
    pub path: String,
    /// The tier of the watched path (from `WatchedPaths::classify`).
    pub tier: Tier,
    /// Whether the watched path is critical.
    pub critical: bool,
    /// What happened.
    pub change: Change,
    /// The package that owns the file, if any (from the pacman database).
    pub package: Option<String>,
    /// The parsed unit, if the path names a systemd unit.
    pub unit: Option<Unit>,
    /// The parsed entry, if the path names a `.desktop` file.
    pub desktop: Option<DesktopEntry>,
    /// Why the content could not be parsed (too large, a line too long), if so.
    pub parse_error: Option<ParseError>,
    /// Lines in the new content that were not in the previous content, comments and blank
    /// lines excluded. For a created file, every line.
    pub added_lines: Vec<String>,
}

/// Most added lines kept; the rest are dropped (the file is already suspicious by then).
const MAX_ADDED_LINES: usize = 1000;

impl Entry {
    /// Describes a change to `path`. `new` is the content after the change (`None` for a
    /// deletion) and `previous` the content before it (`None` for a creation). The content is
    /// parsed according to the file name: `*.service`, `*.socket`, `*.timer` and `*.path` as
    /// units, `*.desktop` as desktop entries; everything is also scanned for added lines.
    #[must_use]
    pub fn new(
        path: &str,
        tier: Tier,
        critical: bool,
        package: Option<&str>,
        previous: Option<&[u8]>,
        new: Option<&[u8]>,
    ) -> Self {
        let change = match (previous, new) {
            (None, Some(_)) => Change::Created,
            (_, None) => Change::Deleted,
            (Some(_), Some(_)) => Change::Modified,
        };
        let name = path.rsplit('/').next().unwrap_or("");
        let mut entry = Self {
            path: path.to_owned(),
            tier,
            critical,
            change,
            package: package.map(str::to_owned),
            unit: None,
            desktop: None,
            parse_error: None,
            added_lines: Vec::new(),
        };
        let Some(content) = new else {
            return entry;
        };
        if [".service", ".socket", ".timer", ".path"]
            .iter()
            .any(|e| name.ends_with(e))
        {
            match Unit::parse(content) {
                Ok(u) => entry.unit = Some(u),
                Err(e) => entry.parse_error = Some(e),
            }
        } else if name.ends_with(".desktop") {
            match DesktopEntry::parse(content) {
                Ok(d) => entry.desktop = Some(d),
                Err(e) => entry.parse_error = Some(e),
            }
        }
        entry.added_lines = added_lines(previous.unwrap_or_default(), content);
        entry
    }

    /// Every program the entry would run: a unit's `Exec*` programs or a desktop entry's
    /// `Exec=` program.
    #[must_use]
    pub fn programs(&self) -> Vec<&str> {
        if let Some(unit) = &self.unit {
            return unit.programs().collect();
        }
        self.desktop
            .as_ref()
            .and_then(|d| d.exec.as_ref())
            .and_then(|e| e.program.as_deref())
            .into_iter()
            .collect()
    }

    /// Every command line (program and arguments) the entry would run, as one string each.
    #[must_use]
    pub fn command_lines(&self) -> Vec<String> {
        let join = |program: &str, args: &[String]| {
            std::iter::once(program)
                .chain(args.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" ")
        };
        if let Some(unit) = &self.unit {
            return [
                &unit.exec_start_pre,
                &unit.exec_start,
                &unit.exec_start_post,
                &unit.exec_stop,
                &unit.exec_stop_post,
            ]
            .into_iter()
            .flatten()
            .filter_map(|c| c.program.as_deref().map(|p| join(p, &c.args)))
            .collect();
        }
        self.desktop
            .as_ref()
            .and_then(|d| d.exec.as_ref())
            .and_then(|e| e.program.as_deref().map(|p| join(p, &e.args)))
            .into_iter()
            .collect()
    }
}

fn added_lines(previous: &[u8], new: &[u8]) -> Vec<String> {
    let before: std::collections::HashSet<&[u8]> =
        previous.split(|&b| b == b'\n').map(trim).collect();
    new.split(|&b| b == b'\n')
        .map(trim)
        .filter(|l| !l.is_empty() && l[0] != b'#' && !before.contains(l))
        .take(MAX_ADDED_LINES)
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect()
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}
