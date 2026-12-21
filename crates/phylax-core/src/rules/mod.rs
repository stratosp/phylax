//! The rules engine: assigns a severity and a plain-language reason to a startup entry
//! (ARCHITECTURE 4A, pipeline step 5; threats T20, T22).
//!
//! # Rule files
//!
//! YAML, one `rules:` list per file:
//!
//! ```yaml
//! rules:
//!   - id: persist-exec-temp-dir
//!     title: Startup entry runs a program from a temporary folder
//!     severity: high              # info | low | medium | high | critical
//!     reason: >-
//!       This entry would start {program}, which lives in a folder any program can write to.
//!     enabled: true               # optional; `false` switches a shipped rule off
//!     applies_to:                 # optional; both conditions must hold
//!       tiers: [blocked, alert]
//!       paths: ["/etc/systemd/system/**", "~/.config/autostart/*"]
//!       critical: true            # only paths flagged critical
//!     match:                      # one test, or all / any / not of several
//!       all:
//!         - exec_under: ["/tmp", "/dev/shm"]
//!         - not: { owned_by_package: true }
//! ```
//!
//! `reason` is shown first (ADR 0004 section 1). `{path}` and `{program}` are replaced by the
//! entry's path and first program, **sanitised, shortened and put in quotes**: they are
//! attacker text and are never shown as Phylax's own words (T20). No other `{...}` is allowed.
//!
//! The tests are listed on the [`Test`] documentation below; every one has a boolean or a
//! list of values.
//!
//! # Limits (T22)
//!
//! A file is at most 64 KiB, with at most 100 rules; a directory is read for at most 200
//! files; there are at most 1000 rules in total; a match expression has at most 32 parts and
//! 5 levels; lists and strings are short. YAML anchors and aliases are not accepted (so no
//! "billion laughs"). A file that is not valid YAML, or uses a test name this version does not
//! know, is skipped whole; a rule that parses but breaks a limit or a check is skipped alone.
//! Either way it is reported in the [`LoadReport`], and loading is never fatal.

mod entry;
mod expr;
mod glob;

pub use entry::{Change, Entry};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_saphyr::{Budget, Options};

use crate::paths::Tier;
use crate::roots::Roots;
use crate::{Severity, parse};
use expr::{Expr, Raw};
use glob::Glob;

/// Largest rule file, 64 KiB.
pub const MAX_RULE_FILE_BYTES: u64 = 64 * 1024;
/// Most rules in one file.
pub const MAX_RULES_PER_FILE: usize = 100;
/// Most rule files read from one directory.
pub const MAX_FILES_PER_DIR: usize = 200;
/// Most rules loaded in total.
pub const MAX_RULES: usize = 1000;
/// Longest `id`, `title` or `reason`.
const MAX_TEXT_BYTES: usize = 400;
/// Longest piece of attacker text put into a `reason`.
const MAX_SUBSTITUTION_BYTES: usize = 200;

/// Documentation of the match tests. Each is a key under `match` (or inside `all`, `any`,
/// `not`):
///
/// | Test | Value | True when |
/// | --- | --- | --- |
/// | `exec_under` | list of absolute paths | a program the entry runs is under one of them (also after resolving `..`) |
/// | `exec_hidden_dir` | bool | a program sits in a hidden directory (`.local/bin` and `.cargo/bin` excepted) |
/// | `exec_user_writable` | bool | a program is under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or `/run/user` |
/// | `exec_shell_inline` | bool | a program is a shell or interpreter given code with `-c` or similar |
/// | `command_contains` | list of words | a command line contains one (case-insensitive) |
/// | `restart` | list of values | the unit's `Restart=` is one of them |
/// | `change` | `created`, `modified`, `deleted` | the file change is one of them |
/// | `owned_by_package` | bool | a package owns the file |
/// | `added_line_contains` | list of words | a line added by this change contains one |
/// | `has_added_lines` | bool | the change added any line |
/// | `unparseable` | bool | the content was too large to parse |
/// | `is_unit`, `is_desktop` | bool | the file is a unit, or a desktop entry |
#[derive(Debug, Clone, Copy)]
pub struct Test;

/// One rule firing on one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The rule's id.
    pub rule_id: String,
    /// The rule's title.
    pub title: String,
    /// How serious it is.
    pub severity: Severity,
    /// The plain-language reason, with `{path}` and `{program}` filled in (sanitised, quoted).
    pub reason: String,
}

/// A rule that was refused or a file that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The rule file.
    pub file: PathBuf,
    /// The rule's id, if it got that far.
    pub rule: Option<String>,
    /// What is wrong, in one line. Never contains the file's content beyond the rule's own id.
    pub message: String,
}

/// What loading found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// Rules now active.
    pub loaded: usize,
    /// Everything that was skipped, and why.
    pub problems: Vec<Problem>,
}

#[derive(Debug, Clone)]
struct Rule {
    id: String,
    title: String,
    severity: Severity,
    reason: String,
    tiers: Vec<Tier>,
    paths: Vec<Glob>,
    critical: Option<bool>,
    expr: Expr,
}

/// The loaded rules.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    #[serde(flatten)]
    #[allow(
        clippy::zero_sized_map_values,
        reason = "only the keys matter: unknown ones are refused"
    )]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
    id: String,
    title: String,
    severity: String,
    reason: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    applies_to: RawApplies,
    r#match: Raw,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApplies {
    #[serde(default)]
    tiers: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    critical: Option<bool>,
}

fn yes() -> bool {
    true
}

impl Rules {
    /// Loads the shipped persistence rules (`<usr>/share/phylax/rules/persistence`) and the
    /// local ones (`<etc>/phylax/rules.d`). See [`Rules::load_dirs`].
    #[must_use]
    pub fn load(roots: &Roots) -> (Self, LoadReport) {
        Self::load_dirs(
            &roots.usr.join("share/phylax/rules/persistence"),
            &roots.etc.join("phylax/rules.d"),
        )
    }

    /// Loads the rules in `shipped`, then those in `local`. A missing directory is empty.
    ///
    /// Within one directory files are read in name order and a repeated id keeps the first
    /// and reports the rest. A local rule with the id of a shipped one replaces it, and
    /// `enabled: false` there switches the shipped rule off. A malformed rule is reported
    /// and skipped; loading never fails.
    #[must_use]
    pub fn load_dirs(shipped: &Path, local: &Path) -> (Self, LoadReport) {
        let mut report = LoadReport::default();
        let mut by_id: BTreeMap<String, Rule> = BTreeMap::new();
        for (dir, is_local) in [(shipped, false), (local, true)] {
            let mut seen_here: BTreeSet<String> = BTreeSet::new();
            for (file, parsed) in read_dir(dir, &mut report) {
                for raw in parsed {
                    let id = raw.id.clone();
                    let enabled = raw.enabled;
                    match compile(raw) {
                        Ok(rule) => {
                            if !seen_here.insert(id.clone()) {
                                report.problems.push(problem(
                                    &file,
                                    Some(&id),
                                    "duplicate rule id in this directory; the first one is used",
                                ));
                            } else if !enabled {
                                by_id.remove(&id);
                            } else if by_id.len() >= MAX_RULES && !by_id.contains_key(&id) {
                                report.problems.push(problem(
                                    &file,
                                    Some(&id),
                                    "too many rules; this one is ignored",
                                ));
                            } else {
                                by_id.insert(id, rule);
                            }
                        }
                        // A disabled rule need not be valid.
                        Err(_) if !enabled && is_local => {
                            by_id.remove(&id);
                        }
                        Err(message) => report.problems.push(problem(&file, Some(&id), &message)),
                    }
                }
            }
        }
        let rules: Vec<Rule> = by_id.into_values().collect();
        report.loaded = rules.len();
        (Self { rules }, report)
    }

    /// The ids of the loaded rules, sorted.
    #[must_use]
    pub fn ids(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.id.as_str()).collect()
    }

    /// Every rule that fires on `entry`: the most severe first, then by id, so the order is
    /// the same on every run. The first finding is the verdict.
    #[must_use]
    pub fn evaluate(&self, entry: &Entry) -> Vec<Finding> {
        let mut findings: Vec<Finding> = self
            .rules
            .iter()
            .filter(|r| r.applies(entry) && r.expr.matches(entry))
            .map(|r| Finding {
                rule_id: r.id.clone(),
                title: r.title.clone(),
                severity: r.severity,
                reason: render(&r.reason, entry),
            })
            .collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        findings
    }

    /// The highest severity among the findings, or `None` if no rule fires.
    #[must_use]
    pub fn severity(&self, entry: &Entry) -> Option<Severity> {
        self.evaluate(entry).first().map(|f| f.severity)
    }
}

impl Rule {
    fn applies(&self, e: &Entry) -> bool {
        (self.tiers.is_empty() || self.tiers.contains(&e.tier))
            && (self.paths.is_empty() || self.paths.iter().any(|g| g.matches(&e.path)))
            && self.critical.is_none_or(|c| c == e.critical)
    }
}

fn problem(file: &Path, rule: Option<&str>, message: &str) -> Problem {
    Problem {
        file: file.to_path_buf(),
        rule: rule.map(str::to_owned),
        message: message.to_owned(),
    }
}

fn options() -> Options {
    let mut budget = Budget::default();
    budget.max_events = 50_000;
    // No anchors or aliases: nothing in a rule needs them, and they are how YAML bombs work.
    budget.max_aliases = 0;
    budget.max_anchors = 0;
    budget.flow_nesting_limit = 16;
    let mut options = Options::default();
    options.budget = Some(budget);
    options
}

/// Reads and parses every rule file in `dir`, in name order.
fn read_dir(dir: &Path, report: &mut LoadReport) -> Vec<(PathBuf, Vec<RawRule>)> {
    let Ok(listing) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = listing
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
        .collect();
    files.sort();
    if files.len() > MAX_FILES_PER_DIR {
        report.problems.push(problem(
            dir,
            None,
            "too many rule files; the rest are ignored",
        ));
        files.truncate(MAX_FILES_PER_DIR);
    }
    let mut out = Vec::new();
    for file in files {
        match read_file(&file) {
            Ok(rules) => out.push((file, rules)),
            Err(message) => report.problems.push(problem(&file, None, &message)),
        }
    }
    out
}

fn read_file(file: &Path) -> Result<Vec<RawRule>, String> {
    let meta = fs::symlink_metadata(file).map_err(|_| "cannot be read".to_owned())?;
    if !meta.is_file() || meta.len() > MAX_RULE_FILE_BYTES {
        return Err(format!(
            "not a regular file under {MAX_RULE_FILE_BYTES} bytes"
        ));
    }
    let text = fs::read(file).map_err(|_| "cannot be read".to_owned())?;
    let text = String::from_utf8(text).map_err(|_| "is not valid UTF-8".to_owned())?;
    let parsed: RawFile = serde_saphyr::from_str_with_options(&text, options())
        .map_err(|e| format!("is not a valid rule file: {}", first_line(&e.to_string())))?;
    if parsed.rules.len() > MAX_RULES_PER_FILE {
        return Err(format!("has more than {MAX_RULES_PER_FILE} rules"));
    }
    Ok(parsed.rules)
}

fn first_line(s: &str) -> String {
    parse::sanitise_for_display(s.lines().next().unwrap_or(""))
        .chars()
        .take(160)
        .collect()
}

fn compile(raw: RawRule) -> Result<Rule, String> {
    if let Some(key) = raw.extra.keys().next() {
        return Err(format!(
            "unknown key `{}`",
            parse::sanitise_for_display(key)
                .chars()
                .take(32)
                .collect::<String>()
        ));
    }
    let valid_id = !raw.id.is_empty()
        && raw.id.len() <= 80
        && raw
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid_id {
        return Err("`id` must be 1 to 80 lowercase letters, digits and `-`".into());
    }
    for (name, text) in [("title", &raw.title), ("reason", &raw.reason)] {
        if text.trim().is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(format!("`{name}` must be 1 to {MAX_TEXT_BYTES} bytes"));
        }
    }
    check_placeholders(&raw.reason)?;
    let severity = Severity::parse(&raw.severity)
        .ok_or_else(|| "`severity` must be info, low, medium, high or critical".to_owned())?;
    let tiers = raw
        .applies_to
        .tiers
        .iter()
        .map(|t| match t.as_str() {
            "blocked" => Ok(Tier::Blocked),
            "alert" => Ok(Tier::Alert),
            _ => Err("`applies_to.tiers` must be blocked or alert".to_owned()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if raw.applies_to.paths.len() > 16 {
        return Err("`applies_to.paths` has more than 16 items".into());
    }
    let paths = raw
        .applies_to
        .paths
        .iter()
        .map(|p| Glob::new(p))
        .collect::<Result<Vec<_>, _>>()?;
    let expr = Expr::compile(raw.r#match)?;
    Ok(Rule {
        id: raw.id,
        title: raw.title.trim().to_owned(),
        severity,
        reason: raw.reason.trim().to_owned(),
        tiers,
        paths,
        critical: raw.applies_to.critical,
        expr,
    })
}

fn check_placeholders(reason: &str) -> Result<(), String> {
    let mut rest = reason;
    while let Some(start) = rest.find('{') {
        let after = &rest[start..];
        let Some(end) = after.find('}') else {
            return Err("`reason` has an unclosed `{`".into());
        };
        if !matches!(&after[..=end], "{path}" | "{program}") {
            return Err("`reason` may only use {path} and {program}".into());
        }
        rest = &after[end + 1..];
    }
    if rest.contains('}') {
        return Err("`reason` has a stray `}`".into());
    }
    Ok(())
}

/// Fills the placeholders with quoted, sanitised attacker text.
fn render(reason: &str, entry: &Entry) -> String {
    let quote = |text: &str| -> String {
        let clean = parse::sanitise_for_display(text);
        let shown: String = if clean.len() > MAX_SUBSTITUTION_BYTES {
            let cut = (0..=MAX_SUBSTITUTION_BYTES)
                .rev()
                .find(|&i| clean.is_char_boundary(i))
                .unwrap_or(0);
            format!("{}…", &clean[..cut])
        } else {
            clean
        };
        format!("\"{shown}\"")
    };
    let program = entry
        .programs()
        .first()
        .map_or_else(|| "a program".to_owned(), |p| quote(p));
    reason
        .replace("{path}", &quote(&entry.path))
        .replace("{program}", &program)
}
