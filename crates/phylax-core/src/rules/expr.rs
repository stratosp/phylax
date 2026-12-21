//! The match expression of a rule: a small tree of tests over an [`Entry`].

use serde::Deserialize;

use super::entry::Entry;

/// Deepest nesting of `all`, `any` and `not`.
pub(crate) const MAX_DEPTH: usize = 5;
/// Most nodes in one expression.
pub(crate) const MAX_NODES: usize = 32;
/// Most items in one list, and the longest item.
const MAX_ITEMS: usize = 16;
const MAX_ITEM_BYTES: usize = 256;

/// Places any local program can write to.
const USER_WRITABLE: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/home", "/run/user"];
/// Ordinary per-user program directories that are hidden by name only.
const USUAL_HIDDEN: &[&str] = &["/.local/bin", "/.cargo/bin"];
/// Programs that run code given on their command line.
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "python", "perl", "ruby", "node",
    "php", "lua",
];
const INLINE_FLAGS: &[&str] = &["-c", "-e", "-E", "-r", "--eval", "--command"];

/// The expression as written in a rule file.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Raw {
    All(Vec<Raw>),
    Any(Vec<Raw>),
    Not(Box<Raw>),
    ExecUnder(Vec<String>),
    ExecHiddenDir(bool),
    ExecUserWritable(bool),
    ExecShellInline(bool),
    CommandContains(Vec<String>),
    Restart(Vec<String>),
    Change(Vec<String>),
    OwnedByPackage(bool),
    AddedLineContains(Vec<String>),
    HasAddedLines(bool),
    Unparseable(bool),
    IsUnit(bool),
    IsDesktop(bool),
}

/// A validated expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
    ExecUnder(Vec<String>),
    ExecHiddenDir(bool),
    ExecUserWritable(bool),
    ExecShellInline(bool),
    CommandContains(Vec<String>),
    Restart(Vec<String>),
    Change(Vec<String>),
    OwnedByPackage(bool),
    AddedLineContains(Vec<String>),
    HasAddedLines(bool),
    Unparseable(bool),
    IsUnit(bool),
    IsDesktop(bool),
}

impl Expr {
    /// Validates `raw`, enforcing the size and depth limits (T22).
    pub(crate) fn compile(raw: Raw) -> Result<Self, String> {
        let mut nodes = 0;
        compile(raw, 1, &mut nodes)
    }

    /// Whether the entry satisfies the expression.
    pub(crate) fn matches(&self, e: &Entry) -> bool {
        match self {
            Self::All(xs) => xs.iter().all(|x| x.matches(e)),
            Self::Any(xs) => xs.iter().any(|x| x.matches(e)),
            Self::Not(x) => !x.matches(e),
            Self::ExecUnder(prefixes) => e.programs().iter().any(|p| under_any(p, prefixes)),
            Self::ExecUserWritable(want) => {
                let found = e.programs().iter().any(|p| under_any(p, USER_WRITABLE));
                found == *want
            }
            Self::ExecHiddenDir(want) => {
                let found = e.programs().iter().any(|p| in_hidden_dir(p));
                found == *want
            }
            Self::ExecShellInline(want) => {
                let found = shell_inline(e);
                found == *want
            }
            Self::CommandContains(needles) => {
                let lines: Vec<String> =
                    e.command_lines().iter().map(|l| l.to_lowercase()).collect();
                needles
                    .iter()
                    .any(|n| lines.iter().any(|l| l.contains(&n.to_lowercase())))
            }
            Self::Restart(values) => e
                .unit
                .as_ref()
                .and_then(|u| u.restart.as_deref())
                .is_some_and(|r| values.iter().any(|v| v == r)),
            Self::Change(values) => values.iter().any(|v| v == e.change.as_str()),
            Self::OwnedByPackage(want) => e.package.is_some() == *want,
            Self::AddedLineContains(needles) => e.added_lines.iter().any(|l| {
                let l = l.to_lowercase();
                needles.iter().any(|n| l.contains(&n.to_lowercase()))
            }),
            Self::HasAddedLines(want) => e.added_lines.is_empty() != *want,
            Self::Unparseable(want) => e.parse_error.is_some() == *want,
            Self::IsUnit(want) => e.unit.is_some() == *want,
            Self::IsDesktop(want) => e.desktop.is_some() == *want,
        }
    }
}

fn compile(raw: Raw, depth: usize, nodes: &mut usize) -> Result<Expr, String> {
    *nodes += 1;
    if *nodes > MAX_NODES {
        return Err(format!(
            "the match expression has more than {MAX_NODES} parts"
        ));
    }
    let list = |items: Vec<String>, what: &str| -> Result<Vec<String>, String> {
        if items.is_empty() || items.len() > MAX_ITEMS {
            return Err(format!("`{what}` needs 1 to {MAX_ITEMS} items"));
        }
        if items
            .iter()
            .any(|i| i.is_empty() || i.len() > MAX_ITEM_BYTES || i.contains('\0'))
        {
            return Err(format!(
                "an item of `{what}` is empty or longer than {MAX_ITEM_BYTES} bytes"
            ));
        }
        Ok(items)
    };
    let group = |xs: Vec<Raw>, nodes: &mut usize| -> Result<Vec<Expr>, String> {
        if depth >= MAX_DEPTH {
            return Err(format!(
                "the match expression is nested deeper than {MAX_DEPTH} levels"
            ));
        }
        if xs.is_empty() || xs.len() > MAX_ITEMS {
            return Err(format!("`all` and `any` need 1 to {MAX_ITEMS} items"));
        }
        xs.into_iter()
            .map(|x| compile(x, depth + 1, nodes))
            .collect()
    };
    Ok(match raw {
        Raw::All(xs) => Expr::All(group(xs, nodes)?),
        Raw::Any(xs) => Expr::Any(group(xs, nodes)?),
        Raw::Not(x) => {
            if depth >= MAX_DEPTH {
                return Err(format!(
                    "the match expression is nested deeper than {MAX_DEPTH} levels"
                ));
            }
            Expr::Not(Box::new(compile(*x, depth + 1, nodes)?))
        }
        Raw::ExecUnder(items) => {
            let items = list(items, "exec_under")?;
            if items.iter().any(|i| !i.starts_with('/')) {
                return Err("`exec_under` items must be absolute paths".into());
            }
            Expr::ExecUnder(items)
        }
        Raw::ExecHiddenDir(b) => Expr::ExecHiddenDir(b),
        Raw::ExecUserWritable(b) => Expr::ExecUserWritable(b),
        Raw::ExecShellInline(b) => Expr::ExecShellInline(b),
        Raw::CommandContains(items) => Expr::CommandContains(list(items, "command_contains")?),
        Raw::Restart(items) => Expr::Restart(list(items, "restart")?),
        Raw::Change(items) => {
            let items = list(items, "change")?;
            if let Some(bad) = items
                .iter()
                .find(|i| !["created", "modified", "deleted"].contains(&i.as_str()))
            {
                return Err(format!(
                    "`change` must be created, modified or deleted, not `{}`",
                    bad.chars().take(32).collect::<String>()
                ));
            }
            Expr::Change(items)
        }
        Raw::OwnedByPackage(b) => Expr::OwnedByPackage(b),
        Raw::AddedLineContains(items) => {
            Expr::AddedLineContains(list(items, "added_line_contains")?)
        }
        Raw::HasAddedLines(b) => Expr::HasAddedLines(b),
        Raw::Unparseable(b) => Expr::Unparseable(b),
        Raw::IsUnit(b) => Expr::IsUnit(b),
        Raw::IsDesktop(b) => Expr::IsDesktop(b),
    })
}

/// `path` lexically resolved: `.` and empty parts dropped, `..` applied. `None` if it is not
/// absolute.
fn resolve(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

fn under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether the program is under any prefix as written *or* once `..` is resolved: a
/// monitor errs towards matching, so `/usr/bin/../../tmp/x` counts as under `/tmp`.
fn under_any<S: AsRef<str>>(program: &str, prefixes: &[S]) -> bool {
    let resolved = resolve(program);
    prefixes.iter().any(|p| {
        let p = p.as_ref();
        under(program, p) || resolved.as_deref().is_some_and(|r| under(r, p))
    })
}

fn in_hidden_dir(program: &str) -> bool {
    [Some(program.to_owned()), resolve(program)]
        .into_iter()
        .flatten()
        .any(|path| {
            if USUAL_HIDDEN.iter().any(|u| path.contains(&format!("{u}/"))) {
                return false;
            }
            let mut parts: Vec<&str> = path.split('/').collect();
            parts.pop(); // the file name itself is not a directory
            parts
                .iter()
                .any(|c| c.len() > 1 && c.starts_with('.') && *c != "..")
        })
}

fn shell_inline(e: &Entry) -> bool {
    let commands: Vec<(&str, &[String])> = if let Some(unit) = &e.unit {
        [
            &unit.exec_start_pre,
            &unit.exec_start,
            &unit.exec_start_post,
            &unit.exec_stop,
            &unit.exec_stop_post,
        ]
        .into_iter()
        .flatten()
        .filter_map(|c| c.program.as_deref().map(|p| (p, c.args.as_slice())))
        .collect()
    } else {
        e.desktop
            .as_ref()
            .and_then(|d| d.exec.as_ref())
            .and_then(|c| c.program.as_deref().map(|p| (p, c.args.as_slice())))
            .into_iter()
            .collect()
    };
    commands.iter().any(|(program, args)| {
        let name = program.rsplit('/').next().unwrap_or(program);
        INTERPRETERS.iter().any(|i| {
            name == *i
                || name
                    .strip_prefix(i)
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit() || c == '.'))
        }) && args.iter().any(|a| INLINE_FLAGS.contains(&a.as_str()))
    })
}
