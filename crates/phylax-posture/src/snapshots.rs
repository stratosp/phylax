//! Whether there is a recent system snapshot to roll back to, read from Snapper's
//! `.snapshots` directory or Timeshift's btrfs snapshot directories.

use std::path::Path;
use std::time::UNIX_EPOCH;
use std::{fs, io};

use phylax_core::Status;
use phylax_core::roots::Roots;

use crate::time::days_from_civil;
use crate::{Check, CheckResult, Context, Reference, Strategy};

const ID: &str = "snapshots";
const TITLE: &str = "System snapshots";

/// The snapshots posture check.
#[derive(Debug, Clone, Copy)]
pub struct Snapshots;

impl Check for Snapshots {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[
            Reference::Ism("ISM-1511"),
            Reference::EssentialEight(Strategy::RegularBackups),
        ]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

const DAY: i64 = 86_400;
const FIX: &str = "Take a snapshot before your next big change, and set the tool to take them \
                   automatically (for example `sudo snapper -c root create` or Timeshift's \
                   schedule). Phylax creates nothing itself.";

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let roots = &ctx.roots;
    let newest = [snapper_newest(&roots.root)?, timeshift_newest(roots)?]
        .into_iter()
        .flatten()
        .max();
    let tool_installed =
        roots.usr.join("bin/snapper").exists() || roots.usr.join("bin/timeshift").exists();

    let Some(newest) = newest else {
        return Ok(if tool_installed {
            CheckResult::new(
                ID,
                TITLE,
                Status::Amber,
                "No snapshots found: you have no restore point if an update goes wrong.",
                "A snapshot tool (Snapper or Timeshift) is installed but has no snapshots.",
            )
            .with_fix(FIX)
        } else {
            CheckResult::new(
                ID,
                TITLE,
                Status::Info,
                "No snapshot tool is installed, so there is no restore point to go back to.",
                "Neither Snapper nor Timeshift is installed, and no snapshots were found.",
            )
            .with_fix(
                "Consider installing Snapper or Timeshift (needs a btrfs root) so a bad \
                 update or change can be rolled back.",
            )
        });
    };

    let now = ctx
        .now
        .duration_since(UNIX_EPOCH)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    // A snapshot dated after the clock counts as just taken.
    let days = u64::try_from(now.saturating_sub(newest)).unwrap_or(0) / DAY.unsigned_abs();
    let amber = u64::from(ctx.config.posture.snapshot_amber_days);

    let age = match days {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{n} days ago"),
    };
    let result = CheckResult::new(
        ID,
        TITLE,
        if days > amber {
            Status::Amber
        } else {
            Status::Green
        },
        format!("Last system snapshot {age}."),
        format!(
            "The newest Snapper or Timeshift snapshot is {days} day(s) old. Amber after {amber} \
             days."
        ),
    );
    Ok(if days > amber {
        result.with_fix(FIX)
    } else {
        result
    })
}

/// The newest snapshot date (Unix seconds) among Snapper's `<root>/.snapshots/*/info.xml`.
/// A snapshot whose `info.xml` is missing or unreadable is skipped.
fn snapper_newest(root: &Path) -> Result<Option<i64>, io::Error> {
    let mut newest = None;
    for entry in read_dir_or_empty(&root.join(".snapshots"))? {
        let Ok(xml) = fs::read_to_string(entry.path().join("info.xml")) else {
            continue;
        };
        if let Some(date) = xml_date(&xml).and_then(|d| parse_stamp(d, ' ', ':')) {
            newest = newest.max(Some(date));
        }
    }
    Ok(newest)
}

/// The newest Timeshift (btrfs mode) snapshot, from the directory names under
/// `<run>/timeshift/*/backup/timeshift-btrfs/snapshots` and `<root>/timeshift-btrfs/snapshots`.
/// Timeshift names are local time; they are read as UTC, at most a day off.
fn timeshift_newest(roots: &Roots) -> Result<Option<i64>, io::Error> {
    let mut dirs = vec![roots.root.join("timeshift-btrfs/snapshots")];
    for mount in read_dir_or_empty(&roots.run.join("timeshift"))? {
        dirs.push(mount.path().join("backup/timeshift-btrfs/snapshots"));
    }
    let mut newest = None;
    for dir in dirs {
        for entry in read_dir_or_empty(&dir)? {
            let name = entry.file_name();
            if let Some(date) = name.to_str().and_then(|n| parse_stamp(n, '_', '-')) {
                newest = newest.max(Some(date));
            }
        }
    }
    Ok(newest)
}

/// The entries of a directory; a directory that does not exist has none.
fn read_dir_or_empty(dir: &Path) -> Result<Vec<fs::DirEntry>, io::Error> {
    match fs::read_dir(dir) {
        Ok(entries) => entries.collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The text of the first `<date>` element.
fn xml_date(xml: &str) -> Option<&str> {
    let start = xml.find("<date>")? + "<date>".len();
    let end = xml[start..].find("</date>")? + start;
    Some(xml[start..end].trim())
}

/// Parses `2026-12-09 20:00:00` (`date_time_sep` is `' '`, `clock_sep` is `':'`) or
/// Timeshift's `2026-12-09_20-00-00` (`'_'`, `'-'`) as UTC.
fn parse_stamp(text: &str, date_time_sep: char, clock_sep: char) -> Option<i64> {
    let (date, time) = text.split_once(date_time_sep)?;
    let mut d = date.split('-');
    let (year, month, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let mut t = time.split(clock_sep);
    let (hour, minute, second): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    if d.next().is_some()
        || t.next().is_some()
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * DAY + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    /// 2026-12-10T00:00:00Z.
    const NOW: u64 = 1_796_860_800;

    fn run_with(case: &str, config: Config) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/snapshots")
            .join(case);
        let mut ctx = Context::new(Roots::under(&base), config);
        ctx.now = UNIX_EPOCH + Duration::from_secs(NOW);
        Snapshots.run(&ctx)
    }

    fn run(case: &str) -> CheckResult {
        run_with(case, Config::default())
    }

    #[test]
    fn a_recent_snapper_snapshot_is_green() {
        let r = run("snapper-recent");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Last system snapshot 1 day ago.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn an_old_snapper_snapshot_is_amber() {
        let r = run("snapper-old");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "Last system snapshot 19 days ago.");
        assert!(r.fix.is_some());
    }

    #[test]
    fn a_recent_timeshift_snapshot_is_green() {
        let r = run("timeshift-recent");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Last system snapshot 1 day ago.");
    }

    #[test]
    fn timeshift_snapshots_at_the_root_are_found() {
        let r = run("timeshift-root");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Last system snapshot today.");
    }

    #[test]
    fn the_newest_snapshot_of_either_tool_counts() {
        // Snapper's only snapshot is 70 days old; Timeshift's is from yesterday.
        assert_eq!(run("both-tools").status, Status::Green);
    }

    #[test]
    fn an_installed_tool_with_no_snapshots_is_amber() {
        let r = run("tool-no-snapshots");
        assert_eq!(r.status, Status::Amber);
        assert!(r.summary.contains("No snapshots found"), "{}", r.summary);
        assert!(r.fix.is_some());
    }

    #[test]
    fn no_snapshot_tool_is_info() {
        let r = run("no-tool");
        assert_eq!(r.status, Status::Info);
        assert!(r.summary.contains("No snapshot tool"), "{}", r.summary);
    }

    #[test]
    fn the_threshold_comes_from_the_config() {
        let mut config = Config::default();
        config.posture.snapshot_amber_days = 0;
        assert_eq!(run_with("snapper-recent", config).status, Status::Amber);
    }
}
