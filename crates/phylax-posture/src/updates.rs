//! Time since the last full system upgrade, read from `<var>/log/pacman.log`.
//!
//! The root daemon has no network, so this never runs `checkupdates`; it only reports how
//! long ago the user last ran a full `pacman -Syu`.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::time::UNIX_EPOCH;

use phylax_core::Status;

use crate::{Check, CheckResult, Context};

const ID: &str = "updates";
const TITLE: &str = "System updates";

/// The updates posture check.
#[derive(Debug, Clone, Copy)]
pub struct Updates;

impl Check for Updates {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

/// The marker pacman writes when `pacman -Syu` (or `-Su`) starts a full upgrade.
const MARKER: &[u8] = b"[PACMAN] starting full system upgrade";
/// Longest line read in one piece; pacman's lines are far shorter, so a longer one is
/// corrupt and is simply read in several pieces.
const MAX_LINE: u64 = 8192;
const DAY: u64 = 86_400;

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let path = ctx.roots.var.join("log/pacman.log");
    let last = last_upgrade(&path)?;
    let cfg = &ctx.config.posture;

    let when =
        match last {
            LastUpgrade::At(when) => when,
            LastUpgrade::Unreadable => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cannot read the timestamp of the last upgrade in {}",
                        path.display()
                    ),
                ));
            }
            LastUpgrade::None => {
                return Ok(CheckResult::new(
                ID,
                TITLE,
                Status::Amber,
                "No full upgrade recorded: Phylax found no full system update in the package log.",
                format!("{} has no \"starting full system upgrade\" line.", path.display()),
            )
            .with_fix(FIX));
            }
        };

    let now = ctx
        .now
        .duration_since(UNIX_EPOCH)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    // A log dated after the clock (skew, or a wrong clock at boot) counts as just updated.
    let days = u64::try_from(now.saturating_sub(when)).unwrap_or(0) / DAY;

    let status = if days > u64::from(cfg.updates_red_days) {
        Status::Red
    } else if days > u64::from(cfg.updates_amber_days) {
        Status::Amber
    } else {
        Status::Green
    };
    let age = match days {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{n} days ago"),
    };
    let result = CheckResult::new(
        ID,
        TITLE,
        status,
        format!("Last full system update {age}."),
        format!(
            "The last \"starting full system upgrade\" in {} was {days} day(s) before now. \
             Amber after {} days, red after {}.",
            path.display(),
            cfg.updates_amber_days,
            cfg.updates_red_days
        ),
    );
    Ok(if status == Status::Green {
        result
    } else {
        result.with_fix(FIX)
    })
}

const FIX: &str = "Update the system: run `sudo pacman -Syu` (a full upgrade, not a partial one).";

/// What the log says about the last full upgrade.
enum LastUpgrade {
    /// No full-upgrade line at all.
    None,
    /// The last such line has a timestamp that cannot be read.
    Unreadable,
    /// The last such line, as Unix seconds.
    At(i64),
}

/// The timestamp (Unix seconds) of the last full-upgrade line, read line by line.
///
fn last_upgrade(path: &Path) -> Result<LastUpgrade, io::Error> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut line = Vec::new();
    let mut last = LastUpgrade::None;
    loop {
        line.clear();
        if (&mut reader).take(MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            return Ok(last);
        }
        if let Some(stamp) = upgrade_stamp(&line) {
            last = parse_stamp(stamp).map_or(LastUpgrade::Unreadable, LastUpgrade::At);
        }
    }
}

/// The bracketed timestamp of a full-upgrade line, or `None` for any other line.
fn upgrade_stamp(line: &[u8]) -> Option<&[u8]> {
    let rest = line.strip_prefix(b"[")?;
    let end = rest.iter().position(|&b| b == b']')?;
    let after = rest[end + 1..].strip_prefix(b" ")?;
    after.starts_with(MARKER).then_some(&rest[..end])
}

/// Parses `2026-12-01T10:02:33+1000` or the older `2026-12-01 10:02` (taken as UTC, as
/// the old format carries no offset; the error is under a day).
fn parse_stamp(stamp: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(stamp).ok()?;
    let (date, time) = text.split_once(['T', ' '])?;
    let mut d = date.splitn(3, '-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (clock, offset) = match time.find(['+', '-', 'Z']) {
        Some(i) => (&time[..i], parse_offset(&time[i..])?),
        None => (time, 0),
    };
    let mut t = clock.splitn(3, ':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: i64 = t.next().map_or(Some(0), |s| s.parse().ok())?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// `Z`, `+1000`, `+10:00` or `+10`, as seconds east of UTC.
fn parse_offset(text: &str) -> Option<i64> {
    if text == "Z" {
        return Some(0);
    }
    let sign = match text.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = text[1..].chars().filter(|c| *c != ':').collect();
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !matches!(digits.len(), 2 | 4) {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = if digits.len() == 4 {
        digits[2..].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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
            .join("tests/fixtures/updates")
            .join(case);
        let mut ctx = Context::new(Roots::under(&base), config);
        ctx.now = UNIX_EPOCH + Duration::from_secs(NOW);
        Updates.run(&ctx)
    }

    fn run(case: &str) -> CheckResult {
        run_with(case, Config::default())
    }

    #[test]
    fn recent_upgrade_is_green() {
        let r = run("recent");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Last full system update 2 days ago.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn ten_days_is_amber() {
        let r = run("ten-days");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "Last full system update 10 days ago.");
        assert!(r.fix.is_some());
    }

    #[test]
    fn offsets_are_applied() {
        // 2026-11-28T10:00:00+0000 is 11 days and 14 hours before the clock.
        assert_eq!(
            run("twelve-days").summary,
            "Last full system update 11 days ago."
        );
    }

    #[test]
    fn forty_days_is_red() {
        let r = run("forty-days");
        assert_eq!(r.status, Status::Red);
        assert_eq!(r.summary, "Last full system update 41 days ago.");
        assert!(r.fix.is_some());
    }

    #[test]
    fn old_timestamp_format_is_read() {
        let r = run("old-format");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "Last full system update 19 days ago.");
    }

    #[test]
    fn the_most_recent_upgrade_wins() {
        let r = run("latest-wins");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Last full system update 5 days ago.");
    }

    #[test]
    fn no_upgrade_line_is_amber() {
        let r = run("no-upgrade");
        assert_eq!(r.status, Status::Amber);
        assert!(r.summary.contains("No full upgrade recorded"));
        assert!(r.fix.is_some());
    }

    #[test]
    fn missing_log_is_unknown() {
        assert_eq!(run("missing").status, Status::Unknown);
    }

    #[test]
    fn unreadable_timestamp_is_unknown() {
        assert_eq!(run("bad-timestamp").status, Status::Unknown);
    }

    #[test]
    fn a_log_that_is_not_utf8_is_still_read() {
        assert_eq!(run("non-utf8").status, Status::Green);
    }

    #[test]
    fn thresholds_come_from_the_config() {
        let mut config = Config::default();
        config.posture.updates_amber_days = 1;
        config.posture.updates_red_days = 2;
        assert_eq!(run_with("recent", config.clone()).status, Status::Amber);
        config.posture.updates_red_days = 1;
        assert_eq!(run_with("ten-days", config).status, Status::Red);
    }

    #[test]
    fn the_boundaries_are_inclusive() {
        // ten-days is exactly 10 days old: not over a threshold of 10.
        let mut config = Config::default();
        config.posture.updates_amber_days = 10;
        config.posture.updates_red_days = 10;
        assert_eq!(run_with("ten-days", config).status, Status::Green);
    }

    #[test]
    fn a_log_dated_in_the_future_is_green() {
        // The clock is behind the log: treat it as just updated, never as negative.
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/updates/recent");
        let mut ctx = Context::new(Roots::under(&base), Config::default());
        ctx.now = UNIX_EPOCH + Duration::from_secs(NOW - 30 * 86_400);
        assert_eq!(Updates.run(&ctx).status, Status::Green);
    }
}
