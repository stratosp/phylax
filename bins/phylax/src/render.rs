//! Output formatting and exit codes. Pure functions over wire types, so tests use fixed
//! inputs.

use std::fmt::Write as _;

use phylax_dbus::{PostureItem, StatusInfo};
use serde_json::{Map, Value, json};

use crate::source::Source;

/// Everything is fine.
pub const EXIT_OK: u8 = 0;
/// At least one check is red.
pub const EXIT_RED: u8 = 1;
/// Bad command line.
pub const EXIT_USAGE: u8 = 2;
/// Something could not be determined.
pub const EXIT_UNKNOWN: u8 = 3;

/// Continuation lines under a posture item line, aligned past the `[status ] ` tag.
const INDENT: &str = "          ";

/// Width of the label column in `status` output.
const LABEL_WIDTH: usize = 19;

/// The exit code for a set of posture results: 1 if any check is red, otherwise 3 if any
/// could not be determined (an `unknown` status, a status this CLI does not recognise, or no
/// results at all), otherwise 0.
pub fn posture_exit_code(items: &[PostureItem]) -> u8 {
    if items.iter().any(|i| i.status == "red") {
        EXIT_RED
    } else if items.is_empty()
        || items
            .iter()
            .any(|i| !matches!(i.status.as_str(), "green" | "amber" | "info"))
    {
        EXIT_UNKNOWN
    } else {
        EXIT_OK
    }
}

/// The posture results as text: each item leads with its plain-language summary, with the
/// technical detail and the fix indented below (ADR 0004, decision 1).
pub fn posture_text(items: &[PostureItem], color: bool) -> String {
    if items.is_empty() {
        return "No posture results yet.\n".into();
    }
    let mut out = String::new();
    for item in items {
        let tag = paint(
            &format!("{:<7}", item.status),
            status_color(&item.status),
            color,
        );
        let _ = writeln!(out, "[{tag}] {}: {}", item.title, item.summary);
        if !item.detail.is_empty() {
            let _ = writeln!(out, "{INDENT}{}", indent(&item.detail));
        }
        if !item.fix.is_empty() {
            let _ = writeln!(out, "{INDENT}fix: {}", indent(&item.fix));
        }
    }
    out
}

/// The posture results as JSON: `{"source": ..., "items": [...]}`. An absent fix is `null`.
pub fn posture_json(items: &[PostureItem], source: Source) -> String {
    let items: Vec<Value> = items
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "title": i.title,
                "status": i.status,
                "summary": i.summary,
                "detail": i.detail,
                "fix": if i.fix.is_empty() { Value::Null } else { Value::from(i.fix.as_str()) },
            })
        })
        .collect();
    pretty(&json!({ "source": source.as_str(), "items": items }))
}

/// The daemon status as text. `now` (Unix seconds) is injected so tests control the clock.
pub fn status_text(info: &StatusInfo, source: Source, now: u64, color: bool) -> String {
    let daemon = match source {
        Source::Local => "not running; showing what this command can tell without it".to_owned(),
        Source::System | Source::Session => format!(
            "running (version {}, {})",
            info.version,
            match source {
                Source::Session => "session bus",
                _ => "system bus",
            }
        ),
    };
    let mode = info.protection_mode.as_str();
    let protection = match mode_description(mode) {
        Some(why) => format!("{} ({why})", paint(mode, mode_color(mode), color)),
        None => paint(mode, mode_color(mode), color),
    };
    let modules = info
        .modules
        .iter()
        .map(|(name, on)| format!("{name} {}", if *on { "on" } else { "off" }))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = String::new();
    for (label, value) in [
        ("Daemon:", daemon),
        ("Protection:", protection),
        ("Modules:", modules),
        ("Last posture run:", ago(now, info.last_posture_run)),
    ] {
        let _ = writeln!(out, "{label:<LABEL_WIDTH$}{value}");
    }
    out
}

/// The daemon status as JSON. `last_posture_run` is `null` when the checks never ran.
pub fn status_json(info: &StatusInfo, source: Source) -> String {
    let modules: Map<String, Value> = info
        .modules
        .iter()
        .map(|(name, on)| (name.clone(), Value::Bool(*on)))
        .collect();
    pretty(&json!({
        "source": source.as_str(),
        "version": info.version,
        "protection_mode": info.protection_mode,
        "modules": modules,
        "last_posture_run": if info.last_posture_run == 0 { Value::Null } else { Value::from(info.last_posture_run) },
    }))
}

/// "never", "just now" or "N units ago".
fn ago(now: u64, then: u64) -> String {
    if then == 0 {
        return "never".into();
    }
    if then > now {
        return "just now".into();
    }
    let secs = now - then;
    let (n, unit) = match secs {
        0..=59 => (secs, "second"),
        60..=3599 => (secs / 60, "minute"),
        3600..=86_399 => (secs / 3600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("a JSON value always serialises")
}

/// Indents the continuation lines of a multi-line value.
fn indent(text: &str) -> String {
    text.replace('\n', &format!("\n{INDENT}"))
}

/// ANSI colour code for a posture status, if it has one.
fn status_color(status: &str) -> Option<&'static str> {
    match status {
        "green" => Some("32"),
        "amber" => Some("33"),
        "red" => Some("31"),
        "info" => Some("36"),
        "unknown" => Some("35"),
        _ => None,
    }
}

/// ANSI colour code for a protection mode, if it has one.
fn mode_color(mode: &str) -> Option<&'static str> {
    match mode {
        "blocking" => Some("32"),
        "fallback" => Some("33"),
        "off" => Some("31"),
        _ => None,
    }
}

/// A plain-language explanation of a protection mode this CLI knows.
fn mode_description(mode: &str) -> Option<&'static str> {
    match mode {
        "blocking" => Some("untrusted writes to startup locations are blocked"),
        "fallback" => {
            Some("BPF-LSM is unavailable, so changes are detected and reverted instead of blocked")
        }
        "off" => Some("no persistence protection is active"),
        _ => None,
    }
}

fn paint(text: &str, code: Option<&str>, color: bool) -> String {
    match (color, code) {
        (true, Some(code)) => format!("\x1b[{code}m{text}\x1b[0m"),
        _ => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn item(
        id: &str,
        title: &str,
        status: &str,
        summary: &str,
        detail: &str,
        fix: &str,
    ) -> PostureItem {
        PostureItem {
            id: id.into(),
            title: title.into(),
            status: status.into(),
            summary: summary.into(),
            detail: detail.into(),
            fix: fix.into(),
        }
    }

    fn plain(status: &str) -> PostureItem {
        item("x", "X", status, "s", "", "")
    }

    fn info() -> StatusInfo {
        StatusInfo {
            version: "9.9.9".into(),
            protection_mode: "blocking".into(),
            modules: vec![("posture".into(), true), ("behaviour".into(), false)],
            last_posture_run: 100_000 - 3 * 3600,
        }
    }

    // ---- exit codes ----

    #[test]
    fn exit_0_when_nothing_is_red_or_unknown() {
        let items = [plain("green"), plain("amber"), plain("info")];
        assert_eq!(posture_exit_code(&items), EXIT_OK);
    }

    #[test]
    fn exit_1_when_any_check_is_red() {
        assert_eq!(posture_exit_code(&[plain("green"), plain("red")]), EXIT_RED);
    }

    #[test]
    fn red_beats_unknown() {
        assert_eq!(
            posture_exit_code(&[plain("unknown"), plain("red")]),
            EXIT_RED
        );
    }

    #[test]
    fn exit_3_when_a_check_could_not_be_determined() {
        assert_eq!(
            posture_exit_code(&[plain("green"), plain("unknown")]),
            EXIT_UNKNOWN
        );
    }

    #[test]
    fn exit_3_for_a_status_this_cli_does_not_know() {
        assert_eq!(posture_exit_code(&[plain("critical")]), EXIT_UNKNOWN);
    }

    #[test]
    fn exit_3_when_there_are_no_results_at_all() {
        assert_eq!(posture_exit_code(&[]), EXIT_UNKNOWN);
    }

    #[test]
    fn exit_code_constants_are_the_documented_ones() {
        assert_eq!((EXIT_OK, EXIT_RED, EXIT_USAGE, EXIT_UNKNOWN), (0, 1, 2, 3));
    }

    // ---- posture text ----

    #[test]
    fn posture_text_leads_with_the_summary_then_detail_then_fix() {
        let items = [
            item(
                "disk",
                "Disk encryption",
                "red",
                "Your disk is not encrypted.",
                "No LUKS container found on /",
                "Reinstall with encryption",
            ),
            item(
                "sb",
                "Secure Boot",
                "green",
                "Only trusted software starts.",
                "",
                "",
            ),
        ];
        assert_eq!(
            posture_text(&items, false),
            "[red    ] Disk encryption: Your disk is not encrypted.\n\
             \x20         No LUKS container found on /\n\
             \x20         fix: Reinstall with encryption\n\
             [green  ] Secure Boot: Only trusted software starts.\n"
        );
    }

    #[test]
    fn the_unknown_tag_fills_the_column() {
        assert!(posture_text(&[plain("unknown")], false).starts_with("[unknown] X: s\n"));
    }

    #[test]
    fn multi_line_detail_and_fix_stay_indented() {
        let items = [item(
            "a",
            "A",
            "amber",
            "s",
            "line one\nline two",
            "step one\nstep two",
        )];
        assert_eq!(
            posture_text(&items, false),
            "[amber  ] A: s\n\
             \x20         line one\n\
             \x20         line two\n\
             \x20         fix: step one\n\
             \x20         step two\n"
        );
    }

    #[test]
    fn colour_wraps_only_the_padded_status_word() {
        let out = posture_text(&[plain("red"), plain("green"), plain("amber")], true);
        assert!(out.contains("[\x1b[31mred    \x1b[0m] X: s"), "{out:?}");
        assert!(out.contains("[\x1b[32mgreen  \x1b[0m] X: s"), "{out:?}");
        assert!(out.contains("[\x1b[33mamber  \x1b[0m] X: s"), "{out:?}");
    }

    #[test]
    fn no_escape_codes_without_colour() {
        let out = posture_text(&[plain("red"), plain("info"), plain("unknown")], false);
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn an_empty_result_list_says_so() {
        assert_eq!(posture_text(&[], false), "No posture results yet.\n");
    }

    // ---- posture json ----

    #[test]
    fn posture_json_has_a_source_and_items_with_null_for_no_fix() {
        let items = [
            item("disk", "Disk encryption", "red", "sum", "det", "do it"),
            item("sb", "Secure Boot", "green", "ok", "", ""),
        ];
        let v: serde_json::Value =
            serde_json::from_str(&posture_json(&items, Source::System)).unwrap();
        assert_eq!(
            v,
            json!({
                "source": "system-bus",
                "items": [
                    {"id": "disk", "title": "Disk encryption", "status": "red",
                     "summary": "sum", "detail": "det", "fix": "do it"},
                    {"id": "sb", "title": "Secure Boot", "status": "green",
                     "summary": "ok", "detail": "", "fix": null},
                ]
            })
        );
    }

    #[test]
    fn json_source_names() {
        assert_eq!(Source::System.as_str(), "system-bus");
        assert_eq!(Source::Session.as_str(), "session-bus");
        assert_eq!(Source::Local.as_str(), "local");
    }

    // ---- status ----

    #[test]
    fn status_text_from_the_system_daemon() {
        let out = status_text(&info(), Source::System, 100_000, false);
        assert_eq!(
            out,
            "Daemon:            running (version 9.9.9, system bus)\n\
             Protection:        blocking (untrusted writes to startup locations are blocked)\n\
             Modules:           posture on, behaviour off\n\
             Last posture run:  3 hours ago\n"
        );
    }

    #[test]
    fn status_text_from_the_session_bus_says_so() {
        let out = status_text(&info(), Source::Session, 100_000, false);
        assert!(
            out.contains("running (version 9.9.9, session bus)"),
            "{out}"
        );
    }

    #[test]
    fn status_text_without_a_daemon() {
        let local = StatusInfo {
            version: "0.0.1".into(),
            protection_mode: "off".into(),
            modules: vec![("posture".into(), true)],
            last_posture_run: 0,
        };
        let out = status_text(&local, Source::Local, 100_000, false);
        assert!(out.starts_with("Daemon:            not running"), "{out}");
        assert!(
            out.contains("Protection:        off (no persistence protection is active)"),
            "{out}"
        );
        assert!(out.contains("Last posture run:  never"), "{out}");
    }

    #[test]
    fn an_unknown_protection_mode_is_shown_as_is() {
        let mut i = info();
        i.protection_mode = "turbo".into();
        let out = status_text(&i, Source::System, 100_000, false);
        assert!(out.contains("Protection:        turbo\n"), "{out}");
    }

    #[test]
    fn status_colours_the_protection_mode() {
        let out = status_text(&info(), Source::System, 100_000, true);
        assert!(out.contains("\x1b[32mblocking\x1b[0m"), "{out:?}");
        let mut off = info();
        off.protection_mode = "off".into();
        assert!(status_text(&off, Source::System, 100_000, true).contains("\x1b[31moff\x1b[0m"));
        let mut fb = info();
        fb.protection_mode = "fallback".into();
        assert!(
            status_text(&fb, Source::System, 100_000, true).contains("\x1b[33mfallback\x1b[0m")
        );
    }

    #[test]
    fn status_json_has_a_modules_object_and_null_for_never() {
        let v: serde_json::Value =
            serde_json::from_str(&status_json(&info(), Source::Session)).unwrap();
        assert_eq!(
            v,
            json!({
                "source": "session-bus",
                "version": "9.9.9",
                "protection_mode": "blocking",
                "modules": {"posture": true, "behaviour": false},
                "last_posture_run": 100_000 - 3 * 3600,
            })
        );
        let mut never = info();
        never.last_posture_run = 0;
        let v: serde_json::Value =
            serde_json::from_str(&status_json(&never, Source::Local)).unwrap();
        assert!(v["last_posture_run"].is_null());
    }

    #[test]
    fn ago_reads_naturally() {
        let now = 1_000_000;
        assert_eq!(ago(now, 0), "never");
        assert_eq!(ago(now, now + 5), "just now");
        assert_eq!(ago(now, now - 1), "1 second ago");
        assert_eq!(ago(now, now - 10), "10 seconds ago");
        assert_eq!(ago(now, now - 60), "1 minute ago");
        assert_eq!(ago(now, now - 150), "2 minutes ago");
        assert_eq!(ago(now, now - 3600), "1 hour ago");
        assert_eq!(ago(now, now - 3 * 3600), "3 hours ago");
        assert_eq!(ago(now, now - 86_400), "1 day ago");
        assert_eq!(ago(now, now - 5 * 86_400), "5 days ago");
    }
}
