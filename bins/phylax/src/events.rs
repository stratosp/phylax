//! `phylax-monitor events`, `allow`, `revert`, `keep` and `unblock-all`.
//!
//! Events come from the daemon; the other four are asked of the privileged helper, which
//! checks who is asking and has polkit ask for any password. This program never reads one.

use std::fmt::Write as _;
use std::os::unix::fs::MetadataExt;

use phylax_dbus::{EventInfo, sanitise_text};
use serde_json::{Value, json};

use crate::render::{EXIT_OK, ago, pretty};
use crate::source::{self, Action, Bus, DaemonError};

/// Text from the daemon, made safe to print on a terminal.
fn clean(text: &str) -> String {
    sanitise_text(text, 1024)
}

/// Whether the event is about the user's own files. Root owns everything it sees.
fn own(event: &EventInfo) -> bool {
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        return true;
    }
    std::env::var("HOME").map_or(true, |home| {
        event
            .path
            .strip_prefix(home.trim_end_matches('/'))
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn entry(out: &mut String, e: &EventInfo, now: u64) {
    let _ = writeln!(out, "[{:<8}] {}", clean(&e.severity), clean(&e.summary));
    let _ = writeln!(
        out,
        "           #{}  {}  {}  {}",
        e.id,
        clean(&e.state),
        ago(now, e.time),
        clean(&e.path)
    );
}

fn full(e: &EventInfo, now: u64) -> String {
    let mut out = String::new();
    entry(&mut out, e, now);
    for (label, value) in [
        ("program", &e.program),
        ("package", &e.package),
        ("tier", &e.tier),
        ("detail", &e.detail),
    ] {
        if !value.is_empty() {
            let _ = writeln!(out, "           {label}: {}", clean(value));
        }
    }
    if e.state == "new" {
        let _ = writeln!(
            out,
            "           next: phylax-monitor allow {id} or phylax-monitor revert {id}; for a refused write, \
             phylax-monitor keep {id}",
            id = e.id
        );
    }
    out
}

fn wire(e: &EventInfo) -> Value {
    json!({
        "id": e.id, "time": e.time, "kind": e.kind, "severity": e.severity,
        "summary": e.summary, "detail": e.detail, "path": e.path, "state": e.state,
        "program": e.program, "package": e.package, "tier": e.tier,
    })
}

/// Lists events, or shows one.
pub fn events(bus: Bus, id: Option<u64>, all: bool, json: bool, now: u64) -> Result<u8, String> {
    let found = source::daemon_events(bus).map_err(|e| match e {
        DaemonError::Absent(_) => {
            "the daemon is not running; events can only be read from it".to_owned()
        }
        DaemonError::Failed(why) => why,
    })?;
    if let Some(id) = id {
        let event = found
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| format!("no event {id} among those you can see"))?;
        if json {
            println!("{}", pretty(&wire(event)));
        } else {
            print!("{}", full(event, now));
        }
        return Ok(EXIT_OK);
    }
    let shown: Vec<&EventInfo> = found.iter().filter(|e| all || own(e)).collect();
    if json {
        let list: Vec<Value> = shown.iter().map(|e| wire(e)).collect();
        println!("{}", pretty(&json!({ "events": list })));
    } else if shown.is_empty() {
        println!("No events.");
    } else {
        let mut out = String::new();
        for e in &shown {
            entry(&mut out, e, now);
        }
        print!("{out}");
    }
    let hidden = found.len() - shown.len();
    if hidden > 0 {
        let s = if hidden == 1 { "" } else { "s" };
        eprintln!("phylax-monitor: {hidden} system event{s} not shown; use --all");
    }
    Ok(EXIT_OK)
}

/// Asks the helper to do `action` and says what happened.
pub fn act(bus: Bus, action: Action, json: bool) -> Result<u8, String> {
    source::action(bus, action).map_err(|e| match e {
        DaemonError::Absent(_) => "the Phylax helper is not running".to_owned(),
        DaemonError::Failed(why) => clean(&why),
    })?;
    let (event, result, said) = match action {
        Action::Allow { id, always: false } => {
            (Some(id), "allowed", format!("Allowed event {id}."))
        }
        Action::Allow { id, always: true } => (
            Some(id),
            "allowed",
            format!("Allowed event {id}, and the same program from now on."),
        ),
        Action::Revert(id) => (Some(id), "reverted", format!("Reverted event {id}.")),
        Action::Keep(id) => (
            Some(id),
            "kept-blocked",
            format!("Event {id} stays blocked."),
        ),
        Action::UnblockAll => (
            None,
            "unblocked",
            "Nothing is being blocked now.".to_owned(),
        ),
    };
    if json {
        println!("{}", pretty(&json!({ "event": event, "result": result })));
    } else {
        println!("{said}");
    }
    Ok(EXIT_OK)
}
