//! The words of each notification. Pure functions.
//!
//! File and program names and the event detail are attacker-chosen (T20): they are cleaned,
//! shortened and shown only inside quotation marks, never as Phylax's own words.

use phylax_core::parse::sanitise_for_display;
use phylax_dbus::{
    EventInfo, Failure, PROTECTION_AUDIT, PROTECTION_BLOCKING, PROTECTION_FALLBACK, sanitise_text,
};

/// Longest name shown in a headline, in characters.
const HEADLINE_NAME: usize = 80;

/// One line of untrusted text, at most `max` bytes.
fn clean(text: &str, max: usize) -> String {
    sanitise_text(&sanitise_for_display(text), max)
}

/// A path cut in the middle, so that both where it is and what it is called stay visible.
fn short_path(path: &str) -> String {
    let chars: Vec<char> = sanitise_for_display(path).chars().collect();
    if chars.len() <= HEADLINE_NAME {
        return chars.into_iter().collect();
    }
    let half = HEADLINE_NAME / 2;
    let start: String = chars[..half].iter().collect();
    let end: String = chars[chars.len() - half..].iter().collect();
    format!("{start}…{end}")
}

/// Whether the write behind `event` was refused, as opposed to made and then reported.
#[must_use]
pub fn refused(event: &EventInfo) -> bool {
    event.kind == "blocked"
}

fn package(event: &EventInfo) -> String {
    if event.package.is_empty() {
        "no package".to_owned()
    } else {
        format!("package {}", clean(&event.package, 100))
    }
}

/// The headline: the program and its package, or the file if the program is not known.
#[must_use]
pub fn title(event: &EventInfo) -> String {
    let word = if refused(event) { "Blocked" } else { "Changed" };
    let name = if event.program.is_empty() {
        &event.path
    } else {
        &event.program
    };
    format!("{word}: “{}” ({})", short_path(name), package(event))
}

/// The body: the daemon's plain sentence first, then the quoted particulars.
#[must_use]
pub fn body(event: &EventInfo, events: usize) -> String {
    let mut lines = vec![clean(&event.summary, 300)];
    lines.push(format!("File: “{}”", short_path(&event.path)));
    if !event.detail.is_empty() {
        lines.push(format!("Detail: “{}”", clean(&event.detail, 200)));
    }
    if events > 1 {
        lines.push(format!(
            "{events} events so far. The buttons act on the one shown. \
             All of them: phylax-monitor events"
        ));
    }
    lines.join("\n")
}

/// Everything about one event, for the Details button.
#[must_use]
pub fn details(event: &EventInfo) -> String {
    let program = if event.program.is_empty() {
        "not known".to_owned()
    } else {
        format!("“{}”", clean(&event.program, 1000))
    };
    format!(
        "File: “{}”\nProgram: {program}\nPackage: {}\nDetail: “{}”\n\
         In a terminal: phylax-monitor events {}",
        clean(&event.path, 1000),
        package(event),
        clean(&event.detail, 600),
        event.id
    )
}

/// The buttons for `event`, as the key and label pairs the notification server wants. Only
/// what the action helper accepts is offered.
#[must_use]
pub fn actions(event: &EventInfo, with_details: bool) -> Vec<String> {
    let id = event.id;
    let second = if refused(event) {
        [format!("keep:{id}"), "Keep blocked".to_owned()]
    } else {
        [format!("revert:{id}"), "Revert".to_owned()]
    };
    let mut actions = vec![format!("allow:{id}"), "Allow".to_owned()];
    actions.extend(second);
    if with_details {
        actions.extend([format!("details:{id}"), "Details".to_owned()]);
    }
    actions
}

/// What one protection mode means, in words.
#[must_use]
pub fn mode_meaning(mode: &str) -> &'static str {
    match mode {
        PROTECTION_BLOCKING => "Untrusted writes to startup locations are blocked.",
        PROTECTION_AUDIT => "Observing only: nothing is being blocked.",
        PROTECTION_FALLBACK => "Changes are reported and can be undone, but are not blocked.",
        _ => "Nothing is being blocked.",
    }
}

/// The headline for a protection mode that has changed.
#[must_use]
pub fn mode_title(mode: &str) -> &'static str {
    match mode {
        PROTECTION_BLOCKING => "Blocking is on",
        PROTECTION_AUDIT => "Blocking is off: observing only",
        PROTECTION_FALLBACK => "Blocking is off: reporting only",
        _ => "Protection is off",
    }
}

/// What to say when the action helper did not do what a button asked.
#[must_use]
pub fn failure(error: &zbus::Error, id: u64) -> String {
    let why = match Failure::from_zbus(error) {
        Some(Failure::NotAuthorized) => "It was not authorised, so nothing was changed.",
        Some(Failure::AlreadyResolved) => "This event has already been decided.",
        Some(Failure::UnknownEvent) => "This event is no longer there.",
        Some(Failure::InvalidArgument) => "This cannot be done for this event.",
        _ => "The helper could not do it.",
    };
    format!("{why}\nIn a terminal: phylax-monitor events {id}")
}
