//! Event wire type, size limits and text sanitising (T16, T17).

use serde::{Deserialize, Serialize};
use zbus::zvariant::Type;

/// Rows `ListEvents` returns when the caller passes `limit = 0`.
pub const DEFAULT_LIST_LIMIT: u32 = 100;

/// The most rows one `ListEvents` call returns. A larger `limit` is clamped, not refused.
pub const MAX_LIST_LIMIT: u32 = 500;

/// Longest `kind`, in bytes.
pub const MAX_KIND_BYTES: usize = 32;
/// Longest `severity`, in bytes.
pub const MAX_SEVERITY_BYTES: usize = 16;
/// Longest `summary` (also the `EventRaised` summary and the `ProtectionChanged` reason).
pub const MAX_SUMMARY_BYTES: usize = 300;
/// Longest `detail`.
pub const MAX_DETAIL_BYTES: usize = 2000;
/// Longest `path` or `program`, like `PATH_MAX`.
pub const MAX_PATH_BYTES: usize = 4096;
/// Longest `state`.
pub const MAX_STATE_BYTES: usize = 32;
/// Longest `package` name.
pub const MAX_PACKAGE_BYTES: usize = 255;
/// Longest `tier`.
pub const MAX_TIER_BYTES: usize = 16;

/// The number of rows a `ListEvents(since, limit)` call returns at most: `limit`, with `0`
/// meaning [`DEFAULT_LIST_LIMIT`] and anything above [`MAX_LIST_LIMIT`] clamped.
#[must_use]
pub fn clamp_list_limit(limit: u32) -> usize {
    match limit {
        0 => DEFAULT_LIST_LIMIT as usize,
        n => n.min(MAX_LIST_LIMIT) as usize,
    }
}

/// One event as `ListEvents` returns it. Wire signature `(ttsssssssss)`.
///
/// **No field carries file contents** (T16): `detail` is a short explanation written by
/// Phylax, and `path` and `program` are names. File names are attacker-chosen, so every text
/// field goes through [`sanitise_text`] before it is sent ([`EventInfo::sanitised`]) and
/// readers should apply it again to what they receive.
///
/// An absent value (no known writer, no owning package) is the empty string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct EventInfo {
    /// Event id. Actions refer to events by this id, never by path (T14).
    pub id: u64,
    /// When it happened, in Unix seconds.
    pub time: u64,
    /// What kind of event, for example `persistence`.
    pub kind: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// One plain-language line.
    pub summary: String,
    /// A short explanation, quoted and sanitised; never file contents.
    pub detail: String,
    /// The path concerned.
    pub path: String,
    /// `new`, `allowed`, `reverted`, `quarantined`, ...
    pub state: String,
    /// Path of the program that wrote it; empty if unknown.
    pub program: String,
    /// The package that owns the file; empty if none.
    pub package: String,
    /// `blocked` or `alert`; empty if unknown.
    pub tier: String,
}

impl EventInfo {
    /// A copy whose text fields are sanitised and cut to the contract's limits.
    #[must_use]
    pub fn sanitised(&self) -> Self {
        Self {
            id: self.id,
            time: self.time,
            kind: sanitise_text(&self.kind, MAX_KIND_BYTES),
            severity: sanitise_text(&self.severity, MAX_SEVERITY_BYTES),
            summary: sanitise_text(&self.summary, MAX_SUMMARY_BYTES),
            detail: sanitise_text(&self.detail, MAX_DETAIL_BYTES),
            path: sanitise_text(&self.path, MAX_PATH_BYTES),
            state: sanitise_text(&self.state, MAX_STATE_BYTES),
            program: sanitise_text(&self.program, MAX_PATH_BYTES),
            package: sanitise_text(&self.package, MAX_PACKAGE_BYTES),
            tier: sanitise_text(&self.tier, MAX_TIER_BYTES),
        }
    }

    /// Whether every text field is already within its limit and free of control characters.
    #[must_use]
    pub fn is_within_limits(&self) -> bool {
        *self == self.sanitised()
    }
}

/// Makes untrusted text safe to show in a terminal or a notification and caps its length.
///
/// Control characters (newlines, escape sequences), line and paragraph separators, and the
/// bidirectional overrides that make a name read backwards are replaced with U+FFFD. The
/// result is at most `max_bytes` long; a longer text is cut on a character boundary and ends
/// with `…`.
#[must_use]
pub fn sanitise_text(text: &str, max_bytes: usize) -> String {
    const ELLIPSIS: char = '…';
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for c in text.chars() {
        let bad = c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        let c = if bad { '\u{fffd}' } else { c };
        if out.len() + c.len_utf8() > max_bytes {
            while out.len() + ELLIPSIS.len_utf8() > max_bytes {
                if out.pop().is_none() {
                    break;
                }
            }
            if out.len() + ELLIPSIS.len_utf8() <= max_bytes {
                out.push(ELLIPSIS);
            }
            return out;
        }
        out.push(c);
    }
    out
}
