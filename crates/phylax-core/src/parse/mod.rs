//! Parsers for startup entries an attacker may have written: systemd unit files and XDG
//! `.desktop` files (threats T20, T22).
//!
//! # Safe by construction
//!
//! * A file over [`MAX_FILE_BYTES`] (64 KiB) or with a line over [`MAX_LINE_BYTES`] (4 KiB) is
//!   rejected with a [`ParseError`] before any parsing.
//! * Parsing is one pass over the lines with no recursion and no allocation proportional to
//!   anything but the (bounded) input.
//! * Any byte sequence is accepted: invalid UTF-8 is converted lossily, and a line that makes
//!   no sense is skipped and counted ([`Ini::malformed_lines`]), never a panic.
//!
//! # Raw text stays separate
//!
//! Values are kept exactly as written (`raw` fields, [`Entry::value`]). Anything *derived*
//! from them (the program of an `ExecStart=`, the words of `WantedBy=`) sits next to the raw
//! text, never replaces it. Text an attacker chose, such as `Name=` or `Description=`, must
//! be shown only quoted and labelled, after [`sanitise_for_display`] (T20): Phylax never
//! presents it as its own words.

mod desktop;
mod exec;
mod unit;

pub use desktop::DesktopEntry;
pub use exec::{ExecCommand, ExecPrefixes};
pub use unit::Unit;

use std::fmt;

/// Largest file accepted, 64 KiB.
pub const MAX_FILE_BYTES: usize = 64 * 1024;

/// Longest logical line accepted, 4 KiB. For unit files this is measured after joining
/// `\` continuations.
pub const MAX_LINE_BYTES: usize = 4 * 1024;

/// Why a file was refused outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// The file is longer than [`MAX_FILE_BYTES`].
    TooLarge {
        /// Its length in bytes.
        len: usize,
    },
    /// A line is longer than [`MAX_LINE_BYTES`].
    LineTooLong {
        /// The 1-based number of the line (the first one of a continued line).
        line: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => {
                write!(
                    f,
                    "file is {len} bytes, over the {MAX_FILE_BYTES} byte limit"
                )
            }
            Self::LineTooLong { line } => {
                write!(f, "line {line} is over the {MAX_LINE_BYTES} byte limit")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// One `Key=Value` line, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The key, trimmed. Desktop keys keep their locale, for example `Name[de]`.
    pub key: String,
    /// The value, trimmed, otherwise untouched (quotes and escapes are not interpreted).
    pub value: String,
    /// The 1-based line number where the entry starts.
    pub line: usize,
}

/// A `[Section]` and its entries in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The name between the brackets, for example `Service`. Entries before the first header
    /// are kept in a section named `""`.
    pub name: String,
    /// The entries, repeated keys included, in order.
    pub entries: Vec<Entry>,
}

/// The raw structure of an INI-like file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ini {
    /// Sections in file order. A section name may repeat.
    pub sections: Vec<Section>,
    /// How many lines were skipped because they were neither a comment, a header nor a
    /// `Key=Value` pair.
    pub malformed_lines: usize,
}

/// Which flavour of INI to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// systemd: `#` and `;` comments, and a trailing `\` continues the line.
    Systemd,
    /// XDG desktop entry: only `#` comments, no continuations.
    Desktop,
}

impl Ini {
    /// All values of `key` in sections called `section`, in order.
    pub fn values<'a>(&'a self, section: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.sections
            .iter()
            .filter(move |s| s.name == section)
            .flat_map(|s| &s.entries)
            .filter(move |e| e.key == key)
            .map(|e| e.value.as_str())
    }

    /// Reads `bytes` as a systemd unit file's structure.
    ///
    /// # Errors
    /// [`ParseError`] if the file or a line is over the limits.
    pub fn parse_unit(bytes: &[u8]) -> Result<Self, ParseError> {
        Self::parse(bytes, Dialect::Systemd)
    }

    /// Reads `bytes` as a desktop entry's structure.
    ///
    /// # Errors
    /// [`ParseError`] if the file or a line is over the limits.
    pub fn parse_desktop(bytes: &[u8]) -> Result<Self, ParseError> {
        Self::parse(bytes, Dialect::Desktop)
    }

    pub(crate) fn parse(bytes: &[u8], dialect: Dialect) -> Result<Self, ParseError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ParseError::TooLarge { len: bytes.len() });
        }
        let mut ini = Self::default();
        // The logical line being assembled, and the physical line it started on.
        let mut pending: Vec<u8> = Vec::new();
        let mut start = 0;
        let mut continuing = false;

        for (i, raw) in bytes.split(|&b| b == b'\n').enumerate() {
            let number = i + 1;
            if raw.len() > MAX_LINE_BYTES {
                return Err(ParseError::LineTooLong { line: number });
            }
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let trimmed = trim(raw);
            if continuing && is_comment(trimmed, dialect) {
                // systemd ignores comment lines inside a continued line.
                continue;
            }
            if continuing {
                pending.push(b' ');
            } else {
                start = number;
                pending.clear();
            }
            let continues = dialect == Dialect::Systemd && trimmed.last() == Some(&b'\\');
            let piece = if continues {
                &trimmed[..trimmed.len() - 1]
            } else {
                trimmed
            };
            pending.extend_from_slice(piece);
            if pending.len() > MAX_LINE_BYTES {
                return Err(ParseError::LineTooLong { line: start });
            }
            continuing = continues;
            if !continues {
                ini.line(&pending, start, dialect);
            }
        }
        if continuing {
            // The file ended in the middle of a continuation: use what there is.
            ini.line(&pending, start, dialect);
        }
        Ok(ini)
    }

    fn line(&mut self, logical: &[u8], number: usize, dialect: Dialect) {
        let line = trim(logical);
        if line.is_empty() || is_comment(line, dialect) {
            return;
        }
        let text = String::from_utf8_lossy(line);
        if let Some(rest) = text.strip_prefix('[') {
            match rest.strip_suffix(']') {
                Some(name) => self.sections.push(Section {
                    name: name.to_owned(),
                    entries: Vec::new(),
                }),
                None => self.malformed_lines += 1,
            }
            return;
        }
        let Some((key, value)) = text.split_once('=') else {
            self.malformed_lines += 1;
            return;
        };
        let key = key.trim();
        if key.is_empty() {
            self.malformed_lines += 1;
            return;
        }
        if self.sections.is_empty() {
            self.sections.push(Section {
                name: String::new(),
                entries: Vec::new(),
            });
        }
        let entry = Entry {
            key: key.to_owned(),
            value: value.trim().to_owned(),
            line: number,
        };
        if let Some(section) = self.sections.last_mut() {
            section.entries.push(entry);
        }
    }
}

fn is_comment(line: &[u8], dialect: Dialect) -> bool {
    match line.first() {
        Some(b'#') => true,
        Some(b';') => dialect == Dialect::Systemd,
        _ => false,
    }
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

/// Makes attacker-written text safe to show: removes control characters (escape sequences,
/// newlines, NUL), line and paragraph separators, bidirectional overrides and isolates (which
/// make a name read backwards, as in `exe` + U+202E + `gpj.sh`), and zero-width characters
/// (which make two different names look alike).
///
/// The result is never longer than the input. It is still *attacker text*: show it quoted and
/// labelled, never as Phylax's own words (T20).
#[must_use]
pub fn sanitise_for_display(text: &str) -> String {
    text.chars().filter(|&c| !is_unsafe_to_display(c)).collect()
}

fn is_unsafe_to_display(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'                      // Arabic letter mark
            | '\u{200b}'..='\u{200f}'       // zero-width space/joiners, LRM, RLM
            | '\u{2028}'..='\u{202e}'       // separators, embeddings, overrides
            | '\u{2060}'..='\u{2064}'       // word joiner, invisible operators
            | '\u{2066}'..='\u{2069}'       // isolates
            | '\u{feff}' // byte order mark / zero-width no-break space
        )
}
