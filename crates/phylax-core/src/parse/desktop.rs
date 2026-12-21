//! XDG desktop entries (`.desktop` files).

use super::exec::ExecCommand;
use super::{Ini, ParseError};

/// What the rules need from a `.desktop` file, next to the raw structure. Everything is read
/// from the `[Desktop Entry]` group; a repeated key takes its last value.
///
/// Booleans are `true` or `false` (also `1` and `0`). Anything else reads as unset, which the
/// rules must treat as the active, visible case: an entry is never hidden by a value no
/// desktop would understand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    /// The file as written.
    pub raw: Ini,
    /// `Name=`, raw. **Attacker text** (T20): quote it, never vouch for it.
    pub name: Option<String>,
    /// `Type=`, raw (normally `Application`).
    pub entry_type: Option<String>,
    /// `Exec=`: the command, with field codes such as `%f` removed.
    pub exec: Option<ExecCommand>,
    /// `TryExec=`, raw.
    pub try_exec: Option<String>,
    /// `Hidden=`.
    pub hidden: Option<bool>,
    /// `NoDisplay=`.
    pub no_display: Option<bool>,
    /// `X-GNOME-Autostart-enabled=`.
    pub autostart_enabled: Option<bool>,
    /// `OnlyShowIn=`: desktop names, split on `;`.
    pub only_show_in: Vec<String>,
    /// `NotShowIn=`: desktop names, split on `;`.
    pub not_show_in: Vec<String>,
}

impl DesktopEntry {
    /// Parses a desktop entry.
    ///
    /// # Errors
    /// [`ParseError`] if the file is over 64 KiB or a line is over 4 KiB.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let raw = Ini::parse_desktop(bytes)?;
        let get = |key: &str| raw.values("Desktop Entry", key).last().map(str::to_owned);
        let flag = |key: &str| get(key).and_then(|v| parse_bool(&v));
        let list = |key: &str| -> Vec<String> {
            let value = get(key).unwrap_or_default();
            value
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        Ok(Self {
            name: get("Name"),
            entry_type: get("Type"),
            exec: get("Exec")
                .filter(|v| !v.is_empty())
                .map(|v| ExecCommand::from_desktop(&v)),
            try_exec: get("TryExec"),
            hidden: flag("Hidden"),
            no_display: flag("NoDisplay"),
            autostart_enabled: flag("X-GNOME-Autostart-enabled"),
            only_show_in: list("OnlyShowIn"),
            not_show_in: list("NotShowIn"),
            raw,
        })
    }

    /// Whether a desktop session would start this entry as an autostart item, judging by the
    /// flags alone: not `Hidden`, and not disabled by `X-GNOME-Autostart-enabled=false`. It
    /// does not look at `OnlyShowIn`, `NotShowIn` or `TryExec`, which depend on the session.
    #[must_use]
    pub fn autostarts(&self) -> bool {
        self.hidden != Some(true) && self.autostart_enabled != Some(false)
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}
