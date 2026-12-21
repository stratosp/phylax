//! systemd unit files.

use super::exec::ExecCommand;
use super::{Ini, ParseError};

/// What the rules need from a systemd unit file, next to the raw structure.
///
/// Lists follow systemd's rules: repeated keys add to a list, and an empty assignment
/// (`ExecStart=`) resets it, so only what follows the reset counts. Scalars take the last
/// value. Keys are only read from the section systemd reads them from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The file as written; use it to show or re-check anything not extracted below.
    pub raw: Ini,
    /// `[Unit]` `Description=`, raw. **Attacker text** (T20): quote it, never vouch for it.
    pub description: Option<String>,
    /// `[Service]` `Type=`, raw.
    pub service_type: Option<String>,
    /// `[Service]` `Restart=`, raw.
    pub restart: Option<String>,
    /// `[Service]` `ExecStart=`.
    pub exec_start: Vec<ExecCommand>,
    /// `[Service]` `ExecStartPre=`.
    pub exec_start_pre: Vec<ExecCommand>,
    /// `[Service]` `ExecStartPost=`.
    pub exec_start_post: Vec<ExecCommand>,
    /// `[Service]` `ExecStop=`.
    pub exec_stop: Vec<ExecCommand>,
    /// `[Service]` `ExecStopPost=`.
    pub exec_stop_post: Vec<ExecCommand>,
    /// `[Install]` `WantedBy=`: unit names, split on whitespace.
    pub wanted_by: Vec<String>,
    /// `[Install]` `RequiredBy=`: unit names, split on whitespace.
    pub required_by: Vec<String>,
}

impl Unit {
    /// Parses a unit file.
    ///
    /// # Errors
    /// [`ParseError`] if the file is over 64 KiB or a line is over 4 KiB.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let raw = Ini::parse_unit(bytes)?;
        let exec = |key| exec_list(&raw, key);
        Ok(Self {
            description: last(&raw, "Unit", "Description"),
            service_type: last(&raw, "Service", "Type"),
            restart: last(&raw, "Service", "Restart"),
            exec_start: exec("ExecStart"),
            exec_start_pre: exec("ExecStartPre"),
            exec_start_post: exec("ExecStartPost"),
            exec_stop: exec("ExecStop"),
            exec_stop_post: exec("ExecStopPost"),
            wanted_by: word_list(&raw, "WantedBy"),
            required_by: word_list(&raw, "RequiredBy"),
            raw,
        })
    }

    /// Every program this unit can run, in the order systemd would: pre, start, post, stop,
    /// stop-post. Commands that name no program are skipped.
    pub fn programs(&self) -> impl Iterator<Item = &str> {
        [
            &self.exec_start_pre,
            &self.exec_start,
            &self.exec_start_post,
            &self.exec_stop,
            &self.exec_stop_post,
        ]
        .into_iter()
        .flatten()
        .filter_map(|c| c.program.as_deref())
    }
}

fn last(ini: &Ini, section: &str, key: &str) -> Option<String> {
    ini.values(section, key).last().map(str::to_owned)
}

fn exec_list(ini: &Ini, key: &str) -> Vec<ExecCommand> {
    let mut list = Vec::new();
    for value in ini.values("Service", key) {
        if value.is_empty() {
            list.clear();
        } else {
            list.push(ExecCommand::from_unit(value));
        }
    }
    list
}

fn word_list(ini: &Ini, key: &str) -> Vec<String> {
    let mut list = Vec::new();
    for value in ini.values("Install", key) {
        if value.is_empty() {
            list.clear();
        } else {
            list.extend(value.split_whitespace().map(str::to_owned));
        }
    }
    list
}
