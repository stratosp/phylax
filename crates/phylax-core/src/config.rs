//! The configuration model every Phylax process loads from `/etc/phylax/phylax.toml`.
//!
//! A missing file is not an error: [`Config::load`] returns [`Config::default`], which
//! holds the documented defaults. Unknown keys are rejected so that a typo never silently
//! falls back to a default. `dist/phylax.toml.example` lists every key with its default.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where the system-wide configuration lives.
pub const DEFAULT_PATH: &str = "/etc/phylax/phylax.toml";

/// The whole configuration file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `[general]`: settings that apply to every process.
    pub general: General,
    /// `[posture]`: thresholds for posture checks.
    pub posture: Posture,
    /// `[watch]`: extra paths for the persistence monitor (used from M1).
    pub watch: Watch,
    /// `[modules]`: which feature modules are switched on.
    pub modules: Modules,
    /// `[transaction]`: the pacman transaction window.
    pub transaction: Transaction,
}

/// `[transaction]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Transaction {
    /// Minutes after which a window nobody closed is closed, trusting nothing in it.
    /// Default 10; values outside 1 to 120 are brought within it.
    pub timeout_minutes: u32,
}

impl Default for Transaction {
    fn default() -> Self {
        Self {
            timeout_minutes: 10,
        }
    }
}

/// `[general]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    /// The single switch for every online feature: blocklist updates, the detection feed
    /// and hash lookups (ADR 0004, decision 9). Default `true`. Only the CLI and GUI go
    /// online; root processes never do.
    pub online_checks: bool,
}

impl Default for General {
    fn default() -> Self {
        Self {
            online_checks: true,
        }
    }
}

/// `[posture]` section: thresholds for posture checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Posture {
    /// Days since the last full system upgrade before the updates check turns amber.
    /// Default 7.
    pub updates_amber_days: u32,
    /// Days since the last full system upgrade before the updates check turns red.
    /// Default 30.
    pub updates_red_days: u32,
    /// Days since the last filesystem snapshot before the snapshot check turns amber.
    /// Default 7.
    pub snapshot_amber_days: u32,
    /// Listening sockets the listener check accepts without comment. Default empty.
    pub listener_allow: Vec<ListenerAllow>,
}

impl Default for Posture {
    fn default() -> Self {
        Self {
            updates_amber_days: 7,
            updates_red_days: 30,
            snapshot_amber_days: 7,
            listener_allow: Vec::new(),
        }
    }
}

/// One accepted listening socket: a port and the process that owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerAllow {
    /// TCP or UDP port number.
    pub port: u16,
    /// Process name (`comm`) that is allowed to listen on `port`.
    pub process: String,
}

/// `[watch]` section: paths and globs that adjust the persistence monitor.
///
/// Each entry is an absolute path or `~/...` (expanded for root and every ordinary user). `*`
/// and `?` match within one path component and `**` as a whole component matches any number of
/// them; character classes and braces are not supported. A pattern covers what it matches and
/// everything below it. Unusable entries are ignored and reported by the daemon, never applied
/// loosely. See `phylax_core::paths`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Watch {
    /// Extra paths in the blocking tier: untrusted writes are denied. Default empty.
    pub extra_blocked: Vec<String>,
    /// Extra paths in the alert-and-revert tier. Default empty.
    pub extra_alert: Vec<String>,
    /// Paths never watched or reported. Default empty.
    pub exclude: Vec<String>,
}

/// `[modules]` section: feature modules that can be switched off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // one switch per module, mirroring the file
pub struct Modules {
    /// Posture checks. Default `true`.
    pub posture: bool,
    /// Persistence monitor. Default `true`.
    pub persistence: bool,
    /// AUR package trust checks. Default `true`.
    pub package_trust: bool,
    /// Targeted scans of files that events point at. Default `true`.
    pub targeted_scans: bool,
    /// Behaviour rules. Default `false`.
    pub behaviour: bool,
}

impl Default for Modules {
    fn default() -> Self {
        Self {
            posture: true,
            persistence: true,
            package_trust: true,
            targeted_scans: true,
            behaviour: false,
        }
    }
}

/// Why the configuration could not be loaded.
#[derive(Debug)]
pub enum ConfigError {
    /// The file exists but could not be read.
    Io {
        /// The file that was being read.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file is not valid TOML, has an unknown key or a value of the wrong type.
    Parse {
        /// The file that was being parsed.
        path: PathBuf,
        /// What is wrong, as reported by the TOML parser (names the key where known).
        message: String,
        /// 1-based line of the problem, when the parser reports a position.
        line: Option<usize>,
        /// 1-based column (in characters) of the problem, when the parser reports one.
        column: Option<usize>,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Parse {
                path,
                message,
                line,
                column,
            } => {
                write!(f, "{}", path.display())?;
                if let Some(line) = line {
                    write!(f, ":{line}")?;
                    if let Some(column) = column {
                        write!(f, ":{column}")?;
                    }
                }
                write!(f, ": {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { .. } => None,
        }
    }
}

impl Config {
    /// Loads the configuration from `path`.
    ///
    /// A missing file yields [`Config::default`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`] if the file exists but cannot be read, and
    /// [`ConfigError::Parse`] if it is not valid TOML, contains an unknown key or holds a
    /// value of the wrong type.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        toml::from_str(&text).map_err(|e| {
            let (line, column) = e.span().map_or((None, None), |span| {
                let (l, c) = line_column(&text, span.start);
                (Some(l), Some(c))
            });
            ConfigError::Parse {
                path: path.to_path_buf(),
                message: e.message().trim_end().to_owned(),
                line,
                column,
            }
        })
    }

    /// Parses a configuration from TOML text, without a file.
    ///
    /// # Errors
    ///
    /// Returns the TOML parser's error for invalid TOML, unknown keys or wrong types.
    pub fn from_toml_str(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

/// 1-based line and column (in characters) of byte offset `offset` in `text`.
fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::line_column;

    #[test]
    fn line_column_is_one_based() {
        assert_eq!(line_column("abc", 0), (1, 1));
        assert_eq!(line_column("ab\ncd", 4), (2, 2));
        assert_eq!(line_column("é\nx", 3), (2, 1));
    }
}
