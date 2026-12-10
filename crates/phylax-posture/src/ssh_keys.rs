//! SSH private keys stored without a passphrase, found in users' `~/.ssh` directories.
//!
//! Only the header of each key (and, for the OpenSSH format, the name of its cipher) is
//! looked at. Key material is never kept, logged or returned: results contain paths only.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use phylax_core::Status;

use crate::text::printable;
use crate::{Check, CheckResult, Context};

const ID: &str = "ssh-keys";
const TITLE: &str = "SSH keys";

/// The SSH-keys posture check.
#[derive(Debug, Clone, Copy)]
pub struct SshKeys;

impl Check for SshKeys {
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

/// The most of a file that is read: a 4096-bit RSA key is about 3.4 KiB.
const MAX_READ: u64 = 16 * 1024;
/// Base64 characters of an OpenSSH key body that are decoded: enough for the magic, the
/// length and any cipher name (96 characters are 72 bytes).
const OPENSSH_PREFIX_CHARS: usize = 96;
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
/// How many paths the summary-level fix text names.
const FIX_LIMIT: usize = 5;

/// What a file turned out to be.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// A private key protected by a passphrase.
    Protected,
    /// A private key anyone who reads the file can use.
    Unprotected,
    /// Not a private key (a certificate, a public key, ...).
    NotAKey,
    /// Starts like a private key but is not in a form that can be classified.
    Unreadable,
}

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let passwd = fs::read_to_string(ctx.roots.etc.join("passwd"))?;

    // (path as the user knows it, path to read) for each home, root's first.
    let mut homes = vec![("/root".to_string(), ctx.roots.root_home.clone())];
    for user_home in user_homes(&passwd) {
        let Some(rest) = user_home.strip_prefix("/home/") else {
            continue;
        };
        if rest.is_empty() || rest.split('/').any(|part| part == ".." || part == ".") {
            continue;
        }
        homes.push((user_home.clone(), ctx.roots.home.join(rest)));
    }
    homes.dedup_by(|a, b| a.0 == b.0);

    let (mut protected, mut unprotected, mut unreadable) = (0_usize, Vec::new(), Vec::new());
    for (shown, real) in &homes {
        let ssh = real.join(".ssh");
        let mut names: Vec<_> = match fs::read_dir(&ssh) {
            Ok(entries) => entries.flatten().collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        names.sort_by_key(fs::DirEntry::file_name);
        for entry in names {
            // A directory or an unreadable file is not a key we can judge; skip it.
            if !fs::metadata(entry.path()).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let Some(head) = read_head(&entry.path()) else {
                continue;
            };
            let name = printable(&entry.file_name().to_string_lossy());
            let path = format!("{shown}/.ssh/{name}");
            match classify(&head) {
                Kind::Protected => protected += 1,
                Kind::Unprotected => unprotected.push(path),
                Kind::Unreadable => unreadable.push(path),
                Kind::NotAKey => {}
            }
        }
    }

    if unprotected.is_empty() {
        return Ok(if unreadable.is_empty() {
            let (summary, detail) = if protected == 0 {
                (
                    "No SSH private keys found.".to_string(),
                    "No private keys in ~/.ssh for root or for users with a home in /home."
                        .to_string(),
                )
            } else {
                (
                    "Your SSH private keys are protected by a passphrase.".to_string(),
                    format!("Checked {protected} private key(s): all are protected."),
                )
            };
            CheckResult::new(ID, TITLE, Status::Green, summary, detail)
        } else {
            CheckResult::unknown(
                &SshKeys,
                format!(
                    "These files look like SSH private keys but could not be read as one: {}.",
                    unreadable.join(", ")
                ),
            )
        });
    }

    let count = unprotected.len();
    let summary = if count == 1 {
        "1 SSH private key has no passphrase.".to_string()
    } else {
        format!("{count} SSH private keys have no passphrase.")
    };
    let mut detail = format!(
        "Anyone who can read these files can use the keys: {}.",
        unprotected.join(", ")
    );
    if !unreadable.is_empty() {
        let _ = write!(
            detail,
            " Could not be read as keys: {}.",
            unreadable.join(", ")
        );
    }
    let fix = unprotected
        .iter()
        .take(FIX_LIMIT)
        .map(|p| format!("ssh-keygen -p -f {}", shell_quote(p)))
        .collect::<Vec<_>>()
        .join("\n");
    let more = if count > FIX_LIMIT {
        "\n(and the others the same way)"
    } else {
        ""
    };
    Ok(
        CheckResult::new(ID, TITLE, Status::Amber, summary, detail).with_fix(format!(
            "Add a passphrase to each key (Phylax never changes your keys):\n{fix}{more}"
        )),
    )
}

/// Home directories of ordinary users: uid 1000 and up, from `passwd` lines.
fn user_homes(passwd: &str) -> Vec<String> {
    passwd
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            (f.len() >= 6 && uid >= 1000).then(|| f[5].trim_end_matches('/').to_string())
        })
        .collect()
}

/// The start of a file, or `None` if it cannot be read. Lossy UTF-8 is fine: only ASCII
/// headers matter.
fn read_head(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_READ)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Decides whether `head` is a private key, and whether it is protected.
fn classify(head: &str) -> Kind {
    let mut lines = head.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header) = lines.next().filter(|l| l.starts_with("-----BEGIN ")) else {
        return Kind::NotAKey;
    };
    if !header.ends_with("PRIVATE KEY-----") {
        return Kind::NotAKey;
    }
    if header.contains("ENCRYPTED PRIVATE KEY") {
        return Kind::Protected;
    }
    if header.contains("OPENSSH PRIVATE KEY") {
        let body: String = lines
            .take_while(|l| !l.starts_with("-----"))
            .collect::<String>()
            .chars()
            .take(OPENSSH_PREFIX_CHARS)
            .collect();
        return match openssh_cipher(&body) {
            Some(cipher) if cipher == "none" => Kind::Unprotected,
            Some(_) => Kind::Protected,
            None => Kind::Unreadable,
        };
    }
    // PEM (RSA, EC, DSA, PKCS#8): protected keys say so in a header line before the body.
    let protected = lines
        .take_while(|l| l.contains(':'))
        .any(|l| l.starts_with("Proc-Type:") && l.contains("ENCRYPTED"));
    if protected {
        Kind::Protected
    } else {
        Kind::Unprotected
    }
}

/// The cipher name at the start of an OpenSSH private key, from the first base64
/// characters of its body: `openssh-key-v1\0`, then a length-prefixed `ciphername`.
fn openssh_cipher(body_prefix: &str) -> Option<String> {
    // Whole four-character groups only; a partial group at the cut is dropped.
    let whole = body_prefix.len() / 4 * 4;
    let bytes = base64_decode(body_prefix.get(..whole)?)?;
    let rest = bytes.strip_prefix(OPENSSH_MAGIC)?;
    let len = usize::try_from(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?)).ok()?;
    let name = rest.get(4..4_usize.checked_add(len)?)?;
    (len > 0).then(|| String::from_utf8_lossy(name).into_owned())
}

/// Decodes standard base64 (padding optional, whitespace not allowed) into bytes.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
        }
    }
    // One leftover character cannot be a whole byte.
    (bits < 6).then_some(out)
}

/// `path` as one shell word, quoted only if it needs it.
fn shell_quote(path: &str) -> String {
    if path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    fn fixture(case: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ssh-keys")
            .join(case)
    }

    fn run(case: &str) -> CheckResult {
        SshKeys.run(&Context::new(
            Roots::under(&fixture(case)),
            Config::default(),
        ))
    }

    /// Everything a result says, in one string.
    fn text(r: &CheckResult) -> String {
        format!(
            "{}\n{}\n{}",
            r.summary,
            r.detail,
            r.fix.clone().unwrap_or_default()
        )
    }

    #[test]
    fn base64_decoding() {
        assert_eq!(base64_decode("TWFu"), Some(b"Man".to_vec()));
        assert_eq!(base64_decode("TWE="), Some(b"Ma".to_vec()));
        assert_eq!(base64_decode("TQ"), Some(b"M".to_vec()));
        assert_eq!(
            base64_decode("b3BlbnNzaC1rZXktdjEA"),
            Some(b"openssh-key-v1\0".to_vec())
        );
        assert_eq!(base64_decode(""), Some(Vec::new()));
        assert_eq!(base64_decode("!!!!"), None);
        assert_eq!(base64_decode("TW=u"), None);
        assert_eq!(base64_decode("T"), None);
    }

    #[test]
    fn protected_keys_of_every_format_are_green() {
        let r = run("all-encrypted");
        assert_eq!(r.status, Status::Green);
        assert_eq!(
            r.summary,
            "Your SSH private keys are protected by a passphrase."
        );
        assert!(r.detail.contains("3 private key"), "{}", r.detail);
        assert_eq!(r.fix, None);
    }

    #[test]
    fn an_unprotected_openssh_key_is_amber() {
        let r = run("unencrypted-openssh");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "1 SSH private key has no passphrase.");
        assert!(
            r.detail.contains("/home/alice/.ssh/id_ed25519"),
            "{}",
            r.detail
        );
        let fix = r.fix.unwrap();
        assert!(
            fix.contains("ssh-keygen -p -f /home/alice/.ssh/id_ed25519"),
            "{fix}"
        );
    }

    #[test]
    fn an_unprotected_pem_key_is_amber() {
        let r = run("unencrypted-pem");
        assert_eq!(r.status, Status::Amber);
        assert!(r.detail.contains("/home/alice/.ssh/id_rsa"), "{}", r.detail);
    }

    #[test]
    fn any_file_that_starts_like_a_key_is_checked() {
        let r = run("unencrypted-pkcs8");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.detail.contains("/home/alice/.ssh/deploy.key"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn no_keys_is_green() {
        for case in ["no-keys", "no-ssh-dir"] {
            let r = run(case);
            assert_eq!(r.status, Status::Green, "{case}");
            assert_eq!(r.summary, "No SSH private keys found.", "{case}");
        }
    }

    #[test]
    fn only_real_users_and_root_are_checked() {
        let r = run("several-users");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(r.summary, "2 SSH private keys have no passphrase.");
        let t = text(&r);
        assert!(t.contains("/home/bob/.ssh/id_ed25519"), "{t}");
        assert!(t.contains("/root/.ssh/id_ed25519"), "{t}");
        assert!(!t.contains("alice"), "alice's key is protected: {t}");
        assert!(!t.contains("svc"), "uid below 1000: {t}");
        assert!(!t.contains("carol"), "home outside /home: {t}");
    }

    #[test]
    fn a_file_that_looks_like_a_key_but_cannot_be_read_is_unknown() {
        let r = run("malformed");
        assert_eq!(r.status, Status::Unknown);
        assert!(r.detail.contains("/home/alice/.ssh/id_rsa"), "{}", r.detail);
        assert!(
            !r.detail.contains("cert"),
            "a certificate is not a key: {}",
            r.detail
        );
    }

    #[test]
    fn file_names_cannot_inject_terminal_codes() {
        let r = run("hostile-name");
        assert_eq!(r.status, Status::Amber);
        let t = text(&r);
        assert!(!t.contains('\x1b'), "{t:?}");
        assert!(t.contains("id_?[31mevil"), "{t:?}");
    }

    #[test]
    fn missing_passwd_is_unknown() {
        assert_eq!(run("no-passwd").status, Status::Unknown);
    }

    #[test]
    fn no_key_material_ever_appears_in_a_result() {
        let mut checked = 0;
        for case in [
            "unencrypted-openssh",
            "unencrypted-pem",
            "unencrypted-pkcs8",
            "several-users",
            "all-encrypted",
        ] {
            let r = run(case);
            let t = text(&r);
            let keys = fixture(case);
            for entry in walk(&keys) {
                let Ok(body) = std::fs::read_to_string(&entry) else {
                    continue;
                };
                if !body.contains("-----BEGIN") {
                    continue;
                }
                for line in body
                    .lines()
                    .filter(|l| l.len() >= 16 && !l.starts_with("-----"))
                {
                    assert!(
                        !t.contains(line),
                        "{case}: key line from {entry:?} is in the result"
                    );
                    checked += 1;
                }
            }
        }
        assert!(
            checked > 20,
            "the test must actually compare key lines ({checked})"
        );
    }

    fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }
}
