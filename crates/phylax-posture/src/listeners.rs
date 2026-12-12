//! Programs that accept connections from the network, read from `<proc>/net/{tcp,tcp6,udp,udp6}`
//! and matched to a process through the socket links in `<proc>/<pid>/fd`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use phylax_core::Status;

use crate::text::printable;
use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "listeners";
const TITLE: &str = "Network listeners";

/// The network-listeners posture check.
#[derive(Debug, Clone, Copy)]
pub struct Listeners;

impl Check for Listeners {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[
            Reference::Ism("ISM-0380"),
            Reference::Ism("ISM-1416"),
            Reference::AsdHardening("general"),
        ]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

/// A socket that accepts connections from outside the machine.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Listener {
    port: u16,
    proto: &'static str,
    process: String,
}

impl std::fmt::Display for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{} ({})", self.port, self.proto, self.process)
    }
}

/// A listening socket before its process is known.
struct Socket {
    port: u16,
    proto: &'static str,
    inode: u64,
}

/// How many listeners the one-line summary names before saying "and N more".
const SUMMARY_LIMIT: usize = 5;
const UNKNOWN: &str = "unknown";

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let net = ctx.roots.proc.join("net");
    let mut sockets = Vec::new();
    // tcp is required; the others are missing when the kernel has no IPv6 or no UDP.
    read_table(&net.join("tcp"), "tcp", false, &mut sockets)?;
    for (file, proto, udp) in [
        ("tcp6", "tcp", false),
        ("udp", "udp", true),
        ("udp6", "udp", true),
    ] {
        match read_table(&net.join(file), proto, udp, &mut sockets) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
    }

    let names = if sockets.is_empty() {
        HashMap::new()
    } else {
        process_names(&ctx.roots.proc, &sockets)
    };
    let found: BTreeSet<Listener> = sockets
        .iter()
        .map(|s| Listener {
            port: s.port,
            proto: s.proto,
            process: names
                .get(&s.inode)
                .cloned()
                .unwrap_or_else(|| UNKNOWN.to_string()),
        })
        .collect();

    let allow = &ctx.config.posture.listener_allow;
    let (allowed, unexpected): (Vec<&Listener>, Vec<&Listener>) = found.iter().partition(|l| {
        allow
            .iter()
            .any(|a| a.port == l.port && a.process == l.process)
    });

    if unexpected.is_empty() {
        let (summary, detail) = if allowed.is_empty() {
            (
                "Nothing is listening on the network.".to_string(),
                "No socket is bound to a non-loopback address.".to_string(),
            )
        } else {
            (
                "Everything that listens on the network is on your allow-list.".to_string(),
                format!("Listening and allowed: {}.", join(&allowed)),
            )
        };
        return Ok(CheckResult::new(ID, TITLE, Status::Green, summary, detail));
    }

    let shown = unexpected.len().min(SUMMARY_LIMIT);
    let mut summary = format!(
        "Programs are accepting connections from the network: {}",
        join(&unexpected[..shown])
    );
    if unexpected.len() > shown {
        let _ = write!(summary, " and {} more", unexpected.len() - shown);
    }
    summary.push('.');
    let mut detail = format!(
        "Listening and not on the allow-list: {}.",
        join(&unexpected)
    );
    if !allowed.is_empty() {
        let _ = write!(detail, " Allowed: {}.", join(&allowed));
    }
    Ok(
        CheckResult::new(ID, TITLE, Status::Amber, summary, detail).with_fix(
            "If you do not recognise a program, stop it or block its port in your firewall. If it \
         is expected, add its port and name to listener_allow in /etc/phylax/phylax.toml.",
        ),
    )
}

fn join(listeners: &[&Listener]) -> String {
    listeners
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Adds the listening, non-loopback sockets of one `/proc/net` table to `out`. For UDP a
/// listening socket is a bound one that is not connected to anything.
fn read_table(
    path: &Path,
    proto: &'static str,
    udp: bool,
    out: &mut Vec<Socket>,
) -> Result<(), io::Error> {
    for line in BufReader::new(File::open(path)?).lines().skip(1) {
        if let Some(socket) = parse_line(&line?, proto, udp) {
            out.push(socket);
        }
    }
    Ok(())
}

/// One table row, or `None` if it is not a listening socket on a reachable address (or is
/// not understood).
fn parse_line(line: &str, proto: &'static str, udp: bool) -> Option<Socket> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (local, remote, state, inode) = (
        *fields.get(1)?,
        *fields.get(2)?,
        *fields.get(3)?,
        *fields.get(9)?,
    );
    let listening = if udp {
        state == "07"
            && remote
                .split_once(':')
                .is_some_and(|(a, p)| is_zero(a) && is_zero(p))
    } else {
        state == "0A"
    };
    if !listening {
        return None;
    }
    let (addr, port) = local.split_once(':')?;
    let ip = match addr.len() {
        8 => decode_ipv4(addr)?,
        32 => decode_ipv6(addr)?,
        _ => return None,
    };
    let port = u16::from_str_radix(port, 16).ok().filter(|p| *p != 0)?;
    if is_loopback(ip) {
        return None;
    }
    Some(Socket {
        port,
        proto,
        inode: inode.parse().ok()?,
    })
}

fn is_zero(hex: &str) -> bool {
    !hex.is_empty() && hex.bytes().all(|b| b == b'0')
}

/// `127.0.0.0/8`, `::1`, and the IPv4-mapped form of a loopback address.
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// A kernel-formatted IPv4 address: one host-order 32-bit word in hex.
fn decode_ipv4(hex: &str) -> Option<IpAddr> {
    Some(Ipv4Addr::from(word(hex)?).into())
}

/// A kernel-formatted IPv6 address: four host-order 32-bit words in hex.
fn decode_ipv6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bits = 0u128;
    for i in 0..4 {
        bits = (bits << 32) | u128::from(word(&hex[i * 8..i * 8 + 8])?);
    }
    Some(Ipv6Addr::from(bits).into())
}

/// Reads one 8-digit hex word the kernel printed from a little-endian host and returns it as
/// the address bytes in network order, packed big-endian into a `u32`.
fn word(hex: &str) -> Option<u32> {
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(u32::from_str_radix(hex, 16).ok()?.swap_bytes())
}

/// Maps the socket inodes in `sockets` to the name of a process that holds them open.
/// Processes that cannot be read are skipped, so their sockets stay "unknown".
fn process_names(proc: &Path, sockets: &[Socket]) -> HashMap<u64, String> {
    let wanted: HashSet<u64> = sockets.iter().map(|s| s.inode).collect();
    let mut names = HashMap::new();
    let Ok(entries) = fs::read_dir(proc) else {
        return names;
    };
    for entry in entries.flatten() {
        let pid = entry.file_name();
        if !pid.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let inode = fs::read_link(fd.path()).ok().and_then(|target| {
                target
                    .to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()
            });
            if let Some(inode) = inode.filter(|i| wanted.contains(i) && !names.contains_key(i)) {
                let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
                names.insert(inode, clean(comm.trim_end_matches('\n')));
            }
        }
        if names.len() == wanted.len() {
            break;
        }
    }
    names
}

/// A process name that is safe to print: control characters (terminal escapes, newlines)
/// become `?`, and an empty name becomes "unknown".
fn clean(name: &str) -> String {
    let cleaned = printable(name);
    if cleaned.is_empty() {
        UNKNOWN.to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::{Config, ListenerAllow};
    use phylax_core::roots::Roots;

    use super::*;

    fn run_with(case: &str, config: Config) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/listeners")
            .join(case);
        Listeners.run(&Context::new(Roots::under(&base), config))
    }

    fn run(case: &str) -> CheckResult {
        run_with(case, Config::default())
    }

    fn allowing(port: u16, process: &str) -> Config {
        let mut config = Config::default();
        config.posture.listener_allow = vec![ListenerAllow {
            port,
            process: process.to_string(),
        }];
        config
    }

    #[test]
    fn decodes_ipv4_in_host_byte_order() {
        assert_eq!(decode_ipv4("0100007F"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(decode_ipv4("00000000"), Some("0.0.0.0".parse().unwrap()));
        assert_eq!(
            decode_ipv4("0501A8C0"),
            Some("192.168.1.5".parse().unwrap())
        );
    }

    #[test]
    fn decodes_ipv6_as_four_host_order_words() {
        let hex = |s: &str| decode_ipv6(s);
        assert_eq!(
            hex("00000000000000000000000000000000"),
            Some("::".parse().unwrap())
        );
        assert_eq!(
            hex("00000000000000000000000001000000"),
            Some("::1".parse().unwrap())
        );
        assert_eq!(
            hex("0000000000000000FFFF00000100007F"),
            Some("::ffff:127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            hex("B80D0120000000000000000001000000"),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn rejects_malformed_addresses() {
        assert_eq!(decode_ipv4(""), None);
        assert_eq!(decode_ipv4("0100007"), None);
        assert_eq!(decode_ipv4("0100007FF"), None);
        assert_eq!(decode_ipv4("ZZZZZZZZ"), None);
        assert_eq!(decode_ipv6("0000000000000000FFFF0000"), None);
        assert_eq!(decode_ipv6("0100007F"), None);
        assert_eq!(decode_ipv6(&"G".repeat(32)), None);
    }

    #[test]
    fn an_ipv4_listener_is_amber_with_its_process() {
        let r = run("ipv4-tcp");
        assert_eq!(r.status, Status::Amber);
        assert!(r.summary.contains("22/tcp (sshd)"), "{}", r.summary);
        assert!(
            !r.summary.contains("631"),
            "loopback is ignored: {}",
            r.summary
        );
        assert!(
            !r.summary.contains("51000"),
            "established is ignored: {}",
            r.summary
        );
        assert!(r.fix.is_some());
    }

    #[test]
    fn an_ipv6_listener_is_amber_and_loopback_forms_are_ignored() {
        let r = run("ipv6-tcp");
        assert_eq!(r.status, Status::Amber);
        assert!(r.summary.contains("8080/tcp (python3)"), "{}", r.summary);
        assert!(!r.summary.contains("631"), "{}", r.summary);
        assert!(
            !r.summary.contains("9000"),
            "mapped loopback: {}",
            r.summary
        );
    }

    #[test]
    fn udp_sockets_are_listed_once_per_port_and_process() {
        let r = run("udp");
        assert_eq!(r.status, Status::Amber);
        assert_eq!(
            r.summary.matches("5353/udp (avahi-daemon)").count(),
            1,
            "{}",
            r.summary
        );
        assert!(
            !r.summary.contains("40000"),
            "connected socket: {}",
            r.summary
        );
    }

    #[test]
    fn loopback_only_is_green() {
        let r = run("loopback-only");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Nothing is listening on the network.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn nothing_listening_is_green() {
        assert_eq!(run("none").status, Status::Green);
    }

    #[test]
    fn an_allow_listed_listener_is_green() {
        let r = run_with("ipv4-tcp", allowing(22, "sshd"));
        assert_eq!(r.status, Status::Green);
        assert!(r.summary.contains("allow-list"), "{}", r.summary);
        assert!(r.detail.contains("22/tcp (sshd)"), "{}", r.detail);
    }

    #[test]
    fn the_allow_list_needs_the_right_port_and_process() {
        assert_eq!(
            run_with("ipv4-tcp", allowing(22, "other")).status,
            Status::Amber
        );
        assert_eq!(
            run_with("ipv4-tcp", allowing(2222, "sshd")).status,
            Status::Amber
        );
    }

    #[test]
    fn a_process_that_cannot_be_found_is_unknown() {
        let r = run("unknown-process");
        assert_eq!(r.status, Status::Amber);
        assert!(r.summary.contains("4444/tcp (unknown)"), "{}", r.summary);
    }

    #[test]
    fn process_names_cannot_inject_terminal_codes() {
        let r = run("hostile-comm");
        let text = format!("{}{}", r.summary, r.detail);
        assert!(!r.summary.contains('\n'), "{:?}", r.summary);
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(
            r.summary.contains("6666/tcp (ev?[31mil?x)"),
            "{}",
            r.summary
        );
    }

    #[test]
    fn listeners_are_sorted_by_port() {
        let r = run("several");
        assert!(
            r.summary
                .contains("22/tcp (sshd), 80/tcp (nginx), 631/tcp (cupsd)"),
            "{}",
            r.summary
        );
    }

    #[test]
    fn missing_tcp_table_is_unknown() {
        assert_eq!(run("missing").status, Status::Unknown);
    }

    #[test]
    fn a_system_without_ipv6_tables_still_works() {
        assert_eq!(run("no-ipv6").status, Status::Amber);
    }
}
