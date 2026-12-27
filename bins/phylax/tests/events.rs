//! `phylax-monitor events`, `allow`, `revert`, `keep` and `unblock-all` against a mock daemon and a
//! mock helper on the session bus (#79; T07, T13). See `daemon.rs` about `PHYLAX_REQUIRE_BUS`.

// The `#[interface]` macro generates public items that cannot carry doc comments.
#![allow(missing_docs, clippy::unused_self, clippy::used_underscore_binding)]

use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use phylax_dbus::{
    ACTION_OBJECT_PATH, ACTIOND_BUS_NAME, ContractError, DAEMON_BUS_NAME, DAEMON_OBJECT_PATH,
    EventInfo,
};
use zbus::{connection, interface};

fn event(id: u64, path: &str, summary: &str) -> EventInfo {
    EventInfo {
        id,
        time: 1,
        kind: "persistence".into(),
        severity: "high".into(),
        summary: summary.into(),
        detail: "change: created; outside any package".into(),
        path: path.into(),
        state: "new".into(),
        program: String::new(),
        package: String::new(),
        tier: "alert".into(),
    }
}

struct MockDaemon;

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl MockDaemon {
    fn list_events(&self, _since: u64, _limit: u32) -> Vec<EventInfo> {
        vec![
            event(2, "/etc/profile.d/x.sh", "A script was added for everyone."),
            // What a daemon sends is not trusted to be safe to print.
            event(1, "/home/tester/.bashrc", "Your shell \u{1b}[2Jchanged."),
        ]
    }
}

/// Records each call; event 99 does not exist, and `deny` refuses everything.
#[derive(Default)]
struct Calls {
    seen: Vec<String>,
    deny: bool,
}

struct MockAction(Arc<Mutex<Calls>>);

impl MockAction {
    fn call(&self, what: String, id: u64) -> Result<(), ContractError> {
        let mut calls = self.0.lock().unwrap();
        if calls.deny {
            return Err(ContractError::NotAuthorized("not authorized".into()));
        }
        if id == 99 {
            return Err(ContractError::UnknownEvent("no such event".into()));
        }
        calls.seen.push(what);
        Ok(())
    }
}

#[interface(name = "io.github.stratosp.Phylax1.Action")]
impl MockAction {
    fn allow(&self, id: u64, scope: &str) -> Result<(), ContractError> {
        self.call(format!("allow {id} {scope}"), id)
    }
    fn revert(&self, id: u64) -> Result<(), ContractError> {
        self.call(format!("revert {id}"), id)
    }
    fn keep_blocked(&self, id: u64) -> Result<(), ContractError> {
        self.call(format!("keep {id}"), id)
    }
    fn unblock_all(&self) -> Result<(), ContractError> {
        self.call("unblock-all".to_owned(), 0)
    }
}

async fn phylax(args: &'static [&'static str]) -> (Option<i32>, String, String) {
    let out: Output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
            .arg("--session-bus")
            .args(args)
            .env("HOME", "/home/tester")
            .env("NO_COLOR", "1")
            .output()
            .expect("run phylax")
    })
    .await
    .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

#[test]
fn help_says_how_to_recover_from_a_terminal() {
    let out = Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
        .args(["unblock-all", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for expected in [
        "sudo phylax-monitor unblock-all",
        "systemctl stop phylaxd",
        "rescue",
    ] {
        assert!(help.contains(expected), "{help}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
        .args(["allow", "1", "--once", "--always"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_command_and_what_a_refusal_looks_like() {
    if zbus::Connection::session().await.is_err() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    }

    // Nothing running: said plainly, one line, exit 3.
    for args in [&["events"], &["revert", "1"] as &[&str]] {
        let args: &'static [&str] = args.to_vec().leak();
        let (code, out, err) = phylax(args).await;
        assert_eq!((code, out.as_str()), (Some(3), ""), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
        assert!(err.contains("not running"), "{err}");
    }

    let calls = Arc::new(Mutex::new(Calls::default()));
    let _daemon = connection::Builder::session()
        .name(DAEMON_BUS_NAME)
        .serve_at(DAEMON_OBJECT_PATH, MockDaemon)
        .build()
        .await
        .unwrap();
    let _helper = connection::Builder::session()
        .name(ACTIOND_BUS_NAME)
        .serve_at(ACTION_OBJECT_PATH, MockAction(calls.clone()))
        .build()
        .await
        .unwrap();

    // Your own events; the system's only with --all, and you are told there are some.
    let root = std::fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap()
        == 0;
    let (code, out, err) = phylax(&["events"]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert!(out.starts_with('['), "the summary leads: {out}");
    assert!(out.contains("Your shell") && out.contains("#1"), "{out}");
    if root {
        assert!(out.contains("#2"), "{out}");
    } else {
        assert!(!out.contains("#2"), "{out}");
        assert!(
            err.contains("1 system event") && err.contains("--all"),
            "{err}"
        );
    }
    let (_, out, _) = phylax(&["events", "--all"]).await;
    assert!(out.contains("#1") && out.contains("#2"), "{out}");
    let (_, out, _) = phylax(&["events", "--all", "--json"]).await;
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["events"][0]["id"], 2);
    let (code, out, _) = phylax(&["events", "2"]).await;
    assert_eq!(code, Some(0));
    for expected in [
        "A script was added",
        "/etc/profile.d/x.sh",
        "outside any package",
    ] {
        assert!(out.contains(expected), "{out}");
    }
    let (code, _, err) = phylax(&["events", "99"]).await;
    assert_eq!(code, Some(3));
    assert!(err.contains("no event 99"), "{err}");

    for (args, done) in [
        (&["allow", "1"] as &[&str], "allow 1 once"),
        (&["allow", "1", "--always"], "allow 1 always"),
        (&["revert", "2"], "revert 2"),
        (&["keep", "2"], "keep 2"),
        (&["unblock-all"], "unblock-all"),
    ] {
        let args: &'static [&str] = args.to_vec().leak();
        let (code, out, err) = phylax(args).await;
        assert_eq!(code, Some(0), "{err}");
        assert_ne!(out, "");
        assert_eq!(calls.lock().unwrap().seen.last().unwrap(), done);
    }

    let (code, _, err) = phylax(&["revert", "99"]).await;
    assert_eq!(code, Some(3));
    assert_eq!(err.trim_end(), "phylax-monitor: no such event");

    calls.lock().unwrap().deny = true;
    for args in [&["allow", "1"] as &[&str], &["unblock-all"]] {
        let args: &'static [&str] = args.to_vec().leak();
        let (code, out, err) = phylax(args).await;
        assert_eq!((code, out.as_str()), (Some(3), ""));
        assert_eq!(err.trim_end(), "phylax-monitor: not authorized");
    }
}
