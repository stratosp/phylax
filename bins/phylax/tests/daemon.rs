//! End-to-end tests of the daemon path: the real `phylax` binary talks to an in-process mock
//! daemon on the session bus, and falls back to local checks when no daemon answers.
//!
//! These need a session bus. Run `dbus-run-session -- cargo test -p phylax`. Without one they
//! are skipped, unless `PHYLAX_REQUIRE_BUS` is set (CI sets it), in which case they fail.
//! Everything is one test because only one process may own the daemon's bus name at a time.

// The `#[interface]` macro generates public items that cannot carry doc comments.
#![allow(missing_docs)]

use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use phylax_dbus::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH, PostureItem, StatusInfo};
use zbus::object_server::SignalEmitter;
use zbus::{connection, interface};

struct MockDaemon {
    status: StatusInfo,
    fail: Arc<AtomicBool>,
}

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl MockDaemon {
    fn get_status(&self) -> StatusInfo {
        self.status.clone()
    }

    fn get_posture(&self) -> zbus::fdo::Result<Vec<PostureItem>> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(zbus::fdo::Error::Failed("the mock is broken".into()));
        }
        Ok(vec![
            PostureItem {
                id: "mock-red".into(),
                title: "Mock red".into(),
                status: "red".into(),
                summary: "Something is badly wrong.".into(),
                detail: "mock detail".into(),
                fix: "do the thing".into(),
            },
            PostureItem {
                id: "mock-green".into(),
                title: "Mock green".into(),
                status: "green".into(),
                summary: "All fine.".into(),
                detail: String::new(),
                fix: String::new(),
            },
        ])
    }

    async fn refresh_posture(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        Self::posture_changed(&emitter).await?;
        Ok(())
    }

    #[zbus(signal)]
    async fn posture_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

fn phylax(args: Vec<String>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_phylax"))
        .args(args)
        .env_remove("NO_COLOR")
        .output()
        .expect("run phylax")
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

async fn run(list: &[&str]) -> Output {
    let a = args(list);
    tokio::task::spawn_blocking(move || phylax(a))
        .await
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_answers_are_used_and_a_missing_daemon_falls_back() {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "no session bus; run under `dbus-run-session`"
        );
        eprintln!("skipped: no session bus (run under `dbus-run-session`)");
        return;
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/secure-boot-on");
    let fixture = fixture.to_str().unwrap();

    // 1. No daemon owns the name: fall back to local checks, with a one-line notice on
    //    stderr and clean JSON on stdout.
    let o = run(&["posture", "--session-bus", "--json", "--roots", fixture]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_eq!(v["source"], "local");
    assert_eq!(v["items"][0]["id"], "secure-boot");
    let notice = text(&o.stderr);
    assert_eq!(notice.lines().count(), 1, "one-line notice: {notice:?}");
    assert!(notice.contains("session bus"), "{notice}");

    // 2. A daemon answers: its results are used, and a red item exits 1.
    let fail = Arc::new(AtomicBool::new(false));
    let _server = connection::Builder::session()
        .unwrap()
        .name(DAEMON_BUS_NAME)
        .unwrap()
        .serve_at(
            DAEMON_OBJECT_PATH,
            MockDaemon {
                status: StatusInfo {
                    version: "9.9.9".into(),
                    protection_mode: "blocking".into(),
                    modules: vec![("posture".into(), true), ("behaviour".into(), false)],
                    last_posture_run: 1,
                },
                fail: fail.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .expect("start the mock daemon");

    let o = run(&["posture", "--session-bus", "--roots", fixture]).await;
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.starts_with("[red    ] Mock red: Something is badly wrong.\n"),
        "{out}"
    );
    assert!(out.contains("          fix: do the thing"), "{out}");
    assert!(
        !out.contains("Secure Boot"),
        "the fixture was not used: {out}"
    );
    assert_eq!(text(&o.stderr), "", "no notice when the daemon answers");

    let o = run(&["posture", "--session-bus", "--json"]).await;
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_eq!(v["source"], "session-bus");
    assert_eq!(v["items"][0]["status"], "red");
    assert!(v["items"][1]["fix"].is_null());

    let o = run(&["status", "--session-bus", "--json"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_eq!(v["source"], "session-bus");
    assert_eq!(v["version"], "9.9.9");
    assert_eq!(v["protection_mode"], "blocking");
    assert_eq!(v["modules"]["posture"], true);
    assert_eq!(v["last_posture_run"], 1);

    // 3. --local ignores a running daemon.
    let o = run(&["posture", "--local", "--json", "--roots", fixture]).await;
    let v: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_eq!(v["source"], "local");

    // 4. A daemon that answers with an error is not masked by local results: exit 3.
    fail.store(true, Ordering::SeqCst);
    let o = run(&["posture", "--session-bus", "--roots", fixture]).await;
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(text(&o.stdout), "", "no results printed");
    assert!(
        text(&o.stderr).contains("the mock is broken"),
        "{}",
        text(&o.stderr)
    );
}
