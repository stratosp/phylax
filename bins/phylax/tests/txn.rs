//! `phylax-monitor txn begin|end`, what the alpm hooks run (#63): it must never fail a transaction
//! (T07). The mock daemon answers on the session bus; see `daemon.rs` about `PHYLAX_REQUIRE_BUS`.

// The `#[interface]` macro generates public items that cannot carry doc comments.
#![allow(missing_docs)]

use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use phylax_dbus::{ContractError, DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use zbus::{connection, interface};

#[derive(Default)]
struct Calls {
    begun: AtomicUsize,
    ended: AtomicUsize,
}

struct MockDaemon(Arc<Calls>);

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl MockDaemon {
    fn begin_transaction(&self) {
        self.0.begun.fetch_add(1, Ordering::SeqCst);
    }

    /// Succeeds once, then has no window to close.
    fn end_transaction(&self) -> Result<(), ContractError> {
        if self.0.ended.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(())
        } else {
            Err(ContractError::WindowNotOpen("no window".into()))
        }
    }
}

async fn phylax(args: &'static [&'static str]) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
            .args(args)
            .output()
            .expect("run phylax")
    })
    .await
    .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn it_is_for_hooks_so_general_help_leaves_it_out() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_phylax-monitor"))
            .args(args)
            .output()
            .unwrap();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let (_, help, _) = run(&["--help"]);
    assert!(!help.contains("txn"), "{help}");
    let (code, help, _) = run(&["txn", "--help"]);
    assert_eq!(code, Some(0));
    assert!(help.contains("alpm") && help.contains("begin") && help.contains("end"));
    assert_eq!(run(&["txn", "middle"]).0, Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_is_never_failed() {
    if zbus::Connection::session().await.is_err() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but there is no session bus"
        );
        eprintln!("skipped: no session bus");
        return;
    }

    // No daemon at all.
    for action in [
        &["--session-bus", "txn", "begin"],
        &["--session-bus", "txn", "end"],
    ] {
        let out = phylax(action).await;
        assert_eq!(out.status.code(), Some(0));
        assert!(
            text(&out.stderr).contains("not running"),
            "{}",
            text(&out.stderr)
        );
    }

    let calls = Arc::new(Calls::default());
    let _daemon = connection::Builder::session()
        .name(DAEMON_BUS_NAME)
        .serve_at(DAEMON_OBJECT_PATH, MockDaemon(calls.clone()))
        .build()
        .await
        .unwrap();

    for action in [
        &["--session-bus", "txn", "begin"],
        &["--session-bus", "txn", "end"],
    ] {
        let out = phylax(action).await;
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            (text(&out.stdout), text(&out.stderr)),
            (String::new(), String::new())
        );
    }
    assert_eq!(calls.begun.load(Ordering::SeqCst), 1);
    assert_eq!(calls.ended.load(Ordering::SeqCst), 1);

    // A daemon that says no is reported, and still does not fail pacman.
    let out = phylax(&["--session-bus", "txn", "end"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains("no window"),
        "{}",
        text(&out.stderr)
    );
}
