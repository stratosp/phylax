//! Tests for the `Phylax1` daemon D-Bus contract: wire format, round trips, name constants
//! and a live call through the proxy against an in-process server on the session bus.
//!
//! The bus test needs a session bus. Run `dbus-run-session -- cargo test -p phylax-dbus`.
//! Without one it is skipped, unless `PHYLAX_REQUIRE_BUS` is set (CI sets it), in which case
//! it fails.

// The `#[interface]` macro generates public items that cannot carry doc comments.
#![allow(missing_docs)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use phylax_core::Status;
use phylax_dbus::{
    DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH, DaemonProxy, PROTECTION_MODES,
    PostureItem, STATUS_VALUES, StatusInfo,
};
use zbus::names::{BusName, InterfaceName};
use zbus::object_server::SignalEmitter;
use zbus::proxy::Defaults;
use zbus::zvariant::serialized::Context;
use zbus::zvariant::{ObjectPath, Type, to_bytes};
use zbus::{connection, interface};

fn status_info() -> StatusInfo {
    StatusInfo {
        version: "0.0.1".into(),
        protection_mode: "blocking".into(),
        modules: vec![("posture".into(), true), ("behaviour".into(), false)],
        last_posture_run: 1_765_200_000,
    }
}

fn posture_items() -> Vec<PostureItem> {
    vec![
        PostureItem {
            id: "secure-boot".into(),
            title: "Secure Boot".into(),
            status: "amber".into(),
            summary: "Secure Boot is off.".into(),
            detail: "Secure Boot is disabled".into(),
            fix: "Enable it in firmware settings".into(),
        },
        PostureItem {
            id: "snapshots".into(),
            title: "Snapshots".into(),
            status: "green".into(),
            summary: "Recent snapshot found.".into(),
            detail: "Snapper: last snapshot 2 days ago".into(),
            fix: String::new(),
        },
    ]
}

/// Serialises `value` as D-Bus wire data and reads it back.
fn round_trip<T>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + Type,
{
    let ctx = Context::new_dbus(zbus::zvariant::LE, 0);
    let bytes = to_bytes(ctx, value).expect("serialise");
    let (back, _len): (T, usize) = bytes.deserialize().expect("deserialise");
    back
}

#[test]
fn status_info_round_trips() {
    let v = status_info();
    assert_eq!(round_trip(&v), v);
}

#[test]
fn posture_items_round_trip_including_an_empty_fix() {
    let v = posture_items();
    assert_eq!(round_trip(&v), v);
    assert_eq!(round_trip(&Vec::<PostureItem>::new()), Vec::new());
}

/// The signatures are the wire contract: changing one is a breaking change to `Phylax1`.
#[test]
fn wire_signatures_are_stable() {
    assert_eq!(StatusInfo::SIGNATURE.to_string(), "(ssa(sb)t)");
    assert_eq!(PostureItem::SIGNATURE.to_string(), "(ssssss)");
}

#[test]
fn names_match_the_proxy_defaults() {
    assert_eq!(
        DaemonProxy::INTERFACE.as_ref().map(InterfaceName::as_str),
        Some(DAEMON_INTERFACE)
    );
    assert_eq!(
        DaemonProxy::DESTINATION.as_ref().map(BusName::as_str),
        Some(DAEMON_BUS_NAME)
    );
    assert_eq!(
        DaemonProxy::PATH.as_ref().map(ObjectPath::as_str),
        Some(DAEMON_OBJECT_PATH)
    );
}

#[test]
fn status_values_are_exactly_the_core_status_strings() {
    // An exhaustive match: adding a `Status` variant breaks this test until the contract
    // and `STATUS_VALUES` are updated.
    let all = [
        Status::Green,
        Status::Amber,
        Status::Red,
        Status::Info,
        Status::Unknown,
    ];
    for s in all {
        match s {
            Status::Green | Status::Amber | Status::Red | Status::Info | Status::Unknown => {}
        }
        assert!(
            STATUS_VALUES.contains(&s.to_string().as_str()),
            "{s} missing from STATUS_VALUES"
        );
    }
    assert_eq!(STATUS_VALUES.len(), all.len());
}

#[test]
fn protection_modes_are_the_documented_three() {
    assert_eq!(PROTECTION_MODES, ["blocking", "fallback", "off"]);
}

/// A minimal in-process daemon: fixed answers, and `RefreshPosture` emits the signal.
struct MockDaemon {
    status: StatusInfo,
    posture: Vec<PostureItem>,
    refreshes: Arc<AtomicU32>,
}

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl MockDaemon {
    fn get_status(&self) -> StatusInfo {
        self.status.clone()
    }

    fn get_posture(&self) -> Vec<PostureItem> {
        self.posture.clone()
    }

    async fn refresh_posture(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Self::posture_changed(&emitter).await?;
        Ok(())
    }

    #[zbus(signal)]
    async fn posture_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

#[tokio::test]
async fn proxy_calls_every_method_and_receives_the_signal() {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "no session bus; run under `dbus-run-session`"
        );
        eprintln!("skipped: no session bus (run under `dbus-run-session`)");
        return;
    }

    let refreshes = Arc::new(AtomicU32::new(0));
    let _server = connection::Builder::session()
        .unwrap()
        .name(DAEMON_BUS_NAME)
        .unwrap()
        .serve_at(
            DAEMON_OBJECT_PATH,
            MockDaemon {
                status: status_info(),
                posture: posture_items(),
                refreshes: refreshes.clone(),
            },
        )
        .unwrap()
        .build()
        .await
        .expect("start the in-process server");

    let client = zbus::Connection::session().await.unwrap();
    let proxy = DaemonProxy::new(&client).await.unwrap();

    assert_eq!(proxy.get_status().await.unwrap(), status_info());
    assert_eq!(proxy.get_posture().await.unwrap(), posture_items());

    let mut changed = proxy.receive_posture_changed().await.unwrap();
    proxy.refresh_posture().await.unwrap();
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(5), changed.next())
        .await
        .expect("PostureChanged within 5 s")
        .expect("signal stream open");
}
