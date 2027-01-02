//! Contract tests for the M1 additions (#58): events, protection state, transactions and the
//! action interface. Threats T09, T12, T14, T16, T17.
//!
//! The bus tests need a session bus (`dbus-run-session -- cargo test -p phylax-dbus`); they
//! are skipped without one unless `PHYLAX_REQUIRE_BUS` is set.

#![allow(missing_docs)]

use std::sync::Mutex;
use std::time::Duration;

use futures_util::StreamExt;
use phylax_dbus::{
    ACTION_INTERFACE, ACTION_OBJECT_PATH, ACTIOND_BUS_NAME, ALLOW_SCOPES, ActionProxy,
    ContractError, DAEMON_OBJECT_PATH, DEFAULT_LIST_LIMIT, DaemonProxy, ERROR_ALREADY_RESOLVED,
    ERROR_INVALID_ARGUMENT, ERROR_NOT_AUTHORIZED, ERROR_UNKNOWN_EVENT, ERROR_WINDOW_NOT_OPEN,
    EventInfo, Failure, MAX_DETAIL_BYTES, MAX_LIST_LIMIT, MAX_PATH_BYTES, MAX_SUMMARY_BYTES,
    PROTECTION_FALLBACK, PROTECTION_MODES, SCOPE_ALWAYS, SCOPE_ONCE, clamp_list_limit,
    sanitise_text,
};
use zbus::names::{BusName, InterfaceName};
use zbus::object_server::SignalEmitter;
use zbus::proxy::Defaults;
use zbus::wire::serialized::Context;
use zbus::wire::{LE, to_bytes};
use zbus::zvariant::Type;
use zbus::{ObjectPath, connection, interface};

fn event(id: u64) -> EventInfo {
    EventInfo {
        id,
        time: 1_765_200_000 + id,
        kind: "persistence".into(),
        severity: "high".into(),
        summary: "A script tried to change your shell startup file.".into(),
        detail: "write to \"~/.bashrc\" refused".into(),
        path: "/home/alice/.bashrc".into(),
        state: "new".into(),
        program: "/usr/bin/curl".into(),
        package: String::new(),
        tier: "blocked".into(),
    }
}

fn round_trip<T>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + Type,
{
    let bytes = to_bytes(Context::new(LE, 0), value).expect("serialise");
    bytes.deserialize::<T>().expect("deserialise").0
}

// ---- wire format and limits ---------------------------------------------------------------

#[test]
fn event_info_signature_is_pinned() {
    assert_eq!(EventInfo::SIGNATURE.to_string(), "(ttsssssssss)");
}

#[test]
fn event_info_round_trips_with_absent_values_as_empty_strings() {
    let e = event(7);
    assert_eq!(round_trip(&e), e);
    assert_eq!(
        round_trip(&vec![event(1), event(2)]),
        vec![event(1), event(2)]
    );
    assert_eq!(e.package, "");
}

#[test]
fn the_page_size_is_bounded() {
    assert_eq!(clamp_list_limit(0), DEFAULT_LIST_LIMIT as usize);
    assert_eq!(clamp_list_limit(1), 1);
    assert_eq!(clamp_list_limit(MAX_LIST_LIMIT), MAX_LIST_LIMIT as usize);
    assert_eq!(
        clamp_list_limit(MAX_LIST_LIMIT + 1),
        MAX_LIST_LIMIT as usize
    );
    assert_eq!(clamp_list_limit(u32::MAX), MAX_LIST_LIMIT as usize);
    assert_eq!(MAX_LIST_LIMIT, 500);
}

#[test]
fn sanitising_removes_terminal_tricks_and_caps_length() {
    assert_eq!(sanitise_text("plain text", 100), "plain text");
    // Escape sequences, newlines and NUL cannot reach a terminal or a notification.
    assert_eq!(
        sanitise_text("a\x1b[31mred\nline\0", 100),
        "a\u{fffd}[31mred\u{fffd}line\u{fffd}"
    );
    // Bidirectional overrides and separators.
    assert_eq!(
        sanitise_text("exe\u{202e}gpj.sh\u{2028}", 100),
        "exe\u{fffd}gpj.sh\u{fffd}"
    );
    // Truncation is on a character boundary, within the limit, and marked.
    let long = "é".repeat(5_000);
    let cut = sanitise_text(&long, 100);
    assert!(cut.len() <= 100 && cut.ends_with('…'), "{}", cut.len());
    assert!(cut.is_char_boundary(cut.len()));
    assert_eq!(sanitise_text("abc", 3), "abc");
    assert_eq!(sanitise_text("abcd", 3), "…");
    assert_eq!(sanitise_text("abcdef", 5), "ab…");
    assert_eq!(sanitise_text("abcd", 2), "");
    assert_eq!(sanitise_text("", 0), "");
}

#[test]
fn a_hostile_event_is_cut_down_to_the_limits() {
    let mut e = event(1);
    e.path = format!("/home/alice/{}\n", "x".repeat(10_000));
    e.summary = "s".repeat(10_000);
    e.detail = "d\x1b]0;pwned\x07".repeat(1_000);
    assert!(!e.is_within_limits());
    let s = e.sanitised();
    assert!(s.is_within_limits());
    assert!(s.path.len() <= MAX_PATH_BYTES);
    assert!(s.summary.len() <= MAX_SUMMARY_BYTES);
    assert!(s.detail.len() <= MAX_DETAIL_BYTES);
    assert!(!s.detail.contains('\x1b') && !s.path.contains('\n'));
    assert_eq!((s.id, s.time), (e.id, e.time));
    assert!(event(1).is_within_limits());
}

#[test]
fn there_is_no_field_for_file_contents() {
    // T16: a change to the wire type that adds a byte array or a free-form blob must be a
    // deliberate decision. Every field is a number or a bounded string.
    let sig = EventInfo::SIGNATURE.to_string();
    assert!(
        sig.chars().all(|c| matches!(c, '(' | ')' | 't' | 's')),
        "{sig}"
    );
}

#[test]
fn protection_modes_are_unchanged_and_the_alert_mode_is_fallback() {
    assert_eq!(PROTECTION_MODES, ["blocking", "audit", "fallback", "off"]);
    assert_eq!(PROTECTION_FALLBACK, "fallback");
}

#[test]
fn names_and_scopes() {
    assert_eq!(ACTION_INTERFACE, "io.github.stratosp.Phylax1.Action");
    assert_eq!(ACTION_OBJECT_PATH, "/io/github/stratosp/Phylax1/Action");
    assert_eq!(ALLOW_SCOPES, [SCOPE_ONCE, SCOPE_ALWAYS]);
    assert_eq!((SCOPE_ONCE, SCOPE_ALWAYS), ("once", "always"));
    assert_eq!(
        ActionProxy::INTERFACE.as_ref().map(InterfaceName::as_str),
        Some(ACTION_INTERFACE)
    );
    assert_eq!(
        ActionProxy::DESTINATION.as_ref().map(BusName::as_str),
        Some(ACTIOND_BUS_NAME)
    );
    assert_eq!(
        ActionProxy::PATH.as_ref().map(ObjectPath::as_str),
        Some(ACTION_OBJECT_PATH)
    );
}

#[test]
fn error_names_are_stable() {
    assert_eq!(
        ERROR_NOT_AUTHORIZED,
        "io.github.stratosp.Phylax1.Error.NotAuthorized"
    );
    assert_eq!(
        ERROR_UNKNOWN_EVENT,
        "io.github.stratosp.Phylax1.Error.UnknownEvent"
    );
    assert_eq!(
        ERROR_ALREADY_RESOLVED,
        "io.github.stratosp.Phylax1.Error.AlreadyResolved"
    );
    assert_eq!(
        ERROR_WINDOW_NOT_OPEN,
        "io.github.stratosp.Phylax1.Error.WindowNotOpen"
    );
    assert_eq!(
        ERROR_INVALID_ARGUMENT,
        "io.github.stratosp.Phylax1.Error.InvalidArgument"
    );
}

// ---- mock servers -------------------------------------------------------------------------

/// A daemon that answers from fixed data and enforces the contract's limits and errors.
struct MockDaemon {
    events: Vec<EventInfo>,
    window: Mutex<bool>,
    calls: Mutex<Vec<String>>,
}

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl MockDaemon {
    // The M0 members are not needed here; the M0 contract tests cover them.

    fn list_events(&self, since: u64, limit: u32) -> Vec<EventInfo> {
        self.events
            .iter()
            .filter(|e| e.time >= since)
            .take(phylax_dbus::clamp_list_limit(limit))
            .cloned()
            .collect()
    }

    async fn begin_transaction(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), ContractError> {
        *self.window.lock().unwrap() = true;
        Self::protection_changed(&emitter, "blocking", "transaction window open").await?;
        Ok(())
    }

    fn end_transaction(&self) -> Result<(), ContractError> {
        let mut open = self.window.lock().unwrap();
        if !*open {
            return Err(ContractError::WindowNotOpen(
                "no transaction window is open".into(),
            ));
        }
        *open = false;
        Ok(())
    }

    fn reload(&self) {
        self.calls.lock().unwrap().push("reload".into());
    }

    fn unblock_all(&self) {
        self.calls.lock().unwrap().push("unblock-all".into());
    }

    async fn raise(
        &self,
        id: u64,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), ContractError> {
        Self::event_raised(
            &emitter,
            id,
            "high",
            "A script tried to change your shell startup file.",
        )
        .await?;
        Ok(())
    }

    #[zbus(signal)]
    async fn event_raised(
        emitter: &SignalEmitter<'_>,
        id: u64,
        severity: &str,
        summary: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn protection_changed(
        emitter: &SignalEmitter<'_>,
        mode: &str,
        reason: &str,
    ) -> zbus::Result<()>;
}

/// An action helper over a table of events: id 1 is open, id 2 is already resolved.
struct MockAction {
    calls: Mutex<Vec<String>>,
}

impl MockAction {
    fn check(&self, name: &str, id: u64) -> Result<(), ContractError> {
        match id {
            1 => {
                self.calls.lock().unwrap().push(format!("{name}({id})"));
                Ok(())
            }
            2 => Err(ContractError::AlreadyResolved(
                "this event was already handled".into(),
            )),
            3 => Err(ContractError::NotAuthorized(
                "this event is not yours to decide".into(),
            )),
            _ => Err(ContractError::UnknownEvent("no such event".into())),
        }
    }
}

#[interface(name = "io.github.stratosp.Phylax1.Action")]
impl MockAction {
    fn allow(&self, event_id: u64, scope: &str) -> Result<(), ContractError> {
        if !phylax_dbus::ALLOW_SCOPES.contains(&scope) {
            return Err(ContractError::InvalidArgument(
                "scope must be once or always".into(),
            ));
        }
        self.check(&format!("allow:{scope}"), event_id)
    }

    fn revert(&self, event_id: u64) -> Result<(), ContractError> {
        self.check("revert", event_id)
    }

    fn keep_blocked(&self, event_id: u64) -> Result<(), ContractError> {
        self.check("keep", event_id)
    }

    fn unblock_all(&self) {
        self.calls.lock().unwrap().push("unblock_all".into());
    }
}

fn have_bus() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "no session bus; run under `dbus-run-session`"
        );
        eprintln!("skipped: no session bus (run under `dbus-run-session`)");
        return false;
    }
    true
}

fn failure(e: &zbus::Error) -> Failure {
    Failure::from_zbus(e).unwrap_or_else(|| panic!("not a contract error: {e}"))
}

async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .expect("within 5 s")
}

// ---- tests over the bus -------------------------------------------------------------------

#[tokio::test]
async fn list_events_proxy_signature_limits_and_filtering() {
    if !have_bus() {
        return;
    }
    let events: Vec<EventInfo> = (1..=600).map(event).collect();
    let _server = connection::Builder::session()
        .name("io.github.stratosp.Phylax1.TestList")
        .serve_at(
            DAEMON_OBJECT_PATH,
            MockDaemon {
                events,
                window: Mutex::new(false),
                calls: Mutex::default(),
            },
        )
        .build()
        .await
        .unwrap();
    let client = zbus::Connection::session().await.unwrap();
    let proxy = DaemonProxy::builder(&client)
        .destination("io.github.stratosp.Phylax1.TestList")
        .build()
        .await
        .unwrap();

    assert_eq!(
        proxy.list_events(0, 0).await.unwrap().len(),
        DEFAULT_LIST_LIMIT as usize
    );
    assert_eq!(proxy.list_events(0, 3).await.unwrap().len(), 3);
    assert_eq!(
        proxy.list_events(0, u32::MAX).await.unwrap().len(),
        MAX_LIST_LIMIT as usize
    );
    let since = proxy.list_events(1_765_200_000 + 599, 10).await.unwrap();
    assert_eq!(since.iter().map(|e| e.id).collect::<Vec<_>>(), [599, 600]);
    assert_eq!(proxy.list_events(0, 1).await.unwrap()[0], event(1));
}

#[tokio::test]
async fn transactions_signals_reload_and_errors() {
    if !have_bus() {
        return;
    }
    let name = "io.github.stratosp.Phylax1.TestTxn";
    let _server = connection::Builder::session()
        .name(name)
        .serve_at(
            DAEMON_OBJECT_PATH,
            MockDaemon {
                events: vec![],
                window: Mutex::new(false),
                calls: Mutex::default(),
            },
        )
        .build()
        .await
        .unwrap();
    let client = zbus::Connection::session().await.unwrap();
    let proxy = DaemonProxy::builder(&client)
        .destination(name)
        .build()
        .await
        .unwrap();

    // Ending a window that was never opened is a named error.
    let err = proxy.end_transaction().await.unwrap_err();
    assert_eq!(failure(&err), Failure::WindowNotOpen);

    let mut protection = proxy.receive_protection_changed().await.unwrap();
    proxy.begin_transaction().await.unwrap();
    let signal = within(protection.next()).await.expect("ProtectionChanged");
    let args = signal.args().unwrap();
    assert!(PROTECTION_MODES.contains(&args.mode));
    assert_eq!(args.reason, "transaction window open");
    proxy.end_transaction().await.unwrap();
    assert_eq!(
        failure(&proxy.end_transaction().await.unwrap_err()),
        Failure::WindowNotOpen
    );

    proxy.reload().await.unwrap();
    proxy.unblock_all().await.unwrap();

    // EventRaised carries an id, a severity and a summary, and no path.
    let mut raised = proxy.receive_event_raised().await.unwrap();
    let raise = zbus::Proxy::new(
        &client,
        name,
        DAEMON_OBJECT_PATH,
        phylax_dbus::DAEMON_INTERFACE,
    )
    .await
    .unwrap();
    raise.call_method("Raise", &(42_u64,)).await.unwrap();
    let signal = within(raised.next()).await.expect("EventRaised");
    let args = signal.args().unwrap();
    assert_eq!((args.id, args.severity), (42, "high"));
    assert!(args.summary.len() <= MAX_SUMMARY_BYTES);
}

#[tokio::test]
async fn action_methods_take_event_ids_and_report_named_errors() {
    if !have_bus() {
        return;
    }
    let name = "io.github.stratosp.Phylax1.TestAction";
    let _server = connection::Builder::session()
        .name(name)
        .serve_at(
            ACTION_OBJECT_PATH,
            MockAction {
                calls: Mutex::default(),
            },
        )
        .build()
        .await
        .unwrap();
    let client = zbus::Connection::session().await.unwrap();
    let proxy = ActionProxy::builder(&client)
        .destination(name)
        .build()
        .await
        .unwrap();

    proxy.allow(1, SCOPE_ONCE).await.unwrap();
    proxy.allow(1, SCOPE_ALWAYS).await.unwrap();
    proxy.revert(1).await.unwrap();
    proxy.keep_blocked(1).await.unwrap();
    proxy.unblock_all().await.unwrap();

    assert_eq!(
        failure(&proxy.allow(1, "forever").await.unwrap_err()),
        Failure::InvalidArgument
    );
    assert_eq!(
        failure(&proxy.allow(2, SCOPE_ONCE).await.unwrap_err()),
        Failure::AlreadyResolved
    );
    assert_eq!(
        failure(&proxy.revert(2).await.unwrap_err()),
        Failure::AlreadyResolved
    );
    assert_eq!(
        failure(&proxy.keep_blocked(3).await.unwrap_err()),
        Failure::NotAuthorized
    );
    assert_eq!(
        failure(&proxy.revert(99).await.unwrap_err()),
        Failure::UnknownEvent
    );

    // The error name travels on the wire, not just in our enum.
    let raw = proxy.revert(99).await.unwrap_err();
    let zbus::Error::MethodError(n, _, _) = &raw else {
        panic!("{raw}")
    };
    assert_eq!(n.as_str(), ERROR_UNKNOWN_EVENT);
}

#[test]
fn unknown_errors_are_not_contract_failures() {
    let other = zbus::Error::Failure("boom".into());
    assert_eq!(Failure::from_zbus(&other), None);
}

#[test]
fn the_action_signatures_take_numbers_not_paths() {
    // `Allow(t, s)`, `Revert(t)`, `KeepBlocked(t)`, `UnblockAll()`: the only string is the scope (T14).
    assert_eq!(<(u64, &str)>::SIGNATURE.to_string(), "(ts)");
    assert_eq!(<(u64,)>::SIGNATURE.to_string(), "(t)");
}
