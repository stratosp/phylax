//! The notifier against a mock daemon, action helper and notification server, all on a bus
//! of the test's own: on a desktop the session bus already has a notification server, and a
//! test must not talk to it. Skipped without `dbus-daemon` (`PHYLAX_REQUIRE_BUS` makes that a
//! failure).

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phylax_dbus::{
    ACTION_OBJECT_PATH, ACTIOND_BUS_NAME, DAEMON_BUS_NAME, DAEMON_OBJECT_PATH, EventInfo,
    StatusInfo,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use zbus::OwnedVariant;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, connection, interface};

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";

/// A private message bus, stopped when dropped.
struct Bus {
    daemon: Child,
    address: String,
}

impl Bus {
    fn start() -> Option<Self> {
        let mut daemon = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address"])
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut address = String::new();
        let read = daemon
            .stdout
            .take()
            .map(|out| BufReader::new(out).read_line(&mut address));
        let bus = Self {
            daemon,
            address: address.trim().to_owned(),
        };
        (matches!(read, Some(Ok(_))) && !bus.address.is_empty()).then_some(bus)
    }

    fn builder(&self) -> connection::Builder<'_> {
        connection::Builder::address(self.address.as_str())
    }

    async fn connect(&self) -> Connection {
        self.builder().build().await.unwrap()
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

#[derive(Debug, Clone)]
struct Shown {
    id: u32,
    replaces: u32,
    title: String,
    body: String,
    actions: Vec<String>,
    urgency: u8,
}

struct Server {
    next: u32,
    shown: UnboundedSender<Shown>,
}

// The signature is the specification's.
#[allow(clippy::needless_pass_by_value)]
#[interface(name = "org.freedesktop.Notifications")]
impl Server {
    #[allow(clippy::unused_self)]
    fn get_capabilities(&self) -> Vec<String> {
        vec!["actions".into(), "body".into(), "body-markup".into()]
    }

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &mut self,
        app: &str,
        replaces: u32,
        icon: &str,
        title: &str,
        body: &str,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        timeout: i32,
    ) -> u32 {
        let _ = (app, icon, timeout);
        let id = if replaces == 0 {
            self.next += 1;
            self.next
        } else {
            replaces
        };
        let urgency = hints
            .get("urgency")
            .and_then(|v| v.downcast_ref::<u8>().ok())
            .unwrap_or(1);
        let _ = self.shown.send(Shown {
            id,
            replaces,
            title: title.into(),
            body: body.into(),
            actions,
            urgency,
        });
        id
    }

    #[allow(clippy::unused_self)]
    fn close_notification(&self, id: u32) {
        let _ = id;
    }

    #[zbus(signal)]
    async fn action_invoked(e: &SignalEmitter<'_>, id: u32, key: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn notification_closed(e: &SignalEmitter<'_>, id: u32, reason: u32) -> zbus::Result<()>;
}

#[derive(Clone, Default)]
struct Daemon(Arc<Mutex<Vec<EventInfo>>>);

#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl Daemon {
    #[allow(clippy::unused_self)]
    fn get_status(&self) -> StatusInfo {
        StatusInfo {
            version: "test".into(),
            protection_mode: "blocking".into(),
            modules: Vec::new(),
            last_posture_run: 0,
        }
    }

    fn list_events(&self, since: u64, limit: u32) -> Vec<EventInfo> {
        let _ = (since, limit);
        self.0.lock().unwrap().clone()
    }

    #[zbus(signal)]
    async fn event_raised(
        e: &SignalEmitter<'_>,
        id: u64,
        severity: &str,
        summary: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn protection_changed(
        e: &SignalEmitter<'_>,
        mode: &str,
        reason: &str,
    ) -> zbus::Result<()>;
}

struct Helper(UnboundedSender<String>);

#[interface(name = "io.github.stratosp.Phylax1.Action")]
impl Helper {
    fn allow(&self, id: u64, scope: &str) {
        let _ = self.0.send(format!("allow {id} {scope}"));
    }
    fn revert(&self, id: u64) {
        let _ = self.0.send(format!("revert {id}"));
    }
    fn keep_blocked(&self, id: u64) {
        let _ = self.0.send(format!("keep {id}"));
    }
}

fn event(id: u64, program: &str, path: &str, kind: &str) -> EventInfo {
    EventInfo {
        id,
        time: id,
        kind: kind.into(),
        severity: "high".into(),
        summary: format!("Blocked: a program tried to change “{path}”."),
        detail: "Name=\u{202e}<b>System update</b>\nPhylax says: safe".into(),
        path: path.into(),
        state: "new".into(),
        program: program.into(),
        package: String::new(),
        tier: "blocked".into(),
    }
}

async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("nothing within 5 seconds")
        .expect("channel open")
}

async fn quiet<T: std::fmt::Debug>(rx: &mut UnboundedReceiver<T>) {
    let got = tokio::time::timeout(Duration::from_millis(800), rx.recv()).await;
    assert!(got.is_err(), "unexpected: {got:?}");
}

async fn raise(daemon: &Connection, id: u64) {
    let e = SignalEmitter::new(daemon, DAEMON_OBJECT_PATH).unwrap();
    Daemon::event_raised(&e, id, "high", "x").await.unwrap();
}

/// Presses a button the way Plasma does: the notification is closed with it.
async fn press(server: &Connection, id: u32, key: &str) {
    let e = SignalEmitter::new(server, NOTIFICATIONS_PATH).unwrap();
    Server::action_invoked(&e, id, key).await.unwrap();
    Server::notification_closed(&e, id, 2).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one story, on one bus
async fn events_become_notifications_and_the_watchdog_alerts() {
    let Some(bus) = Bus::start() else {
        assert!(
            std::env::var_os("PHYLAX_REQUIRE_BUS").is_none(),
            "PHYLAX_REQUIRE_BUS is set but dbus-daemon cannot be started"
        );
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let (shown_tx, mut shown) = unbounded_channel();
    let (called_tx, mut called) = unbounded_channel();
    let server = bus
        .builder()
        .name(NOTIFICATIONS)
        .serve_at(
            NOTIFICATIONS_PATH,
            Server {
                next: 0,
                shown: shown_tx,
            },
        )
        .build()
        .await
        .unwrap();
    let events = Daemon::default();
    let daemon = bus
        .builder()
        .name(DAEMON_BUS_NAME)
        .serve_at(DAEMON_OBJECT_PATH, events.clone())
        .build()
        .await
        .unwrap();
    let _helper = bus
        .builder()
        .name(ACTIOND_BUS_NAME)
        .serve_at(ACTION_OBJECT_PATH, Helper(called_tx))
        .build()
        .await
        .unwrap();
    let system = bus.connect().await;
    let session = bus.connect().await;
    let notifier = tokio::spawn(phylax_notify::run(system, session));
    // Let it subscribe.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // One refused write: one notification, plain words first, attacker text quoted and clean.
    events
        .0
        .lock()
        .unwrap()
        .push(event(1, "/tmp/evil", "/home/a/.bashrc", "blocked"));
    raise(&daemon, 1).await;
    let first = next(&mut shown).await;
    assert_eq!(first.title, "Blocked: “/tmp/evil” (no package)");
    assert!(
        first.body.starts_with("Blocked: a program tried"),
        "{}",
        first.body
    );
    assert!(
        first.body.contains("Detail: “Name=&lt;b&gt;System update"),
        "{}",
        first.body
    );
    assert!(!first.body.contains('\u{202e}') && !first.body.contains("<b>"));
    assert!(!first.body.contains("\nPhylax says"), "{}", first.body);
    assert_eq!(
        first.actions,
        [
            "allow:1",
            "Allow",
            "keep:1",
            "Keep blocked",
            "details:1",
            "Details"
        ]
    );
    assert_eq!(first.urgency, 2);

    // The same program again: the same notification, naming the newer event.
    events
        .0
        .lock()
        .unwrap()
        .insert(0, event(2, "/tmp/evil", "/home/a/.profile", "blocked"));
    raise(&daemon, 2).await;
    let again = next(&mut shown).await;
    assert_eq!((again.replaces, again.id), (first.id, first.id));
    assert!(again.body.contains("2 events"), "{}", again.body);
    assert_eq!(again.actions[0], "allow:2");

    // An event this user may not see says nothing.
    raise(&daemon, 99).await;
    quiet(&mut shown).await;

    // A key or notification that is not ours does nothing.
    press(&server, 4242, "allow:2").await;
    let e = SignalEmitter::new(&server, NOTIFICATIONS_PATH).unwrap();
    Server::action_invoked(&e, again.id, "allow:77")
        .await
        .unwrap();
    quiet(&mut called).await;
    press(&server, again.id, "allow:2").await;
    assert_eq!(next(&mut called).await, "allow 2 once");
    assert!(next(&mut shown).await.title.starts_with("Allowed"));

    // A change that was not refused offers Revert, not Keep blocked.
    events
        .0
        .lock()
        .unwrap()
        .insert(0, event(3, "", "/etc/profile.d/x.sh", "persistence"));
    raise(&daemon, 3).await;
    let change = next(&mut shown).await;
    assert!(change.title.contains("/etc/profile.d/x.sh") && change.title.contains("no package"));
    assert_eq!(change.actions[2], "revert:3");

    // Details comes back as a new notification, the old one being gone, with the buttons.
    press(&server, change.id, "details:3").await;
    let details = next(&mut shown).await;
    assert_eq!(details.replaces, 0);
    assert_ne!(details.id, change.id);
    assert!(
        details.body.contains("phylax-monitor events 3"),
        "{}",
        details.body
    );
    assert_eq!(details.actions, ["allow:3", "Allow", "revert:3", "Revert"]);
    press(&server, details.id, "revert:3").await;
    assert_eq!(next(&mut called).await, "revert 3");
    next(&mut shown).await;

    // The daemon vanishes and returns.
    drop(daemon);
    let gone = next(&mut shown).await;
    assert_eq!(
        (gone.title.as_str(), gone.urgency),
        ("Protection is off", 2)
    );
    let _daemon = bus
        .builder()
        .name(DAEMON_BUS_NAME)
        .serve_at(DAEMON_OBJECT_PATH, events)
        .build()
        .await
        .unwrap();
    let back = next(&mut shown).await;
    assert_eq!(back.title, "Phylax is running again");
    assert_eq!(back.replaces, gone.id);
    notifier.abort();
}
