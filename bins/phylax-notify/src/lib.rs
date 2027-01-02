//! Phylax's session notifier (M1, #77).
//!
//! It turns the daemon's `EventRaised` and `ProtectionChanged` signals into desktop
//! notifications and warns when the daemon leaves the bus (T08). It holds no privilege: a
//! button only asks `phylax-actiond`, which has polkit ask for any password (T21). One
//! program repeating, or very many at once, is coalesced (T19).
//!
//! Nothing here polls: every step follows a signal, apart from a short delay that gathers a
//! burst of events into one `ListEvents` call.

mod text;

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use futures_util::StreamExt;
use phylax_dbus::{ActionProxy, DAEMON_BUS_NAME, DaemonProxy, EventInfo, SCOPE_ONCE};
use tokio::sync::mpsc;
use tokio::time::Instant;
use zbus::Connection;
use zbus::Variant;
use zbus::fdo::DBusProxy;

/// How long a burst of signals is gathered before the events are read.
const GATHER: Duration = Duration::from_millis(250);
/// How long to wait before reading again after the daemon refused (its rate limit).
const RETRY: Duration = Duration::from_secs(2);
/// New notifications allowed per [`WINDOW`]; beyond that they share one (T19).
const BURST: usize = 5;
/// See [`BURST`].
const WINDOW: Duration = Duration::from_secs(60);
/// How long a dismissed program stays quiet, unless something more severe happens.
const DISMISSED: Duration = Duration::from_secs(600);
/// The most programs and unread event ids remembered.
const REMEMBERED: usize = 256;

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn close_notification(&self, id: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

/// The notifications of one program (or of one file, if the program is not known).
struct Group {
    /// The server's id; `0` once the server has gone.
    notification: u32,
    event: EventInfo,
    ids: BTreeSet<u64>,
    dismissed: Option<Instant>,
    /// The server has closed it, so it cannot be replaced, only shown anew.
    closed: bool,
}

/// A message about the daemon itself, kept so it can be shown again.
#[derive(Clone)]
struct Alert {
    title: String,
    body: String,
    critical: bool,
}

struct Notifier {
    server: NotificationsProxy<'static>,
    daemon: DaemonProxy<'static>,
    groups: HashMap<String, Group>,
    /// When recent new notifications were made.
    recent: Vec<Instant>,
    overflow: (u32, usize),
    /// Events signalled and not yet read.
    unread: BTreeSet<u64>,
    read_at: Option<Instant>,
    mode: Option<String>,
    alert: Option<Alert>,
    alert_id: u32,
    /// Whether the last alert could not be shown.
    alert_unshown: bool,
}

fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

impl Notifier {
    /// Shows or replaces a notification. Returns its id, or `None` if that failed.
    async fn show(
        &self,
        replaces: u32,
        title: &str,
        body: &str,
        actions: &[String],
        critical: bool,
    ) -> Option<u32> {
        // A server that renders markup must not render a file's name as markup (T20).
        let markup = self
            .server
            .get_capabilities()
            .await
            .is_ok_and(|c| c.iter().any(|c| c == "body-markup"));
        let body = if markup {
            body.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        } else {
            body.to_owned()
        };
        let actions: Vec<&str> = actions.iter().map(String::as_str).collect();
        let hints = HashMap::from([("urgency", Variant::U8(if critical { 2 } else { 1 }))]);
        // 0: stays until answered. -1: the server's own choice.
        let timeout = if critical { 0 } else { -1 };
        self.server
            .notify(
                "Phylax",
                replaces,
                "security-high",
                title,
                &body,
                &actions,
                hints,
                timeout,
            )
            .await
            .inspect_err(|e| tracing::warn!("cannot show a notification: {e}"))
            .ok()
    }

    async fn raise_alert(&mut self, alert: Alert) {
        let shown = self
            .show(
                self.alert_id,
                &alert.title,
                &alert.body,
                &[],
                alert.critical,
            )
            .await;
        self.alert_unshown = shown.is_none();
        self.alert_id = shown.unwrap_or(0);
        self.alert = Some(alert);
    }

    async fn daemon_gone(&mut self) {
        self.mode = None;
        // Nothing to read until it is back.
        self.read_at = None;
        self.raise_alert(Alert {
            title: "Protection is off".to_owned(),
            body: "The Phylax service has stopped, so startup locations are not watched or \
                   protected.\nTo start it: sudo systemctl start phylaxd"
                .to_owned(),
            critical: true,
        })
        .await;
    }

    async fn daemon_back(&mut self) {
        let status = self.daemon.get_status().await;
        let (meaning, mode) = match status {
            Ok(s) => (
                text::mode_meaning(&s.protection_mode),
                Some(s.protection_mode),
            ),
            Err(_) => ("Its protection mode could not be read.", None),
        };
        self.mode = mode;
        if !self.unread.is_empty() {
            self.read_at = Some(Instant::now() + GATHER);
        }
        self.raise_alert(Alert {
            title: "Phylax is running again".to_owned(),
            body: meaning.to_owned(),
            critical: false,
        })
        .await;
    }

    async fn protection(&mut self, mode: &str, reason: &str) {
        if self.mode.as_deref() == Some(mode) {
            return;
        }
        self.mode = Some(mode.to_owned());
        let mut body = text::mode_meaning(mode).to_owned();
        if !reason.is_empty() {
            body.push_str("\nReason: ");
            body.push_str(&phylax_dbus::sanitise_text(reason, 300));
        }
        self.raise_alert(Alert {
            title: text::mode_title(mode).to_owned(),
            body,
            critical: mode != phylax_dbus::PROTECTION_BLOCKING,
        })
        .await;
    }

    fn signalled(&mut self, id: u64) {
        self.unread.insert(id);
        while self.unread.len() > REMEMBERED {
            self.unread.pop_first();
        }
        self.read_at.get_or_insert_with(|| Instant::now() + GATHER);
    }

    /// Reads the signalled events. Those the daemon does not show us are another user's.
    async fn read(&mut self) {
        self.read_at = None;
        let events = match self.daemon.list_events(0, 0).await {
            Ok(events) => events,
            Err(e) => {
                tracing::warn!("cannot read the events: {e}");
                // Only the rate limit passes by itself; anything else waits for a signal.
                if limited(&e) {
                    self.read_at = Some(Instant::now() + RETRY);
                }
                return;
            }
        };
        let wanted = std::mem::take(&mut self.unread);
        // Oldest first, so a notification ends up naming the newest.
        for event in events.into_iter().rev() {
            if wanted.contains(&event.id) && event.state == "new" {
                self.event(event).await;
            }
        }
    }

    async fn event(&mut self, event: EventInfo) {
        let key = if event.program.is_empty() {
            event.path.clone()
        } else {
            event.program.clone()
        };
        let now = Instant::now();
        let old = self.groups.remove(&key);
        if old.is_none() {
            self.recent.retain(|t| now.duration_since(*t) < WINDOW);
            if self.recent.is_empty() {
                self.overflow = (0, 0);
            }
            if self.recent.len() >= BURST {
                self.overflowed().await;
                return;
            }
            self.recent.push(now);
        }
        let mut group = old.unwrap_or_else(|| Group {
            notification: 0,
            event: event.clone(),
            ids: BTreeSet::new(),
            dismissed: None,
            closed: false,
        });
        let quiet = group.dismissed.is_some_and(|t| now - t < DISMISSED)
            && rank(&event.severity) <= rank(&group.event.severity);
        group.ids.insert(event.id);
        while group.ids.len() > REMEMBERED {
            group.ids.pop_first();
        }
        group.event = event;
        if !quiet {
            group.dismissed = None;
            if let Some(id) = self.show_event(&group).await {
                group.notification = id;
                group.closed = false;
            } else {
                // Tried again when a notification server appears.
                self.unread.extend(group.ids.iter().copied());
                return;
            }
        }
        if self.groups.len() >= REMEMBERED {
            self.groups.clear();
        }
        self.groups.insert(key, group);
    }

    async fn show_event(&self, group: &Group) -> Option<u32> {
        let event = &group.event;
        self.show(
            if group.closed { 0 } else { group.notification },
            &text::title(event),
            &text::body(event, group.ids.len()),
            &text::actions(event, true),
            rank(&event.severity) >= rank("high") || text::refused(event),
        )
        .await
    }

    async fn overflowed(&mut self) {
        self.overflow.1 += 1;
        let body = format!(
            "{} more events were not shown one by one.\nSee them: phylax-monitor events",
            self.overflow.1
        );
        if let Some(id) = self
            .show(self.overflow.0, "Many startup changes", &body, &[], true)
            .await
        {
            self.overflow.0 = id;
        }
    }

    /// The event whose notification `id` carries the button `key`.
    fn pressed(&self, id: u32, key: &str) -> Option<EventInfo> {
        self.groups
            .values()
            .find(|g| {
                id != 0
                    && g.notification == id
                    && text::actions(&g.event, true).iter().any(|a| a == key)
            })
            .map(|g| g.event.clone())
    }

    /// Answers a button with a new notification in place of the one it was on. Many servers
    /// close a notification when its button is pressed, and some then ignore a replacement,
    /// so the old one is closed (if it is not already) rather than replaced.
    async fn answer(&mut self, id: u32, title: &str, body: &str, actions: &[String]) {
        // It may well be gone already.
        let _ = self.server.close_notification(id).await;
        let Some(shown) = self.show(0, title, body, actions, false).await else {
            return;
        };
        if let Some(group) = self.groups.values_mut().find(|g| g.notification == id) {
            group.notification = shown;
            group.dismissed = None;
            group.closed = false;
        }
    }

    fn closed(&mut self, id: u32, reason: u32) {
        // The id is kept, because the press that closed it may be handled after this.
        if let Some(group) = self.groups.values_mut().find(|g| g.notification == id) {
            group.closed = true;
            // 2: the user dismissed it.
            if reason == 2 {
                group.dismissed = Some(Instant::now());
            }
        }
        if id == self.alert_id {
            self.alert_id = 0;
        }
    }

    /// A notification server has (re)appeared: its predecessor's ids mean nothing to it.
    async fn server_appeared(&mut self) {
        for group in self.groups.values_mut() {
            group.notification = 0;
        }
        self.overflow.0 = 0;
        self.alert_id = 0;
        if self.alert_unshown
            && let Some(alert) = self.alert.clone()
        {
            self.raise_alert(alert).await;
        }
        if !self.unread.is_empty() {
            self.read_at = Some(Instant::now() + GATHER);
        }
    }
}

/// The outcome of a button, from the task that waited for the helper.
struct Done {
    notification: u32,
    event: EventInfo,
    verb: &'static str,
    result: zbus::Result<()>,
}

/// Asks the helper, which may sit on a password prompt for a long time.
fn act(
    system: &Connection,
    done: mpsc::Sender<Done>,
    notification: u32,
    event: EventInfo,
    verb: &'static str,
) {
    let system = system.clone();
    tokio::spawn(async move {
        let result = async {
            let helper = ActionProxy::new(&system).await?;
            match verb {
                "allow" => helper.allow(event.id, SCOPE_ONCE).await,
                "revert" => helper.revert(event.id).await,
                _ => helper.keep_blocked(event.id).await,
            }
        }
        .await;
        let _ = done
            .send(Done {
                notification,
                event,
                verb,
                result,
            })
            .await;
    });
}

impl Notifier {
    async fn done(&mut self, done: Done) {
        let id = done.event.id;
        match done.result {
            Ok(()) => {
                let (title, body) = match done.verb {
                    "allow" if text::refused(&done.event) => (
                        "Allowed once",
                        "Nothing was written yet. Run the program again to make the change.",
                    ),
                    "allow" => ("Allowed", "The change is kept."),
                    "revert" => ("Reverted", "The earlier version is back."),
                    _ => (
                        "Kept blocked",
                        "You will not be asked about this event again.",
                    ),
                };
                let body = format!(
                    "{body}\nFile: “{}”",
                    phylax_dbus::sanitise_text(&done.event.path, 200)
                );
                self.answer(done.notification, title, &body, &[]).await;
                self.groups.retain(|_, g| g.event.id != id);
            }
            Err(e) => {
                tracing::warn!("the helper refused to {} event {id}: {e}", done.verb);
                self.answer(
                    done.notification,
                    "Nothing was changed",
                    &text::failure(&e, id),
                    &text::actions(&done.event, true),
                )
                .await;
            }
        }
    }
}

/// Runs until a bus connection is lost. `system` is where the daemon and the helper are;
/// `session` is where the notification server is.
///
/// # Errors
///
/// When a bus connection fails or is lost.
pub async fn run(system: Connection, session: Connection) -> zbus::Result<()> {
    let daemon = DaemonProxy::new(&system).await?;
    let server = NotificationsProxy::new(&session).await?;

    // Subscribe before asking, so nothing falls between.
    let system_names = DBusProxy::new(&system).await?;
    let mut daemon_owner = system_names
        .receive_name_owner_changed_with_args(&[(0, DAEMON_BUS_NAME)])
        .await?;
    let session_names = DBusProxy::new(&session).await?;
    let mut server_owner = session_names
        .receive_name_owner_changed_with_args(&[(0, NOTIFICATIONS)])
        .await?;
    let mut raised = daemon.receive_event_raised().await?;
    let mut changed = daemon.receive_protection_changed().await?;
    let mut invoked = server.receive_action_invoked().await?;
    let mut closed = server.receive_notification_closed().await?;
    let (done_tx, mut done) = mpsc::channel(8);

    let mut notifier = Notifier {
        server,
        daemon,
        groups: HashMap::new(),
        recent: Vec::new(),
        overflow: (0, 0),
        unread: BTreeSet::new(),
        read_at: None,
        mode: None,
        alert: None,
        alert_id: 0,
        alert_unshown: false,
    };
    if system_names
        .name_has_owner(DAEMON_BUS_NAME.try_into()?)
        .await?
    {
        match notifier.daemon.get_status().await {
            Ok(status) => notifier.mode = Some(status.protection_mode),
            Err(e) => tracing::warn!("cannot read the protection mode: {e}"),
        }
    } else {
        notifier.daemon_gone().await;
    }

    loop {
        let read_at = notifier.read_at;
        tokio::select! {
            signal = daemon_owner.next() => {
                if signal.ok_or_else(lost)?.args()?.new_owner.is_some() {
                    notifier.daemon_back().await;
                } else {
                    notifier.daemon_gone().await;
                }
            }
            signal = server_owner.next() => {
                if signal.ok_or_else(lost)?.args()?.new_owner.is_some() {
                    notifier.server_appeared().await;
                }
            }
            Some(signal) = raised.next() => notifier.signalled(signal.args()?.id),
            Some(signal) = changed.next() => {
                let args = signal.args()?;
                notifier.protection(args.mode, args.reason).await;
            }
            () = tokio::time::sleep_until(read_at.unwrap_or_else(Instant::now)),
                if read_at.is_some() => notifier.read().await,
            Some(signal) = invoked.next() => {
                let args = signal.args()?;
                let Some(event) = notifier.pressed(args.id, args.action_key) else {
                    continue;
                };
                let verb = match args.action_key.split(':').next() {
                    Some("allow") => "allow",
                    Some("revert") => "revert",
                    Some("keep") => "keep",
                    _ => {
                        notifier
                            .answer(
                                args.id,
                                &text::title(&event),
                                &text::details(&event),
                                &text::actions(&event, false),
                            )
                            .await;
                        continue;
                    }
                };
                act(&system, done_tx.clone(), args.id, event, verb);
            }
            Some(signal) = closed.next() => {
                let args = signal.args()?;
                notifier.closed(args.id, args.reason);
            }
            Some(outcome) = done.recv() => notifier.done(outcome).await,
        }
    }
}

fn lost() -> zbus::Error {
    zbus::Error::Failure("the bus connection was lost".into())
}

fn limited(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::MethodError(name, _, _)
        if name.as_str() == "org.freedesktop.DBus.Error.LimitsExceeded")
}
