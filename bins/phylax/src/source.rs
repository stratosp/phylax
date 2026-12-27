//! Where results come from: a daemon on the system or session bus, or a local in-process run.

use std::future::Future;
use std::time::Duration;

use phylax_core::config::Config;
use phylax_dbus::{
    ActionProxy, DaemonProxy, EventInfo, MAX_LIST_LIMIT, PostureItem, SCOPE_ALWAYS, SCOPE_ONCE,
    StatusInfo,
};
use phylax_posture::{CheckResult, Context};
use zbus::fdo;

/// How long to wait for a daemon before treating it as absent.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(3);

/// Which message bus to ask for a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    /// The system bus, where the installed daemon lives.
    System,
    /// The session bus, for a daemon started by hand during development.
    Session,
}

impl Bus {
    fn name(self) -> &'static str {
        match self {
            Self::System => "system bus",
            Self::Session => "session bus",
        }
    }
}

/// Where a result came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A daemon on the system bus.
    System,
    /// A daemon on the session bus.
    Session,
    /// The checks ran in this process.
    Local,
}

impl Source {
    /// The name used in JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system-bus",
            Self::Session => "session-bus",
            Self::Local => "local",
        }
    }
}

/// Why asking a daemon did not produce a result.
#[derive(Debug, PartialEq, Eq)]
pub enum DaemonError {
    /// Nothing answered: no bus, no owner for the daemon's name, or no reply in time.
    Absent(String),
    /// A daemon answered, but with an error.
    Failed(String),
}

/// A result and where it came from.
#[derive(Debug)]
pub struct Resolved<T> {
    /// Where `value` came from.
    pub source: Source,
    /// The result.
    pub value: T,
    /// A one-line message for stderr when a fallback happened.
    pub notice: Option<String>,
}

/// Picks the source for a result. `bus` is `None` for `--local`. With a bus, the daemon is
/// asked first; if nothing answers, `local` runs instead and a notice says so. A daemon that
/// answers with an error is an error, never silently replaced by local results.
pub fn resolve<T>(
    bus: Option<Bus>,
    daemon: impl FnOnce(Bus) -> Result<T, DaemonError>,
    local: impl FnOnce() -> T,
) -> Result<Resolved<T>, String> {
    let Some(bus) = bus else {
        return Ok(Resolved {
            source: Source::Local,
            value: local(),
            notice: None,
        });
    };
    match daemon(bus) {
        Ok(value) => Ok(Resolved {
            source: match bus {
                Bus::System => Source::System,
                Bus::Session => Source::Session,
            },
            value,
            notice: None,
        }),
        Err(DaemonError::Absent(why)) => Ok(Resolved {
            source: Source::Local,
            value: local(),
            notice: Some(format!(
                "phylax-monitor: no daemon answered on the {} ({}); using local results",
                bus.name(),
                why.replace('\n', " ")
            )),
        }),
        Err(DaemonError::Failed(why)) => Err(format!(
            "the daemon on the {} failed: {}",
            bus.name(),
            why.replace('\n', " ")
        )),
    }
}

/// Classifies an error from a method call: a missing service means no daemon; anything else
/// is the daemon failing.
pub fn classify_call(e: &zbus::Error) -> DaemonError {
    let absent = match e {
        zbus::Error::FDO(f) => matches!(
            **f,
            fdo::Error::ServiceUnknown(_) | fdo::Error::NameHasNoOwner(_)
        ),
        zbus::Error::MethodError(name, ..) => matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner"
        ),
        _ => false,
    };
    if absent {
        DaemonError::Absent(e.to_string())
    } else {
        DaemonError::Failed(e.to_string())
    }
}

/// Any error connecting to the bus itself means there is no daemon to talk to.
pub fn classify_connect(e: &zbus::Error) -> DaemonError {
    DaemonError::Absent(e.to_string())
}

/// Asks the daemon for its status.
pub fn daemon_status(bus: Bus) -> Result<StatusInfo, DaemonError> {
    block_on(async {
        let conn = connect(bus).await?;
        let proxy = DaemonProxy::new(&conn)
            .await
            .map_err(|e| classify_call(&e))?;
        proxy.get_status().await.map_err(|e| classify_call(&e))
    })
}

/// Asks the daemon for the latest posture results.
pub fn daemon_posture(bus: Bus) -> Result<Vec<PostureItem>, DaemonError> {
    block_on(async {
        let conn = connect(bus).await?;
        let proxy = DaemonProxy::new(&conn)
            .await
            .map_err(|e| classify_call(&e))?;
        proxy.get_posture().await.map_err(|e| classify_call(&e))
    })
}

/// How long a hook waits. The daemon reads the watched files at both ends, and the caller
/// must still be there when it checks who is asking; a hung daemon holds pacman this long.
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Opens (`begin`) or closes the daemon's pacman transaction window.
pub fn daemon_transaction(bus: Bus, begin: bool) -> Result<(), DaemonError> {
    block_on_for(TRANSACTION_TIMEOUT, async {
        let conn = connect(bus).await?;
        let proxy = DaemonProxy::new(&conn)
            .await
            .map_err(|e| classify_call(&e))?;
        let done = if begin {
            proxy.begin_transaction().await
        } else {
            proxy.end_transaction().await
        };
        done.map_err(|e| classify_call(&e))
    })
}

/// How long listing events may take.
const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an action may take: the person may be typing a password.
const ACTION_TIMEOUT: Duration = Duration::from_mins(5);

/// The newest events the caller may see, as many as the daemon gives at once.
pub fn daemon_events(bus: Bus) -> Result<Vec<EventInfo>, DaemonError> {
    block_on_for(LIST_TIMEOUT, async {
        let conn = connect(bus).await?;
        let proxy = DaemonProxy::new(&conn)
            .await
            .map_err(|e| classify_call(&e))?;
        proxy
            .list_events(0, MAX_LIST_LIMIT)
            .await
            .map_err(|e| classify_call(&e))
    })
}

/// Something to ask of the privileged helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Let the change or write behind an event through.
    Allow {
        /// The event.
        id: u64,
        /// From now on, not just this time.
        always: bool,
    },
    /// Put back what was there.
    Revert(u64),
    /// Leave a refused write refused.
    Keep(u64),
    /// Switch blocking off.
    UnblockAll,
}

/// The helper's own words for a refusal, without the D-Bus error name.
fn refusal(e: &zbus::Error) -> DaemonError {
    match (classify_call(e), e) {
        (DaemonError::Failed(_), zbus::Error::MethodError(_, Some(why), _)) => {
            DaemonError::Failed(why.clone())
        }
        (other, _) => other,
    }
}

/// Asks the helper to do `action`.
pub fn action(bus: Bus, action: Action) -> Result<(), DaemonError> {
    block_on_for(ACTION_TIMEOUT, async {
        let conn = connect(bus).await?;
        let proxy = ActionProxy::new(&conn).await.map_err(|e| refusal(&e))?;
        let done = match action {
            Action::Allow { id, always } => {
                let scope = if always { SCOPE_ALWAYS } else { SCOPE_ONCE };
                proxy.allow(id, scope).await
            }
            Action::Revert(id) => proxy.revert(id).await,
            Action::Keep(id) => proxy.keep_blocked(id).await,
            Action::UnblockAll => proxy.unblock_all().await,
        };
        done.map_err(|e| refusal(&e))
    })
}

async fn connect(bus: Bus) -> Result<zbus::Connection, DaemonError> {
    match bus {
        Bus::System => zbus::Connection::system().await,
        Bus::Session => zbus::Connection::session().await,
    }
    .map_err(|e| classify_connect(&e))
}

/// Runs a daemon call on a short-lived current-thread runtime, giving up after
/// [`DAEMON_TIMEOUT`].
fn block_on<T>(fut: impl Future<Output = Result<T, DaemonError>>) -> Result<T, DaemonError> {
    block_on_for(DAEMON_TIMEOUT, fut)
}

fn block_on_for<T>(
    limit: Duration,
    fut: impl Future<Output = Result<T, DaemonError>>,
) -> Result<T, DaemonError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| DaemonError::Failed(format!("cannot start the async runtime: {e}")))?;
    runtime.block_on(async {
        tokio::time::timeout(limit, fut).await.unwrap_or_else(|_| {
            Err(DaemonError::Absent(format!(
                "no reply within {} s",
                limit.as_secs()
            )))
        })
    })
}

/// Runs every posture check in this process.
pub fn local_posture(ctx: &Context) -> Vec<PostureItem> {
    phylax_posture::run_all(ctx)
        .iter()
        .map(item_from_result)
        .collect()
}

/// Converts a check result to its wire form (no fix becomes the empty string).
pub fn item_from_result(r: &CheckResult) -> PostureItem {
    PostureItem {
        id: r.id.to_owned(),
        title: r.title.to_owned(),
        status: r.status.to_string(),
        summary: r.summary.clone(),
        detail: r.detail.clone(),
        fix: r.fix.clone().unwrap_or_default(),
    }
}

/// What `status` can say without a daemon: nothing is protecting the system, the modules are
/// whatever the configuration enables, and no posture run is recorded.
pub fn local_status(config: &Config) -> StatusInfo {
    let m = &config.modules;
    StatusInfo {
        version: phylax_core::VERSION.to_owned(),
        protection_mode: "off".to_owned(),
        modules: [
            ("posture", m.posture),
            ("persistence", m.persistence),
            ("package_trust", m.package_trust),
            ("targeted_scans", m.targeted_scans),
            ("behaviour", m.behaviour),
        ]
        .into_iter()
        .map(|(name, on)| (name.to_owned(), on))
        .collect(),
        last_posture_run: 0,
    }
}

#[cfg(test)]
mod tests {
    use zbus::fdo;

    use super::*;

    fn never<T>(_: Bus) -> Result<T, DaemonError> {
        panic!("the daemon must not be asked");
    }

    #[test]
    fn local_mode_never_asks_the_daemon() {
        let r = resolve(None, never::<u32>, || 7).unwrap();
        assert_eq!((r.source, r.value, r.notice), (Source::Local, 7, None));
    }

    #[test]
    fn a_daemon_answer_is_used_without_a_notice() {
        let r = resolve(Some(Bus::System), |_| Ok(1), || panic!("no local run")).unwrap();
        assert_eq!((r.source, r.value, r.notice), (Source::System, 1, None));
        let r = resolve(Some(Bus::Session), |_| Ok(2), || panic!("no local run")).unwrap();
        assert_eq!((r.source, r.value), (Source::Session, 2));
    }

    #[test]
    fn the_requested_bus_is_the_one_asked() {
        let seen = std::cell::Cell::new(None);
        let _ = resolve(
            Some(Bus::Session),
            |b| {
                seen.set(Some(b));
                Ok(0)
            },
            || 0,
        );
        assert_eq!(seen.get(), Some(Bus::Session));
    }

    #[test]
    fn no_daemon_falls_back_to_local_with_a_one_line_notice() {
        for (bus, word) in [(Bus::System, "system bus"), (Bus::Session, "session bus")] {
            let r = resolve(
                Some(bus),
                |_| Err(DaemonError::Absent("no owner".into())),
                || 5,
            )
            .unwrap();
            assert_eq!((r.source, r.value), (Source::Local, 5));
            let notice = r.notice.expect("a notice");
            assert!(notice.contains(word), "{notice}");
            assert!(!notice.contains('\n'), "one line: {notice:?}");
        }
    }

    #[test]
    fn a_daemon_that_fails_is_an_error_not_a_fallback() {
        let err = resolve::<u32>(
            Some(Bus::System),
            |_| Err(DaemonError::Failed("boom".into())),
            || panic!("local results must not mask a broken daemon"),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(err.contains("boom"), "{err}");
    }

    #[test]
    fn missing_service_errors_mean_no_daemon() {
        for e in [
            fdo::Error::ServiceUnknown("x".into()),
            fdo::Error::NameHasNoOwner("x".into()),
        ] {
            assert!(matches!(
                classify_call(&zbus::Error::FDO(Box::new(e))),
                DaemonError::Absent(_)
            ));
        }
    }

    #[test]
    fn other_daemon_errors_are_failures() {
        let e = zbus::Error::FDO(Box::new(fdo::Error::AccessDenied("no".into())));
        assert!(matches!(classify_call(&e), DaemonError::Failed(_)));
        assert!(matches!(
            classify_call(&zbus::Error::Unsupported),
            DaemonError::Failed(_)
        ));
    }

    #[test]
    fn connection_errors_mean_no_daemon() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "no bus");
        assert!(matches!(
            classify_connect(&zbus::Error::InputOutput(io.into())),
            DaemonError::Absent(_)
        ));
    }

    #[test]
    fn check_results_convert_to_wire_items() {
        use phylax_core::Status;
        use phylax_posture::CheckResult;
        let fixed = CheckResult::new("a", "A", Status::Amber, "sum", "det").with_fix("do it");
        let item = item_from_result(&fixed);
        assert_eq!(
            (
                item.id.as_str(),
                item.title.as_str(),
                item.status.as_str(),
                item.summary.as_str(),
                item.detail.as_str(),
                item.fix.as_str()
            ),
            ("a", "A", "amber", "sum", "det", "do it")
        );
        let no_fix = item_from_result(&CheckResult::new("b", "B", Status::Green, "s", "d"));
        assert_eq!(no_fix.fix, "");
    }

    #[test]
    fn local_status_reflects_the_config_and_says_never_ran() {
        let mut config = phylax_core::config::Config::default();
        config.modules.posture = false;
        config.modules.behaviour = true;
        let s = local_status(&config);
        assert_eq!(s.protection_mode, "off");
        assert_eq!(s.last_posture_run, 0);
        assert_eq!(s.version, phylax_core::VERSION);
        let names: Vec<_> = s.modules.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "posture",
                "persistence",
                "package_trust",
                "targeted_scans",
                "behaviour"
            ]
        );
        assert_eq!(s.modules[0], ("posture".to_string(), false));
        assert_eq!(s.modules[4], ("behaviour".to_string(), true));
    }
}
