//! The D-Bus object: `io.github.stratosp.Phylax1.Action`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use phylax_core::roots::Roots;
use phylax_dbus::{
    ContractError, DaemonProxy, PROTECTION_AUDIT, PROTECTION_FALLBACK, PROTECTION_OFF,
};
use phylax_store::{Event, Snapshots, Store, StoreError, Viewer};
use zbus::message::Header;
use zbus::{Connection, fdo, interface};

use crate::allow::{self, Pending, Request};
use crate::authz::{Caller, Operation, decide};
use crate::idle::Activity;
use crate::polkit::{Polkit, authorized};
use crate::revert;

/// Serves the helper interface.
pub struct Service {
    roots: Roots,
    database: PathBuf,
    activity: Arc<Activity>,
    /// Held while a file or an event is being changed.
    acting: tokio::sync::Mutex<()>,
    /// Approvals being asked about.
    pending: Pending,
}

impl Service {
    /// A service reading events from `database`.
    pub fn new(roots: Roots, database: PathBuf, activity: Arc<Activity>) -> Self {
        Self {
            roots,
            database,
            activity,
            acting: tokio::sync::Mutex::new(()),
            pending: Pending::default(),
        }
    }

    /// The caller, from the bus's own record of who holds their bus name (T12).
    async fn caller(
        &self,
        header: &Header<'_>,
        connection: &Connection,
    ) -> Result<Caller, ContractError> {
        let refused = || ContractError::NotAuthorized("cannot tell who is calling".into());
        let sender = header.sender().ok_or_else(refused)?;
        let bus = fdo::DBusProxy::new(connection)
            .await
            .map_err(ContractError::ZBus)?;
        let uid = bus
            .get_connection_unix_user(sender.clone().into())
            .await
            .map_err(|_| refused())?;
        Ok(Caller::lookup(&self.roots, uid))
    }

    fn store(&self) -> Result<Store, ContractError> {
        Store::open(&self.database).map_err(|e| {
            tracing::error!("cannot open the database: {e}");
            failure("cannot read the event database")
        })
    }

    /// An event, if the caller may know of it at all. An event that does not exist and one
    /// they may not see look the same.
    fn event(&self, caller: Caller, id: u64) -> Result<Event, ContractError> {
        let unknown = || ContractError::UnknownEvent("no such event".into());
        // Opening would create a missing database; there are no events in that case.
        if !self.database.is_file() {
            return Err(unknown());
        }
        let id = i64::try_from(id).map_err(|_| unknown())?;
        self.store()?
            .get_event(id, Viewer::All)
            .map_err(|e| {
                tracing::error!("cannot read event {id}: {e}");
                failure("cannot read the event")
            })?
            .filter(|event| caller.may_see(event.record.uid))
            .ok_or_else(unknown)
    }

    async fn revert_event(&self, event: &Event) -> Result<(), ContractError> {
        let refused = |e: String| {
            tracing::warn!("event {} not reverted: {e}", event.id);
            failure(&e)
        };
        let snapshots = Snapshots::open(self.database.with_file_name("snapshots"))
            .map_err(|e| refused(format!("cannot open the snapshots: {e}")))?;
        let done = revert::run(&self.roots, &snapshots, event)
            .await
            .map_err(refused)?;
        revert::record(&self.store()?, &snapshots, event, &done).map_err(|e| {
            refused(format!(
                "the file was reverted, but that could not be recorded: {e}"
            ))
        })
    }

    /// Revert and Keep blocked: check the event, ask polkit if the caller needs to be asked,
    /// then act, one at a time.
    async fn resolve(
        &self,
        header: &Header<'_>,
        connection: &Connection,
        operation: Operation,
        id: u64,
    ) -> Result<(), ContractError> {
        let _busy = self.activity.start();
        let caller = self.caller(header, connection).await?;
        // Before any prompt: is there anything to do?
        let event = self.event(caller, id)?;
        can_resolve(&event, operation)?;
        let sender = header
            .sender()
            .map_or_else(String::new, ToString::to_string);
        let decision = decide(caller, operation, event.record.uid);
        if !authorized(&Polkit(connection.clone()), &sender, decision).await {
            return Err(ContractError::NotAuthorized("not authorized".into()));
        }
        let _one = self.acting.lock().await;
        let event = self.event(caller, id)?;
        can_resolve(&event, operation)?;
        if operation == Operation::Revert {
            self.revert_event(&event).await?;
        } else {
            keep_blocked(&self.store()?, event.id).map_err(|e| {
                tracing::error!("cannot record the decision on event {id}: {e}");
                failure("cannot record the decision")
            })?;
        }
        tracing::info!("{operation:?} of event {id} by uid {}", caller.uid);
        Ok(())
    }
}

/// Whether the operation means something for this event.
fn can_resolve(event: &Event, operation: Operation) -> Result<(), ContractError> {
    if event.record.state != "new" {
        return Err(ContractError::AlreadyResolved(format!(
            "this event is already {}",
            event.record.state
        )));
    }
    match (operation, event.record.blocked) {
        (Operation::Revert, true) => Err(ContractError::InvalidArgument(
            "the write was refused, so there is nothing to undo".into(),
        )),
        (Operation::KeepBlocked, false) => Err(ContractError::InvalidArgument(
            "the write was not blocked; use Revert to undo it".into(),
        )),
        _ => Ok(()),
    }
}

/// Records that a blocked write stays blocked. Nothing on disk changes.
fn keep_blocked(store: &Store, event: i64) -> Result<(), StoreError> {
    store.set_event_state(event, "kept-blocked")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for pending in store.list_pending(Viewer::All)? {
        if pending.event_id == event {
            store.resolve_pending(pending.id, Viewer::All, "denied", now)?;
        }
    }
    Ok(())
}

fn failure(message: &str) -> ContractError {
    ContractError::ZBus(zbus::Error::Failure(message.to_owned()))
}

// The interface name must equal `phylax_dbus::ACTION_INTERFACE` (the macro needs a literal);
// a test below keeps them in step.
#[interface(name = "io.github.stratosp.Phylax1.Action")]
impl Service {
    /// Allows the write behind an event, `once` or `always`.
    async fn allow(
        &self,
        event_id: u64,
        scope: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        let _busy = self.activity.start();
        let caller = self.caller(&header, connection).await?;
        let sender = header
            .sender()
            .map_or_else(String::new, ToString::to_string);
        let authority = Polkit(connection.clone());
        let request = Request {
            roots: &self.roots,
            database: &self.database,
            caller,
            sender: &sender,
            authority: &authority,
            acting: &self.acting,
        };
        if allow::allow(&request, &self.pending, event_id, scope).await? {
            allow::tell_daemon(connection).await?;
        }
        Ok(())
    }

    /// Restores the earlier version of the file an event is about.
    async fn revert(
        &self,
        event_id: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.resolve(&header, connection, Operation::Revert, event_id)
            .await
    }

    /// Keeps a blocked write blocked.
    async fn keep_blocked(
        &self,
        event_id: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.resolve(&header, connection, Operation::KeepBlocked, event_id)
            .await
    }

    /// Switches blocking off until the daemon restarts (T07). `wheel` only.
    async fn unblock_all(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        let _busy = self.activity.start();
        let caller = self.caller(&header, connection).await?;
        if caller.uid != 0 && !caller.admin {
            return Err(ContractError::NotAuthorized(
                "only an administrator may do this".into(),
            ));
        }
        let sender = header
            .sender()
            .map_or_else(String::new, ToString::to_string);
        let decision = decide(caller, Operation::UnblockAll, None);
        let result = if authorized(&Polkit(connection.clone()), &sender, decision).await {
            nothing_is_blocking(connection).await
        } else {
            Err(ContractError::NotAuthorized("not authorized".into()))
        };
        let answer = match &result {
            Ok(()) => "nothing is being blocked".to_owned(),
            Err(e) => format!("refused: {e}"),
        };
        tracing::info!("unblock-all by uid {}: {answer}", caller.uid);
        result
    }
}

/// How long the daemon gets to say what it is doing.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// The modes in which no write is refused. Anything else, including a mode this build does
/// not know, counts as blocking.
fn blocks_nothing(mode: &str) -> bool {
    [PROTECTION_OFF, PROTECTION_FALLBACK, PROTECTION_AUDIT].contains(&mode)
}

/// Succeeds only if nothing is being blocked. No version of Phylax enforces yet, so there is
/// nothing to detach; the part of #68 that does has to detach here.
async fn nothing_is_blocking(connection: &Connection) -> Result<(), ContractError> {
    let call = async { DaemonProxy::new(connection).await?.get_status().await };
    match tokio::time::timeout(STATUS_TIMEOUT, call).await {
        Ok(Ok(status)) if blocks_nothing(&status.protection_mode) => Ok(()),
        Ok(Ok(_)) => Err(failure(
            "this version cannot switch blocking off; run: sudo systemctl stop phylaxd",
        )),
        // No daemon, so nothing it loaded is attached.
        Ok(Err(e))
            if e.to_string()
                .contains("org.freedesktop.DBus.Error.ServiceUnknown") =>
        {
            Ok(())
        }
        Ok(Err(_)) | Err(_) => Err(failure(
            "cannot tell whether anything is blocked; run: sudo systemctl stop phylaxd",
        )),
    }
}

#[cfg(test)]
mod tests {
    use zbus::object_server::Interface;

    use super::*;

    #[test]
    fn only_known_non_blocking_modes_count_as_unblocked() {
        assert!(
            ["off", "fallback", "audit"]
                .iter()
                .all(|m| blocks_nothing(m))
        );
        assert!(!blocks_nothing("blocking"));
        assert!(!blocks_nothing("something-new"));
    }

    #[test]
    fn the_interface_name_is_the_contract_constant() {
        assert_eq!(Service::name().as_str(), phylax_dbus::ACTION_INTERFACE);
    }
}
