//! The D-Bus object: `io.github.stratosp.Phylax1.Action`.

use std::path::PathBuf;
use std::sync::Arc;

use phylax_core::roots::Roots;
use phylax_dbus::{ALLOW_SCOPES, ContractError};
use phylax_store::{Store, Viewer};
use zbus::message::Header;
use zbus::{Connection, fdo, interface};

use crate::authz::{Caller, Operation, decide};
use crate::idle::Activity;

/// Serves the helper interface.
pub struct Service {
    roots: Roots,
    database: PathBuf,
    activity: Arc<Activity>,
}

impl Service {
    /// A service reading events from `database`.
    pub fn new(roots: Roots, database: PathBuf, activity: Arc<Activity>) -> Self {
        Self {
            roots,
            database,
            activity,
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

    /// The owner of the file an event is about, if the caller may know of the event at all.
    /// An event that does not exist and one they may not see look the same.
    fn event_owner(&self, caller: Caller, id: u64) -> Result<Option<u32>, ContractError> {
        let unknown = || ContractError::UnknownEvent("no such event".into());
        // Opening would create a missing database; there are no events in that case.
        if !self.database.is_file() {
            return Err(unknown());
        }
        let store = Store::open(&self.database).map_err(|e| {
            tracing::error!("cannot open the database: {e}");
            ContractError::ZBus(zbus::Error::Failure(
                "cannot read the event database".into(),
            ))
        })?;
        let id = i64::try_from(id).map_err(|_| unknown())?;
        let event = store
            .get_event(id, Viewer::All)
            .map_err(|e| {
                tracing::error!("cannot read event {id}: {e}");
                ContractError::ZBus(zbus::Error::Failure("cannot read the event".into()))
            })?
            .ok_or_else(unknown)?;
        let owner = event.record.uid;
        if caller.may_see(owner) {
            Ok(owner)
        } else {
            Err(unknown())
        }
    }

    async fn on_event(
        &self,
        header: &Header<'_>,
        connection: &Connection,
        operation: Operation,
        id: u64,
    ) -> Result<(), ContractError> {
        let _busy = self.activity.start();
        let caller = self.caller(header, connection).await?;
        let owner = self.event_owner(caller, id)?;
        let decision = decide(caller, operation, owner);
        // No prompt for something that cannot be done yet: asking for a password and then
        // failing would teach people to type it for nothing.
        tracing::info!(
            "{operation:?} of event {id} by uid {}: {decision:?}; not implemented",
            caller.uid
        );
        Err(not_implemented())
    }
}

fn not_implemented() -> ContractError {
    ContractError::ZBus(zbus::Error::FDO(Box::new(fdo::Error::NotSupported(
        "not implemented yet".into(),
    ))))
}

// The interface name must equal `phylax_dbus::ACTION_INTERFACE` (the macro needs a literal);
// a test below keeps them in step.
#[interface(name = "io.github.stratosp.Phylax1.Action")]
impl Service {
    /// Allows the write behind an event, `once` or `always` (#75).
    async fn allow(
        &self,
        event_id: u64,
        scope: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        if !ALLOW_SCOPES.contains(&scope) {
            let _busy = self.activity.start();
            return Err(ContractError::InvalidArgument(
                "scope must be once or always".into(),
            ));
        }
        self.on_event(&header, connection, Operation::Allow, event_id)
            .await
    }

    /// Restores the earlier version of the file an event is about (#72).
    async fn revert(
        &self,
        event_id: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.on_event(&header, connection, Operation::Revert, event_id)
            .await
    }

    /// Keeps a blocked write blocked (#72).
    async fn keep_blocked(
        &self,
        event_id: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.on_event(&header, connection, Operation::KeepBlocked, event_id)
            .await
    }

    /// Drops every allow rule. `wheel` only (#75).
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
        let decision = decide(caller, Operation::UnblockAll, None);
        tracing::info!(
            "UnblockAll by uid {}: {decision:?}; not implemented",
            caller.uid
        );
        Err(not_implemented())
    }
}

#[cfg(test)]
mod tests {
    use zbus::object_server::Interface;

    use super::*;

    #[test]
    fn the_interface_name_is_the_contract_constant() {
        assert_eq!(Service::name().as_str(), phylax_dbus::ACTION_INTERFACE);
    }
}
