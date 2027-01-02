//! The D-Bus object: `io.github.stratosp.Phylax1.Daemon` at `/io/github/stratosp/Phylax1`.

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use phylax_core::roots::Roots;
use phylax_dbus::{ContractError, EventInfo, PROTECTION_AUDIT, PostureItem, StatusInfo};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, fdo, interface};

use crate::block::BlockGate;
use crate::bpf::refresh::Refresh;
use crate::engine::{Engine, EngineError};
use crate::events::Events;
use crate::transaction::{self, Window};

/// Serves the daemon interface from an [`Engine`].
pub struct Service {
    engine: Arc<Engine>,
    events: Events,
    roots: Roots,
    /// `None` when the persistence monitor is off.
    window: Option<Arc<Window>>,
    /// Stops the kernel programs refusing, for `unblock-all`.
    blocking: Arc<BlockGate>,
}

impl Service {
    /// A service answering from `engine` and `events`, opening windows on `window`.
    pub fn new(
        engine: Arc<Engine>,
        events: Events,
        roots: Roots,
        window: Option<Arc<Window>>,
        blocking: Arc<BlockGate>,
    ) -> Self {
        Self {
            engine,
            events,
            roots,
            window,
            blocking,
        }
    }

    /// Refuses, and logs, anyone who is not pacman running a hook (T09).
    async fn require_pacman(
        &self,
        header: &Header<'_>,
        connection: &Connection,
    ) -> Result<(), ContractError> {
        let refused = || ContractError::NotAuthorized("only a pacman hook may do this".to_owned());
        let sender = header.sender().ok_or_else(refused)?;
        let caller = fdo::DBusProxy::new(connection)
            .await
            .map_err(ContractError::ZBus)?
            .get_connection_credentials(sender.clone().into())
            .await
            .map_err(|_| refused())?;
        // The daemon's own uid: root when installed. The caller waits for the reply, so its
        // process id still means that process.
        let own = std::fs::metadata(self.roots.proc.join("self"))
            .map(|m| m.uid())
            .map_err(|_| refused())?;
        match (caller.unix_user_id(), caller.process_id()) {
            (Some(uid), Some(pid))
                if uid == own && transaction::from_pacman_hook(&self.roots, pid, own) =>
            {
                Ok(())
            }
            (uid, pid) => {
                tracing::warn!(
                    "refused a transaction window request from uid {uid:?}, process {pid:?}"
                );
                Err(refused())
            }
        }
    }
}

fn failed(e: &EngineError) -> fdo::Error {
    fdo::Error::Failed(e.to_string())
}

// The interface name must equal `phylax_dbus::DAEMON_INTERFACE` (the macro needs a literal);
// a test below keeps them in step.
#[interface(name = "io.github.stratosp.Phylax1.Daemon")]
impl Service {
    /// Overall state: version, protection mode, modules and last posture run.
    fn get_status(&self) -> fdo::Result<StatusInfo> {
        self.engine.status().map_err(|e| failed(&e))
    }

    /// The latest stored results; runs the checks first if none are stored.
    fn get_posture(&self) -> fdo::Result<Vec<PostureItem>> {
        self.engine
            .posture(SystemTime::now())
            .map_err(|e| failed(&e))
    }

    /// Re-runs the checks, stores the result and emits `PostureChanged`.
    async fn refresh_posture(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.engine
            .run_posture(SystemTime::now())
            .map_err(|e| failed(&e))?;
        Self::posture_changed(&emitter).await?;
        Ok(())
    }

    /// The events the caller may see, newest first ([`Events::list`]).
    async fn list_events(
        &self,
        since: u64,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<Vec<EventInfo>> {
        // The bus says who holds the sender's name; a PID could be reused (T12).
        let sender = header
            .sender()
            .ok_or_else(|| fdo::Error::AccessDenied("cannot tell who is calling".into()))?;
        let uid = fdo::DBusProxy::new(connection)
            .await?
            .get_connection_unix_user(sender.clone().into())
            .await?;
        self.events.list(uid, since, limit, Instant::now())
    }

    /// Opens the pacman transaction window. Only a pacman hook (T09).
    async fn begin_transaction(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.require_pacman(&header, connection).await?;
        match &self.window {
            Some(window) => window.begin(crate::now()).map_err(|e| {
                tracing::warn!("cannot open the transaction window: {e}");
                ContractError::ZBus(zbus::Error::Failure("cannot open the window".into()))
            }),
            None => Ok(()),
        }
    }

    /// Closes the window and judges what changed during it.
    async fn end_transaction(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        self.require_pacman(&header, connection).await?;
        match &self.window {
            Some(window) if !window.end(crate::now()) => Err(ContractError::WindowNotOpen(
                "no transaction window is open".into(),
            )),
            _ => Ok(()),
        }
    }

    /// `phylax-actiond` has changed the allow rules. Answering acknowledges it; the rules are
    /// loaded into the kernel by the refresh asked for here.
    async fn reload(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), ContractError> {
        from_actiond(&header, connection).await?;
        // It may have added an approval, or put a file back, which gives it a new identity.
        if let Some(window) = &self.window {
            window.refresh(Refresh::Watch);
        }
        Ok(())
    }

    /// Stops anything being refused until the daemon next starts (T07). `phylax-actiond` has
    /// checked who asked.
    async fn unblock_all(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), ContractError> {
        from_actiond(&header, connection).await?;
        let was_blocking = self
            .blocking
            .unblock()
            .map_err(|e| ContractError::ZBus(zbus::Error::Failure(e)))?;
        if was_blocking {
            self.engine.set_protection(PROTECTION_AUDIT);
            let reason = "an administrator switched blocking off until phylaxd restarts";
            // The change is made; a lost announcement is not worth failing for.
            let _ = Self::protection_changed(&emitter, PROTECTION_AUDIT, reason).await;
        }
        tracing::warn!("blocking is off until the daemon restarts");
        Ok(())
    }

    /// Emitted when the posture results have changed.
    #[zbus(signal)]
    pub async fn posture_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Emitted when an event is recorded or gets worse. Broadcast, so it carries no path or
    /// content: `title` is Phylax's own text (T15, T16).
    #[zbus(signal)]
    pub async fn event_raised(
        emitter: &SignalEmitter<'_>,
        id: u64,
        severity: &str,
        summary: &str,
    ) -> zbus::Result<()>;

    /// Emitted when the protection mode changes, with one plain line saying why.
    #[zbus(signal)]
    pub async fn protection_changed(
        emitter: &SignalEmitter<'_>,
        mode: &str,
        reason: &str,
    ) -> zbus::Result<()>;
}

/// Fails unless the caller owns `phylax-actiond`'s bus name.
async fn from_actiond(header: &Header<'_>, connection: &Connection) -> Result<(), ContractError> {
    let refused = || ContractError::NotAuthorized("only phylax-actiond may do this".into());
    let owner = fdo::DBusProxy::new(connection)
        .await
        .map_err(ContractError::ZBus)?
        .get_name_owner(
            phylax_dbus::ACTIOND_BUS_NAME
                .try_into()
                .map_err(|_| refused())?,
        )
        .await
        .map_err(|_| refused())?;
    if header.sender().map(zbus::names::UniqueName::as_str) != Some(owner.as_str()) {
        return Err(refused());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zbus::object_server::Interface;

    use super::*;

    #[test]
    fn the_interface_name_is_the_contract_constant() {
        assert_eq!(Service::name().as_str(), phylax_dbus::DAEMON_INTERFACE);
    }
}
