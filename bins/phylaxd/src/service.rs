//! The D-Bus object: `io.github.stratosp.Phylax1.Daemon` at `/io/github/stratosp/Phylax1`.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use phylax_dbus::{EventInfo, PostureItem, StatusInfo};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, fdo, interface};

use crate::engine::{Engine, EngineError};
use crate::events::Events;

/// Serves the daemon interface from an [`Engine`].
pub struct Service {
    engine: Arc<Engine>,
    events: Events,
}

impl Service {
    /// A service answering from `engine` and `events`.
    pub fn new(engine: Arc<Engine>, events: Events) -> Self {
        Self { engine, events }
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
            .get_connection_credentials(sender.clone().into())
            .await?
            .unix_user_id()
            .ok_or_else(|| fdo::Error::AccessDenied("cannot tell who is calling".into()))?;
        self.events.list(uid, since, limit, Instant::now())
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
