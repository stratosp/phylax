//! The D-Bus object: `io.github.stratosp.Phylax1.Daemon` at `/io/github/stratosp/Phylax1`.

use std::sync::Arc;
use std::time::SystemTime;

use phylax_dbus::{PostureItem, StatusInfo};
use zbus::fdo;
use zbus::interface;
use zbus::object_server::SignalEmitter;

use crate::engine::{Engine, EngineError};

/// Serves the daemon interface from an [`Engine`].
pub struct Service {
    engine: Arc<Engine>,
}

impl Service {
    /// A service answering from `engine`.
    pub fn new(engine: Arc<Engine>) -> Self {
        Self { engine }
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
