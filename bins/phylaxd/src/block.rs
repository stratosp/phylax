//! Whether the kernel programs may refuse writes, and the way out (issue #68; threat T07).
//!
//! `unblock-all` must hold until the daemon next starts, also if the programs are still
//! loading when it is asked for. So every change of the kernel's mode goes through here, and
//! once unblocked, "enforce" becomes "audit": writes are recorded and none is refused.

use std::sync::{Mutex, PoisonError};

use phylax_bpf_abi::mode;

/// Writes the kernel programs' mode.
type Switch = Box<dyn FnMut(u32) -> Result<(), String> + Send>;

/// The gate in front of the kernel's mode.
#[derive(Default)]
pub struct BlockGate(Mutex<State>);

#[derive(Default)]
struct State {
    unblocked: bool,
    /// What the programs are in; `OFF` while none are connected.
    mode: u32,
    switch: Option<Switch>,
}

impl State {
    /// Puts the programs in `wanted`, or in what unblocking leaves of it.
    fn apply(&mut self, wanted: u32) -> Result<(), String> {
        let allowed = if self.unblocked && wanted == mode::ENFORCE {
            mode::AUDIT
        } else {
            wanted
        };
        if let Some(switch) = &mut self.switch {
            switch(allowed)?;
            self.mode = allowed;
        }
        Ok(())
    }
}

impl BlockGate {
    /// Hands over the way to set the programs' mode, which is `now`.
    ///
    /// # Errors
    /// If refusing had to be switched off at once and could not be.
    pub fn connect(
        &self,
        now: u32,
        switch: impl FnMut(u32) -> Result<(), String> + Send + 'static,
    ) -> Result<(), String> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.mode = now;
        state.switch = Some(Box::new(switch));
        if state.unblocked && now == mode::ENFORCE {
            state.apply(now)?;
        }
        Ok(())
    }

    /// Stops the programs refusing anything until the daemon next starts. True if they were
    /// refusing until now.
    ///
    /// # Errors
    /// If the kernel could not be told; writes may still be refused then.
    pub fn unblock(&self) -> Result<bool, String> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.unblocked = true;
        if state.mode != mode::ENFORCE {
            return Ok(false);
        }
        state.apply(mode::ENFORCE)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    type Told = Arc<Mutex<Vec<u32>>>;

    fn recorder() -> (Told, impl FnMut(u32) -> Result<(), String> + Send + 'static) {
        let told = Told::default();
        let writer = told.clone();
        (told, move |m| {
            writer.lock().unwrap().push(m);
            Ok(())
        })
    }

    #[test]
    fn unblocking_turns_refusing_into_recording_once() {
        // T07.
        let gate = BlockGate::default();
        let (told, switch) = recorder();
        gate.connect(mode::ENFORCE, switch).unwrap();
        assert!(gate.unblock().unwrap());
        assert!(!gate.unblock().unwrap());
        assert_eq!(*told.lock().unwrap(), [mode::AUDIT]);
    }

    #[test]
    fn where_nothing_is_refused_there_is_nothing_to_change() {
        let gate = BlockGate::default();
        assert!(!gate.unblock().unwrap(), "no programs at all");
        let gate = BlockGate::default();
        let (told, switch) = recorder();
        gate.connect(mode::AUDIT, switch).unwrap();
        assert!(!gate.unblock().unwrap());
        assert_eq!(*told.lock().unwrap(), Vec::<u32>::new());
    }

    #[test]
    fn programs_that_arrive_already_refusing_are_stopped() {
        let gate = BlockGate::default();
        gate.unblock().unwrap();
        let (told, switch) = recorder();
        gate.connect(mode::ENFORCE, switch).unwrap();
        assert_eq!(*told.lock().unwrap(), [mode::AUDIT]);
    }

    #[test]
    fn a_kernel_that_cannot_be_told_is_not_reported_as_unblocked() {
        let gate = BlockGate::default();
        gate.connect(mode::ENFORCE, |_| Err("no map".to_owned()))
            .unwrap();
        assert!(gate.unblock().is_err());
        assert!(gate.unblock().is_err(), "still refusing");
    }
}
