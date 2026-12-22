//! Exit when there is nothing to do. D-Bus activation starts the helper again.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

/// What is in progress and when the last thing ended.
pub struct Activity(Mutex<(usize, Instant)>);

/// Held while a call is being served (a password prompt can take minutes).
pub struct Busy(Arc<Activity>);

impl Activity {
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new((0, Instant::now()))))
    }

    fn state(&self) -> MutexGuard<'_, (usize, Instant)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn start(self: &Arc<Self>) -> Busy {
        self.state().0 += 1;
        Busy(self.clone())
    }

    /// Returns once nothing has been in progress for `limit`. Sleeps until the earliest time
    /// that could be true, so there is no polling.
    pub async fn idle_for(&self, limit: Duration) {
        loop {
            let (busy, last) = *self.state();
            let due = if busy > 0 {
                Instant::now() + limit
            } else {
                last + limit
            };
            if busy == 0 && due <= Instant::now() {
                return;
            }
            sleep_until(due).await;
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.0 -= 1;
        state.1 = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(100);

    #[tokio::test]
    async fn it_waits_for_work_in_progress() {
        let activity = Activity::new();
        let busy = activity.start();
        let waited = tokio::time::timeout(LIMIT * 3, activity.idle_for(LIMIT)).await;
        assert!(waited.is_err(), "gave up while a call was running");
        drop(busy);
        let start = Instant::now();
        activity.idle_for(LIMIT).await;
        assert!(start.elapsed() >= LIMIT);
    }
}
