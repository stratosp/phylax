//! `ListEvents`: who may see which events (threats T12, T15, T16, T17).
//!
//! A user sees events about their own files. A member of `wheel` also sees system events, and
//! root sees everything. Nobody is sent a snapshot or a file's contents.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use phylax_core::roots::Roots;
use phylax_core::users;
use phylax_dbus::{EventInfo, clamp_list_limit};
use phylax_store::{Event, EventQuery, Store, StoreError, Viewer};
use zbus::fdo;

/// Calls one user may make at once.
const BURST: f64 = 20.0;
/// And how fast that allowance comes back, per second.
const PER_SECOND: f64 = 5.0;

/// A token bucket per uid. Keyed on the user, not the bus name, so reconnecting gains nothing.
#[derive(Default)]
struct RateLimit(HashMap<u32, (f64, Instant)>);

impl RateLimit {
    fn allow(&mut self, uid: u32, now: Instant) -> bool {
        // A bucket that has had time to fill up again says nothing: forget it.
        let full_after = Duration::from_secs_f64(BURST / PER_SECOND);
        self.0
            .retain(|_, (_, last)| now.saturating_duration_since(*last) < full_after);
        let (tokens, last) = self.0.entry(uid).or_insert((BURST, now));
        let back = now.saturating_duration_since(*last).as_secs_f64() * PER_SECOND;
        *tokens = (*tokens + back).min(BURST);
        *last = now;
        let ok = *tokens >= 1.0;
        if ok {
            *tokens -= 1.0;
        }
        ok
    }
}

/// Answers `ListEvents` from the store.
pub struct Events {
    roots: Roots,
    store: Mutex<Store>,
    limit: Mutex<RateLimit>,
}

impl Events {
    /// Reads events from the database at `database`.
    pub fn open(roots: &Roots, database: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            roots: roots.clone(),
            store: Mutex::new(Store::open(database)?),
            limit: Mutex::default(),
        })
    }

    /// The events `uid` may see at or after `since`, newest first, at most
    /// [`clamp_list_limit`] of `limit`. Refused when `uid` asks too often.
    pub fn list(
        &self,
        uid: u32,
        since: u64,
        limit: u32,
        now: Instant,
    ) -> fdo::Result<Vec<EventInfo>> {
        let allowed = self
            .limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allow(uid, now);
        if !allowed {
            return Err(fdo::Error::LimitsExceeded(
                "too many requests; try again in a moment".into(),
            ));
        }
        let query = EventQuery {
            since: Some(since),
            state: None,
            limit: clamp_list_limit(limit),
        };
        self.visible(uid, &query).map_err(|e| {
            tracing::error!("cannot read events: {e}");
            fdo::Error::Failed("cannot read the event database".into())
        })
    }

    fn visible(&self, uid: u32, query: &EventQuery) -> Result<Vec<EventInfo>, StoreError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let events = if uid == 0 {
            store.list_events(Viewer::All, query)?
        } else {
            let mut events = store.list_events(Viewer::Uid(uid), query)?;
            // System events are recorded as root's. The newest of two newest-first lists
            // are the newest of both.
            if users::is_admin(&self.roots, uid) {
                events.extend(store.list_events(Viewer::Uid(0), query)?);
                events.sort_by_key(|e| std::cmp::Reverse((e.record.ts, e.id)));
                events.truncate(query.limit);
            }
            events
        };
        Ok(events.iter().map(info).collect())
    }
}

/// The wire form. `detail` is built from the fields meant to be shown; the stored JSON, the
/// content hash and the snapshot name stay here.
fn info(event: &Event) -> EventInfo {
    let e = &event.record;
    EventInfo {
        id: u64::try_from(event.id).unwrap_or_default(),
        time: e.ts,
        kind: e.kind.clone(),
        severity: e.severity.clone(),
        summary: e.summary.clone(),
        detail: detail(&e.detail_json),
        path: e.path.clone(),
        state: e.state.clone(),
        program: e.program.clone().unwrap_or_default(),
        package: e.package.clone().unwrap_or_default(),
        tier: e.tier.clone().unwrap_or_default(),
    }
    .sanitised()
}

fn detail(json: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let text = |key: &str| value.get(key).and_then(serde_json::Value::as_str);
    let mut parts = Vec::new();
    parts.extend(text("change").map(|c| format!("change: {c}")));
    let attempts = value.get("attempts").and_then(serde_json::Value::as_u64);
    parts.extend(attempts.map(|n| format!("attempts: {n}")));
    parts.extend(text("provenance").map(str::to_owned));
    parts.extend(text("link").map(|l| format!("links to \"{l}\"")));
    let rules: Vec<&str> = value
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    if !rules.is_empty() {
        parts.push(format!("rules: {}", rules.join(", ")));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use phylax_dbus::MAX_LIST_LIMIT;
    use phylax_store::NewEvent;

    use super::*;

    const OWNER: u32 = 1000;
    const OTHER: u32 = 1001;
    const WHEEL: u32 = 1002;

    struct Tree(PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn event(ts: u64, path: &str, uid: Option<u32>) -> NewEvent {
        NewEvent {
            ts,
            kind: "persistence".into(),
            path: path.into(),
            severity: "low".into(),
            summary: format!("{path} changed"),
            detail_json: r#"{"change":"created","blake3":"deadbeef","rules":["r1"],
                "provenance":"outside any package","link":null}"#
                .into(),
            state: "new".into(),
            uid,
            program: None,
            package: None,
            tier: None,
            blocked: false,
            prev_snapshot: Some("secretsnapshot".into()),
        }
    }

    fn setup(tag: &str) -> (Tree, Events) {
        let dir = std::env::temp_dir().join(format!("phylax-events-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "owner:x:1000:1000::/home/owner:/bin/sh\nother:x:1001:1001::/home/other:/bin/sh\n\
             admin:x:1002:1002::/home/admin:/bin/sh\n",
        )
        .unwrap();
        fs::write(dir.join("etc/group"), "wheel:x:998:admin\n").unwrap();
        let db = dir.join("state.db");
        let store = Store::open(&db).unwrap();
        for e in [
            event(10, "/home/owner/a", Some(OWNER)),
            event(20, "/etc/profile", Some(0)),
            event(30, "/home/admin/b", Some(WHEEL)),
            event(40, "/etc/unknown-owner", None),
            event(50, "/home/owner/c", Some(OWNER)),
        ] {
            store.record_event(&e).unwrap();
        }
        let events = Events::open(&Roots::under(&dir), &db).unwrap();
        (Tree(dir), events)
    }

    fn paths(events: &Events, uid: u32, since: u64, limit: u32) -> Vec<String> {
        events
            .list(uid, since, limit, Instant::now())
            .unwrap()
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    #[test]
    fn each_caller_sees_exactly_their_own_events_and_wheel_the_system_ones() {
        let (_t, events) = setup("callers");
        assert_eq!(
            paths(&events, OWNER, 0, 0),
            ["/home/owner/c", "/home/owner/a"]
        );
        assert_eq!(paths(&events, OTHER, 0, 0), Vec::<String>::new());
        assert_eq!(
            paths(&events, WHEEL, 0, 0),
            ["/home/admin/b", "/etc/profile"]
        );
        assert_eq!(paths(&events, 0, 0, 0).len(), 5);
    }

    #[test]
    fn since_and_limit_apply_to_the_combined_list() {
        let (_t, events) = setup("page");
        assert_eq!(paths(&events, WHEEL, 0, 1), ["/home/admin/b"]);
        assert_eq!(paths(&events, WHEEL, 21, 0), ["/home/admin/b"]);
        assert_eq!(paths(&events, OWNER, 11, 0), ["/home/owner/c"]);
        assert_eq!(paths(&events, 0, u64::MAX, 0), Vec::<String>::new());
        // More than a page may be asked for; no more than a page comes back.
        assert_eq!(paths(&events, 0, 0, MAX_LIST_LIMIT + 1).len(), 5);
    }

    #[test]
    fn a_reply_carries_no_snapshot_hash_or_stored_json() {
        let (_t, events) = setup("reply");
        let e = events.list(OWNER, 0, 1, Instant::now()).unwrap().remove(0);
        assert_eq!(e.detail, "change: created; outside any package; rules: r1");
        let all = format!("{e:?}");
        assert!(
            !all.contains("secretsnapshot") && !all.contains("deadbeef"),
            "{all}"
        );
        assert!(e.is_within_limits());
    }

    #[test]
    fn too_many_requests_are_refused_per_user_and_the_allowance_returns() {
        let (_t, events) = setup("rate");
        let now = Instant::now();
        for _ in 0..20 {
            events.list(OWNER, 0, 1, now).unwrap();
        }
        let refused = events.list(OWNER, 0, 1, now).unwrap_err();
        assert!(
            matches!(refused, fdo::Error::LimitsExceeded(_)),
            "{refused}"
        );
        assert!(
            events.list(OTHER, 0, 1, now).is_ok(),
            "another user is not affected"
        );
        assert!(
            events
                .list(OWNER, 0, 1, now + Duration::from_secs(1))
                .is_ok()
        );
    }
}
