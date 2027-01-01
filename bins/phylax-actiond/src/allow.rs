//! Allow: the one step that needs a password (ADR 0004 §4; threats T06, T12, T13, T19).
//!
//! What is approved is what the event says, checked again when the approval is given: the
//! event must not have changed while the person was asked, the file must still hold what the
//! event describes, and a known writing program must still be the same file.
//!
//! - A write that was **refused** gets an allow rule for that path, owner and program, so the
//!   retry succeeds.
//! - A change that was **found afterwards** is accepted as it is. The program that made it is
//!   unknown, so there is no rule to make and only `once` means anything.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use phylax_core::roles::{Role, role};
use phylax_core::roots::Roots;
use phylax_dbus::{ContractError, DaemonProxy, SCOPE_ALWAYS, SCOPE_ONCE};
use phylax_store::{AllowKey, Event, NewAllowRule, Scope, Store, Viewer};
use rustix::fs::{FileType, OFlags, fstat};
use serde_json::Value;

use crate::authz::{Caller, Operation, decide};
use crate::fsops;
use crate::polkit::{Authority, authorized};
use crate::revert;

/// The largest program that is hashed.
const MAX_PROGRAM_BYTES: u64 = 512 << 20;

/// How long the daemon gets to acknowledge new rules.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// What polkit answered to the request being served; `None` until it has.
type Outcome = Arc<tokio::sync::Mutex<Option<bool>>>;

/// Requests for one event by one user that are being served, so that they share one prompt.
#[derive(Default)]
pub struct Pending(Mutex<HashMap<(u64, u32), Outcome>>);

impl Pending {
    fn entry(&self, key: (u64, u32)) -> Outcome {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        map.entry(key).or_default().clone()
    }

    fn done(&self, key: (u64, u32), entry: Outcome) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        drop(entry);
        if map.get(&key).is_some_and(|e| Arc::strong_count(e) == 1) {
            map.remove(&key);
        }
    }
}

/// What an approval needs from the helper.
pub struct Request<'a, A> {
    /// Where the system is.
    pub roots: &'a Roots,
    /// The event database.
    pub database: &'a Path,
    /// Who is asking, from the bus.
    pub caller: Caller,
    /// Their bus name, which polkit is asked about.
    pub sender: &'a str,
    /// Asks them for a password.
    pub authority: &'a A,
    /// Held while something is being changed.
    pub acting: &'a tokio::sync::Mutex<()>,
}

fn failure(message: &str) -> ContractError {
    ContractError::ZBus(zbus::Error::Failure(message.to_owned()))
}

fn invalid(message: &str) -> ContractError {
    ContractError::InvalidArgument(message.to_owned())
}

fn open(database: &Path) -> Result<Store, ContractError> {
    Store::open(database).map_err(|e| {
        tracing::error!("cannot open the database: {e}");
        failure("cannot read the event database")
    })
}

/// The event, if the caller may know of it.
fn event(database: &Path, caller: Caller, id: u64) -> Result<Event, ContractError> {
    let unknown = || ContractError::UnknownEvent("no such event".into());
    if !database.is_file() {
        return Err(unknown());
    }
    let id = i64::try_from(id).map_err(|_| unknown())?;
    open(database)?
        .get_event(id, Viewer::All)
        .map_err(|_| failure("cannot read the event"))?
        .filter(|e| caller.may_see(e.record.uid))
        .ok_or_else(unknown)
}

fn detail(event: &Event, key: &str) -> Option<String> {
    let detail: Value = serde_json::from_str(&event.record.detail_json).ok()?;
    detail[key].as_str().map(str::to_owned)
}

/// What the approval is about. It must not move while the person is asked.
fn subject(event: &Event) -> (String, Option<String>, Option<String>, Option<String>) {
    (
        event.record.path.clone(),
        detail(event, "blake3"),
        event.record.program.clone(),
        detail(event, "program_blake3"),
    )
}

/// Whether this event can be allowed this way at all, before anyone is asked.
fn possible(event: &Event, scope: Scope) -> Result<(), ContractError> {
    if event.record.state != "new" {
        return Err(ContractError::AlreadyResolved(format!(
            "this event is already {}",
            event.record.state
        )));
    }
    if event.record.program.is_none() {
        if event.record.blocked {
            return Err(invalid("the program that was refused is not known"));
        }
        if scope == Scope::Always {
            return Err(invalid(
                "the program that made this change is not known; allow it once to accept \
                 this version",
            ));
        }
    } else if scope == Scope::Always && event.record.program.as_deref().is_some_and(interpreter) {
        return Err(invalid(
            "a shell or interpreter runs whatever script it is given, so it can only be \
             allowed once",
        ));
    } else if detail(event, "program_blake3").is_none() {
        return Err(invalid(
            "the event does not identify the program well enough",
        ));
    }
    Ok(())
}

fn interpreter(program: &str) -> bool {
    let name = Path::new(program).file_name().and_then(|n| n.to_str());
    name.and_then(role) == Some(Role::Interpreter)
}

/// BLAKE3 of the program at `path`, without following a link.
fn hash_program(roots: &Roots, path: &str) -> Result<String, String> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let root = File::open(&roots.root).map_err(|e| e.to_string())?;
    let fd = fsops::open_beneath(root.into(), Path::new(path.trim_start_matches('/')), flags)
        .map_err(|e| std::io::Error::from(e).to_string())?;
    let regular =
        fstat(&fd).is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile);
    if !regular {
        return Err("it is not a file".to_owned());
    }
    let mut file = File::from(fd).take(MAX_PROGRAM_BYTES + 1);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buffer[..n]);
    }
    if total > MAX_PROGRAM_BYTES {
        return Err("it is too large to check".to_owned());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// The daemon's hash of what is at a path: empty for nothing there.
fn content_hash(found: Option<&revert::Found>) -> String {
    let Some(found) = found else {
        return String::new();
    };
    let mut hasher = blake3::Hasher::new();
    if found.link {
        hasher.update(b"symlink\0");
    }
    hasher.update(&found.bytes);
    hasher.finalize().to_hex().to_string()
}

fn user_name(roots: &Roots, uid: u32) -> String {
    let passwd = std::fs::read_to_string(roots.etc.join("passwd")).unwrap_or_default();
    passwd
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)?.parse() == Ok(uid)).then(|| name.to_owned())
        })
        .unwrap_or_else(|| uid.to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Checks the file and the program again and records the approval. Returns whether an allow
/// rule was written.
async fn approve<A>(
    request: &Request<'_, A>,
    event: &Event,
    scope: Scope,
) -> Result<bool, ContractError> {
    let record = &event.record;
    let changed = |what: &str| failure(&format!("the {what} changed after the request"));
    let program = match &record.program {
        Some(program) => {
            let expected = detail(event, "program_blake3").unwrap_or_default();
            let actual = hash_program(request.roots, program)
                .map_err(|e| failure(&format!("cannot check the program: {e}")))?;
            if actual != expected {
                return Err(changed("program"));
            }
            Some((program.clone(), actual))
        }
        None => None,
    };
    let content = detail(event, "blake3").unwrap_or_default();
    // A refused write never reached the disk, so there is nothing to compare.
    if !record.blocked {
        let found = revert::look(request.roots, event)
            .await
            .map_err(|e| failure(&format!("cannot check the file: {e}")))?;
        if content_hash(found.as_ref()) != content {
            return Err(changed("file"));
        }
    }
    let store = open(request.database)?;
    let saved = |e: phylax_store::StoreError| {
        tracing::error!("cannot record the approval of event {}: {e}", event.id);
        failure("cannot record the approval")
    };
    let owner = record.uid.unwrap_or(0);
    let rule = program.is_some();
    if let Some((program, program_blake3)) = program {
        store
            .add_allow_rule(&NewAllowRule {
                key: AllowKey {
                    path: record.path.clone(),
                    blake3: content.clone(),
                    owner_uid: owner,
                    program,
                    program_blake3,
                },
                scope,
                created_by_uid: request.caller.uid,
                created_at: now(),
            })
            .map_err(saved)?;
    }
    if !record.blocked && !content.is_empty() {
        store
            .accept_baseline(
                &record.path,
                &content,
                record.package.as_deref(),
                record.tier.as_deref().unwrap_or("alert"),
                now(),
                &format!("user:{}", user_name(request.roots, request.caller.uid)),
            )
            .map_err(saved)?;
    }
    store.set_event_state(event.id, "allowed").map_err(saved)?;
    for pending in store.list_pending(Viewer::All).map_err(saved)? {
        if pending.event_id == event.id {
            store
                .resolve_pending(pending.id, Viewer::All, "allowed", now())
                .map_err(saved)?;
        }
    }
    Ok(rule)
}

/// Allows the write behind event `id`. Returns whether the daemon should be told of a new
/// rule. Every outcome is logged, without file names or contents (T18).
pub async fn allow<A: Authority>(
    request: &Request<'_, A>,
    pending: &Pending,
    id: u64,
    scope: &str,
) -> Result<bool, ContractError> {
    let scope = match scope {
        SCOPE_ONCE => Scope::Once,
        SCOPE_ALWAYS => Scope::Always,
        _ => return Err(invalid("scope must be once or always")),
    };
    let key = (id, request.caller.uid);
    let entry = pending.entry(key);
    let result = {
        let mut outcome = entry.lock().await;
        match *outcome {
            // Someone else's request of the same kind was answered while this one waited.
            Some(true) => Ok(false),
            Some(false) => Err(ContractError::NotAuthorized("not authorized".into())),
            None => decide_and_approve(request, id, scope, &mut outcome).await,
        }
    };
    pending.done(key, entry);
    let answer = match &result {
        Ok(_) => "allowed".to_owned(),
        Err(e) => format!("refused: {e}"),
    };
    tracing::info!(
        "allow {} of event {id} by uid {}: {answer}",
        scope.as_str(),
        request.caller.uid
    );
    result
}

async fn decide_and_approve<A: Authority>(
    request: &Request<'_, A>,
    id: u64,
    scope: Scope,
    outcome: &mut Option<bool>,
) -> Result<bool, ContractError> {
    let asked = event(request.database, request.caller, id)?;
    possible(&asked, scope)?;
    let decision = decide(request.caller, Operation::Allow, asked.record.uid);
    if !authorized(request.authority, request.sender, decision).await {
        *outcome = Some(false);
        return Err(ContractError::NotAuthorized("not authorized".into()));
    }
    let _one = request.acting.lock().await;
    let current = event(request.database, request.caller, id)?;
    possible(&current, scope)?;
    if subject(&current) != subject(&asked) {
        return Err(failure(
            "the file changed after the request; look at it again",
        ));
    }
    let rule = approve(request, &current, scope).await?;
    *outcome = Some(true);
    Ok(rule)
}

/// Waits for the daemon to take note of a new rule, so that the retry succeeds. A daemon that
/// is not running enforces nothing, so there is nothing to wait for.
pub async fn tell_daemon(connection: &zbus::Connection) -> Result<(), ContractError> {
    let call = async { DaemonProxy::new(connection).await?.reload().await };
    let unconfirmed = |why: String| {
        tracing::warn!("the daemon did not take note of the new rule: {why}");
        failure("allowed, but the daemon did not confirm it; try again shortly")
    };
    match tokio::time::timeout(RELOAD_TIMEOUT, call).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e))
            if e.to_string()
                .contains("org.freedesktop.DBus.Error.ServiceUnknown") =>
        {
            Ok(())
        }
        Ok(Err(e)) => Err(unconfirmed(e.to_string())),
        Err(_) => Err(unconfirmed("no answer".to_owned())),
    }
}

#[cfg(test)]
mod tests;
