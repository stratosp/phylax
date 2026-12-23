//! Undoing the change an event is about (#72).
//!
//! What to do comes from the event alone: its path, whether something existed before, the kept
//! earlier version and that version's mode. Files in a user's home are handled by a child
//! process running as that user (T14), which [`child`] is; system files by this one.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use phylax_core::roots::Roots;
use phylax_core::users;
use phylax_store::{Event, FileMeta, Seen, Snapshots, Store};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::fsops::{Change, Current, MAX_BYTES, Target};

/// The argument that makes the helper act as the child.
pub const CHILD_ARGUMENT: &str = "--act-as-owner";

/// How long the child gets. It runs as the user, who can stop it.
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

/// The mode of a restored file when neither the old nor the present one is known.
const DEFAULT_MODE: u32 = 0o644;

/// What reverting one event means.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    base: PathBuf,
    relative: PathBuf,
    /// The earlier content to put back; `None` to remove what is there.
    content: Option<String>,
    /// Its earlier owner and mode, if recorded.
    before: Option<FileMeta>,
    /// Who does the work, for a file in a home.
    user: Option<(u32, u32)>,
}

/// The primary group of `uid`.
fn group_of(roots: &Roots, uid: u32) -> Option<u32> {
    let passwd = std::fs::read_to_string(roots.etc.join("passwd")).ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':').skip(2);
        (fields.next()?.parse() == Ok(uid)).then(|| fields.next()?.parse().ok())?
    })
}

/// Where `event`'s file is and who works on it.
fn place(roots: &Roots, event: &Event) -> Result<Plan, String> {
    let path = &event.record.path;
    if path.contains('\u{fffd}') {
        return Err("the file name is not valid text; revert it by hand".to_owned());
    }
    let owner = event.record.uid.unwrap_or(0);
    let mut plan = Plan {
        base: roots.root.clone(),
        relative: PathBuf::from(path.trim_start_matches('/')),
        content: None,
        before: None,
        user: None,
    };
    if owner == 0 {
        if let Some(rest) = path.strip_prefix("/root/") {
            plan.base.clone_from(&roots.root_home);
            plan.relative = PathBuf::from(rest);
        }
        return Ok(plan);
    }
    let (_, homes) = users::homes(roots).map_err(|e| format!("cannot read the user list: {e}"))?;
    let (home, rest) = homes
        .iter()
        .find_map(|h| Some((h, path.strip_prefix(&format!("{}/", h.shown))?)))
        .ok_or("the file is not in a home folder any more")?;
    let group = group_of(roots, owner).ok_or("the file's owner is no longer a user")?;
    plan.base.clone_from(&home.real);
    plan.relative = PathBuf::from(rest);
    plan.user = Some((owner, group));
    Ok(plan)
}

/// The whole plan, from the event and the kept earlier version.
fn plan(roots: &Roots, snapshots: &Snapshots, event: &Event) -> Result<Plan, String> {
    let mut plan = place(roots, event)?;
    let detail: Value = serde_json::from_str(&event.record.detail_json).unwrap_or_default();
    let existed = detail["existed"]
        .as_bool()
        .ok_or("the event does not say what was there before")?;
    if !existed {
        return Ok(plan);
    }
    let content = event
        .record
        .prev_snapshot
        .as_deref()
        .and_then(|name| snapshots.read(name).ok().flatten())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or(
            "no copy of the earlier version was kept (not text, too large, a link or a \
             protected file), so it cannot be restored",
        )?;
    plan.content = Some(content);
    let number = |key: &str| u32::try_from(detail["previous"][key].as_u64()?).ok();
    plan.before = (|| {
        Some(FileMeta {
            mode: number("mode")?,
            uid: number("uid")?,
            gid: number("gid")?,
        })
    })();
    Ok(plan)
}

/// The owner and mode to restore with, given what is there now.
fn restored_meta(plan: &Plan, now: Option<&Current>) -> FileMeta {
    let present = now.filter(|c| !c.link).map(|c| FileMeta {
        mode: c.mode,
        uid: c.uid,
        gid: c.gid,
    });
    let known = plan.before.or(present).unwrap_or(FileMeta {
        mode: DEFAULT_MODE,
        uid: 0,
        gid: 0,
    });
    match plan.user {
        // A user can only make files of their own.
        Some((uid, gid)) => FileMeta { uid, gid, ..known },
        None => known,
    }
}

fn change(content: Option<&str>, meta: FileMeta) -> Change {
    content.map_or(Change::Remove, |content| Change::Restore {
        content: content.as_bytes().to_vec(),
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
    })
}

/// Keeps a copy of what is there before it goes. Returns its name.
fn keep(snapshots: &Snapshots, now: Option<&Current>) -> Result<Option<String>, String> {
    now.map(|c| snapshots.keep(&c.bytes))
        .transpose()
        .map_err(|e| format!("cannot keep a copy, so nothing was changed: {e}"))
}

/// Does the change in this process.
fn direct(plan: &Plan, snapshots: &Snapshots) -> Result<(Option<String>, FileMeta), String> {
    let say = |e: std::io::Error| e.to_string();
    let target = Target::open(&plan.base, &plan.relative).map_err(say)?;
    let now = target.current().map_err(say)?;
    let meta = restored_meta(plan, now.as_ref());
    let copy = keep(snapshots, now.as_ref())?;
    if let Err(e) = target.apply(now.as_ref(), &change(plan.content.as_deref(), meta)) {
        discard(snapshots, copy.as_deref());
        return Err(say(e));
    }
    Ok((copy, meta))
}

fn discard(snapshots: &Snapshots, copy: Option<&str>) {
    if let Some(name) = copy {
        let _ = snapshots.remove(name);
    }
}

/// A child running as the file's owner, with no other groups and no privileges.
struct Owner {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

// The shape `map_err` wants.
#[allow(clippy::needless_pass_by_value)]
fn lost(e: std::io::Error) -> String {
    format!("lost the process working as the owner: {e}")
}

impl Owner {
    fn start((uid, gid): (u32, u32)) -> Result<Self, String> {
        let mut child = Command::new("/proc/self/exe")
            .arg(CHILD_ARGUMENT)
            .env_clear()
            .current_dir("/")
            .uid(uid)
            .gid(gid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot start a process as the owner: {e}"))?;
        let to = child.stdin.take().ok_or("no pipe to the child")?;
        let from = BufReader::new(child.stdout.take().ok_or("no pipe from the child")?);
        Ok(Self { child, to, from })
    }

    /// Sends the request and receives what is there.
    async fn look(&mut self, request: &Value) -> Result<Option<Found>, String> {
        self.to
            .write_all(format!("{request}\n").as_bytes())
            .await
            .map_err(lost)?;
        let mut line = String::new();
        self.from.read_line(&mut line).await.map_err(lost)?;
        let found = &reply(&line)?["found"];
        if found.is_null() {
            return Ok(None);
        }
        // What the child says is the user's own data; only its size is not to be trusted.
        let length = found["length"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n <= MAX_BYTES)
            .ok_or("the child sent nonsense")?;
        let mut bytes = vec![0; length];
        self.from.read_exact(&mut bytes).await.map_err(lost)?;
        Ok(Some(Found {
            bytes,
            link: found["link"] == true,
        }))
    }

    /// Lets the child make the change. Returns the mode it used.
    async fn go(&mut self) -> Result<Option<u32>, String> {
        self.to.write_all(b"go\n").await.map_err(lost)?;
        let mut line = String::new();
        self.from.read_line(&mut line).await.map_err(lost)?;
        Ok(reply(&line)?["mode"]
            .as_u64()
            .and_then(|m| u32::try_from(m).ok()))
    }
}

async fn in_time<T>(talk: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    tokio::time::timeout(CHILD_TIMEOUT, talk)
        .await
        .unwrap_or_else(|_| Err("the process working as the owner did not answer".to_owned()))
}

fn request(plan: &Plan, (uid, gid): (u32, u32)) -> Result<Value, String> {
    Ok(json!({
        "base": plan.base.to_str().ok_or("the home folder's name is not valid text")?,
        "relative": plan.relative.to_str(),
        "content": plan.content,
        "mode": plan.before.map(|m| m.mode),
        "uid": uid,
        "gid": gid,
    }))
}

/// Does the change in a child running as the owner.
async fn as_user(
    plan: &Plan,
    user: (u32, u32),
    snapshots: &Snapshots,
) -> Result<(Option<String>, FileMeta), String> {
    let meta = restored_meta(plan, None);
    let request = request(plan, user)?;
    let mut owner = Owner::start(user)?;
    let mut copy = None;
    let result = in_time(async {
        if let Some(found) = owner.look(&request).await? {
            copy = Some(snapshots.keep(&found.bytes).map_err(|e| e.to_string())?);
        }
        Ok(owner.go().await?.unwrap_or(meta.mode))
    })
    .await;
    let _ = owner.child.start_kill();
    match result {
        Ok(mode) => Ok((
            copy,
            FileMeta {
                mode,
                uid: user.0,
                gid: user.1,
            },
        )),
        Err(e) => {
            discard(snapshots, copy.as_deref());
            Err(e)
        }
    }
}

/// What is at the path now.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    /// The content of a file, or the target of a link.
    pub bytes: Vec<u8>,
    /// Whether it is a link.
    pub link: bool,
}

/// Looks at the file `event` is about without changing it, as its owner if it is in a home.
pub async fn look(roots: &Roots, event: &Event) -> Result<Option<Found>, String> {
    let plan = place(roots, event)?;
    let Some(user) = plan.user else {
        let say = |e: std::io::Error| e.to_string();
        let target = match Target::open(&plan.base, &plan.relative) {
            Ok(target) => target,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(say(e)),
        };
        return Ok(target.current().map_err(say)?.map(|c| Found {
            bytes: c.bytes,
            link: c.link,
        }));
    };
    let request = request(&plan, user)?;
    let mut owner = Owner::start(user)?;
    // Never told to go on, so it changes nothing.
    in_time(owner.look(&request)).await
}

fn reply(line: &str) -> Result<Value, String> {
    let value: Value = serde_json::from_str(line).map_err(|_| "the child stopped".to_owned())?;
    match value["error"].as_str() {
        Some(e) => Err(e.to_owned()),
        None => Ok(value),
    }
}

/// The child: reads one request, says what is there, waits for `go`, makes the change.
pub fn child() {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    if let Err(e) = serve_child(&mut input, &mut output) {
        let _ = writeln!(output, "{}", json!({ "error": e }));
    }
}

fn serve_child(input: &mut impl BufRead, output: &mut impl Write) -> Result<(), String> {
    let say = |e: std::io::Error| e.to_string();
    let mut line = String::new();
    input
        .take(MAX_BYTES as u64)
        .read_line(&mut line)
        .map_err(say)?;
    let request: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
    let text = |key: &str| request[key].as_str().ok_or("bad request");
    let number = |key: &str| request[key].as_u64().and_then(|n| u32::try_from(n).ok());
    let target = match Target::open(Path::new(text("base")?), Path::new(text("relative")?)) {
        Ok(target) => target,
        // The folder is gone, so nothing is there.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && request["content"].is_null() => {
            return writeln!(output, "{}", json!({ "found": null })).map_err(say);
        }
        Err(e) => return Err(say(e)),
    };
    let now = target.current().map_err(say)?;
    let found = now
        .as_ref()
        .map(|c| json!({ "length": c.bytes.len(), "link": c.link }));
    writeln!(output, "{}", json!({ "found": found })).map_err(say)?;
    if let Some(c) = &now {
        output.write_all(&c.bytes).map_err(say)?;
    }
    output.flush().map_err(say)?;
    line.clear();
    input.take(16).read_line(&mut line).map_err(say)?;
    if line != "go\n" {
        return Err("not told to go on".to_owned());
    }
    let present = now.as_ref().filter(|c| !c.link).map(|c| c.mode);
    let meta = FileMeta {
        mode: number("mode").or(present).unwrap_or(DEFAULT_MODE),
        uid: number("uid").ok_or("bad request")?,
        gid: number("gid").ok_or("bad request")?,
    };
    target
        .apply(now.as_ref(), &change(request["content"].as_str(), meta))
        .map_err(say)?;
    writeln!(output, "{}", json!({ "mode": meta.mode })).map_err(say)
}

/// What a revert did, still to be recorded.
pub struct Reverted {
    /// What is there now; `None` if nothing.
    content: Option<String>,
    meta: FileMeta,
    /// The name of the copy of what was there before.
    copy: Option<String>,
}

/// Reverts `event`: changes the file and keeps a copy of what was there.
pub async fn run(roots: &Roots, snapshots: &Snapshots, event: &Event) -> Result<Reverted, String> {
    let plan = plan(roots, snapshots, event)?;
    let (copy, meta) = match plan.user {
        Some(user) => as_user(&plan, user, snapshots).await?,
        None => direct(&plan, snapshots)?,
    };
    Ok(Reverted {
        content: plan.content,
        meta,
        copy,
    })
}

/// Records a revert, and tells the daemon what is there now so that it is not reported as
/// another change. The content is only noted as seen, never accepted.
pub fn record(
    store: &Store,
    snapshots: &Snapshots,
    event: &Event,
    done: &Reverted,
) -> Result<(), phylax_store::StoreError> {
    let path = &event.record.path;
    let old = store.seen(path)?.and_then(|s| s.snapshot);
    match &done.content {
        Some(content) => store.put_seen(
            path,
            &Seen {
                blake3: blake3::hash(content.as_bytes()).to_hex().to_string(),
                snapshot: Some(snapshots.write(content.as_bytes())?),
                meta: Some(done.meta),
            },
        )?,
        None => store.remove_seen(path)?,
    }
    if let Some(name) = old {
        snapshots.remove(&name)?;
    }
    store.set_reverted(event.id, done.copy.as_deref())
}
