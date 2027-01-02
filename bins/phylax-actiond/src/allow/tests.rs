//! Allow with a stand-in for polkit and made-up users. Events here are about system files or
//! refused writes, so no child process is needed; `tests/allow.rs` covers a home file.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use phylax_store::NewEvent;

use super::*;
use crate::authz::PolkitAction;

struct Fake {
    answer: bool,
    asked: Mutex<Vec<&'static str>>,
    /// Run while the person is "being asked".
    meanwhile: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Authority for Fake {
    async fn check(&self, _: &str, action: PolkitAction) -> zbus::Result<bool> {
        self.asked.lock().unwrap().push(action.id());
        tokio::task::yield_now().await;
        if let Some(f) = &self.meanwhile {
            f();
        }
        Ok(self.answer)
    }
}

fn fake(answer: bool) -> Fake {
    Fake {
        answer,
        asked: Mutex::new(Vec::new()),
        meanwhile: None,
    }
}

const ALICE: Caller = Caller {
    uid: 1000,
    admin: false,
};
const BOB: Caller = Caller {
    uid: 1001,
    admin: false,
};
const ADMIN: Caller = Caller {
    uid: 1002,
    admin: true,
};
const UNIT: &str = "/etc/systemd/system/a.service";

struct Tree {
    dir: PathBuf,
    roots: Roots,
    database: PathBuf,
    store: Store,
    acting: tokio::sync::Mutex<()>,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "phylax-allow-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        fs::create_dir_all(dir.join("usr/bin")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "carol:x:1002:1002::/home/carol:/bin/sh\n",
        )
        .unwrap();
        fs::write(dir.join("etc/systemd/system/a.service"), "unit").unwrap();
        fs::write(dir.join("usr/bin/tool"), "tool v1").unwrap();
        let database = dir.join("state.db");
        Self {
            roots: Roots::under(&dir),
            store: Store::open(&database).unwrap(),
            database,
            dir,
            acting: tokio::sync::Mutex::new(()),
        }
    }

    /// An event about `path`; `program` is hashed as it is now.
    fn event(&self, path: &str, uid: u32, program: Option<&str>, blocked: bool) -> u64 {
        let mut detail = serde_json::json!({});
        if !blocked {
            detail["blake3"] = hash(b"unit").into();
        }
        if let Some(p) = program {
            let bytes = fs::read(self.dir.join(p.trim_start_matches('/'))).unwrap();
            detail["program_blake3"] = hash(&bytes).into();
        }
        let id = self
            .store
            .record_event(&NewEvent {
                ts: 1,
                kind: "persistence".into(),
                path: path.into(),
                severity: "low".into(),
                summary: "s".into(),
                detail_json: detail.to_string(),
                state: "new".into(),
                uid: Some(uid),
                program: program.map(str::to_owned),
                package: None,
                tier: Some("blocked".into()),
                blocked,
                prev_snapshot: None,
            })
            .unwrap();
        u64::try_from(id).unwrap()
    }

    async fn allow(
        &self,
        caller: Caller,
        fake: &Fake,
        id: u64,
        scope: &str,
    ) -> Result<bool, ContractError> {
        let request = Request {
            roots: &self.roots,
            database: &self.database,
            caller,
            sender: ":1.1",
            authority: fake,
            acting: &self.acting,
        };
        allow(&request, &Pending::default(), id, scope).await
    }

    fn state(&self, id: u64) -> String {
        let id = i64::try_from(id).unwrap();
        let event = self.store.get_event(id, Viewer::All).unwrap().unwrap();
        event.record.state
    }

    fn key(&self, path: &str, uid: u32) -> AllowKey {
        AllowKey {
            path: path.into(),
            blake3: String::new(),
            owner_uid: uid,
            program: "/usr/bin/tool".into(),
            program_blake3: hash(&fs::read(self.dir.join("usr/bin/tool")).unwrap()),
        }
    }
}

#[tokio::test]
async fn who_is_asked_and_who_is_turned_away() {
    let t = Tree::new();
    let home = t.event("/home/alice/.bashrc", 1000, None, false);
    let system = t.event(UNIT, 0, None, false);

    // The owner gives their own password; refusing it changes nothing.
    let no = fake(false);
    let e = t.allow(ALICE, &no, home, "once").await.unwrap_err();
    assert!(matches!(e, ContractError::NotAuthorized(_)));
    assert_eq!(
        *no.asked.lock().unwrap(),
        ["io.github.stratosp.phylax.allow-home"]
    );
    assert_eq!(t.state(home), "new");

    // Another user does not see it, and is asked nothing.
    let yes = fake(true);
    for (caller, id) in [(BOB, home), (ALICE, system)] {
        let e = t.allow(caller, &yes, id, "once").await.unwrap_err();
        assert!(matches!(e, ContractError::UnknownEvent(_)));
    }
    assert_eq!(yes.asked.lock().unwrap().len(), 0);

    // An administrator, for a system file.
    assert!(!t.allow(ADMIN, &yes, system, "once").await.unwrap());
    assert_eq!(
        *yes.asked.lock().unwrap(),
        ["io.github.stratosp.phylax.allow-system"]
    );
    assert_eq!(t.state(system), "allowed");
    assert_eq!(t.store.baseline_hash(UNIT).unwrap(), Some(hash(b"unit")));
    let e = t.allow(ADMIN, &yes, system, "once").await.unwrap_err();
    assert!(matches!(e, ContractError::AlreadyResolved(_)));
}

#[tokio::test]
async fn a_file_or_program_that_changed_is_not_approved() {
    let t = Tree::new();
    // The file is not what the event describes any more.
    let id = t.event(UNIT, 0, None, false);
    fs::write(t.dir.join("etc/systemd/system/a.service"), "other").unwrap();
    let e = t.allow(ADMIN, &fake(true), id, "once").await.unwrap_err();
    assert!(e.to_string().contains("file changed"), "{e}");
    assert_eq!(t.state(id), "new");
    assert_eq!(t.store.baseline_hash(UNIT).unwrap(), None);

    // The program was swapped.
    let id = t.event(UNIT, 0, Some("/usr/bin/tool"), true);
    fs::write(t.dir.join("usr/bin/tool"), "tool v2").unwrap();
    let e = t.allow(ADMIN, &fake(true), id, "always").await.unwrap_err();
    assert!(e.to_string().contains("program changed"), "{e}");
    assert_eq!(t.store.list_allow_rules(Viewer::All).unwrap().len(), 0);
}

#[tokio::test]
async fn a_change_while_the_password_is_typed_voids_the_approval() {
    let t = Tree::new();
    let id = t.event(UNIT, 0, None, false);
    let database = t.database.clone();
    let mut asked = fake(true);
    asked.meanwhile = Some(Box::new(move || {
        let store = Store::open(&database).unwrap();
        let mut e = store.get_event(1, Viewer::All).unwrap().unwrap().record;
        e.detail_json = r#"{"blake3":"later"}"#.into();
        store.update_open_event(1, &e).unwrap();
    }));
    assert_eq!(id, 1);
    let e = t.allow(ADMIN, &asked, id, "once").await.unwrap_err();
    assert!(e.to_string().contains("changed after the request"), "{e}");
    assert_eq!(t.state(id), "new");
}

#[tokio::test]
async fn once_is_spent_and_a_swapped_binary_prompts_again() {
    let t = Tree::new();
    let id = t.event(UNIT, 0, Some("/usr/bin/tool"), true);
    assert!(t.allow(ADMIN, &fake(true), id, "once").await.unwrap());
    let key = t.key(UNIT, 0);
    assert!(t.store.consume_allow_rule(&key, 2).unwrap().is_some());
    assert!(t.store.consume_allow_rule(&key, 3).unwrap().is_none());
    // A refused write is not accepted as content.
    assert_eq!(t.store.baseline_hash(UNIT).unwrap(), None);

    let id = t.event(UNIT, 0, Some("/usr/bin/tool"), true);
    assert!(t.allow(ADMIN, &fake(true), id, "always").await.unwrap());
    assert!(t.store.find_allow_rule(&t.key(UNIT, 0)).unwrap().is_some());
    fs::write(t.dir.join("usr/bin/tool"), "tool v2").unwrap();
    assert!(t.store.find_allow_rule(&t.key(UNIT, 0)).unwrap().is_none());
}

#[tokio::test]
async fn what_cannot_be_done_is_said_before_anyone_is_asked() {
    let t = Tree::new();
    let yes = fake(true);
    let found = t.event(UNIT, 0, None, false);
    let unknown_writer = t.event(UNIT, 0, None, true);
    for (id, scope) in [
        (found, "always"),
        (found, "sometimes"),
        (unknown_writer, "once"),
    ] {
        let e = t.allow(ADMIN, &yes, id, scope).await.unwrap_err();
        assert!(matches!(e, ContractError::InvalidArgument(_)), "{e}");
    }
    assert_eq!(yes.asked.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn repeated_requests_share_one_prompt() {
    let t = Tree::new();
    let id = t.event(UNIT, 0, None, false);
    for answer in [false, true] {
        let asked = fake(answer);
        let pending = Pending::default();
        let request = Request {
            roots: &t.roots,
            database: &t.database,
            caller: ADMIN,
            sender: ":1.1",
            authority: &asked,
            acting: &t.acting,
        };
        let (a, b) = tokio::join!(
            allow(&request, &pending, id, "once"),
            allow(&request, &pending, id, "once")
        );
        assert_eq!(asked.asked.lock().unwrap().len(), 1);
        assert_eq!((a.is_ok(), b.is_ok()), (answer, answer));
    }
}

#[tokio::test]
async fn a_broker_is_only_allowed_once() {
    // T01: it writes for whoever asks it.
    let t = Tree::new();
    fs::write(t.dir.join("usr/bin/systemd"), "manager").unwrap();
    let id = t.event(UNIT, 0, Some("/usr/bin/systemd"), true);
    let yes = fake(true);
    let e = t.allow(ADMIN, &yes, id, "always").await.unwrap_err();
    assert!(e.to_string().contains("allowed once"), "{e}");
    assert!(t.allow(ADMIN, &yes, id, "once").await.unwrap());
}

#[tokio::test]
async fn an_interpreter_is_only_allowed_once() {
    // T06: it runs whatever script it is given.
    let t = Tree::new();
    fs::write(t.dir.join("usr/bin/bash"), "shell").unwrap();
    let id = t.event(UNIT, 0, Some("/usr/bin/bash"), true);
    let yes = fake(true);
    let e = t.allow(ADMIN, &yes, id, "always").await.unwrap_err();
    assert!(e.to_string().contains("allowed once"), "{e}");
    assert_eq!(yes.asked.lock().unwrap().len(), 0);
    assert!(t.allow(ADMIN, &yes, id, "once").await.unwrap());
}
