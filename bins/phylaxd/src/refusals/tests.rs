use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU32, Ordering};

use phylax_bpf_abi::{Event as Record, FileId};
use phylax_store::{Event, EventQuery, Viewer};

use super::*;

const DIR: (u32, u64) = (35, 100);
const PRELOAD: (u32, u64) = (35, 200);

struct Tree {
    base: PathBuf,
    uid: u32,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "phylax-refusals-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        for dir in ["etc", "home/alice", "root", "var/lib/phylax", "tmp", "proc"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }
        let meta = fs::metadata(base.join("home/alice")).unwrap();
        let uid = meta.uid();
        fs::write(
            base.join("etc/passwd"),
            format!("alice:x:{uid}:{uid}::/home/alice:/bin/sh\n"),
        )
        .unwrap();
        Self { base, uid }
    }

    fn roots(&self) -> Roots {
        Roots::under(&self.base)
    }

    fn state(&self) -> PathBuf {
        self.base.join("var/lib/phylax")
    }

    fn recorder(&self) -> Recorder {
        Recorder::open(&self.roots(), &self.state()).unwrap()
    }

    fn events(&self) -> Vec<Event> {
        let store = Store::open(self.state().join("state.db")).unwrap();
        let query = EventQuery {
            limit: 1000,
            ..EventQuery::default()
        };
        store.list_events(Viewer::All, &query).unwrap()
    }
}

fn places() -> Locations {
    let mut places = Locations::default();
    places.replace(BTreeMap::from([
        (DIR, "/etc/systemd/system".to_owned()),
        (PRELOAD, "/etc/ld.so.preload".to_owned()),
    ]));
    places
}

fn record(outcome: u8, hook_id: u8, target: (u32, u64), name: &str) -> Record {
    let mut bytes = [0u8; 64];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    Record {
        ts_ns: 1,
        pid: 500,
        tgid: 500,
        uid: 1000,
        hook: hook_id,
        verdict: outcome,
        tier: 1,
        flags: 0,
        watch_id: 3,
        target_dev: target.0,
        target_ino: target.1,
        culprit: FileId {
            dev: 35,
            ino: 9000,
            ..FileId::default()
        },
        name_len: u8::try_from(name.len()).unwrap(),
        culprit_kind: culprit_kind::SCRIPT,
        depth: 0,
        pad1: [0; 5],
        name: bytes,
    }
}

fn audit(name: &str) -> Record {
    record(verdict::AUDIT_WOULD_REFUSE, hook::INODE_CREATE, DIR, name)
}

fn seen<'a>(record: &'a Record, name: &'a str, attempts: u64) -> Seen<'a> {
    Seen {
        record,
        exec_name: Some(name),
        attempts: Some(attempts),
    }
}

#[test]
fn a_would_be_refusal_names_the_program_and_offers_no_action() {
    // T20: the program's own path is quoted, and it is said to be from no package.
    let t = Tree::new();
    let r = audit("x.service");
    let notice = t
        .recorder()
        .record(seen(&r, "/tmp/x/evil.sh", 1), &places(), 1000);
    assert_eq!(notice, None, "nothing was stopped, so nothing is announced");
    let events = t.events();
    let e = &events[0].record;
    assert_eq!(
        e.summary,
        "Would have been blocked: “/tmp/x/evil.sh” (not from any package) tried to create \
         “/etc/systemd/system/x.service”."
    );
    assert_eq!(e.path, "/etc/systemd/system/x.service");
    assert_eq!(e.program.as_deref(), Some("/tmp/x/evil.sh"));
    assert_eq!(
        (e.kind.as_str(), e.state.as_str(), e.blocked, e.uid),
        ("audit", "observed", false, Some(0))
    );
}

#[test]
fn fifty_attempts_are_one_event_with_a_count_of_fifty() {
    // T17, T19. The kernel sends one record and counts the other forty-nine.
    let t = Tree::new();
    let mut recorder = t.recorder();
    let r = audit("x.service");
    recorder.record(seen(&r, "/tmp/evil.sh", 1), &places(), 1000);
    recorder.recount(&counter_key(&r), 50);
    let events = t.events();
    assert_eq!(events.len(), 1);
    assert!(
        events[0]
            .record
            .summary
            .starts_with("Would have been blocked (50 times): ")
    );
    // The next second's record, then another quiet spell.
    recorder.record(seen(&r, "/tmp/evil.sh", 51), &places(), 1001);
    recorder.recount(&counter_key(&r), 60);
    recorder.recount(&counter_key(&r), 60);
    let events = t.events();
    assert_eq!(events.len(), 1);
    assert!(
        events[0].record.detail_json.contains("\"attempts\":60"),
        "{events:?}"
    );
}

#[test]
fn another_program_or_another_path_is_another_event() {
    let t = Tree::new();
    let mut recorder = t.recorder();
    let (a, b) = (audit("a.service"), audit("b.service"));
    recorder.record(seen(&a, "/tmp/one", 1), &places(), 1000);
    recorder.record(seen(&b, "/tmp/one", 2), &places(), 1000);
    recorder.record(seen(&a, "/tmp/two", 3), &places(), 1000);
    assert_eq!(t.events().len(), 3);
}

#[test]
fn a_flood_of_different_paths_is_bounded() {
    // T17: the database and what is remembered stop growing.
    let t = Tree::new();
    let mut recorder = t.recorder();
    for i in 0..2000_u32 {
        let r = audit(&format!("{i}.service"));
        recorder.record(seen(&r, "/tmp/evil", u64::from(i) + 1), &places(), 1000);
    }
    assert_eq!(t.events().len(), NEW_PER_HOUR as usize);
    assert!(recorder.open.len() <= REMEMBERED);
    assert!(recorder.counted.len() <= REMEMBERED);
    // An hour on, new things are recorded again.
    let r = audit("later.service");
    recorder.record(seen(&r, "/tmp/evil", 5000), &places(), 1000 + 3600);
    assert_eq!(t.events().len(), NEW_PER_HOUR as usize + 1);
}

#[test]
fn a_refusal_in_a_home_waits_for_its_owner_and_knows_the_program_again() {
    let t = Tree::new();
    let program = t.base.join("tmp/evil");
    fs::write(&program, b"inert").unwrap();
    let mut places = places();
    let autostart = (35, 300);
    places.replace(BTreeMap::from([(
        autostart,
        "/home/alice/.config/autostart".to_owned(),
    )]));
    let mut recorder = t.recorder();
    let r = record(verdict::REFUSED, hook::INODE_CREATE, autostart, "x.desktop");
    let notice = recorder.record(seen(&r, "/tmp/evil", 1), &places, 1000);
    assert!(notice.is_some());
    let events = t.events();
    let e = &events[0].record;
    assert_eq!(
        (e.kind.as_str(), e.state.as_str(), e.blocked, e.uid),
        ("blocked", "new", true, Some(t.uid))
    );
    assert!(e.summary.starts_with("Blocked: "), "{}", e.summary);
    let hash = blake3::hash(b"inert").to_hex().to_string();
    assert!(e.detail_json.contains(&hash), "{}", e.detail_json);
    let store = Store::open(t.state().join("state.db")).unwrap();
    // Alice is not logged in (no run/user/<uid>). Root's files are never pending.
    let expected = usize::from(t.uid != 0);
    assert_eq!(store.list_pending(Viewer::All).unwrap().len(), expected);
}

#[test]
fn what_was_allowed_is_not_an_event() {
    let t = Tree::new();
    let mut recorder = t.recorder();
    for outcome in [verdict::ALLOWED_BY_RULE, verdict::ALLOWED_PACMAN] {
        let r = record(outcome, hook::INODE_CREATE, DIR, "x.service");
        recorder.record(seen(&r, "/usr/bin/pacman", 1), &places(), 1000);
    }
    assert_eq!(t.events().len(), 0);
}

#[test]
fn a_trusted_program_stopped_at_a_critical_file_is_not_called_untrusted() {
    // Issue #134: the reason is the file, not the program.
    let critical = |name| {
        let mut r = audit(name);
        r.flags = flags::CRITICAL;
        r.culprit_kind = culprit_kind::NONE;
        r
    };
    let t = Tree::new();
    let r = critical("sudoers");
    t.recorder()
        .record(seen(&r, "/usr/bin/visudo", 1), &places(), 1000);
    assert_eq!(
        t.events()[0].record.summary,
        "Would have been blocked: “/usr/bin/visudo” tried to create \
         “/etc/systemd/system/sudoers”, which only the package manager may change."
    );

    let t = Tree::new();
    let r = critical("sudoers");
    let unnamed = Seen {
        record: &r,
        exec_name: None,
        attempts: None,
    };
    t.recorder().record(unnamed, &places(), 1000);
    let summary = &t.events()[0].record.summary;
    assert!(
        summary.starts_with("Would have been blocked: a trusted program tried to create "),
        "{summary}"
    );
}

#[test]
fn a_broker_stopped_for_a_link_is_not_called_untrusted() {
    // Issue #81: the reason is where the link points, not the program.
    let t = Tree::new();
    let mut r = record(
        verdict::AUDIT_WOULD_REFUSE,
        hook::INODE_SYMLINK,
        DIR,
        "x.service",
    );
    r.culprit_kind = culprit_kind::BROKER;
    t.recorder()
        .record(seen(&r, "/usr/lib/systemd/systemd", 1), &places(), 1000);
    assert_eq!(
        t.events()[0].record.summary,
        "Would have been blocked: “/usr/lib/systemd/systemd” tried to create \
         “/etc/systemd/system/x.service”, as a link to a file that no package ships."
    );
}

#[test]
fn an_unnamed_program_is_said_to_be_unknown() {
    let t = Tree::new();
    let r = audit("x.service");
    let unnamed = Seen {
        record: &r,
        exec_name: None,
        attempts: None,
    };
    t.recorder().record(unnamed, &places(), 1000);
    let e = &t.events()[0].record;
    assert_eq!(e.program, None);
    assert!(
        e.summary.contains("a program that could not be identified"),
        "{}",
        e.summary
    );
}

#[test]
fn a_name_with_control_characters_cannot_dress_up_the_sentence() {
    // T20
    let t = Tree::new();
    let r = audit("x.service");
    t.recorder()
        .record(seen(&r, "/tmp/\u{202e}fdp.sh\nAllowed", 1), &places(), 1000);
    let summary = &t.events()[0].record.summary;
    assert!(
        !summary.contains('\u{202e}') && !summary.contains('\n'),
        "{summary:?}"
    );
}

#[test]
fn paths_are_built_from_the_identity_and_say_when_something_is_left_out() {
    let places = places();
    let own = record(verdict::REFUSED, hook::FILE_OPEN, PRELOAD, "ld.so.preload");
    assert_eq!(places.target(&own), "/etc/ld.so.preload");
    assert_eq!(
        places.target(&audit("a.service")),
        "/etc/systemd/system/a.service"
    );
    let mut deep = audit("x.conf");
    deep.depth = 1;
    assert_eq!(places.target(&deep), "/etc/systemd/system/…/x.conf");
    let unknown = record(verdict::REFUSED, hook::FILE_OPEN, (1, 1), "thing");
    assert_eq!(places.target(&unknown), "thing");
}

#[test]
fn a_location_replaced_just_before_its_record_is_still_known() {
    let mut places = places();
    places.replace(BTreeMap::new());
    assert_eq!(places.target(&audit("a")), "/etc/systemd/system/a");
}

#[test]
fn an_old_program_is_named_from_a_command_line_only_if_it_is_that_very_file() {
    // T02: an argument that names a different file is not believed.
    let t = Tree::new();
    fs::write(t.base.join("tmp/evil"), b"x").unwrap();
    fs::write(t.base.join("tmp/innocent"), b"x").unwrap();
    let ino = fs::metadata(t.base.join("tmp/evil")).unwrap().ino();
    let proc = |pid: u32, cmdline: &[u8], parent: u32| {
        let dir = t.base.join(format!("proc/{pid}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cmdline"), cmdline).unwrap();
        fs::write(dir.join("stat"), format!("{pid} (a b) S {parent} 1 1")).unwrap();
    };
    fs::create_dir_all(t.base.join("proc/self")).unwrap();
    fs::write(
        t.base.join("proc/self/mountinfo"),
        "1 0 0:35 / / rw - ext4 x rw\n",
    )
    .unwrap();
    proc(500, b"/tmp/innocent\0--flag\0", 400);
    proc(400, b"/bin/sh\0/tmp/evil\0", 1);
    assert_eq!(
        path_from_proc(&t.roots(), 500, 35, ino).as_deref(),
        Some("/tmp/evil")
    );
    assert_eq!(path_from_proc(&t.roots(), 500, 36, ino), None);
    assert_eq!(path_from_proc(&t.roots(), 999, 35, ino), None);
}
