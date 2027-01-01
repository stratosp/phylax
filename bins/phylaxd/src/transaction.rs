//! The pacman transaction window (ADR 0005 §1, ADR 0008; threats T09, T10).
//!
//! `BeginTransaction` notes what is installed. `EndTransaction` compares, so the daemon knows
//! which packages were part of the transaction and whether any of them ran scripts Phylax
//! does not trust. The monitor then judges what changed in between.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use phylax_core::roots::Roots;
use phylax_pkgtrust::transaction::installed;
use phylax_pkgtrust::{PackageRef, SyncDatabases};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::bpf::refresh::Refresh;
use crate::monitor::{Monitor, Notice};

/// Where what was installed at the start is kept, so that a restart can finish the job.
const STATE_FILE: &str = "transaction.json";

/// What was installed when the window opened.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Before {
    /// Name to record stamp.
    packages: HashMap<String, String>,
    /// Packages with scripts that were not trusted then: they matter if removed.
    suspects: HashSet<String>,
}

/// What a finished transaction did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Transaction {
    /// Packages installed, upgraded, reinstalled or removed.
    pub members: HashSet<String>,
    /// Those whose scripts or hooks may have run and are not trusted, sorted.
    pub suspects: Vec<String>,
}

/// Whether `name`'s scripts are trusted. Without the repository lists nothing is.
fn trusted(sync: Option<&SyncDatabases>, name: &str, version: &str) -> bool {
    sync.is_some_and(|s| {
        s.scriptlets_trusted(&PackageRef {
            name: name.to_owned(),
            version: version.to_owned(),
        })
    })
}

fn sync_databases(roots: &Roots) -> Option<SyncDatabases> {
    SyncDatabases::load(roots)
        .map_err(|e| warn!("no repository lists, so no package is trusted: {e}"))
        .ok()
}

fn stamp(s: (i64, i64, u64)) -> String {
    format!("{}.{}.{}", s.0, s.1, s.2)
}

impl Before {
    /// Notes what is installed now.
    pub fn take(roots: &Roots) -> std::io::Result<Self> {
        let sync = sync_databases(roots);
        let mut before = Self::default();
        for p in installed(roots)? {
            if p.runs_scripts && !trusted(sync.as_ref(), &p.name, &p.version) {
                before.suspects.insert(p.name.clone());
            }
            before.packages.insert(p.name, stamp(p.stamp));
        }
        Ok(before)
    }

    /// Writes it under `state_dir`.
    pub fn save(&self, state_dir: &Path) -> std::io::Result<()> {
        let json = serde_json::json!({ "packages": self.packages, "suspects": self.suspects });
        fs::write(state_dir.join(STATE_FILE), json.to_string())
    }

    /// Reads it back; `None` if it is missing or damaged.
    pub fn load(state_dir: &Path) -> Option<Self> {
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(state_dir.join(STATE_FILE)).ok()?).ok()?;
        let text = |v: &serde_json::Value| v.as_str().map(str::to_owned);
        Some(Self {
            packages: json["packages"]
                .as_object()?
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), text(v)?)))
                .collect(),
            suspects: json["suspects"]
                .as_array()?
                .iter()
                .filter_map(text)
                .collect(),
        })
    }

    /// Compares with what is installed now.
    pub fn finish(&self, roots: &Roots) -> std::io::Result<Transaction> {
        let sync = sync_databases(roots);
        let after = installed(roots)?;
        let mut done = Transaction::default();
        let mut suspects = HashSet::new();
        for p in &after {
            let changed = self.packages.get(&p.name) != Some(&stamp(p.stamp));
            if changed {
                done.members.insert(p.name.clone());
            }
            // A hook of any installed package can run in this transaction.
            if (p.ships_hooks || (changed && p.runs_scripts))
                && !trusted(sync.as_ref(), &p.name, &p.version)
            {
                suspects.insert(p.name.clone());
            }
        }
        let present: HashSet<&str> = after.iter().map(|p| p.name.as_str()).collect();
        for name in self
            .packages
            .keys()
            .filter(|n| !present.contains(n.as_str()))
        {
            done.members.insert(name.clone());
            if self.suspects.contains(name) {
                suspects.insert(name.clone());
            }
        }
        done.suspects = suspects.into_iter().collect();
        done.suspects.sort();
        Ok(done)
    }
}

/// Removes the saved state.
pub fn forget(state_dir: &Path) {
    let _ = fs::remove_file(state_dir.join(STATE_FILE));
}

/// Whether the process asking is `pacman` running an alpm hook (T09): it and its parent run
/// as `uid`, its parent is called `pacman` (hooks are run directly, a scriptlet through a
/// shell), and pacman's lock is held.
///
/// The name is all the parent is checked by. Reading its executable needs `CAP_SYS_PTRACE`,
/// which the daemon does not have; a process running as root can therefore pose as pacman.
pub fn from_pacman_hook(roots: &Roots, pid: u32, uid: u32) -> bool {
    let status = |pid: u32| fs::read_to_string(roots.proc.join(format!("{pid}/status"))).ok();
    let field = |status: &str, key: &str, n: usize| -> Option<u32> {
        let line = status.lines().find_map(|l| l.strip_prefix(key))?;
        line.split_whitespace().nth(n)?.parse().ok()
    };
    let Some(parent) = status(pid)
        .filter(|s| field(s, "Uid:", 1) == Some(uid))
        .and_then(|s| field(&s, "PPid:", 0))
    else {
        return false;
    };
    let comm = fs::read_to_string(roots.proc.join(format!("{parent}/comm")));
    status(parent).is_some_and(|s| field(&s, "Uid:", 1) == Some(uid))
        && comm.is_ok_and(|c| c.trim_end() == "pacman")
        && roots.var.join("lib/pacman/db.lck").exists()
}

/// Tells the kernel programs that the window is open. They load on another thread, maybe
/// after a transaction began, and `BeginTransaction` must not return before they know: so the
/// state is kept here and written straight to them.
#[derive(Default)]
pub struct PacmanGate(Mutex<GateState>);

#[derive(Default)]
struct GateState {
    open: bool,
    switch: Option<Box<dyn FnMut(bool) + Send>>,
}

impl PacmanGate {
    /// Opens or closes the window.
    pub fn set(&self, open: bool) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.open = open;
        if let Some(switch) = &mut state.switch {
            switch(open);
        }
    }

    /// Whether the window is open.
    pub fn is_open(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).open
    }

    /// Hands over the way to tell the programs, and tells them how things stand.
    pub fn connect(&self, mut switch: impl FnMut(bool) + Send + 'static) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        switch(state.open);
        state.switch = Some(Box::new(switch));
    }
}

/// Opens and closes the window on the monitor, and closes it if nobody does.
pub struct Window {
    monitor: Arc<Mutex<Monitor>>,
    notices: mpsc::Sender<Notice>,
    refresh: std::sync::mpsc::Sender<Refresh>,
    gate: Arc<PacmanGate>,
    timeout: Duration,
}

impl Window {
    pub fn new(
        monitor: Arc<Mutex<Monitor>>,
        notices: mpsc::Sender<Notice>,
        refresh: std::sync::mpsc::Sender<Refresh>,
        gate: Arc<PacmanGate>,
        timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            monitor,
            notices,
            refresh,
            gate,
            timeout,
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Monitor) -> T) -> T {
        f(&mut self.monitor.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn announce(&self, found: Vec<Notice>) {
        for n in found {
            // A full channel only loses the announcement; the event is stored.
            let _ = self.notices.try_send(n);
        }
    }

    /// Asks for the kernel maps to be brought up to date, if the programs are loaded.
    pub fn refresh(&self, what: Refresh) {
        let _ = self.refresh.send(what);
    }

    /// Opens a window. Must be called inside the runtime.
    pub fn begin(self: &Arc<Self>, now: u64) -> Result<(), String> {
        let (id, found) = self.with(|m| m.begin(now))?;
        self.gate.set(true);
        self.announce(found);
        info!("pacman transaction window opened");
        self.expire_after(id, self.timeout);
        Ok(())
    }

    /// Closes the window. False if none was open.
    pub fn end(&self, now: u64) -> bool {
        // Closed first, whatever the monitor says.
        self.gate.set(false);
        match self.with(|m| m.end(now)) {
            Some(found) => {
                self.announce(found);
                info!("pacman transaction window closed");
                self.refresh(Refresh::All);
                true
            }
            None => false,
        }
    }

    /// Closes window `id` after `delay`, if it is still the open one. A timer, not polling.
    pub fn expire_after(self: &Arc<Self>, id: i64, delay: Duration) {
        let window = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let now = crate::now();
            if let Some(found) = window.with(|m| m.expire(id, now)) {
                window.gate.set(false);
                warn!("pacman transaction window timed out; judging what changed as usual");
                window.announce(found);
                window.refresh(Refresh::All);
            }
        });
    }

    /// The window a restart found open, with the time it has left.
    pub fn resume(self: &Arc<Self>, now: u64) {
        if let Some((id, opened)) = self.with(|m| m.open_window()) {
            self.gate.set(true);
            let left = (opened + self.timeout.as_secs()).saturating_sub(now);
            self.expire_after(id, Duration::from_secs(left));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phylax_core::config::Watch;

    /// A fake `/proc` and `/var`: process 30 is the caller, 20 its parent.
    fn proc_tree(tag: &str, parent: &str, parent_uid: u32, locked: bool) -> Roots {
        let dir = std::env::temp_dir().join(format!("phylax-hook-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let roots = Roots::under(&dir);
        for (pid, ppid, uid) in [(30, 20, 0), (20, 1, parent_uid)] {
            let p = roots.proc.join(pid.to_string());
            fs::create_dir_all(&p).unwrap();
            fs::write(
                p.join("status"),
                format!("Name:\tx\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
        }
        fs::write(roots.proc.join("20/comm"), format!("{parent}\n")).unwrap();
        fs::create_dir_all(roots.var.join("lib/pacman")).unwrap();
        if locked {
            fs::write(roots.var.join("lib/pacman/db.lck"), "").unwrap();
        }
        roots
    }

    /// What the kernel programs were told, in order.
    fn recorder() -> (Arc<Mutex<Vec<bool>>>, impl FnMut(bool) + Send) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let writer = told.clone();
        (told, move |open| writer.lock().unwrap().push(open))
    }

    fn window(tag: &str, timeout: Duration) -> (Arc<Window>, Arc<Mutex<Vec<bool>>>) {
        let dir = std::env::temp_dir().join(format!("phylax-window-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let roots = Roots::under(&dir);
        fs::create_dir_all(roots.etc.clone()).unwrap();
        fs::write(roots.etc.join("passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::create_dir_all(roots.var.join("lib/pacman/local")).unwrap();
        fs::create_dir_all(dir.join("state")).unwrap();
        let (monitor, _) = Monitor::new(&roots, &Watch::default(), &dir.join("state")).unwrap();
        let gate = Arc::new(PacmanGate::default());
        let (told, switch) = recorder();
        gate.connect(switch);
        let (notices, _) = mpsc::channel(8);
        let (refresh, _) = std::sync::mpsc::channel();
        let window = Window::new(
            Arc::new(Mutex::new(monitor)),
            notices,
            refresh,
            gate,
            timeout,
        );
        (window, told)
    }

    #[tokio::test(start_paused = true)]
    async fn the_kernel_is_told_before_begin_returns_and_again_at_the_end() {
        // T09: issue #131.
        let (window, told) = window("end", Duration::from_secs(600));
        window.begin(100).unwrap();
        assert_eq!(*told.lock().unwrap(), [false, true]);
        assert!(window.end(101));
        assert_eq!(*told.lock().unwrap(), [false, true, false]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_nobody_closes_is_closed_in_the_kernel_too() {
        let (window, told) = window("timeout", Duration::from_secs(600));
        window.begin(100).unwrap();
        tokio::time::sleep(Duration::from_secs(601)).await;
        assert_eq!(told.lock().unwrap().last(), Some(&false));
    }

    #[test]
    fn programs_loaded_during_a_transaction_learn_that_it_is_open() {
        let gate = PacmanGate::default();
        gate.set(true);
        assert!(gate.is_open());
        let (told, switch) = recorder();
        gate.connect(switch);
        assert_eq!(*told.lock().unwrap(), [true]);
    }

    #[test]
    fn only_a_child_of_a_running_pacman_is_a_hook() {
        let ok = proc_tree("ok", "pacman", 0, true);
        assert!(from_pacman_hook(&ok, 30, 0));
        assert!(!from_pacman_hook(&ok, 30, 1000), "another user");
        assert!(!from_pacman_hook(&ok, 99, 0), "no such process");
        // A scriptlet's shell, a script, an AUR helper calling directly.
        for parent in ["sh", "bash", "paru", "pacman-fake"] {
            assert!(!from_pacman_hook(
                &proc_tree("parent", parent, 0, true),
                30,
                0
            ));
        }
        assert!(!from_pacman_hook(
            &proc_tree("uid", "pacman", 1000, true),
            30,
            0
        ));
        assert!(!from_pacman_hook(
            &proc_tree("lock", "pacman", 0, false),
            30,
            0
        ));
    }
}
