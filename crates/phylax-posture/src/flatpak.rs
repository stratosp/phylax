//! Flatpak apps that can see the whole home folder or the host filesystem, from the apps'
//! `metadata` files and the overrides that adjust them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use phylax_core::Status;

use crate::text::{printable, shell_quote};
use crate::users::{Home, homes};
use crate::{Check, CheckResult, Context, Reference, Strategy};

const ID: &str = "flatpak";
const TITLE: &str = "Flatpak app access";

/// The Flatpak posture check.
#[derive(Debug, Clone, Copy)]
pub struct Flatpak;

impl Check for Flatpak {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[
            Reference::Ism("ISM-1470"),
            Reference::EssentialEight(Strategy::UserApplicationHardening),
        ]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

/// Locations whose access lets an app see everything or nearly everything.
const BROAD: [&str; 4] = ["home", "host", "host-os", "host-etc"];
/// The most of a metadata or override file that is read.
const MAX_READ: u64 = 64 * 1024;
/// How many apps the one-line summary names before saying "and N more".
const SUMMARY_LIMIT: usize = 5;

/// One installed app and where its own `metadata` came from.
struct App {
    id: String,
    metadata: String,
    /// `None` for a system-wide install; otherwise the user whose install it is.
    owner: Option<usize>,
}

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let (root, users) = homes(ctx)?;
    let mut all_homes = vec![root];
    all_homes.extend(users);
    // Index 0 is root; ordinary users follow. System-wide apps are judged for the ordinary
    // users (root's own overrides are not applied to them).

    let system = ctx.roots.var.join("lib/flatpak");
    let installed = ctx.roots.usr.join("bin/flatpak").exists()
        || system.is_dir()
        || all_homes.iter().any(|h| user_data(h).is_dir());
    if !installed {
        return Ok(CheckResult::new(
            ID,
            TITLE,
            Status::Info,
            "Flatpak is not installed.",
            "Neither the flatpak command nor a Flatpak data directory was found.",
        ));
    }

    let mut apps = installed_apps(&system, None)?;
    for (i, home) in all_homes.iter().enumerate() {
        apps.extend(installed_apps(&user_data(home), Some(i))?);
    }
    if apps.is_empty() {
        return Ok(CheckResult::new(
            ID,
            TITLE,
            Status::Green,
            "No Flatpak apps are installed.",
            "Flatpak is installed but has no apps.",
        ));
    }

    let env = Env {
        system_global: overrides(&system, "global")?,
        system,
        homes: all_homes,
    };

    // app id -> broad access it ends up with (the value is "read-only")
    let mut flagged: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    for app in &apps {
        for (location, read_only) in access_for(app, &env)?.into_iter().flatten() {
            if BROAD.contains(&location.as_str()) {
                let entry = flagged.entry(app.id.clone()).or_default();
                // Across users and installs, read-write wins over read-only.
                let ro = entry.entry(location).or_insert(read_only);
                *ro = *ro && read_only;
            }
        }
    }
    Ok(report(&flagged, apps.len()))
}

/// Where Flatpak's data lives on this system.
struct Env {
    /// `<var>/lib/flatpak`.
    system: PathBuf,
    /// Root first, then ordinary users.
    homes: Vec<Home>,
    /// The system-wide `global` override.
    system_global: Vec<String>,
}

fn user_data(home: &Home) -> PathBuf {
    home.real.join(".local/share/flatpak")
}

/// The `filesystems=` entries of the override named `id` under `<dir>/overrides`.
fn overrides(dir: &Path, id: &str) -> Result<Vec<String>, io::Error> {
    Ok(filesystems(&read_or_empty(
        &dir.join("overrides").join(id),
    )?))
}

/// The broad access `app` ends up with: one result per user it must be judged for.
///
/// A user's own install gets that user's overrides. A system-wide app gets the system
/// overrides and then, for each ordinary user, that user's overrides (or, on a system with
/// no ordinary users, just the system ones).
fn access_for(app: &App, env: &Env) -> Result<Vec<BTreeMap<String, bool>>, io::Error> {
    let own = filesystems(&app.metadata);
    if let Some(i) = app.owner {
        let data = user_data(&env.homes[i]);
        return Ok(vec![access(&[
            own,
            overrides(&data, "global")?,
            overrides(&data, &app.id)?,
        ])]);
    }
    let system_layers = vec![
        own,
        env.system_global.clone(),
        overrides(&env.system, &app.id)?,
    ];
    if env.homes.len() == 1 {
        return Ok(vec![access(&system_layers)]);
    }
    let mut found = Vec::new();
    for home in &env.homes[1..] {
        let data = user_data(home);
        let mut layers = system_layers.clone();
        layers.push(overrides(&data, "global")?);
        layers.push(overrides(&data, &app.id)?);
        found.push(access(&layers));
    }
    Ok(found)
}

/// The result for the apps in `flagged` (all of which have broad access), out of `checked`.
fn report(flagged: &BTreeMap<String, BTreeMap<String, bool>>, checked: usize) -> CheckResult {
    if flagged.is_empty() {
        return CheckResult::new(
            ID,
            TITLE,
            Status::Green,
            "No Flatpak app can see all your files.",
            format!("Checked {checked} Flatpak app(s), including their overrides."),
        );
    }

    let describe = |(id, perms): (&String, &BTreeMap<String, bool>)| {
        let list: Vec<String> = perms.iter().map(|(l, ro)| show(l, *ro)).collect();
        format!("{id} ({})", list.join(", "))
    };
    let count = flagged.len();
    let shown: Vec<String> = flagged.iter().take(SUMMARY_LIMIT).map(describe).collect();
    let mut summary = format!(
        "{count} Flatpak app{} can see your whole home folder or the host system: {}",
        if count == 1 { "" } else { "s" },
        shown.join(", ")
    );
    if count > shown.len() {
        let _ = write!(summary, " and {} more", count - shown.len());
    }
    summary.push('.');

    let all: Vec<String> = flagged.iter().map(describe).collect();
    let detail = format!(
        "Apps with broad file access, after their overrides: {}. `home` is your whole home \
         folder, `host` the whole filesystem, `host-os` and `host-etc` system files; `:ro` is \
         read-only.",
        all.join("; ")
    );
    let (first, perms) = flagged
        .iter()
        .next()
        .map_or_else(Default::default, |(id, p)| (id.clone(), p.clone()));
    let location = perms.keys().next().cloned().unwrap_or_default();
    CheckResult::new(ID, TITLE, Status::Amber, summary, detail).with_fix(format!(
        "If an app does not need this, remove it, for example: flatpak override --user \
         --nofilesystem={location} {} (Phylax changes nothing itself).",
        shell_quote(&first)
    ))
}

/// The apps in `<data>/app/*` that have a current, active deployment. An app without one
/// (a half-removed install) is skipped.
fn installed_apps(data: &Path, owner: Option<usize>) -> Result<Vec<App>, io::Error> {
    let mut ids: Vec<_> = match fs::read_dir(data.join("app")) {
        Ok(entries) => entries.flatten().collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    ids.sort_by_key(fs::DirEntry::file_name);
    let mut apps = Vec::new();
    for entry in ids {
        let metadata = entry.path().join("current/active/metadata");
        match read_capped(&metadata) {
            Ok(text) => apps.push(App {
                id: printable(&entry.file_name().to_string_lossy()),
                metadata: text,
                owner,
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(apps)
}

fn read_capped(path: &Path) -> Result<String, io::Error> {
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_READ).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Like [`read_capped`], but a file that does not exist is an empty file.
fn read_or_empty(path: &Path) -> Result<String, io::Error> {
    match read_capped(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

/// The entries of `filesystems=` in the `[Context]` group of a keyfile.
fn filesystems(keyfile: &str) -> Vec<String> {
    let mut in_context = false;
    let mut entries = Vec::new();
    for line in keyfile.lines().map(str::trim) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_context = line == "[Context]";
            continue;
        }
        if !in_context {
            continue;
        }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "filesystems"
        {
            // The last `filesystems=` line in the group wins.
            entries = value
                .split(';')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    entries
}

/// Applies `layers` of `filesystems=` entries in order: a later entry replaces an earlier
/// one for the same location, and `!location` removes it. Returns the broad locations left
/// and whether each is read-only.
fn access(layers: &[Vec<String>]) -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    for entry in layers.iter().flatten() {
        let (negated, rest) = entry
            .strip_prefix('!')
            .map_or((false, entry.as_str()), |r| (true, r));
        let (path, mode) = rest
            .rsplit_once(':')
            .filter(|(_, m)| ["ro", "rw", "create"].contains(m))
            .map_or((rest, ""), |(p, m)| (p, m));
        let location = if path == "~" { "home" } else { path };
        if !BROAD.contains(&location) {
            continue;
        }
        if negated {
            map.remove(location);
        } else {
            map.insert(location.to_string(), mode == "ro");
        }
    }
    map
}

/// [`access`] as display strings, sorted: `home`, `host:ro`.
#[cfg(test)]
fn broad_access(layers: &[Vec<String>]) -> Vec<String> {
    access(layers)
        .into_iter()
        .map(|(l, ro)| show(&l, ro))
        .collect()
}

fn show(location: &str, read_only: bool) -> String {
    if read_only {
        format!("{location}:ro")
    } else {
        location.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    fn run(case: &str) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/flatpak")
            .join(case);
        Flatpak.run(&Context::new(Roots::under(&base), Config::default()))
    }

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn the_keyfile_parser_reads_only_the_context_group() {
        let text = "# a comment\n[Application]\nfilesystems=ignored;\n\n[Context]\nshared=network;\n\
                    filesystems = host; !home ;xdg-download:ro;\n[Session Bus Policy]\nfilesystems=also-ignored;\n";
        assert_eq!(
            filesystems(text),
            list(&["host", "!home", "xdg-download:ro"])
        );
        assert_eq!(
            filesystems("[Context]\nshared=network;\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            filesystems("filesystems=home;\n"),
            Vec::<String>::new(),
            "no group"
        );
        assert_eq!(filesystems(""), Vec::<String>::new());
        assert_eq!(
            filesystems("[Context\nfilesystems=home;\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn later_entries_replace_earlier_ones() {
        assert_eq!(broad_access(&[list(&["home"])]), list(&["home"]));
        assert_eq!(broad_access(&[list(&["home:ro"])]), list(&["home:ro"]));
        assert_eq!(broad_access(&[list(&["~:rw"])]), list(&["home"]));
        assert_eq!(
            broad_access(&[list(&["home:ro"]), list(&["home:rw"])]),
            list(&["home"])
        );
        assert_eq!(
            broad_access(&[list(&["host", "!host"])]),
            Vec::<String>::new()
        );
        assert_eq!(
            broad_access(&[list(&["host"]), list(&["!host"])]),
            Vec::<String>::new()
        );
        assert_eq!(
            broad_access(&[list(&["!host"]), list(&["host"])]),
            list(&["host"])
        );
    }

    #[test]
    fn narrow_access_is_not_broad() {
        let narrow = list(&[
            "xdg-download",
            "~/Documents:ro",
            "/media",
            "host-reserved",
            "xdg-pictures:create",
        ]);
        assert_eq!(broad_access(&[narrow]), Vec::<String>::new());
    }

    #[test]
    fn every_broad_location_is_flagged_and_the_list_is_sorted() {
        let all = list(&["host-etc", "home", "host-os", "host"]);
        assert_eq!(
            broad_access(&[all]),
            list(&["home", "host", "host-etc", "host-os"])
        );
    }

    #[test]
    fn without_flatpak_it_is_info() {
        let r = run("no-flatpak");
        assert_eq!(r.status, Status::Info);
        assert_eq!(r.summary, "Flatpak is not installed.");
    }

    #[test]
    fn flatpak_without_apps_is_green() {
        let r = run("no-apps");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "No Flatpak apps are installed.");
    }

    #[test]
    fn clean_apps_are_green() {
        for case in [
            "clean-app",
            "no-filesystems",
            "wrong-section",
            "incomplete-install",
        ] {
            let r = run(case);
            assert_eq!(r.status, Status::Green, "{case}: {}", r.summary);
        }
        assert_eq!(
            run("clean-app").summary,
            "No Flatpak app can see all your files."
        );
    }

    #[test]
    fn an_app_with_home_access_is_amber() {
        let r = run("app-with-home");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.summary.contains("org.example.Chat (home)"),
            "{}",
            r.summary
        );
        assert!(
            r.summary.starts_with("1 Flatpak app can see"),
            "{}",
            r.summary
        );
        let fix = r.fix.unwrap();
        assert!(
            fix.contains("flatpak override --user --nofilesystem=home org.example.Chat"),
            "{fix}"
        );
    }

    #[test]
    fn read_only_home_is_still_flagged() {
        let r = run("readonly-home");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.summary.contains("org.example.Viewer (home:ro)"),
            "{}",
            r.summary
        );
    }

    #[test]
    fn an_override_can_remove_access() {
        assert_eq!(run("host-removed").status, Status::Green);
        assert_eq!(run("user-override-removes").status, Status::Green);
    }

    #[test]
    fn overrides_can_add_access() {
        let r = run("global-override-adds");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.summary.contains("org.example.Clean (host-os)"),
            "{}",
            r.summary
        );
        assert_eq!(run("user-override-adds").status, Status::Amber);
    }

    #[test]
    fn apps_installed_for_one_user_are_checked() {
        let r = run("user-installed");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.summary.contains("org.example.Tool (host)"),
            "{}",
            r.summary
        );
    }

    #[test]
    fn several_apps_are_listed_in_order_with_all_their_access() {
        let r = run("several");
        assert_eq!(r.status, Status::Amber);
        assert!(
            r.summary.starts_with("2 Flatpak apps can see"),
            "{}",
            r.summary
        );
        assert!(
            r.summary
                .contains("org.a.One (home), org.b.Two (home:ro, host)"),
            "{}",
            r.summary
        );
        assert!(!r.summary.contains("Fine"), "{}", r.summary);
    }

    #[test]
    fn app_ids_cannot_inject_terminal_codes() {
        let r = run("hostile-id");
        let text = format!("{}{}{}", r.summary, r.detail, r.fix.unwrap_or_default());
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(text.contains("org.evil.?[31mApp"), "{text:?}");
    }

    #[test]
    fn missing_passwd_is_unknown() {
        assert_eq!(run("no-passwd").status, Status::Unknown);
    }
}
