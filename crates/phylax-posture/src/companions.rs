//! Whether the tools Phylax recommends instead of duplicating are installed: ClamUI for
//! scanning and OpenSnitch for the application firewall (ADR 0002).

use std::path::Path;

use phylax_core::Status;

use crate::users::homes;
use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "companions";
const TITLE: &str = "Companion tools";

/// The companion-tools posture check. Always informational.
#[derive(Debug, Clone, Copy)]
pub struct Companions;

impl Check for Companions {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[Reference::Ism("ISM-1417")]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        evaluate(ctx)
    }
}

const CLAMUI_FLATPAK_ID: &str = "io.github.linx_systems.ClamUI";

fn evaluate(ctx: &Context) -> CheckResult {
    let mut notes = Vec::new();
    let clamui = clamui_source(ctx, &mut notes);
    let opensnitch = ctx
        .roots
        .usr
        .join("bin/opensnitchd")
        .exists()
        .then(|| "pacman package".to_string());

    let state = |source: &Option<String>| match source {
        Some(how) => format!("installed ({how})"),
        None => "not installed".to_string(),
    };
    let mut detail = format!(
        "ClamUI: {}. OpenSnitch: {}.",
        state(&clamui),
        state(&opensnitch)
    );
    for note in notes {
        detail.push(' ');
        detail.push_str(&note);
    }

    let summary = match (clamui.is_some(), opensnitch.is_some()) {
        (true, true) => "ClamUI and OpenSnitch are installed.",
        (true, false) => "ClamUI is installed; OpenSnitch is not.",
        (false, true) => "OpenSnitch is installed; ClamUI is not.",
        (false, false) => "Neither ClamUI nor OpenSnitch is installed.",
    };
    let mut advice = Vec::new();
    if clamui.is_none() {
        advice.push(format!(
            "ClamUI scans files for viruses and Phylax hands suspicious files to it. Install it \
             with `sudo pacman -S clamui`, or from Flathub: https://flathub.org/apps/{CLAMUI_FLATPAK_ID}."
        ));
    }
    if opensnitch.is_none() {
        advice.push(
            "OpenSnitch asks you before a program connects to the internet. Install it with \
             `sudo pacman -S opensnitch`."
                .to_string(),
        );
    }
    let result = CheckResult::new(ID, TITLE, Status::Info, summary, detail);
    if advice.is_empty() {
        result
    } else {
        result.with_fix(advice.join(" "))
    }
}

/// How ClamUI is installed, if it is: the pacman package, or the Flatpak app (system-wide
/// or for a user). Anything that stops the per-user search is added to `notes`.
fn clamui_source(ctx: &Context, notes: &mut Vec<String>) -> Option<String> {
    if ctx.roots.usr.join("bin/clamui").exists() {
        return Some("pacman package".to_string());
    }
    let deployed = |data: &Path| {
        data.join("app")
            .join(CLAMUI_FLATPAK_ID)
            .join("current/active/metadata")
            .is_file()
    };
    if deployed(&ctx.roots.var.join("lib/flatpak")) {
        return Some("Flatpak, system-wide".to_string());
    }
    let Ok((root, users)) = homes(ctx) else {
        notes.push("The per-user Flatpak installs could not be checked.".to_string());
        return None;
    };
    std::iter::once(root).chain(users).find_map(|home| {
        deployed(&home.real.join(".local/share/flatpak"))
            .then(|| format!("Flatpak, for {}", home.shown))
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    fn run(case: &str) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/companions")
            .join(case);
        Companions.run(&Context::new(Roots::under(&base), Config::default()))
    }

    #[test]
    fn nothing_installed_is_info_with_both_suggestions() {
        let r = run("none-present");
        assert_eq!(r.status, Status::Info);
        assert_eq!(r.summary, "Neither ClamUI nor OpenSnitch is installed.");
        let fix = r.fix.unwrap();
        assert!(fix.contains("sudo pacman -S clamui"), "{fix}");
        assert!(
            fix.contains("https://flathub.org/apps/io.github.linx_systems.ClamUI"),
            "{fix}"
        );
        assert!(fix.contains("sudo pacman -S opensnitch"), "{fix}");
    }

    #[test]
    fn clamui_from_pacman_is_found() {
        let r = run("clamui-pacman");
        assert_eq!(r.status, Status::Info);
        assert_eq!(r.summary, "ClamUI is installed; OpenSnitch is not.");
        assert!(
            r.detail.contains("ClamUI: installed (pacman package)"),
            "{}",
            r.detail
        );
        let fix = r.fix.unwrap();
        assert!(
            !fix.contains("clamui"),
            "no ClamUI advice when it is installed: {fix}"
        );
        assert!(fix.contains("opensnitch"), "{fix}");
    }

    #[test]
    fn clamui_from_a_system_flatpak_is_found() {
        let r = run("clamui-flatpak-system");
        assert_eq!(r.summary, "ClamUI is installed; OpenSnitch is not.");
        assert!(
            r.detail
                .contains("ClamUI: installed (Flatpak, system-wide)"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn clamui_from_a_user_flatpak_is_found() {
        let r = run("clamui-flatpak-user");
        assert_eq!(r.summary, "ClamUI is installed; OpenSnitch is not.");
        assert!(
            r.detail
                .contains("ClamUI: installed (Flatpak, for /home/alice)"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn both_present_needs_no_advice() {
        let r = run("both-present");
        assert_eq!(r.status, Status::Info);
        assert_eq!(r.summary, "ClamUI and OpenSnitch are installed.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn opensnitch_alone_suggests_only_clamui() {
        let r = run("opensnitch-only");
        assert_eq!(r.summary, "OpenSnitch is installed; ClamUI is not.");
        let fix = r.fix.unwrap();
        assert!(fix.contains("clamui"), "{fix}");
        assert!(!fix.contains("opensnitch"), "{fix}");
    }

    #[test]
    fn a_half_removed_flatpak_does_not_count() {
        assert_eq!(
            run("flatpak-incomplete").summary,
            "Neither ClamUI nor OpenSnitch is installed."
        );
    }

    #[test]
    fn without_passwd_the_rest_is_still_checked() {
        let r = run("no-passwd");
        assert_eq!(r.status, Status::Info);
        assert_eq!(r.summary, "Neither ClamUI nor OpenSnitch is installed.");
        assert!(
            r.detail
                .contains("per-user Flatpak installs could not be checked"),
            "{}",
            r.detail
        );
    }
}
