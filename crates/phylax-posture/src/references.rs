//! The Australian guidance each posture check supports: ISM controls, sections of ASD's
//! *Hardening Linux workstations and servers* and Essential Eight strategies.
//!
//! ISM control IDs and their text come from `data/ism-controls.json`, a slim extract of ASD's
//! OSCAL catalogue produced by `scripts/vendor-ism-catalogue.py`. Nothing is fetched at run
//! time, and IDs are never typed into the catalogue by hand: a test fails when a referenced
//! ID is missing from it, which is how a quarterly ISM release that renumbers or retires a
//! control gets noticed.
//!
//! Output that uses these references says "aligned with", never "compliant" (ADR 0004).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use serde::Deserialize;

/// The vendored catalogue extract.
const CATALOGUE_JSON: &str = include_str!("../data/ism-controls.json");

/// One of ASD's Essential Eight mitigation strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strategy {
    /// Application control.
    ApplicationControl,
    /// Patch applications.
    PatchApplications,
    /// Configure Microsoft Office macro settings.
    ConfigureMacros,
    /// User application hardening.
    UserApplicationHardening,
    /// Restrict administrative privileges.
    RestrictAdminPrivileges,
    /// Patch operating systems.
    PatchOperatingSystems,
    /// Multi-factor authentication.
    MultiFactorAuthentication,
    /// Regular backups.
    RegularBackups,
}

impl Strategy {
    /// The strategy's name as ASD writes it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ApplicationControl => "Application control",
            Self::PatchApplications => "Patch applications",
            Self::ConfigureMacros => "Configure Microsoft Office macro settings",
            Self::UserApplicationHardening => "User application hardening",
            Self::RestrictAdminPrivileges => "Restrict administrative privileges",
            Self::PatchOperatingSystems => "Patch operating systems",
            Self::MultiFactorAuthentication => "Multi-factor authentication",
            Self::RegularBackups => "Regular backups",
        }
    }
}

/// A piece of guidance a check supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reference {
    /// An ISM control, for example `Ism("ISM-1745")`. Must exist in the vendored catalogue.
    Ism(&'static str),
    /// A section of ASD's Linux hardening guide, by the section id used in
    /// `data/asd-linux-hardening.toml`.
    AsdHardening(&'static str),
    /// An Essential Eight strategy.
    EssentialEight(Strategy),
}

impl Reference {
    /// A short stable label, for example `ISM-1745`, `ASD-HARDENING 4.2` or
    /// `E8 Regular backups`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Ism(id) => (*id).to_owned(),
            Self::AsdHardening(section) => format!("ASD-HARDENING {section}"),
            Self::EssentialEight(strategy) => format!("E8 {}", strategy.name()),
        }
    }

    /// The reference's kind for machine-readable output: `ism`, `asd-hardening` or
    /// `essential-eight`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ism(_) => "ism",
            Self::AsdHardening(_) => "asd-hardening",
            Self::EssentialEight(_) => "essential-eight",
        }
    }

    /// The identifier within its kind: the control id, the section id or the strategy name.
    #[must_use]
    pub fn id(&self) -> String {
        match self {
            Self::Ism(id) => (*id).to_owned(),
            Self::AsdHardening(section) => (*section).to_owned(),
            Self::EssentialEight(strategy) => strategy.name().to_owned(),
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// The vendored ISM catalogue extract.
#[derive(Debug, Deserialize)]
pub struct IsmCatalogue {
    /// Where the data came from and under which licence.
    pub source: String,
    /// The ISM release, for example `2026.09.4`.
    pub catalogue_version: String,
    controls: Vec<IsmControl>,
    #[serde(skip)]
    index: BTreeMap<String, usize>,
}

#[derive(Debug, Deserialize)]
struct IsmControl {
    id: String,
    statement: String,
}

impl IsmCatalogue {
    /// Parses the extract. Exposed for tests; callers use [`ism_catalogue`].
    fn parse(json: &str) -> Result<Self, serde_json::Error> {
        let mut catalogue: Self = serde_json::from_str(json)?;
        catalogue.index = catalogue
            .controls
            .iter()
            .enumerate()
            .map(|(i, c)| (c.id.clone(), i))
            .collect();
        Ok(catalogue)
    }

    /// The statement of control `id` (for example `ISM-1745`), if the catalogue has it.
    #[must_use]
    pub fn statement(&self, id: &str) -> Option<&str> {
        let i = *self.index.get(id)?;
        Some(&self.controls[i].statement)
    }

    /// Whether the catalogue has control `id`.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        self.index.contains_key(id)
    }

    /// How many controls the catalogue holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.controls.len()
    }

    /// Whether the catalogue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }
}

/// The vendored ISM catalogue, parsed on first use.
///
/// # Panics
///
/// Never in a released build: a test parses the vendored file.
#[must_use]
pub fn ism_catalogue() -> &'static IsmCatalogue {
    static CATALOGUE: OnceLock<IsmCatalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        IsmCatalogue::parse(CATALOGUE_JSON).expect("data/ism-controls.json is checked by a test")
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::registry;

    #[test]
    fn the_vendored_catalogue_matches_its_pinned_checksum() {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
        let bytes = std::fs::read(data.join("ism-controls.json")).unwrap();
        let pinned = std::fs::read_to_string(data.join("ism-controls.json.sha256")).unwrap();
        let actual = sha256_hex(&bytes);
        assert_eq!(
            actual,
            pinned.trim(),
            "data/ism-controls.json changed without scripts/vendor-ism-catalogue.py updating the pin"
        );
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |mut hex, b| {
                let _ = write!(hex, "{b:02x}");
                hex
            })
    }

    #[test]
    fn the_upstream_catalogue_matches_its_pinned_checksum() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/upstream");
        let bytes = std::fs::read(dir.join("ISM_catalog.json")).unwrap();
        let pinned = std::fs::read_to_string(dir.join("ISM_catalog.json.sha256")).unwrap();
        assert_eq!(
            sha256_hex(&bytes),
            pinned.trim(),
            "data/upstream/ISM_catalog.json was edited; it must be ASD's file byte for byte"
        );
    }

    /// Controls of an OSCAL catalogue node, depth first, as (id, revision, statement).
    fn collect(node: &serde_json::Value, out: &mut Vec<(String, Option<String>, String)>) {
        for key in ["groups", "controls"] {
            for child in node[key].as_array().into_iter().flatten() {
                if key == "controls" && child["class"] == "ISM-control" {
                    let revision = child["props"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|p| p["name"] == "revision")
                        .and_then(|p| p["value"].as_str())
                        .map(str::to_owned);
                    let statement = child["parts"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|p| p["name"] == "statement")
                        .and_then(|p| p["prose"].as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let id = child["id"].as_str().unwrap().to_uppercase();
                    out.push((id, revision, statement));
                }
                collect(child, out);
            }
        }
    }

    #[test]
    fn the_embedded_extract_is_exactly_what_the_upstream_catalogue_says() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/upstream");
        let bytes = std::fs::read(dir.join("ISM_catalog.json")).unwrap();
        let upstream: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let catalog = &upstream["catalog"];

        let mut expected = Vec::new();
        collect(catalog, &mut expected);
        expected.sort();

        let slim: serde_json::Value = serde_json::from_str(CATALOGUE_JSON).unwrap();
        let actual: Vec<_> = slim["controls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["id"].as_str().unwrap().to_owned(),
                    c["revision"].as_str().map(str::to_owned),
                    c["statement"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(actual, expected, "run scripts/vendor-ism-catalogue.py");
        assert_eq!(slim["catalogue_version"], catalog["metadata"]["version"]);
        assert_eq!(slim["catalogue_sha256"], sha256_hex(&bytes));
    }

    #[test]
    fn the_catalogue_parses_and_looks_controls_up() {
        let catalogue = ism_catalogue();
        assert!(catalogue.len() > 1000, "{} controls", catalogue.len());
        assert_ne!(catalogue.catalogue_version, "");
        assert!(
            catalogue
                .statement("ISM-1745")
                .is_some_and(|s| s.contains("Secure Boot"))
        );
        assert!(!catalogue.contains("ISM-9999"));
        assert!(!catalogue.contains("ism-1745"), "ids are upper case");
    }

    #[test]
    fn every_ism_id_a_check_references_is_in_the_catalogue() {
        let catalogue = ism_catalogue();
        for check in registry() {
            for reference in check.references() {
                if let Reference::Ism(id) = reference {
                    assert!(
                        catalogue.contains(id),
                        "{} references {id}, which is not in ISM {}",
                        check.id(),
                        catalogue.catalogue_version
                    );
                }
            }
        }
    }

    #[test]
    fn labels_kinds_and_ids() {
        let ism = Reference::Ism("ISM-0459");
        assert_eq!(
            (ism.label(), ism.kind(), ism.id()),
            ("ISM-0459".into(), "ism", "ISM-0459".into())
        );
        let asd = Reference::AsdHardening("4.2");
        assert_eq!(asd.label(), "ASD-HARDENING 4.2");
        assert_eq!(asd.kind(), "asd-hardening");
        let e8 = Reference::EssentialEight(Strategy::RegularBackups);
        assert_eq!(e8.to_string(), "E8 Regular backups");
        assert_eq!(e8.kind(), "essential-eight");
    }

    #[test]
    fn a_malformed_catalogue_is_an_error_not_a_panic() {
        assert!(IsmCatalogue::parse("{").is_err());
    }
}
