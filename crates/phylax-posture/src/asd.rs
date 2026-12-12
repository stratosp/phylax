//! Coverage of ASD's *Hardening Linux workstations and servers* by the posture checks.
//!
//! `data/asd-linux-hardening.toml` lists the guide's recommendations that apply to an Arch or
//! CachyOS desktop and says which Phylax check, or which integrated tool, covers each. This
//! module loads that table, checks it against the registry and works out, per section,
//! "n of m recommendations checked". Phylax reports alignment, never compliance.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::Check;

/// The mapping shipped with Phylax.
const MAPPING_TOML: &str = include_str!("../data/asd-linux-hardening.toml");

/// A section of the guide.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    /// The guide's section id, referenced by [`crate::Reference::AsdHardening`].
    pub id: String,
    /// The section's title.
    pub title: String,
}

/// Whether a recommendation applies to a desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Applicability {
    /// Counts towards coverage.
    #[default]
    Applicable,
    /// Does not apply to a desktop (for example server-only hardening); needs a reason.
    NotApplicable,
}

/// One recommendation from the guide.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recommendation {
    /// The id of its [`Section`].
    pub section: String,
    /// The recommendation in one line.
    pub summary: String,
    /// The Phylax check id that covers it, or `none`.
    pub check: String,
    /// The tool that already covers it, when Phylax integrates instead of re-implementing.
    #[serde(default)]
    pub integrated: Option<String>,
    /// Whether it applies to a desktop.
    #[serde(default)]
    pub status: Applicability,
    /// Why it does not apply.
    #[serde(default)]
    pub reason: Option<String>,
}

impl Recommendation {
    /// The check id, or `None` when the table says `none`.
    #[must_use]
    pub fn check_id(&self) -> Option<&str> {
        (self.check != "none").then_some(self.check.as_str())
    }
}

/// The parsed mapping table.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Mapping {
    /// The guide's sections, in the guide's order.
    #[serde(default, rename = "section")]
    pub sections: Vec<Section>,
    /// The recommendations.
    #[serde(default, rename = "recommendation")]
    pub recommendations: Vec<Recommendation>,
}

/// Why a mapping table was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingError(pub String);

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MappingError {}

impl Mapping {
    /// The mapping shipped with Phylax.
    ///
    /// # Panics
    ///
    /// Never in a released build: a test validates the shipped file.
    #[must_use]
    pub fn shipped() -> Self {
        Self::parse(MAPPING_TOML).expect("data/asd-linux-hardening.toml is checked by a test")
    }

    /// Parses and validates a mapping: every recommendation names a known section, a
    /// not-applicable one has a reason, and section ids are unique.
    ///
    /// # Errors
    ///
    /// Returns a [`MappingError`] naming the first problem.
    pub fn parse(text: &str) -> Result<Self, MappingError> {
        let mapping: Self = toml::from_str(text).map_err(|e| MappingError(e.to_string()))?;
        let mut seen = BTreeSet::new();
        for s in &mapping.sections {
            if !seen.insert(s.id.as_str()) {
                return Err(MappingError(format!("duplicate section id {}", s.id)));
            }
        }
        for r in &mapping.recommendations {
            if !seen.contains(r.section.as_str()) {
                return Err(MappingError(format!(
                    "recommendation {:?} names unknown section {}",
                    r.summary, r.section
                )));
            }
            if r.status == Applicability::NotApplicable
                && r.reason.as_deref().is_none_or(str::is_empty)
            {
                return Err(MappingError(format!(
                    "not-applicable recommendation {:?} has no reason",
                    r.summary
                )));
            }
        }
        Ok(mapping)
    }

    /// Checks the mapping against the checks that exist: every named check id must be in
    /// `checks`.
    ///
    /// # Errors
    ///
    /// Returns a [`MappingError`] naming the first unknown check id.
    pub fn validate_checks(&self, checks: &[Box<dyn Check>]) -> Result<(), MappingError> {
        let ids: BTreeSet<&str> = checks.iter().map(|c| c.id()).collect();
        for r in &self.recommendations {
            if let Some(id) = r.check_id()
                && !ids.contains(id)
            {
                return Err(MappingError(format!(
                    "recommendation {:?} names unknown check {id}",
                    r.summary
                )));
            }
        }
        Ok(())
    }
}

/// Coverage of one section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionCoverage {
    /// The section.
    pub section: Section,
    /// Applicable recommendations in the section.
    pub total: usize,
    /// Of those, how many a Phylax check covers.
    pub checked: usize,
    /// Of those, how many an integrated tool covers instead.
    pub integrated: usize,
    /// Recommendations marked not applicable to a desktop.
    pub not_applicable: usize,
    /// The applicable recommendations, with the result status of the covering check if it ran.
    pub items: Vec<CoverageItem>,
}

/// One applicable recommendation and what Phylax found for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageItem {
    /// The recommendation.
    pub recommendation: Recommendation,
    /// The status string (`green`, `amber`, ...) of the covering check's result, when a check
    /// covers it and its result was supplied.
    pub status: Option<String>,
}

/// Works out coverage per section, in the guide's order. `results` pairs a check id with the
/// status string of its latest result; a check with no result still counts as covering.
#[must_use]
pub fn coverage(mapping: &Mapping, results: &[(String, String)]) -> Vec<SectionCoverage> {
    mapping
        .sections
        .iter()
        .map(|section| {
            let in_section = mapping
                .recommendations
                .iter()
                .filter(|r| r.section == section.id);
            let mut cov = SectionCoverage {
                section: section.clone(),
                total: 0,
                checked: 0,
                integrated: 0,
                not_applicable: 0,
                items: Vec::new(),
            };
            for r in in_section {
                if r.status == Applicability::NotApplicable {
                    cov.not_applicable += 1;
                    continue;
                }
                cov.total += 1;
                let status = r.check_id().and_then(|id| {
                    results
                        .iter()
                        .find(|(rid, _)| rid == id)
                        .map(|(_, s)| s.clone())
                });
                if r.check_id().is_some() {
                    cov.checked += 1;
                } else if r.integrated.is_some() {
                    cov.integrated += 1;
                }
                cov.items.push(CoverageItem {
                    recommendation: r.clone(),
                    status,
                });
            }
            cov
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;

    const SAMPLE: &str = r#"
[[section]]
id = "1"
title = "Firmware"

[[section]]
id = "2"
title = "Services"

[[recommendation]]
section = "1"
summary = "Enable Secure Boot"
check = "secure-boot"

[[recommendation]]
section = "1"
summary = "Set a firmware password"
check = "none"

[[recommendation]]
section = "2"
summary = "Run a vulnerability audit"
check = "none"
integrated = "lynis"

[[recommendation]]
section = "2"
summary = "Harden sshd for exposed servers"
check = "none"
status = "not-applicable"
reason = "servers only"
"#;

    #[test]
    fn the_shipped_mapping_is_valid_and_names_real_checks() {
        let mapping = Mapping::shipped();
        mapping.validate_checks(&registry()).unwrap();
    }

    #[test]
    fn every_asd_hardening_reference_names_a_shipped_section() {
        let mapping = Mapping::shipped();
        for check in registry() {
            for reference in check.references() {
                if let crate::Reference::AsdHardening(id) = reference {
                    assert!(
                        mapping.sections.iter().any(|s| s.id == *id),
                        "{} references unknown section {id}",
                        check.id()
                    );
                }
            }
        }
    }

    #[test]
    fn the_shipped_mapping_has_the_guides_five_sections_and_integrates_lynis_not_reimplements() {
        let mapping = Mapping::shipped();
        assert_eq!(mapping.sections.len(), 5);
        assert!(
            mapping
                .recommendations
                .iter()
                .any(|r| r.integrated.as_deref() == Some("lynis"))
        );
        assert!(
            mapping
                .recommendations
                .iter()
                .filter(|r| r.status == Applicability::NotApplicable)
                .all(|r| r.reason.is_some())
        );
    }

    #[test]
    fn coverage_counts_checked_integrated_and_not_applicable() {
        let mapping = Mapping::parse(SAMPLE).unwrap();
        let results = vec![("secure-boot".to_owned(), "green".to_owned())];
        let cov = coverage(&mapping, &results);
        assert_eq!(cov.len(), 2);
        assert_eq!(cov[0].section.title, "Firmware");
        assert_eq!((cov[0].total, cov[0].checked, cov[0].integrated), (2, 1, 0));
        assert_eq!(cov[0].items[0].status.as_deref(), Some("green"));
        assert_eq!(cov[0].items[1].status, None);
        assert_eq!(
            (
                cov[1].total,
                cov[1].checked,
                cov[1].integrated,
                cov[1].not_applicable
            ),
            (1, 0, 1, 1)
        );
    }

    #[test]
    fn a_check_without_a_result_still_counts_as_covering() {
        let mapping = Mapping::parse(SAMPLE).unwrap();
        let cov = coverage(&mapping, &[]);
        assert_eq!(cov[0].checked, 1);
        assert_eq!(cov[0].items[0].status, None);
    }

    #[test]
    fn an_unknown_section_is_rejected() {
        let text = "[[recommendation]]\nsection = \"9\"\nsummary = \"x\"\ncheck = \"none\"\n";
        assert!(
            Mapping::parse(text)
                .unwrap_err()
                .0
                .contains("unknown section")
        );
    }

    #[test]
    fn a_not_applicable_recommendation_needs_a_reason() {
        let text = "[[section]]\nid = \"1\"\ntitle = \"t\"\n[[recommendation]]\nsection = \"1\"\nsummary = \"x\"\ncheck = \"none\"\nstatus = \"not-applicable\"\n";
        assert!(Mapping::parse(text).unwrap_err().0.contains("no reason"));
    }

    #[test]
    fn duplicate_section_ids_are_rejected() {
        let text =
            "[[section]]\nid = \"1\"\ntitle = \"a\"\n[[section]]\nid = \"1\"\ntitle = \"b\"\n";
        assert!(Mapping::parse(text).unwrap_err().0.contains("duplicate"));
    }

    #[test]
    fn an_unknown_check_id_is_rejected_against_the_registry() {
        let text = "[[section]]\nid = \"1\"\ntitle = \"t\"\n[[recommendation]]\nsection = \"1\"\nsummary = \"x\"\ncheck = \"no-such-check\"\n";
        let mapping = Mapping::parse(text).unwrap();
        assert!(
            mapping
                .validate_checks(&registry())
                .unwrap_err()
                .0
                .contains("no-such-check")
        );
    }

    #[test]
    fn malformed_toml_and_unknown_fields_are_errors() {
        assert!(Mapping::parse("[[section").is_err());
        assert!(Mapping::parse("[[recommendation]]\nsection = 1\n").is_err());
        let typo = "[[section]]\nid = \"1\"\ntitle = \"t\"\nextra = true\n";
        assert!(
            Mapping::parse(typo).is_err(),
            "a misspelt field must not be ignored"
        );
    }

    #[test]
    fn an_empty_mapping_has_no_sections() {
        assert_eq!(coverage(&Mapping::default(), &[]), Vec::new());
    }
}
