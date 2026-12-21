//! Control catalogues: the controls of a framework, bundled or imported.
//!
//! - NIST SP 800-53 rev 5, CSF 2.0 and SP 800-171 rev 3 are bundled in full (identifier, family,
//!   title, statement) from NIST's public OSCAL content (public domain). The compact files in
//!   `data/` are made by `cargo run -p penta-core --example grc_catalogues`; each records the
//!   URL and version it came from.
//! - ISO/IEC 27001:2022 Annex A and the SOC 2 trust services criteria are bundled as identifiers
//!   with Penta's own short labels only: their text is not ours to ship. The user's licensed
//!   copy comes in through [`super::import`].
//! - SCF and CIS Controls are import only (their licences forbid redistribution in our form).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::identifiers;

/// Most controls a catalogue holds (an import stops there).
pub const MAX_CATALOGUE_CONTROLS: usize = 20_000;
/// Most families a catalogue holds.
pub const MAX_CATALOGUE_FAMILIES: usize = 1_000;
/// Longest control identifier kept, in characters.
pub const MAX_ID_CHARS: usize = 64;
/// Longest title kept, in characters.
pub const MAX_TITLE_CHARS: usize = 300;
/// Longest statement kept, in characters.
pub const MAX_STATEMENT_CHARS: usize = 8_000;
/// Longest catalogue or family name kept, in characters.
pub const MAX_NAME_CHARS: usize = 200;

/// Where a catalogue's words come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogueKind {
    /// A public catalogue bundled with its text.
    Bundled,
    /// Identifiers with Penta's own labels; the text is the user's to import.
    Identifiers,
    /// Imported by the user from a licensed copy.
    Imported,
}

/// What the list of bundled catalogues shows without loading each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundledInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: CatalogueKind,
}

/// The catalogues that come with Penta, in the order they are offered.
pub const BUNDLED: &[BundledInfo] = &[
    BundledInfo {
        id: "nist_csf_2",
        name: "NIST CSF 2.0",
        kind: CatalogueKind::Bundled,
    },
    BundledInfo {
        id: "nist_800_53_r5",
        name: "NIST SP 800-53 rev 5",
        kind: CatalogueKind::Bundled,
    },
    BundledInfo {
        id: "nist_800_171_r3",
        name: "NIST SP 800-171 rev 3",
        kind: CatalogueKind::Bundled,
    },
    BundledInfo {
        id: "iso_27001",
        name: "ISO/IEC 27001:2022 Annex A",
        kind: CatalogueKind::Identifiers,
    },
    BundledInfo {
        id: "soc2",
        name: "SOC 2 trust services criteria",
        kind: CatalogueKind::Identifiers,
    },
];

/// The bundled catalogue `id`, if there is one.
#[must_use]
pub fn bundled_info(id: &str) -> Option<&'static BundledInfo> {
    BUNDLED.iter().find(|b| b.id == id)
}

/// One control of a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatControl {
    pub id: String,
    /// Index into [`Catalogue::families`].
    pub family: u16,
    pub title: String,
    /// The requirement text; empty when the catalogue has none (identifier catalogues).
    pub statement: String,
    /// Controls of [`Catalogue::maps_to`] a public mapping relates this one to.
    pub maps: Vec<String>,
}

/// A framework's controls.
#[derive(Debug, Clone)]
pub struct Catalogue {
    pub id: String,
    pub name: String,
    pub version: String,
    /// Where the data came from.
    pub source: String,
    pub license: String,
    pub kind: CatalogueKind,
    /// The catalogue `maps` of each control point into, when a public mapping is bundled.
    pub maps_to: Option<String>,
    /// What the mapping is, in words, when there is one.
    pub maps_note: String,
    pub families: Vec<String>,
    pub controls: Vec<CatControl>,
    index: HashMap<String, usize>,
}

impl Catalogue {
    /// A catalogue of `controls`, ids made unique (a repeat of an id is dropped).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        name: String,
        version: String,
        source: String,
        license: String,
        kind: CatalogueKind,
        families: Vec<String>,
        controls: Vec<CatControl>,
    ) -> Catalogue {
        let mut index = HashMap::with_capacity(controls.len());
        let mut kept = Vec::with_capacity(controls.len());
        for c in controls {
            if index.contains_key(&c.id) {
                continue;
            }
            index.insert(c.id.clone(), kept.len());
            kept.push(c);
        }
        Catalogue {
            id,
            name,
            version,
            source,
            license,
            kind,
            maps_to: None,
            maps_note: String::new(),
            families,
            controls: kept,
            index,
        }
    }

    /// The place of the control `id`.
    #[must_use]
    pub fn position(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }

    /// The family name of a control.
    #[must_use]
    pub fn family_of(&self, c: &CatControl) -> &str {
        self.families
            .get(usize::from(c.family))
            .map_or("", String::as_str)
    }

    /// The bundled catalogue `id`, parsed from its compact data; `None` for an id that is not
    /// bundled.
    #[must_use]
    pub fn bundled(id: &str) -> Option<Catalogue> {
        match id {
            "nist_csf_2" => parse_compact(include_str!("data/nist_csf_2.json")),
            "nist_800_53_r5" => parse_compact(include_str!("data/nist_800_53_r5.json")),
            "nist_800_171_r3" => parse_compact(include_str!("data/nist_800_171_r3.json")),
            "iso_27001" => Some(identifiers::iso_27001()),
            "soc2" => Some(identifiers::soc2()),
            _ => None,
        }
    }
}

/// The compact data file of a bundled catalogue.
#[derive(Debug, Serialize, Deserialize)]
pub struct CompactFile {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: String,
    pub license: String,
    #[serde(default)]
    pub maps_to: Option<String>,
    #[serde(default)]
    pub maps_note: String,
    pub families: Vec<String>,
    /// `[id, family, title, statement]`, then the ids it maps to when there are any.
    pub controls: Vec<CompactRow>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CompactRow(
    pub String,
    pub u16,
    pub String,
    pub String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub Vec<String>,
);

fn parse_compact(text: &str) -> Option<Catalogue> {
    let file: CompactFile = serde_json::from_str(text).ok()?;
    let controls = file
        .controls
        .into_iter()
        .map(
            |CompactRow(id, family, title, statement, maps)| CatControl {
                id,
                family,
                title,
                statement,
                maps,
            },
        )
        .collect();
    let mut c = Catalogue::new(
        file.id,
        file.name,
        file.version,
        file.source,
        file.license,
        CatalogueKind::Bundled,
        file.families,
        controls,
    );
    c.maps_to = file.maps_to;
    c.maps_note = file.maps_note;
    Some(c)
}

impl Catalogue {
    /// The catalogue in the compact data form.
    #[must_use]
    pub fn to_compact(&self) -> CompactFile {
        CompactFile {
            id: self.id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            source: self.source.clone(),
            license: self.license.clone(),
            maps_to: self.maps_to.clone(),
            maps_note: self.maps_note.clone(),
            families: self.families.clone(),
            controls: self
                .controls
                .iter()
                .map(|c| {
                    CompactRow(
                        c.id.clone(),
                        c.family,
                        c.title.clone(),
                        c.statement.clone(),
                        c.maps.clone(),
                    )
                })
                .collect(),
        }
    }

    /// A catalogue read back from the compact form an import is stored in.
    #[must_use]
    pub fn from_compact(file: CompactFile, kind: CatalogueKind) -> Catalogue {
        let controls = file
            .controls
            .into_iter()
            .take(MAX_CATALOGUE_CONTROLS)
            .map(
                |CompactRow(id, family, title, statement, maps)| CatControl {
                    id,
                    family,
                    title,
                    statement,
                    maps,
                },
            )
            .collect();
        let mut c = Catalogue::new(
            file.id,
            file.name,
            file.version,
            file.source,
            file.license,
            kind,
            file.families,
            controls,
        );
        c.maps_to = file.maps_to;
        c.maps_note = file.maps_note;
        c
    }
}

/// `text` cut to `max` characters (never in the middle of one), a trailing ellipsis when cut.
#[must_use]
pub fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    match text.char_indices().nth(max) {
        None => text.to_string(),
        Some((at, _)) => {
            let mut cut = text[..at].trim_end().to_string();
            cut.push('…');
            cut
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_catalogue_loads_and_names_its_source() {
        for info in BUNDLED {
            let c = Catalogue::bundled(info.id).expect(info.id);
            assert_eq!(c.id, info.id);
            assert!(!c.controls.is_empty(), "{}", info.id);
            assert!(
                !c.version.is_empty() && c.source.starts_with("https://"),
                "{}",
                info.id
            );
            for control in &c.controls {
                assert!(usize::from(control.family) < c.families.len());
            }
        }
    }

    #[test]
    fn the_nist_catalogues_have_their_published_size() {
        let r5 = Catalogue::bundled("nist_800_53_r5").unwrap();
        assert!(
            (1_000..=1_100).contains(&r5.controls.len()),
            "{}",
            r5.controls.len()
        );
        assert!(r5.position("AC-2").is_some());
        assert!(r5.position("AC-2(1)").is_some());
        let csf = Catalogue::bundled("nist_csf_2").unwrap();
        assert!(
            (100..=110).contains(&csf.controls.len()),
            "{}",
            csf.controls.len()
        );
        let c171 = Catalogue::bundled("nist_800_171_r3").unwrap();
        assert!(
            (90..=100).contains(&c171.controls.len()),
            "{}",
            c171.controls.len()
        );
        assert_eq!(c171.maps_to.as_deref(), Some("nist_800_53_r5"));
    }

    #[test]
    fn the_mapping_points_at_controls_the_target_has() {
        let c171 = Catalogue::bundled("nist_800_171_r3").unwrap();
        let r5 = Catalogue::bundled("nist_800_53_r5").unwrap();
        let mapped: Vec<&String> = c171.controls.iter().flat_map(|c| &c.maps).collect();
        assert!(!mapped.is_empty());
        let missing = mapped.iter().filter(|m| r5.position(m).is_none()).count();
        assert!(
            missing * 20 < mapped.len(),
            "{missing} of {} unresolved",
            mapped.len()
        );
    }

    #[test]
    fn identifier_catalogues_carry_no_statement_text() {
        for id in ["iso_27001", "soc2"] {
            let c = Catalogue::bundled(id).unwrap();
            assert!(c.controls.iter().all(|c| c.statement.is_empty()));
        }
        assert_eq!(Catalogue::bundled("iso_27001").unwrap().controls.len(), 93);
    }

    #[test]
    fn clip_cuts_on_a_character() {
        assert_eq!(clip("héllo wörld", 5), "héllo…");
        assert_eq!(clip("  short ", 10), "short");
    }
}
