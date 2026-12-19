//! Which pinned lab image runs the vulnerable version a CVE advisory names.
//!
//! The catalog is a list of images known to contain one version of one product, each pinned by
//! digest. An advisory is matched to an entry only when it says that version of that product is
//! affected; an advisory that names a product with no entry, or one whose versions it does not
//! cover, gets no image and the reason.

use serde::{Deserialize, Serialize};

use crate::cve_advisory::CveAdvisory;

/// One image with one known version of one product.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// Names advisories use for the product (case-insensitive).
    pub names: Vec<String>,
    /// The version the image contains.
    pub version: String,
    /// The image, pinned with `@sha256:`.
    pub image: String,
    /// Container ports the product listens on.
    pub ports: Vec<u16>,
    /// What the product's `Server` header must contain for the running image to count as this
    /// version. The tag is only a claim; the running service has to say it too.
    #[serde(default)]
    pub banner: Option<String>,
    /// Page that answers when the product is up.
    #[serde(default = "root_path")]
    pub ready_path: String,
}

fn root_path() -> String {
    "/".to_string()
}

/// Whether `banner` contains `want` not followed by more version characters: `Apache/2.4.49`
/// is in `Apache/2.4.49 (Unix)` but not in `Apache/2.4.490` or `Apache/2.4.49.1`.
fn has_whole(banner: &str, want: &str) -> bool {
    banner.match_indices(want).any(|(at, _)| {
        banner[at + want.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    })
}

impl CatalogEntry {
    /// Whether a `Server` header from the running image confirms this entry's version. An
    /// entry with no banner cannot be confirmed.
    #[must_use]
    pub fn confirms(&self, server_header: Option<&str>) -> bool {
        match (&self.banner, server_header) {
            (Some(want), Some(got)) => has_whole(got, want),
            _ => false,
        }
    }
}

fn entry(names: &[&str], version: &str, image: &str, ports: &[u16]) -> CatalogEntry {
    CatalogEntry {
        banner: Some(format!("Apache/{version}")),
        names: names.iter().map(|n| (*n).to_string()).collect(),
        version: version.to_string(),
        image: image.to_string(),
        ports: ports.to_vec(),
        ready_path: root_path(),
    }
}

/// The images that ship with Penta.
#[must_use]
pub fn builtin() -> Vec<CatalogEntry> {
    const APACHE: &[&str] = &["http_server", "httpd", "apache http server"];
    vec![
        entry(
            APACHE,
            "2.4.49",
            "vulhub/httpd@sha256:a6c32432b1ed40818488e238769e962a4151ef3b74b54416d9d5d396ba8cab5f",
            &[80],
        ),
        entry(
            APACHE,
            "2.4.50",
            "vulhub/httpd@sha256:a3b2cc5641f44caa573de3e56f9ee9979fde082af0ab44e057bac81fe0081ab6",
            &[80],
        ),
    ]
}

/// Why no lab image was chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoImage {
    #[error("{0} names no affected product and version, so no lab image can be chosen")]
    NoAffectedRange(String),
    #[error(
        "no catalog entry holds an affected version of {cve}: it names {names}; give --compose or --image, or add an entry with --catalog"
    )]
    NoMatch { cve: String, names: String },
}

/// The first entry of `catalog` whose product and version `advisory` says are affected.
pub fn choose<'a>(
    advisory: &CveAdvisory,
    catalog: &'a [CatalogEntry],
) -> Result<&'a CatalogEntry, NoImage> {
    if advisory.affected.is_empty() {
        return Err(NoImage::NoAffectedRange(advisory.cve.clone()));
    }
    catalog
        .iter()
        .find(|e| {
            e.names
                .iter()
                .any(|n| advisory.affects(n, &e.version) == Some(true))
        })
        .ok_or_else(|| {
            let mut names: Vec<&str> = advisory
                .affected
                .iter()
                .map(|r| r.package.as_str())
                .collect();
            names.sort_unstable();
            names.dedup();
            NoImage::NoMatch {
                cve: advisory.cve.clone(),
                names: names.join(", "),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve_advisory::VersionRange;

    fn advisory(package: &str, introduced: &str, fixed: &str) -> CveAdvisory {
        CveAdvisory {
            cve: "CVE-2021-41773".into(),
            affected: vec![VersionRange {
                ecosystem: "cpe".into(),
                package: package.into(),
                introduced: Some(introduced.into()),
                after: None,
                fixed: Some(fixed.into()),
                last_affected: None,
                source: "test".into(),
            }],
            fixed: Vec::new(),
            fix_commits: Vec::new(),
            poc_leads: Vec::new(),
            fetched_at_ms: 0,
            sources: Vec::new(),
        }
    }

    #[test]
    fn an_advisory_gets_the_image_whose_version_it_covers_and_otherwise_a_reason() {
        let catalog = builtin();
        let a = advisory("http_server", "2.4.49", "2.4.50");
        let e = choose(&a, &catalog).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(e.version, "2.4.49");
        assert!(e.image.contains("@sha256:"));
        assert!(e.confirms(Some("Apache/2.4.49 (Unix)")));
        assert!(!e.confirms(Some("Apache/2.4.51 (Unix)")));
        assert!(!e.confirms(None));
        assert!(e.confirms(Some("Apache/2.4.49")));
        assert!(!e.confirms(Some("Apache/2.4.490 (Unix)")));
        assert!(!e.confirms(Some("Apache/2.4.49.1")));
        assert!(!e.confirms(Some("Apache/2.4.49-rc1")));
        // A product the catalog does not know.
        let other = advisory("log4j-core", "2.0", "2.15.0");
        assert!(matches!(
            choose(&other, &catalog),
            Err(NoImage::NoMatch { .. })
        ));
        // A known product whose affected versions exclude every image.
        let fixed_only = advisory("http_server", "2.4.0", "2.4.10");
        assert!(matches!(
            choose(&fixed_only, &catalog),
            Err(NoImage::NoMatch { .. })
        ));
        let mut none = a;
        none.affected.clear();
        assert!(matches!(
            choose(&none, &catalog),
            Err(NoImage::NoAffectedRange(_))
        ));
    }
}
