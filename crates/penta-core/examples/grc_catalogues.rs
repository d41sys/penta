//! Makes the compact catalogue files in `src/grc/data/` from NIST's public OSCAL content.
//!
//! ```text
//! cargo run -p penta-core --example grc_catalogues -- <dir with the three OSCAL files> <out dir>
//! ```
//!
//! The input directory holds `sp800-53r5.json`, `csf2.json` and `sp800-171r3.json`, downloaded
//! from <https://github.com/usnistgov/oscal-content/tree/main/nist.gov>. The mapping of SP 800-171
//! requirements to SP 800-53 controls is NIST's own: the `reference` links of each requirement
//! in that file, which point at SP 800-53 elements.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::Path;

use penta_core::grc::catalogue::CatalogueKind;
use penta_core::grc::import::{ImportOptions, import_oscal_catalog};
use serde_json::Value;

const BASE: &str = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov";
const LICENSE: &str = "Public domain (NIST OSCAL content, CC0 1.0)";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (src, out) = (Path::new(&args[1]), Path::new(&args[2]));
    make(
        src,
        out,
        "sp800-53r5.json",
        "nist_800_53_r5",
        "NIST SP 800-53 rev 5",
        "SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
        ImportOptions::default(),
        false,
    );
    make(
        src,
        out,
        "csf2.json",
        "nist_csf_2",
        "NIST CSF 2.0",
        "CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
        ImportOptions {
            skip_classes: &["category"],
            strip_id_prefix: None,
        },
        false,
    );
    make(
        src,
        out,
        "sp800-171r3.json",
        "nist_800_171_r3",
        "NIST SP 800-171 rev 3",
        "SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json",
        ImportOptions {
            skip_classes: &[],
            strip_id_prefix: Some("SP_800_171_"),
        },
        true,
    );
}

#[allow(clippy::too_many_arguments)]
fn make(
    src: &Path,
    out: &Path,
    file: &str,
    id: &str,
    name: &str,
    url: &str,
    opts: ImportOptions,
    mapped: bool,
) {
    let bytes = std::fs::read(src.join(file)).unwrap();
    let mut c = import_oscal_catalog(&bytes, id, CatalogueKind::Bundled, opts).unwrap();
    c.name = name.to_string();
    c.source = format!("{BASE}/{url}");
    c.license = LICENSE.to_string();
    if mapped {
        let map = mapping(&bytes);
        c.maps_to = Some("nist_800_53_r5".to_string());
        c.maps_note = "NIST's own mapping: the SP 800-53 rev 5 controls each SP 800-171 rev 3 requirement cites as its source, from the reference links of the OSCAL catalog.".to_string();
        for control in &mut c.controls {
            if let Some(m) = map.get(&format!("SP_800_171_{}", control.id)) {
                control.maps.clone_from(m);
            }
        }
    }
    for control in &mut c.controls {
        if control.statement == control.title {
            control.statement.clear();
        }
    }
    let json = serde_json::to_string(&c.to_compact()).unwrap();
    std::fs::write(out.join(format!("{id}.json")), &json).unwrap();
    println!(
        "{id}: {} controls, {} bytes, version {}",
        c.controls.len(),
        json.len(),
        c.version
    );
}

/// Requirement id → SP 800-53 control ids (`AC-2(3)`), from the `reference` links whose target
/// resource is titled like an SP 800-53 control.
fn mapping(bytes: &[u8]) -> HashMap<String, Vec<String>> {
    let doc: Value = serde_json::from_slice(bytes).unwrap();
    let mut titles: HashMap<String, String> = HashMap::new();
    for r in doc["catalog"]["back-matter"]["resources"]
        .as_array()
        .unwrap()
    {
        if let (Some(u), Some(t)) = (r["uuid"].as_str(), r["title"].as_str()) {
            titles.insert(u.to_string(), t.to_string());
        }
    }
    let mut out = HashMap::new();
    fn walk(v: &Value, titles: &HashMap<String, String>, out: &mut HashMap<String, Vec<String>>) {
        if let Some(id) = v["id"].as_str().filter(|i| i.starts_with("SP_800_171_0")) {
            let mut ids: Vec<String> = Vec::new();
            for l in v["links"].as_array().into_iter().flatten() {
                if l["rel"] != "reference" {
                    continue;
                }
                let Some(t) = l["href"]
                    .as_str()
                    .and_then(|h| h.strip_prefix('#'))
                    .and_then(|u| titles.get(u))
                else {
                    continue;
                };
                if let Some(c) = control_id(t)
                    && !ids.contains(&c)
                {
                    ids.push(c);
                }
            }
            if !ids.is_empty() {
                out.insert(id.to_string(), ids);
            }
        }
        for key in ["groups", "controls"] {
            for s in v[key].as_array().into_iter().flatten() {
                walk(s, titles, out);
            }
        }
    }
    walk(&doc["catalog"], &titles, &mut out);
    out
}

/// `AC-02(03)` → `AC-2(3)`; anything that is not an SP 800-53 control title → `None`.
fn control_id(t: &str) -> Option<String> {
    let (base, enh) = match t.split_once('(') {
        Some((b, e)) => (b, Some(e.strip_suffix(')')?)),
        None => (t, None),
    };
    let (fam, num) = base.split_once('-')?;
    if fam.len() != 2 || !fam.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let n: u32 = num.parse().ok()?;
    Some(match enh {
        Some(e) => format!("{fam}-{n}({})", e.parse::<u32>().ok()?),
        None => format!("{fam}-{n}"),
    })
}
