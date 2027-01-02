//! Why a plugin of the registry is worth a look in this workspace: a technology recorded of one
//! of its hosts is one the plugin is for.

use domain::AssetNode;

/// How much of a name a server gave itself is shown.
const NAME_CHARS: usize = 60;

/// A technology and where it was seen, both safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Seen {
    pub tech: String,
    pub place: String,
}

fn shown(text: &str) -> String {
    ui::text::sanitize_display(text)
        .trim()
        .chars()
        .take(NAME_CHARS)
        .collect()
}

/// The technologies scans and enrichment recorded of `assets`, each once.
pub(super) fn technologies(assets: &[AssetNode]) -> Vec<Seen> {
    let mut seen: Vec<Seen> = Vec::new();
    for asset in assets {
        let meta = &asset.metadata;
        let listed = meta["tech"].as_array().into_iter().flatten();
        let named = ["server", "service", "product"].map(|field| &meta[field]);
        for tech in listed.chain(named).filter_map(|value| value.as_str()) {
            let tech = shown(tech);
            if !tech.is_empty() && !seen.iter().any(|s| s.tech.eq_ignore_ascii_case(&tech)) {
                let place = shown(meta["host"].as_str().unwrap_or(&asset.label));
                seen.push(Seen { tech, place });
            }
        }
    }
    seen
}

/// The first of `seen` that a plugin for `tags` is for.
pub(super) fn reason(tags: &[String], seen: &[Seen]) -> Option<Seen> {
    seen.iter()
        .find(|s| ::plugins::names_tech(&s.tech, tags))
        .cloned()
}
