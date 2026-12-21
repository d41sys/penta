//! `cve_lookup`: what the workspace knows about a CVE (KEV membership, EPSS score) and which
//! known-vulnerable library versions match a library and version.

use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use proxy::sca::advisories_for;
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, invalid, opt_str_arg};

pub(super) struct CveLookup;

impl NativeEngine for CveLookup {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "cve_lookup".to_string(),
            description: "Look up a CVE id in the workspace's stored CISA KEV catalog and EPSS scores, and/or a `library` \
                          with its `version` against Penta's table of vulnerable library versions. Nothing leaves the machine; \
                          refresh the catalogs from the Findings pane. For online CVE details use `knowledge_lookup` with \
                          online=true."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cve_id": { "type": "string", "description": "CVE-YYYY-NNNN" },
                    "library": { "type": "string", "description": "For example jquery." },
                    "version": { "type": "string" }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["intel"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let cve = opt_str_arg(args, "cve_id")?;
            let library = opt_str_arg(args, "library")?;
            let version = opt_str_arg(args, "version")?;
            if cve.is_none() && library.is_none() {
                return Err(invalid("give 'cve_id' or 'library' with 'version'"));
            }
            let mut lines = Vec::new();
            if let Some(raw) = cve {
                let id = domain::normalize_cve_id(raw).map_err(|e| invalid(e.to_string()))?;
                let in_kev = cx.store.is_in_kev(&id).map_err(failed)?;
                let epss = cx.store.get_epss_score(&id).map_err(failed)?;
                lines.push(format!(
                    "{id}: {} the stored CISA KEV catalog; {}.",
                    if in_kev { "listed in" } else { "not listed in" },
                    epss.map_or("no stored EPSS score".to_string(), |e| format!(
                        "EPSS {:.4} (percentile {})",
                        e.epss,
                        e.percentile.map_or("-".to_string(), |p| format!("{p:.4}"))
                    )),
                ));
            }
            if let Some(library) = library {
                let version =
                    version.ok_or_else(|| invalid("'version' is required with 'library'"))?;
                let found = advisories_for(&library.to_ascii_lowercase(), version);
                if found.is_empty() {
                    lines.push(format!(
                        "{library} {version}: no advisory in Penta's table."
                    ));
                }
                for a in found {
                    lines.push(format!(
                        "{library} {version}: {} [{}] {} (affects {} up to, not including, {}).",
                        a.id, a.severity, a.summary, a.introduced, a.fixed
                    ));
                }
            }
            Ok(ToolOutput::text(clip(lines.join("\n"))))
        })
    }
}
