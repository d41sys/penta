//! `tls_grade`: protocol, suite, certificate and grade of a TLS endpoint.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::tls_assess::{TlsAssessError, assess_tls};
use serde_json::{Value, json};

use super::{Candidate, NativeEngine, clip, int_arg, now_ms, save_candidate, str_arg};

pub(super) struct TlsGrade;

impl NativeEngine for TlsGrade {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "tls_grade".to_string(),
            description: "Assess the TLS setup of an in-scope host and port: protocol versions, cipher suites, key exchange \
                          groups, certificate chain, trust and name match, graded A to F. Findings with their remediation are \
                          stored as candidates."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "port": { "type": "integer", "description": "Default 443." }
                },
                "required": ["host"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Noisy,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "cloud"]),
            targets: vec![TargetParam {
                name: "host".to_string(),
                kind: TargetKind::Host,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let host = str_arg(args, "host")?;
            let port = u16::try_from(int_arg(args, "port", 443, 1, 65_535)?).unwrap_or(443);
            let assessment =
                assess_tls(host, port, cx.policy, cx.pacer)
                    .await
                    .map_err(|e| match e {
                        TlsAssessError::PolicyDenied { reason, .. } => {
                            ToolError::PolicyDenied(reason)
                        }
                        TlsAssessError::InvalidTarget(m) => ToolError::InvalidArguments(m),
                        other => ToolError::Failed(other.to_string()),
                    })?;
            let target = assessment.target();
            let mut text = format!(
                "tls_grade {target}: grade {} (score {}), negotiated {} {}, trust {:?}, name match {:?}.",
                assessment.grade.letter,
                assessment
                    .grade
                    .score
                    .map_or("-".to_string(), |s| s.to_string()),
                assessment.negotiated.version,
                assessment.negotiated.suite,
                assessment.trust,
                assessment.name_matches,
            );
            let accepted: Vec<&str> = assessment
                .protocols
                .iter()
                .filter(|p| p.outcome.accepted())
                .map(|p| p.version.as_str())
                .collect();
            text.push_str(&format!("\nProtocols accepted: {}.", accepted.join(", ")));
            for f in &assessment.findings {
                let severity = format!("{:?}", f.severity).to_lowercase();
                text.push_str(&format!(
                    "\n- [{severity}] {} ({}): {} Fix: {}",
                    f.title, f.cwe, f.detail, f.remediation
                ));
                if severity != "info" {
                    let _ = save_candidate(
                        cx,
                        Candidate {
                            vuln_class: &format!("tls:{}", f.id),
                            asset: &assessment.host,
                            place: &format!("tls:{}", assessment.port),
                            title: format!("{} on {target}", f.title),
                            severity: &severity,
                            summary: format!(
                                "{}\n\nTarget: {target}\nCWE: {}\nRemediation: {}\nAssessed at: {}",
                                f.detail,
                                f.cwe,
                                f.remediation,
                                now_ms()
                            ),
                            traffic_id: None,
                        },
                    );
                }
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
