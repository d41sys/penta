//! A nuclei template made from a minimized PoC and its oracle.
//!
//! The template sends the attack and the control and matches only when the oracle holds on the
//! attack and does not hold on the control, so a server that answers everything the same way
//! cannot match it. A template whose oracle is only a status code is refused. A template is
//! `Validated` only after it matched the vulnerable lab and did not match the fixed one in a
//! real nuclei run; with no nuclei to run it stays unvalidated and says why.

use std::path::{Path, PathBuf};

use agent::poc_intake::{PocArtifact, PocOracle};
use agent::verifier::{Oracle, PocRequest};
use lab::RunningTarget;
use policy::sandbox::{
    SandboxProfile, detect_sandbox_backend, proxy_only_enforced, run_sandboxed_command,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum NucleiError {
    #[error("only an HTTP PoC with an HTTP oracle can become a template")]
    NotHttp,
    #[error(
        "the PoC has no control request, so the template could not tell a hit from a server that answers everything alike"
    )]
    NoControl,
    #[error(
        "the oracle is only a status code; a template needs a matcher on the body, a header or the timing"
    )]
    WeakMatcher,
    #[error("the request contains `{{{{`, which nuclei would expand as a variable")]
    TemplateSyntaxInRequest,
    #[error("invalid request: {0}")]
    Request(String),
    #[error("the pattern `{0}` uses regex syntax nuclei's engine does not have: {1}")]
    UnsupportedPattern(String, &'static str),
}

/// Rust regex syntax that Go's engine (which nuclei uses) reads differently or refuses.
fn check_pattern(pattern: &str, header_value: bool) -> Result<(), NucleiError> {
    let bad = |why| NucleiError::UnsupportedPattern(pattern.to_string(), why);
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'(' && bytes[i + 1] == b'?' {
            let flags: String = pattern[i + 2..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
                .collect();
            if flags.chars().any(|c| matches!(c, 'x' | 'u' | 'R')) {
                return Err(bad("the x, u and R inline flags"));
            }
        }
        i += 1;
    }
    if header_value && pattern.contains(['^', '$']) {
        return Err(bad(
            "an anchor in a header value, which the template matches inside the whole header block",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateMeta {
    pub name: String,
    pub severity: String,
    pub cwe: Option<String>,
    pub cve: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NucleiTemplate {
    pub id: String,
    pub yaml: String,
}

fn has_content_matcher(o: &Oracle) -> bool {
    match o {
        Oracle::Status { .. } | Oracle::Callback { .. } => false,
        Oracle::BodyRegex { .. } | Oracle::HeaderRegex { .. } | Oracle::TimeAtLeastMs { .. } => {
            true
        }
        Oracle::All { oracles } => oracles.iter().any(has_content_matcher),
    }
}

fn dsl_str(raw: &str) -> Result<String, NucleiError> {
    if raw.chars().any(char::is_control) {
        return Err(NucleiError::Request(
            "a control character in a pattern".into(),
        ));
    }
    Ok(raw.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn dsl(o: &Oracle, n: u8) -> Result<String, NucleiError> {
    Ok(match o {
        Oracle::Status { status } => format!("status_code_{n} == {status}"),
        Oracle::BodyRegex { pattern } => {
            check_pattern(pattern, false)?;
            format!("regex('{}', body_{n})", dsl_str(pattern)?)
        }
        // The header name is matched without regard to case, the value exactly as the oracle
        // says (the flag is switched off for it).
        Oracle::HeaderRegex { name, pattern } => {
            check_pattern(pattern, true)?;
            format!(
                "regex('(?m)^(?i:{}):[ \\\\t]*(?-i:{})', all_headers_{n})",
                dsl_str(&regex::escape(name.trim()))?,
                dsl_str(pattern)?
            )
        }
        Oracle::TimeAtLeastMs { ms } => format!("duration_{n} >= {}", *ms as f64 / 1000.0),
        Oracle::Callback { .. } => {
            return Err(NucleiError::Request(
                "a callback oracle needs Penta's own catcher and has no template form".into(),
            ));
        }
        Oracle::All { oracles } => {
            let parts: Result<Vec<_>, _> = oracles.iter().map(|o| dsl(o, n)).collect();
            format!("({})", parts?.join(" && "))
        }
    })
}

fn raw_request(req: &PocRequest) -> Result<String, NucleiError> {
    let url = Url::parse(&req.url).map_err(|e| NucleiError::Request(e.to_string()))?;
    let target = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut out = format!("{} {target} HTTP/1.1\nHost: {{{{Hostname}}}}\n", req.method);
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(NucleiError::Request(format!("header '{k}' is not plain")));
        }
        out.push_str(&format!("{k}: {v}\n"));
    }
    match req.body.as_deref().filter(|b| !b.is_empty()) {
        Some(b) => out.push_str(&format!("\n{b}")),
        None => out.push('\n'),
    }
    if out.matches("{{").count() != 1 {
        return Err(NucleiError::TemplateSyntaxInRequest);
    }
    Ok(out)
}

/// Make the template for `poc`.
pub fn generate_template(
    poc: &PocArtifact,
    meta: &TemplateMeta,
) -> Result<NucleiTemplate, NucleiError> {
    let (Some(attack), Some(PocOracle::Http { oracle })) = (&poc.request, &poc.oracle) else {
        return Err(NucleiError::NotHttp);
    };
    let control = poc.control.as_ref().ok_or(NucleiError::NoControl)?;
    if !has_content_matcher(oracle) {
        return Err(NucleiError::WeakMatcher);
    }
    let expr = format!("{} && !({})", dsl(oracle, 1)?, dsl(oracle, 2)?);
    let id = format!("penta-{}", poc.id.trim_start_matches("poc-"));
    let mut classification = serde_json::Map::new();
    if let Some(c) = &meta.cwe {
        classification.insert("cwe-id".into(), json!(c.to_ascii_lowercase()));
    }
    if let Some(c) = meta.cve.as_ref().or(poc.cve.as_ref()) {
        classification.insert("cve-id".into(), json!(c));
    }
    let mut tags = vec!["penta".to_string()];
    tags.extend(meta.tags.iter().cloned());
    let doc = json!({
        "id": id,
        "info": {
            "name": meta.name,
            "author": "penta",
            "severity": meta.severity,
            "description": "Made from a minimized proof of concept; matches only when the attack triggers the behaviour and the control does not.",
            "tags": tags,
            "classification": Value::Object(classification),
        },
        "http": [{
            "raw": [raw_request(attack)?, raw_request(control)?],
            "req-condition": true,
            "matchers-condition": "and",
            "matchers": [{ "type": "dsl", "dsl": [expr] }],
        }],
    });
    let yaml = serde_yaml_ng::to_string(&doc).map_err(|e| NucleiError::Request(e.to_string()))?;
    Ok(NucleiTemplate { id, yaml })
}

/// Runs a template against one target and returns the template ids that matched.
#[allow(async_fn_in_trait)]
pub trait TemplateRunner {
    async fn run(&self, template: &NucleiTemplate, base_url: &str) -> Result<Vec<String>, String>;
}

/// The nuclei binary, run in the OS sandbox with its only network route the Penta proxy.
#[derive(Debug, Clone)]
pub struct NucleiBinary {
    pub program: PathBuf,
    pub proxy_url: String,
    pub scratch: PathBuf,
    /// The workspace folder, which the nuclei process cannot read.
    pub workspace_root: PathBuf,
}

impl NucleiBinary {
    /// `nuclei` on `PATH`.
    #[must_use]
    pub fn detect(proxy_url: &str, scratch: &Path, workspace_root: &Path) -> Option<Self> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|d| d.join("nuclei"))
            .find(|p| p.is_file())
            .map(|program| Self {
                program,
                proxy_url: proxy_url.to_string(),
                scratch: scratch.to_path_buf(),
                workspace_root: workspace_root.to_path_buf(),
            })
    }
}

impl TemplateRunner for NucleiBinary {
    async fn run(&self, template: &NucleiTemplate, base_url: &str) -> Result<Vec<String>, String> {
        if !proxy_only_enforced(detect_sandbox_backend(true)) {
            return Err(policy::sandbox::proxy_only_unavailable_reason().to_string());
        }
        std::fs::create_dir_all(&self.scratch).map_err(|e| e.to_string())?;
        let file = self.scratch.join(format!("{}.yaml", template.id));
        std::fs::write(&file, template.yaml.as_bytes()).map_err(|e| e.to_string())?;
        let args = vec![
            "-t".to_string(),
            file.display().to_string(),
            "-u".to_string(),
            base_url.to_string(),
            "-jsonl".into(),
            "-silent".into(),
            "-duc".into(),
            "-ni".into(),
            "-proxy".into(),
            self.proxy_url.clone(),
        ];
        let (deny_read, allow_read) = agent::repro::read_rules(&self.workspace_root, &self.scratch);
        let profile = SandboxProfile {
            working_dir: self.scratch.clone(),
            allow_network: true,
            use_os_sandbox: true,
            proxy_url: Some(self.proxy_url.clone()),
            timeout_secs: 120,
            max_output_bytes: 1024 * 1024,
            env_allowlist: [
                ("PATH".to_string(), "/usr/bin:/bin".to_string()),
                ("HOME".to_string(), self.scratch.display().to_string()),
            ]
            .into_iter()
            .collect(),
            proxy_only: true,
            deny_read,
            allow_read,
            egress: None,
            local_ports: Vec::new(),
        };
        let out = run_sandboxed_command(&self.program.display().to_string(), &args, &profile)
            .await
            .map_err(|e| e.to_string())?;
        Ok(out
            .stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["template-id"].as_str().map(str::to_string))
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Validation {
    /// It matched the vulnerable target and did not match the fixed one.
    Validated,
    /// It did not match the vulnerable target.
    MissesVulnerable,
    /// It matched the fixed target: it detects the pattern, not the bug.
    MatchesFixed,
    /// No nuclei could be run; the template is unvalidated.
    ConditionBlocked { reason: String },
}

/// Run `template` on `vulnerable` and on `fixed`.
pub async fn validate_template<R: TemplateRunner>(
    runner: &R,
    template: &NucleiTemplate,
    vulnerable: &RunningTarget,
    fixed: &RunningTarget,
) -> Validation {
    let blocked = |reason: String| Validation::ConditionBlocked { reason };
    let (Some(v), Some(f)) = (vulnerable.base_url(None), fixed.base_url(None)) else {
        return blocked("a target publishes no port".into());
    };
    let hit_vulnerable = match runner.run(template, &v).await {
        Ok(ids) => ids.contains(&template.id),
        Err(e) => return blocked(e),
    };
    let hit_fixed = match runner.run(template, &f).await {
        Ok(ids) => ids.contains(&template.id),
        Err(e) => return blocked(e),
    };
    match (hit_vulnerable, hit_fixed) {
        (true, false) => Validation::Validated,
        (false, _) => Validation::MissesVulnerable,
        (true, true) => Validation::MatchesFixed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent::poc_intake::{PocSource, parse_poc};

    fn poc(oracle: Oracle) -> PocArtifact {
        parse_poc(
            &PocSource::Curl("curl 'http://orig.test/api/products/search?q=%27'".into()),
            Some(PocOracle::Http { oracle }),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    fn meta() -> TemplateMeta {
        TemplateMeta {
            name: "SQL injection in product search".into(),
            severity: "high".into(),
            cwe: Some("CWE-89".into()),
            cve: None,
            tags: vec!["sqli".into()],
        }
    }

    #[test]
    fn the_template_embeds_attack_control_and_a_matcher_on_the_difference() {
        let t = generate_template(
            &poc(Oracle::BodyRegex {
                pattern: "SQL syntax".into(),
            }),
            &meta(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_yaml_ng::from_str(&t.yaml).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v["id"], t.id);
        assert_eq!(v["http"][0]["raw"].as_array().map(Vec::len), Some(2));
        let raw0 = v["http"][0]["raw"][0].as_str().unwrap_or("");
        assert!(
            raw0.starts_with("GET /api/products/search?q=%27 HTTP/1.1\nHost: {{Hostname}}\n"),
            "{raw0}"
        );
        let expr = v["http"][0]["matchers"][0]["dsl"][0].as_str().unwrap_or("");
        assert_eq!(
            expr,
            "regex('SQL syntax', body_1) && !(regex('SQL syntax', body_2))"
        );
        assert_eq!(v["info"]["classification"]["cwe-id"], "cwe-89");
        assert_eq!(v["http"][0]["req-condition"], true);
    }

    #[test]
    fn a_status_only_oracle_a_missing_control_or_template_syntax_is_refused() {
        let mut status_only = poc(Oracle::BodyRegex {
            pattern: "x".into(),
        });
        status_only.oracle = Some(PocOracle::Http {
            oracle: Oracle::Status { status: 500 },
        });
        assert!(matches!(
            generate_template(&status_only, &meta()),
            Err(NucleiError::WeakMatcher)
        ));
        let mut p = poc(Oracle::BodyRegex {
            pattern: "x".into(),
        });
        p.control = None;
        assert!(matches!(
            generate_template(&p, &meta()),
            Err(NucleiError::NoControl)
        ));
        let mut p = poc(Oracle::BodyRegex {
            pattern: "x".into(),
        });
        if let Some(r) = p.request.as_mut() {
            r.url = "http://orig.test/a?q={{base64_decode(1)}}".into();
        }
        assert!(matches!(
            generate_template(&p, &meta()),
            Err(NucleiError::TemplateSyntaxInRequest)
        ));
    }

    #[test]
    fn header_names_ignore_case_but_values_do_not_and_foreign_syntax_is_refused() {
        let t = generate_template(
            &poc(Oracle::HeaderRegex {
                name: "X-Debug".into(),
                pattern: "SQL".into(),
            }),
            &meta(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_yaml_ng::from_str(&t.yaml).unwrap_or_else(|e| panic!("{e}"));
        let expr = v["http"][0]["matchers"][0]["dsl"][0].as_str().unwrap_or("");
        assert!(
            expr.contains(r"(?i:X\\-Debug):") && expr.contains("(?-i:SQL)"),
            "{expr}"
        );
        for bad in [
            Oracle::HeaderRegex {
                name: "X".into(),
                pattern: "^SQL$".into(),
            },
            Oracle::BodyRegex {
                pattern: "(?x) a b".into(),
            },
        ] {
            let mut p = poc(Oracle::BodyRegex {
                pattern: "x".into(),
            });
            p.oracle = Some(PocOracle::Http { oracle: bad });
            assert!(
                matches!(
                    generate_template(&p, &meta()),
                    Err(NucleiError::UnsupportedPattern(..))
                ),
                "unsupported syntax must be refused"
            );
        }
    }

    #[test]
    fn patterns_with_quotes_stay_inside_their_dsl_string() {
        let t = generate_template(
            &poc(Oracle::All {
                oracles: vec![
                    Oracle::Status { status: 500 },
                    Oracle::BodyRegex {
                        pattern: "it's \\d+".into(),
                    },
                ],
            }),
            &meta(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_yaml_ng::from_str(&t.yaml).unwrap_or_else(|e| panic!("{e}"));
        let expr = v["http"][0]["matchers"][0]["dsl"][0].as_str().unwrap_or("");
        assert!(expr.contains(r"regex('it\'s \\d+', body_1)"), "{expr}");
    }

    struct Fake {
        matches_vulnerable_only: bool,
        always: bool,
        unavailable: bool,
    }

    impl TemplateRunner for Fake {
        async fn run(&self, t: &NucleiTemplate, base: &str) -> Result<Vec<String>, String> {
            if self.unavailable {
                return Err("nuclei is not installed".into());
            }
            let vulnerable = base.ends_with(":1");
            Ok(
                if self.always || (self.matches_vulnerable_only && vulnerable) {
                    vec![t.id.clone()]
                } else {
                    Vec::new()
                },
            )
        }
    }

    fn target(port: u16) -> RunningTarget {
        RunningTarget {
            project: "t".into(),
            compose_path: PathBuf::new(),
            ports: vec![lab::PublishedPort {
                service: "a".into(),
                container_port: port,
                host_port: port,
            }],
            urls: vec![format!("http://127.0.0.1:{port}")],
            fingerprint: lab::EnvFingerprint {
                compose_sha256: "x".into(),
                images: Vec::new(),
                observed_version: None,
            },
            readiness: lab::Readiness::default(),
        }
    }

    #[tokio::test]
    async fn a_template_is_validated_only_when_it_hits_the_vulnerable_target_and_misses_the_fixed_one()
     {
        let t = generate_template(
            &poc(Oracle::BodyRegex {
                pattern: "SQL".into(),
            }),
            &meta(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let (v, f) = (target(1), target(2));
        assert_eq!(
            validate_template(
                &Fake {
                    matches_vulnerable_only: true,
                    always: false,
                    unavailable: false
                },
                &t,
                &v,
                &f
            )
            .await,
            Validation::Validated
        );
        assert_eq!(
            validate_template(
                &Fake {
                    matches_vulnerable_only: false,
                    always: true,
                    unavailable: false
                },
                &t,
                &v,
                &f
            )
            .await,
            Validation::MatchesFixed
        );
        assert_eq!(
            validate_template(
                &Fake {
                    matches_vulnerable_only: false,
                    always: false,
                    unavailable: false
                },
                &t,
                &v,
                &f
            )
            .await,
            Validation::MissesVulnerable
        );
        assert!(matches!(
            validate_template(
                &Fake {
                    matches_vulnerable_only: false,
                    always: false,
                    unavailable: true
                },
                &t,
                &v,
                &f
            )
            .await,
            Validation::ConditionBlocked { .. }
        ));
    }
}
