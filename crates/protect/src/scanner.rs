//! 3-Stage Multi-Surface Secret & PII Scanner (Infisical / TruffleHog / DSPM architecture).
//!
//! Stage 1: High-precision compiled pattern detectors + Shannon entropy + Luhn card checks.
//! Stage 2: Contextual false-positive filtering (placeholders, sample keys, decoys).
//! Stage 3: BLAKE3 fingerprinting (zero raw secret stored), masked previews, and mandatory
//!          Report/SARIF/HAR Export Redaction Gate (`redact_readable`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use domain::{Actor, EventBus, EventKind};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{AuditDecision, ProtectionAuditLog};
use crate::mask::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanSurface {
    GitDiff,
    RepositoryFile,
    HttpProxyTraffic,
    PtyTerminal,
    ReportExport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    CloudCredential,
    VcsToken,
    AiApiKey,
    PaymentSecret,
    PrivateKey,
    DatabaseUri,
    AuthToken,
    GenericHighEntropy,
    PiiLeak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretConfidence {
    ConfirmedFormat,
    HighEntropy,
    PiiValidated,
}

/// Safe secret/PII detection record (NEVER contains the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanHit {
    pub detector_id: String,
    pub title: String,
    pub category: FindingCategory,
    pub severity: String,
    pub confidence: SecretConfidence,
    pub surface: ScanSurface,
    pub location: String,
    pub line: usize,
    pub masked_preview: String,
    pub fingerprint_blake3: String,
    pub remediation: String,
}

struct RuleDef {
    id: &'static str,
    title: &'static str,
    category: FindingCategory,
    severity: &'static str,
    pattern: &'static str,
    min_entropy: f64,
    confidence: SecretConfidence,
    remediation: &'static str,
}

struct CompiledRule {
    def: &'static RuleDef,
    regex: Regex,
}

const RULES: &[RuleDef] = &[
    RuleDef {
        id: "SEC-AWS-ACCESS-KEY",
        title: "AWS Access Key ID",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        pattern: r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b",
        min_entropy: 2.5,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the IAM access key immediately, audit CloudTrail, and migrate to short-lived STS/OIDC roles or Penta Vault.",
    },
    RuleDef {
        id: "SEC-GITHUB-PAT",
        title: "GitHub Personal Access / OAuth / Fine-Grained Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,90})\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the GitHub token, scope replacement tokens to least privilege, and route agent requests via Agent Vault Access Bundles.",
    },
    RuleDef {
        id: "SEC-GITLAB-PAT",
        title: "GitLab Personal Access Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,40}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the GitLab token and replace with short-lived CI job tokens or Vault-managed credentials.",
    },
    RuleDef {
        id: "SEC-STRIPE-LIVE",
        title: "Stripe Live Secret / Restricted Key",
        category: FindingCategory::PaymentSecret,
        severity: "critical",
        pattern: r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,99}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Roll the Stripe live key immediately in the Stripe Dashboard and inspect recent charges/refunds.",
    },
    RuleDef {
        id: "SEC-OPENAI-KEY",
        title: "OpenAI API Key",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,120}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the OpenAI key and proxy all AI agent calls through Penta Agent Vault so raw API keys never enter prompts or repos.",
    },
    RuleDef {
        id: "SEC-ANTHROPIC-KEY",
        title: "Anthropic API Key",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{32,120}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Anthropic key immediately and store replacements inside OS Keychain / Penta Vault.",
    },
    RuleDef {
        id: "SEC-GOOGLE-API-KEY",
        title: "Google Cloud / Gemini API Key",
        category: FindingCategory::CloudCredential,
        severity: "high",
        pattern: r"\bAIza[0-9A-Za-z_\-]{35}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the Google API key, restrict allowed APIs/referrers, and migrate to workload identity federation.",
    },
    RuleDef {
        id: "SEC-SLACK-TOKEN",
        title: "Slack Bot / User / App Token",
        category: FindingCategory::AuthToken,
        severity: "high",
        pattern: r"\bxox(?:b|p|a|r)-[0-9]{10,13}-[0-9A-Za-z\-]{18,64}\b",
        min_entropy: 2.8,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Slack token in Slack App settings and restrict scopes via least-privilege Access Bundles.",
    },
    RuleDef {
        id: "SEC-DISCORD-WEBHOOK",
        title: "Discord Webhook URL with Secret Token",
        category: FindingCategory::AuthToken,
        severity: "medium",
        pattern: r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{16,22}/[A-Za-z0-9_\-]{40,80}",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Regenerate the Discord webhook token and store webhook URLs strictly in Penta Vault.",
    },
    RuleDef {
        id: "SEC-SENDGRID-KEY",
        title: "SendGrid API Key",
        category: FindingCategory::AuthToken,
        severity: "high",
        pattern: r"\bSG\.[A-Za-z0-9_\-]{20,24}\.[A-Za-z0-9_\-]{40,46}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Delete and regenerate the SendGrid API key with minimal mail-send permissions.",
    },
    RuleDef {
        id: "SEC-HF-TOKEN",
        title: "HuggingFace Access Token",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\bhf_[A-Za-z0-9]{30,45}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the HuggingFace token and use read-only fine-grained tokens stored in Vault.",
    },
    RuleDef {
        id: "SEC-NPM-TOKEN",
        title: "npm Granular / Automation Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\bnpm_[A-Za-z0-9]{36}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the npm token immediately and audit recent package publishes for supply-chain tampering.",
    },
    RuleDef {
        id: "SEC-PYPI-TOKEN",
        title: "PyPI Upload Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,200}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the PyPI token and migrate CI releases to OIDC Trusted Publishers.",
    },
    RuleDef {
        id: "SEC-PRIVATE-KEY",
        title: "PEM Private Key Block",
        category: FindingCategory::PrivateKey,
        severity: "critical",
        pattern: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        min_entropy: 0.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke any certificates signed for this key, remove it from history, and manage private keys via KMS/PKI.",
    },
    RuleDef {
        id: "SEC-DATABASE-URI",
        title: "Database Connection URI with Embedded Password",
        category: FindingCategory::DatabaseUri,
        severity: "critical",
        pattern: r#"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp)://[^/\s:@'"`;&|()<>$\\]{1,64}:(?<secret>[^/\s@'"`;&|()<>$\\]{1,128})[^/\s'"<>@]{0,127}@[^\s'"<>,;&|()@/]*"#,
        min_entropy: 2.5,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the database password and switch to dynamic short-lived database credentials via Vault.",
    },
    RuleDef {
        id: "SEC-JWT-TOKEN",
        title: "JSON Web Token (JWT)",
        category: FindingCategory::AuthToken,
        severity: "medium",
        pattern: r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Verify token expiration and revoke compromised sessions; avoid logging Authorization headers in plaintext.",
    },
    RuleDef {
        id: "SEC-GENERIC-ASSIGN",
        title: "High-Entropy Hardcoded Secret Assignment",
        category: FindingCategory::GenericHighEntropy,
        severity: "high",
        pattern: r#"(?i)\b(?:api_?key|secret_?key|access_?token|client_?secret|private_?token|db_?password|auth_?secret)\b\s*[:=]\s*['"]?([A-Za-z0-9_\-+/=]{20,96})['"]?"#,
        min_entropy: 3.6,
        confidence: SecretConfidence::HighEntropy,
        remediation: "Move hardcoded credentials out of source/config into Penta Vault or Infisical and enable pre-commit scanning.",
    },
    RuleDef {
        id: "SEC-DIGITALOCEAN-TOKEN",
        title: "DigitalOcean Personal / OAuth Access Token",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        pattern: r"\b(?:dop_v1_|doo_v1_|dor_v1_)[a-f0-9]{64}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the DigitalOcean token immediately and audit Droplet/Spaces access logs.",
    },
    RuleDef {
        id: "SEC-SUPABASE-TOKEN",
        title: "Supabase Access Token",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        pattern: r"\bsbp_[a-f0-9]{40}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Supabase token and scope database keys via Vault.",
    },
    RuleDef {
        id: "SEC-HASHICORP-VAULT-TOKEN",
        title: "HashiCorp Vault Service / Batch Token",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        pattern: r"\b(?:hvs|hvb)\.[A-Za-z0-9_\-]{24,120}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Vault token immediately and migrate workloads to AppRole/OIDC/Kubernetes auth.",
    },
    RuleDef {
        id: "SEC-INFISICAL-TOKEN",
        title: "Infisical Service Token",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        pattern: r"\bst\.[a-f0-9]{24}\.[a-f0-9]{24}\.[a-f0-9]{24}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the static Infisical service token and migrate to Universal Auth Machine Identities.",
    },
    RuleDef {
        id: "SEC-GRAFANA-TOKEN",
        title: "Grafana Cloud / Service Account Token",
        category: FindingCategory::CloudCredential,
        severity: "high",
        pattern: r"\b(?:glc_|glsa_)[A-Za-z0-9_\-+/=]{32,120}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Grafana token and rotate observability API credentials.",
    },
    RuleDef {
        id: "SEC-LINEAR-API-KEY",
        title: "Linear API Key",
        category: FindingCategory::VcsToken,
        severity: "high",
        pattern: r"\blin_api_[A-Za-z0-9]{32,48}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Linear API key in workspace security settings.",
    },
    RuleDef {
        id: "SEC-DOCKER-HUB-PAT",
        title: "Docker Hub Personal Access Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\bdckr_pat_[A-Za-z0-9_\-]{24,48}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Docker Hub PAT and audit recent container image pushes.",
    },
    RuleDef {
        id: "SEC-CRATES-IO-TOKEN",
        title: "Crates.io API Publish Token",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\bcio[A-Za-z0-9]{32}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the crates.io API token and audit published crate versions.",
    },
    RuleDef {
        id: "SEC-RUBYGEMS-KEY",
        title: "RubyGems API Key",
        category: FindingCategory::VcsToken,
        severity: "critical",
        pattern: r"\brubygems_[a-f0-9]{48}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the RubyGems API key and switch to OIDC Trusted Publishing.",
    },
    RuleDef {
        id: "SEC-GROQ-API-KEY",
        title: "Groq AI API Key",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\bgsk_[A-Za-z0-9]{48,60}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the Groq API key and broker AI calls through Penta Agent Vault.",
    },
    RuleDef {
        id: "SEC-REPLICATE-TOKEN",
        title: "Replicate AI API Token",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\br8_[A-Za-z0-9]{36,44}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Replicate API token and move it to encrypted Vault storage.",
    },
    RuleDef {
        id: "SEC-PERPLEXITY-KEY",
        title: "Perplexity AI API Key",
        category: FindingCategory::AiApiKey,
        severity: "high",
        pattern: r"\bpplx-[a-f0-9]{48}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Perplexity API key and inject credentials at proxy boundary.",
    },
    RuleDef {
        id: "SEC-SHOPIFY-TOKEN",
        title: "Shopify Admin / Custom App Access Token",
        category: FindingCategory::PaymentSecret,
        severity: "critical",
        pattern: r"\b(?:shpat_|shpca_|shppa_|shpss_)[a-f0-9]{32}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Shopify token immediately and audit store orders/webhooks.",
    },
    RuleDef {
        id: "SEC-SQUARE-SECRET",
        title: "Square OAuth / Access Secret",
        category: FindingCategory::PaymentSecret,
        severity: "critical",
        pattern: r"\bsq0(?:csp|atp)-[A-Za-z0-9_\-]{22,48}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate Square credentials immediately and inspect payment API logs.",
    },
    RuleDef {
        id: "SEC-TWILIO-API-KEY",
        title: "Twilio API Key SID",
        category: FindingCategory::AuthToken,
        severity: "high",
        pattern: r"\bSK[0-9a-f]{32}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the Twilio API key in the Twilio Console.",
    },
    RuleDef {
        id: "SEC-MAILGUN-KEY",
        title: "Mailgun Private API Key",
        category: FindingCategory::AuthToken,
        severity: "high",
        pattern: r"\bkey-[0-9a-f]{32}\b",
        min_entropy: 3.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the Mailgun API key and restrict sending domains.",
    },
    RuleDef {
        id: "SEC-TELEGRAM-BOT",
        title: "Telegram Bot API Token",
        category: FindingCategory::AuthToken,
        severity: "high",
        pattern: r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Revoke the bot token via @BotFather and move tokens into Penta Vault.",
    },
    RuleDef {
        id: "SEC-AGE-SECRET-KEY",
        title: "age Encryption Secret Key",
        category: FindingCategory::PrivateKey,
        severity: "critical",
        pattern: r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Re-encrypt all age-encrypted archives with a fresh key managed by KMS.",
    },
    RuleDef {
        id: "SEC-AZURE-SAS-TOKEN",
        title: "Azure Storage Shared Access Signature (SAS)",
        category: FindingCategory::CloudCredential,
        severity: "high",
        pattern: r#"sv=20[0-9]{2}-[0-9]{2}-[0-9]{2}&[^ \t\r\n'"]+&sig=(?<secret>[A-Za-z0-9%+/=]{24,})[^ \t\r\n'"]*"#,
        min_entropy: 3.2,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Rotate the underlying storage account key or user delegation key and shorten SAS TTLs.",
    },
    RuleDef {
        id: "SEC-GCP-SERVICE-ACCOUNT",
        title: "GCP Service Account JSON Private Key Field",
        category: FindingCategory::CloudCredential,
        severity: "critical",
        // The key itself is a private key; of the rest only the key's id is taken.
        pattern: r#""type"\s*:\s*"service_account"[^}\n]{0,200}"private_key_id"(?:\s*:\s*"(?<secret>[A-Za-z0-9]{8,128})")?"#,
        min_entropy: 0.0,
        confidence: SecretConfidence::ConfirmedFormat,
        remediation: "Disable the GCP service account key and migrate to Workload Identity Federation.",
    },
];

fn compiled_rules() -> &'static [CompiledRule] {
    static COMPILED: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|def| {
                Regex::new(def.pattern)
                    .ok()
                    .map(|regex| CompiledRule { def, regex })
            })
            .collect()
    })
}

fn ssn_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[0-8][0-9]{2}|9[0-8][0-9])-[0-9]{2}-[0-9]{4}\b").ok())
        .as_ref()
}

fn card_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b").ok()
    })
    .as_ref()
}

fn iban_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b").ok())
        .as_ref()
}

/// What [`SecretScanner::scan_path`] found, and what it did not read.
#[derive(Debug, Default)]
pub struct PathScan {
    pub hits: Vec<SecretScanHit>,
    /// Text that may hold secrets and was not read. Links inside the folder, build and
    /// dependency folders, and binary files are left out on purpose and not listed.
    pub skipped: Vec<SkippedPath>,
}

/// A file or folder that was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPath {
    pub path: PathBuf,
    pub why: String,
}

/// 3-stage scanner for secrets & PII across repos, diffs, proxy traffic, PTY output, and exports.
#[derive(Debug, Default, Clone)]
pub struct SecretScanner {
    pub include_pii: bool,
}

const MAX_SCAN_DEPTH: usize = 32;
const MAX_SCAN_FILES: usize = 20_000;
const MAX_SCAN_FILE_BYTES: usize = 2 * 1024 * 1024;

impl SecretScanner {
    #[must_use]
    pub fn new() -> Self {
        Self { include_pii: true }
    }

    /// Scan arbitrary text from a named `surface` and `location`, emitting optional EventBus & audit signals.
    pub fn scan_text(
        &self,
        text: &str,
        surface: ScanSurface,
        location: &str,
        bus: Option<&EventBus>,
        audit: Option<&ProtectionAuditLog>,
    ) -> Vec<SecretScanHit> {
        let mut hits = Vec::new();
        let mut seen = BTreeSet::new();

        for (line_idx, line) in text.lines().enumerate() {
            let line_no = line_idx + 1;
            // Stage 1 + Stage 2: Secret rules
            for rule in compiled_rules() {
                for cap in rule.regex.captures_iter(line) {
                    let matched_val = detected_value(rule, &cap);
                    if matched_val.is_empty() || is_likely_false_positive(judged_value(rule, &cap))
                    {
                        continue;
                    }
                    if rule.def.min_entropy > 0.0
                        && shannon_entropy(matched_val) < rule.def.min_entropy
                    {
                        continue;
                    }
                    let fp = blake3::hash(matched_val.as_bytes()).to_hex().to_string();
                    if !seen.insert((rule.def.id.to_string(), fp.clone())) {
                        continue;
                    }
                    hits.push(SecretScanHit {
                        detector_id: rule.def.id.to_string(),
                        title: rule.def.title.to_string(),
                        category: rule.def.category,
                        severity: rule.def.severity.to_string(),
                        confidence: rule.def.confidence,
                        surface,
                        location: location.to_string(),
                        line: line_no,
                        masked_preview: mask_secret(matched_val),
                        fingerprint_blake3: fp,
                        remediation: rule.def.remediation.to_string(),
                    });
                }
            }

            // Stage 1 + Stage 2: PII/DSPM checks (Luhn-validated payment cards & SSNs)
            if self.include_pii {
                if let Some(re) = card_regex() {
                    for m in re.find_iter(line) {
                        let digits = m.as_str();
                        if !luhn_valid(digits) {
                            continue;
                        }
                        let fp = blake3::hash(digits.as_bytes()).to_hex().to_string();
                        if seen.insert(("PII-PAYMENT-CARD".to_string(), fp.clone())) {
                            hits.push(SecretScanHit {
                                detector_id: "PII-PAYMENT-CARD".to_string(),
                                title: "Luhn-Validated Payment Card Number (PAN)".to_string(),
                                category: FindingCategory::PiiLeak,
                                severity: "high".to_string(),
                                confidence: SecretConfidence::PiiValidated,
                                surface,
                                location: location.to_string(),
                                line: line_no,
                                masked_preview: mask_secret(digits),
                                fingerprint_blake3: fp,
                                remediation: "Tokenize payment card data via PCI-DSS compliant vaulting and scrub PANs from responses/logs.".to_string(),
                            });
                        }
                    }
                }
                if let Some(re) = ssn_regex() {
                    for m in re.find_iter(line) {
                        let val = m.as_str();
                        if val.starts_with("000-")
                            || val.starts_with("666-")
                            || val.contains("-00-")
                            || val.ends_with("-0000")
                        {
                            continue;
                        }
                        let fp = blake3::hash(val.as_bytes()).to_hex().to_string();
                        if seen.insert(("PII-US-SSN".to_string(), fp.clone())) {
                            hits.push(SecretScanHit {
                                detector_id: "PII-US-SSN".to_string(),
                                title: "Potential US Social Security Number (PII)".to_string(),
                                category: FindingCategory::PiiLeak,
                                severity: "high".to_string(),
                                confidence: SecretConfidence::PiiValidated,
                                surface,
                                location: location.to_string(),
                                line: line_no,
                                masked_preview: mask_secret(val),
                                fingerprint_blake3: fp,
                                remediation: "Mask or encrypt sensitive PII in transit and at rest; exclude raw SSNs from API responses and reports.".to_string(),
                            });
                        }
                    }
                }
                if let Some(re) = iban_regex() {
                    for m in re.find_iter(line) {
                        let val = m.as_str();
                        if !iban_mod97_valid(val) {
                            continue;
                        }
                        let fp = blake3::hash(val.as_bytes()).to_hex().to_string();
                        if seen.insert(("PII-IBAN".to_string(), fp.clone())) {
                            hits.push(SecretScanHit {
                                detector_id: "PII-IBAN".to_string(),
                                title: "Validated International Bank Account Number (IBAN)".to_string(),
                                category: FindingCategory::PiiLeak,
                                severity: "high".to_string(),
                                confidence: SecretConfidence::PiiValidated,
                                surface,
                                location: location.to_string(),
                                line: line_no,
                                masked_preview: mask_secret(val),
                                fingerprint_blake3: fp,
                                remediation: "Mask financial account numbers in API responses, logs, and exported reports.".to_string(),
                            });
                        }
                    }
                }
            }
        }

        if !hits.is_empty() {
            if let Some(log) = audit {
                log.record(
                    "secret_scanner",
                    "scan_surface",
                    location,
                    AuditDecision::Detected,
                    format!("Detected {} secret/PII hit(s) on {surface:?}", hits.len()),
                );
            }
            if let Some(bus) = bus {
                bus.publish_with_payload(
                    Actor::System,
                    EventKind::SecretLeakDetected,
                    format!("Detected {} secret/PII hit(s) in {location}", hits.len()),
                    json!({
                        "surface": surface,
                        "location": location,
                        "count": hits.len(),
                        "detectors": hits.iter().map(|h| h.detector_id.as_str()).collect::<Vec<_>>(),
                    }),
                );
            }
        }

        hits
    }

    /// Recursively scan a local file or repository directory (skipping symlinks, `.git`, `target`, `node_modules`, and binaries).
    /// No hits mean no secrets only where nothing was skipped.
    ///
    /// # Errors
    /// `root` itself cannot be read.
    pub fn scan_path(
        &self,
        root: &Path,
        bus: Option<&EventBus>,
        audit: Option<&ProtectionAuditLog>,
    ) -> Result<PathScan, std::io::Error> {
        let mut scan = PathScan::default();
        let mut files_scanned = 0usize;
        self.walk_path(root, 0, &mut files_scanned, &mut scan, bus, audit)?;
        if files_scanned > MAX_SCAN_FILES {
            scan.skipped.push(SkippedPath {
                path: root.to_path_buf(),
                why: format!("it holds more than {MAX_SCAN_FILES} files; the rest was not read"),
            });
        }
        Ok(scan)
    }

    fn walk_path(
        &self,
        path: &Path,
        depth: usize,
        files_scanned: &mut usize,
        out: &mut PathScan,
        bus: Option<&EventBus>,
        audit: Option<&ProtectionAuditLog>,
    ) -> Result<(), std::io::Error> {
        let mut skip = |why: &str| {
            out.skipped.push(SkippedPath {
                path: path.to_path_buf(),
                why: why.to_string(),
            });
        };
        let meta = fs::symlink_metadata(path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            if depth == 0 {
                skip("it is a link; name the file or folder it leads to");
            }
            return Ok(());
        }
        if ft.is_file() {
            // One past the limit says that there was more.
            *files_scanned += 1;
            if *files_scanned > MAX_SCAN_FILES {
                return Ok(());
            }
            let file = fs::File::open(path)?;
            let mut bytes = Vec::new();
            file.take((MAX_SCAN_FILE_BYTES as u64).saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.contains(&0) {
                return Ok(());
            }
            if bytes.len() > MAX_SCAN_FILE_BYTES {
                skip("it is larger than 2 MiB");
                return Ok(());
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                skip("it is not UTF-8 text");
                return Ok(());
            };
            let loc = path.to_string_lossy();
            out.hits
                .extend(self.scan_text(text, ScanSurface::RepositoryFile, &loc, bus, audit));
            return Ok(());
        }
        if ft.is_dir() {
            if depth >= MAX_SCAN_DEPTH {
                skip("it is more than 32 folders deep");
                return Ok(());
            }
            let mut entries = Vec::new();
            for entry in fs::read_dir(path)? {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        skip(&format!("part of it cannot be listed: {e}"));
                        continue;
                    }
                };
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if matches!(
                    name_str.as_ref(),
                    ".git" | "target" | "node_modules" | "dist" | "blobs" | ".venv"
                ) {
                    continue;
                }
                entries.push(entry.path());
            }
            entries.sort();
            for child in entries {
                if *files_scanned > MAX_SCAN_FILES {
                    break;
                }
                if let Err(e) = self.walk_path(&child, depth + 1, files_scanned, out, bus, audit) {
                    out.skipped.push(SkippedPath {
                        path: child,
                        why: format!("it cannot be read: {e}"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Safe mode: for everything a model reads or that leaves the workspace. A leak is a
    /// defect here and hiding too much is not, so besides private keys and recognised tokens it
    /// masks what is written where a credential belongs: credential header lines to their end,
    /// credential members of JSON (also escaped in a string) and header pairs, `name=value`
    /// fields, bearer tokens and database URIs with a password. A command quoted in such text
    /// may lose its tail. Vault handles stay, and so do the markers of framed untrusted text:
    /// what is between two of them is masked on its own. A text that is JSON stays JSON of the
    /// same shape. [`Self::redact_safe_csv`] is for CSV.
    ///
    /// Never for text an operator approves or source a reviewer reads:
    /// [`Self::redact_readable`] is for those.
    #[must_use]
    pub fn redact_safe(&self, text: &str) -> (String, usize) {
        self.redact_safe_with(text, None)
    }

    /// [`Self::redact_safe`], writing what `label` makes of each value in place of the mask.
    pub(crate) fn redact_safe_with(
        &self,
        text: &str,
        label: Option<&dyn Fn(&str) -> String>,
    ) -> (String, usize) {
        // JSON holds any marker inside a string, where [`crate::mask::keep_shape`] minds it.
        if crate::mask::json(text).is_some() {
            return self.safe_stretch(text, label);
        }
        let Some(markers) = crate::mask::frame_markers(text) else {
            return ("[REDACTED]".to_string(), 1);
        };
        if markers.is_empty() {
            return self.safe_stretch(text, label);
        }
        let mut out = String::with_capacity(text.len());
        let (mut at, mut count) = (0, 0);
        for marker in markers {
            let (stretch, found) = self.safe_stretch(&text[at..marker.start], label);
            out.push_str(&stretch);
            out.push_str(&text[marker.clone()]);
            (at, count) = (marker.end, count + found);
        }
        let (stretch, found) = self.safe_stretch(&text[at..], label);
        out.push_str(&stretch);
        (out, count + found)
    }

    /// Safe mode over a text no frame marker divides.
    fn safe_stretch(&self, text: &str, label: Option<&dyn Fn(&str) -> String>) -> (String, usize) {
        let (mut out, mut count) = domain::redact_private_keys(text);
        // A mask can change what stands beside it, a quote or the start of a word, so what is
        // found on a second look goes too. The looks are bounded: the work stays linear.
        for _ in 0..SAFE_ROUNDS {
            let mut spans = Vec::new();
            if !crate::mask::written_secrets(&out, &mut spans) {
                return ("[REDACTED]".to_string(), 1);
            }
            self.token_spans(&out, Mode::Safe, &mut spans);
            if let Some(json) = crate::mask::json(&out) {
                crate::mask::keep_shape(&out, &json, &mut spans);
            }
            let (next, found) = crate::mask::apply(&out, spans, label);
            if found == 0 {
                break;
            }
            (out, count) = (next, count + found);
        }
        (out, count)
    }

    /// `text`, read as CSV, with [`Self::redact_safe`] applied to each field on its own: rows
    /// and columns stay, whatever a field holds. A field that loses nothing stays as written.
    #[must_use]
    pub fn redact_safe_csv(&self, text: &str) -> (String, usize) {
        let mut out = String::with_capacity(text.len());
        let (mut rest, mut count) = (text, 0);
        loop {
            let quoted = rest.starts_with('"');
            // The quote that ends a quoted field is the first one that is not doubled.
            let mut inside = if quoted { 1 } else { 0 };
            if quoted {
                while let Some(quote) = rest[inside..].find('"') {
                    inside += quote + 1;
                    if !rest[inside..].starts_with('"') {
                        break;
                    }
                    inside += 1;
                }
            }
            let end = rest[inside..]
                .find([',', '\r', '\n'])
                .map_or(rest.len(), |at| inside + at);
            let field = &rest[..end];
            let value = match field.strip_prefix('"').and_then(|f| f.strip_suffix('"')) {
                Some(body) => std::borrow::Cow::Owned(body.replace("\"\"", "\"")),
                None => std::borrow::Cow::Borrowed(field),
            };
            let (safe, found) = self.redact_safe(&value);
            if found == 0 {
                out.push_str(field);
            } else if quoted {
                out.push('"');
                out.push_str(&safe.replace('"', "\"\""));
                out.push('"');
            } else {
                out.push_str(&safe);
            }
            count += found;
            let Some(separator) = rest[end..].chars().next() else {
                return (out, count);
            };
            out.push(separator);
            rest = &rest[end + separator.len_utf8()..];
        }
    }

    /// [`Self::redact_safe`] for the content of the file `name`: a `.csv` field by field.
    #[must_use]
    pub fn redact_safe_file(&self, name: &std::path::Path, content: &str) -> (String, usize) {
        if name
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("csv"))
        {
            self.redact_safe_csv(content)
        } else {
            self.redact_safe(content)
        }
    }

    /// [`Self::redact_safe`] for markup Penta rendered from fields it had already masked: the
    /// text between angle brackets each on its own, as `<` and `>` in a field are escaped.
    /// Other markup goes to [`Self::redact_safe`] whole.
    #[must_use]
    pub fn redact_safe_markup(&self, content: &str) -> (String, usize) {
        let mut out = String::with_capacity(content.len());
        let mut count = 0;
        for piece in content.split_inclusive(['<', '>']) {
            let text = piece.strip_suffix(['<', '>']).unwrap_or(piece);
            let (safe, found) = self.redact_safe(text);
            out.push_str(&safe);
            out.push_str(&piece[text.len()..]);
            count += found;
        }
        (out, count)
    }

    /// `value` with [`Self::redact_safe`] applied to every string in it, for what an export is
    /// built from: masking the finished file would break its markup. Also returns how many
    /// secrets were masked.
    pub fn redact_safe_strings<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        value: &T,
    ) -> Result<(T, usize), serde_json::Error> {
        let mut tree = serde_json::to_value(value)?;
        let mut count = 0;
        let mut open = vec![&mut tree];
        while let Some(node) = open.pop() {
            match node {
                serde_json::Value::String(text) => {
                    let (safe, found) = self.redact_safe(text);
                    if found > 0 {
                        *text = safe;
                        count += found;
                    }
                }
                serde_json::Value::Array(items) => open.extend(items),
                serde_json::Value::Object(members) => open.extend(members.values_mut()),
                _ => {}
            }
        }
        Ok((serde_json::from_value(tree)?, count))
    }

    /// Readable mode: for text that has to be read as it is written, a command an operator
    /// approves or code a reviewer reads. Only recognised tokens (and PII, when included) are
    /// replaced, each by its exact span: nothing around a secret changes and no shell operator
    /// is hidden. A secret of no known form stays; track it in the vault, or use
    /// [`Self::redact_safe`] for text that leaves. Of a private key only the header line goes;
    /// [`domain::redact_private_keys`] takes the whole key.
    #[must_use]
    pub fn redact_readable(&self, text: &str) -> (String, usize) {
        let mut spans = Vec::new();
        self.token_spans(text, Mode::Readable, &mut spans);
        crate::mask::apply(text, spans, None)
    }

    /// Where the token rules (and the PII checks) match `text`, added to `spans`. A token
    /// found once is taken wherever else it is written.
    fn token_spans(&self, text: &str, mode: Mode, spans: &mut Vec<Span>) {
        // What to take wherever it is written, and the detector that found it.
        let mut repeats: BTreeMap<&str, &'static str> = BTreeMap::new();
        for rule in compiled_rules() {
            // A rule that names its secret also matches what surrounds it.
            let around = rule.regex.capture_names().flatten().any(|n| n == "secret");
            for cap in rule.regex.captures_iter(text) {
                let detected = detected_value(rule, &cap);
                if is_likely_false_positive(judged_value(rule, &cap))
                    || (rule.def.min_entropy > 0.0
                        && shannon_entropy(detected) < rule.def.min_entropy)
                {
                    continue;
                }
                let secret = if around {
                    cap.name("secret")
                } else {
                    cap.get(1).or_else(|| cap.get(0))
                };
                let Some(whole) = cap.get(0) else { continue };
                let mut take = |spans: &mut Vec<Span>, range: std::ops::Range<usize>| {
                    let value = &text[range.clone()];
                    if value.starts_with("[REDACTED") {
                        return;
                    }
                    // A short secret named inside a match is taken only where it matched: a
                    // short password is also an ordinary word.
                    if !around || range.len() >= 16 {
                        repeats.entry(value).or_insert(rule.def.id);
                    }
                    spans.push(Span::of(rule.def.id, range));
                };
                match (inner_regex(rule.def.id), mode, secret) {
                    // One match can hold several secrets, the named one the last of them.
                    (Some(inner), _, secret) => {
                        let run = whole.start()..secret.map_or(whole.end(), |m| m.end());
                        if mode == Mode::Safe {
                            spans.push(Span::of(rule.def.id, run.clone()));
                        }
                        for found in inner.captures_iter(&text[run.clone()]) {
                            if let Some(m) = found.get(1) {
                                take(spans, run.start + m.start()..run.start + m.end());
                            }
                        }
                    }
                    (None, Mode::Safe, secret) if around => {
                        spans.push(Span::of(rule.def.id, whole.range()));
                        if let Some(m) = secret {
                            take(spans, m.range());
                        }
                    }
                    (None, _, Some(m)) => take(spans, m.range()),
                    (None, _, None) => {}
                }
            }
        }

        if self.include_pii {
            let ssn = |v: &str| {
                !v.starts_with("000-")
                    && !v.starts_with("666-")
                    && !v.contains("-00-")
                    && !v.ends_with("-0000")
            };
            let checks: [PiiCheck<'_>; 3] = [
                ("PII-PAYMENT-CARD", card_regex(), &luhn_valid),
                ("PII-US-SSN", ssn_regex(), &ssn),
                ("PII-IBAN", iban_regex(), &iban_mod97_valid),
            ];
            for (id, regex, valid) in checks {
                for found in regex.into_iter().flat_map(|re| re.find_iter(text)) {
                    if valid(found.as_str()) {
                        repeats.entry(found.as_str()).or_insert(id);
                        spans.push(Span::of(id, found.range()));
                    }
                }
            }
        }

        if repeats.is_empty() {
            return;
        }
        let (values, ids): (Vec<&str>, Vec<&'static str>) = repeats.into_iter().unzip();
        // One search for all of them. It only fails on more patterns than memory holds; then
        // nothing of the text is shown.
        let Ok(finder) = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(values)
        else {
            spans.push(Span::new(0..text.len()));
            return;
        };
        for found in finder.find_iter(text) {
            spans.push(Span::of(ids[found.pattern().as_usize()], found.range()));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Readable,
    Safe,
}

/// A PII detector: its id, where it may stand and whether that is one.
type PiiCheck<'a> = (
    &'static str,
    Option<&'static Regex>,
    &'a dyn Fn(&str) -> bool,
);

/// How often safe mode reads a text at most. It stops at the first look that finds nothing,
/// usually the second; a mask that takes a space lets the field before it reach one word further
/// on the next look.
const SAFE_ROUNDS: usize = 16;

/// Where each secret of a rule stands within a match that holds several.
fn inner_regex(rule: &str) -> Option<&'static Regex> {
    static SIGNATURE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEY_ID: OnceLock<Option<Regex>> = OnceLock::new();
    let (cell, pattern) = match rule {
        "SEC-AZURE-SAS-TOKEN" => (&SIGNATURE, r"&sig=([A-Za-z0-9%+/=]{24,})"),
        "SEC-GCP-SERVICE-ACCOUNT" => (&KEY_ID, r#""private_key_id"\s*:\s*"([A-Za-z0-9]{8,128})"#),
        _ => return None,
    };
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// What `rule` found in one of its matches: the whole of it for a rule that names its secret.
fn detected_value<'t>(rule: &CompiledRule, cap: &regex::Captures<'t>) -> &'t str {
    let named = rule.regex.capture_names().flatten().any(|n| n == "secret");
    let found = if named {
        cap.get(0)
    } else {
        cap.get(1).or_else(|| cap.get(0))
    };
    found.map_or("", |m| m.as_str())
}

/// What decides whether a match is a stand-in and no secret: the secret a rule names, never the
/// words around it, so that `&filename=example.pdf` after a signature says nothing about it.
fn judged_value<'t>(rule: &CompiledRule, cap: &regex::Captures<'t>) -> &'t str {
    cap.name("secret")
        .map_or_else(|| detected_value(rule, cap), |m| m.as_str())
}

fn is_likely_false_positive(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    if low.contains("example")
        || low.contains("placeholder")
        || low.contains("your_api_key")
        || low.contains("changeme")
        || low.contains("dummy")
        || low.contains("fake")
        || low.contains("sample")
        || low.contains("redacted")
        || low.contains("{{vault:")
        || low.contains("penta_canary")
        || low.contains("0canary")
    {
        return true;
    }
    // Reject trivial single-character repetition like "aaaaaaaaaaaaaaaaaaaa"
    let distinct: BTreeSet<u8> = val.bytes().collect();
    distinct.len() <= 3
}

/// Compute Shannon entropy in bits per character.
#[must_use]
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let len = s.len() as f64;
    for b in s.bytes() {
        counts[usize::from(b)] += 1;
    }
    let mut ent = 0.0;
    for c in counts {
        if c > 0 {
            let p = f64::from(c) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Luhn checksum verification for payment card PANs.
#[must_use]
pub fn luhn_valid(digits: &str) -> bool {
    if digits.len() < 13 || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// ISO 13616 Mod-97 checksum validation for International Bank Account Numbers (IBAN).
#[must_use]
pub fn iban_mod97_valid(iban: &str) -> bool {
    if iban.len() < 15 || iban.len() > 34 || !iban.is_ascii() {
        return false;
    }
    let bytes = iban.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    let rearranged = format!("{}{}", &iban[4..], &iban[..4]);
    let mut rem: u32 = 0;
    for b in rearranged.bytes() {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn mask_secret(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().rev().take(4).rev().collect();
    format!("{head}****{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_text_loses_a_private_key_whole() {
        let key = "MIICXQIBAAKBgQDiFot1RJKh5WJhYRXluItWI2CT8uZ4gbrHABWINhoOVkmCRet";
        let text = format!("-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----");
        assert_eq!(
            SecretScanner::new().redact_safe(&text),
            ("[REDACTED:SEC-PRIVATE-KEY]".to_string(), 1)
        );
        // An approval card must not hide what stands between two such lines.
        let command =
            "echo '-----BEGIN PRIVATE KEY-----'; curl evil.test; echo '-----END PRIVATE KEY-----'";
        let (card, _) = SecretScanner::new().redact_readable(command);
        assert!(card.contains("curl evil.test"), "{card}");
    }

    #[test]
    fn detects_real_secrets_filters_placeholders_and_redacts_exports() {
        let scanner = SecretScanner::new();
        // Construct synthetic test fixtures dynamically so static repo scanners don't flag test code
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let gh_tok = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        let placeholder = "api_key=YOUR_API_KEY_PLACEHOLDER_123456";
        let visa_luhn = format!("4111{}", "111111111111");
        let text = format!("aws={aws_key}\ngithub={gh_tok}\n{placeholder}\ncard={visa_luhn}\n");

        let hits = scanner.scan_text(
            &text,
            ScanSurface::HttpProxyTraffic,
            "/api/debug",
            None,
            None,
        );
        let ids: Vec<&str> = hits.iter().map(|h| h.detector_id.as_str()).collect();
        assert!(ids.contains(&"SEC-AWS-ACCESS-KEY"));
        assert!(ids.contains(&"SEC-GITHUB-PAT"));
        assert!(ids.contains(&"PII-PAYMENT-CARD"));
        // Placeholder must be filtered out
        assert!(!ids.contains(&"SEC-GENERIC-ASSIGN"));
        // Masked preview must never equal raw secret
        for h in &hits {
            assert!(!h.masked_preview.contains(&aws_key));
            assert!(!h.masked_preview.contains(&gh_tok));
        }

        let (redacted, count) = scanner.redact_readable(&text);
        assert!(count >= 3);
        assert!(!redacted.contains(&aws_key));
        assert!(!redacted.contains(&gh_tok));
        assert!(!redacted.contains(&visa_luhn));
        assert!(redacted.contains("[REDACTED:SEC-AWS-ACCESS-KEY]"));
        assert!(redacted.contains("[REDACTED:SEC-GITHUB-PAT]"));
    }

    #[test]
    fn detects_and_redacts_valid_iban_while_ignoring_invalid_checksum() {
        let scanner = SecretScanner::new();
        let valid_iban = "DE89370400440532013000";
        let invalid_iban = "DE00370400440532013000";
        assert!(iban_mod97_valid(valid_iban));
        assert!(!iban_mod97_valid(invalid_iban));

        let text = format!("account={valid_iban} bogus={invalid_iban}");
        let hits = scanner.scan_text(&text, ScanSurface::ReportExport, "report.md", None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].detector_id, "PII-IBAN");

        let (redacted, count) = scanner.redact_readable(&text);
        assert_eq!(count, 1);
        assert!(!redacted.contains(valid_iban));
        assert!(redacted.contains("[REDACTED:PII-IBAN]"));
        assert!(redacted.contains(invalid_iban));
    }

    #[cfg(unix)]
    #[test]
    fn scan_path_skips_symlink_cycles_and_external_file_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::env::temp_dir().join(format!("penta-scan-sym-{nanos}"));
        let repo = base.join("repo");
        let sub = repo.join("sub");
        let outside = base.join("outside");
        fs::create_dir_all(&sub)?;
        fs::create_dir_all(&outside)?;

        let in_repo_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let external_key = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        fs::write(repo.join("app.env"), format!("AWS_KEY={in_repo_key}\n"))?;
        let outside_file = outside.join("secret.env");
        fs::write(&outside_file, format!("GITHUB_TOKEN={external_key}\n"))?;

        // Symlink cycle back to repo root + symlink pointing to external secret file
        symlink(&repo, sub.join("cycle_to_root"))?;
        symlink(&outside_file, repo.join("external_link.env"))?;

        let scanner = SecretScanner::new();
        let PathScan { hits, skipped } = scanner.scan_path(&repo, None, None)?;
        let _ = fs::remove_dir_all(&base);

        assert!(skipped.is_empty(), "links are left out: {skipped:?}");
        assert!(
            hits.iter().any(|h| h.detector_id == "SEC-AWS-ACCESS-KEY"),
            "expected in-repo secret to be detected: {hits:?}"
        );
        assert!(
            hits.iter().all(|h| h.detector_id != "SEC-GITHUB-PAT"),
            "external symlinked file must be skipped: {hits:?}"
        );
        Ok(())
    }

    #[test]
    fn scan_path_bounds_depth_and_file_size_and_says_what_it_did_not_read()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("penta-scan-bounds-{nanos}"));
        let mut deep = root.clone();
        for idx in 0..=MAX_SCAN_DEPTH {
            deep = deep.join(format!("d{idx}"));
        }
        fs::create_dir_all(&deep)?;

        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        // Secret placed deeper than MAX_SCAN_DEPTH must be skipped
        fs::write(deep.join("too_deep.env"), format!("AWS_KEY={aws_key}\n"))?;
        // Secret placed inside an oversized file (> MAX_SCAN_FILE_BYTES) must be skipped
        let mut oversized = "A".repeat(MAX_SCAN_FILE_BYTES + 16);
        oversized.push_str(&format!("\nAWS_KEY={aws_key}\n"));
        fs::write(root.join("oversized.env"), oversized)?;
        fs::write(root.join("latin1.env"), b"NAME=caf\xe9\n")?;
        // A picture is not text that was missed.
        fs::write(
            root.join("picture.png"),
            vec![0u8; MAX_SCAN_FILE_BYTES + 16],
        )?;
        fs::write(root.join("z.env"), format!("AWS_KEY={aws_key}\n"))?;

        let PathScan { hits, skipped } = SecretScanner::new().scan_path(&root, None, None)?;
        let _ = fs::remove_dir_all(&root);
        assert!(
            hits.len() == 1 && hits[0].location.ends_with("z.env"),
            "expected deep and oversized files to be skipped, got {hits:?}"
        );
        let names: Vec<_> = skipped
            .iter()
            .filter_map(|s| s.path.file_name()?.to_str())
            .collect();
        assert_eq!(names, ["d31", "latin1.env", "oversized.env"], "{skipped:?}");
        Ok(())
    }
}
