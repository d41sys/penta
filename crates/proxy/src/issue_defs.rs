//! The catalogue of issue definitions: one [`IssueDef`] per rule the engine can raise, as
//! Target › Issues lists them. A definition's `id` is what the engine stores: a passive alert's
//! `rule_id`, or a finding's `vuln_class` (an active check's slug, an API rule id).
//!
//! Rules an operator writes (YAML audit templates, `YAML-…`, and custom active checks,
//! `custom:…`) are not here: they define themselves. The tests read the modules that raise
//! issues and fail when one of their rule ids has no definition, or a definition names a rule
//! no module raises.

use std::cmp::Ordering;

/// Whether a rule only reads traffic or sends its own requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueKind {
    Passive,
    Active,
}

impl IssueKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Passive => "Passive",
            Self::Active => "Active",
        }
    }
}

/// Issue severity, lowest first so `Ord` sorts by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    /// The severity a stored record names (`"high"`, `"informational"`, …), any case.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" | "moderate" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "info" | "informational" | "information" | "none" => Some(Self::Info),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Info => "Information",
        }
    }
}

/// One rule the engine can raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssueDef {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: IssueKind,
    /// The highest severity the rule raises.
    pub typical_severity: Severity,
    pub cwe: Option<u32>,
    pub description: &'static str,
    pub remediation: &'static str,
    pub references: &'static [&'static str],
}

impl IssueDef {
    /// `https://cwe.mitre.org/data/definitions/<n>.html` for the definition's CWE.
    #[must_use]
    pub fn cwe_url(&self) -> Option<String> {
        self.cwe
            .map(|n| format!("https://cwe.mitre.org/data/definitions/{n}.html"))
    }
}

/// Every definition, in catalogue order (passive, then active).
#[must_use]
pub fn catalog() -> &'static [IssueDef] {
    CATALOG
}

/// The definition of the rule stored as `id`, if the engine raises it.
#[must_use]
pub fn find(id: &str) -> Option<&'static IssueDef> {
    CATALOG.iter().find(|d| d.id == id)
}

/// Definitions sorted for a table: by severity (highest first), then name.
#[must_use]
pub fn compare_by_severity(a: &IssueDef, b: &IssueDef) -> Ordering {
    b.typical_severity
        .cmp(&a.typical_severity)
        .then_with(|| a.name.cmp(b.name))
}

const MDN_CSP: &str =
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy";
const MDN_CORS: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS";
const PS_CORS: &str = "https://portswigger.net/web-security/cors";
const MDN_SET_COOKIE: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie";
const OWASP_REDIRECTS: &str = "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html";
const OWASP_ERRORS: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html";
const OWASP_JWT: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html";
const OWASP_COMPONENTS: &str =
    "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/";
const OWASP_SECRETS: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html";

const SCA_DESCRIPTION: &str = "A response loads or contains a JavaScript library whose version has published security advisories. The alert names the version and each advisory that affects it.";
const SCA_REMEDIATION: &str = "Upgrade the library to a version past every listed advisory's fix, or remove it if the page no longer needs it.";
const SECRET_DESCRIPTION: &str = "A response body contains a value in this credential's format. Anyone who can read the response, its logs or caches can use the credential.";
const PII_DESCRIPTION: &str = "A response body contains personal or financial data that passed a validity check. Anyone who can read the response, its logs or caches can read it.";

/// An OWASP API Security Top 10 (2023) category: what an API rule's description says and links.
struct ApiCategory {
    description: &'static str,
    references: &'static [&'static str],
}

const API1: ApiCategory = ApiCategory {
    description: "OWASP API1:2023, broken object level authorization. An endpoint addresses objects by identifiers a caller can guess or change to reach objects that are not theirs.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
    ],
};
const API2: ApiCategory = ApiCategory {
    description: "OWASP API2:2023, broken authentication. Credentials or tokens travel or are checked in a way that lets them leak or be reused.",
    references: &["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"],
};
const API3: ApiCategory = ApiCategory {
    description: "OWASP API3:2023, broken object property level authorization. An endpoint returns properties the caller should not see, or accepts properties the caller should not set.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
    ],
};
const API4: ApiCategory = ApiCategory {
    description: "OWASP API4:2023, unrestricted resource consumption. A single request can make the server do unbounded work or return unbounded data.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
    ],
};
const API5: ApiCategory = ApiCategory {
    description: "OWASP API5:2023, broken function level authorization. Administrative or privileged functions answer callers who lack the role for them.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
    ],
};
const API8: ApiCategory = ApiCategory {
    description: "OWASP API8:2023, security misconfiguration. The API or its server is configured in a way that exposes data or weakens browser protections.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/",
    ],
};
const API9: ApiCategory = ApiCategory {
    description: "OWASP API9:2023, improper inventory management. Old, undocumented or debug API surfaces are reachable.",
    references: &[
        "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
    ],
};

const fn passive(
    id: &'static str,
    name: &'static str,
    typical_severity: Severity,
    cwe: Option<u32>,
    description: &'static str,
    remediation: &'static str,
    references: &'static [&'static str],
) -> IssueDef {
    IssueDef {
        id,
        name,
        kind: IssueKind::Passive,
        typical_severity,
        cwe,
        description,
        remediation,
        references,
    }
}

const fn active(
    id: &'static str,
    name: &'static str,
    typical_severity: Severity,
    cwe: Option<u32>,
    description: &'static str,
    remediation: &'static str,
    references: &'static [&'static str],
) -> IssueDef {
    IssueDef {
        kind: IssueKind::Active,
        ..passive(
            id,
            name,
            typical_severity,
            cwe,
            description,
            remediation,
            references,
        )
    }
}

const fn sca(
    id: &'static str,
    name: &'static str,
    severity: Severity,
    references: &'static [&'static str],
) -> IssueDef {
    passive(
        id,
        name,
        severity,
        Some(1104),
        SCA_DESCRIPTION,
        SCA_REMEDIATION,
        references,
    )
}

const fn secret(
    id: &'static str,
    name: &'static str,
    severity: Severity,
    remediation: &'static str,
) -> IssueDef {
    passive(
        id,
        name,
        severity,
        Some(200),
        SECRET_DESCRIPTION,
        remediation,
        &[OWASP_SECRETS],
    )
}

const fn pii(id: &'static str, name: &'static str, remediation: &'static str) -> IssueDef {
    passive(
        id,
        name,
        Severity::High,
        Some(359),
        PII_DESCRIPTION,
        remediation,
        &[],
    )
}

const fn api(
    id: &'static str,
    name: &'static str,
    kind: IssueKind,
    typical_severity: Severity,
    cwe: u32,
    category: ApiCategory,
    remediation: &'static str,
) -> IssueDef {
    IssueDef {
        id,
        name,
        kind,
        typical_severity,
        cwe: Some(cwe),
        description: category.description,
        remediation,
        references: category.references,
    }
}

const CATALOG: &[IssueDef] = &[
    // ---- Passive checks (`passive.rs`) ----
    passive(
        "PASSIVE-HDR-CSP",
        "Missing Content-Security-Policy header",
        Severity::Medium,
        Some(693),
        "An HTML response has no Content-Security-Policy header, so the browser runs any script an injection puts in the page.",
        "Send a Content-Security-Policy that limits script, style and frame sources to the origins the page needs, without 'unsafe-inline' or 'unsafe-eval'.",
        &[MDN_CSP],
    ),
    passive(
        "PASSIVE-HDR-CSP-WEAK",
        "Weak Content-Security-Policy directive",
        Severity::Medium,
        Some(693),
        "The response's Content-Security-Policy lets injected script run anyway: it allows 'unsafe-inline', 'unsafe-eval' or a source such as * or https:, or it has no directive that limits scripts.",
        "Set script-src, or default-src, without the weak sources the alert lists; use nonces or hashes for inline script instead of 'unsafe-inline'.",
        &[MDN_CSP],
    ),
    passive(
        "PASSIVE-HDR-XCTO",
        "Missing X-Content-Type-Options: nosniff",
        Severity::Low,
        Some(693),
        "The response has no X-Content-Type-Options: nosniff header, so a browser may guess its type and run content uploaded as data as script or HTML.",
        "Send X-Content-Type-Options: nosniff on every response, and a correct Content-Type.",
        &["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
    ),
    passive(
        "PASSIVE-HDR-XFO",
        "Missing X-Frame-Options clickjacking header",
        Severity::Low,
        Some(1021),
        "An HTML response has neither X-Frame-Options nor a CSP frame-ancestors directive, so another site can frame the page and trick a user into clicking it.",
        "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY or SAMEORIGIN).",
        &["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
    ),
    passive(
        "PASSIVE-HDR-HSTS",
        "Missing Strict-Transport-Security (HSTS) header",
        Severity::Low,
        Some(319),
        "An HTTPS response has no Strict-Transport-Security header, so a browser may still reach the site over plain HTTP, where traffic can be read or changed.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
        &["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
    ),
    passive(
        "PASSIVE-HDR-REFERRER-POLICY",
        "Missing or unsafe Referrer-Policy header",
        Severity::Low,
        Some(200),
        "The response has no Referrer-Policy, or one that sends the full URL to other sites, so paths and query strings (with any tokens in them) leak in the Referer header.",
        "Send Referrer-Policy: strict-origin-when-cross-origin or a stricter value.",
        &["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
    ),
    passive(
        "PASSIVE-CORS-WILDCARD-CREDS",
        "Permissive CORS wildcard with Access-Control-Allow-Credentials",
        Severity::High,
        Some(942),
        "The response sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true, a policy that trusts every origin.",
        "Answer only origins on an explicit allowlist, and send credentials only to them.",
        &[MDN_CORS, PS_CORS],
    ),
    passive(
        "PASSIVE-CORS-WILDCARD",
        "Wildcard Access-Control-Allow-Origin header",
        Severity::Low,
        Some(942),
        "The response sends Access-Control-Allow-Origin: *, so any site can read it from a visitor's browser. That matters when the response holds data that is not public.",
        "Use a wildcard only for public resources; otherwise answer origins on an explicit allowlist.",
        &[MDN_CORS, PS_CORS],
    ),
    passive(
        "PASSIVE-CORS-NULL-CREDS",
        "Permissive CORS null origin with Access-Control-Allow-Credentials",
        Severity::High,
        Some(942),
        "The response trusts the null origin with credentials. Sandboxed frames and local files send Origin: null, so an attacker's page can read the response with the victim's cookies.",
        "Never allow the null origin; answer only origins on an explicit allowlist.",
        &[MDN_CORS, PS_CORS],
    ),
    passive(
        "PASSIVE-CORS-REFLECTED-ORIGIN",
        "Reflected cross-origin Access-Control-Allow-Origin with credentials",
        Severity::High,
        Some(942),
        "The response copies the request's cross-origin Origin into Access-Control-Allow-Origin and allows credentials, so any site can read it with the victim's cookies.",
        "Check the Origin against an explicit allowlist before echoing it.",
        &[MDN_CORS, PS_CORS],
    ),
    passive(
        "PASSIVE-COOKIE-SAMESITE-NONE-INSECURE",
        "Cookie sets SameSite=None without Secure attribute",
        Severity::High,
        Some(614),
        "A Set-Cookie header sets SameSite=None without Secure. Browsers reject such cookies, and where they are kept they travel over plain HTTP and on cross-site requests.",
        "Add Secure to every SameSite=None cookie, or use SameSite=Lax or Strict.",
        &[MDN_SET_COOKIE],
    ),
    passive(
        "PASSIVE-COOKIE-FLAGS",
        "Cookie missing protective attributes",
        Severity::Medium,
        Some(614),
        "A Set-Cookie header omits HttpOnly, SameSite or Secure, so script can read the cookie, it rides on cross-site requests, or it travels over plain HTTP.",
        "Set HttpOnly, Secure and SameSite=Lax (or Strict) on session and other sensitive cookies.",
        &[MDN_SET_COOKIE],
    ),
    passive(
        "PASSIVE-OPEN-REDIRECT",
        "Potential open redirect to external host",
        Severity::Medium,
        Some(601),
        "A 3xx response redirects to another host. If the target comes from the request, an attacker can send users to any site through a trusted link.",
        "Redirect only to relative paths or hosts on an allowlist; never take the full target from the request.",
        &[OWASP_REDIRECTS],
    ),
    passive(
        "PASSIVE-BANNER-VERSION",
        "Verbose server technology version banner",
        Severity::Low,
        Some(200),
        "A Server or X-Powered-By header names a software version, which tells an attacker which known vulnerabilities to try.",
        "Remove version numbers from Server and X-Powered-By headers, or drop the headers.",
        &[],
    ),
    passive(
        "PASSIVE-ERR-STACKTRACE",
        "Exposed stack trace or database error in HTTP response",
        Severity::Medium,
        Some(209),
        "The response body contains a stack trace, panic or SQL driver error, which reveals code paths, libraries and queries.",
        "Return a generic error page in production and log the details on the server.",
        &[OWASP_ERRORS],
    ),
    passive(
        "PASSIVE-TOKEN-JWT",
        "JWT token observed in response payload",
        Severity::Info,
        Some(200),
        "The response body contains a JSON Web Token. That is normal for a login response; check that the token is short-lived and never cached or logged.",
        "Keep tokens out of responses that can be cached or logged; prefer HttpOnly cookies for browser sessions.",
        &[OWASP_JWT],
    ),
    passive(
        "PASSIVE-TOKEN-JWT-URL",
        "JWT token leaked in URL query string",
        Severity::High,
        Some(598),
        "A JSON Web Token appears in the request's query string, where it lands in browser history, server logs and Referer headers.",
        "Send tokens in the Authorization header or an HttpOnly cookie, never in the URL.",
        &[OWASP_JWT],
    ),
    passive(
        "PASSIVE-TOKEN-JWT-LOCATION",
        "JWT token leaked in Location redirect header",
        Severity::High,
        Some(598),
        "A redirect's Location header carries a JSON Web Token, so the token lands in the target URL, browser history and logs.",
        "Hand tokens over in a POST body or an HttpOnly cookie instead of the redirect URL.",
        &[OWASP_JWT],
    ),
    // ---- Vulnerable JavaScript libraries (`passive.rs`, advisories in `sca.rs`) ----
    sca(
        "PASSIVE-SCA-JQUERY",
        "Vulnerable JavaScript library: jQuery",
        Severity::Medium,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2012-6708",
            "https://nvd.nist.gov/vuln/detail/CVE-2015-9251",
            "https://nvd.nist.gov/vuln/detail/CVE-2019-11358",
            "https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
            "https://nvd.nist.gov/vuln/detail/CVE-2020-11023",
        ],
    ),
    sca(
        "PASSIVE-SCA-JQUERY-UI",
        "Vulnerable JavaScript library: jQuery UI",
        Severity::Medium,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41182",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41183",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41184",
            "https://nvd.nist.gov/vuln/detail/CVE-2022-31160",
        ],
    ),
    sca(
        "PASSIVE-SCA-ANGULARJS",
        "Vulnerable JavaScript library: AngularJS",
        Severity::High,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2019-10768",
            "https://nvd.nist.gov/vuln/detail/CVE-2020-7676",
        ],
    ),
    sca(
        "PASSIVE-SCA-BOOTSTRAP",
        "Vulnerable JavaScript library: Bootstrap",
        Severity::Medium,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2018-14040",
            "https://nvd.nist.gov/vuln/detail/CVE-2018-14042",
            "https://nvd.nist.gov/vuln/detail/CVE-2019-8331",
        ],
    ),
    sca(
        "PASSIVE-SCA-LODASH",
        "Vulnerable JavaScript library: Lodash",
        Severity::High,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2019-10744",
            "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        ],
    ),
    sca(
        "PASSIVE-SCA-HANDLEBARS",
        "Vulnerable JavaScript library: Handlebars",
        Severity::High,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2019-19919",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23369",
        ],
    ),
    sca(
        "PASSIVE-SCA-MOMENT",
        "Vulnerable JavaScript library: Moment.js",
        Severity::High,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2017-18214",
            "https://nvd.nist.gov/vuln/detail/CVE-2022-24785",
        ],
    ),
    sca(
        "PASSIVE-SCA-UNDERSCORE",
        "Vulnerable JavaScript library: Underscore.js",
        Severity::High,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23358",
        ],
    ),
    sca(
        "PASSIVE-SCA-DOMPURIFY",
        "Vulnerable JavaScript library: DOMPurify",
        Severity::Medium,
        &[
            OWASP_COMPONENTS,
            "https://nvd.nist.gov/vuln/detail/CVE-2020-26870",
        ],
    ),
    // ---- Secrets and personal data in responses (`passive.rs` via `protect::SecretScanner`) ----
    secret(
        "SEC-AWS-ACCESS-KEY",
        "AWS Access Key ID",
        Severity::Critical,
        "Revoke the IAM access key immediately, audit CloudTrail, and migrate to short-lived STS/OIDC roles or Penta Vault.",
    ),
    secret(
        "SEC-GITHUB-PAT",
        "GitHub Personal Access / OAuth / Fine-Grained Token",
        Severity::Critical,
        "Revoke the GitHub token, scope replacement tokens to least privilege, and route agent requests via Agent Vault Access Bundles.",
    ),
    secret(
        "SEC-GITLAB-PAT",
        "GitLab Personal Access Token",
        Severity::Critical,
        "Revoke the GitLab token and replace with short-lived CI job tokens or Vault-managed credentials.",
    ),
    secret(
        "SEC-STRIPE-LIVE",
        "Stripe Live Secret / Restricted Key",
        Severity::Critical,
        "Roll the Stripe live key immediately in the Stripe Dashboard and inspect recent charges/refunds.",
    ),
    secret(
        "SEC-OPENAI-KEY",
        "OpenAI API Key",
        Severity::High,
        "Rotate the OpenAI key and proxy all AI agent calls through Penta Agent Vault so raw API keys never enter prompts or repos.",
    ),
    secret(
        "SEC-ANTHROPIC-KEY",
        "Anthropic API Key",
        Severity::High,
        "Revoke the Anthropic key immediately and store replacements inside OS Keychain / Penta Vault.",
    ),
    secret(
        "SEC-GOOGLE-API-KEY",
        "Google Cloud / Gemini API Key",
        Severity::High,
        "Rotate the Google API key, restrict allowed APIs/referrers, and migrate to workload identity federation.",
    ),
    secret(
        "SEC-SLACK-TOKEN",
        "Slack Bot / User / App Token",
        Severity::High,
        "Revoke the Slack token in Slack App settings and restrict scopes via least-privilege Access Bundles.",
    ),
    secret(
        "SEC-DISCORD-WEBHOOK",
        "Discord Webhook URL with Secret Token",
        Severity::Medium,
        "Regenerate the Discord webhook token and store webhook URLs strictly in Penta Vault.",
    ),
    secret(
        "SEC-SENDGRID-KEY",
        "SendGrid API Key",
        Severity::High,
        "Delete and regenerate the SendGrid API key with minimal mail-send permissions.",
    ),
    secret(
        "SEC-HF-TOKEN",
        "HuggingFace Access Token",
        Severity::High,
        "Revoke the HuggingFace token and use read-only fine-grained tokens stored in Vault.",
    ),
    secret(
        "SEC-NPM-TOKEN",
        "npm Granular / Automation Token",
        Severity::Critical,
        "Revoke the npm token immediately and audit recent package publishes for supply-chain tampering.",
    ),
    secret(
        "SEC-PYPI-TOKEN",
        "PyPI Upload Token",
        Severity::Critical,
        "Revoke the PyPI token and migrate CI releases to OIDC Trusted Publishers.",
    ),
    secret(
        "SEC-PRIVATE-KEY",
        "PEM Private Key Block",
        Severity::Critical,
        "Revoke any certificates signed for this key, remove it from history, and manage private keys via KMS/PKI.",
    ),
    secret(
        "SEC-DATABASE-URI",
        "Database Connection URI with Embedded Password",
        Severity::Critical,
        "Rotate the database password and switch to dynamic short-lived database credentials via Vault.",
    ),
    secret(
        "SEC-GENERIC-ASSIGN",
        "High-Entropy Hardcoded Secret Assignment",
        Severity::High,
        "Move hardcoded credentials out of source/config into Penta Vault or Infisical and enable pre-commit scanning.",
    ),
    secret(
        "SEC-DIGITALOCEAN-TOKEN",
        "DigitalOcean Personal / OAuth Access Token",
        Severity::Critical,
        "Revoke the DigitalOcean token immediately and audit Droplet/Spaces access logs.",
    ),
    secret(
        "SEC-SUPABASE-TOKEN",
        "Supabase Access Token",
        Severity::Critical,
        "Revoke the Supabase token and scope database keys via Vault.",
    ),
    secret(
        "SEC-HASHICORP-VAULT-TOKEN",
        "HashiCorp Vault Service / Batch Token",
        Severity::Critical,
        "Revoke the Vault token immediately and migrate workloads to AppRole/OIDC/Kubernetes auth.",
    ),
    secret(
        "SEC-INFISICAL-TOKEN",
        "Infisical Service Token",
        Severity::Critical,
        "Revoke the static Infisical service token and migrate to Universal Auth Machine Identities.",
    ),
    secret(
        "SEC-GRAFANA-TOKEN",
        "Grafana Cloud / Service Account Token",
        Severity::High,
        "Revoke the Grafana token and rotate observability API credentials.",
    ),
    secret(
        "SEC-LINEAR-API-KEY",
        "Linear API Key",
        Severity::High,
        "Revoke the Linear API key in workspace security settings.",
    ),
    secret(
        "SEC-DOCKER-HUB-PAT",
        "Docker Hub Personal Access Token",
        Severity::Critical,
        "Revoke the Docker Hub PAT and audit recent container image pushes.",
    ),
    secret(
        "SEC-CRATES-IO-TOKEN",
        "Crates.io API Publish Token",
        Severity::Critical,
        "Revoke the crates.io API token and audit published crate versions.",
    ),
    secret(
        "SEC-RUBYGEMS-KEY",
        "RubyGems API Key",
        Severity::Critical,
        "Revoke the RubyGems API key and switch to OIDC Trusted Publishing.",
    ),
    secret(
        "SEC-GROQ-API-KEY",
        "Groq AI API Key",
        Severity::High,
        "Rotate the Groq API key and broker AI calls through Penta Agent Vault.",
    ),
    secret(
        "SEC-REPLICATE-TOKEN",
        "Replicate AI API Token",
        Severity::High,
        "Revoke the Replicate API token and move it to encrypted Vault storage.",
    ),
    secret(
        "SEC-PERPLEXITY-KEY",
        "Perplexity AI API Key",
        Severity::High,
        "Revoke the Perplexity API key and inject credentials at proxy boundary.",
    ),
    secret(
        "SEC-SHOPIFY-TOKEN",
        "Shopify Admin / Custom App Access Token",
        Severity::Critical,
        "Revoke the Shopify token immediately and audit store orders/webhooks.",
    ),
    secret(
        "SEC-SQUARE-SECRET",
        "Square OAuth / Access Secret",
        Severity::Critical,
        "Rotate Square credentials immediately and inspect payment API logs.",
    ),
    secret(
        "SEC-TWILIO-API-KEY",
        "Twilio API Key SID",
        Severity::High,
        "Revoke the Twilio API key in the Twilio Console.",
    ),
    secret(
        "SEC-MAILGUN-KEY",
        "Mailgun Private API Key",
        Severity::High,
        "Rotate the Mailgun API key and restrict sending domains.",
    ),
    secret(
        "SEC-TELEGRAM-BOT",
        "Telegram Bot API Token",
        Severity::High,
        "Revoke the bot token via @BotFather and move tokens into Penta Vault.",
    ),
    secret(
        "SEC-AGE-SECRET-KEY",
        "age Encryption Secret Key",
        Severity::Critical,
        "Re-encrypt all age-encrypted archives with a fresh key managed by KMS.",
    ),
    secret(
        "SEC-AZURE-SAS-TOKEN",
        "Azure Storage Shared Access Signature (SAS)",
        Severity::High,
        "Rotate the underlying storage account key or user delegation key and shorten SAS TTLs.",
    ),
    secret(
        "SEC-GCP-SERVICE-ACCOUNT",
        "GCP Service Account JSON Private Key Field",
        Severity::Critical,
        "Disable the GCP service account key and migrate to Workload Identity Federation.",
    ),
    pii(
        "PII-PAYMENT-CARD",
        "Luhn-Validated Payment Card Number (PAN)",
        "Tokenize payment card data via PCI-DSS compliant vaulting and scrub PANs from responses/logs.",
    ),
    pii(
        "PII-US-SSN",
        "Potential US Social Security Number (PII)",
        "Mask or encrypt sensitive PII in transit and at rest; exclude raw SSNs from API responses and reports.",
    ),
    pii(
        "PII-IBAN",
        "Validated International Bank Account Number (IBAN)",
        "Mask financial account numbers in API responses, logs, and exported reports.",
    ),
    // ---- Active checks (`active.rs`, ids are `CheckId::slug`) ----
    active(
        "sql_injection_error",
        "SQL injection (database error)",
        Severity::Critical,
        Some(89),
        "A payload in the insertion point made the response show a database error, so the value reaches an SQL query without being treated as data.",
        "Use parameterized queries or prepared statements for every value that reaches SQL; never build queries by string concatenation.",
        &["https://portswigger.net/web-security/sql-injection"],
    ),
    active(
        "sql_injection_boolean",
        "SQL injection (boolean condition)",
        Severity::Critical,
        Some(89),
        "True and false SQL conditions in the insertion point produced consistently different responses, so the value changes the logic of an SQL query.",
        "Use parameterized queries or prepared statements for every value that reaches SQL; never build queries by string concatenation.",
        &["https://portswigger.net/web-security/sql-injection/blind"],
    ),
    active(
        "sql_injection_time",
        "SQL injection (time delay)",
        Severity::Critical,
        Some(89),
        "An SQL sleep payload in the insertion point delayed the response by the requested time, repeatably, so the value runs inside an SQL query.",
        "Use parameterized queries or prepared statements for every value that reaches SQL; never build queries by string concatenation.",
        &["https://portswigger.net/web-security/sql-injection/blind"],
    ),
    active(
        "xss_reflected",
        "Reflected cross-site scripting",
        Severity::Medium,
        Some(79),
        "A marker sent in the insertion point came back in the response unencoded, in a place where a browser would run it as script.",
        "Encode output for its context (HTML body, attribute, JavaScript, URL), and add a Content-Security-Policy as a second layer.",
        &["https://portswigger.net/web-security/cross-site-scripting/reflected"],
    ),
    active(
        "path_traversal",
        "Path traversal / file read",
        Severity::High,
        Some(22),
        "A ../ sequence in the insertion point made the server return the contents of a known system file.",
        "Map user input to an allowlist of files or IDs; if a path is unavoidable, resolve it and check it stays inside the intended directory.",
        &["https://portswigger.net/web-security/file-path-traversal"],
    ),
    active(
        "os_command_injection",
        "OS command injection",
        Severity::Critical,
        Some(78),
        "A shell payload in the insertion point ran on the server: its output, delay or callback came back.",
        "Do not pass user input to a shell; call programs with an argument list and validate input against an allowlist.",
        &["https://portswigger.net/web-security/os-command-injection"],
    ),
    active(
        "server_side_template_injection",
        "Server-side template injection",
        Severity::Critical,
        Some(1336),
        "A template expression in the insertion point was evaluated by the server's template engine, which usually leads to code execution.",
        "Never build templates from user input; pass input as data to a fixed template, or use a logic-less or sandboxed engine.",
        &["https://portswigger.net/web-security/server-side-template-injection"],
    ),
    active(
        "open_redirect",
        "Open redirection",
        Severity::Low,
        Some(601),
        "A URL in the insertion point became the response's redirect target, so a trusted link can send users to any site.",
        "Redirect only to relative paths or hosts on an allowlist; never take the full target from the request.",
        &[OWASP_REDIRECTS],
    ),
    active(
        "http_header_injection",
        "HTTP response header injection",
        Severity::Medium,
        Some(113),
        "CR/LF characters in the insertion point added a header of the payload's choosing to the response.",
        "Strip or reject CR and LF in any value written to a response header, and use the framework's header API.",
        &["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"],
    ),
    active(
        "xxe",
        "XML external entity injection",
        Severity::Critical,
        Some(611),
        "An external entity added to the XML body was resolved by the server: a local file's contents or a callback came back.",
        "Disable DTDs and external entity resolution in the XML parser.",
        &["https://portswigger.net/web-security/xxe"],
    ),
    active(
        "out_of_band_interaction",
        "Out-of-band interaction (SSRF / blind injection)",
        Severity::High,
        Some(918),
        "A payload naming a callback host made the server contact that host, so the value reaches a fetch, lookup or command the server runs.",
        "Do not fetch URLs taken from requests; if you must, allow only listed hosts and block internal address ranges at the network layer.",
        &["https://portswigger.net/web-security/ssrf"],
    ),
    active(
        "web_cache_poisoning",
        "Web cache poisoning (unkeyed input)",
        Severity::High,
        None,
        "An unkeyed header or parameter changed the response, and the cache then served that response to requests without it.",
        "Add every input that changes the response to the cache key, or stop the application from using unkeyed headers.",
        &["https://portswigger.net/web-security/web-cache-poisoning"],
    ),
    // ---- API scan rules (`api_audit.rs`, raised through `api_scan.rs`) ----
    api(
        "API1-BOLA-SEQUENTIAL-ID",
        "Predictable sequential integer object identifier in API endpoint",
        IssueKind::Passive,
        Severity::Medium,
        639,
        API1,
        "Enforce per-object ownership and authorization checks on every request, and prefer opaque non-sequential identifiers (such as UUIDv4/ULID) for externally addressable resources.",
    ),
    api(
        "API2-CREDENTIAL-IN-QUERY",
        "Authentication material transmitted in URL query string",
        IssueKind::Passive,
        Severity::High,
        598,
        API2,
        "Pass tokens and credentials exclusively via HTTP headers (such as Authorization) or secure HttpOnly cookies rather than URL query parameters.",
    ),
    api(
        "API3-BOPLA-SENSITIVE-RESPONSE-FIELDS",
        "Sensitive internal properties exposed in JSON API response",
        IssueKind::Passive,
        Severity::High,
        213,
        API3,
        "Use explicit response DTOs / allowlisted serializers and strip credential hashes, secrets, PII, and internal privilege flags before serialization.",
    ),
    api(
        "API3-MASS-ASSIGNMENT-REQUEST-FIELDS",
        "Privileged fields supplied in mutating JSON request body",
        IssueKind::Passive,
        Severity::Medium,
        915,
        API3,
        "Bind request payloads strictly to allowlisted input DTOs and reject or ignore client-supplied privilege, ownership, verification, and balance fields.",
    ),
    api(
        "API4-UNBOUNDED-JSON-COLLECTION",
        "Large unpaginated JSON array returned without rate-limit headers",
        IssueKind::Passive,
        Severity::Medium,
        770,
        API4,
        "Enforce server-side page size limits, return cursor/Link pagination headers, and advertise/enforce per-client rate limits (RateLimit-Limit / Retry-After).",
    ),
    api(
        "API5-BFLA-UNAUTHENTICATED-ADMIN-PATH",
        "Administrative or internal API endpoint succeeded without credentials",
        IssueKind::Passive,
        Severity::High,
        285,
        API5,
        "Deny administrative, actuator, and internal endpoints by default and enforce role-based function-level authorization on every route.",
    ),
    api(
        "API5-BFLA-METHOD-OR-URL-OVERRIDE",
        "HTTP verb or path override header present in API request",
        IssueKind::Passive,
        Severity::Medium,
        285,
        API5,
        "Disable HTTP method and URL rewrite override headers at the gateway and application layer, or ensure authorization runs after final route/method resolution.",
    ),
    api(
        "API8-CORS-WILDCARD-CREDENTIALS",
        "CORS wildcard Access-Control-Allow-Origin combined with credentials",
        IssueKind::Passive,
        Severity::High,
        942,
        API8,
        "Never combine wildcard CORS with Access-Control-Allow-Credentials: true; validate Origin against an explicit allowlist of trusted origins.",
    ),
    api(
        "API8-CORS-NULL-ORIGIN",
        "CORS policy reflects or trusts the 'null' Origin",
        IssueKind::Passive,
        Severity::High,
        942,
        API8,
        "Reject 'Origin: null' in CORS middleware; sandboxed iframes and local documents can forge null origins.",
    ),
    api(
        "API8-CORS-REFLECTED-ORIGIN-CREDENTIALS",
        "CORS echoes cross-origin request Origin with credentials enabled",
        IssueKind::Passive,
        Severity::High,
        942,
        API8,
        "Validate the request Origin against a strict static allowlist before setting Access-Control-Allow-Origin and Access-Control-Allow-Credentials.",
    ),
    api(
        "API8-VERBOSE-ERROR-LEAKAGE",
        "Verbose debug or stack-trace details leaked in API response",
        IssueKind::Passive,
        Severity::Medium,
        209,
        API8,
        "Disable debug error pages and stack-trace serialization in production; return generic error envelopes with opaque correlation IDs.",
    ),
    api(
        "API8-GRAPHQL-FIELD-SUGGESTIONS",
        "GraphQL error response leaks schema field suggestions",
        IssueKind::Passive,
        Severity::Low,
        209,
        API8,
        "Disable GraphQL field suggestion hints in production error formatters so unauthenticated callers cannot enumerate schema fields.",
    ),
    api(
        "API9-IMPROPER-API-INVENTORY",
        "Deprecated, shadow, or exposed API specification endpoint detected",
        IssueKind::Passive,
        Severity::Medium,
        1059,
        API9,
        "Retire deprecated/shadow API versions, restrict interactive consoles (GraphiQL/Playground) and OpenAPI specs to authorized internal environments, and maintain an authoritative API inventory.",
    ),
    api(
        "API4-GRAPHQL-FRAGMENT-CYCLE",
        "Circular GraphQL fragment definitions detected",
        IssueKind::Passive,
        Severity::High,
        674,
        API4,
        "Reject cyclic GraphQL fragment spreads during validation (GraphQL spec §5.5.2.2) before query planning or execution.",
    ),
    api(
        "API4-GRAPHQL-EXCESSIVE-DEPTH",
        "GraphQL query selection depth exceeds safe limit",
        IssueKind::Passive,
        Severity::High,
        770,
        API4,
        "Enforce a strict GraphQL query depth limit (e.g. <= 8) and query cost analysis before execution.",
    ),
    api(
        "API4-GRAPHQL-ALIAS-BATCHING",
        "GraphQL alias count exceeds safe batching limit",
        IssueKind::Passive,
        Severity::High,
        770,
        API4,
        "Cap total field aliases per GraphQL operation and count aliased resolver invocations against per-client rate limits.",
    ),
    api(
        "API4-GRAPHQL-JSON-BATCHING",
        "GraphQL JSON batch size exceeds safe limit",
        IssueKind::Passive,
        Severity::Medium,
        770,
        API4,
        "Disable HTTP JSON query batching or cap batch length strictly and charge each batched operation against rate limits.",
    ),
    api(
        "API8-GRAPHQL-INTROSPECTION",
        "GraphQL schema introspection query detected",
        IssueKind::Passive,
        Severity::Medium,
        200,
        API8,
        "Disable GraphQL introspection (__schema / __type) in production environments or restrict it strictly to authenticated internal roles.",
    ),
    api(
        "API8-ACTIVE-CORS-ORIGIN-REFLECTION",
        "Target reflects arbitrary untrusted Origin in CORS response",
        IssueKind::Active,
        Severity::High,
        942,
        API8,
        "Validate Origin against an explicit server-side allowlist instead of echoing request Origin values.",
    ),
    api(
        "API8-ACTIVE-CORS-WILDCARD-CREDENTIALS",
        "Target returns wildcard CORS with Access-Control-Allow-Credentials: true",
        IssueKind::Active,
        Severity::High,
        942,
        API8,
        "Replace wildcard Access-Control-Allow-Origin with a strict origin allowlist when credentials are enabled.",
    ),
    api(
        "API8-ACTIVE-GRAPHQL-INTROSPECTION",
        "GraphQL schema introspection is enabled on target endpoint",
        IssueKind::Active,
        Severity::Medium,
        200,
        API8,
        "Disable GraphQL introspection in production server configuration or require elevated internal authorization.",
    ),
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use regex::Regex;

    use super::*;
    use crate::active::CheckId;

    const PASSIVE_SRC: &str = include_str!("passive.rs");
    const SCA_SRC: &str = include_str!("sca.rs");
    const API_SRC: &str = include_str!("api_audit.rs");
    const SECRETS_SRC: &str = include_str!("../../protect/src/scanner.rs");

    fn captures(src: &str, pattern: &str) -> BTreeSet<String> {
        let re = Regex::new(pattern).unwrap();
        re.captures_iter(src).map(|c| c[1].to_string()).collect()
    }

    /// Every rule id the engine's modules can raise, read from their source.
    fn raised_ids() -> BTreeSet<String> {
        let mut ids = captures(PASSIVE_SRC, r#""(PASSIVE-[A-Z0-9-]*[A-Z0-9])""#);
        // `format!("PASSIVE-SCA-{}", lib.name.to_ascii_uppercase())` for each library with advisories.
        assert!(
            PASSIVE_SRC.contains(r#"format!("PASSIVE-SCA-{}", lib.name.to_ascii_uppercase())"#)
        );
        ids.extend(
            captures(SCA_SRC, r#"library: "([a-z-]+)""#)
                .into_iter()
                .map(|lib| format!("PASSIVE-SCA-{}", lib.to_ascii_uppercase())),
        );
        // The secret scanner's rules and its PII checks, less the JWT rule passive.rs skips.
        assert!(PASSIVE_SRC.contains(r#"hit.detector_id == "SEC-JWT-TOKEN""#));
        ids.extend(captures(SECRETS_SRC, r#"id: "(SEC-[A-Z0-9-]+)""#));
        ids.extend(captures(SECRETS_SRC, r#"detector_id: "(PII-[A-Z0-9-]+)""#));
        ids.remove("SEC-JWT-TOKEN");
        ids.extend(CheckId::ALL.iter().map(|c| c.slug().to_string()));
        ids.extend(captures(API_SRC, r#"rule_id: "([A-Z0-9-]+)""#));
        ids
    }

    #[test]
    fn every_raised_rule_has_a_definition_and_every_definition_is_raised() {
        let raised = raised_ids();
        let defined: BTreeSet<String> = catalog().iter().map(|d| d.id.to_string()).collect();
        let missing: Vec<&String> = raised.difference(&defined).collect();
        assert!(
            missing.is_empty(),
            "rules raised without a definition: {missing:?}"
        );
        let invented: Vec<&String> = defined.difference(&raised).collect();
        assert!(
            invented.is_empty(),
            "definitions no module raises: {invented:?}"
        );
        assert_eq!(defined.len(), catalog().len(), "a rule id is defined twice");
    }

    #[test]
    fn every_scanner_check_has_remediation_of_its_own() {
        let generic = domain::lookup_living_remediation("no-such-class").remediation;
        for check in CheckId::ALL {
            let shown = domain::lookup_living_remediation(check.slug()).remediation;
            assert_ne!(shown, generic, "{} has no remediation", check.slug());
        }
    }

    #[test]
    fn active_definitions_carry_the_engine_titles() {
        for check in CheckId::ALL {
            let def = find(check.slug()).unwrap();
            assert_eq!(def.name, check.title());
            assert_eq!(def.kind, IssueKind::Active);
        }
    }

    #[test]
    fn passive_definitions_carry_the_highest_severity_the_engine_raises() {
        // Each `push(&mut out, "<id>", "<severity>", …)` in passive.rs.
        let re = Regex::new(r#"push\(\s*&mut out,\s*"(PASSIVE-[A-Z0-9-]+)",\s*"(\w+)""#).unwrap();
        let mut seen = 0;
        for c in re.captures_iter(PASSIVE_SRC) {
            let def = find(&c[1]).unwrap();
            let raised = Severity::parse(&c[2]).unwrap();
            assert!(
                def.typical_severity >= raised,
                "{} raises {raised:?}",
                &c[1]
            );
            seen += 1;
        }
        assert!(seen >= 15, "passive.rs push calls changed shape: {seen}");
    }

    #[test]
    fn find_and_severity_parse_read_stored_values() {
        assert_eq!(find("PASSIVE-HDR-CSP").unwrap().kind, IssueKind::Passive);
        assert!(find("YAML-server-error-only").is_none());
        assert_eq!(Severity::parse(" Informational "), Some(Severity::Info));
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("varies"), None);
        assert!(Severity::Critical > Severity::Info);
        assert_eq!(
            find("xss_reflected").unwrap().cwe_url().as_deref(),
            Some("https://cwe.mitre.org/data/definitions/79.html")
        );
    }
}
