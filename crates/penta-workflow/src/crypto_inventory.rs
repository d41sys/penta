//! The cryptography a workspace has seen: assets from TLS assessments, from captured traffic
//! and from code review findings, with weak-algorithm flags, and the CycloneDX 1.6 CBOM that
//! lists them.
//!
//! The algorithm properties of a component come from the same table the Workflows CBOM
//! analyser uses ([`crate::cross_plane`]), so the two views name an algorithm the same way.
//! Cookies are listed in the inventory but are not cryptographic assets, so they are not in
//! the CBOM.

use std::collections::{BTreeMap, BTreeSet};

use penta_core::{BlobStore, FindingRecord, WorkspaceStore};
use penta_proxy::{
    CertFacts, TlsAssessment, TrafficCryptoKind, TrafficCryptoObservation, observe_exchange_crypto,
    weak_signature,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cross_plane::{QuantumPosture, analyze_cbom_text, infer_algorithm_properties};
use crate::traffic_detection::read_exchange;

/// What kind of thing an inventory row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Protocol,
    Algorithm,
    Certificate,
    /// A cookie's flags: listed, not part of the CBOM.
    Cookie,
}

impl AssetKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Protocol => "Protocol",
            Self::Algorithm => "Algorithm",
            Self::Certificate => "Certificate",
            Self::Cookie => "Cookie",
        }
    }
}

/// Where an asset was seen.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum AssetSource {
    /// A TLS assessment of `target` (`host:port`).
    Tls { target: String },
    /// A captured exchange.
    Traffic { host: String, traffic_id: i64 },
    /// A finding raised by a code review.
    Code { finding_id: String },
}

impl AssetSource {
    /// A short label for a table cell.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Tls { target } => format!("TLS {target}"),
            Self::Traffic { host, traffic_id } => format!("Traffic #{traffic_id} {host}"),
            Self::Code { finding_id } => format!("Finding {finding_id}"),
        }
    }
}

/// One row of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub kind: AssetKind,
    pub name: String,
    pub source: AssetSource,
    /// Where in the source it was seen, and what goes with it.
    pub detail: String,
    /// Why it is weak; `None` when it is not.
    pub weak: Option<String>,
    /// Facts the CBOM carries: `suites`, `subject`, `issuer`, `not_before`, `not_after`,
    /// `version`, `signature_algorithm`, `key_algorithm`.
    pub props: BTreeMap<String, String>,
}

fn asset(
    kind: AssetKind,
    name: impl Into<String>,
    source: AssetSource,
    detail: impl Into<String>,
    weak: Option<String>,
) -> CryptoAsset {
    CryptoAsset {
        kind,
        name: name.into(),
        source,
        detail: detail.into(),
        weak,
        props: BTreeMap::new(),
    }
}

fn weak_key(algorithm: &str, bits: u32) -> Option<String> {
    (algorithm == "RSA" && bits > 0 && bits < 2048)
        .then(|| format!("RSA keys under 2048 bits can be factored ({bits} bits)"))
}

fn bulk_cipher(suite: &str) -> Option<&'static str> {
    if suite.contains("AES_256_GCM") {
        Some("AES-256-GCM")
    } else if suite.contains("AES_128_GCM") {
        Some("AES-128-GCM")
    } else if suite.contains("CHACHA20") {
        Some("ChaCha20-Poly1305")
    } else {
        None
    }
}

/// The assets of one TLS assessment: the accepted protocol versions with their suites, the
/// accepted key exchange groups and bulk ciphers, and each certificate with its algorithms.
#[must_use]
pub fn assets_from_tls(a: &TlsAssessment) -> Vec<CryptoAsset> {
    let source = AssetSource::Tls { target: a.target() };
    let mut out = Vec::new();
    let mut ciphers = BTreeSet::new();
    for p in a.protocols.iter().filter(|p| p.outcome.accepted()) {
        let suites: Vec<&str> = a
            .suites
            .iter()
            .filter(|s| s.version == p.version && s.outcome.accepted())
            .map(|s| s.suite.as_str())
            .collect();
        let mut protocol = asset(
            AssetKind::Protocol,
            p.version.as_str(),
            source.clone(),
            format!("{} accepted cipher suite(s)", suites.len()),
            None,
        );
        protocol.props.insert(
            "version".to_string(),
            p.version.trim_start_matches("TLS ").to_string(),
        );
        protocol
            .props
            .insert("suites".to_string(), suites.join(","));
        out.push(protocol);
        ciphers.extend(suites.iter().filter_map(|s| bulk_cipher(s)));
    }
    for cipher in ciphers {
        out.push(asset(
            AssetKind::Algorithm,
            cipher,
            source.clone(),
            "bulk cipher of an accepted suite",
            None,
        ));
    }
    let groups: BTreeSet<&str> = a
        .groups
        .iter()
        .filter(|g| g.outcome.accepted())
        .map(|g| g.group.as_str())
        .collect();
    for g in groups {
        out.push(asset(
            AssetKind::Algorithm,
            g,
            source.clone(),
            "key exchange group accepted",
            None,
        ));
    }
    for (i, cert) in a.chain.iter().enumerate() {
        out.extend(assets_from_cert(cert, i, &source));
    }
    out
}

fn assets_from_cert(cert: &CertFacts, at: usize, source: &AssetSource) -> Vec<CryptoAsset> {
    let place = if at == 0 {
        "leaf certificate".to_string()
    } else {
        format!("chain certificate {at}")
    };
    let mut c = asset(
        AssetKind::Certificate,
        cert.subject.as_str(),
        source.clone(),
        place.clone(),
        None,
    );
    for (k, v) in [
        ("subject", cert.subject.clone()),
        ("issuer", cert.issuer.clone()),
        ("not_before", cert.not_before.to_string()),
        ("not_after", cert.not_after.to_string()),
        ("sha256", cert.sha256.clone()),
        ("signature_algorithm", cert.signature_algorithm.clone()),
        (
            "key_algorithm",
            key_name(&cert.key_algorithm, cert.key_bits),
        ),
    ] {
        c.props.insert(k.to_string(), v);
    }
    let sig_weak = weak_signature(&cert.signature_algorithm)
        .then(|| format!("{} is built on SHA-1 or MD5", cert.signature_algorithm));
    c.weak = weak_key(&cert.key_algorithm, cert.key_bits).or_else(|| sig_weak.clone());
    vec![
        c,
        asset(
            AssetKind::Algorithm,
            cert.signature_algorithm.as_str(),
            source.clone(),
            format!("signature of the {place}"),
            sig_weak,
        ),
        asset(
            AssetKind::Algorithm,
            key_name(&cert.key_algorithm, cert.key_bits),
            source.clone(),
            format!("public key of the {place}"),
            weak_key(&cert.key_algorithm, cert.key_bits),
        ),
    ]
}

fn key_name(algorithm: &str, bits: u32) -> String {
    if algorithm == "RSA" && bits > 0 {
        format!("RSA-{bits}")
    } else {
        algorithm.to_string()
    }
}

/// The asset an observation from captured traffic becomes.
#[must_use]
pub fn asset_from_observation(
    host: &str,
    traffic_id: i64,
    o: &TrafficCryptoObservation,
) -> CryptoAsset {
    let (kind, name) = match o.kind {
        TrafficCryptoKind::JwtAlgorithm => (AssetKind::Algorithm, o.name.clone()),
        TrafficCryptoKind::WeakHash => (AssetKind::Algorithm, o.name.clone()),
        TrafficCryptoKind::CookieFlags => (AssetKind::Cookie, o.name.clone()),
    };
    asset(
        kind,
        name,
        AssetSource::Traffic {
            host: host.to_string(),
            traffic_id,
        },
        o.detail.clone(),
        o.weak.clone(),
    )
}

/// CWEs a code review raises about cryptography.
const CRYPTO_CWES: [&str; 13] = [
    "CWE-295", "CWE-297", "CWE-319", "CWE-321", "CWE-326", "CWE-327", "CWE-328", "CWE-329",
    "CWE-330", "CWE-331", "CWE-338", "CWE-347", "CWE-759",
];

/// The assets a code review finding names, when it is about cryptography: the algorithms the
/// Workflows CBOM probes find in its title and summary, or the finding's own title when none.
#[must_use]
pub fn assets_from_code_finding(f: &FindingRecord) -> Vec<CryptoAsset> {
    if !CRYPTO_CWES.contains(&f.vuln_class.as_str()) {
        return Vec::new();
    }
    let source = AssetSource::Code {
        finding_id: f.id.clone(),
    };
    let text = format!("{}\n{}", f.title, f.summary);
    let found = analyze_cbom_text(&text, &f.id);
    if found.assets.is_empty() {
        return vec![asset(
            AssetKind::Algorithm,
            f.title.as_str(),
            source,
            format!("{}: {}", f.vuln_class, f.severity),
            Some(format!("code review finding {}", f.vuln_class)),
        )];
    }
    found
        .assets
        .into_iter()
        .map(|a| {
            let weak = (a.posture == QuantumPosture::DeprecatedWeak)
                .then(|| format!("deprecated or weak; replace with {}", a.fips_target));
            asset(
                AssetKind::Algorithm,
                a.algorithm,
                source.clone(),
                format!("{} in {}", f.vuln_class, f.title),
                weak,
            )
        })
        .collect()
}

/// One row per kind, name and source label: repeats of the same fact from the same source are
/// counted, not listed again. Order follows first sight.
#[must_use]
pub fn dedupe(assets: Vec<CryptoAsset>) -> Vec<(CryptoAsset, u32)> {
    let mut at: BTreeMap<(AssetKind, String, AssetSource, String), usize> = BTreeMap::new();
    let mut out: Vec<(CryptoAsset, u32)> = Vec::new();
    for a in assets {
        let key = (a.kind, a.name.clone(), a.source.clone(), a.detail.clone());
        match at.get(&key) {
            Some(&i) => out[i].1 += 1,
            None => {
                at.insert(key, out.len());
                out.push((a, 1));
            }
        }
    }
    out
}

/// What [`collect`] found.
#[derive(Debug, Clone)]
pub struct Collected {
    /// Weak rows first, then by kind and name.
    pub rows: Vec<(CryptoAsset, u32)>,
    /// Exchanges whose headers were read.
    pub exchanges: usize,
}

/// Reads the sources of the inventory: `tls` (the assessments to list), the newest
/// `max_exchanges` exchanges of the workspace (bodies of the newest `max_body_exchanges`) and
/// the code review findings. Blocking: call it off the UI thread.
pub fn collect(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    tls: &[TlsAssessment],
    max_exchanges: usize,
    max_body_exchanges: usize,
) -> Result<Collected, String> {
    let mut assets: Vec<CryptoAsset> = tls.iter().flat_map(assets_from_tls).collect();
    let records = store
        .list_traffic(max_exchanges)
        .map_err(|e| e.to_string())?;
    let exchanges = records.len();
    for (n, record) in records.into_iter().enumerate() {
        let ex = read_exchange(blobs, record, n < max_body_exchanges);
        for o in observe_exchange_crypto(
            &ex.request_headers,
            &ex.response_headers,
            &ex.request_body,
            &ex.response_body,
        ) {
            assets.push(asset_from_observation(&ex.record.host, ex.record.id, &o));
        }
    }
    for f in store.list_findings().map_err(|e| e.to_string())? {
        assets.extend(assets_from_code_finding(&f));
    }
    let mut rows = dedupe(assets);
    rows.sort_by(|a, b| {
        (a.0.weak.is_none(), a.0.kind, &a.0.name, a.0.source.label()).cmp(&(
            b.0.weak.is_none(),
            b.0.kind,
            &b.0.name,
            b.0.source.label(),
        ))
    });
    Ok(Collected { rows, exchanges })
}

// ---- CycloneDX 1.6 CBOM -----------------------------------------------------------------------

/// `2024-05-31T12:00:00Z` for seconds since the Unix epoch.
#[must_use]
pub fn iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// What tells two components of one kind apart: the name, and for a certificate its
/// fingerprint too, since two certificates can share a subject.
fn identity(a: &CryptoAsset) -> String {
    match (a.kind, a.props.get("sha256")) {
        (AssetKind::Certificate, Some(sha)) => format!("{}-{}", a.name, &sha[..sha.len().min(12)]),
        _ => a.name.clone(),
    }
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_ascii_lowercase()
}

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": format!("penta:{name}"), "value": value })
}

fn suite_identifiers(suite: &str) -> Vec<String> {
    let id = match suite {
        "TLS_AES_128_GCM_SHA256" => 0x1301u16,
        "TLS_AES_256_GCM_SHA384" => 0x1302,
        "TLS_CHACHA20_POLY1305_SHA256" => 0x1303,
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => 0xc02b,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => 0xc02c,
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => 0xcca9,
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => 0xc02f,
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => 0xc030,
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => 0xcca8,
        _ => return Vec::new(),
    };
    vec![format!("0x{:02X}", id >> 8), format!("0x{:02X}", id & 0xff)]
}

fn posture_of(name: &str, weak: bool) -> QuantumPosture {
    let low = name.to_ascii_lowercase();
    if weak {
        QuantumPosture::DeprecatedWeak
    } else if low.contains("mlkem") || low.contains("ml-kem") || low.contains("ml-dsa") {
        QuantumPosture::QuantumSafePqc
    } else if low.contains("aes") || low.contains("chacha") {
        QuantumPosture::SymmetricStrong
    } else {
        QuantumPosture::QuantumVulnerableAsymmetric
    }
}

/// The CycloneDX 1.6 CBOM of `assets`: a `cryptographic-asset` component for each algorithm,
/// protocol and certificate (a name listed from several sources is one component with each
/// source in its properties), cookies left out. Certificates point at the component of their
/// signature algorithm and public key; protocols list their cipher suites with the IANA
/// identifiers. Weaknesses are `penta:weak` properties. `generated_at` is seconds since the
/// Unix epoch.
#[must_use]
pub fn build_cbom(assets: &[CryptoAsset], generated_at: i64) -> Value {
    let mut components: Vec<Value> = Vec::new();
    let mut refs: BTreeMap<(AssetKind, String), String> = BTreeMap::new();
    let mut sources: BTreeMap<(AssetKind, String), BTreeSet<String>> = BTreeMap::new();
    let mut weak: BTreeMap<(AssetKind, String), BTreeSet<String>> = BTreeMap::new();
    let listed: Vec<&CryptoAsset> = assets
        .iter()
        .filter(|a| a.kind != AssetKind::Cookie)
        .collect();
    for a in &listed {
        let key = (a.kind, identity(a));
        sources
            .entry(key.clone())
            .or_default()
            .insert(a.source.label());
        if let Some(w) = &a.weak {
            weak.entry(key).or_default().insert(w.clone());
        }
    }
    let reference = |kind: AssetKind, name: &str| -> String {
        let k = match kind {
            AssetKind::Algorithm => "algorithm",
            AssetKind::Protocol => "protocol",
            AssetKind::Certificate => "certificate",
            AssetKind::Cookie => "cookie",
        };
        format!("crypto/{k}/{}", slug(name))
    };
    // Algorithms first, so a certificate can point at them.
    let mut ordered: Vec<&CryptoAsset> = listed.clone();
    ordered.sort_by_key(|a| match a.kind {
        AssetKind::Algorithm => 0,
        AssetKind::Protocol => 1,
        AssetKind::Certificate | AssetKind::Cookie => 2,
    });
    for a in ordered {
        let key = (a.kind, identity(a));
        if refs.contains_key(&key) {
            continue;
        }
        let bom_ref = reference(a.kind, &key.1);
        refs.insert(key.clone(), bom_ref.clone());
        let weak_why = weak.get(&key);
        let mut properties: Vec<Value> = sources[&key].iter().map(|s| prop("source", s)).collect();
        if let Some(w) = weak_why {
            properties.extend(w.iter().map(|w| prop("weak", w)));
        }
        let crypto = match a.kind {
            AssetKind::Algorithm => json!({
                "assetType": "algorithm",
                "algorithmProperties": infer_algorithm_properties(
                    &a.name,
                    posture_of(&a.name, weak_why.is_some()),
                ),
            }),
            AssetKind::Protocol => {
                let suites: Vec<&str> = a
                    .props
                    .get("suites")
                    .map(|s| s.split(',').filter(|s| !s.is_empty()).collect())
                    .unwrap_or_default();
                let cipher_suites: Vec<Value> = suites
                    .iter()
                    .map(|s| {
                        let mut algs: Vec<String> = Vec::new();
                        if let Some(c) = bulk_cipher(s)
                            && let Some(r) = refs.get(&(AssetKind::Algorithm, c.to_string()))
                        {
                            algs.push(r.clone());
                        }
                        json!({
                            "name": s,
                            "algorithms": algs,
                            "identifiers": suite_identifiers(s),
                        })
                    })
                    .collect();
                json!({
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": a.props.get("version").cloned().unwrap_or_default(),
                        "cipherSuites": cipher_suites,
                    },
                })
            }
            AssetKind::Certificate | AssetKind::Cookie => {
                let secs = |k: &str| {
                    a.props
                        .get(k)
                        .and_then(|v| v.parse::<i64>().ok())
                        .unwrap_or(0)
                };
                let mut cert = json!({
                    "subjectName": a.props.get("subject").cloned().unwrap_or_default(),
                    "issuerName": a.props.get("issuer").cloned().unwrap_or_default(),
                    "notValidBefore": iso8601(secs("not_before")),
                    "notValidAfter": iso8601(secs("not_after")),
                    "certificateFormat": "X.509",
                });
                if let Some(r) = a
                    .props
                    .get("signature_algorithm")
                    .and_then(|n| refs.get(&(AssetKind::Algorithm, n.clone())))
                {
                    cert["signatureAlgorithmRef"] = json!(r);
                }
                if let Some(r) = a
                    .props
                    .get("key_algorithm")
                    .and_then(|n| refs.get(&(AssetKind::Algorithm, n.clone())))
                {
                    cert["subjectPublicKeyRef"] = json!(r);
                }
                json!({ "assetType": "certificate", "certificateProperties": cert })
            }
        };
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": a.name,
            "cryptoProperties": crypto,
            "properties": properties,
        }));
    }
    let digest = blake3::hash(
        components
            .iter()
            .map(Value::to_string)
            .collect::<String>()
            .as_bytes(),
    );
    let h = digest.to_hex();
    let serial = format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    );
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": iso8601(generated_at),
            "tools": { "components": [{ "type": "application", "name": "Penta", "group": "penta" }] },
        },
        "components": components,
    })
}

const PRIMITIVES: [&str; 15] = [
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
];

/// Checks a CBOM against the CycloneDX 1.6 fields this module writes: the header, and for each
/// component its type, a unique `bom-ref`, a name, the asset type and the properties of that
/// type (algorithm: primitive and functions; protocol: type, version, suites; certificate:
/// names, validity, and references that resolve). Returns every problem found.
pub fn validate_cbom(cbom: &Value) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if cbom["bomFormat"] != "CycloneDX" {
        errs.push("bomFormat is not CycloneDX".to_string());
    }
    if cbom["specVersion"] != "1.6" {
        errs.push("specVersion is not 1.6".to_string());
    }
    if !cbom["serialNumber"]
        .as_str()
        .is_some_and(|s| s.starts_with("urn:uuid:"))
    {
        errs.push("serialNumber is not a urn:uuid".to_string());
    }
    let Some(components) = cbom["components"].as_array() else {
        errs.push("components is not an array".to_string());
        return Err(errs);
    };
    let refs: BTreeSet<&str> = components
        .iter()
        .filter_map(|c| c["bom-ref"].as_str())
        .collect();
    if refs.len() != components.len() {
        errs.push("bom-ref values are missing or not unique".to_string());
    }
    for c in components {
        let name = c["name"].as_str().unwrap_or("");
        let at = format!("component '{name}'");
        if c["type"] != "cryptographic-asset" {
            errs.push(format!("{at}: type is not cryptographic-asset"));
        }
        if name.is_empty() {
            errs.push("a component has no name".to_string());
        }
        let cp = &c["cryptoProperties"];
        match cp["assetType"].as_str() {
            Some("algorithm") => {
                let p = &cp["algorithmProperties"];
                if !p["primitive"]
                    .as_str()
                    .is_some_and(|s| PRIMITIVES.contains(&s))
                {
                    errs.push(format!(
                        "{at}: algorithmProperties.primitive is not a CycloneDX primitive"
                    ));
                }
                if !p["cryptoFunctions"]
                    .as_array()
                    .is_some_and(|f| !f.is_empty())
                {
                    errs.push(format!(
                        "{at}: algorithmProperties.cryptoFunctions is empty"
                    ));
                }
            }
            Some("protocol") => {
                let p = &cp["protocolProperties"];
                if p["type"] != "tls" {
                    errs.push(format!("{at}: protocolProperties.type is not tls"));
                }
                if !p["version"].as_str().is_some_and(|v| !v.is_empty()) {
                    errs.push(format!("{at}: protocolProperties.version is empty"));
                }
                match p["cipherSuites"].as_array() {
                    Some(suites) => {
                        for s in suites {
                            if !s["name"].as_str().is_some_and(|n| !n.is_empty()) {
                                errs.push(format!("{at}: a cipher suite has no name"));
                            }
                            for r in s["algorithms"].as_array().into_iter().flatten() {
                                if !r.as_str().is_some_and(|r| refs.contains(r)) {
                                    errs.push(format!(
                                        "{at}: a suite points at a missing algorithm"
                                    ));
                                }
                            }
                        }
                    }
                    None => errs.push(format!(
                        "{at}: protocolProperties.cipherSuites is not an array"
                    )),
                }
            }
            Some("certificate") => {
                let p = &cp["certificateProperties"];
                for f in [
                    "subjectName",
                    "issuerName",
                    "notValidBefore",
                    "notValidAfter",
                ] {
                    if !p[f].as_str().is_some_and(|v| !v.is_empty()) {
                        errs.push(format!("{at}: certificateProperties.{f} is empty"));
                    }
                }
                for f in ["signatureAlgorithmRef", "subjectPublicKeyRef"] {
                    if let Some(r) = p[f].as_str()
                        && !refs.contains(r)
                    {
                        errs.push(format!("{at}: {f} points at a missing component"));
                    }
                }
            }
            Some("related-crypto-material") => {}
            _ => errs.push(format!(
                "{at}: cryptoProperties.assetType is missing or unknown"
            )),
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_writes_known_instants() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(1_717_156_800), "2024-05-31T12:00:00Z");
        assert_eq!(iso8601(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn code_findings_about_cryptography_become_assets_and_others_do_not() {
        let finding = |class: &str, title: &str| FindingRecord {
            id: "F1".to_string(),
            title: title.to_string(),
            severity: "high".to_string(),
            vuln_class: class.to_string(),
            status: "open".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: "digest = md5(password)".to_string(),
            poc_script: None,
            created_at_ms: 0,
        };
        let md5 = assets_from_code_finding(&finding("CWE-328", "MD5 password hash"));
        assert!(
            md5.iter().any(|a| a.name == "MD5" && a.weak.is_some()),
            "{md5:?}"
        );
        assert!(assets_from_code_finding(&finding("CWE-89", "SQL injection")).is_empty());
    }

    #[test]
    fn repeats_from_one_source_are_counted_once() {
        let a = |id| {
            asset_from_observation(
                "h",
                id,
                &TrafficCryptoObservation {
                    kind: TrafficCryptoKind::JwtAlgorithm,
                    name: "ES256".to_string(),
                    detail: "JWT in a response body".to_string(),
                    weak: None,
                },
            )
        };
        let rows = dedupe(vec![a(1), a(1), a(2)]);
        assert_eq!(rows.iter().map(|r| r.1).collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn a_cbom_without_components_or_with_wrong_fields_does_not_validate() {
        let ok = build_cbom(&[], 0);
        assert!(validate_cbom(&ok).is_ok());
        let mut bad = ok.clone();
        bad["specVersion"] = json!("1.4");
        bad["components"] = json!([{ "type": "library", "bom-ref": "a", "name": "x" }]);
        let errs = validate_cbom(&bad).err().unwrap_or_default();
        assert!(errs.iter().any(|e| e.contains("specVersion")));
        assert!(errs.iter().any(|e| e.contains("not cryptographic-asset")));
        assert!(errs.iter().any(|e| e.contains("assetType")));
    }
}
