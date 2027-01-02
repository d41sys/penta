//! Unified canonical finding fingerprint & vulnerability class normalization
//! shared across Penta's autonomous agent, external scanner ingestion (`nuclei`, etc.),
//! passive proxy alerts, and multi-format report deduplication.

use url::Url;

use crate::store::TrafficScheme;

/// Normalize a vulnerability class or scanner template ID into a canonical token.
///
/// Extracts canonical `cwe-<num>` when a CWE identifier is present, maps common
/// cross-tool vulnerability aliases (e.g. `sqli`/`sql-injection` -> `cwe-89`,
/// `idor`/`bola` -> `cwe-639`, `xss` -> `cwe-79`, `jwt` -> `cwe-347`), and falls
/// back to a normalized lowercase hyphenated identifier.
#[must_use]
pub fn normalize_vuln_class(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unclassified".to_string();
    }

    if let Some(cwe) = extract_canonical_cwe(trimmed) {
        return cwe;
    }

    let lowered = normalize_separators(trimmed);
    let tokens: Vec<&str> = lowered.split('-').filter(|t| !t.is_empty()).collect();

    if tokens.contains(&"sqli")
        || lowered.contains("sql-injection")
        || lowered.contains("sqlinjection")
    {
        return "cwe-89".to_string();
    }
    if tokens.contains(&"idor")
        || tokens.contains(&"bola")
        || lowered.contains("broken-object-level-authorization")
        || lowered.contains("object-level-auth")
    {
        return "cwe-639".to_string();
    }
    if tokens.contains(&"xss") || lowered.contains("cross-site-scripting") {
        return "cwe-79".to_string();
    }
    if tokens.contains(&"jwt") || lowered.contains("json-web-token") {
        return "cwe-347".to_string();
    }
    if tokens.contains(&"ssrf") || lowered.contains("server-side-request-forgery") {
        return "cwe-918".to_string();
    }
    if lowered.starts_with("sec-")
        || lowered.contains("hardcoded-secret")
        || lowered.contains("secret-leak")
        || lowered.contains("leaked-secret")
        || lowered.contains("api-key-leak")
        || lowered.contains("exposed-credential")
    {
        return "cwe-798".to_string();
    }
    if lowered.contains("path-traversal")
        || lowered.contains("directory-traversal")
        || lowered.contains("local-file-inclusion")
        || tokens.contains(&"lfi")
    {
        return "cwe-22".to_string();
    }
    if lowered.contains("command-injection")
        || lowered.contains("cmd-injection")
        || tokens.contains(&"cmdi")
    {
        return "cwe-78".to_string();
    }
    if tokens.contains(&"xxe") || lowered.contains("xml-external-entity") {
        return "cwe-611".to_string();
    }
    if lowered.contains("open-redirect") || lowered.contains("unvalidated-redirect") {
        return "cwe-601".to_string();
    }
    if tokens.contains(&"csrf") || lowered.contains("cross-site-request-forgery") {
        return "cwe-352".to_string();
    }
    if tokens.contains(&"cors") {
        return "cwe-942".to_string();
    }
    if tokens.contains(&"ssti") || lowered.contains("template-injection") {
        return "cwe-1336".to_string();
    }
    if tokens.contains(&"bfla") || lowered.contains("broken-function-level-authorization") {
        return "cwe-285".to_string();
    }
    if lowered.contains("race-condition")
        || tokens.contains(&"toctou")
        || lowered.contains("limit-overrun")
    {
        return "cwe-362".to_string();
    }

    if lowered.is_empty() {
        "unclassified".to_string()
    } else {
        lowered
    }
}

/// Compute the deduplication key of a finding from
/// `(normalized_vuln_class, canonical_asset, canonical_path, sorted_query_param_names)` and the
/// HTTP method, when `path_or_url` starts with one (`DELETE /items/7`).
///
/// Canonicalization strips URL schemes, default ports (`:80`, `:443`), and fragments (`#...`),
/// percent-decodes safe path characters, collapses duplicate slashes, trims non-root trailing
/// slashes, normalizes numeric IDs and UUIDs to `{id}`, sorts query parameter names while
/// dropping values, and normalizes `vuln_class` aliases so Nuclei, passive alerts, and Penta
/// autonomous findings collapse cleanly under a single root issue. The path keeps its case.
///
/// Two ports of one host are two applications. `asset` says the port, or else `path_or_url` when
/// it is a URL of the same host; [`finding_origin`] makes an `asset` that also says the scheme,
/// without which 80 and 443 are both taken for the default.
///
/// The key reads `<place>:<METHOD>`, the method empty when unknown; the store lets an unknown
/// method meet a known one. A path with capitals adds `:<hash of the lowercased path>`, under
/// which older workspaces hold the same finding. A port that is not the default adds itself and
/// the same hashes without it, `:<lowercased or empty>:<port>:<place>[:<lowercased>]`, for the
/// same reason.
#[must_use]
pub fn compute_finding_fingerprint(vuln_class: &str, asset: &str, path_or_url: &str) -> String {
    let class_norm = normalize_vuln_class(vuln_class);
    let (method, endpoint) = split_method(path_or_url.trim());
    let (asset_norm, norm_path, sorted_params) = canonicalize_target(asset, endpoint);
    let hash = |host: &str, path: &str| {
        let canonical = format!("{class_norm}|{host}|{path}|{sorted_params}");
        blake3::hash(canonical.as_bytes()).to_hex()
    };
    let mut key = format!("{}:{method}", hash(&asset_norm, &norm_path));
    let folded = Some(norm_path.to_ascii_lowercase()).filter(|folded| *folded != norm_path);
    if let Some(folded) = &folded {
        key.push(':');
        key.push_str(&hash(&asset_norm, folded));
    }
    if let Some((host, port)) = split_port(&asset_norm) {
        if folded.is_none() {
            key.push(':');
        }
        key.push_str(&format!(":{port}:{}", hash(host, &norm_path)));
        if let Some(folded) = &folded {
            key.push(':');
            key.push_str(&hash(host, folded));
        }
    }
    key
}

/// The server of `url` as every finding's key names it, to be given as the `asset` of
/// [`compute_finding_fingerprint`]: `scheme://host`, and the port when it is not the scheme's
/// default. No path, query or login is in it. What is no web address comes back as given.
#[must_use]
pub fn finding_origin(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return url.to_string();
    };
    match (parsed.scheme(), parsed.host_str()) {
        ("http" | "https" | "ws" | "wss", Some(_)) => parsed.origin().ascii_serialization(),
        (_, Some(host)) => host.to_string(),
        (_, None) => url.to_string(),
    }
}

/// [`finding_origin`] of a recorded exchange. An old row may not say its scheme: 443 is then
/// taken for https and every other port for http, so 80 and 443 are both the default.
#[must_use]
pub fn recorded_origin(scheme: TrafficScheme, host: &str) -> String {
    let scheme = scheme.as_http_str().unwrap_or(if host.ends_with(":443") {
        "https"
    } else {
        "http"
    });
    finding_origin(&format!("{scheme}://{host}"))
}

/// The parts of a key made by [`compute_finding_fingerprint`].
pub(crate) struct FingerprintParts<'a> {
    pub(crate) place: &'a str,
    /// Empty when unknown.
    pub(crate) method: &'a str,
    /// What follows the method, its colon included.
    tail: &'a str,
    /// What older workspaces stored for this place: the lowercased path, and no method.
    pub(crate) legacy: &'a str,
    /// The port, when it is not the default.
    pub(crate) port: Option<&'a str>,
    /// `place` and `legacy` without the port, as older workspaces stored them. `None` beside a
    /// port in a key [`Self::on_port`] made.
    pub(crate) portless: Option<(&'a str, &'a str)>,
}

impl FingerprintParts<'_> {
    /// This key with `method`.
    pub(crate) fn with_method(&self, method: &str) -> String {
        format!("{}:{method}{}", self.place, self.tail)
    }

    /// This key, made without a port, for a finding found to be on `port`: no key of a report
    /// equals it.
    pub(crate) fn on_port(&self, port: &str) -> String {
        let empty = if self.tail.is_empty() { ":" } else { "" };
        format!("{}:{}{}{empty}:{port}", self.place, self.method, self.tail)
    }
}

/// `None` for every other fingerprint: a source line's, a crash's, or an older workspace's.
pub(crate) fn fingerprint_parts(fingerprint: &str) -> Option<FingerprintParts<'_>> {
    let (place, rest) = fingerprint.split_once(':')?;
    if place.len() != 64 {
        return None;
    }
    let (method, _) = rest.split_once(':').unwrap_or((rest, ""));
    let mut more = rest.split(':').skip(1);
    let legacy = more.next().filter(|hash| !hash.is_empty()).unwrap_or(place);
    let port = more.next();
    let portless = more
        .next()
        .map(|place| (place, more.next().unwrap_or(place)));
    Some(FingerprintParts {
        place,
        method,
        tail: &rest[method.len()..],
        legacy,
        port,
        portless,
    })
}

/// `fingerprint` as a report writes it and tells findings apart by: as stored, or the key
/// without a port followed by the port. That is the same for a key [`FingerprintParts::on_port`]
/// made and for the one that follows it.
pub(crate) fn exported_fingerprint(fingerprint: &str) -> String {
    match fingerprint_parts(fingerprint) {
        Some(FingerprintParts {
            place,
            method,
            port: Some(port),
            portless,
            ..
        }) => format!(
            "{}:{method}:{port}",
            portless.map_or(place, |(place, _)| place)
        ),
        _ => fingerprint.to_string(),
    }
}

/// The 16 characters that name a new finding after its fingerprint. Two methods on one path get
/// two ids, and so do two ports: `origin` keeps them from the ids of an earlier Penta, whose
/// finding on another port may have the id this place had then.
#[must_use]
pub fn fingerprint_id(fingerprint: &str) -> String {
    match fingerprint_parts(fingerprint) {
        Some(parts) => {
            let identity = format!("origin:{}:{}", parts.place, parts.method);
            blake3::hash(identity.as_bytes()).to_hex()[..16].to_string()
        }
        None => fingerprint.chars().take(16).collect(),
    }
}

fn split_method(raw: &str) -> (&'static str, &str) {
    const METHODS: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
    ];
    if let Some((first, rest)) = raw.split_once(' ')
        && let Some(method) = METHODS.iter().find(|m| m.eq_ignore_ascii_case(first))
    {
        let rest = rest.trim_start();
        if rest.starts_with('/') || strip_known_scheme(rest).is_some() {
            return (method, rest);
        }
    }
    ("", raw)
}

/// Fingerprint of a finding in a source file. The place is the file and the line exactly as
/// given: a path in a repository has no ids to fold, and its case matters.
#[must_use]
pub fn compute_source_fingerprint(vuln_class: &str, file: &str, line: usize) -> String {
    let class_norm = normalize_vuln_class(vuln_class);
    blake3::hash(format!("{class_norm}|source|{file}|{line}").as_bytes())
        .to_hex()
        .to_string()
}

/// Fingerprint of a finding at an address of a binary. The place is the file's content and the
/// address, so a renamed copy is the same place and a rebuilt file is another.
#[must_use]
pub fn compute_binary_fingerprint(vuln_class: &str, blake3: &str, address: u64) -> String {
    let class_norm = normalize_vuln_class(vuln_class);
    blake3::hash(format!("{class_norm}|binary|{blake3}|{address:#x}").as_bytes())
        .to_hex()
        .to_string()
}

/// Whether `asset` says where on a host it is, by a path or a query. A bare host does not, and
/// neither does a file, which needs a line or an address.
pub(crate) fn names_a_place(asset: &str) -> bool {
    let asset_kind = asset.trim_start();
    if asset_kind.starts_with("file:") || asset_kind.starts_with("binary:") {
        return false;
    }
    let (_, path, params) = canonicalize_target(asset, asset);
    path != "/" || !params.is_empty()
}

fn canonicalize_target(asset: &str, path_or_url: &str) -> (String, String, String) {
    let raw_asset = strip_asset_prefix(asset.trim());
    let raw_endpoint = strip_asset_prefix(path_or_url.trim());

    let (asset_host_from_arg, _) = split_url_components(raw_asset);
    let (endpoint_host, endpoint_path_query) = split_url_components(raw_endpoint);

    let canonical_asset = match asset_host_from_arg.as_deref() {
        Some(h) if !h.is_empty() && h != "workspace" => endpoint_host
            .filter(|full| split_port(full).is_some_and(|(host, _)| host == h))
            .unwrap_or_else(|| h.to_string()),
        _ => endpoint_host
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "workspace".to_string()),
    };

    let (norm_path, sorted_params) = normalize_path_and_query(&endpoint_path_query);
    (canonical_asset, norm_path, sorted_params)
}

fn strip_asset_prefix(raw: &str) -> &str {
    for prefix in ["endpoint:ffuf:", "endpoint:", "origin:", "service:"] {
        if raw.len() >= prefix.len()
            && raw.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            return &raw[prefix.len()..];
        }
    }
    raw
}

/// Split a host, path, or full URL into `(Option<canonical_host>, path_and_query)`.
fn split_url_components(raw: &str) -> (Option<String>, String) {
    let without_frag = raw.split('#').next().unwrap_or(raw).trim();
    if without_frag.is_empty() {
        return (None, "/".to_string());
    }

    if let Some((scheme, rest)) = strip_known_scheme(without_frag) {
        let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split_idx];
        let remainder = &rest[split_idx..];
        let path_query = if remainder.is_empty() {
            "/".to_string()
        } else if remainder.starts_with('?') {
            format!("/{remainder}")
        } else {
            remainder.to_string()
        };
        let host = canonicalize_authority(authority, Some(scheme));
        return (host, path_query);
    }

    if without_frag.starts_with('/') || without_frag.starts_with('?') {
        let path_query = if without_frag.starts_with('?') {
            format!("/{without_frag}")
        } else {
            without_frag.to_string()
        };
        return (None, path_query);
    }

    // Bare `host[:port]` or `host[:port]/path?query`
    let split_idx = without_frag.find(['/', '?']).unwrap_or(without_frag.len());
    let authority = &without_frag[..split_idx];
    let remainder = &without_frag[split_idx..];
    let path_query = if remainder.is_empty() {
        "/".to_string()
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else {
        remainder.to_string()
    };
    let host = canonicalize_authority(authority, None);
    (host, path_query)
}

fn strip_known_scheme(raw: &str) -> Option<(&'static str, &str)> {
    for (scheme, prefix) in [
        ("https", "https://"),
        ("http", "http://"),
        ("wss", "wss://"),
        ("ws", "ws://"),
    ] {
        if raw.len() >= prefix.len()
            && raw.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            return Some((scheme, &raw[prefix.len()..]));
        }
    }
    None
}

fn canonicalize_authority(authority: &str, scheme: Option<&str>) -> Option<String> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Drop optional userinfo (`user:pass@host`)
    let host_port = trimmed.rsplit('@').next().unwrap_or(trimmed);
    let lower = host_port.to_ascii_lowercase();

    // Handle bracketed IPv6 `[::1]:80`
    if let Some(rest) = lower.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':');
        let drop_port = should_drop_default_port(port, scheme);
        return match port {
            Some(p) if !p.is_empty() && !drop_port => Some(format!("[{ipv6}]:{p}")),
            _ => Some(format!("[{ipv6}]")),
        };
    }

    if let Some((host, port)) = lower.rsplit_once(':') {
        let clean_host = host.trim_end_matches('.');
        if clean_host.is_empty() {
            return None;
        }
        if port.bytes().all(|b| b.is_ascii_digit()) {
            if should_drop_default_port(Some(port), scheme) || port.is_empty() {
                return Some(clean_host.to_string());
            }
            return Some(format!("{clean_host}:{port}"));
        }
    }

    let clean_host = lower.trim_end_matches('.');
    if clean_host.is_empty() {
        None
    } else {
        Some(clean_host.to_string())
    }
}

/// The host and the port of a canonical authority that names one. An IPv6 address without
/// brackets names none.
fn split_port(authority: &str) -> Option<(&str, &str)> {
    let (host, port) = authority.rsplit_once(':')?;
    let named = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    (named && (host.ends_with(']') || !host.contains(':'))).then_some((host, port))
}

/// The host `asset` names, and its port: empty for the default.
pub(crate) fn host_and_port(asset: &str) -> (String, String) {
    let (authority, _, _) = canonicalize_target(asset, "/");
    let (host, port) = split_port(&authority).unwrap_or((&authority, ""));
    (host.to_string(), port.to_string())
}

fn should_drop_default_port(port: Option<&str>, scheme: Option<&str>) -> bool {
    matches!(
        (scheme, port),
        (Some("http" | "ws"), Some("80"))
            | (Some("https" | "wss"), Some("443"))
            | (None, Some("80" | "443"))
    )
}

fn normalize_path_and_query(raw: &str) -> (String, String) {
    let (path_part, query_part) = match raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw, ""),
    };

    let decoded_path = percent_decode_safe(path_part);
    let norm_segments: Vec<String> = decoded_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let low = seg.to_ascii_lowercase();
            if low == "{id}" || low == "{uuid}" || is_numeric_or_uuid(&low) {
                "{id}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    let norm_path = format!("/{}", norm_segments.join("/"));

    let mut params: Vec<String> = query_part
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let key = pair.split('=').next().unwrap_or(pair);
            percent_decode_safe(key).trim().to_ascii_lowercase()
        })
        .filter(|k| !k.is_empty())
        .collect();
    params.sort();
    params.dedup();

    (norm_path, params.join(","))
}

fn percent_decode_safe(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if is_safe_decoded_path_byte(decoded) {
                out.push(char::from(decoded));
                i += 3;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_decoded_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b' ')
}

fn is_numeric_or_uuid(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Standard 36-char hyphenated UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
    if seg.len() == 36
        && seg.bytes().enumerate().all(|(idx, b)| match idx {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return true;
    }
    // Compact 32-char UUID or >=16-char hex identifier token
    seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_canonical_cwe(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 4 < bytes.len() {
        let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_ok
            && bytes[i].eq_ignore_ascii_case(&b'c')
            && bytes[i + 1].eq_ignore_ascii_case(&b'w')
            && bytes[i + 2].eq_ignore_ascii_case(&b'e')
            && matches!(bytes[i + 3], b'-' | b'_')
            && bytes[i + 4].is_ascii_digit()
        {
            let start = i + 4;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if after_ok {
                let digits = input[start..end].trim_start_matches('0');
                let num = if digits.is_empty() { "0" } else { digits };
                return Some(format!("cwe-{num}"));
            }
        }
        i += 1;
    }
    None
}

fn normalize_separators(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = true;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_schemes_default_ports_fragments_slashes_percent_encoding_and_params() {
        let fp1 = compute_finding_fingerprint(
            "CWE-639",
            "https://API.LAB.LOCAL:443",
            "https://api.lab.local:443/api//%69nvoices/101/?b=2&a=1#details",
        );
        let fp2 = compute_finding_fingerprint(
            "idor",
            "http://api.lab.local:80",
            "http://api.lab.local:80/api/invoices/999?a=9&b=0",
        );
        let fp3 = compute_finding_fingerprint(
            "bola-api-check",
            "api.lab.local",
            "/api/invoices/550e8400-e29b-41d4-a716-446655440000?a=0&b=99#top",
        );
        assert_eq!(fp1, fp2);
        assert_eq!(fp1, fp3);

        // Non-default port must remain distinct
        let fp_port = compute_finding_fingerprint(
            "CWE-639",
            "http://api.lab.local:8443",
            "http://api.lab.local:8443/api/invoices/101?a=1&b=2",
        );
        assert_ne!(fp1, fp_port);
    }

    #[test]
    fn normalizes_vuln_class_aliases_for_cross_tool_deduplication() {
        assert_eq!(normalize_vuln_class("CWE-89"), "cwe-89");
        assert_eq!(normalize_vuln_class("cwe_089"), "cwe-89");
        assert_eq!(normalize_vuln_class("sql-injection"), "cwe-89");
        assert_eq!(normalize_vuln_class("generic-sqli-error"), "cwe-89");
        assert_eq!(normalize_vuln_class("IDOR"), "cwe-639");
        assert_eq!(normalize_vuln_class("bola"), "cwe-639");
        assert_eq!(normalize_vuln_class("reflected-xss"), "cwe-79");
        assert_eq!(normalize_vuln_class("jwt-none-alg"), "cwe-347");
        assert_eq!(normalize_vuln_class("ssrf-aws-metadata"), "cwe-918");
        assert_eq!(normalize_vuln_class("cors-misconfig"), "cwe-942");

        // Nuclei SQLi finding vs Penta CWE-89 finding produce identical fingerprint
        let nuclei_fp = compute_finding_fingerprint(
            "error-based-sqli",
            "http://shop.lab.local:80",
            "http://shop.lab.local/products/42?sort=desc&q=test#results",
        );
        let penta_fp = compute_finding_fingerprint(
            "CWE-89",
            "shop.lab.local",
            "https://shop.lab.local:443/products/999/?q=abc&sort=asc",
        );
        assert_eq!(nuclei_fp, penta_fp);
    }

    #[test]
    fn preserves_root_path_and_extracts_host_from_url_when_asset_is_empty() {
        let fp1 = compute_finding_fingerprint("xss", "", "https://app.example.com:443/");
        let fp2 = compute_finding_fingerprint("CWE-79", "app.example.com", "///#frag");
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn handles_multibyte_utf8_titles_assets_and_paths_without_panicking() {
        // Em-dash (`—`) spans bytes 5..8, straddling `origin:` (7 bytes) and `http://` (7 bytes)
        let fp_emdash = compute_finding_fingerprint("CWE-639", "", "IDOR — Invoice API");

        let fp_emoji = compute_finding_fingerprint("xss", "🔥🔥🔥", "🔥🔥🔥/路径/123?键=值#锚");
        assert!(fingerprint_parts(&fp_emoji).is_some());

        // Same title with em-dash deduplicates deterministically
        assert_eq!(
            fp_emdash,
            compute_finding_fingerprint("idor", "", "IDOR — Invoice API")
        );
    }

    #[test]
    fn path_case_and_method_are_part_of_the_identity() {
        let fp = |path: &str| compute_finding_fingerprint("cwe-639", "h.local", path);
        assert_ne!(fp("/A"), fp("/a"));
        assert_ne!(fp("GET /a"), fp("DELETE /a"));
        assert_ne!(
            fingerprint_id(&fp("GET /a")),
            fingerprint_id(&fp("DELETE /a"))
        );
        assert_eq!(fp("get http://h.local/a/1"), fp("GET /a/2"));
    }
}
