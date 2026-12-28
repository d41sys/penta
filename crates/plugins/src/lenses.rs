//! Built-in Security Command Lenses converting completed CLI output inside Penta's Terminal
//! into bounded native [`LensFrame`] (`UiNode` tables & cards with workbench actions).

use std::collections::BTreeMap;

use protocol::{LensFrame, UiAction, UiKind, UiLimits, UiNode, UiTone};
use serde_json::json;
use settings::terminal::TerminalSecurityPrefs;

/// Metadata describing one built-in security command lens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinLensMeta {
    pub id: &'static str,
    pub label: &'static str,
    pub commands: &'static [&'static str],
    pub description: &'static str,
}

/// Catalog of all 10 built-in security & developer terminal lenses.
pub const BUILTIN_LENSES: &[BuiltinLensMeta] = &[
    BuiltinLensMeta {
        id: "nmap",
        label: "Nmap",
        commands: &["nmap"],
        description: "Open ports, services, and versions with Add-to-Scope and Graph actions.",
    },
    BuiltinLensMeta {
        id: "httpx",
        label: "httpx",
        commands: &["httpx"],
        description: "HTTP probe table (URL, status, title, tech) with Send-to-Repeater.",
    },
    BuiltinLensMeta {
        id: "nuclei",
        label: "Nuclei",
        commands: &["nuclei"],
        description: "Severity-grouped template hits with Promote-to-Finding action.",
    },
    BuiltinLensMeta {
        id: "ffuf",
        label: "ffuf / Feroxbuster",
        commands: &["ffuf", "feroxbuster"],
        description: "Discovered web paths with status, size, and Send-to-Repeater.",
    },
    BuiltinLensMeta {
        id: "dig",
        label: "dig / drill",
        commands: &["dig", "drill"],
        description: "Structured DNS answer records with Add-Host-to-Scope.",
    },
    BuiltinLensMeta {
        id: "curl",
        label: "curl",
        commands: &["curl"],
        description: "HTTP status, response headers, and JSON preview with Import-to-Repeater.",
    },
    BuiltinLensMeta {
        id: "openssl",
        label: "OpenSSL",
        commands: &["openssl"],
        description: "X.509 subject, issuer, SANs, and validity summary.",
    },
    BuiltinLensMeta {
        id: "git",
        label: "Git",
        commands: &["git"],
        description: "Compact status/log summary card.",
    },
    BuiltinLensMeta {
        id: "jq",
        label: "JSON / jq",
        commands: &["jq"],
        description: "Structured JSON/NDJSON summary rows.",
    },
    BuiltinLensMeta {
        id: "sockets",
        label: "Sockets (ss / lsof)",
        commands: &["ss", "lsof", "netstat"],
        description: "Listening ports and owning processes.",
    },
];

/// Evaluate built-in security lenses against a completed terminal command block.
/// Returns `None` if lenses are disabled, the lens is disabled in `prefs`, or no lens matches.
#[must_use]
pub fn evaluate_builtin_lens(
    block_id: u64,
    command_line: &str,
    stdout: &str,
    prefs: &TerminalSecurityPrefs,
) -> Option<LensFrame> {
    if !prefs.command_lenses_enabled {
        return None;
    }
    let bin = extract_command_bin(command_line)?;
    let lens = BUILTIN_LENSES
        .iter()
        .find(|m| m.commands.iter().any(|c| c.eq_ignore_ascii_case(bin)))?;
    if !prefs.is_lens_enabled(lens.id) {
        return None;
    }
    let view = match lens.id {
        "nmap" => parse_nmap(stdout),
        "httpx" => parse_httpx(stdout),
        "nuclei" => parse_nuclei(stdout),
        "ffuf" => parse_ffuf(stdout),
        "dig" => parse_dig(stdout),
        "curl" => parse_curl(stdout),
        "openssl" => parse_openssl(stdout),
        "git" => parse_git(stdout),
        "jq" => parse_json(stdout),
        "sockets" => parse_sockets(stdout),
        _ => None,
    }?;
    view.validate_bounds(UiLimits::default()).ok()?;
    Some(LensFrame {
        lens_id: lens.id.to_string(),
        block_id,
        seq: 1,
        finished: true,
        view: Some(view),
    })
}

fn extract_command_bin(command_line: &str) -> Option<&str> {
    for tok in command_line.split_whitespace() {
        if tok == "sudo" || tok == "env" || tok.contains('=') {
            continue;
        }
        return tok.rsplit('/').next();
    }
    None
}

fn table_node(
    title: &str,
    columns: &[&str],
    rows: Vec<Vec<String>>,
    action: Option<UiAction>,
) -> UiNode {
    let mut props = BTreeMap::new();
    props.insert("columns".to_string(), json!(columns));
    props.insert("rows".to_string(), json!(rows));
    UiNode {
        kind: UiKind::Card,
        key: None,
        tone: UiTone::Neutral,
        label: Some(title.to_string()),
        spans: Vec::new(),
        props: BTreeMap::new(),
        on_click: None,
        children: vec![UiNode {
            kind: UiKind::Table,
            key: None,
            tone: UiTone::Neutral,
            label: Some(title.to_string()),
            spans: Vec::new(),
            props,
            on_click: action,
            children: Vec::new(),
        }],
    }
}

fn parse_nmap(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(500) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3
            && (parts[0].ends_with("/tcp") || parts[0].ends_with("/udp"))
            && matches!(parts[1], "open" | "filtered" | "closed" | "open|filtered")
        {
            let version = if parts.len() > 3 {
                parts[3..].join(" ")
            } else {
                String::new()
            };
            rows.push(vec![
                parts[0].to_string(),
                parts[1].to_string(),
                parts[2].to_string(),
                version,
            ]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("Nmap — {} ports", rows.len()),
        &["Port", "State", "Service", "Version"],
        rows,
        Some(UiAction {
            id: "lens.add_to_graph".to_string(),
            payload: Some("nmap".to_string()),
        }),
    ))
}

fn parse_httpx(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(500) {
        let trimmed = line.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let mut parts = trimmed.splitn(2, ' ');
            let url = parts.next().unwrap_or_default().to_string();
            let meta = parts.next().unwrap_or_default().to_string();
            rows.push(vec![url, meta]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("httpx — {} endpoints", rows.len()),
        &["URL", "Metadata"],
        rows,
        Some(UiAction {
            id: "lens.send_to_repeater".to_string(),
            payload: Some("httpx".to_string()),
        }),
    ))
}

fn parse_nuclei(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(500) {
        let t = line.trim();
        if t.starts_with('[') && t.contains("] [") {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 4 {
                rows.push(vec![
                    parts[0].trim_matches(&['[', ']'][..]).to_string(),
                    parts[1].trim_matches(&['[', ']'][..]).to_string(),
                    parts[2].trim_matches(&['[', ']'][..]).to_string(),
                    parts[3..].join(" "),
                ]);
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("Nuclei — {} matches", rows.len()),
        &["Template", "Proto", "Severity", "Target"],
        rows,
        Some(UiAction {
            id: "lens.promote_finding".to_string(),
            payload: Some("nuclei".to_string()),
        }),
    ))
}

fn parse_ffuf(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(500) {
        if line.contains("[Status:") {
            let (path, rest) = line.split_once("[Status:")?;
            rows.push(vec![path.trim().to_string(), format!("[Status:{rest}")]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("Content Discovery — {} paths", rows.len()),
        &["Path", "Response"],
        rows,
        Some(UiAction {
            id: "lens.send_to_repeater".to_string(),
            payload: Some("ffuf".to_string()),
        }),
    ))
}

fn parse_dig(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(500) {
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() >= 5 && parts[2] == "IN" {
            rows.push(vec![
                parts[0].to_string(),
                parts[1].to_string(),
                parts[3].to_string(),
                parts[4..].join(" "),
            ]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("DNS — {} records", rows.len()),
        &["Name", "TTL", "Type", "Data"],
        rows,
        Some(UiAction {
            id: "lens.add_to_scope".to_string(),
            payload: Some("dig".to_string()),
        }),
    ))
}

fn parse_curl(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(120) {
        let t = line.trim();
        if t.starts_with("HTTP/") {
            rows.push(vec!["Status".to_string(), t.to_string()]);
        } else if let Some((k, v)) = t.split_once(':')
            && !k.contains(' ')
            && !k.is_empty()
        {
            rows.push(vec![k.trim().to_string(), v.trim().to_string()]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        "curl HTTP Response",
        &["Header", "Value"],
        rows,
        Some(UiAction {
            id: "lens.import_repeater".to_string(),
            payload: Some("curl".to_string()),
        }),
    ))
}

fn parse_openssl(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().take(200) {
        let t = line.trim();
        for key in ["subject=", "issuer=", "Not Before:", "Not After :", "DNS:"] {
            if t.contains(key) {
                rows.push(vec![
                    key.trim_end_matches(&['=', ':', ' '][..]).to_string(),
                    t.to_string(),
                ]);
                break;
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        "OpenSSL Certificate Summary",
        &["Field", "Value"],
        rows,
        None,
    ))
}

fn parse_git(stdout: &str) -> Option<UiNode> {
    let rows: Vec<Vec<String>> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(200)
        .map(|l| {
            let mut parts = l.trim().splitn(2, ' ');
            vec![
                parts.next().unwrap_or_default().to_string(),
                parts.next().unwrap_or_default().trim().to_string(),
            ]
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        "Git Summary",
        &["Ref / Status", "Detail"],
        rows,
        None,
    ))
}

fn parse_json(stdout: &str) -> Option<UiNode> {
    let val: serde_json::Value = serde_json::from_str(stdout.trim()).ok()?;
    let rows: Vec<Vec<String>> = match &val {
        serde_json::Value::Object(map) => map
            .iter()
            .take(200)
            .map(|(k, v)| vec![k.clone(), v.to_string()])
            .collect(),
        serde_json::Value::Array(arr) => arr
            .iter()
            .take(200)
            .enumerate()
            .map(|(i, v)| vec![format!("[{i}]"), v.to_string()])
            .collect(),
        _ => return None,
    };
    if rows.is_empty() {
        return None;
    }
    Some(table_node("JSON Output", &["Key", "Value"], rows, None))
}

fn parse_sockets(stdout: &str) -> Option<UiNode> {
    let mut rows = Vec::new();
    for line in stdout.lines().skip(1).take(300) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 {
            rows.push(vec![
                parts[0].to_string(),
                parts[1].to_string(),
                parts[3].to_string(),
                parts[4].to_string(),
            ]);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(table_node(
        &format!("Sockets — {} entries", rows.len()),
        &["Proto / Cmd", "State / PID", "Local", "Peer / Details"],
        rows,
        None,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn security_lenses_parse_nmap_nuclei_dig_and_respect_disable_list() {
        let mut prefs = TerminalSecurityPrefs::default();
        let nmap_out = "PORT    STATE SERVICE VERSION\n80/tcp  open  http    nginx 1.25\n443/tcp open  https   nginx 1.25\n";
        let frame = evaluate_builtin_lens(1, "nmap -sV 10.0.0.1", nmap_out, &prefs).expect("nmap");
        assert_eq!(frame.lens_id, "nmap");
        assert!(frame.view.is_some());

        let nuclei_out = "[cve-2024-0001] [http] [high] https://target.local/login\n";
        let nframe = evaluate_builtin_lens(2, "nuclei -u https://target.local", nuclei_out, &prefs)
            .expect("nuclei");
        assert_eq!(nframe.lens_id, "nuclei");

        let dig_out = "api.target.local. 300 IN A 10.10.10.5\n";
        let dframe =
            evaluate_builtin_lens(3, "dig api.target.local", dig_out, &prefs).expect("dig");
        assert_eq!(dframe.lens_id, "dig");

        prefs.disabled_lenses.push("nmap".to_string());
        assert!(evaluate_builtin_lens(1, "nmap -sV 10.0.0.1", nmap_out, &prefs).is_none());
    }
}
