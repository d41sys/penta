//! Which pinned lab image runs the vulnerable version a CVE advisory names.
//!
//! The catalog is a list of images known to contain one version of one product, each pinned by
//! digest. An advisory is matched to an entry only when it says that version of that product is
//! affected; an advisory that names a product with no entry, or one whose versions it does not
//! cover, gets no image and the reason.

use std::collections::BTreeMap;

use lab::{HttpReady, Readiness, TargetOptions, TargetSpec};
use serde::{Deserialize, Serialize};

use crate::cve_advisory::CveAdvisory;

/// Kind of product an entry holds; the importer guesses it from the index folder name and a
/// curated overlay corrects it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Web,
    Middleware,
    Cms,
    Database,
    #[default]
    Application,
}

impl Category {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Middleware => "middleware",
            Self::Cms => "cms",
            Self::Database => "database",
            Self::Application => "application",
        }
    }
}

/// What a probe reads from the running service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// One response header of `GET path`.
    HttpHeader,
    /// The body of `GET path`.
    HttpBody,
    /// What a TCP service sends, after `send` when one is given.
    Tcp,
}

/// The check that the running image really is the version the entry claims. The tag is only a
/// claim; the running service has to say it too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub kind: ProbeKind,
    /// Container port that is probed.
    pub port: u16,
    /// Request path for the HTTP kinds.
    #[serde(default = "root_path")]
    pub path: String,
    /// Header name for [`ProbeKind::HttpHeader`].
    #[serde(default)]
    pub header: Option<String>,
    /// Bytes sent first for [`ProbeKind::Tcp`] (`\r\n` escapes are expanded).
    #[serde(default)]
    pub send: Option<String>,
    /// What the answer must contain, as a whole version: `nginx/1.13.2` is in
    /// `nginx/1.13.2 (x)` but `nginx/1.13.20` does not contain it.
    pub contains: String,
}

/// What a probe saw: the response headers and the body (or, for TCP, everything received).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResponse {
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ProbeResponse {
    /// The text a person reads to see what was observed, clipped.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = String::new();
        for (k, v) in self.headers.iter().take(8) {
            out.push_str(&format!("{k}: {v}; "));
        }
        out.push_str(&self.body.chars().take(160).collect::<String>());
        out.replace(['\r', '\n'], " ")
    }
}

const PROBE_READ_BYTES: usize = 64 * 1024;
const PROBE_STEP: std::time::Duration = std::time::Duration::from_secs(8);

impl Probe {
    /// Whether `seen` confirms the version.
    #[must_use]
    pub fn confirms(&self, seen: &ProbeResponse) -> bool {
        match self.kind {
            ProbeKind::HttpHeader => {
                let Some(name) = self.header.as_deref() else {
                    return false;
                };
                seen.headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(name) && has_whole(v, &self.contains))
            }
            ProbeKind::HttpBody | ProbeKind::Tcp => has_whole(&seen.body, &self.contains),
        }
    }

    /// Ask the service on loopback `host_port` once. `None` when it did not answer.
    pub async fn observe(&self, host_port: u16) -> Option<ProbeResponse> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let probe = async {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", host_port))
                .await
                .ok()?;
            match self.kind {
                ProbeKind::Tcp => {
                    if let Some(send) = &self.send {
                        s.write_all(send.replace("\\r", "\r").replace("\\n", "\n").as_bytes())
                            .await
                            .ok()?;
                    }
                }
                ProbeKind::HttpHeader | ProbeKind::HttpBody => {
                    let req = format!(
                        "GET {} HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: penta-lab-verify\r\nAccept: */*\r\n\r\n",
                        self.path
                    );
                    s.write_all(req.as_bytes()).await.ok()?;
                }
            }
            let mut buf = Vec::new();
            // A service that keeps the connection open after answering is read until the cap or
            // the step timeout; what arrived by then is what it said.
            let mut limited = s.take(PROBE_READ_BYTES as u64);
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                limited.read_to_end(&mut buf),
            )
            .await;
            if buf.is_empty() {
                return None;
            }
            Some(parse_response(&buf, self.kind))
        };
        tokio::time::timeout(PROBE_STEP, probe).await.ok().flatten()
    }
}

fn parse_response(raw: &[u8], kind: ProbeKind) -> ProbeResponse {
    let text = String::from_utf8_lossy(raw).into_owned();
    if kind == ProbeKind::Tcp {
        return ProbeResponse {
            headers: Vec::new(),
            body: text,
        };
    }
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((text.as_str(), ""));
    ProbeResponse {
        headers: head
            .lines()
            .skip(1)
            .filter_map(|l| {
                let (n, v) = l.split_once(':')?;
                Some((n.trim().to_string(), v.trim().to_string()))
            })
            .collect(),
        body: body.to_string(),
    }
}

/// One image (or a small compose project) with one known version of one product, and the CVEs
/// it is known to be vulnerable to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// Names advisories use for the product (case-insensitive).
    pub names: Vec<String>,
    /// The version the image contains.
    pub version: String,
    /// The probed service's image, pinned with `@sha256:`.
    pub image: String,
    /// Container ports the product listens on.
    pub ports: Vec<u16>,
    /// CVE ids this lab is vulnerable to; an advisory that names one gets this lab whatever
    /// range it states.
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default)]
    pub category: Category,
    /// A compose project, for products that need a database or a sidecar. Every image in it is
    /// pinned; `image` and `ports` describe the service that is probed.
    #[serde(default)]
    pub compose: Option<String>,
    /// How the running service confirms the version. An entry with no probe cannot be confirmed.
    #[serde(default)]
    pub probe: Option<Probe>,
    /// Page that answers when the product is up.
    #[serde(default = "root_path")]
    pub ready_path: String,
    /// The index folder the entry came from.
    #[serde(default)]
    pub source: Option<String>,
    /// Date the boot and probe check last passed (`penta lab verify`), when it did.
    #[serde(default)]
    pub verified_on: Option<String>,
}

fn root_path() -> String {
    "/".to_string()
}

/// Whether `banner` contains `want` not followed by more version characters: `Apache/2.4.49`
/// is in `Apache/2.4.49 (Unix)` but not in `Apache/2.4.490` or `Apache/2.4.49.1`.
fn has_whole(banner: &str, want: &str) -> bool {
    !want.is_empty()
        && banner.match_indices(want).any(|(at, _)| {
            banner[at + want.len()..]
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
        })
}

impl CatalogEntry {
    /// Whether what the running image answered confirms this entry's version. An entry with no
    /// probe cannot be confirmed.
    #[must_use]
    pub fn confirms(&self, seen: &ProbeResponse) -> bool {
        self.probe.as_ref().is_some_and(|p| p.confirms(seen))
    }

    /// What to start.
    #[must_use]
    pub fn target_spec(&self) -> TargetSpec {
        match &self.compose {
            Some(yaml) => TargetSpec::Compose { yaml: yaml.clone() },
            None => TargetSpec::Image {
                reference: self.image.clone(),
                ports: self.ports.clone(),
                env: BTreeMap::new(),
            },
        }
    }

    /// The compose text the lab will validate for this entry (a one-service project for an
    /// image entry).
    #[must_use]
    pub fn compose_or_image_yaml(&self) -> String {
        match &self.compose {
            Some(yaml) => yaml.clone(),
            None => format!(
                "services:\n  target:\n    image: {}\n    ports: [{}]\n",
                self.image,
                self.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    /// When the target counts as up. An HTTP product must serve its ready page; a TCP service
    /// is left to the probe, which retries.
    #[must_use]
    pub fn readiness(&self, timeout_s: u64) -> Readiness {
        let http = match &self.probe {
            Some(p) if p.kind == ProbeKind::Tcp => None,
            Some(p) => Some(HttpReady {
                port: p.port,
                path: self.ready_path.clone(),
                status: None,
                contains: None,
            }),
            None => self.ports.first().map(|port| HttpReady {
                port: *port,
                path: self.ready_path.clone(),
                status: None,
                contains: None,
            }),
        };
        Readiness {
            ports: self.ports.clone(),
            http,
            timeout_s,
            interval_s: 2,
        }
    }
}

/// The images that ship with Penta: the curated index in `data/lab/index.json`.
#[must_use]
pub fn builtin() -> Vec<CatalogEntry> {
    serde_json::from_str(include_str!("../data/lab/index.json")).unwrap_or_default()
}

/// The first of `entries` for `cve`, when the lab is known to be vulnerable to it.
#[must_use]
pub fn for_cve<'a>(cve: &str, entries: &'a [CatalogEntry]) -> Option<&'a CatalogEntry> {
    entries
        .iter()
        .find(|e| e.cves.iter().any(|c| c.eq_ignore_ascii_case(cve)))
}

/// Result of booting an entry and probing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub confirmed: bool,
    /// What the service said (or why nothing could be checked).
    pub observed: String,
}

/// Probe the running `target` until the entry's version is confirmed or `wait` runs out.
pub async fn probe_target(
    entry: &CatalogEntry,
    target: &lab::RunningTarget,
    wait: std::time::Duration,
) -> Verification {
    let Some(probe) = &entry.probe else {
        return Verification {
            confirmed: false,
            observed: "the entry has no probe".to_string(),
        };
    };
    let Some(published) = target.ports.iter().find(|p| p.container_port == probe.port) else {
        return Verification {
            confirmed: false,
            observed: format!("container port {} is not published", probe.port),
        };
    };
    let deadline = std::time::Instant::now() + wait;
    let mut last = "no answer".to_string();
    loop {
        if let Some(seen) = probe.observe(published.host_port).await {
            if probe.confirms(&seen) {
                return Verification {
                    confirmed: true,
                    observed: seen.summary(),
                };
            }
            last = seen.summary();
        }
        if std::time::Instant::now() >= deadline {
            return Verification {
                confirmed: false,
                observed: last,
            };
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
}

/// Boot `entry` in its own project, run its probe and take the target down again, whatever
/// the result. `Err` is a failure to boot (image missing, docker down), not a failed probe.
pub async fn verify_entry(
    client: &plugins::DockerClient,
    entry: &CatalogEntry,
    run_dir: &std::path::Path,
    run_id: &str,
    boot_timeout_s: u64,
) -> Result<Verification, String> {
    let target = lab::stand_up(
        client,
        &entry.target_spec(),
        &entry.readiness(boot_timeout_s),
        run_dir,
        run_id,
        TargetOptions::default(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let result = probe_target(
        entry,
        &target,
        std::time::Duration::from_secs(boot_timeout_s),
    )
    .await;
    lab::tear_down(client, &target)
        .await
        .map_err(|e| format!("verified, but taking the target down failed: {e}"))?;
    Ok(result)
}

/// Why no lab image was chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoImage {
    #[error("{0} names no affected product and version, so no lab image can be chosen")]
    NoAffectedRange(String),
    #[error(
        "no catalog entry holds an affected version of {cve}: it names {names}; give --compose or --image, or add an entry with --catalog"
    )]
    NoMatch { cve: String, names: String },
}

/// The entry of `catalog` that is known vulnerable to the advisory's CVE, or else the first one
/// whose product and version the advisory says are affected.
pub fn choose<'a>(
    advisory: &CveAdvisory,
    catalog: &'a [CatalogEntry],
) -> Result<&'a CatalogEntry, NoImage> {
    if let Some(known) = for_cve(&advisory.cve, catalog) {
        return Ok(known);
    }
    if advisory.affected.is_empty() {
        return Err(NoImage::NoAffectedRange(advisory.cve.clone()));
    }
    catalog
        .iter()
        .find(|e| {
            e.names
                .iter()
                .any(|n| advisory.affects(n, &e.version) == Some(true))
        })
        .ok_or_else(|| {
            let mut names: Vec<&str> = advisory
                .affected
                .iter()
                .map(|r| r.package.as_str())
                .collect();
            names.sort_unstable();
            names.dedup();
            NoImage::NoMatch {
                cve: advisory.cve.clone(),
                names: names.join(", "),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve_advisory::VersionRange;

    fn advisory(package: &str, introduced: &str, fixed: &str) -> CveAdvisory {
        CveAdvisory {
            cve: "CVE-2021-41773".into(),
            affected: vec![VersionRange {
                ecosystem: "cpe".into(),
                package: package.into(),
                introduced: Some(introduced.into()),
                after: None,
                fixed: Some(fixed.into()),
                last_affected: None,
                source: "test".into(),
            }],
            fixed: Vec::new(),
            fix_commits: Vec::new(),
            poc_leads: Vec::new(),
            fetched_at_ms: 0,
            sources: Vec::new(),
        }
    }

    fn header(name: &str, value: &str) -> ProbeResponse {
        ProbeResponse {
            headers: vec![(name.to_string(), value.to_string())],
            body: String::new(),
        }
    }

    fn body(text: &str) -> ProbeResponse {
        ProbeResponse {
            headers: Vec::new(),
            body: text.to_string(),
        }
    }

    fn probe(kind: ProbeKind, header: Option<&str>, contains: &str) -> Probe {
        Probe {
            kind,
            port: 80,
            path: "/".into(),
            header: header.map(str::to_string),
            send: None,
            contains: contains.into(),
        }
    }

    #[test]
    fn an_advisory_gets_the_image_whose_version_it_covers_and_otherwise_a_reason() {
        let catalog = builtin();
        let a = advisory("http_server", "2.4.49", "2.4.50");
        let e = choose(&a, &catalog).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(e.version, "2.4.49");
        assert!(e.image.contains("@sha256:"));
        assert!(e.confirms(&header("Server", "Apache/2.4.49 (Unix)")));
        assert!(!e.confirms(&header("Server", "Apache/2.4.51 (Unix)")));
        assert!(!e.confirms(&ProbeResponse::default()));
        assert!(e.confirms(&header("server", "Apache/2.4.49")));
        assert!(!e.confirms(&header("Server", "Apache/2.4.490 (Unix)")));
        assert!(!e.confirms(&header("Server", "Apache/2.4.49.1")));
        assert!(!e.confirms(&header("Server", "Apache/2.4.49-rc1")));
        // A product the catalog does not know.
        let mut other = advisory("log4j-core", "2.0", "2.15.0");
        other.cve = "CVE-2099-0001".into();
        assert!(matches!(
            choose(&other, &catalog),
            Err(NoImage::NoMatch { .. })
        ));
        // A known product whose affected versions exclude every image.
        let mut fixed_only = advisory("http_server", "2.4.0", "2.4.10");
        fixed_only.cve = "CVE-2099-0001".into();
        assert!(matches!(
            choose(&fixed_only, &catalog),
            Err(NoImage::NoMatch { .. })
        ));
        let mut none = a;
        none.affected.clear();
        // A CVE the catalog lists needs no range from the advisory.
        assert_eq!(
            choose(&none, &catalog).map(|e| e.version.as_str()),
            Ok("2.4.49")
        );
        none.cve = "CVE-1999-0001".into();
        assert!(matches!(
            choose(&none, &catalog),
            Err(NoImage::NoAffectedRange(_))
        ));
    }

    #[test]
    fn probes_read_the_header_the_body_or_the_tcp_greeting_and_match_whole_versions() {
        let h = probe(ProbeKind::HttpHeader, Some("X-Jenkins"), "2.441");
        assert!(h.confirms(&header("x-jenkins", "2.441")));
        assert!(!h.confirms(&header("x-jenkins", "2.4410")));
        assert!(!h.confirms(&header("Server", "2.441")), "wrong header");
        let no_name = probe(ProbeKind::HttpHeader, None, "2.441");
        assert!(!no_name.confirms(&header("X-Jenkins", "2.441")));
        let b = probe(ProbeKind::HttpBody, None, "\"version\":\"1.6.0\"");
        assert!(b.confirms(&body("{\"couchdb\":\"Welcome\",\"version\":\"1.6.0\"}")));
        assert!(!b.confirms(&body("{\"version\":\"1.6.1\"}")));
        let t = probe(ProbeKind::Tcp, None, "5.5.23-log");
        assert!(t.confirms(&body("\u{a}5.5.23-log\u{0}")));
        assert!(!t.confirms(&body("5.5.233-log")));
        assert!(!probe(ProbeKind::Tcp, None, "").confirms(&body("anything")));
    }

    #[test]
    fn parsing_a_raw_response_splits_headers_from_the_body() {
        let r = parse_response(
            b"HTTP/1.0 200 OK\r\nServer: nginx/1.13.2\r\nX-A: b\r\n\r\nhello",
            ProbeKind::HttpHeader,
        );
        assert_eq!(r.body, "hello");
        assert!(probe(ProbeKind::HttpHeader, Some("server"), "nginx/1.13.2").confirms(&r));
        let tcp = parse_response(b"SSH-2.0-libssh_0.8.1\r\n", ProbeKind::Tcp);
        assert!(probe(ProbeKind::Tcp, None, "libssh_0.8.1").confirms(&tcp));
    }

    #[tokio::test]
    async fn observing_a_local_service_confirms_or_refuses_by_what_it_says() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("{e}"))
            .port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\nok")
                    .await;
            }
        });
        let want = probe(ProbeKind::HttpHeader, Some("Server"), "Apache/2.4.49");
        let seen = want
            .observe(port)
            .await
            .unwrap_or_else(|| panic!("no answer"));
        assert!(want.confirms(&seen));
        let other = probe(ProbeKind::HttpHeader, Some("Server"), "Apache/2.4.50");
        assert!(!other.confirms(&seen));
    }

    #[test]
    fn the_shipped_index_is_wide_pinned_and_unambiguous() {
        let index = builtin();
        assert!(index.len() >= 25, "only {} entries", index.len());
        let mut seen = std::collections::BTreeSet::new();
        for e in &index {
            assert!(!e.cves.is_empty(), "{} has no CVE", e.image);
            for (_, image) in
                lab::validate_compose(&e.compose_or_image_yaml(), TargetOptions::default())
                    .unwrap_or_else(|err| panic!("{}: {err}", e.image))
                    .images()
            {
                assert!(image.contains("@sha256:"), "{image}");
            }
            let probe = e
                .probe
                .as_ref()
                .unwrap_or_else(|| panic!("{} has no probe", e.image));
            assert!(
                e.ports.contains(&probe.port),
                "{}: probe port not published",
                e.image
            );
            assert!(!probe.contains.is_empty());
            for c in &e.cves {
                assert!(
                    crate::knowledge::validate_cve_id(c).is_ok(),
                    "{c} is not a CVE id"
                );
                assert!(
                    seen.insert((c.clone(), e.image.clone())),
                    "duplicate {c} {}",
                    e.image
                );
            }
        }
        for category in [
            Category::Web,
            Category::Middleware,
            Category::Cms,
            Category::Database,
        ] {
            assert!(
                index.iter().filter(|e| e.category == category).count() >= 3,
                "too few {} entries",
                category.as_str()
            );
        }
    }
}
