//! Acceptance for Crypto & Blue Ops, end to end on seeded data: a TLS assessment of local
//! servers (certificates generated here, nothing checked in), the inventory and CBOM built
//! from it and from seeded traffic, and a Sigma rule run over that traffic.

use std::sync::Arc;
use std::time::Duration;

use domain::{
    BlobStore, FindingRecord, HeaderList, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceStore,
};
use policy::{EgressPacer, NoiseProfile, PinnedResolver, ScopePolicy};
use proxy::{Probe, TlsAssessError, TlsAssessLimits, TlsAssessment, assess_tls_with};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use workflow::crypto_inventory::{AssetKind, AssetSource, build_cbom, collect, validate_cbom};
use workflow::traffic_detection::{Case, MAX_RULE_BYTES, RuleSet, run_sigma};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A self-signed certificate naming `names`, valid between the years given.
fn certificate(
    names: &[&str],
    years: (i32, i32),
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let mut params = CertificateParams::default();
    // A subject per server, to tell their components apart: the default one is the same for
    // every certificate, and which of two is listed first follows the servers' ports.
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, names.join(" "));
    params.distinguished_name = subject;
    params.subject_alt_names = names
        .iter()
        .map(|n| match n.parse::<std::net::IpAddr>() {
            Ok(ip) => Ok(SanType::IpAddress(ip)),
            Err(_) => n.to_string().try_into().map(SanType::DnsName),
        })
        .collect::<std::result::Result<_, _>>()?;
    params.not_before = rcgen::date_time_ymd(years.0, 1, 1);
    params.not_after = rcgen::date_time_ymd(years.1, 1, 1);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    ))
}

/// A TLS server on port 0 that answers every connection; returns its port.
async fn server(
    versions: &[&'static rustls::SupportedProtocolVersion],
    cert: (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
) -> Result<u16> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)?
    .with_no_client_auth()
    .with_single_cert(vec![cert.0], cert.1.into())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Ok(port)
}

fn limits() -> TlsAssessLimits {
    TlsAssessLimits {
        connect: Duration::from_secs(2),
        handshake: Duration::from_millis(500),
        total: Duration::from_secs(30),
    }
}

async fn assess(
    port: u16,
    scope: &ScopePolicy,
) -> std::result::Result<TlsAssessment, TlsAssessError> {
    let resolver = PinnedResolver::from_system()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let upstream = proxy::Upstream::direct();
    assess_tls_with(
        "127.0.0.1",
        port,
        scope,
        &upstream,
        &pacer,
        &resolver,
        limits(),
    )
    .await
}

fn accepted(a: &TlsAssessment, version: &str) -> bool {
    a.protocols
        .iter()
        .any(|p| p.version == version && p.outcome == Probe::Accepted)
}

fn jwt(header: &str) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.{}",
        b.encode(header),
        b.encode(r#"{"sub":"u1"}"#),
        b.encode("signature-bytes")
    )
}

fn exchange(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    path: &str,
    agent: &str,
    response: Option<(&str, &str)>,
) -> Result<i64> {
    let mut request_headers = HeaderList::new();
    request_headers.push("User-Agent", agent);
    request_headers.push(
        "Authorization",
        format!("Bearer {}", jwt(r#"{"alg":"none"}"#)),
    );
    let mut response_headers = HeaderList::new();
    let mut response_blob_hash = None;
    if let Some((cookie, body)) = response {
        response_headers.push("Set-Cookie", cookie);
        response_blob_hash = Some(blobs.put(body.as_bytes(), &domain::blobs::pin())?);
    }
    Ok(store.record_traffic(&TrafficRecord {
        method: "GET".to_string(),
        host: "shop.test:80".to_string(),
        path: path.to_string(),
        status_code: 200,
        request_headers_json: request_headers.to_json(),
        response_headers_json: response_headers.to_json(),
        response_blob_hash,
        scheme: TrafficScheme::Http,
        tool: TrafficTool::Proxy,
        ..TrafficRecord::default()
    })?)
}

const RULE: &str = "title: Scanner user agent on an admin path
id: 6e1f0b0e-8a3c-4d34-9a57-2f1d0c5b7a11
logsource:
  category: webserver
detection:
  admin_path:
    cs-uri-stem|startswith: /admin
  scanner:
    cs-user-agent|contains:
      - sqlmap
      - nikto
  condition: admin_path and scanner
level: high
";

#[tokio::test(flavor = "multi_thread")]
async fn tls_inventory_cbom_and_sigma_work_end_to_end_on_seeded_data() -> Result {
    let scope = ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true);

    // ---- TLS: a good server, an expired server for another name, a TLS 1.2-only server.
    let good = server(
        &[&rustls::version::TLS13, &rustls::version::TLS12],
        certificate(&["127.0.0.1"], (2020, 2999))?,
    )
    .await?;
    let a = assess(good, &scope).await?;
    assert_eq!(a.negotiated.version, "TLS 1.3");
    assert!(accepted(&a, "TLS 1.3") && accepted(&a, "TLS 1.2"));
    assert!(a.negotiated.suite.starts_with("TLS_"));
    assert_eq!(a.negotiated.alpn_selected.as_deref(), Some("h2"));
    let leaf = a.chain.first().ok_or("a certificate chain")?;
    assert_eq!(a.chain.len(), 1);
    assert_eq!(leaf.sans, ["127.0.0.1"]);
    assert_eq!(leaf.key_algorithm, "EC P-256");
    assert_eq!(a.name_matches, Some(true));
    assert!(!a.trust.trusted, "a self-signed certificate is not trusted");
    assert_eq!(a.grade.letter, "T");

    let expired = server(
        &[&rustls::version::TLS12],
        certificate(&["other.example"], (2020, 2021))?,
    )
    .await?;
    let b = assess(expired, &scope).await?;
    assert_eq!(b.negotiated.version, "TLS 1.2");
    assert!(!accepted(&b, "TLS 1.3"));
    assert_eq!(b.name_matches, Some(false));
    let ids: Vec<&str> = b.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"tls-cert-expired") && ids.contains(&"tls-name-mismatch"),
        "{ids:?}"
    );
    assert_eq!(b.grade.letter, "M");
    assert!(b.not_tested.iter().any(|n| n.what.contains("TLS 1.0")));

    // ---- Out of scope: refused before anything connects.
    let other = ScopePolicy::new(vec!["example.org".to_string()], Vec::new(), true);
    assert!(matches!(
        assess(good, &other).await,
        Err(TlsAssessError::PolicyDenied { .. })
    ));

    // ---- Hostile servers end in time.
    let stall = TcpListener::bind("127.0.0.1:0").await?;
    let stall_port = stall.local_addr()?.port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = stall.accept().await {
            held.push(tcp);
        }
    });
    let started = std::time::Instant::now();
    assert!(matches!(
        assess(stall_port, &scope).await,
        Err(TlsAssessError::NoHandshake { .. })
    ));
    assert!(started.elapsed() < Duration::from_secs(5));

    // ---- Seeded traffic.
    let store = WorkspaceStore::open_in_memory()?;
    let dir = std::env::temp_dir().join(format!(
        "penta-blue-ops-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let blobs = BlobStore::open(&dir)?;
    let hit = exchange(
        &store,
        &blobs,
        "/admin/users?x=1",
        "sqlmap/1.7.2",
        Some((
            "sid=abc; Path=/; HttpOnly",
            &format!(r#"{{"token":"{}"}}"#, jwt(r#"{"alg":"HS256"}"#)),
        )),
    )?;
    let look_alike_agent = exchange(&store, &blobs, "/admin/users", "Mozilla/5.0", None)?;
    let look_alike_path = exchange(&store, &blobs, "/static/app.js", "sqlmap/1.7.2", None)?;
    store.upsert_finding(
        &FindingRecord {
            id: "F-MD5".to_string(),
            title: "Passwords hashed with MD5".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-328".to_string(),
            status: "open".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: "digest = md5(password)".to_string(),
            poc_script: None,
            created_at_ms: 0,
        },
        domain::VerdictSource::Scan,
    )?;

    // ---- Sigma: the rule matches the exchange it describes and neither look-alike.
    let cases = vec![
        Case {
            rule: "Scanner user agent on an admin path".to_string(),
            label: "the hit".to_string(),
            expect_match: true,
            exchange: Some(hit),
            event: None,
        },
        Case {
            rule: "Scanner user agent on an admin path".to_string(),
            label: "a browser on /admin".to_string(),
            expect_match: false,
            exchange: Some(look_alike_agent),
            event: None,
        },
        Case {
            rule: "Scanner user agent on an admin path".to_string(),
            label: "the scanner elsewhere".to_string(),
            expect_match: false,
            exchange: None,
            event: Some(r#"{"cs-uri-stem":"/static/app.js","cs-user-agent":"sqlmap"}"#.to_string()),
        },
    ];
    let run = run_sigma(&store, &blobs, RULE, &cases, 1_000, Duration::from_secs(10))?;
    assert_eq!(run.scanned, 3);
    assert_eq!(run.matches.len(), 1);
    assert_eq!(run.matches[0].traffic_id, hit);
    assert_ne!(run.matches[0].traffic_id, look_alike_agent);
    assert_ne!(run.matches[0].traffic_id, look_alike_path);
    assert_eq!(run.matches[0].path, "/admin/users?x=1");
    let outcomes: Vec<_> = run
        .cases
        .iter()
        .map(|(c, o)| (c.expect_match, o.clone()))
        .collect();
    assert_eq!(
        outcomes,
        [(true, Ok(true)), (false, Ok(false)), (false, Ok(false))],
        "every case passes: matched equals expected"
    );

    // ---- Hostile rule files are bounded.
    assert!(
        run_sigma(
            &store,
            &blobs,
            &"a: b\n".repeat(MAX_RULE_BYTES),
            &[],
            10,
            Duration::from_secs(1)
        )
        .is_err()
    );
    let bomb = run_sigma(
        &store,
        &blobs,
        "a: &a [x,x]\nb: [*a,*a]\n",
        &[],
        10,
        Duration::from_secs(1),
    )?;
    assert!(bomb.rules.is_empty() && !bomb.errors.is_empty());
    assert_eq!(
        RuleSet::load("title: x\0")
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("rule text is not text: it holds a NUL byte")
    );

    // ---- Inventory from TLS, traffic and code review, then the CBOM.
    let tls = [a.clone(), b.clone()];
    let inv = collect(&store, &blobs, &tls, 1_000, 1_000)?;
    assert_eq!(inv.exchanges, 3);
    let find = |kind: AssetKind, name: &str| {
        inv.rows
            .iter()
            .find(|(r, _)| r.kind == kind && r.name == name)
    };
    assert!(find(AssetKind::Protocol, "TLS 1.3").is_some());
    assert!(find(AssetKind::Protocol, "TLS 1.2").is_some());
    assert!(find(AssetKind::Certificate, &leaf.subject).is_some());
    let none = find(AssetKind::Algorithm, "none").ok_or("the alg none JWT")?;
    assert!(none.0.weak.is_some());
    assert!(
        matches!(none.0.source, AssetSource::Traffic { traffic_id, .. } if traffic_id == hit || traffic_id == look_alike_agent || traffic_id == look_alike_path)
    );
    assert!(find(AssetKind::Algorithm, "HS256").is_some_and(|(r, _)| r.weak.is_none()));
    let cookie = find(AssetKind::Cookie, "sid").ok_or("the sid cookie")?;
    assert_eq!(cookie.0.weak.as_deref(), Some("no Secure flag"));
    let md5 = find(AssetKind::Algorithm, "MD5").ok_or("the MD5 from the code finding")?;
    assert!(matches!(md5.0.source, AssetSource::Code { .. }) && md5.0.weak.is_some());

    let assets: Vec<_> = inv.rows.iter().map(|r| r.0.clone()).collect();
    let cbom: Value = build_cbom(&assets, 1_717_156_800);
    validate_cbom(&cbom).map_err(|e| e.join("; "))?;
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert_eq!(cbom["metadata"]["timestamp"], "2024-05-31T12:00:00Z");
    let components = cbom["components"].as_array().ok_or("components")?;
    assert!(
        components
            .iter()
            .all(|c| c["type"] == "cryptographic-asset")
    );
    let of_type = |t: &str| {
        components
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == t)
            .count()
    };
    assert!(of_type("algorithm") >= 4 && of_type("protocol") == 2 && of_type("certificate") >= 2);
    let tls13 = components
        .iter()
        .find(|c| c["name"] == "TLS 1.3")
        .ok_or("the TLS 1.3 component")?;
    let props = &tls13["cryptoProperties"]["protocolProperties"];
    assert_eq!(props["type"], "tls");
    assert_eq!(props["version"], "1.3");
    assert!(props["cipherSuites"].as_array().is_some_and(|s| {
        s.iter().any(|s| {
            s["name"] == "TLS_AES_256_GCM_SHA384"
                && s["identifiers"] == serde_json::json!(["0x13", "0x02"])
        })
    }));
    let cert = components
        .iter()
        .find(|c| {
            c["cryptoProperties"]["assetType"] == "certificate"
                && c["name"] == leaf.subject.as_str()
        })
        .ok_or("the leaf certificate component")?;
    let cp = &cert["cryptoProperties"]["certificateProperties"];
    assert_eq!(cp["certificateFormat"], "X.509");
    assert!(
        cp["notValidAfter"]
            .as_str()
            .is_some_and(|d| d.starts_with("2999-"))
    );
    assert!(
        cp["signatureAlgorithmRef"]
            .as_str()
            .is_some_and(|r| r.starts_with("crypto/algorithm/"))
    );
    assert!(
        !components.iter().any(|c| c["name"] == "sid"),
        "cookies are not cryptographic assets"
    );

    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}
