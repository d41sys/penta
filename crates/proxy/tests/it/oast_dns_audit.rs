//! Out-of-band audit probes through the DNS callback catcher: an app that resolves a URL it is
//! given (blind SSRF) and one that runs `nslookup` on input (blind command injection).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use domain::{EventBus, HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::oast_dns::start_dns_catcher;
use tokio::net::{TcpListener, UdpSocket};

type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(crate) const ZONE: &str = "oast.test";

/// Send one A query for `name` to the catcher, as a resolver would.
pub(crate) async fn lookup(dns: SocketAddr, name: &str) {
    let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(u8::try_from(label.len()).unwrap_or(0));
        msg.extend_from_slice(label.as_bytes());
    }
    msg.extend_from_slice(&[0, 0, 1, 0, 1]);
    if let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await {
        let _ = sock.send_to(&msg, dns).await;
        let mut buf = [0_u8; 512];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), sock.recv(&mut buf)).await;
    }
}

fn param(query: &str, key: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

async fn start_app(dns: SocketAddr) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let query = req.uri().query().unwrap_or_default().to_string();
                    match req.uri().path() {
                        // Fetches the URL it is given (the response is not shown).
                        "/fetch" | "/fetch/again" => {
                            if let Some(host) = url::Url::parse(&param(&query, "url"))
                                .ok()
                                .and_then(|u| u.host_str().map(str::to_string))
                                .filter(|h| h.ends_with(ZONE))
                            {
                                lookup(dns, &host).await;
                            }
                        }
                        // Pipes input into a shell that runs `nslookup`.
                        "/ping" => {
                            let input = param(&query, "host");
                            if let Some(name) = input
                                .split("nslookup ")
                                .nth(1)
                                .and_then(|rest| rest.split(['|', ')', '&']).next())
                            {
                                lookup(dns, name.trim()).await;
                            }
                        }
                        _ => {}
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("ok"))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

fn get(url: String) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

#[tokio::test]
async fn dns_lookups_confirm_blind_ssrf_and_command_injection() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let dns = start_dns_catcher(
        "127.0.0.1:0",
        false,
        ZONE,
        std::net::Ipv4Addr::LOCALHOST,
        store.clone(),
        EventBus::new(),
    )
    .await?;
    let addr = start_app(dns.listen_addr).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = Arc::new(EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    }));
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::OutOfBand],
        test_headers: Vec::new(),
        oast_dns_zone: Some(ZONE.into()),
        ..ActiveAuditConfig::default()
    };
    let requests = [
        get(format!(
            "http://{addr}/fetch?url=https%3A%2F%2Fexample.com%2F"
        )),
        // The same input with the same value on another endpoint is its own issue.
        get(format!(
            "http://{addr}/fetch/again?url=https%3A%2F%2Fexample.com%2F"
        )),
        get(format!("http://{addr}/ping?host=example.com")),
        get(format!("http://{addr}/safe?name=ann")),
    ];
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;

    let mut found: Vec<(String, &str, CheckId)> = report
        .issues
        .iter()
        .map(|i| {
            let path = url::Url::parse(&i.url).map_or_else(|_| String::new(), |u| u.path().into());
            (path, i.insertion_point.name.as_str(), i.check)
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        found,
        [
            ("/fetch".to_string(), "url", CheckId::OutOfBand),
            ("/fetch/again".to_string(), "url", CheckId::OutOfBand),
            ("/ping".to_string(), "host", CheckId::CommandInjection),
        ]
    );
    assert!(report.issues.iter().all(|i| i.detail.contains("looked up")));
    Ok(())
}
