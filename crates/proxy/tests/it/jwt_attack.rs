//! Forged JWT variants replayed against an app that trusts `alg: none` and signs with a weak
//! secret, and against an endpoint that ignores the token.

use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::AuditRequest;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &[u8] = b"s3cr3t";

fn hs256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = key.to_vec();
    k.resize(64, 0);
    let inner = Sha256::new()
        .chain_update(k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>())
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>())
        .chain_update(inner)
        .finalize()
        .to_vec()
}

fn sign(payload: &Value) -> String {
    let input = format!(
        "{}.{}",
        B64.encode(json!({"alg":"HS256","typ":"JWT"}).to_string()),
        B64.encode(payload.to_string())
    );
    let sig = B64.encode(hs256(SECRET, input.as_bytes()));
    format!("{input}.{sig}")
}

/// Naive verifier: trusts `alg: none`, otherwise checks HS256 with the weak secret.
fn verify(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    let header: Value = serde_json::from_slice(&B64.decode(h).ok()?).ok()?;
    let payload: Value = serde_json::from_slice(&B64.decode(p).ok()?).ok()?;
    if header["alg"] == "none" {
        return Some(payload);
    }
    if header["alg"] != "HS256" {
        return None;
    }
    (B64.decode(s).ok()? == hs256(SECRET, format!("{h}.{p}").as_bytes())).then_some(payload)
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let token = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .unwrap_or_default()
                        .to_string();
                    let (status, body) = match req.uri().path() {
                        "/me" => match verify(&token) {
                            Some(claims) => (
                                200,
                                format!(
                                    "{{\"user\":{},\"role\":{}}}",
                                    claims["sub"], claims["role"]
                                ),
                            ),
                            None => (401, "{\"error\":\"invalid token\"}".to_string()),
                        },
                        _ => (200, "{\"news\":[]}".to_string()),
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn forged_tokens_the_server_accepts_are_reported() -> TestResult {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let token = sign(&json!({"sub":"alice","role":"user"}));
    let forged = forge_jwt_variants(
        &token,
        &JwtForgeOptions {
            claim_overrides: [("role".to_string(), json!("admin"))].into_iter().collect(),
            callback_url: Some("https://keys.example/jwks".into()),
            ..JwtForgeOptions::default()
        },
    )?;
    let jwks: Value = serde_json::from_str(&forged.jwks_json)?;
    let mut fetched_keys = 0;
    for variant in &forged.variants {
        let header = variant.token.split('.').next().unwrap_or_default();
        let header = String::from_utf8(B64.decode(header)?)?;
        assert!(
            !header.contains("pnt") && !header.contains("penta"),
            "{header}"
        );
        let header: Value = serde_json::from_str(&header)?;
        if header.get("jku").or(header.get("x5u")).is_some() {
            assert_eq!(header["kid"], jwks["keys"][0]["kid"]);
            fetched_keys += 1;
        }
    }
    assert_eq!(fetched_keys, 2);
    let request = |path: &str| AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::from_iter([("Authorization".to_string(), format!("Bearer {token}"))]),
        body: String::new(),
    };

    let report = run_jwt_attack(
        &request("/me"),
        &token,
        &forged.variants,
        ctx,
        &AttackControl::default(),
    )
    .await;
    assert!(report.error.is_none(), "{:?}", report.error);
    assert!(!report.inconclusive);
    let mut accepted: Vec<&str> = report
        .results
        .iter()
        .filter(|r| r.accepted)
        .map(|r| r.id.as_str())
        .collect();
    accepted.sort_unstable();
    assert_eq!(accepted, ["alg-none-none", "weak-secret-resigned"]);
    assert_eq!(report.findings.len(), 2);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.finding_id.is_some() && f.cwe == "CWE-347")
    );

    let report = run_jwt_attack(
        &request("/news"),
        &token,
        &forged.variants,
        ctx,
        &AttackControl::default(),
    )
    .await;
    assert!(report.inconclusive);
    assert!(report.findings.is_empty());
    Ok(())
}
