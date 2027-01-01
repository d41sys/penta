//! Operator-defined active checks: insertion-point and request scope, the baseline guard, and the
//! test bench (which stores nothing).

use std::net::SocketAddr;

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditRequest, CheckId, run_active_audit, test_custom_check,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::templates::{parse_yaml_template, sample_active_template_yaml};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GIT_CONFIG: &str = "id: exposed-git-config\nname: Exposed .git/config\nseverity: high\ncondition: and\nactive:\n  scope: request\n  requests:\n    - path: /.git/config\nmatchers:\n  - type: status\n    status: [200]\n  - type: word\n    words: [\"[core]\"]\n";

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let query = req.uri().query().unwrap_or_default().to_string();
                    let name: String = url::form_urlencoded::parse(query.as_bytes())
                        .find(|(k, _)| k == "name")
                        .map(|(_, v)| v.replace('<', ""))
                        .unwrap_or_default();
                    let (status, body) = match req.uri().path() {
                        "/page" => (200, format!("<p>hi</p><!-- debug: {name} -->")),
                        "/.git/config" => {
                            (200, "[core]\n\trepositoryformatversion = 0\n".to_string())
                        }
                        p if p.starts_with("/backup/x") => (200, "dump".to_string()),
                        // Every page mentions [core], so the request check must not fire here.
                        "/docs" => (200, "<p>see the [core] section</p>".to_string()),
                        _ => (404, "not found".to_string()),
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

fn get(url: String) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

#[tokio::test]
async fn custom_active_checks_run_in_audits_and_on_the_test_bench() -> TestResult {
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
    let reflect = parse_yaml_template(sample_active_template_yaml())?;
    let git = parse_yaml_template(GIT_CONFIG)?;

    let bench = test_custom_check(
        &reflect,
        &get(format!("http://{addr}/page?name=ann&x=1")),
        &[],
        ctx,
        &AttackControl::default(),
    )
    .await;
    assert!(bench.error.is_none(), "{:?}", bench.error);
    let probed: Vec<(Option<&str>, bool)> = bench
        .steps
        .iter()
        .map(|s| (s.insertion_point.as_deref(), s.matched))
        .collect();
    assert_eq!(
        probed,
        [
            (Some("name"), true),
            (Some("x"), false),
            (Some("path[1]"), false)
        ]
    );
    assert_eq!(bench.issues.len(), 1);
    assert!(
        store.list_findings()?.is_empty(),
        "the test bench stores nothing"
    );

    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::Custom],
        test_headers: Vec::new(),
        custom_checks: vec![reflect, git],
        ..ActiveAuditConfig::default()
    };
    let report = run_active_audit(
        &[
            get(format!("http://{addr}/page?name=ann")),
            get(format!("http://{addr}/docs")),
        ],
        &cfg,
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    let mut found: Vec<(String, String, Option<&str>)> = report
        .issues
        .iter()
        .map(|i| {
            let path = url::Url::parse(&i.url).map_or_else(|_| String::new(), |u| u.path().into());
            (path, i.insertion_point.name.clone(), i.custom_id.as_deref())
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            (
                "/page".to_string(),
                "/.git/config".to_string(),
                Some("exposed-git-config")
            ),
            (
                "/page".to_string(),
                "name".to_string(),
                Some("reflected-debug-param")
            ),
        ],
        "/docs already matches [core] without probing, so the request check is skipped there"
    );
    let classes: Vec<String> = store
        .list_findings()?
        .into_iter()
        .map(|f| f.vuln_class)
        .collect();
    assert!(
        classes.contains(&"custom:exposed-git-config".to_string()),
        "{classes:?}"
    );
    Ok(())
}

/// The random value differs each time Penta starts: a finding named after it would come back as
/// a new one, without what the user decided about it.
#[tokio::test]
async fn a_finding_is_named_by_the_checks_path_not_by_its_random_value() -> TestResult {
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
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::Custom],
        test_headers: Vec::new(),
        custom_checks: vec![parse_yaml_template(
            "id: any-backup\nname: Any backup\nseverity: low\nactive:\n  scope: request\n  requests:\n    - path: /backup/{{random}}.bak\nmatchers:\n  - type: word\n    words: [\"dump\"]\n",
        )?],
        ..ActiveAuditConfig::default()
    };
    let requests = [get(format!("http://{addr}/docs"))];
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let [issue] = report.issues.as_slice() else {
        return Err(format!("{:?}", report.issues).into());
    };
    assert_eq!(issue.insertion_point.name, "/backup/{{random}}.bak");
    let sent = store.list_traffic(1)?;
    assert!(sent[0].path.starts_with("/backup/x"), "{}", sent[0].path);
    Ok(())
}

/// The request as it was says something beside a check of its own page, not of another one.
#[tokio::test]
async fn a_request_check_keeps_the_plain_request_only_for_the_same_page() -> TestResult {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let requests = [get(format!("http://{addr}/page"))];
    for (path, same_page) in [("'{{path}}?name=[core]'", true), ("/.git/config", false)] {
        let store = WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let check = format!(
            "id: core\nname: Core\nseverity: low\nactive:\n  scope: request\n  requests:\n    - path: {path}\nmatchers:\n  - type: word\n    words: [\"[core]\"]\n"
        );
        let cfg = ActiveAuditConfig {
            checks: vec![CheckId::Custom],
            test_headers: Vec::new(),
            custom_checks: vec![parse_yaml_template(&check)?],
            ..ActiveAuditConfig::default()
        };
        let report =
            run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
        let [issue] = report.issues.as_slice() else {
            return Err(format!("{path}: {:?}", report.issues).into());
        };
        let roles: Vec<&str> = issue.exchanges.iter().map(|one| one.role.label()).collect();
        assert_eq!(roles.contains(&"baseline"), same_page, "{path}: {roles:?}");
    }
    Ok(())
}
