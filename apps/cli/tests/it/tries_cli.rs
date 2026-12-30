//! `penta-cli tries`: the listing, what it leaves out and a person's word on a link.

use std::path::Path;

use domain::{
    Check, EndpointKey, NewTry, ParamRef, Role, RouteSource, Server, SourceKind, TryActor, Verdict,
    WorkspaceLayout, WorkspaceStore,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// What `penta-cli tries` prints for `workspace`, or why it failed.
fn tries(workspace: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = crate::cli()
        .arg("tries")
        .arg("--workspace")
        .arg(workspace)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned().into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

#[test]
fn a_link_is_rejected_and_confirmed_by_its_number() -> TestResult {
    let dir = tempfile::tempdir()?;
    let workspace = dir.path().join("workspace");
    let init = crate::cli().arg("init").arg(&workspace).output()?;
    assert!(init.status.success(), "{init:?}");
    let store = WorkspaceStore::open(&WorkspaceLayout::from_root(&workspace).db_file)?;
    let seen = EndpointKey::observed("GET", "https://a.test/users/alice").ok_or("url")?;
    let clean = NewTry {
        param: ParamRef::PathSegment(1),
        check: Some(Check {
            name: "sql_injection_error".into(),
            version: "1".into(),
        }),
        role: Role::Anonymous,
        actor: TryActor::Scanner,
        verdict: Verdict::NoIssue,
        supersedes: None,
        finding: None,
        run: "r".into(),
        at_ms: 1,
        exchanges: Vec::new(),
    };
    store.record_tries(&seen, None, &[clean])?;
    let route = EndpointKey::declared(
        "GET",
        Server::of("https://a.test"),
        "/users/{name}",
        RouteSource {
            kind: SourceKind::OpenApi,
            document: "d".into(),
        },
    );
    store.declare_routes(&[route])?;
    drop(store);

    let joined = "includes GET https://a.test/users/alice (link ";
    let listed = tries(&workspace, &[])?;
    let number = listed
        .split_once(joined)
        .and_then(|(_, rest)| rest.split_once(')'))
        .ok_or("no link listed")?
        .0
        .to_string();
    // SQL injection in a fixed word of the path found nothing: counted, not listed.
    assert!(!listed.contains("path segment 1 `users`"), "{listed}");
    assert!(listed.contains("1 rows of SQL injection"), "{listed}");
    assert!(tries(&workspace, &["--all"])?.contains("path segment 1 `users`"));

    assert!(!tries(&workspace, &["--reject", &number])?.contains(joined));
    assert!(tries(&workspace, &["--confirm", &number])?.contains(joined));
    assert!(tries(&workspace, &["--reject", "999"]).is_err());
    Ok(())
}
