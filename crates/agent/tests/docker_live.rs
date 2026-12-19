//! The lab and the fix check against a real Docker daemon. Each test is ignored by default
//! because it needs the daemon and the pinned base image (`docker pull` it first); run them with
//! `cargo test -p agent --test docker_live -- --ignored`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use agent::fixcheck::{BenignCheck, DockerHarness, FixCheckInput, FixStatus, verify_fix};
use agent::poc_intake::{PocOracle, PocSource, parse_poc};
use agent::repro::ReproEnv;
use agent::verifier::{Oracle, PocRequest};
use domain::WorkspaceStore;
use lab::{HttpReady, Readiness, TargetOptions, TargetSpec};
use plugins::DockerClient;

const BASE: &str = "alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e";

const SOCAT: &str =
    "alpine/socat@sha256:beb4a68d9e4fe6b0f21ea774a0fde6c31f580dde6368939ed70100c5385b015e";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("penta-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn docker(client: &DockerClient, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(&client.program)
        .args(args)
        .output();
    match out {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// A target stood up from compose is reachable on loopback through the gateway, has no way out
/// to the internet, comes back the same after a reset, and leaves nothing behind.
#[tokio::test]
#[ignore = "needs a Docker daemon and the pinned alpine and socat images"]
async fn a_compose_target_is_reachable_on_loopback_and_cannot_reach_out()
-> Result<(), Box<dyn std::error::Error>> {
    let client = DockerClient::prepare().await?;
    let dir = scratch("compose");
    let yaml = r#"services:
  web:
    image: BASE
    command:
      - sh
      - -c
      - |
        while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nlab-page\n' | nc -l -p 8080; done
    ports: ["8080"]
"#
    .replace("BASE", BASE);
    let ready = Readiness {
        ports: vec![8080],
        http: Some(HttpReady {
            port: 8080,
            path: "/".into(),
            status: Some(200),
            contains: Some("lab-page".into()),
        }),
        timeout_s: 60,
        interval_s: 1,
    };
    let target = lab::stand_up(
        &client,
        &TargetSpec::Compose { yaml },
        &ready,
        &dir,
        "live",
        TargetOptions::default(),
    )
    .await?;
    let result = async {
        assert_eq!(target.ports.len(), 1, "{:?}", target.ports);
        assert_eq!(target.ports[0].service, "web");
        assert!(target.urls[0].starts_with("http://127.0.0.1:"));
        let compose = target.compose_path.display().to_string();
        let exec = |cmd: &[&str]| {
            let mut a = vec![
                "compose",
                "-p",
                &target.project,
                "-f",
                &compose,
                "exec",
                "-T",
            ];
            a.extend_from_slice(cmd);
            docker(&client, &a)
        };
        // The service reaches its own page, and nothing outside.
        let (own, out) = exec(&["web", "wget", "-T", "3", "-qO-", "http://127.0.0.1:8080/"]);
        assert!(own && out.contains("lab-page"), "{out}");
        let (out_ok, out) = exec(&["web", "wget", "-T", "3", "-qO-", "http://1.1.1.1/"]);
        assert!(!out_ok, "the service reached the internet: {out}");
        let (name_ok, out) = exec(&["web", "wget", "-T", "3", "-qO-", "http://example.com/"]);
        assert!(!name_ok, "the service reached the internet: {out}");
        // A factory reset brings back the same images and a working page.
        let fresh = lab::reset(&client, &target).await?;
        assert_eq!(fresh.fingerprint.images, target.fingerprint.images);
        assert!(!fresh.ports.is_empty());
        let torn = lab::tear_down(&client, &fresh).await;
        torn.map_err(Into::into)
    }
    .await;
    let _ = lab::tear_down(&client, &target).await;
    let (_, left) = docker(
        &client,
        &[
            "ps",
            "-a",
            "--filter",
            &format!("label=com.docker.compose.project={}", target.project),
            "-q",
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
    result.map_err(|e: Box<dyn std::error::Error>| e)?;
    assert!(left.trim().is_empty(), "containers left behind: {left}");
    Ok(())
}

/// What the application does with one request; the patch changes the quote branch.
const HANDLER: &str = r#"#!/bin/sh
read line
while read h; do [ "$h" = "$(printf '\r')" ] && break; done
q=${line#GET }; q=${q%% *}
case "$q" in
  *%27*) body="SQL syntax error near quote" ;;
  *) body="results for $q" ;;
esac
printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
"#;

/// A patch is built into a real image, run in the lab, and judged: the PoC stops working on the
/// patched build, a normal request still does, and a factory reset does not bring the hole back.
#[tokio::test]
#[ignore = "needs a Docker daemon and the pinned alpine and socat images"]
async fn a_patch_is_built_run_and_verified_in_real_containers()
-> Result<(), Box<dyn std::error::Error>> {
    let client = DockerClient::prepare().await?;
    let dir = scratch("fix");
    let src = dir.join("src");
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("handler.sh"), HANDLER)?;
    std::fs::write(
        src.join("Dockerfile"),
        format!(
            "FROM {SOCAT}\nCOPY handler.sh /app/handler.sh\nRUN chmod +x /app/handler.sh\nENTRYPOINT [\"socat\", \"TCP-LISTEN:8080,fork,reuseaddr\", \"EXEC:/app/handler.sh\"]\n"
        ),
    )?;
    let patch = "diff --git a/handler.sh b/handler.sh\n--- a/handler.sh\n+++ b/handler.sh\n@@ -5,3 +5,3 @@\n case \"$q\" in\n-  *%27*) body=\"SQL syntax error near quote\" ;;\n+  *%27*) body=\"results for the quote\" ;;\n   *) body=\"results for $q\" ;;\n";
    let poc = parse_poc(
        &PocSource::Curl("curl 'http://orig.test/search?q=%27'".into()),
        Some(PocOracle::Http {
            oracle: Oracle::BodyRegex {
                pattern: "SQL syntax".into(),
            },
        }),
    )?;
    let benign = vec![BenignCheck {
        name: "search for phone".into(),
        request: PocRequest {
            method: "GET".into(),
            url: "http://orig.test/search?q=phone".into(),
            headers: BTreeMap::new(),
            body: None,
        },
        oracle: Oracle::BodyRegex {
            pattern: r"results for /search\?q=phone".into(),
        },
    }];
    let harness = DockerHarness {
        client: client.clone(),
        compose_yaml: "services:\n  app:\n    image: {{IMAGE}}\n    ports: [\"8080\"]\n".into(),
        image: "penta-live-fix".into(),
        dockerfile: "Dockerfile".into(),
        fetch_dependencies: false,
        readiness: Readiness {
            ports: vec![8080],
            http: Some(HttpReady {
                port: 8080,
                path: "/search?q=ping".into(),
                status: Some(200),
                contains: None,
            }),
            timeout_s: 60,
            interval_s: 1,
        },
        run_dir: dir.join("run"),
    };
    let store = WorkspaceStore::open_in_memory()?;
    let policy = policy::ScopePolicy::new(Vec::new(), Vec::new(), false);
    let work = dir.join("work");
    let env = ReproEnv {
        policy: &policy,
        store: &store,
        blobs: None,
        proxy_url: None,
        work_dir: &work,
        workspace_root: &dir,
        target_binary: None,
        affected: None,
        runs: 3,
    };
    let input = FixCheckInput {
        patch,
        source_dir: &src,
        poc: &poc,
        variants: &[],
        benign: &benign,
        finding_id: None,
        work_dir: &work.join("fix"),
    };
    let report = verify_fix(&env, &harness, &input).await;
    for tag in ["baseline", "patched"] {
        let _ = docker(&client, &["rmi", "-f", &format!("penta-live-fix:{tag}")]);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let report = report?;
    assert_eq!(report.status, FixStatus::Verified, "{report:?}");
    assert_eq!(report.level, Some(domain::PoeLevel::L4));
    Ok(())
}
