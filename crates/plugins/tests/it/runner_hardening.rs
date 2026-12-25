use std::collections::BTreeMap;
use std::path::Path;

use plugins::{
    CustomToolTemplate, EphemeralPluginDir, PluginManifest, RunnerError, build_remote_ssh_argv,
    build_tier2_run_argv, container_name_for, dry_run_custom_tool, render_and_gate_action_args,
    run_tier0_http_probe,
};
use policy::ScopePolicy;
use proxy::Upstream;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const VALID_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn tier2_manifest(image: &str, network: &str) -> Result<PluginManifest, serde_yaml_ng::Error> {
    let yaml = format!(
        r#"
apiVersion: penta/v1
id: sample-container
name: Sample Container
version: 1.0.0
summary: Tier 2 test manifest
license: Apache-2.0
risk: active
runtime:
  tier: 2
  network: {network}
  filesystem: workspace_ro
  container:
    image: "{image}"
    entrypoint: ["tool"]
actions: []
guide: GUIDE.md
"#
    );
    serde_yaml_ng::from_str(&yaml)
}

fn tier1_manifest(
    id: &str,
    manifest_risk: &str,
    action_risk: &str,
    args_template: &[&str],
    param_names: &[&str],
) -> Result<PluginManifest, serde_yaml_ng::Error> {
    let args_yaml: Vec<String> = args_template
        .iter()
        .map(|a| format!("      - \"{}\"", a.replace('"', "\\\"")))
        .collect();
    let params_yaml: Vec<String> = param_names
        .iter()
        .map(|p| {
            format!(
                "      {p}:\n        type: string\n        required: true\n        scope_checked: false"
            )
        })
        .collect();
    let yaml = format!(
        r#"
apiVersion: penta/v1
id: {id}
name: Sample Tool
version: 1.0.0
summary: Tier 1 test manifest
license: Apache-2.0
risk: {manifest_risk}
runtime:
  tier: 1
  binary:
    entrypoint: {id}
actions:
  - name: run
    description: Run tool
    risk: {action_risk}
    args_template:
{args}
    params:
{params}
guide: GUIDE.md
"#,
        args = args_yaml.join("\n"),
        params = params_yaml.join("\n"),
    );
    serde_yaml_ng::from_str(&yaml)
}

#[test]
fn ssh_argv_hardens_flags_inserts_separator_and_blocks_option_injection()
-> Result<(), Box<dyn std::error::Error>> {
    let argv = build_remote_ssh_argv("analyst@192.168.56.10", "httpx -silent -u http://127.0.0.1")?;

    let joined = argv.join(" ");
    assert!(joined.contains("-o BatchMode=yes"));
    assert!(joined.contains("-o StrictHostKeyChecking=yes"));
    assert!(!joined.contains("accept-new"));
    assert!(joined.contains("-o ClearAllForwardings=yes"));
    assert!(joined.contains("-o ForwardAgent=no"));
    assert!(joined.contains("-o ForwardX11=no"));
    assert!(joined.contains("-o PermitLocalCommand=no"));
    assert!(joined.contains("-o RequestTTY=no"));
    assert!(joined.contains("-o ConnectTimeout=10"));

    let sep_idx = argv
        .iter()
        .position(|a| a == "--")
        .ok_or("missing -- option terminator before remote_host")?;
    assert_eq!(
        argv.get(sep_idx + 1).map(String::as_str),
        Some("analyst@192.168.56.10")
    );
    assert_eq!(
        argv.get(sep_idx + 2).map(String::as_str),
        Some("httpx -silent -u http://127.0.0.1")
    );
    assert_eq!(argv.len(), sep_idx + 3);

    // Valid IPv6 forms
    assert!(build_remote_ssh_argv("::1", "id").is_ok());
    assert!(build_remote_ssh_argv("[::1]", "id").is_ok());
    assert!(build_remote_ssh_argv("lab@[::1]", "id").is_ok());

    // Host injection & malformed inputs must fail closed
    for bad_host in [
        "",
        "   ",
        "-oProxyCommand=id",
        "-F/tmp/evil.conf",
        "-Jjump",
        "user@-evil.local",
        "-user@lab.local",
        "lab.local -oProxyCommand=id",
        "lab.local;id",
        "lab.local$(id)",
        "lab.local\nid",
        "lab.local\r\n",
        "lab.local\0",
        "ssh://user@lab.local",
        "a@b@c.local",
        "@lab.local",
        "user@",
    ] {
        assert!(
            build_remote_ssh_argv(bad_host, "echo ok").is_err(),
            "expected error for malicious remote_host `{bad_host:?}`"
        );
    }

    // Command validation
    for bad_cmd in ["", "   ", "echo ok\nid", "echo ok\r\nid", "echo\0ok"] {
        assert!(
            build_remote_ssh_argv("lab.local", bad_cmd).is_err(),
            "expected error for malicious remote_cmd `{bad_cmd:?}`"
        );
    }
    Ok(())
}

#[test]
fn tier2_container_enforces_oci_grammar_mount_safety_network_policy_and_hardening_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let valid_image = format!("ghcr.io/penta-plugins/sqlmap@sha256:{VALID_DIGEST}");
    let ws = EphemeralPluginDir::create(&std::env::temp_dir(), "tier2-ws")?;

    // 1. A proxy_required run gets the full CIS hardening flags and no network at all: the
    //    host-loopback proxy cannot be reached from a container.
    let manifest_proxy = tier2_manifest(&valid_image, "proxy_required")?;
    let name = container_name_for("sample-container", "run-1");
    let argv = build_tier2_run_argv(
        &manifest_proxy,
        &["--version".to_string()],
        ws.path(),
        ws.path(),
        &name,
    )?;
    assert!(argv.contains(&"--rm".to_string()));
    assert!(argv.contains(&"--read-only".to_string()));
    assert!(argv.contains(&"--cap-drop=ALL".to_string()));
    assert!(
        argv.iter()
            .any(|a| a.starts_with("--security-opt=no-new-privileges"))
    );
    assert!(argv.contains(&"--pids-limit=256".to_string()));
    assert!(argv.contains(&"--ipc=none".to_string()));
    assert!(
        argv.windows(2)
            .any(|w| w[0] == "--tmpfs" && w[1] == "/tmp:rw,noexec,nosuid,nodev,size=64m")
    );
    assert!(argv.contains(&"--network=none".to_string()));
    assert!(!argv.iter().any(|a| a.contains("PROXY")));
    assert!(argv.windows(2).any(|w| w[0] == "--name" && w[1] == name));

    // 2. network: none emits --network=none.
    let manifest_none = tier2_manifest(&valid_image, "none")?;
    let argv_none = build_tier2_run_argv(
        &manifest_none,
        &["--version".to_string()],
        ws.path(),
        ws.path(),
        &name,
    )?;
    assert!(argv_none.contains(&"--network=none".to_string()));
    assert!(!argv_none.iter().any(|a| a.contains("PROXY")));

    // 3. A run folder outside the workspace is refused.
    let outside = EphemeralPluginDir::create(&std::env::temp_dir(), "runner-outside")?;
    assert!(build_tier2_run_argv(&manifest_none, &[], ws.path(), outside.path(), &name).is_err());

    // 4. Unknown network policy fails closed
    let manifest_host = tier2_manifest(&valid_image, "host")?;
    assert!(matches!(
        build_tier2_run_argv(&manifest_host, &[], ws.path(), ws.path(), &name),
        Err(RunnerError::PolicyDenied(_))
    ));

    // 5. OCI digest & flag smuggling blocked
    for bad_image in [
        "",
        "--privileged@sha256:bad",
        &format!("--privileged@sha256:{VALID_DIGEST}"),
        "ghcr.io/penta-plugins/sqlmap:latest",
        "ghcr.io/penta-plugins/sqlmap@sha256:1234",
        "ghcr.io/penta-plugins/sqlmap@sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &format!("ghcr.io/penta-plugins/sqlmap @sha256:{VALID_DIGEST}"),
        &format!("ghcr.io/penta-plugins/sqlmap@sha256:{VALID_DIGEST}\n"),
        &format!("ghcr.io/../etc/passwd@sha256:{VALID_DIGEST}"),
        &format!("@sha256:{VALID_DIGEST}"),
    ] {
        let m = tier2_manifest(bad_image, "none")?;
        assert!(
            build_tier2_run_argv(&m, &[], ws.path(), ws.path(), &name).is_err(),
            "expected rejection for OCI image `{bad_image:?}`"
        );
    }

    // 6. Workspace mount injection & unresolvable traversal blocked
    for bad_ws in [
        "/tmp/ws:/workspace:rw",
        "/tmp/ws,readonly=false",
        "/tmp/ws\n-v /:/host",
        "/tmp/ws\r",
        "/tmp/ws\0",
        "/nonexistent-penta-root-dir/../../etc",
    ] {
        assert!(
            build_tier2_run_argv(
                &manifest_none,
                &[],
                Path::new(bad_ws),
                Path::new(bad_ws),
                &name
            )
            .is_err(),
            "expected rejection for workspace path `{bad_ws:?}`"
        );
    }

    // 7. Existing workspace path with `..` is canonicalized cleanly (no `..` left in `-v`)
    if let Some(leaf_name) = ws.path().file_name() {
        let with_dotdot = ws.path().join("..").join(leaf_name);
        let argv_canon =
            build_tier2_run_argv(&manifest_none, &[], &with_dotdot, &with_dotdot, &name)?;
        let mount_arg = argv_canon
            .windows(2)
            .find(|w| w[0] == "-v" && w[1].ends_with(":/workspace:ro"))
            .map(|w| &w[1])
            .ok_or("missing workspace mount")?;
        assert!(
            !mount_arg.contains(".."),
            "canonicalized mount path must not retain '..': {mount_arg}"
        );
        assert!(mount_arg.ends_with(":/workspace:ro"));
    }
    Ok(())
}

fn container_manifest(container_extra: &str) -> Result<PluginManifest, serde_yaml_ng::Error> {
    serde_yaml_ng::from_str(&format!(
        r#"
apiVersion: penta/v1
id: sample-container
name: Sample Container
version: 1.0.0
summary: Tier 2 test manifest
license: Apache-2.0
risk: active
runtime:
  tier: 2
  network: none
  filesystem: workspace_ro
  container:
    image: "docker.io/library/tool@sha256:{VALID_DIGEST}"
{container_extra}
actions: []
guide: GUIDE.md
"#
    ))
}

#[test]
fn tier2_container_runs_the_manifest_entrypoint_user_and_workdir_before_the_image()
-> Result<(), Box<dyn std::error::Error>> {
    let run = |extra: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let ws = EphemeralPluginDir::create(&std::env::temp_dir(), "tier2-entry")?;
        let manifest = container_manifest(extra)?;
        Ok(build_tier2_run_argv(
            &manifest,
            &["--flag".to_string(), "value".to_string()],
            ws.path(),
            ws.path(),
            &container_name_for("sample-container", "entry"),
        )?)
    };
    let image = format!("docker.io/library/tool@sha256:{VALID_DIGEST}");

    let argv =
        run("    entrypoint: [\"tool\", \"--fixed\"]\n    user: \"994:994\"\n    workdir: /tmp")?;
    let at = |flag: &str| argv.iter().position(|a| a == flag);
    let image_at = argv
        .iter()
        .position(|a| *a == image)
        .ok_or("the image is in the argv")?;
    let value = |flag: &str| -> Result<&String, String> {
        let i = at(flag).ok_or_else(|| format!("{flag} is in the argv"))?;
        Ok(&argv[i + 1])
    };
    assert_eq!(value("--entrypoint")?, "tool");
    assert_eq!(value("--user")?, "994:994");
    assert_eq!(value("--workdir")?, "/tmp");
    assert!(at("--entrypoint") < Some(image_at) && at("--user") < Some(image_at));
    // The rest of the entrypoint, then the action's arguments, follow the image.
    assert_eq!(argv[image_at + 1..], ["--fixed", "--flag", "value"]);

    // No entrypoint: the image's own runs, and gets the arguments directly.
    let bare = run("")?;
    assert!(
        !bare
            .iter()
            .any(|a| a == "--entrypoint" || a == "--user" || a == "--workdir")
    );
    let image_at = bare
        .iter()
        .position(|a| *a == image)
        .ok_or("the image is in the argv")?;
    assert_eq!(bare[image_at + 1..], ["--flag", "value"]);
    Ok(())
}

#[test]
fn tier2_container_rejects_empty_and_control_character_entrypoint_tokens()
-> Result<(), Box<dyn std::error::Error>> {
    for extra in [
        "    entrypoint: [\"\"]",
        "    entrypoint: [\"tool\", \"\"]",
        "    entrypoint: [\"to\\0ol\"]",
        "    entrypoint: [\"tool\", \"a\\nb\"]",
        "    entrypoint: [\"/opt/../bin/tool\"]",
    ] {
        let manifest = container_manifest(extra)?;
        assert!(manifest.validate().is_err(), "accepted: {extra}");
    }
    Ok(())
}

#[test]
fn tier2_container_rejects_a_non_numeric_user_and_a_relative_or_escaping_workdir()
-> Result<(), Box<dyn std::error::Error>> {
    for extra in [
        "    user: root",
        "    user: \"994:abc\"",
        "    workdir: tmp",
        "    workdir: /tmp/../etc",
        "    workdir: \"/tmp; id\"",
    ] {
        let manifest = container_manifest(extra)?;
        assert!(manifest.validate().is_err(), "accepted: {extra}");
    }
    assert!(
        container_manifest("    user: \"0\"\n    workdir: /tmp")?
            .validate()
            .is_ok()
    );
    Ok(())
}

#[test]
fn ephemeral_plugin_dir_blocks_traversal_avoids_collisions_and_uses_0700()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir();

    for bad_id in [
        "",
        ".",
        "..",
        "../escape",
        "foo/bar",
        "foo\\bar",
        ".hidden",
        "a..b",
        "bad id",
        "bad\0id",
    ] {
        assert!(
            EphemeralPluginDir::create(&base, bad_id).is_err(),
            "expected InvalidInput for plugin_id `{bad_id:?}`"
        );
    }

    let d1 = EphemeralPluginDir::create(&base, "httpx_v1.0-rc1")?;
    let d2 = EphemeralPluginDir::create(&base, "httpx_v1.0-rc1")?;
    assert_ne!(d1.path(), d2.path());
    assert!(d1.path().is_dir());
    assert!(d2.path().is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d1.path())?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "ephemeral dir must be created with mode 0700");
    }

    let p1 = d1.path().to_path_buf();
    drop(d1);
    assert!(!p1.exists());
    Ok(())
}

#[tokio::test]
async fn tier0_http_probe_pins_dns_blocks_ssrf_and_caps_response_body()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. SSRF: loopback blocked when allow_loopback_lab=false even if 127.0.0.1 is in allow_hosts
    let no_lab_policy = ScopePolicy::new(
        vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()],
        vec![],
        false,
    );
    assert!(matches!(
        run_tier0_http_probe(
            &no_lab_policy,
            &Upstream::direct(),
            "http://127.0.0.1:1/",
            None
        )
        .await,
        Err(RunnerError::PolicyDenied(_))
    ));
    assert!(matches!(
        run_tier0_http_probe(
            &no_lab_policy,
            &Upstream::direct(),
            "http://169.254.169.254/latest/meta-data/",
            None
        )
        .await,
        Err(RunnerError::PolicyDenied(_))
    ));

    // 2. Proxy URL validation blocks disallowed schemes and CRLF
    let lab_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    assert!(
        run_tier0_http_probe(
            &lab_policy,
            &Upstream::direct(),
            "http://127.0.0.1:1/",
            Some("gopher://127.0.0.1:8080")
        )
        .await
        .is_err()
    );
    assert!(
        run_tier0_http_probe(
            &lab_policy,
            &Upstream::direct(),
            "http://127.0.0.1:1/",
            Some("http://127.0.0.1:8080\r\nX-Inject: 1")
        )
        .await
        .is_err()
    );

    // 3. Local HTTP server verifying no-redirect + 256 KiB streaming body cap
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redirect ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let prefix = "<html><head><title>Capped Title</title></head><body>";
                    let pad = "A".repeat(300 * 1024);
                    let tail = "graphql eyJ_past_cap</body></html>";
                    let total_len = prefix.len() + pad.len() + tail.len();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nServer: PentaTest\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                    let _ = sock.write_all(prefix.as_bytes()).await;
                    let _ = sock.write_all(pad.as_bytes()).await;
                    let _ = sock.write_all(tail.as_bytes()).await;
                }
            }
        }
    });

    let redir = run_tier0_http_probe(
        &lab_policy,
        &Upstream::direct(),
        &format!("http://{addr}/redirect"),
        None,
    )
    .await?;
    assert_eq!(redir.status_code, 302);

    let big = run_tier0_http_probe(
        &lab_policy,
        &Upstream::direct(),
        &format!("http://{addr}/large"),
        None,
    )
    .await?;
    assert_eq!(big.status_code, 200);
    assert_eq!(big.title.as_deref(), Some("Capped Title"));
    assert!(
        !big.detected_tech.contains(&"graphql".to_string()),
        "body bytes past 256 KiB cap must not be read"
    );
    assert!(
        !big.detected_tech.contains(&"jwt".to_string()),
        "body bytes past 256 KiB cap must not be read"
    );
    Ok(())
}

#[test]
fn render_and_gate_action_args_enforces_shell_approval_and_single_pass_templates()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    // 1. Passive manifest whose rendered shell command requires approval must fail closed when !approved
    let nmap_passive = tier1_manifest("nmap", "passive", "passive", &["{{target}}"], &["target"])?;
    let mut params = BTreeMap::new();
    params.insert("target".to_string(), "127.0.0.1".to_string());
    assert!(matches!(
        render_and_gate_action_args(&nmap_passive, "run", &params, &policy, false),
        Err(RunnerError::ApprovalRequired(_))
    ));
    assert!(render_and_gate_action_args(&nmap_passive, "run", &params, &policy, true).is_ok());

    // 2. Single-pass template expansion blocks second-order substitution (a = "{{b}}")
    let two_arg = tier1_manifest(
        "sample-tool",
        "passive",
        "passive",
        &["{{a}}", "{{b}}"],
        &["a", "b"],
    )?;
    let mut second_order = BTreeMap::new();
    second_order.insert("a".to_string(), "{{b}}".to_string());
    second_order.insert("b".to_string(), "SECRET_TOKEN".to_string());
    let rendered = render_and_gate_action_args(&two_arg, "run", &second_order, &policy, false)?;
    assert_eq!(
        rendered,
        vec!["{{b}}".to_string(), "SECRET_TOKEN".to_string()]
    );

    // 3. Unresolved placeholder rejected
    let missing_tpl = tier1_manifest(
        "sample-tool",
        "passive",
        "passive",
        &["{{a}}", "{{missing}}"],
        &["a"],
    )?;
    let mut p_one = BTreeMap::new();
    p_one.insert("a".to_string(), "ok".to_string());
    assert!(render_and_gate_action_args(&missing_tpl, "run", &p_one, &policy, false).is_err());

    // 4. Control bytes (\0, \r, \n) rejected
    let one_arg = tier1_manifest("sample-tool", "passive", "passive", &["{{a}}"], &["a"])?;
    for bad_val in ["ok\nid", "ok\r\nid", "ok\0id"] {
        let mut p = BTreeMap::new();
        p.insert("a".to_string(), bad_val.to_string());
        assert!(
            render_and_gate_action_args(&one_arg, "run", &p, &policy, false).is_err(),
            "expected control byte rejection for `{bad_val:?}`"
        );
    }
    Ok(())
}

#[test]
fn custom_tool_rejects_unknown_kind_bad_methods_userinfo_injection_and_second_order_templates() {
    let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);

    // 1. Unknown kind must fail closed (never fall through to http)
    let valid_http = CustomToolTemplate {
        method: "GET".to_string(),
        target: "http://127.0.0.1:3000/api/health".to_string(),
        body: String::new(),
    };
    for bad_kind in ["", "ssh", "tcp", "exec", "http2"] {
        let res = dry_run_custom_tool(bad_kind, &valid_http, &BTreeMap::new(), &scope);
        assert_eq!(
            res.policy_decision, "deny",
            "unknown kind `{bad_kind}` must be denied"
        );
    }

    // 2. Invalid HTTP method tokens (RFC 9110 tchar, non-empty, no CRLF/spaces)
    for bad_method in [
        "",
        "   ",
        "GET\r\nX-Injected: 1",
        "GET / HTTP/1.1",
        "GET;POST",
        "GET\0",
        "GET ",
    ] {
        let tpl = CustomToolTemplate {
            method: bad_method.to_string(),
            target: "http://127.0.0.1:3000/api/health".to_string(),
            body: String::new(),
        };
        let res = dry_run_custom_tool("http", &tpl, &BTreeMap::new(), &scope);
        assert_eq!(
            res.policy_decision, "deny",
            "invalid HTTP method `{bad_method:?}` must be denied"
        );
    }

    // 3. Single-pass template expansion blocks second-order substitution
    let mut params = BTreeMap::new();
    params.insert("a".to_string(), json!("{{b}}"));
    params.insert("b".to_string(), json!("SECRET_VALUE"));
    let second_order_tpl = CustomToolTemplate {
        method: "GET".to_string(),
        target: "http://127.0.0.1:3000/api/{{a}}".to_string(),
        body: "{\"v\":\"{{a}}\"}".to_string(),
    };
    let res = dry_run_custom_tool("http", &second_order_tpl, &params, &scope);
    assert_eq!(res.policy_decision, "allow");
    assert_eq!(res.rendered_target, "http://127.0.0.1:3000/api/{{b}}");
    assert_eq!(res.rendered_body, "{\"v\":\"{{b}}\"}");

    // 4. Unresolved placeholder rejected
    let unresolved_tpl = CustomToolTemplate {
        method: "GET".to_string(),
        target: "http://127.0.0.1:3000/api/{{missing}}".to_string(),
        body: String::new(),
    };
    assert_eq!(
        dry_run_custom_tool("http", &unresolved_tpl, &BTreeMap::new(), &scope).policy_decision,
        "deny"
    );

    // 5. Control bytes (\0, \r, \n) rejected in params
    for bad_val in ["1\r\nX: y", "1\nid", "1\0x"] {
        let mut p = BTreeMap::new();
        p.insert("id".to_string(), json!(bad_val));
        let tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: "http://127.0.0.1:3000/api/{{id}}".to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("http", &tpl, &p, &scope).policy_decision,
            "deny",
            "control byte value `{bad_val:?}` must be denied"
        );
    }

    // 6. URL userinfo (@) injection rejected
    let userinfo_cases = [
        ("http://{{host}}/api", "host", "127.0.0.1:3000@evil.example"),
        (
            "http://{{prefix}}127.0.0.1:3000/api",
            "prefix",
            "attacker:pass@",
        ),
        (
            "http://127.0.0.1:3000{{suffix}}",
            "suffix",
            "@evil.example/pwn",
        ),
        (
            "http://127.0.0.1:3000{{suffix}}",
            "suffix",
            "\\@evil.example/pwn",
        ),
    ];
    for (target, key, val) in userinfo_cases {
        let mut p = BTreeMap::new();
        p.insert(key.to_string(), json!(val));
        let tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: target.to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("http", &tpl, &p, &scope).policy_decision,
            "deny",
            "URL userinfo injection `{target}` with `{key}={val}` must be denied"
        );
    }
}

#[tokio::test]
async fn tier0_http_probe_refuses_a_private_proxy() {
    let policy = ScopePolicy::new(vec!["93.184.216.34".to_string()], vec![], false);
    let got = run_tier0_http_probe(
        &policy,
        &Upstream::direct(),
        "http://93.184.216.34/",
        Some("http://10.255.255.1:3128"),
    )
    .await;
    assert!(matches!(got, Err(RunnerError::PolicyDenied(_))), "{got:?}");
}
