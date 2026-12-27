//! Integration and security tests for the Tier-2 `playwright` JIT plugin and
//! offline mobile intercept setup wizard (`mobile_wizard`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use plugins::{
    EphemeralPluginDir, MobileWizardConfig, MobileWizardError, PlaywrightLaunchConfig,
    PluginManifest, ProxyEndpoint, RunnerError, WorkspaceCaSummary, build_playwright_launch_args,
    build_tier2_run_argv, container_name_for, escape_xml, export_mobile_ca_bundle,
    generate_mobile_intercept_wizard, render_and_gate_action_args, verify_plugin_bundle,
};
use policy::ScopePolicy;

/// Real OpenSSL-generated X.509 v3 ECDSA P-256 public CA certificate (no private key).
const TEST_EPHEMERAL_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBrzCCAVagAwIBAgIUQ6ZsyvawT6duxUi/XBJrXkWDCgEwCgYIKoZIzj0EAwIw
PjEgMB4GA1UEAwwXUGVudGEgVGVzdCBFcGhlbWVyYWwgQ0ExGjAYBgNVBAoMEVBl
bnRhIExvY2FsIFByb3h5MB4XDTI2MTIwNzAxNDMxOVoXDTI3MTIwNzAxNDMxOVow
PjEgMB4GA1UEAwwXUGVudGEgVGVzdCBFcGhlbWVyYWwgQ0ExGjAYBgNVBAoMEVBl
bnRhIExvY2FsIFByb3h5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3lNi3Es7
BdI368OkkQFb+9JE1ujeJba3p4Sf7cqDva3QkZA7a9FGyjHDRGNTH8os5OXI2wJZ
dVgY2IwDNGLf36MyMDAwHQYDVR0OBBYEFOhoT6tPsMLSn9s94MK5jrGfkPElMA8G
A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgLx4qIhkXtBDkfbpRdqv/
ry4EbSV1YA4qrzLPPhFm0ucCICwy/wCZ1Fvm+7aJeHVYkAxNp8sx1os81GiW4JvY
TFns
-----END CERTIFICATE-----
";

/// Ground-truth OpenSSL SPKI SHA-256 Base64 pin for `TEST_EPHEMERAL_CA_PEM`:
/// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64`
const EXPECTED_SPKI_SHA256_B64: &str = "aZ4E+GZZwrldVL07mnOJNtJoa+6Q/QlfWo4Ft5icqlg=";

/// Ground-truth OpenSSL DER SHA-256 hex fingerprint for `TEST_EPHEMERAL_CA_PEM`.
const EXPECTED_CERT_SHA256_HEX: &str =
    "2eff68622a172da9d558fd193be5c78cbb2070f33e9a241f390539e5906c16d2";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn playwright_plugin_passes_manifest_and_conformance_harness_with_zero_issues()
-> Result<(), Box<dyn std::error::Error>> {
    let plugin_dir = repo_root().join("examples/plugins/playwright");

    let report_a = verify_plugin_bundle(&plugin_dir);
    let report_b = verify_plugin_bundle(&plugin_dir);

    assert!(
        report_a.passed,
        "playwright plugin conformance failed: {:?}",
        report_a.issues
    );
    assert!(
        report_a.issues.is_empty(),
        "expected zero conformance errors and warnings, got: {:?}",
        report_a.issues
    );
    assert_eq!(report_a.plugin_id.as_deref(), Some("playwright"));
    assert_eq!(report_a.file_count, 2);
    assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);

    let Some(sha) = report_a.bundle_sha256.as_deref() else {
        return Err("missing deterministic bundle_sha256".into());
    };
    assert_eq!(sha.len(), 64);
    assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()));

    let (manifest, guide) = PluginManifest::load_from_dir(&plugin_dir)?;
    manifest.validate()?;
    assert_eq!(manifest.id, "playwright");
    assert_eq!(manifest.suite.as_deref(), Some("app-web"));
    assert_eq!(manifest.runtime.tier, 2);
    assert!(manifest.runtime.ephemeral_supported);
    assert_eq!(manifest.runtime.network, "proxy_required");
    assert_eq!(manifest.runtime.filesystem, "workspace_ro");
    // Zero-Bloat invariant: Tier-2 OCI plugin must never bundle local browser binaries.
    assert!(manifest.runtime.binary.is_none());
    assert!(manifest.runtime.container.is_some());

    for required_marker in [
        "**Tier:**",
        "**Risk:**",
        "## What It Does",
        "## When to Use",
        "## Common Flags",
        "## Scoped Example",
        "```",
    ] {
        assert!(
            guide.contains(required_marker),
            "playwright GUIDE.md missing required section '{required_marker}'"
        );
    }

    Ok(())
}

#[test]
fn playwright_plugin_actions_enforce_scope_passive_lock_and_tier2_hardening()
-> Result<(), Box<dyn std::error::Error>> {
    let plugin_dir = repo_root().join("examples/plugins/playwright");
    let (manifest, _) = PluginManifest::load_from_dir(&plugin_dir)?;
    let ca = WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?;
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "pw-profile")?;

    let mut params = BTreeMap::new();
    params.insert(
        "target_url".to_string(),
        "http://127.0.0.1:3000/app".to_string(),
    );
    params.insert(
        "proxy_server".to_string(),
        "http://127.0.0.1:8788".to_string(),
    );
    params.insert(
        "ca_spki_pin".to_string(),
        ca.spki_sha256_base64().to_string(),
    );
    params.insert(
        "user_data_dir".to_string(),
        temp.path().display().to_string(),
    );

    let scoped_policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
    let rendered =
        render_and_gate_action_args(&manifest, "launch_proxied", &params, &scoped_policy, false)?;
    assert!(rendered.contains(&"--proxy-server=http://127.0.0.1:8788".to_string()));
    assert!(rendered.contains(&format!(
        "--ignore-certificate-errors-spki-list={EXPECTED_SPKI_SHA256_B64}"
    )));
    assert!(!rendered.iter().any(|a| a == "--ignore-certificate-errors"));

    let container_argv = build_tier2_run_argv(
        &manifest,
        &rendered,
        temp.path(),
        temp.path(),
        &container_name_for(&manifest.id, "crawl"),
    )?;
    assert!(container_argv.contains(&"--cap-drop=ALL".to_string()));
    assert!(container_argv.contains(&"--read-only".to_string()));
    assert!(container_argv.contains(&"--security-opt=no-new-privileges:true".to_string()));
    // `network: proxy_required`: the host-loopback proxy is unreachable from a container, so
    // a real run gets no network and no proxy variables.
    assert!(container_argv.contains(&"--network=none".to_string()));
    assert!(!container_argv.iter().any(|a| a.contains("PROXY")));

    // Out-of-scope URL must be denied.
    let mut oos_params = params.clone();
    oos_params.insert(
        "target_url".to_string(),
        "https://evil.example/".to_string(),
    );
    assert!(matches!(
        render_and_gate_action_args(&manifest, "crawl_spa", &oos_params, &scoped_policy, true),
        Err(RunnerError::PolicyDenied(_))
    ));

    // passive_only_lock must block active Playwright actions.
    let passive_policy = scoped_policy.with_passive_only_lock(true);
    assert!(matches!(
        render_and_gate_action_args(&manifest, "launch_proxied", &params, &passive_policy, true),
        Err(RunnerError::PolicyDenied(_))
    ));

    Ok(())
}

/// A proxy on loopback cannot be named as a phone's Wi-Fi proxy: the steps do not say so.
#[test]
fn mobile_wizard_offers_no_wifi_route_to_a_loopback_proxy() -> Result<(), Box<dyn std::error::Error>>
{
    let wizard = generate_mobile_intercept_wizard(&MobileWizardConfig {
        workspace_name: "local".to_string(),
        proxy: ProxyEndpoint::loopback(8788)?,
        ca: WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?,
        playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-local"),
        playwright_target_url: None,
        playwright_headless: false,
    })?;
    let android = wizard.android.steps.join("\n");
    assert!(!android.contains("Wi-Fi proxy"), "{android}");
    assert!(
        android.contains("adb reverse tcp:8788 tcp:8788"),
        "{android}"
    );
    let ios = wizard.ios.steps.join("\n");
    assert!(!ios.contains("Configure Proxy -> Manual"), "{ios}");
    assert!(ios.contains("this computer only"), "{ios}");
    assert!(ios.contains("Certificate Trust Settings"), "{ios}");
    Ok(())
}

#[test]
fn mobile_wizard_matches_openssl_spki_pin_and_generates_android_ios_and_playwright_configs()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?;
    assert_eq!(ca.cert_sha256_hex(), EXPECTED_CERT_SHA256_HEX);
    assert_eq!(ca.spki_sha256_base64(), EXPECTED_SPKI_SHA256_B64);
    assert_eq!(ca.cert_short_id(), &EXPECTED_CERT_SHA256_HEX[..8]);
    assert!(ca.cert_sha256_colon().starts_with("2E:FF:68:62:"));

    // DER round-trip must produce identical fingerprints and SPKI pin.
    let ca_from_der = WorkspaceCaSummary::from_der(ca.cert_der())?;
    assert_eq!(ca_from_der, ca);

    let cfg = MobileWizardConfig {
        workspace_name: "acme-mobile-audit".to_string(),
        proxy: ProxyEndpoint::new("192.168.1.42", 8788)?,
        ca: ca.clone(),
        playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-acme"),
        playwright_target_url: Some("https://app.acme.internal/login".to_string()),
        playwright_headless: false,
    };

    let wizard_a = generate_mobile_intercept_wizard(&cfg)?;
    let wizard_b = generate_mobile_intercept_wizard(&cfg)?;
    assert_eq!(wizard_a, wizard_b, "wizard output must be deterministic");

    // Android assertions
    assert_eq!(wizard_a.android.wifi_proxy_host, "192.168.1.42");
    assert_eq!(wizard_a.android.wifi_proxy_port, 8788);
    assert_eq!(
        wizard_a.android.adb_reverse_argv,
        vec!["adb", "reverse", "tcp:8788", "tcp:8788"]
    );
    assert_eq!(
        wizard_a.android.adb_reverse_command,
        "adb reverse tcp:8788 tcp:8788"
    );
    assert!(
        wizard_a
            .android
            .network_security_config_xml
            .contains("<network-security-config>")
    );
    assert!(
        wizard_a
            .android
            .network_security_config_xml
            .contains("<certificates src=\"user\" />")
    );
    assert!(
        wizard_a
            .android
            .network_security_config_xml
            .contains(EXPECTED_SPKI_SHA256_B64)
    );
    assert!(!wizard_a.android.steps.is_empty());

    // iOS assertions
    assert_eq!(wizard_a.ios.wifi_proxy_host, "192.168.1.42");
    assert_eq!(wizard_a.ios.wifi_proxy_port, 8788);
    assert!(
        wizard_a
            .ios
            .mobileconfig_xml
            .contains("com.apple.security.root")
    );
    assert!(
        wizard_a
            .ios
            .mobileconfig_xml
            .contains("<key>PayloadContent</key>")
    );
    assert!(wizard_a.ios.mobileconfig_xml.contains("<data>"));
    assert!(
        wizard_a
            .ios
            .steps
            .iter()
            .any(|s| s.contains("Certificate Trust Settings"))
    );

    // Playwright launch args pinned strictly to workspace CA SPKI (no blanket cert disable)
    assert!(
        wizard_a
            .playwright_args
            .contains(&"--proxy-server=http://127.0.0.1:8788".to_string())
    );
    assert!(wizard_a.playwright_args.contains(&format!(
        "--ignore-certificate-errors-spki-list={EXPECTED_SPKI_SHA256_B64}"
    )));
    assert!(
        wizard_a
            .playwright_args
            .contains(&"--user-data-dir=/tmp/penta-pw-acme".to_string())
    );
    assert!(
        !wizard_a
            .playwright_args
            .iter()
            .any(|a| a == "--ignore-certificate-errors")
    );
    assert_eq!(
        wizard_a.playwright_args.last().map(String::as_str),
        Some("https://app.acme.internal/login")
    );

    // Standalone build_playwright_launch_args headless mode
    let headless_args = build_playwright_launch_args(&PlaywrightLaunchConfig {
        proxy: ProxyEndpoint::loopback(8788)?,
        ca,
        user_data_dir: PathBuf::from("/tmp/penta-pw-headless"),
        target_url: None,
        headless: true,
    })?;
    assert!(headless_args.contains(&"--headless=new".to_string()));
    assert!(
        !headless_args
            .iter()
            .any(|a| a == "--ignore-certificate-errors")
    );

    Ok(())
}

#[test]
fn mobile_wizard_rejects_private_key_pem_bundled_key_and_pkcs8_der() {
    let pkcs8_pem = format!(
        "-----BEGIN {0}-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyKeyData==\n-----END {0}-----\n",
        "PRIVATE KEY"
    );
    assert!(matches!(
        WorkspaceCaSummary::from_pem(&pkcs8_pem),
        Err(MobileWizardError::PrivateKeyRejected)
    ));

    let ec_key_pem = format!(
        "-----BEGIN EC {0}-----\nMHcCAQEEIDummyKeyMaterial==\n-----END EC {0}-----\n",
        "PRIVATE KEY"
    );
    assert!(matches!(
        WorkspaceCaSummary::from_pem(&ec_key_pem),
        Err(MobileWizardError::PrivateKeyRejected)
    ));

    // Bundled PEM containing both valid public cert and a private key must still be rejected.
    let bundled = format!("{TEST_EPHEMERAL_CA_PEM}\n{pkcs8_pem}");
    assert!(matches!(
        WorkspaceCaSummary::from_pem(&bundled),
        Err(MobileWizardError::PrivateKeyRejected)
    ));

    // Synthetic PKCS#8 PrivateKeyInfo DER: SEQUENCE { INTEGER 0, SEQUENCE {}, OCTET STRING "" }
    let pkcs8_der: &[u8] = &[
        0x30, 0x09, 0x02, 0x01, 0x00, 0x30, 0x00, 0x04, 0x02, 0x00, 0x00,
    ];
    assert!(matches!(
        WorkspaceCaSummary::from_der(pkcs8_der),
        Err(MobileWizardError::PrivateKeyRejected)
    ));

    // Empty / truncated / non-X.509 DER must return InvalidCertificate without panicking.
    assert!(matches!(
        WorkspaceCaSummary::from_der(&[]),
        Err(MobileWizardError::InvalidCertificate(_))
    ));
    assert!(matches!(
        WorkspaceCaSummary::from_der(&[0x30, 0x80, 0x00, 0x00]),
        Err(MobileWizardError::InvalidCertificate(_))
    ));
}

#[test]
fn mobile_wizard_rejects_shell_crlf_and_non_local_proxy_inputs_and_escapes_xml()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?;

    // Invalid ports and shell/CRLF/whitespace injection hosts must be rejected.
    assert!(matches!(
        ProxyEndpoint::new("127.0.0.1", 0),
        Err(MobileWizardError::InvalidProxyPort(0))
    ));
    for bad_host in [
        "",
        "127.0.0.1; id",
        "127.0.0.1\r\nX-Injected: 1",
        "127.0.0.1\nrm -rf /",
        "127.0.0.1$(whoami)",
        "127.0.0.1`id`",
        "127.0.0.1|sh",
        "-oProxyCommand=id",
        " 127.0.0.1",
        "127.0.0.1:8080",
        "0.0.0.0",
        "::",
    ] {
        assert!(
            ProxyEndpoint::new(bad_host, 8788).is_err(),
            "host '{bad_host}' must be rejected"
        );
    }

    // External/public proxy host must be rejected by both Playwright and mobile wizard.
    let public_proxy = ProxyEndpoint::new("8.8.8.8", 8788)?;
    assert!(matches!(
        build_playwright_launch_args(&PlaywrightLaunchConfig {
            proxy: public_proxy.clone(),
            ca: ca.clone(),
            user_data_dir: PathBuf::from("/tmp/penta-pw-pub"),
            target_url: None,
            headless: true,
        }),
        Err(MobileWizardError::UnsafeProxyHost { .. })
    ));
    assert!(matches!(
        generate_mobile_intercept_wizard(&MobileWizardConfig {
            workspace_name: "ws".to_string(),
            proxy: public_proxy,
            ca: ca.clone(),
            playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-pub"),
            playwright_target_url: None,
            playwright_headless: true,
        }),
        Err(MobileWizardError::UnsafeProxyHost { .. })
    ));

    // Non-loopback LAN proxy is rejected for local Playwright (must be loopback).
    let lan_proxy = ProxyEndpoint::new("192.168.1.50", 8788)?;
    assert!(matches!(
        build_playwright_launch_args(&PlaywrightLaunchConfig {
            proxy: lan_proxy,
            ca: ca.clone(),
            user_data_dir: PathBuf::from("/tmp/penta-pw-lan"),
            target_url: None,
            headless: true,
        }),
        Err(MobileWizardError::UnsafeProxyHost { .. })
    ));

    // Traversal in user_data_dir and non-HTTP target schemes must be rejected.
    assert!(matches!(
        build_playwright_launch_args(&PlaywrightLaunchConfig {
            proxy: ProxyEndpoint::loopback(8788)?,
            ca: ca.clone(),
            user_data_dir: PathBuf::from("/tmp/../etc/passwd"),
            target_url: None,
            headless: true,
        }),
        Err(MobileWizardError::InvalidUserDataDir(_))
    ));
    assert!(matches!(
        build_playwright_launch_args(&PlaywrightLaunchConfig {
            proxy: ProxyEndpoint::loopback(8788)?,
            ca: ca.clone(),
            user_data_dir: PathBuf::from("/tmp/penta-pw-ok"),
            target_url: Some("file:///etc/passwd".to_string()),
            headless: true,
        }),
        Err(MobileWizardError::InvalidTargetUrl(_))
    ));

    // XML special characters in workspace name must be safely escaped in Android XML & iOS plist.
    assert_eq!(
        escape_xml(r#"A & B <tag> "q" 's'"#),
        "A &amp; B &lt;tag&gt; &quot;q&quot; &apos;s&apos;"
    );
    let xss_ws_wizard = generate_mobile_intercept_wizard(&MobileWizardConfig {
        workspace_name: r#"Acme & <Lab> "QA" -- '1'"#.to_string(),
        proxy: ProxyEndpoint::loopback(8788)?,
        ca,
        playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-xml"),
        playwright_target_url: None,
        playwright_headless: true,
    })?;
    assert!(!xss_ws_wizard.ios.mobileconfig_xml.contains("<Lab>"));
    assert!(
        xss_ws_wizard
            .ios
            .mobileconfig_xml
            .contains("Acme &amp; &lt;Lab&gt; &quot;QA&quot; -- &apos;1&apos;")
    );
    assert!(
        !xss_ws_wizard
            .android
            .network_security_config_xml
            .contains("<Lab>")
    );
    // XML comments must not contain `--` inside the workspace name segment.
    assert!(
        xss_ws_wizard
            .android
            .network_security_config_xml
            .contains("Acme &amp; &lt;Lab&gt; &quot;QA&quot; - - &apos;1&apos;")
    );

    Ok(())
}

#[test]
fn android_xml_comments_forbid_double_hyphens_and_trailing_hyphen_for_multi_dash_workspace_names()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?;

    for workspace_name in ["a---b", "a----b", "evil-->", "trailing---", "single-"] {
        let wizard = generate_mobile_intercept_wizard(&MobileWizardConfig {
            workspace_name: workspace_name.to_string(),
            proxy: ProxyEndpoint::loopback(8788)?,
            ca: ca.clone(),
            playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-xml-comments"),
            playwright_target_url: None,
            playwright_headless: true,
        })?;

        let xml = &wizard.android.network_security_config_xml;
        let mut remaining = xml.as_str();
        let mut comment_bodies = Vec::new();
        while let Some(start) = remaining.find("<!--") {
            let after_open = &remaining[start + 4..];
            let Some(end) = after_open.find("-->") else {
                return Err(format!(
                    "unterminated XML comment for workspace '{workspace_name}': {xml}"
                )
                .into());
            };
            let body = &after_open[..end];
            assert!(
                !body.contains("--"),
                "XML comment body must not contain '--' for workspace '{workspace_name}': {body:?}"
            );
            assert!(
                !body.ends_with('-'),
                "XML comment body must not end with '-' for workspace '{workspace_name}': {body:?}"
            );
            comment_bodies.push(body);
            remaining = &after_open[end + 3..];
        }

        assert_eq!(
            comment_bodies.len(),
            2,
            "expected exactly two well-formed XML comments for workspace '{workspace_name}'"
        );
        assert!(
            comment_bodies[0].contains("CA SHA-256:"),
            "header comment must not terminate early for workspace '{workspace_name}': {:?}",
            comment_bodies[0]
        );
    }

    Ok(())
}

#[test]
fn export_mobile_ca_bundle_writes_safe_files_and_rejects_traversal_and_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = WorkspaceCaSummary::from_pem(TEST_EPHEMERAL_CA_PEM)?;
    let wizard = generate_mobile_intercept_wizard(&MobileWizardConfig {
        workspace_name: "export-test".to_string(),
        proxy: ProxyEndpoint::new("10.0.2.2", 8788)?,
        ca: ca.clone(),
        playwright_user_data_dir: PathBuf::from("/tmp/penta-pw-export"),
        playwright_target_url: None,
        playwright_headless: true,
    })?;

    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "mobile-export")?;
    let exported = export_mobile_ca_bundle(temp.path(), &wizard, &ca)?;

    assert_eq!(fs::read(&exported.der_path)?, ca.cert_der());
    assert_eq!(fs::read_to_string(&exported.pem_path)?, ca.cert_pem());
    assert_eq!(
        fs::read_to_string(&exported.mobileconfig_path)?,
        wizard.ios.mobileconfig_xml
    );
    assert_eq!(
        fs::read_to_string(&exported.android_network_security_config_path)?,
        wizard.android.network_security_config_xml
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            &exported.der_path,
            &exported.pem_path,
            &exported.mobileconfig_path,
            &exported.android_network_security_config_path,
        ] {
            let mode = fs::metadata(path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "exported file {} must be 0600", path.display());
        }

        // Re-exporting over an existing permissive regular file must tighten mode back to 0600 via fd.
        fs::set_permissions(&exported.pem_path, fs::Permissions::from_mode(0o644))?;
        assert_eq!(
            fs::metadata(&exported.pem_path)?.permissions().mode() & 0o777,
            0o644
        );
        export_mobile_ca_bundle(temp.path(), &wizard, &ca)?;
        assert_eq!(
            fs::metadata(&exported.pem_path)?.permissions().mode() & 0o777,
            0o600,
            "re-exported regular file must be tightened back to 0600"
        );
    }

    // Reject path traversal in output_dir.
    let traversal_dir = temp.path().join("../escape");
    assert!(matches!(
        export_mobile_ca_bundle(&traversal_dir, &wizard, &ca),
        Err(MobileWizardError::UnsafeExportPath(_))
    ));

    // Reject symlinked output_dir and symlinked target files on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = temp.path().join("sym-dir");
        symlink(temp.path(), &sym_dir)?;
        assert!(matches!(
            export_mobile_ca_bundle(&sym_dir, &wizard, &ca),
            Err(MobileWizardError::UnsafeExportPath(_))
        ));

        let poisoned_dir = temp.path().join("poisoned");
        fs::create_dir(&poisoned_dir)?;
        let outside = temp.path().join("outside-target.txt");
        fs::write(&outside, b"do-not-overwrite")?;
        symlink(&outside, poisoned_dir.join("penta-workspace-ca.der"))?;
        assert!(matches!(
            export_mobile_ca_bundle(&poisoned_dir, &wizard, &ca),
            Err(MobileWizardError::UnsafeExportPath(_))
        ));
        assert_eq!(fs::read(&outside)?, b"do-not-overwrite");
    }

    Ok(())
}
