use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use penta_protect::{
    AccessBundle, AlertSeverity, AuditDecision, CanaryCallbackSignal, CanaryChannel,
    CanaryTripwireCorrelator, CrossWorkspaceExposureAuditor, DynamicLeaseKind, DynamicLeaseRecord,
    ExposureDetector, HoneytokenKind, HoneytokenRegistry, LeaseExpirySweeper, LeaseRecord,
    LeaseRevocationReason, LeaseStatus, MAX_AUDIT_DIR_DEPTH, MAX_AUDIT_FILE_BYTES, MAX_AUDIT_FILES,
    MAX_CANARY_SIGNALS, MAX_SWEEP_LEASES, ProtectionAuditLog, RegisteredCanary, SweeperError,
    VaultSecretFingerprint, audit_workspace_exposures, correlate_canary_callbacks, ct_eq_bytes,
    fingerprint_canary_token, fingerprint_vault_secret, sweep_leases,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("penta-protect-{prefix}-{pid}-{id}"));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_lease(
    lease_id: &str,
    expires_at_ms: u64,
    max_uses: Option<u64>,
    uses: u64,
    revoked: bool,
) -> LeaseRecord {
    LeaseRecord {
        lease_id: lease_id.to_string(),
        bundle_id: "bundle-prod-api".to_string(),
        secret_ref: "prod/api/token".to_string(),
        principal: "agent-worker-1".to_string(),
        issued_at_ms: 1_000,
        expires_at_ms,
        max_uses,
        uses,
        revoked,
    }
}

// ============================================================================
// Crypto Primitives & Domain Separation
// ============================================================================

#[test]
fn constant_time_eq_and_domain_separated_fingerprints() {
    assert!(ct_eq_bytes(&[], &[]));
    assert!(ct_eq_bytes(b"0123456789abcdef", b"0123456789abcdef"));
    assert!(!ct_eq_bytes(b"0123456789abcdef", b"X123456789abcdef"));
    assert!(!ct_eq_bytes(b"0123456789abcdef", b"0123456X89abcdef"));
    assert!(!ct_eq_bytes(b"0123456789abcdef", b"0123456789abcdeX"));
    assert!(!ct_eq_bytes(b"short", b"longer"));

    let value = "shared-test-token-value-99887766";
    let canary_fp = fingerprint_canary_token(value);
    let vault_fp = fingerprint_vault_secret(value);
    let raw_blake3 = blake3::hash(value.as_bytes()).to_hex().to_string();

    assert_eq!(canary_fp.len(), 64);
    assert_eq!(vault_fp.len(), 64);
    assert_ne!(canary_fp, vault_fp);
    assert_ne!(canary_fp, raw_blake3);
    assert_ne!(vault_fp, raw_blake3);
    assert!(!canary_fp.contains(value));
    assert!(!vault_fp.contains(value));
}

// ============================================================================
// Component 1 — Zero-Trust Lease Expiry Sweeper
// ============================================================================

#[test]
fn lease_sweeper_transitions_orders_audits_and_is_idempotent() -> TestResult {
    let now_ms = 10_000;
    let warning_window_ms = 2_000;

    // Deliberately unsorted lease IDs to verify deterministic ordering.
    let mut leases = vec![
        sample_lease("lease-z-active", 50_000, Some(10), 2, false),
        sample_lease("lease-e-soon-later", 12_000, None, 0, false),
        sample_lease("lease-b-soon-first", 10_500, Some(5), 4, false),
        sample_lease("lease-d-expired-boundary", 10_000, Some(5), 0, false),
        sample_lease("lease-a-expired-past", 9_000, None, 0, false),
        sample_lease("lease-c-exhausted", 20_000, Some(3), 3, false),
        sample_lease("lease-f-already-revoked", 50_000, None, 0, true),
    ];

    let sweeper = LeaseExpirySweeper::new(warning_window_ms);
    assert_eq!(sweeper.classify(&leases[0], now_ms), LeaseStatus::Active);
    assert_eq!(
        sweeper.classify(&leases[1], now_ms),
        LeaseStatus::ExpiringSoon {
            remaining_ms: 2_000
        }
    );
    assert_eq!(
        sweeper.classify(&leases[2], now_ms),
        LeaseStatus::ExpiringSoon { remaining_ms: 500 }
    );
    assert_eq!(sweeper.classify(&leases[3], now_ms), LeaseStatus::Expired);
    assert_eq!(sweeper.classify(&leases[5], now_ms), LeaseStatus::Exhausted);
    assert_eq!(
        sweeper.classify(&leases[6], now_ms),
        LeaseStatus::AlreadyRevoked
    );

    let audit_log = ProtectionAuditLog::new();
    let report1 = sweeper.sweep(&mut leases, now_ms, Some(&audit_log))?;

    assert_eq!(report1.swept_at_ms, now_ms);
    assert_eq!(report1.active_count, 3);
    assert_eq!(report1.already_revoked_count, 1);
    assert_eq!(report1.newly_revoked.len(), 3);
    assert_eq!(
        report1.active_count + report1.newly_revoked.len() + report1.already_revoked_count,
        leases.len()
    );

    // Expiring soon ordered by soonest expiry first.
    let soon_ids: Vec<&str> = report1
        .expiring_soon
        .iter()
        .map(|l| l.lease_id.as_str())
        .collect();
    assert_eq!(soon_ids, vec!["lease-b-soon-first", "lease-e-soon-later"]);

    // Newly revoked ordered deterministically by lease_id.
    let revoked_summary: Vec<(&str, LeaseRevocationReason)> = report1
        .newly_revoked
        .iter()
        .map(|ev| (ev.lease_id.as_str(), ev.reason))
        .collect();
    assert_eq!(
        revoked_summary,
        vec![
            ("lease-a-expired-past", LeaseRevocationReason::Expired),
            ("lease-c-exhausted", LeaseRevocationReason::Exhausted),
            ("lease-d-expired-boundary", LeaseRevocationReason::Expired),
        ]
    );

    // Audit chain recorded 3 valid chained Revoked entries.
    let entries_after_first = audit_log.snapshot();
    assert_eq!(entries_after_first.len(), 3);
    assert!(audit_log.verify_chain());
    assert!(
        entries_after_first
            .iter()
            .all(|e| e.decision == AuditDecision::Revoked)
    );

    // Second sweep at same now_ms MUST be 100% idempotent with zero new audit entries.
    let report2 = sweep_leases(&mut leases, now_ms, warning_window_ms, Some(&audit_log))?;
    assert!(report2.newly_revoked.is_empty());
    assert_eq!(report2.active_count, 3);
    assert_eq!(report2.already_revoked_count, 4);
    assert_eq!(report2.expiring_soon, report1.expiring_soon);
    assert_eq!(audit_log.snapshot().len(), 3);
    assert!(audit_log.verify_chain());

    // Advance time past `lease-b-soon-first` (expires at 10_500): only that lease revokes.
    let report3 = sweep_leases(&mut leases, 10_600, warning_window_ms, Some(&audit_log))?;
    assert_eq!(report3.newly_revoked.len(), 1);
    assert_eq!(report3.newly_revoked[0].lease_id, "lease-b-soon-first");
    assert_eq!(
        report3.newly_revoked[0].reason,
        LeaseRevocationReason::Expired
    );
    assert_eq!(report3.active_count, 2);
    assert_eq!(report3.already_revoked_count, 4);
    assert_eq!(audit_log.snapshot().len(), 4);
    assert!(audit_log.verify_chain());

    Ok(())
}

#[test]
fn lease_sweeper_enforces_hard_bound_and_integrates_with_dynamic_lease_and_bundle() -> TestResult {
    let mut oversized: Vec<LeaseRecord> = (0..=MAX_SWEEP_LEASES)
        .map(|i| sample_lease(&format!("lease-{i:05}"), 500, None, 0, false))
        .collect();
    let audit_log = ProtectionAuditLog::new();
    let err = sweep_leases(&mut oversized, 1_000, 100, Some(&audit_log));
    assert!(matches!(
        err,
        Err(SweeperError::LeaseLimitExceeded {
            count,
            max
        }) if count == MAX_SWEEP_LEASES + 1 && max == MAX_SWEEP_LEASES
    ));
    // Must not mutate any lease or append audit entries when rejected.
    assert!(oversized.iter().all(|l| !l.revoked));
    assert!(audit_log.snapshot().is_empty());

    // Verify seamless conversion from DynamicLeaseRecord + AccessBundle tightening.
    let dyn_lease = DynamicLeaseRecord {
        lease_id: "dyn-pg-01".to_string(),
        kind: DynamicLeaseKind::PostgresEphemeral,
        resource: "prod/db/readonly".to_string(),
        principal: "agent-sql".to_string(),
        issued_at_ms: 1_000,
        expires_at_ms: 100_000,
        revoked: false,
        workflow_run_id: Some("run-42".to_string()),
    };
    let mut bundle = AccessBundle::deny_all();
    bundle.expires_at_ms = Some(5_000);
    bundle.max_uses = Some(2);

    let mut rec = LeaseRecord::from_dynamic_lease(&dyn_lease, "bundle-db", Some(10), 2)
        .with_access_bundle(&bundle);
    assert_eq!(rec.expires_at_ms, 5_000);
    assert_eq!(rec.max_uses, Some(2));

    let report = sweep_leases(std::slice::from_mut(&mut rec), 4_000, 500, None)?;
    assert_eq!(report.newly_revoked.len(), 1);
    assert_eq!(
        report.newly_revoked[0].reason,
        LeaseRevocationReason::Exhausted
    );
    assert!(rec.revoked);

    Ok(())
}

// ============================================================================
// Component 2 — Canary Tripwire Correlator
// ============================================================================

#[test]
fn canary_correlator_matches_raw_and_prehashed_escalates_severity_and_never_leaks_plaintext()
-> TestResult {
    let raw_canary_a = "PENTA_SECRET_CANARY_ALPHA_9f8e7d6c5b4a";
    let raw_canary_b = "PENTA_SECRET_CANARY_BETA_1a2b3c4d5e6f";
    let raw_canary_unused = "PENTA_SECRET_CANARY_UNUSED_77889900aabb";

    let mut correlator = CanaryTripwireCorrelator::new();
    let canary_b = RegisteredCanary::from_raw_token(
        "canary-b",
        "env-staging-canary",
        "ws-staging",
        "env_file",
        raw_canary_b,
        1_000,
    )?;
    let canary_a = RegisteredCanary::from_raw_token(
        "canary-a",
        "agent-prompt-canary",
        "ws-prod",
        "agent_prompt",
        raw_canary_a,
        1_000,
    )?;
    let canary_unused = RegisteredCanary::from_raw_token(
        "canary-c",
        "http-header-canary",
        "ws-prod",
        "http_header",
        raw_canary_unused,
        1_000,
    )?;

    // RegisteredCanary must NEVER store or print raw canary plaintext.
    for (canary, raw) in [
        (&canary_a, raw_canary_a),
        (&canary_b, raw_canary_b),
        (&canary_unused, raw_canary_unused),
    ] {
        let dbg = format!("{canary:?}");
        let json = serde_json::to_string(canary)?;
        assert!(!dbg.contains(raw));
        assert!(!json.contains(raw));
    }

    // Register in reverse ID order to verify BTreeMap deterministic incident ordering.
    correlator.register(canary_unused)?;
    correlator.register(canary_b)?;
    correlator.register(canary_a)?;

    let prehashed_a_upper = fingerprint_canary_token(raw_canary_a).to_ascii_uppercase();

    let signals = vec![
        // Single hit on canary-b -> High severity
        CanaryCallbackSignal {
            signal_id: "sig-1".to_string(),
            observed_token_or_digest: raw_canary_b.to_string(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Http,
            source_ip: "198.51.100.10".to_string(),
            source_host: "egress-1.attacker.test".to_string(),
            observed_at_ms: 5_000,
        },
        // Two hits on canary-a across DNS + HTTP from two hosts/IPs, out-of-order timestamps -> Critical
        CanaryCallbackSignal {
            signal_id: "sig-2".to_string(),
            observed_token_or_digest: prehashed_a_upper,
            is_prehashed_digest: true,
            channel: CanaryChannel::Dns,
            source_ip: "203.0.113.5".to_string(),
            source_host: "ns2.attacker.test".to_string(),
            observed_at_ms: 9_000,
        },
        CanaryCallbackSignal {
            signal_id: "sig-3".to_string(),
            observed_token_or_digest: raw_canary_a.to_string(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Http,
            source_ip: "203.0.113.9".to_string(),
            source_host: "web1.attacker.test".to_string(),
            observed_at_ms: 4_000,
        },
        // Unmatched unknown raw token
        CanaryCallbackSignal {
            signal_id: "sig-4".to_string(),
            observed_token_or_digest: "unknown-random-callback-value".to_string(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Smtp,
            source_ip: "192.0.2.44".to_string(),
            source_host: "mx.unknown.test".to_string(),
            observed_at_ms: 6_000,
        },
        // Unmatched malformed prehashed digest (must NOT abort correlation)
        CanaryCallbackSignal {
            signal_id: "sig-5".to_string(),
            observed_token_or_digest: "not-valid-hex-digest".to_string(),
            is_prehashed_digest: true,
            channel: CanaryChannel::Custom,
            source_ip: "192.0.2.55".to_string(),
            source_host: "".to_string(),
            observed_at_ms: 7_000,
        },
    ];

    // Custom Debug on CanaryCallbackSignal MUST redact observed_token_or_digest.
    let signal_debug = format!("{:?}", signals[0]);
    assert!(signal_debug.contains("[REDACTED]"));
    assert!(!signal_debug.contains(raw_canary_b));

    let report = correlator.correlate(&signals)?;
    assert_eq!(report.total_canaries_checked, 3);
    assert_eq!(report.total_signals_processed, 5);
    assert_eq!(report.matched_signal_count, 3);
    assert_eq!(report.unmatched_signal_count, 2);
    assert_eq!(report.incidents.len(), 2);

    // Deterministic ordering: canary-a before canary-b.
    let inc_a = &report.incidents[0];
    assert_eq!(inc_a.canary_id, "canary-a");
    assert_eq!(inc_a.hit_count, 2);
    assert_eq!(inc_a.first_seen_ms, 4_000);
    assert_eq!(inc_a.last_seen_ms, 9_000);
    assert_eq!(
        inc_a.channels,
        vec![CanaryChannel::Dns, CanaryChannel::Http]
    );
    assert_eq!(
        inc_a.unique_source_ips,
        vec!["203.0.113.5".to_string(), "203.0.113.9".to_string()]
    );
    assert_eq!(
        inc_a.unique_source_hosts,
        vec![
            "ns2.attacker.test".to_string(),
            "web1.attacker.test".to_string()
        ]
    );
    assert_eq!(inc_a.severity, AlertSeverity::Critical);

    let inc_b = &report.incidents[1];
    assert_eq!(inc_b.canary_id, "canary-b");
    assert_eq!(inc_b.hit_count, 1);
    assert_eq!(inc_b.first_seen_ms, 5_000);
    assert_eq!(inc_b.last_seen_ms, 5_000);
    assert_eq!(inc_b.channels, vec![CanaryChannel::Http]);
    assert_eq!(inc_b.severity, AlertSeverity::High);

    // ZERO raw canary values in Debug or JSON output of the report.
    let report_debug = format!("{report:?}");
    let report_json = serde_json::to_string(&report)?;
    for raw in [raw_canary_a, raw_canary_b, raw_canary_unused] {
        assert!(!report_debug.contains(raw));
        assert!(!report_json.contains(raw));
    }

    Ok(())
}

#[test]
fn canary_correlator_enforces_limits_validation_and_honeytoken_bridge() -> TestResult {
    let mut registry = HoneytokenRegistry::new();
    let ht = registry.mint(
        "prompt-oast-canary",
        HoneytokenKind::OastCallbackUrl,
        "agent_prompt",
        Some("http://127.0.0.1:49999"),
    );
    let registered = RegisteredCanary::from_honeytoken(&ht, "ws-redteam")?;
    let signal = CanaryCallbackSignal {
        signal_id: "oast-1".to_string(),
        observed_token_or_digest: ht.decoy_value.clone(),
        is_prehashed_digest: false,
        channel: CanaryChannel::Http,
        source_ip: "127.0.0.1".to_string(),
        source_host: "localhost".to_string(),
        observed_at_ms: 42_000,
    };

    let report = correlate_canary_callbacks(std::slice::from_ref(&registered), &[signal])?;
    assert_eq!(report.matched_signal_count, 1);
    assert_eq!(report.incidents.len(), 1);
    assert_eq!(report.incidents[0].canary_id, ht.id);
    assert_eq!(report.incidents[0].severity, AlertSeverity::High);
    assert!(!format!("{report:?}").contains(&ht.decoy_value));

    // Exceeding MAX_CANARY_SIGNALS must fail closed.
    let too_many: Vec<CanaryCallbackSignal> = (0..=MAX_CANARY_SIGNALS)
        .map(|i| CanaryCallbackSignal {
            signal_id: format!("s-{i}"),
            observed_token_or_digest: "noop".to_string(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Dns,
            source_ip: "127.0.0.1".to_string(),
            source_host: "host".to_string(),
            observed_at_ms: i as u64,
        })
        .collect();
    let err = correlate_canary_callbacks(&[registered], &too_many);
    assert!(matches!(
        err,
        Err(SweeperError::CanarySignalLimitExceeded { count, max })
            if count == MAX_CANARY_SIGNALS + 1 && max == MAX_CANARY_SIGNALS
    ));

    // Invalid canary inputs must be rejected.
    assert!(matches!(
        RegisteredCanary::from_raw_token("", "lbl", "ws", "env", "tok", 1),
        Err(SweeperError::InvalidCanary(_))
    ));
    assert!(matches!(
        RegisteredCanary::from_raw_token("id", "lbl", "ws", "env", "", 1),
        Err(SweeperError::InvalidCanary(_))
    ));

    let mut correlator = CanaryTripwireCorrelator::new();
    let empty_id_canary = RegisteredCanary {
        canary_id: "   ".to_string(),
        label: "blank-id".to_string(),
        workspace_id: "ws".to_string(),
        deployed_surface: "env".to_string(),
        token_fingerprint_hex: fingerprint_canary_token("valid-token-123"),
        created_at_ms: 1,
    };
    assert!(matches!(
        correlator.register(empty_id_canary),
        Err(SweeperError::InvalidCanary(_))
    ));

    let bad_canary = RegisteredCanary {
        canary_id: "bad-hex".to_string(),
        label: "bad".to_string(),
        workspace_id: "ws".to_string(),
        deployed_surface: "env".to_string(),
        token_fingerprint_hex: "not-64-hex".to_string(),
        created_at_ms: 1,
    };
    assert!(matches!(
        correlate_canary_callbacks(&[bad_canary], &[]),
        Err(SweeperError::InvalidDigestHex { context }) if context == "bad-hex"
    ));

    Ok(())
}

// ============================================================================
// Component 3 — Cross-Workspace Exposure Auditor
// ============================================================================

#[test]
fn exposure_auditor_detects_scanner_and_vault_fingerprints_with_zero_secret_leakage() -> TestResult
{
    let ws_alpha = TempDirGuard::new("ws-alpha")?;
    let ws_beta = TempDirGuard::new("ws-beta")?;

    // Build synthetic test secrets dynamically so static scanners don't flag test code.
    let aws_key = ["AK", "IA", "Z9Q2", "M8K7", "P4W1", "X6R3"].concat();
    let gh_pat = [
        "gh", "p_", "a9K2mP", "7xQ4vR", "8wN1zB", "6cT3yF", "5hJ0dL", "9sE2uV",
    ]
    .concat();
    let vault_custom_secret = ["vlt_prod_", "Kx9mP2qW", "7rT4yN8z", "B3cF"].concat();
    let vault_b64_secret = ["c2VjcmV0", "X3ZhbHVl", "Xzk5ODg3", "Nw=="].concat();

    let fp_custom = VaultSecretFingerprint::from_secret("prod/custom/api", &vault_custom_secret)?;
    let fp_b64 = VaultSecretFingerprint::from_secret("prod/b64/signing", &vault_b64_secret)?;
    // Verify VaultSecretFingerprint never stores raw secret plaintext.
    assert!(!format!("{fp_custom:?}").contains(&vault_custom_secret));
    assert!(!serde_json::to_string(&fp_custom)?.contains(&vault_custom_secret));

    // Workspace Alpha: .env with both AWS pattern + custom vault secret on same line, plus b64 assignment.
    fs::create_dir_all(ws_alpha.path().join("config"))?;
    fs::write(
        ws_alpha.path().join("config/.env"),
        format!(
            "APP_ENV=production\nAWS_ACCESS_KEY_ID={aws_key} CUSTOM_TOKEN=\"{vault_custom_secret}\"\nSIGNING_KEY={vault_b64_secret}\n"
        ),
    )?;
    // Clean file with no secrets.
    fs::write(
        ws_alpha.path().join("README.md"),
        "Safe documentation with {{vault:prod/custom/api}} handle.\n",
    )?;

    // Workspace Beta: JSON config with GitHub PAT and URI containing vault secret.
    fs::write(
        ws_beta.path().join("settings.json"),
        format!(
            "{{\n  \"github\": \"{gh_pat}\",\n  \"dsn\": \"postgres://svc:{vault_custom_secret}@db.internal:5432/app\"\n}}\n"
        ),
    )?;

    let workspaces = vec![
        ("ws-beta".to_string(), ws_beta.path().to_path_buf()),
        ("ws-alpha".to_string(), ws_alpha.path().to_path_buf()),
    ];
    let report = audit_workspace_exposures(&workspaces, &[fp_custom, fp_b64])?;

    assert_eq!(report.workspaces_scanned, 2);
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.skipped_symlinks, 0);
    assert_eq!(report.skipped_oversized, 0);
    assert_eq!(report.skipped_binary, 0);
    assert!(!report.file_limit_reached);

    // Findings must be deterministically sorted by (workspace_name, relative_path, line_number, detector).
    let summary: Vec<(&str, &str, usize, &ExposureDetector, AlertSeverity)> = report
        .findings
        .iter()
        .map(|f| {
            (
                f.workspace_name.as_str(),
                f.relative_path.as_str(),
                f.line_number,
                &f.detector,
                f.severity,
            )
        })
        .collect();

    assert_eq!(
        summary,
        vec![
            (
                "ws-alpha",
                "config/.env",
                2,
                &ExposureDetector::ScannerPattern("SEC-AWS-ACCESS-KEY".to_string()),
                AlertSeverity::Critical,
            ),
            (
                "ws-alpha",
                "config/.env",
                2,
                &ExposureDetector::VaultFingerprintMatch("prod/custom/api".to_string()),
                AlertSeverity::Critical,
            ),
            (
                "ws-alpha",
                "config/.env",
                3,
                &ExposureDetector::VaultFingerprintMatch("prod/b64/signing".to_string()),
                AlertSeverity::Critical,
            ),
            (
                "ws-beta",
                "settings.json",
                2,
                &ExposureDetector::ScannerPattern("SEC-GITHUB-PAT".to_string()),
                AlertSeverity::Critical,
            ),
            (
                "ws-beta",
                "settings.json",
                3,
                &ExposureDetector::ScannerPattern("SEC-DATABASE-URI".to_string()),
                AlertSeverity::Critical,
            ),
            (
                "ws-beta",
                "settings.json",
                3,
                &ExposureDetector::VaultFingerprintMatch("prod/custom/api".to_string()),
                AlertSeverity::Critical,
            ),
        ]
    );

    // Strict zero-leakage check across Debug AND JSON serialization of the full report!
    let report_debug = format!("{report:?}");
    let report_json = serde_json::to_string(&report)?;
    for secret in [&aws_key, &gh_pat, &vault_custom_secret, &vault_b64_secret] {
        assert!(!report_debug.contains(secret.as_str()));
        assert!(!report_json.contains(secret.as_str()));
    }
    for finding in &report.findings {
        assert!(finding.redacted_context.contains("[REDACTED]"));
    }

    Ok(())
}

#[test]
fn exposure_auditor_skips_oversized_binary_depth_exceeded_and_enforces_max_files() -> TestResult {
    let ws = TempDirGuard::new("ws-bounds")?;
    let vault_secret = format!("vlt_bound_{}", "Q7wE2rT5yU8iO1pA4sD6");
    let fp = VaultSecretFingerprint::from_secret("prod/bound/key", &vault_secret)?;

    // 1. Oversized file (> 1 MiB) containing secret -> must be skipped.
    let mut oversized = vec![b'A'; (MAX_AUDIT_FILE_BYTES as usize) + 32];
    oversized.extend_from_slice(vault_secret.as_bytes());
    fs::write(ws.path().join("huge.log"), &oversized)?;

    // 2. Binary file with NUL bytes containing secret -> must be skipped.
    let mut binary_payload = b"\x00\x01\x02ELF".to_vec();
    binary_payload.extend_from_slice(vault_secret.as_bytes());
    fs::write(ws.path().join("blob.bin"), &binary_payload)?;

    // 3. Invalid UTF-8 file -> must be skipped as binary.
    fs::write(ws.path().join("bad_utf8.dat"), [0xff, 0xfe, 0xfd])?;

    // 4. Nested depth test: secret at depth == MAX_AUDIT_DIR_DEPTH (found) vs depth + 1 (skipped).
    let mut deep_dir = ws.path().to_path_buf();
    for level in 1..=MAX_AUDIT_DIR_DEPTH {
        deep_dir.push(format!("d{level:02}"));
    }
    fs::create_dir_all(&deep_dir)?;
    fs::write(
        deep_dir.join("ok_depth.txt"),
        format!("KEY={vault_secret}\n"),
    )?;

    let too_deep = deep_dir.join("d17");
    fs::create_dir_all(&too_deep)?;
    fs::write(
        too_deep.join("too_deep.txt"),
        format!("KEY={vault_secret}\n"),
    )?;

    let auditor = CrossWorkspaceExposureAuditor::new();
    let report = auditor.audit(&[("bounds".to_string(), ws.path().to_path_buf())], &[fp])?;

    assert_eq!(report.workspaces_scanned, 1);
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.skipped_oversized, 1);
    assert_eq!(report.skipped_binary, 2);
    assert_eq!(report.skipped_depth_exceeded, 1);
    assert_eq!(report.findings.len(), 1);
    assert!(report.findings[0].relative_path.ends_with("ok_depth.txt"));

    // 5. MAX_AUDIT_FILES bound test: create MAX_AUDIT_FILES + 12 files.
    let ws_many = TempDirGuard::new("ws-many-files")?;
    for i in 0..(MAX_AUDIT_FILES + 12) {
        fs::write(ws_many.path().join(format!("f_{i:04}.txt")), "ok\n")?;
    }
    let many_report =
        audit_workspace_exposures(&[("many".to_string(), ws_many.path().to_path_buf())], &[])?;
    assert_eq!(many_report.files_scanned, MAX_AUDIT_FILES);
    assert!(many_report.file_limit_reached);

    Ok(())
}

#[cfg(unix)]
#[test]
fn exposure_auditor_strictly_refuses_symlinks_and_symlink_loops() -> TestResult {
    use std::os::unix::fs::symlink;

    let external = TempDirGuard::new("ws-external")?;
    let ws = TempDirGuard::new("ws-symlinks")?;
    let secret = format!("vlt_sym_{}", "Z1xC2vB3nM4aS5dF6gH7");
    let fp = VaultSecretFingerprint::from_secret("prod/symlink/secret", &secret)?;

    // Place real secret OUTSIDE workspace.
    let external_file = external.path().join("outside_secret.txt");
    fs::write(&external_file, format!("SECRET={secret}\n"))?;

    // Create symlinked file, symlinked dir, recursive self-loop symlink, and broken symlink inside workspace.
    symlink(&external_file, ws.path().join("link_file.txt"))?;
    symlink(external.path(), ws.path().join("link_dir"))?;
    symlink(ws.path(), ws.path().join("loop_dir"))?;
    symlink(
        ws.path().join("does_not_exist.txt"),
        ws.path().join("broken_link.txt"),
    )?;
    // Also place one legitimate clean file.
    fs::write(ws.path().join("clean.txt"), "nothing secret here\n")?;

    let report = audit_workspace_exposures(
        &[("sym-ws".to_string(), ws.path().to_path_buf())],
        std::slice::from_ref(&fp),
    )?;
    assert_eq!(report.workspaces_scanned, 1);
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.skipped_symlinks, 4);
    assert!(report.findings.is_empty());

    // Symlinked workspace root itself must also be refused/skipped without traversal.
    let root_link_parent = TempDirGuard::new("ws-root-link")?;
    let root_symlink = root_link_parent.path().join("ws_link");
    symlink(external.path(), &root_symlink)?;

    let root_report =
        audit_workspace_exposures(&[("linked-root".to_string(), root_symlink)], &[fp])?;
    assert_eq!(root_report.workspaces_scanned, 0);
    assert_eq!(root_report.files_scanned, 0);
    assert_eq!(root_report.skipped_symlinks, 1);
    assert!(root_report.findings.is_empty());

    Ok(())
}

#[test]
fn exposure_auditor_validates_fingerprints_and_workspace_roots() -> TestResult {
    assert!(matches!(
        VaultSecretFingerprint::from_secret("", "sufficiently_long_secret"),
        Err(SweeperError::InvalidSecretFingerprint { .. })
    ));
    assert!(matches!(
        VaultSecretFingerprint::from_secret("prod/short", "too_short"),
        Err(SweeperError::InvalidSecretFingerprint { .. })
    ));

    let bad_fp = VaultSecretFingerprint {
        secret_ref: "prod/bad".to_string(),
        digest_hex: "deadbeef".to_string(),
        min_token_len: 12,
    };
    assert!(matches!(
        audit_workspace_exposures(&[], &[bad_fp]),
        Err(SweeperError::InvalidDigestHex { context }) if context == "prod/bad"
    ));

    let ws = TempDirGuard::new("ws-validation")?;
    let file_not_dir = ws.path().join("plain.txt");
    fs::write(&file_not_dir, "hello")?;

    assert!(matches!(
        audit_workspace_exposures(&[("bad-root".to_string(), file_not_dir)], &[]),
        Err(SweeperError::InvalidWorkspaceRoot { workspace, .. }) if workspace == "bad-root"
    ));

    let missing = ws.path().join("definitely_missing_dir");
    assert!(matches!(
        audit_workspace_exposures(&[("missing".to_string(), missing)], &[]),
        Err(SweeperError::WorkspaceIo { workspace, .. }) if workspace == "missing"
    ));

    Ok(())
}

#[test]
fn exposure_auditor_never_leaks_nested_partial_or_adjacent_secrets_in_redacted_context()
-> TestResult {
    let ws = TempDirGuard::new("ws-zero-leak-regressions")?;

    // 1. Vault secret wrapping an inner scanner pattern (e.g., AWS Access Key ID).
    let inner_aws = ["AK", "IA", "Z9Q2", "M8K7", "P4W1", "X6R3"].concat();
    let compound_tail = "SecretTail99";
    let compound_vault_secret = format!("prod-{inner_aws}-{compound_tail}");
    let fp_compound =
        VaultSecretFingerprint::from_secret("prod/compound/token", &compound_vault_secret)?;

    // 2. Single-line >120-char assignment secret (exceeding 96-char SEC-GENERIC-ASSIGN capture),
    //    plus single-line PEM private key body and single-line GCP service account JSON body.
    let long_tail_owned = ["Unmatched", "LongSecret", "TailZZ", "998877", "66554433"].concat();
    let long_tail = long_tail_owned.as_str();
    let overlong_secret = [
        "A1b2C3d4E5",
        "f6G7h8I9j0",
        "K1l2M3n4O5",
        "p6Q7r8S9t0",
        "U1v2W3x4Y5",
        "z6A7b8C9d0",
        "E1f2G3h4I5",
        "j6K7l8M9n0",
        "P1q2R3s4T5",
        "u6V7w8X9y0",
        long_tail,
    ]
    .concat();
    let pem_body_owned = [
        "MIIEvQIB", "ADANBgkq", "hkiG9w0B", "AQEFAASC", "BKcwggSj", "AgEAAoIB", "AQDummy",
        "Private", "Body77",
    ]
    .concat();
    let pem_body_secret = pem_body_owned.as_str();
    let gcp_priv_key_owned = ["gcp_private", "_key_id_", "9a8b7c6d", "5e4f3a2b", "1c0d"].concat();
    let gcp_priv_key_fragment = gcp_priv_key_owned.as_str();

    // 3. Adjacent un-fingerprinted secrets sharing a line with a detected pattern.
    let adjacent_aws_secret = ["Super", "Adjacent", "SecretValue", "1234567890"].concat();
    let adjacent_basic_pass_owned = ["MyBasic", "Pass987!"].concat();
    let adjacent_basic_pass = adjacent_basic_pass_owned.as_str();
    let gh_pat = [
        "gh", "p_", "a9K2mP", "7xQ4vR", "8wN1zB", "6cT3yF", "5hJ0dL", "9sE2uV",
    ]
    .concat();
    let pem_kind = ["PRIVATE", " KEY"].concat();

    fs::write(
        ws.path().join("tricky_leaks.env"),
        format!(
            concat!(
                "COMPOUND={compound}\n",
                "api_key={overlong}\n",
                "PEM=\"-----BEGIN RSA {pem_kind}-----\\n{pem_body}\\n-----END RSA {pem_kind}-----\"\n",
                "GCP={{\"type\": \"service_account\", \"private_key_id\": \"{gcp_id}\", \"private_key\": \"{pem_body}\"}}\n",
                "AWS_ACCESS_KEY_ID={aws} AWS_SECRET_ACCESS_KEY={adj_aws}\n",
                "curl -u admin:{basic_pass} -H \"Authorization: Bearer {gh}\" https://api.internal/v1\n",
            ),
            compound = compound_vault_secret,
            overlong = overlong_secret,
            pem_kind = pem_kind,
            pem_body = pem_body_secret,
            gcp_id = gcp_priv_key_fragment,
            aws = inner_aws,
            adj_aws = adjacent_aws_secret,
            basic_pass = adjacent_basic_pass,
            gh = gh_pat,
        ),
    )?;

    let report = audit_workspace_exposures(
        &[("regression".to_string(), ws.path().to_path_buf())],
        &[fp_compound],
    )?;

    // Confirm all expected detectors fired across all 6 lines.
    assert!(report.findings.iter().any(|f| {
        f.line_number == 1
            && f.detector == ExposureDetector::VaultFingerprintMatch("prod/compound/token".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 1
            && f.detector == ExposureDetector::ScannerPattern("SEC-AWS-ACCESS-KEY".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 2
            && f.detector == ExposureDetector::ScannerPattern("SEC-GENERIC-ASSIGN".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 3
            && f.detector == ExposureDetector::ScannerPattern("SEC-PRIVATE-KEY".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 4
            && f.detector == ExposureDetector::ScannerPattern("SEC-GCP-SERVICE-ACCOUNT".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 5
            && f.detector == ExposureDetector::ScannerPattern("SEC-AWS-ACCESS-KEY".into())
    }));
    assert!(report.findings.iter().any(|f| {
        f.line_number == 6
            && f.detector == ExposureDetector::ScannerPattern("SEC-GITHUB-PAT".into())
    }));

    // Verify ZERO raw secret material or adjacent secret fragments appear in any finding, Debug, or JSON.
    let report_debug = format!("{report:?}");
    let report_json = serde_json::to_string(&report)?;
    let forbidden_substrings = [
        inner_aws.as_str(),
        compound_tail,
        compound_vault_secret.as_str(),
        long_tail,
        overlong_secret.as_str(),
        pem_body_secret,
        gcp_priv_key_fragment,
        adjacent_aws_secret.as_str(),
        adjacent_basic_pass,
        gh_pat.as_str(),
    ];

    for forbidden in forbidden_substrings {
        assert!(
            !report_debug.contains(forbidden),
            "secret fragment leaked in Debug output"
        );
        assert!(
            !report_json.contains(forbidden),
            "secret fragment leaked in JSON output"
        );
        for finding in &report.findings {
            assert!(
                !finding.redacted_context.contains(forbidden),
                "secret fragment leaked in redacted_context"
            );
            assert!(finding.redacted_context.contains("[REDACTED]"));
        }
    }

    Ok(())
}
