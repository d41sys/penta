//! Core workspace runtime, SQLite WAL ledger, BLAKE3 blobs, event bus, and `petgraph` dual graphs.

pub mod apk_axml;
pub mod app_log;
pub mod archive;
pub mod binary_diff;
pub mod blobs;
pub mod code_review;
pub mod crash_triage;
pub mod cti;
pub mod cve_patch_check;
pub mod cvss4;
pub mod disk;
pub mod dsl;
pub mod endpoint;
pub mod events;
pub mod export;
pub mod fingerprint;
pub mod forensics;
mod git_marks;
pub mod graph;
pub mod grc;
pub mod har;
pub mod headers;
pub mod hosts;
pub mod import;
pub mod js_deobf;
pub mod monitor;
pub mod notify;
pub mod path_fold;
pub mod privacy_export;
mod private_key;
pub mod project_search;
pub mod protocols;
pub mod re;
pub mod re_llm_packet;
pub mod review;
pub mod screenshot;
pub mod session;
pub mod static_re;
pub mod store;
mod text_enum;
pub mod triage;
pub mod wasm_re;
pub mod workspace;

pub use apk_axml::{
    ApkManifestReport, ApkSecurityFinding, AxmlError, EXCESSIVE_DANGEROUS_PERMISSIONS_THRESHOLD,
    ExportedComponent, MAX_AXML_ATTRS_PER_ELEM, MAX_AXML_BYTES, MAX_AXML_CHUNKS, MAX_AXML_DEPTH,
    MAX_AXML_STRINGS, MIN_SAFE_SDK_VERSION, RES_STRING_POOL_TYPE, RES_XML_CDATA_TYPE,
    RES_XML_END_ELEMENT_TYPE, RES_XML_END_NAMESPACE_TYPE, RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE, RES_XML_START_NAMESPACE_TYPE, RES_XML_TYPE, TYPE_INT_BOOLEAN,
    TYPE_INT_DEC, TYPE_INT_HEX, TYPE_STRING, UTF8_FLAG, is_dangerous_android_permission,
    parse_apk_manifest_axml,
};
pub use app_log::{
    APP_LOG_PREFS_KV, AppLogEntry, AppLogError, AppLogLevel, AppLogPrefs, AppLogRingBuffer,
    DEFAULT_LOG_CAPACITY, DEFAULT_ROTATE_BACKUPS, DEFAULT_ROTATE_BYTES, DiagnosticsBundle,
    LOG_CAPACITY_RANGE, LogFilterDirective, LogRedactor, RotatingLogWriter,
};
pub use archive::{
    ArchiveError, ArchiveManifest, ArchiveSummary, export_workspace_archive,
    restore_workspace_archive, verify_workspace_archive,
};
pub use binary_diff::{
    BinaryDiffReport, CorpusPivotIndex, DiffStatus, MAX_CORPUS_SAMPLES, MAX_DIFF_ITEMS,
    MAX_DIFF_SECTIONS, MAX_FAMILY_YARA_INDICATORS, MAX_INDICATORS_PER_SAMPLE, MitigationDelta,
    SectionDiff, diff_binary_reports,
};
pub use blobs::{BlobError, BlobGcReport, BlobStore};
pub use code_review::{
    CodeReviewAnnotationInput, CodeReviewAnnotationRecord, CodeReviewCoverageSummary,
    CodeReviewDiff, CodeReviewError, CodeReviewFileRecord, CodeReviewStatus, ConfinedRepo,
    DiffHunk, DiffLine, DiffLineKind, FileChangeKind, FileDiff, HotspotCategory, HotspotScore,
    MAX_DIFF_BYTES, MAX_DIFF_FILES, MAX_DIFF_HUNKS_PER_FILE, MAX_DIFF_LINES_PER_HUNK,
    MAX_GIT_REF_LEN, MAX_HOTSPOTS_PER_FILE, MAX_REPO_FILE_BYTES, MAX_REPO_LIST_FILES,
    MAX_REPO_WALK_DEPTH, SecurityHotspot, holds_penta_secrets, parse_unified_diff,
    rank_diff_hotspots, rank_file_diff_hotspots, scan_text_hotspots,
    validate_confined_relative_path, validate_git_ref,
};
pub use crash_triage::{
    CrashFrame, CrashTriageError, CrashTriageReport, MAX_CRASH_FRAMES, MAX_CRASH_TRACE_BYTES,
    parse_crash_trace, promote_crash_to_finding,
};
pub use cti::{
    CtiAssetCorrelation, CtiCorrelationReport, CtiError, CtiFindingCorrelation, CtiMatchReason,
    EpssEntry, KevEntry, MAX_CTI_ENTRIES, MAX_CTI_FIELD_CHARS, MAX_CTI_JSON_BYTES,
    MAX_IOCS_PER_PATTERN, RansomwareCampaignUse, StixBundleSummary, StixIndicator, StixIoc,
    StixIocKind, StixMalware, StixThreatActor, StixVulnerability, correlate_cti_with_assets,
    normalize_cve_id, parse_epss_feed, parse_kev_catalog, parse_stix_bundle,
    validate_epss_probability,
};
pub use cve_patch_check::{
    CvePatchAdvisory, CvePatchAssessment, CvePatchVerdict, DistroEcosystem, MAX_ADVISORY_PATTERNS,
    MAX_LIFTED_CODE_BYTES, MAX_VERSION_LEN, VersionComparison, VersionParseError,
    compare_dpkg_versions, compare_ecosystem_versions, compare_rpm_versions,
    compare_semver_versions, evaluate_cve_patch_status,
};
pub use cvss4::{
    AttackComplexity, AttackRequirements, AttackVector, CvssV4Metrics, CvssV4MetricsError, Impact,
    PrivilegesRequired, UserInteraction, severity_label,
};
pub use dsl::{
    DslError, SearchableAsset, SiteMapEndpoint, SiteMapHost, build_site_map, filter_assets_dsl,
};
pub use endpoint::{
    EndpointKey, KEY_VERSION, Operation, RouteRule, RouteSource, Scheme, Server, SourceKind,
    SubjectId,
};
pub use events::{Actor, EventBus, EventKind, OperatingMode, WorkspaceEvent};
pub use export::{
    AttestationInput, Exported, LinkedReport, PdfBlock, PdfError, PdfReport, ReportError,
    ReportFormat, Screenshots, export_attestation_markdown, export_findings_pdf,
    export_workspace_attestation, export_workspace_pdf, is_screenshot_asset, render_pdf,
};
pub use export::{
    CvssV4Error, CvssV4Score, EnrichedFinding, ExportRedactionGate, ExportRedactor,
    LivingRemediation, ReportVerdict, VerdictAuthor, csv_escape, deduplicate_enriched_findings,
    enrich_findings, export_executive_report_html, export_executive_report_html_linked,
    export_findings_csv, export_findings_json, export_findings_markdown,
    export_findings_markdown_linked, export_findings_sarif, export_findings_sarif_value,
    lookup_living_remediation, parse_and_score_cvss4, redact_enriched_findings, redact_export_text,
};
pub use fingerprint::{
    compute_finding_fingerprint, compute_source_fingerprint, fingerprint_id, normalize_vuln_class,
};
pub use forensics::{
    AuditLogSource, AuditOutcome, CompromiseAssessmentReport, CompromiseFinding, ForensicSeverity,
    ForensicTimeline, ForensicsError, MAX_AUDIT_EVENTS, MAX_AUDIT_FIELD_CHARS, MAX_AUDIT_LOG_BYTES,
    NormalizedAuditEvent, PurpleMttdReport, PurpleSimulationEvent, TechniqueDetectionStats,
    compute_purple_mttd, ingest_audit_timeline, run_compromise_assessment,
};
pub use graph::{
    AssetGraph, AssetKind, AssetNode, ExplorationGraph, ExplorationKind, ExplorationNode,
    ExplorationStatus, GraphEdgeView, GraphSnapshot,
};
pub use grc::{
    ComplianceSnapshot, ControlDriftItem, ControlDriftKind, ControlDriftReport, ControlRecord,
    ControlStatus, FrameworkId, GrcError, MAX_GRC_CONTROLS, MAX_GRC_EVIDENCE_RECORDS,
    MAX_GRC_FIELD_BYTES, MAX_GRC_FINDINGS, MAX_GRC_QUESTIONS, MaturityGapRecommendation,
    MaturityScorecard, MaturityScorecardInput, NistCsfFunction, NistCsfFunctionScore,
    QuestionnaireAnswerStatus, QuestionnaireDraftAnswer, QuestionnaireQuestion,
    RETEST_ATTESTATION_DOMAIN, RetestAttestation, RetestAttestationInput, RetestFindingRecord,
    RetestStatus, SammFunction, SammFunctionScore, TprmQuestionnaireReport, VerifiedEvidenceRecord,
    build_retest_attestation, compute_maturity_scorecard, compute_retest_attestation_digest,
    diff_compliance_snapshots, draft_tprm_questionnaire, redact_grc_text,
    render_grc_board_report_html, render_retest_attestation_html,
    render_retest_attestation_markdown,
};
pub use har::{
    HarWritten, export_traffic_har, export_traffic_har_redacted, format_epoch_ms_iso8601,
    redact_har_value, save_traffic_har, write_traffic_har,
};
pub use headers::{
    CREDENTIAL_HEADERS, HeaderList, is_credential_header, is_csrf_name, is_ordinary_value,
};
pub use hosts::{
    DiscoveredSshHost, HOST_ROUTING_PREFS_KV, HostConnectionState, HostError, HostKeyVerification,
    HostRegistry, HostRoutingPrefs, HostSource, LocalhostRouting, MAX_REMOTE_HOSTS,
    PINNED_HOST_KEYS_KV, PinnedHostKey, REMOTE_HOSTS_KV, RemoteHostProfile, parse_ssh_config,
};
pub use import::{
    ImportError, ImportLimits, ImportProblem, ImportReport, import_burp_items, import_traffic_har,
    is_xml_file, open_import_file,
};
pub use js_deobf::{
    EmbeddedWasmHit, JsAnalysisReport, JsDeobfError, JsSinkHit, JsSinkKind, JsTransformStats,
    MAX_DEOBF_STEPS, MAX_EXTRACTED_ITEMS, MAX_JS_INPUT_BYTES, MAX_OUTPUT_BYTES,
    MAX_STRING_TABLE_ENTRIES, deobfuscate_and_analyze_js, extract_script_blocks,
};
pub use monitor::{
    ChromeTraceEvent, FRAME_HISTORY_CAPACITY, FrameBudgetPreset, FramePhaseSample, FrameWakeReason,
    MAX_TRACE_EVENTS, MONITOR_PREFS_KV, MonitorError, MonitorPrefs, PerfSummary,
    PerformanceMonitor, SAMPLE_INTERVAL_RANGE_MS, SubsystemMetrics, TraceRecorder,
};
pub use notify::{
    AlertChannelConfig, AlertChannelKind, AlertSnapshot, mask_alert_endpoint, render_alert_payload,
    severity_rank, should_dispatch_alert,
};
pub use path_fold::{FoldedPath, FoldedPathParam, fold_path_template};
pub use privacy_export::{
    DpiaRiskItem, DsarSummary, LinddunCategory, MAX_AI_GOVERNANCE_NOTES, MAX_FIELD_LEN,
    MAX_LIST_ITEMS_PER_FIELD, MAX_PRIVACY_ACTIVITIES, MAX_PRIVACY_RISKS,
    PRIVACY_EXPORT_SCHEMA_VERSION, PrivacyEvidencePackInput, PrivacyExportError,
    PrivacyExportFormat, PrivacyFramework, PrivacyRiskLevel, RedactedPrivacyExport,
    RegulatoryControlMapping, RopaActivity, assert_no_raw_pii_or_secrets,
    build_regulatory_control_mappings, export_dpia_markdown, export_privacy_pack_html,
    export_regulatory_evidence_pack_json, export_ropa_markdown, redact_privacy_text,
};
pub use private_key::redact_private_keys;
pub use protocols::{
    CaptureFormat, MAX_CAPTURE_BYTES, MAX_PACKETS, ProtocolCaptureReport, ProtocolError,
    ProtocolFinding, dissect_capture,
};
pub use re_llm_packet::{
    BoundedReLlmPacket, MAX_ANSWER_JSON_BYTES, MAX_EVIDENCE_VALUE_CHARS, MAX_PACKET_BLOB_BYTES,
    MAX_PACKET_DISASM_LINES, MAX_PACKET_EVIDENCE_RECORDS, MAX_PACKET_RANGE_BYTES,
    MAX_REPLAY_CACHE_ENTRIES, PacketDryRunPreview, PacketReplayCache, RePacketError,
    RePacketEvidence, RePacketHeader, RePacketSubject, StructuredReAnswer, build_re_llm_packet,
    redact_local_paths, validate_structured_re_answer,
};
pub use screenshot::{
    CleanPng, ImageError, ImageFormat, ImageSanitizer, MAX_ATTACHMENT_BYTES, MAX_IMAGE_PIXELS,
    MAX_IMAGE_SIDE, MaskRect, Sanitized, Screenshot,
};
pub use session::{
    CrossSessionClick, MAX_WORKSPACE_SESSIONS, SESSION_LIFECYCLE_KV, SessionError,
    SessionLifecyclePrefs, SessionManager, SessionPaneHit, SessionPaneRecord, SessionTabRecord,
    WORKSPACE_SESSIONS_KV, WorkspaceSession,
};
pub use static_re::{
    BYTE_GROUND_DOMAIN, BinaryFormat, BinaryMitigations, ByteGroundProof, ChaffCorpus,
    DEFAULT_CHAFF_GOODWARE_THRESHOLD, DexSummary, Endianness, EvidenceKind, ExtractedString,
    FatArchSummary, GroundedByteSlice, GroundedSection, GroundedString, HIGH_ENTROPY_THRESHOLD,
    MAX_FAT_ARCHS, MAX_FILE_BYTES, MAX_IMPORTS, MAX_LOAD_COMMANDS, MAX_PROGRAM_HEADERS,
    MAX_RE_PAGE_LIMIT, MAX_RE_SLICE_BYTES, MAX_RE_STRING_PREVIEW_BYTES, MAX_SECTIONS,
    MAX_STRING_LEN, MAX_STRINGS, MAX_ULEB_BYTES, MAX_XOR_HITS, MAX_XOR_SCAN_BYTES, MIN_STRING_LEN,
    PagedReQuery, PagedReResult, Prevalence, ReQueryError, SectionSummary, StaticReError,
    StaticTriageReport, StringEncoding, TriageAnomaly, TriageEvidence, WasmSummary, XorStringHit,
    YaraCartItem, compute_byte_ground_proof, detect_format, detect_llm_injection_strings,
    extract_strings, generate_yara_x_rule, query_byte_slice, query_sections_paged,
    query_strings_paged, sanitize_re_text, scan_single_byte_xor, sha256_hex, shannon_entropy,
    triage_binary, triage_binary_with_corpus, verify_byte_ground_proof,
};
pub use store::{
    AUTHZ_SETTINGS_KEY, AlertDeliveryRecord, ApprovalHistoryRecord, ApprovalRuleRecord,
    AssetInterceptRuleRecord, AttackCheck, AuditTemplateRecord, AuthMacroRecord, BodyReader,
    CAPTURE_CUT_REASON, CUT_BODY_REASON, CatalogStatus, CommandAuditRecord, ControlCheck,
    CoverageEntryRecord, CustomToolRecord, EPSS_CATALOG, FindingCvss4Record, FindingEvidenceRecord,
    FindingLane, FindingLifecycle, FindingRecord, FindingRetestInput, FindingRetestRecord,
    FindingTriageRecord, HiddenTurns, HoneytokenRow, HypothesisRecord, Imported, IntegrityReport,
    KEV_CATALOG, KmsKeyRow, LOW_DISK_BYTES, LlmTelemetryRecord, LlmTurnRecord, LuauHookRecord,
    MAX_BINARY_TRIAGE_LIMIT, MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES,
    MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES, MAX_LLM_TELEMETRY_LIMIT, NewWsConnection,
    OastCallbackRecord, PamDynamicLeaseRow, PamElevationRow, PamMachineIdentityRow,
    PassiveAlertRecord, PersistedRewriteRule, PkiCertificateRow, PocReplayRecord, ProofManifest,
    ProtectionAuditRow, ProvenFinding, ProvenWrite, ProviderTelemetrySummary,
    RESOLVED_FINDING_STATUSES, RUN_HISTORY_TURN_WINDOW, RetestTransitionOutcome, RetestVerdict,
    RsiLessonRecord, RunHistoryHit, RunHistoryKind, SearchProbe, SessionCookieRecord,
    SseEventRecord, StoreError, StoredBinaryTriageRecord, TaskGoalRecord, TestedSystem,
    TrafficAnnotationRecord, TrafficRecord, TrafficScheme, TrafficSearchHit, TrafficState,
    TrafficTool, VaultSecretRow, VerdictBy, WebSocketFrameRecord, WorkflowRunRow, WorkspaceStore,
    WsConnectionRecord, finding_is_open, finding_is_resolved, given_by_words, triage_label,
};
pub use store::{
    AttachmentError, FindingAttachment, MAX_ALT_TEXT_CHARS, MAX_CAPTION_CHARS, MAX_MASKS,
    NewAttachment,
};
pub use store::{
    BACKUP_SETTINGS_KEY, BACKUPS_DIR, Backup, BackupKind, BackupOutcome, BackupSettings,
    PurgedBackups, SalvageReport, back_up, back_up_if_due, list_backups, newest_good_backup,
    restore_backup, salvage_workspace, workspace_database,
};
pub use store::{
    Cell, Check, Declared, EndpointLedger, Evidence, EvidenceRole, LinkId, NewTry, ParamLocation,
    ParamRef, Role, SubjectKind, SubjectRecord, TryActor, TryId, TryReason, TryRecord, Verdict,
};
pub use store::{
    FindingVerdict, MachineEffect, MachineResult, VerdictAnswer, VerdictEffect, VerdictSource,
    VerdictStanding, finding_verdict_label,
};
pub use store::{
    InactiveGrant, LetThrough, LetThroughEntry, LocalOnly, MODEL_SENDS_KEPT, ModelSend,
    SendOutcome, SentRefs, adopt_used_workspaces, new_workspaces_local_only,
    set_new_workspaces_local_only, trust_problem,
};
pub use store::{LOGIN_STOPS_AFTER, LoginGate, LoginOutcome, LoginRecord};
pub use store::{OAST_ID_LEN, OAST_SERVER_ID_LEN, OastAttempt, OastHit, OastPayload, OastRun};
pub use store::{RecordingNotice, RecordingStatus, RecordingWatch};
pub use store::{TrustStamp, trust_stamp};
pub use triage::{
    EpssScore, Exploitation, ExposureFactor, IntakeSource, MAX_CVE_IDS_PER_ITEM,
    MAX_CWE_IDS_PER_ITEM, MAX_FIELD_CHARS, MAX_INTAKE_ITEMS, MAX_INTAKE_JSON_BYTES,
    MAX_REFERENCE_URLS_PER_ITEM, Priority, PriorityInputs, PriorityTier, SSVC_EPSS_POC_THRESHOLD,
    SlaAssessment, SlaPolicy, SlaStatus, SsvcDecision, TriageError, TriageFinding, TriagePriority,
    TriageQueueEntry, TriageSeverity, build_triage_queue, compute_priority,
    compute_triage_priority, detect_intake_source, escape_html, evaluate_sla_staleness,
    export_triage_queue_csv, export_triage_queue_html, export_triage_queue_markdown,
    parse_bugcrowd_json, parse_hackerone_json, parse_intake_json, parse_sarif_json,
    sanitize_csv_cell, sanitize_markdown_cell, sort_triage_queue, validate_epss_value,
    validate_safe_reference_url,
};
pub use wasm_re::{
    MAX_WASM_BYTES, MAX_WASM_DATA_SCAN_BYTES, MAX_WASM_DATA_SEGMENTS, MAX_WASM_EXPORTS,
    MAX_WASM_EXTRACTED_STRINGS, MAX_WASM_IMPORTS, MAX_WASM_SECTIONS, WASM_HIGH_ENTROPY_THRESHOLD,
    WASM_LARGE_TABLE_ELEMENTS, WASM_OVERSIZED_MEMORY_PAGES, WasmCredentialIndicator,
    WasmCustomSection, WasmDataSegmentMode, WasmDataSegmentSummary, WasmExport, WasmExportKind,
    WasmImport, WasmImportCategory, WasmImportKind, WasmLlmInjectionHit, WasmMemoryInfo,
    WasmReError, WasmRiskCategory, WasmRiskFinding, WasmRiskSeverity, WasmSectionInfo,
    WasmSecurityReport, WasmTableElemType, WasmTableInfo, analyze_wasm_binary,
    classify_wasm_import, read_sleb128_i32, read_sleb128_i64, read_uleb128_u32, read_uleb128_u64,
};
pub use workspace::{
    WorkspaceLayout, WorkspaceManifest, WorkspaceScopeConfig, WorkspaceStorageConfig,
    export_finding_markdown, export_finding_markdown_redacted, init_workspace, load_manifest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("penta-{label}-{nanos}"))
    }

    #[tokio::test]
    async fn event_bus_broadcasts_and_assigns_monotonic_ids() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        let e1 = bus.publish(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            "curl -I http://127.0.0.1:3000",
        );
        let received = rx.recv().await;
        assert!(received.is_ok());
        assert_eq!(e1.id, 1);
        assert_eq!(bus.snapshot().len(), 1);
    }

    #[test]
    fn blob_store_hashes_dedups_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("blobs");
        let store = BlobStore::open(&dir)?;
        let h1 = store.put(b"HTTP/1.1 200 OK\r\n\r\nhello", &crate::blobs::pin())?;
        let h2 = store.put(b"HTTP/1.1 200 OK\r\n\r\nhello", &crate::blobs::pin())?;
        assert_eq!(h1, h2);
        assert_eq!(store.get(&h1)?, b"HTTP/1.1 200 OK\r\n\r\nhello");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sqlite_wal_persists_dual_graphs_traffic_findings_and_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("ledger");
        let layout = init_workspace(&dir, "lab-01", &["127.0.0.1:3000".to_string()])?;
        let manifest = load_manifest(&layout)?;
        assert_eq!(manifest.name, "lab-01");
        assert!(manifest.scope.allow_loopback_lab);

        let store = WorkspaceStore::open(&layout.db_file)?;
        assert_eq!(
            store.applied_migrations()?,
            vec![
                "0001_initial_schema",
                "0002_production_fts_and_ledgers",
                "0003_artex_parity_ledgers",
                "0004_hypotheses_and_extensions",
                "0005_full_security_workbench",
                "0006_round3_workbench",
                "0007_protect_and_workflow",
                "0008_kms_and_pam",
                "0009_referential_integrity",
                "0010_telemetry_and_binary_triage",
                "0011_traffic_provenance",
                "0012_traffic_history_columns",
                "0013_websocket_connections",
                "0015_organizer",
                "0016_session_rules",
                "0017_header_lists",
                "0018_traffic_lifecycle",
                "0019_highlight_colour_names",
                "0020_code_review_ledger",
                "0021_traffic_provenance_columns",
                "0022_ws_frame_annotations",
                "0023_finding_lanes",
                "0024_organizer_highlight",
                "0025_blob_and_evidence_reference_indexes",
                "0026_blob_removal_queue",
                "0027_review_findings",
                "0029_finding_priority",
                "0030_import_identity",
                "0031_evidence_is_a_claim_until_proven",
                "0032_finding_attachments",
                "0033_retest_oracle",
                "0034_ws_frame_compressed_len",
                "0035_subjects_tries_links",
                "0036_model_sends",
                "0037_finding_verdicts",
                "0038_retest_applied",
                "0039_session_logins",
                "0040_finding_identity",
                "0041_traffic_account",
                "0042_traffic_device",
                "0043_oast_payloads",
            ]
        );

        store.upsert_asset(
            &AssetNode {
                id: "origin:127.0.0.1:3000".to_string(),
                kind: AssetKind::Origin,
                label: "http://127.0.0.1:3000".to_string(),
                metadata: json!({"tech": ["rust"]}),
            },
            1000,
        )?;
        store.upsert_asset(
            &AssetNode {
                id: "endpoint:/api/invoices/101".to_string(),
                kind: AssetKind::Endpoint,
                label: "GET /api/invoices/101".to_string(),
                metadata: json!({"auth": "bearer"}),
            },
            1001,
        )?;
        store.add_asset_edge(
            "origin:127.0.0.1:3000",
            "endpoint:/api/invoices/101",
            "exposes",
        )?;

        let graph = store.load_asset_graph()?;
        assert_eq!(graph.node_count(), 2);
        assert_eq!(
            graph.shortest_path("origin:127.0.0.1:3000", "endpoint:/api/invoices/101"),
            Some(vec![
                "origin:127.0.0.1:3000".to_string(),
                "endpoint:/api/invoices/101".to_string()
            ])
        );

        let traffic_id = store.record_traffic(&TrafficRecord {
            id: 0,
            timestamp_ms: 1002,
            method: "GET".to_string(),
            host: "127.0.0.1:3000".to_string(),
            path: "/api/invoices/101".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            ..TrafficRecord::default()
        })?;
        assert!(traffic_id > 0);

        let finding = FindingRecord {
            id: "F-001".to_string(),
            title: "IDOR on /api/invoices/{id}".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("endpoint:/api/invoices/101".to_string()),
            traffic_id: Some(traffic_id),
            summary: "Alice accessed Bob's invoice without authorization check.".to_string(),
            poc_script: Some("curl -s http://127.0.0.1:3000/api/invoices/102".to_string()),
            created_at_ms: 1003,
        };
        store.upsert_finding(&finding, VerdictSource::Scan)?;
        let md_path = export_finding_markdown(&layout, &finding)?;
        assert!(md_path.exists());
        assert_eq!(store.list_findings()?.len(), 1);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn fts5_search_har_roundtrip_and_integrity_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("fts-har");
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;

        let req_body = r#"{"user":"alice","invoice_id":102}"#;
        let resp_body = r#"{"flag":"PENTA{idor_verified_102}","owner":"bob"}"#;
        let req_hash = blobs.put(req_body.as_bytes(), &crate::blobs::pin())?;
        let resp_hash = blobs.put(resp_body.as_bytes(), &crate::blobs::pin())?;

        let tid = store.record_traffic_with_fts(
            &TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1_700_000_000_000,
                method: "POST".to_string(),
                host: "127.0.0.1:3000".to_string(),
                path: "/api/invoices/102".to_string(),
                status_code: 200,
                request_blob_hash: Some(req_hash),
                response_blob_hash: Some(resp_hash),
                request_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
                response_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
                scheme: TrafficScheme::Https,
                tool: TrafficTool::Proxy,
                http_version: String::new(),
                state: crate::TrafficState::Complete,
                state_reason: String::new(),
            },
            req_body,
            resp_body,
        )?;
        assert!(store.get_traffic_by_id(tid)?.is_some());

        // FTS5 full-text search finds body content and path tokens cleanly
        let hits = store.search_traffic_fts("idor_verified_102", 10)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].record.id, tid);
        assert_eq!(hits[0].record.scheme, TrafficScheme::Https);
        assert_eq!(hits[0].record.tool, TrafficTool::Proxy);

        // HAR 1.2 export + import into a fresh store
        let har = export_traffic_har(&store.list_traffic(10)?, Some(&blobs));
        assert_eq!(har["log"]["version"], "1.2");
        assert_eq!(
            har["log"]["entries"][0]["request"]["url"],
            "https://127.0.0.1:3000/api/invoices/102"
        );
        let store2 = WorkspaceStore::open_in_memory()?;
        let report = import_traffic_har(
            serde_json::to_string(&har)?.as_bytes(),
            &store2,
            &blobs,
            &ImportLimits::default(),
        )?;
        assert_eq!(report.imported, 1);
        let hits = store2.search_traffic_fts("bob", 10)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].record.scheme, TrafficScheme::Https);
        assert_eq!(hits[0].record.tool, TrafficTool::Import);

        // Rewrite rules, WS frames, and LLM session replay ledger
        store.upsert_rewrite_rule(&PersistedRewriteRule {
            id: "r1".to_string(),
            name: "Add header".to_string(),
            enabled: true,
            priority: 10,
            rule_json: r#"{"action":"set_header"}"#.to_string(),
            updated_at_ms: 100,
        })?;
        assert_eq!(store.list_rewrite_rules()?.len(), 1);

        store.record_ws_frame(&WebSocketFrameRecord {
            id: 0,
            traffic_id: Some(tid),
            timestamp_ms: 101,
            direction: "client_to_server".to_string(),
            opcode: "text".to_string(),
            payload_preview: "hello ws".to_string(),
            payload_blob_hash: None,
            connection_id: None,
            payload_len: None,
            compressed_len: None,
            edited: false,
        })?;
        assert_eq!(store.list_ws_frames(Some(tid), 10)?.len(), 1);

        store.record_llm_turn(&LlmTurnRecord {
            id: 0,
            session_id: "sess-1".to_string(),
            turn_index: 0,
            timestamp_ms: 102,
            provider: "anthropic".to_string(),
            model: "claude-sonnet".to_string(),
            request_json: "{}".to_string(),
            response_json: "{}".to_string(),
            prompt_tokens: 120,
            completion_tokens: 45,
        })?;
        assert_eq!(store.list_llm_turns("sess-1")?.len(), 1);

        let integrity = store.verify_workspace_integrity(&blobs)?;
        assert_eq!(integrity.checked_blobs, 2);
        assert!(integrity.missing_or_corrupt.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
