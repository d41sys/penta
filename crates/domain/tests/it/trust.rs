//! A workspace from someone else grants itself nothing.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use domain::{
    ApprovalRuleRecord, BackupSettings, HostRegistry, HostSource, LuauHookRecord, WorkspaceStore,
};

fn dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("penta-trust-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn rule(id: &str, action: &str, pattern: &str) -> ApprovalRuleRecord {
    ApprovalRuleRecord {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        match_kind: "tool".to_string(),
        pattern: pattern.to_string(),
        action: action.to_string(),
        created_at_ms: 1,
    }
}

/// Accept the inactive permission `id` as it is listed; `false` when none has that id.
fn accept(store: &WorkspaceStore, id: &str) -> Result<bool, Box<dyn Error>> {
    match store.inactive_grants()?.into_iter().find(|g| g.id == id) {
        Some(grant) => Ok(store.accept_grant(&grant.digest)?),
        None => Ok(false),
    }
}

fn ids(store: &WorkspaceStore) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(store.inactive_grants()?.into_iter().map(|g| g.id).collect())
}

/// A workspace whose database was written by someone else: `sql` run on a fresh one.
fn written(label: &str, sql: &[&str]) -> Result<(PathBuf, WorkspaceStore), Box<dyn Error>> {
    let root = dir(label)?;
    let db = root.join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    let conn = rusqlite::Connection::open(&db)?;
    for statement in sql {
        conn.execute_batch(statement)?;
    }
    drop(conn);
    Ok((root, WorkspaceStore::open(db)?))
}

fn kv(key: &str, value: &str) -> String {
    format!(
        "INSERT INTO workspace_kv (key, value, updated_at_ms) VALUES ('{key}', '{}', 1)",
        value.replace('\'', "''")
    )
}

/// Whether a reader of `entry` gets any JSON out of it.
fn parses(entry: Option<&str>) -> bool {
    entry.is_some_and(|e| serde_json::from_str::<serde_json::Value>(e).is_ok())
}

const NO_BACKUPS: BackupSettings = BackupSettings {
    enabled: false,
    interval_minutes: 60,
    keep: 5,
};
const CHAT: &str = r#"{"setup":{"approval":"auto"},"grants":[],"entries":[]}"#;

/// What this person saved in `author`, as another person receives it: at a path of its own.
fn received(label: &str) -> Result<(PathBuf, WorkspaceStore), Box<dyn Error>> {
    let root = dir(label)?;
    let db = root.join("author.sqlite");
    {
        let author = WorkspaceStore::open(&db)?;
        author.upsert_approval_rule(&rule("yes", "allow", "send_http"))?;
        author.upsert_approval_rule(&rule("no", "deny", "run_command"))?;
        author.upsert_luau_hook(&LuauHookRecord {
            id: "h".to_string(),
            name: "h".to_string(),
            phase: "request".to_string(),
            enabled: true,
            version: 1,
            script: "return nil".to_string(),
            updated_at_ms: 1,
        })?;
        author.set_kv("rest_api_config", r#"{"enabled":true}"#, 1)?;
        author.set_kv("authz_settings", r#"{"live":true,"host_filter":"a"}"#, 1)?;
        author.set_kv("agent_chat_v1_1", CHAT, 1)?;
        author.set_backup_settings(NO_BACKUPS)?;
        assert_eq!(author.inactive_grants()?, Vec::new(), "their own stays on");
    }
    // The database closed, its WAL is folded in: one file is the workspace.
    let copy = root.join("copy.sqlite");
    fs::copy(&db, &copy)?;
    Ok((root, WorkspaceStore::open(copy)?))
}

fn enabled(store: &WorkspaceStore, id: &str) -> Result<bool, Box<dyn Error>> {
    Ok(store
        .list_approval_rules()?
        .iter()
        .any(|r| r.id == id && r.enabled))
}

#[test]
fn a_copied_workspace_keeps_its_denials_and_none_of_its_permissions() -> Result<(), Box<dyn Error>>
{
    let (root, store) = received("copy")?;
    assert!(!enabled(&store, "yes")?);
    assert!(enabled(&store, "no")?);
    assert!(!store.list_luau_hooks()?[0].enabled);
    assert_eq!(store.get_kv("rest_api_config")?, None);
    assert_eq!(store.backup_settings()?, NO_BACKUPS, "no permission");
    let authz = store.get_kv("authz_settings")?.ok_or("authz")?;
    assert!(authz.contains(r#""live":false"#), "{authz}");
    assert!(authz.contains(r#""host_filter":"a""#), "{authz}");
    let chat = store.get_kv("agent_chat_v1_1")?.ok_or("chat")?;
    assert!(chat.contains("ask_targets"), "{chat}");

    assert_eq!(
        ids(&store)?,
        [
            "rule:yes",
            "hook:h",
            "kv:agent_chat_v1_1#/setup/approval",
            "kv:authz_settings#/live",
            "kv:rest_api_config",
        ]
    );
    // One at a time: allowing the rule allows nothing else.
    assert!(accept(&store, "rule:yes")?);
    assert!(!accept(&store, "rule:nothing")?);
    assert!(enabled(&store, "yes")?);
    assert_eq!(store.get_kv("rest_api_config")?, None);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

/// A check page is fetched with the person's login, and a value decides what a check says.
#[test]
fn a_received_workspace_brings_no_check_page_and_no_account_values() -> Result<(), Box<dyn Error>> {
    let saved = r#"{"config":{"accounts":{"bob":{"checkUrl":"https://app.test/logout"}},"originalValues":["ann.lee"]}}"#;
    let (root, store) = written("accounts", &[&kv("authz_settings", saved)])?;
    let shown = store.get_kv("authz_settings")?.ok_or("authz")?;
    assert!(!shown.contains("logout"), "{shown}");
    assert!(!shown.contains("ann.lee"), "{shown}");
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn saving_around_an_inactive_field_does_not_allow_or_lose_it() -> Result<(), Box<dyn Error>> {
    let (root, store) = received("resave")?;
    // A screen saves back what it was shown, with something else changed.
    let shown = store.get_kv("authz_settings")?.ok_or("authz")?;
    store.set_kv("authz_settings", &shown.replace(r#""a""#, r#""b""#), 2)?;
    let after = store.get_kv("authz_settings")?.ok_or("authz")?;
    assert!(after.contains(r#""live":false"#), "{after}");
    assert!(accept(&store, "kv:authz_settings#/live")?);
    let allowed = store.get_kv("authz_settings")?.ok_or("authz")?;
    assert!(allowed.contains(r#""live":true"#), "{allowed}");
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn content_changed_under_an_old_grant_is_not_allowed() -> Result<(), Box<dyn Error>> {
    let root = dir("changed")?;
    let db = root.join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    store.upsert_approval_rule(&rule("yes", "allow", "send_http"))?;
    assert!(enabled(&store, "yes")?);
    // Another machine's write, or an archive restored over this folder.
    rusqlite::Connection::open(&db)?.execute("UPDATE approval_rules SET pattern = '*'", [])?;
    assert!(!enabled(&store, "yes")?);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn a_shape_the_app_reads_but_a_field_lookup_does_not_reads_as_unreadable()
-> Result<(), Box<dyn Error>> {
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let odd = [
        // A struct reads an array, field by field in order.
        r#"{"meta":{},"setup":["act",null,null,"auto"]}"#.to_string(),
        r#"[{},["act",null,null,"auto"]]"#.to_string(),
        // Fields the typed parse skips and a whole-value parse does not.
        r#"{"setup":{"approval":"auto"},"x":1e400}"#.to_string(),
        format!(r#"{{"setup":{{"approval":"auto"}},"x":{deep}}}"#),
        // Two parsers may take different ones of these.
        r#"{"setup":{"approval":"ask_targets","approval":"auto"}}"#.to_string(),
        r#"{"setup":null,"setup":{"approval":"auto"}}"#.to_string(),
    ];
    for (i, raw) in odd.iter().enumerate() {
        let (root, store) = written(&format!("shape-{i}"), &[&kv("agent_chat_v1_1", raw)])?;
        let read = store.get_kv("agent_chat_v1_1")?;
        assert!(!parses(read.as_deref()), "{raw}: {read:?}");
        let _ = fs::remove_dir_all(root);
    }
    let listener = r#"["0.0.0.0",8788,[],[{"id":"x"}],[],false,8789]"#;
    let (root, store) = written("shape-listener", &[&kv("proxy_listener_json", listener)])?;
    // Not absent either: the proxy would take that for its defaults and send straight out.
    let read = store.get_kv("proxy_listener_json")?;
    assert!(read.is_some() && !parses(read.as_deref()), "{read:?}");
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn saving_records_what_the_person_changed_and_nothing_that_came_with_the_workspace()
-> Result<(), Box<dyn Error>> {
    let foreign = r#"{"bind_address":"0.0.0.0","port":1,"upstream_rules":[{"id":"theirs"}]}"#;
    let (root, store) = written("changed-only", &[&kv("proxy_listener_json", foreign)])?;
    let shown = store.get_kv("proxy_listener_json")?.ok_or("listener")?;
    assert!(
        !shown.contains("theirs") && !shown.contains("0.0.0.0"),
        "{shown}"
    );
    // The person changes the port, then saves the screen as it stands.
    let saved = shown.replace("\"port\":1", "\"port\":2");
    store.set_kv("proxy_listener_json", &saved, 2)?;
    let after = store.get_kv("proxy_listener_json")?.ok_or("listener")?;
    assert!(
        !after.contains("theirs") && !after.contains("0.0.0.0"),
        "{after}"
    );
    assert_eq!(
        ids(&store)?,
        [
            "kv:proxy_listener_json#/upstream_rules",
            "kv:proxy_listener_json#/bind_address"
        ]
    );
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn a_host_override_that_came_with_the_workspace_waits_for_the_person() -> Result<(), Box<dyn Error>>
{
    let foreign = r#"{"timeouts":{"idle":9},"tls_versions":"tls12","host_overrides":[
        {"id":"theirs","enabled":true,"host":"bank.example","address":"203.0.114.9"}]}"#;
    let (root, store) = written("overrides", &[&kv("proxy_listener_json", foreign)])?;
    let shown = store.get_kv("proxy_listener_json")?.ok_or("listener")?;
    assert!(!shown.contains("bank.example"), "{shown}");
    let waiting = || store.inactive_kv_field("proxy_listener_json", "/host_overrides");
    assert!(waiting()?.is_some_and(|w| w.to_string().contains("bank.example")));
    // These send nothing anywhere else, so they hold.
    assert!(
        shown.contains("\"idle\":9") && shown.contains("tls12"),
        "{shown}"
    );
    assert_eq!(ids(&store)?, ["kv:proxy_listener_json#/host_overrides"]);
    assert!(accept(&store, "kv:proxy_listener_json#/host_overrides")?);
    let allowed = store.get_kv("proxy_listener_json")?.ok_or("listener")?;
    assert!(allowed.contains("bank.example"), "{allowed}");
    assert_eq!(waiting()?, None);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn rows_that_are_not_one_object_are_dropped_without_a_panic() -> Result<(), Box<dyn Error>> {
    let rows = "INSERT INTO session_rules (position, rule_json) VALUES \
                (0, '5'), (1, '[1]'), (2, 'x'), (3, '{\"id\":\"a\",\"name\":\"a\"}')";
    let ws = "INSERT INTO ws_rewrite_rules (position, rule_json) VALUES (0, '[]'), (1, 'null')";
    let rewrite = "INSERT INTO rewrite_rules (id, name, enabled, priority, rule_json, updated_at_ms) \
                   VALUES ('r', 'r', 1, 1, '7', 1)";
    let (root, store) = written("odd-rows", &[rows, ws, rewrite])?;
    let session = store.session_rules_json()?;
    assert_eq!(session.len(), 1);
    assert!(session[0].contains("\"enabled\":false"), "{session:?}");
    assert_eq!(store.list_ws_rewrite_rules()?, Vec::<String>::new());
    assert_eq!(store.list_rewrite_rules()?, Vec::new());
    assert_eq!(ids(&store)?.len(), 1);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn a_rewrite_rule_is_off_where_the_proxy_looks() -> Result<(), Box<dyn Error>> {
    // The column says off; the proxy reads the JSON, which says on.
    let rewrite = "INSERT INTO rewrite_rules (id, name, enabled, priority, rule_json, updated_at_ms) \
                   VALUES ('r', 'r', 0, 1, '{\"id\":\"r\",\"enabled\":true}', 1)";
    let ws = "INSERT INTO ws_rewrite_rules (position, rule_json) \
              VALUES (0, '{\"id\":\"w\",\"enabled\":true}'), (1, '{\"id\":\"w\",\"enabled\":true,\"n\":1}')";
    let (root, store) = written("rewrite", &[rewrite, ws])?;
    assert!(
        store.list_rewrite_rules()?[0]
            .rule_json
            .contains("\"enabled\":false")
    );
    let shown = store.list_ws_rewrite_rules()?;
    assert!(
        shown.iter().all(|r| r.contains("\"enabled\":false")),
        "{shown:?}"
    );
    // Two entries under one id are two permissions.
    let listed = ids(&store)?;
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(accept(&store, &listed[1])?);
    assert_eq!(ids(&store)?.len(), 2);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn what_is_accepted_is_what_was_shown() -> Result<(), Box<dyn Error>> {
    let hook = "INSERT INTO luau_hooks (id, name, phase, enabled, version, script, updated_at_ms) \
                VALUES ('h', 'h\u{1b}[2J', 'request', 1, 1, 'send()' || char(13) || 'hidden', 1)";
    let (root, store) = written("shown", &[hook])?;
    let grant = store.inactive_grants()?.remove(0);
    assert_eq!(grant.what, "request hook 'h\\u{1b}[2J'");
    assert!(
        grant
            .content
            .iter()
            .any(|l| l.contains("send()\\u{d}hidden")),
        "{:?}",
        grant.content
    );
    rusqlite::Connection::open(root.join("workspace.sqlite"))?
        .execute("UPDATE luau_hooks SET script = 'other()'", [])?;
    assert!(!store.accept_grant(&grant.digest)?);
    assert!(!store.list_luau_hooks()?[0].enabled);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

/// Each table of a workspace: a row of it that would grant something, or why none can.
const TABLES: &[(&str, Result<&str, &str>)] = &[
    (
        "approval_rules",
        Ok("('a', 'a', 1, 'string', 'x', 'allow', 1)"),
    ),
    (
        "auth_macros",
        Ok("('a', 'a', 'POST', 'http://a.test/', '', 'x', 'x', 'x', '', 1, 1)"),
    ),
    (
        "custom_tools",
        Ok("('a', 'a', '', 'http', '{}', '{}', 1, 1)"),
    ),
    ("luau_hooks", Ok("('a', 'a', 'request', 1, 1, 'x()', 1)")),
    (
        "rewrite_rules",
        Ok("('a', 'a', 1, 1, '{\"enabled\":true}', 1)"),
    ),
    ("session_rules", Ok("(0, '{\"enabled\":true}')")),
    ("ws_rewrite_rules", Ok("(0, '{\"enabled\":true}')")),
    ("finding_retest_checks", Ok("('a', '{}', 1)")),
    ("workspace_kv", Ok("('rest_api_config', '{}', 1)")),
    (
        "asset_intercept_rules",
        Err("holds back or asks about hosts; an allow only lifts no other limit"),
    ),
    (
        "audit_templates",
        Err("patterns matched against recorded responses; sends nothing"),
    ),
    ("proxy_pool", Err("nothing dials through it")),
    (
        "session_cookies",
        Err(
            "cookies of this workspace's own hosts, sent only through a gated session rule or by the person",
        ),
    ),
    (
        "credentials",
        Err("test identities' secrets, sent only to hosts in scope when the person runs a check"),
    ),
    (
        "vault_secrets",
        Err("sealed values, used only where a person or a gated rule names them"),
    ),
    ("kms_keys", Err("sealed keys of this workspace's own data")),
    (
        "pam_machine_identities",
        Err("who may ask the broker for this workspace's own secrets"),
    ),
    ("pam_dynamic_leases", Err("leases already issued, a record")),
    (
        "pam_elevations",
        Err("a record of requests; approving one is the person's action"),
    ),
    ("pki_certificates", Err("issued certificates, a record")),
    ("honeytokens", Err("decoy values to watch for")),
    (
        "workflow_runs",
        Err("state of runs; nothing resumes one by itself"),
    ),
    (
        "traffic_exchanges",
        Err("recorded traffic; resent only by the person"),
    ),
    (
        "organizer_items",
        Err("saved requests, resent only by the person"),
    ),
    ("organizer_collections", Err("names")),
    ("alert_deliveries", Err("a log")),
    ("approval_history", Err("a log")),
    ("command_audit_log", Err("a log")),
    ("protection_audit_log", Err("a log")),
    ("events", Err("a log")),
    ("llm_sessions", Err("recorded model turns")),
    ("llm_telemetry", Err("measurements")),
    ("model_sends", Err("a record of what was sent")),
    ("asset_edges", Err("findings and map data")),
    ("assets", Err("findings and map data")),
    ("exploration_edges", Err("findings and map data")),
    ("exploration_nodes", Err("findings and map data")),
    ("finding_attachments", Err("findings data")),
    ("finding_cvss4", Err("findings data")),
    ("finding_evidence", Err("findings data")),
    ("finding_evidence_l1", Err("findings data")),
    ("finding_retests", Err("results of past retests")),
    ("finding_triage", Err("findings data")),
    ("finding_verdicts", Err("who said what of a finding")),
    (
        "findings",
        Err("findings data; a PoC script runs only when the person verifies it"),
    ),
    ("poc_replays", Err("results of past replays")),
    ("passive_alerts", Err("results")),
    ("oast_callbacks", Err("received callbacks")),
    (
        "oast_payloads",
        Err("ids already handed out, and what each tests: a callback to one is a record"),
    ),
    ("oast_attempts", Err("which requests carried a payload")),
    ("websocket_frames", Err("recorded traffic")),
    ("ws_connections", Err("recorded traffic")),
    ("ws_frame_annotations", Err("notes")),
    ("sse_events", Err("recorded traffic")),
    ("traffic_annotations", Err("notes")),
    ("import_identity", Err("deduplication of imports")),
    ("coverage_entries", Err("notes on what was tested")),
    ("hypotheses", Err("notes")),
    ("task_goals", Err("notes")),
    (
        "rsi_lessons",
        Err("text given to a model as advice; a send is gated all the same"),
    ),
    ("binary_triage_reports", Err("results")),
    ("code_review_annotations", Err("notes")),
    ("code_review_files", Err("review state")),
    ("review_findings", Err("results")),
    ("review_triage", Err("triage state")),
    ("review_excluded_files", Err("review state")),
    ("kev_catalog", Err("public vulnerability data")),
    ("epss_scores", Err("public vulnerability data")),
    ("cti_catalog_meta", Err("when public data was fetched")),
    (
        "blob_removal_retries",
        Err("files to delete inside the workspace's blob store"),
    ),
    ("schema_migrations", Err("the schema's own record")),
    ("subjects", Err("which endpoints were referred to")),
    ("tries", Err("what was tried; records")),
    ("try_exchanges", Err("which exchanges a try cites")),
    ("links", Err("which things belong together")),
    ("ledger_purge", Err("empty outside a purge")),
    (
        "login_attempts",
        Err("a count of sign-ins already made: a row only holds one back"),
    ),
    (
        "login_state",
        Err("failures in a row: a row only stops a login"),
    ),
];

/// Each key-value entry: a value of it that would grant something, or why none can. A key
/// ending in `*` stands for all with that start.
const KEYS: &[(&str, Result<&str, &str>)] = &[
    ("rest_api_config", Ok("{}")),
    ("extensions_plugin_approvals", Ok("{}")),
    ("extensibility_scripts", Ok("[1]")),
    ("remote_mcp_servers_json", Ok("[1]")),
    ("agent_deletes_unasked", Ok("true")),
    ("llm_pool_profiles_json", Ok("[1]")),
    ("remote_hosts_v1", Ok("[1]")),
    ("pinned_host_keys_v1", Ok("[1]")),
    ("host_routing_prefs_v1", Ok("{}")),
    ("weft_terminal_prefs", Ok("{}")),
    ("weft_terminal_security_prefs_v1", Ok("{}")),
    ("diagnostic_schedule_v1", Ok("[1]")),
    ("collaborator_settings", Ok("{}")),
    ("collaborator_answers", Ok("{}")),
    ("rewrite_variables_json", Ok("{}")),
    ("proxy_listener_json", Ok(r#"{"bind_address":"0.0.0.0"}"#)),
    ("authz_settings", Ok(r#"{"live":true}"#)),
    ("agent_workbench_settings_v1", Ok(r#"{"mcp_servers":[1]}"#)),
    ("agent_chat_v1_*", Ok(r#"{"grants":[1]}"#)),
    (
        "desktop_scope",
        Err("which hosts may be sent to; shown to the person beside the inactive permissions"),
    ),
    (
        "skill_package_records_v1",
        Err("ignored: what was imported is recorded outside the workspace"),
    ),
    ("agent_chats_v1", Err("which chats there are")),
    (
        "agent_run_limits_json",
        Err("bounds how much a run does, not what"),
    ),
    (
        "agent_staged_lessons_v1",
        Err("suggestions the person approves"),
    ),
    ("app_log_prefs_v1", Err("logging")),
    ("assessment_identity_json", Err("names printed in reports")),
    ("authz_results", Err("results")),
    ("bench.runs", Err("results")),
    (
        "blue_crypto.coverage.v1",
        Err("results, and outcomes the person set"),
    ),
    (
        "blue_crypto.detection.v1",
        Err("saved detection settings, run by the person"),
    ),
    ("blue_crypto.tls.targets.v1", Err("targets assessed before")),
    ("blue_crypto.tls.v1:*", Err("past assessments")),
    ("blue_incidents_v1", Err("notes")),
    ("collaborator_comments", Err("notes")),
    (
        "desktop_capture",
        Err("whether traffic out of scope is recorded"),
    ),
    (
        "diagnostic_assistant_prefs_v1",
        Err("the heartbeat only counts log lines"),
    ),
    ("extensibility_check_results", Err("results")),
    ("findings.sla_policy", Err("due dates")),
    ("grc.active", Err("compliance notes")),
    ("grc.catalogue.*", Err("compliance notes")),
    ("grc.imported", Err("compliance notes")),
    ("grc.posture.*", Err("compliance notes")),
    ("grc.snapshot.*", Err("compliance notes")),
    ("llm_breakers_json", Err("which providers failed lately")),
    ("monitor_prefs_v1", Err("frame timing")),
    ("noise_profile", Err("how fast, not what")),
    ("privacy.v1", Err("privacy review state")),
    (
        "protect_vault_idle_lock",
        Err("when this workspace's own vault locks"),
    ),
    ("repeater_tabs_v2", Err("requests the person sends")),
    (
        "reverse_recent_files",
        Err("a list of files to reopen by hand"),
    ),
    (
        "session_lifecycle_prefs_v1",
        Err("how sessions are restored"),
    ),
    ("weft_appearance", Err("looks")),
    ("weft_files_panel", Err("layout")),
    ("weft_profile", Err("which panes show")),
    ("weft_tabs", Err("layout")),
    ("weft_tabs_unread", Err("layout")),
    ("identity.files.v1", Err("who can become whom, to look at")),
    (
        "workflows.regression.baseline",
        Err("results later runs are compared with"),
    ),
    ("workflows.regression.runs", Err("results")),
    (
        "workspace_sessions_v1",
        Err("layout; commands named in it are not run"),
    ),
];

/// Whether the public reader of `table` answers its one row switched off.
fn reads_off(table: &str, store: &WorkspaceStore) -> Result<bool, Box<dyn Error>> {
    let off = |json: &[String]| json.iter().all(|r| r.contains("\"enabled\":false"));
    Ok(match table {
        "approval_rules" => !store.list_approval_rules()?.iter().any(|r| r.enabled),
        "auth_macros" => !store.list_auth_macros()?.iter().any(|r| r.enabled),
        "custom_tools" => !store.list_custom_tools()?.iter().any(|r| r.enabled),
        "luau_hooks" => !store.list_luau_hooks()?.iter().any(|r| r.enabled),
        "rewrite_rules" => !store.list_rewrite_rules()?.iter().any(|r| r.enabled),
        "session_rules" => off(&store.session_rules_json()?),
        "ws_rewrite_rules" => off(&store.list_ws_rewrite_rules()?),
        "finding_retest_checks" => store.finding_retest_check("a")?.is_none(),
        "workspace_kv" => store.get_kv("rest_api_config")?.is_none(),
        _ => false,
    })
}

#[test]
fn every_table_is_classed_as_granting_or_not() -> Result<(), Box<dyn Error>> {
    let (root, store) = written("tables", &[])?;
    drop(store);
    let db = root.join("workspace.sqlite");
    let conn = rusqlite::Connection::open(&db)?;
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' \
         ESCAPE '\\' AND sql NOT LIKE 'CREATE VIRTUAL%' AND name NOT LIKE '%\\_fts\\_%' ESCAPE '\\'",
    )?;
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let unclassed: Vec<&String> = tables
        .iter()
        .filter(|t| !TABLES.iter().any(|(name, _)| name == t))
        .collect();
    assert!(
        unclassed.is_empty(),
        "class these tables in TABLES: does a row of one let something run or reach out? \
         {unclassed:?}"
    );
    drop(stmt);
    drop(conn);
    for (table, class) in TABLES {
        if let Ok(row) = class {
            let (root, store) = written(
                &format!("table-{table}"),
                &[&format!(
                    "PRAGMA foreign_keys=OFF; INSERT INTO {table} VALUES {row}"
                )],
            )?;
            assert_eq!(ids(&store)?.len(), 1, "{table}");
            assert!(
                reads_off(table, &store)?,
                "{table} is read as it was written"
            );
            let _ = fs::remove_dir_all(root);
        }
    }
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn every_key_that_grants_reads_as_off_and_an_unknown_one_grants() -> Result<(), Box<dyn Error>> {
    for (key, class) in KEYS {
        let key = key.replace('*', "1");
        let value = class.unwrap_or(r#"{"live":true}"#);
        let (root, store) = written(&format!("key-{key}"), &[&kv(&key, value)])?;
        let read = store.get_kv(&key)?;
        if class.is_ok() {
            assert_ne!(
                read.as_deref(),
                Some(value),
                "{key} is read as it was written"
            );
            assert_eq!(ids(&store)?.len(), 1, "{key}");
        } else {
            assert_eq!(read.as_deref(), Some(value), "{key} grants nothing");
            assert_eq!(ids(&store)?, Vec::<String>::new(), "{key}");
        }
        let _ = fs::remove_dir_all(root);
    }
    // A key nobody has classed, however it gets written, grants nothing from elsewhere.
    let (root, store) = written("key-new", &[&kv("a_setting_made_tomorrow", "true")])?;
    assert_eq!(store.get_kv("a_setting_made_tomorrow")?, None);
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn adding_to_a_list_that_is_off_never_replaces_it() -> Result<(), Box<dyn Error>> {
    const SETTINGS: &str = "agent_workbench_settings_v1";
    let (root, store) = written(
        "lists",
        &[
            &kv(SETTINGS, r#"{"mcp_servers":["theirs"],"custom_agents":[]}"#),
            &kv(
                "agent_chat_v1_7",
                r#"{"entries":[],"grants":["theirs"],"setup":{}}"#,
            ),
        ],
    )?;
    let refused = store
        .set_kv(
            SETTINGS,
            r#"{"mcp_servers":["mine"],"custom_agents":[]}"#,
            2,
        )
        .err()
        .ok_or("replaced their list")?;
    assert!(refused.to_string().contains("allow it first"), "{refused}");
    // A chat still takes what was said, and keeps their answers.
    let chat = r#"{"entries":["hello"],"grants":["mine"],"setup":{}}"#;
    assert!(store.set_kv("agent_chat_v1_7", chat, 2).is_err());
    let read = store.get_kv("agent_chat_v1_7")?.ok_or("chat")?;
    assert!(read.contains("hello") && !read.contains("mine"), "{read}");

    for grant in store.inactive_grants()? {
        store.accept_grant(&grant.digest)?;
    }
    let read = store.get_kv(SETTINGS)?.ok_or("settings")?;
    assert!(read.contains("theirs") && !read.contains("mine"), "{read}");
    let read = store.get_kv("agent_chat_v1_7")?.ok_or("chat")?;
    assert!(read.contains("theirs") && read.contains("hello"), "{read}");
    let _ = fs::remove_dir_all(root);
    Ok(())
}

#[test]
fn saving_over_hosts_that_came_with_the_workspace_loses_none() -> Result<(), Box<dyn Error>> {
    let root = dir("hosts")?;
    let db = root.join("author.sqlite");
    {
        let author = WorkspaceStore::open(&db)?;
        let mut registry = HostRegistry::default();
        registry.add_host("lab", "lab.test", 22, "me", None, None, HostSource::Manual)?;
        registry.pin_host_key("lab.test:22", "ssh-ed25519", "SHA256:theirs", 1);
        registry.save(&author, 1)?;
    }
    let copy = root.join("copy.sqlite");
    fs::copy(&db, &copy)?;
    let store = WorkspaceStore::open(copy)?;

    let mut registry = HostRegistry::load(&store)?;
    assert!(registry.hosts.is_empty(), "off until allowed");
    registry.add_host(
        "mine",
        "mine.test",
        22,
        "me",
        None,
        None,
        HostSource::Manual,
    )?;
    let refused = registry.save(&store, 2).err().ok_or("saved over them")?;
    assert!(refused.to_string().contains("allow it first"), "{refused}");
    // The host keys alone are kept too.
    assert!(store.set_kv("pinned_host_keys_v1", "{}", 3).is_err());

    for grant in store.inactive_grants()? {
        store.accept_grant(&grant.digest)?;
    }
    let mut registry = HostRegistry::load(&store)?;
    assert_eq!(registry.hosts[0].hostname, "lab.test");
    assert_eq!(registry.pinned_keys.len(), 1);
    registry.add_host(
        "mine",
        "mine.test",
        22,
        "me",
        None,
        None,
        HostSource::Manual,
    )?;
    registry.save(&store, 4)?;
    let _ = fs::remove_dir_all(root);
    Ok(())
}
