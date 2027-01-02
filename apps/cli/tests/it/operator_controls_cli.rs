//! End-to-end CLI integration tests for Wave 4 NIST operator controls (#88):
//! 1. NIST SP 800-82 Rev. 3: `penta-cli init --passive-only` persists `passive_only_lock: true`
//!    in `penta.yaml` and blocks active `workflow race` & mutating `replay` while permitting
//!    passive `GET` replay.
//! 2. NIST SP 800-207 / CSF 2.0 PR.DS: `penta-cli protect vault put -> list -> rotate -> rollback -> revoke`
//!    persists across CLI invocations via `EncryptedFileKeySealer` with ZERO plaintext secret
//!    echoed on stdout or stderr.
//! 3. NIST CSF 2.0 DE.AE: `penta-cli protect vault audit-verify` passes on intact BLAKE3 hash chains
//!    and exits non-zero on tampered JSON.
//! 4. NIST SP 800-115: `penta-cli workflow run --resume <run_id>` resumes from SQLite checkpoints
//!    and rejects unknown or workflow-mismatched `run_id`s.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{WorkspaceLayout, WorkspaceStore, load_manifest};
use lab::start_practice_lab;
use protect::keychain::EncryptedFileKeySealer;
use protect::{AuditDecision, ProtectionAuditLog, SecretVault};
use serde_json::Value;
use workflow::{NodeExecutionStatus, WorkflowRunStatus, load_workflow_checkpoint};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-opctl-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

fn run_penta(args: &[&str], envs: &[(&str, &str)]) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = crate::cli();
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

async fn run_penta_async(
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = tokio::process::Command::from(crate::cli());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // Never the terminal the tests were started from: a question must find none.
    cmd.stdin(std::process::Stdio::null());
    Ok(cmd.output().await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn init_passive_only_persists_manifest_and_blocks_active_race_and_mutating_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let lab = start_practice_lab(0).await?;
    let ws_dir = unique_temp_dir("passive-lock");
    let ws = path_str(&ws_dir);
    let scope_host = lab.addr.to_string();

    let init_out = run_penta_async(
        &["init", &ws, "--scope", &scope_host, "--passive-only"],
        &[],
    )
    .await?;
    assert!(
        init_out.status.success(),
        "penta-cli init --passive-only failed: {}",
        stderr_str(&init_out)
    );

    let layout = WorkspaceLayout::from_root(&ws_dir);
    let raw_yaml = fs::read_to_string(&layout.config_file)?;
    assert!(
        raw_yaml.contains("passive_only_lock: true"),
        "expected passive_only_lock: true in penta.yaml, got:\n{raw_yaml}"
    );
    let manifest = load_manifest(&layout)?;
    assert!(manifest.scope.passive_only_lock);

    let target_url = format!("{}/", lab.base_url());

    // 1. Active `workflow race` (POST and GET) must be blocked by workspace passive_only_lock
    let race_post = run_penta_async(
        &[
            "workflow",
            "race",
            "--workspace",
            &ws,
            "--method",
            "POST",
            "--url",
            &target_url,
            "--count",
            "3",
        ],
        &[],
    )
    .await?;
    assert!(
        !race_post.status.success(),
        "expected workflow race POST to fail under passive_only_lock"
    );
    assert!(
        stderr_str(&race_post).contains("passive_only_lock"),
        "expected passive_only_lock denial reason, got: {}",
        stderr_str(&race_post)
    );

    let race_get = run_penta_async(
        &[
            "workflow",
            "race",
            "--workspace",
            &ws,
            "--method",
            "GET",
            "--url",
            &target_url,
            "--count",
            "3",
        ],
        &[],
    )
    .await?;
    assert!(
        !race_get.status.success(),
        "expected workflow race GET to fail under passive_only_lock"
    );
    assert!(
        stderr_str(&race_get).contains("passive_only_lock"),
        "expected passive_only_lock denial reason on race GET, got: {}",
        stderr_str(&race_get)
    );

    // 2. Mutating `replay --method POST` must be blocked by workspace passive_only_lock
    let replay_post = run_penta_async(
        &[
            "replay",
            "--workspace",
            &ws,
            "--method",
            "POST",
            "--url",
            &target_url,
            "--body",
            "mutation=1",
        ],
        &[],
    )
    .await?;
    assert!(
        !replay_post.status.success(),
        "expected mutating replay POST to fail under passive_only_lock"
    );
    assert!(
        stderr_str(&replay_post).contains("passive_only_lock"),
        "expected passive_only_lock denial reason on replay POST, got: {}",
        stderr_str(&replay_post)
    );

    // 3. Passive `replay --method GET` against the same scoped lab target must succeed
    let replay_get = run_penta_async(
        &[
            "replay",
            "--workspace",
            &ws,
            "--method",
            "GET",
            "--url",
            &target_url,
        ],
        &[],
    )
    .await?;
    assert!(
        replay_get.status.success(),
        "expected passive GET replay to succeed, stderr: {}",
        stderr_str(&replay_get)
    );
    assert!(stdout_str(&replay_get).contains("HTTP 200"));

    lab.shutdown();
    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn init_again_turns_the_lock_on_and_a_run_it_blocks_fails() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let ws_dir = dir.path().join("ws");
    let ws = path_str(&ws_dir);
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let no_host = run_penta(&["init", &ws, "--scope", "https://a.test/"], &[])?;
    assert!(!no_host.status.success());
    assert!(
        run_penta(&["init", &ws, "--scope", "a.test"], &[])?
            .status
            .success()
    );
    assert!(!load_manifest(&layout)?.scope.passive_only_lock);

    let workflow = ws_dir.join("active.yaml");
    fs::write(
        &workflow,
        r#"
apiVersion: penta/workflow/v1
id: cli-active
name: Active
suite: app-web
mode: deterministic
standards: []
summary: One active step
safety:
  max_risk: active
cleanup_hook: noop
nodes:
  - id: active
    kind: verify_poc
    title: Active
    risk: active
"#,
    )?;
    let workflow = path_str(&workflow);
    let run = [
        "workflow",
        "run",
        "--workspace",
        &ws,
        "--workflow",
        &workflow,
    ];
    let unlocked = run_penta(&run, &[])?;
    assert!(unlocked.status.success(), "{}", stderr_str(&unlocked));

    let more = run_penta(&["init", &ws, "--scope", "b.test"], &[])?;
    assert!(!more.status.success());
    assert!(
        stderr_str(&more).contains("b.test"),
        "{}",
        stderr_str(&more)
    );

    let again = run_penta(&["init", &ws, "--passive-only"], &[])?;
    assert!(again.status.success(), "{}", stderr_str(&again));
    assert!(stdout_str(&again).contains("passive_only_lock=true"));
    let scope = load_manifest(&layout)?.scope;
    assert!(scope.passive_only_lock);
    assert_eq!(scope.allow, ["a.test"]);
    // It stays on, and is said to be.
    let plain = run_penta(&["init", &ws], &[])?;
    assert!(stdout_str(&plain).contains("passive_only_lock=true"));

    let locked = run_penta(&run, &[])?;
    assert!(!locked.status.success());
    assert!(
        stderr_str(&locked).contains("passive_only_lock active"),
        "{}",
        stderr_str(&locked)
    );

    // A host a person wrote in penta.yaml that names none is told of.
    let mut scope = load_manifest(&layout)?.scope;
    scope.deny = vec!["ads.test:https".to_string()];
    domain::set_manifest_scope(&layout, &scope)?;
    let shown = stdout_str(&run_penta(&["scope", "show", "--workspace", &ws], &[])?);
    assert!(shown.contains("Not working: 'ads.test:https'"), "{shown}");
    let doctor = run_penta(&["doctor", "--workspace", &ws], &[])?;
    assert!(!doctor.status.success());
    assert!(stdout_str(&doctor).contains("ads.test:https"));
    Ok(())
}

#[test]
fn protect_vault_put_list_rotate_rollback_revoke_persists_with_zero_plaintext_echo()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("vault-cli");
    let ws = path_str(&ws_dir);
    let pass_env = "PENTA_TEST_KEYFILE_PASS";
    let pass_val = "ci-headless-vault-passphrase-99";
    let val_env = "PENTA_TEST_SECRET_VAL";
    let secret_v1 = "sk_live_v1_never_echo_this_plaintext_987654";
    let secret_v2 = "sk_live_v2_rotated_never_echo_plaintext_123456";

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"], &[])?;
    assert!(
        init_out.status.success(),
        "init failed: {}",
        stderr_str(&init_out)
    );

    // 1. PUT v1
    let put_out = run_penta(
        &[
            "protect",
            "vault",
            "put",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
            "--env",
            "staging",
            "--name",
            "api_token",
            "--value-env",
            val_env,
            "--allow-host",
            "api.example.com",
            "--allow-method",
            "GET",
            "--allow-method",
            "POST",
            "--allow-path",
            "/v1/",
            "--max-uses",
            "5",
        ],
        &[(pass_env, pass_val), (val_env, secret_v1)],
    )?;
    assert!(
        put_out.status.success(),
        "vault put failed: {}",
        stderr_str(&put_out)
    );
    let put_stdout = stdout_str(&put_out);
    let put_stderr = stderr_str(&put_out);
    assert!(
        !put_stdout.contains(secret_v1),
        "plaintext leaked on stdout"
    );
    assert!(
        !put_stderr.contains(secret_v1),
        "plaintext leaked on stderr"
    );
    assert!(
        !put_stdout.contains(pass_val),
        "passphrase leaked on stdout"
    );

    let put_json: Value = serde_json::from_str(&put_stdout)?;
    assert_eq!(put_json["key"], "staging/api_token");
    assert_eq!(put_json["version"], 1);
    assert_eq!(put_json["handle"], "{{vault:staging/api_token}}");
    let fp_v1 = put_json["fingerprint"]
        .as_str()
        .ok_or("missing fingerprint")?
        .to_string();
    assert!(fp_v1.starts_with("blake3:"));

    let keyfile = ws_dir.join(".penta-vault.key.enc");
    assert!(keyfile.exists(), "expected sealed keyfile on disk");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&keyfile)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. LIST in a separate CLI process
    let list_out = run_penta(
        &[
            "protect",
            "vault",
            "list",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
        ],
        &[(pass_env, pass_val)],
    )?;
    assert!(
        list_out.status.success(),
        "vault list failed: {}",
        stderr_str(&list_out)
    );
    let list_stdout = stdout_str(&list_out);
    assert!(!list_stdout.contains(secret_v1));
    let list_json: Value = serde_json::from_str(&list_stdout)?;
    let arr = list_json.as_array().ok_or("expected JSON array")?;
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["key"], "staging/api_token");
    assert_eq!(arr[0]["active_version"], 1);
    assert_eq!(arr[0]["version_count"], 1);
    assert_eq!(arr[0]["revoked"], false);
    assert_eq!(arr[0]["use_count"], 0);
    assert_eq!(arr[0]["allowed_hosts"][0], "api.example.com");

    // 3. ROTATE to v2
    let rot_out = run_penta(
        &[
            "protect",
            "vault",
            "rotate",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
            "--env",
            "staging",
            "--name",
            "api_token",
            "--value-env",
            val_env,
        ],
        &[(pass_env, pass_val), (val_env, secret_v2)],
    )?;
    assert!(
        rot_out.status.success(),
        "vault rotate failed: {}",
        stderr_str(&rot_out)
    );
    let rot_stdout = stdout_str(&rot_out);
    assert!(!rot_stdout.contains(secret_v1));
    assert!(!rot_stdout.contains(secret_v2));
    let rot_json: Value = serde_json::from_str(&rot_stdout)?;
    assert_eq!(rot_json["version"], 2);
    assert_eq!(rot_json["version_count"], 2);
    assert_ne!(rot_json["fingerprint"].as_str(), Some(fp_v1.as_str()));

    // Verify encrypted persistence in SQLite unseals to v2 and preserves AccessBundle
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let manifest = load_manifest(&layout)?;
    let store = WorkspaceStore::open(&layout.db_file)?;
    let sealer = EncryptedFileKeySealer::new(&keyfile, pass_val.to_string().into())?;
    let loaded_v2 = SecretVault::load_or_create_with_sealer(&manifest.name, &sealer, &store)?;
    assert_eq!(
        loaded_v2.unseal_active("staging/api_token")?.as_str(),
        secret_v2
    );
    let rec_v2 = loaded_v2
        .get_record("staging/api_token")
        .ok_or("record missing")?;
    assert_eq!(rec_v2.bundle.allowed_hosts, vec!["api.example.com"]);
    assert_eq!(rec_v2.bundle.max_uses, Some(5));

    // 4. ROLLBACK to v1
    let rb_out = run_penta(
        &[
            "protect",
            "vault",
            "rollback",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
            "--env",
            "staging",
            "--name",
            "api_token",
            "--version",
            "1",
        ],
        &[(pass_env, pass_val)],
    )?;
    assert!(
        rb_out.status.success(),
        "vault rollback failed: {}",
        stderr_str(&rb_out)
    );
    let rb_stdout = stdout_str(&rb_out);
    assert!(!rb_stdout.contains(secret_v1));
    assert!(!rb_stdout.contains(secret_v2));
    let rb_json: Value = serde_json::from_str(&rb_stdout)?;
    assert_eq!(rb_json["version"], 1);
    assert_eq!(rb_json["version_count"], 2);
    assert_eq!(rb_json["fingerprint"].as_str(), Some(fp_v1.as_str()));

    let loaded_rb = SecretVault::load_or_create_with_sealer(&manifest.name, &sealer, &store)?;
    assert_eq!(
        loaded_rb.unseal_active("staging/api_token")?.as_str(),
        secret_v1
    );

    // 5. REVOKE and confirm persistence via LIST
    let rev_out = run_penta(
        &[
            "protect",
            "vault",
            "revoke",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
            "--env",
            "staging",
            "--name",
            "api_token",
        ],
        &[(pass_env, pass_val)],
    )?;
    assert!(
        rev_out.status.success(),
        "vault revoke failed: {}",
        stderr_str(&rev_out)
    );
    let rev_json: Value = serde_json::from_str(&stdout_str(&rev_out))?;
    assert_eq!(rev_json["revoked"], true);

    let list_after = run_penta(
        &[
            "protect",
            "vault",
            "list",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
        ],
        &[(pass_env, pass_val)],
    )?;
    assert!(list_after.status.success());
    let list_after_stdout = stdout_str(&list_after);
    assert!(!list_after_stdout.contains(secret_v1));
    assert!(!list_after_stdout.contains(secret_v2));
    let list_after_json: Value = serde_json::from_str(&list_after_stdout)?;
    assert_eq!(list_after_json[0]["revoked"], true);
    assert_eq!(list_after_json[0]["active_version"], 1);
    assert_eq!(list_after_json[0]["version_count"], 2);

    // 6. Wrong passphrase must fail closed
    let bad_pass = run_penta(
        &[
            "protect",
            "vault",
            "list",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
        ],
        &[(pass_env, "wrong-passphrase")],
    )?;
    assert!(
        !bad_pass.status.success(),
        "wrong passphrase must fail decryption"
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn protect_vault_audit_verify_passes_intact_and_fails_on_tampered_chain()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("audit-verify");
    let ws = path_str(&ws_dir);
    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"], &[])?;
    assert!(init_out.status.success());

    let log = ProtectionAuditLog::new();
    log.record(
        "operator",
        "vault_put",
        "staging/api_token",
        AuditDecision::Allowed,
        "stored v1",
    );
    log.record(
        "operator",
        "vault_rotate",
        "staging/api_token",
        AuditDecision::Rotated,
        "rotated to v2",
    );
    log.record(
        "agent",
        "vault_inject",
        "staging/api_token",
        AuditDecision::Blocked,
        "host mismatch",
    );

    let valid_path = ws_dir.join("audit-valid.json");
    let mut entries = log.snapshot();
    fs::write(&valid_path, serde_json::to_string_pretty(&entries)?)?;

    let valid_str = path_str(&valid_path);
    let ok_out = run_penta(
        &[
            "protect",
            "vault",
            "audit-verify",
            "--workspace",
            &ws,
            "--file",
            &valid_str,
        ],
        &[],
    )?;
    assert!(
        ok_out.status.success(),
        "valid audit chain should verify: {}",
        stderr_str(&ok_out)
    );
    let ok_json: Value = serde_json::from_str(&stdout_str(&ok_out))?;
    assert_eq!(ok_json["verified"], true);
    assert_eq!(ok_json["entry_count"], 3);

    // Tamper with a middle entry and verify CLI exits non-zero
    entries[1].detail = "silently forged detail".to_string();
    let tampered_path = ws_dir.join("audit-tampered.json");
    fs::write(&tampered_path, serde_json::to_string_pretty(&entries)?)?;
    let tampered_str = path_str(&tampered_path);

    let bad_out = run_penta(
        &[
            "protect",
            "vault",
            "audit-verify",
            "--workspace",
            &ws,
            "--file",
            &tampered_str,
        ],
        &[],
    )?;
    assert!(
        !bad_out.status.success(),
        "tampered audit chain must exit non-zero"
    );
    assert!(
        stderr_str(&bad_out).contains("tampering"),
        "expected tampering error, got: {}",
        stderr_str(&bad_out)
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn workflow_run_resume_continues_from_sqlite_checkpoint_and_rejects_bad_run_id()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("wf-resume");
    let ws = path_str(&ws_dir);
    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"], &[])?;
    assert!(init_out.status.success());

    let resumable_yaml = r#"
apiVersion: penta/workflow/v1
id: cli-resume-test
name: CLI Resume Checkpoint Test
suite: app-web
mode: hybrid
standards:
  - NIST SP 800-115
summary: Pauses at approval gate and resumes from SQLite checkpoint
safety:
  passive_only_lock: false
  max_risk: active
  max_agent_turns: 4
  require_cleanup: true
cleanup_hook: revoke_test_leases
nodes:
  - id: lock
    kind: policy_lock
    title: Lock Scope
    risk: passive
    next: [gate]
  - id: gate
    kind: approval_gate
    title: Operator Approval Gate
    risk: passive
    next: [export]
  - id: export
    kind: export_report
    title: Export Redacted Report
    risk: passive
    next: []
"#;
    let other_yaml = r#"
apiVersion: penta/workflow/v1
id: cli-other-workflow
name: Other Workflow
suite: app-web
mode: deterministic
standards:
  - NIST SP 800-115
summary: Different workflow ID for mismatch check
safety:
  passive_only_lock: false
  max_risk: passive
  max_agent_turns: 1
  require_cleanup: true
cleanup_hook: noop
nodes:
  - id: lock
    kind: policy_lock
    title: Lock Scope
    risk: passive
    next: []
"#;

    let wf_path = ws_dir.join("resumable.yaml");
    let other_path = ws_dir.join("other.yaml");
    fs::write(&wf_path, resumable_yaml)?;
    fs::write(&other_path, other_yaml)?;
    let wf_str = path_str(&wf_path);
    let other_str = path_str(&other_path);

    // 1. First run pauses at ApprovalGate and checkpoints to SQLite
    let run1 = run_penta(
        &["workflow", "run", "--workspace", &ws, "--workflow", &wf_str],
        &[],
    )?;
    assert!(
        run1.status.success(),
        "initial workflow run failed: {}",
        stderr_str(&run1)
    );
    let run1_stdout = stdout_str(&run1);
    assert!(
        run1_stdout.contains("WaitingApproval"),
        "expected WaitingApproval in stdout: {run1_stdout}"
    );
    let run_id = run1_stdout
        .split("run_id=")
        .nth(1)
        .and_then(|s| s.split(')').next())
        .ok_or("missing run_id in workflow run output")?
        .to_string();

    let layout = WorkspaceLayout::from_root(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let ckpt1 = load_workflow_checkpoint(&store, &run_id)?
        .ok_or("expected persisted checkpoint in SQLite")?;
    assert_eq!(ckpt1.status, WorkflowRunStatus::WaitingApproval);
    assert_eq!(ckpt1.pending_approval_node.as_deref(), Some("gate"));
    assert_eq!(
        ckpt1.node_records.get("lock").map(|r| r.status),
        Some(NodeExecutionStatus::Completed)
    );

    // 2. Reject unknown run_id
    let bad_unknown = run_penta(
        &[
            "workflow",
            "run",
            "--workspace",
            &ws,
            "--workflow",
            &wf_str,
            "--resume",
            "wf-nonexistent-999",
        ],
        &[],
    )?;
    assert!(
        !bad_unknown.status.success(),
        "unknown --resume run_id must fail"
    );
    assert!(
        stderr_str(&bad_unknown).contains("not found"),
        "expected not found error, got: {}",
        stderr_str(&bad_unknown)
    );

    // 3. Reject mismatched workflow_id
    let bad_mismatch = run_penta(
        &[
            "workflow",
            "run",
            "--workspace",
            &ws,
            "--workflow",
            &other_str,
            "--resume",
            &run_id,
        ],
        &[],
    )?;
    assert!(
        !bad_mismatch.status.success(),
        "mismatched workflow_id on --resume must fail"
    );
    assert!(
        stderr_str(&bad_mismatch).contains("belongs to workflow"),
        "expected workflow mismatch error, got: {}",
        stderr_str(&bad_mismatch)
    );

    // 4. Resume with --resume <run_id> --approve gate -> completes cleanly
    let run2 = run_penta(
        &[
            "workflow",
            "run",
            "--workspace",
            &ws,
            "--workflow",
            &wf_str,
            "--resume",
            &run_id,
            "--approve",
            "gate",
        ],
        &[],
    )?;
    assert!(
        run2.status.success(),
        "resumed workflow run failed: {}",
        stderr_str(&run2)
    );
    let run2_stdout = stdout_str(&run2);
    assert!(run2_stdout.contains(&format!("run_id={run_id}")));
    assert!(run2_stdout.contains("Completed"));
    assert!(run2_stdout.contains("cleanup=true"));

    let ckpt2 = load_workflow_checkpoint(&store, &run_id)?
        .ok_or("expected updated checkpoint in SQLite")?;
    assert_eq!(ckpt2.run_id, run_id);
    assert_eq!(ckpt2.status, WorkflowRunStatus::Completed);
    assert!(ckpt2.cleanup_executed);
    assert_eq!(
        ckpt2.node_records.get("gate").map(|r| r.status),
        Some(NodeExecutionStatus::Completed)
    );
    assert_eq!(
        ckpt2.node_records.get("export").map(|r| r.status),
        Some(NodeExecutionStatus::Completed)
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn protect_vault_does_not_create_a_key_for_a_workspace_with_sealed_secrets()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("vault-cli-orphan");
    let ws = path_str(&ws_dir);
    let (pass_env, pass_val) = ("PENTA_TEST_KEYFILE_PASS", "ci-headless-vault-passphrase-99");
    let val_env = "PENTA_TEST_SECRET_VAL";
    let init = run_penta(&["init", &ws, "--scope", "127.0.0.1"], &[])?;
    assert!(init.status.success(), "init failed: {}", stderr_str(&init));
    let put = run_penta(
        &[
            "protect",
            "vault",
            "put",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
            "--env",
            "staging",
            "--name",
            "tok",
            "--value-env",
            val_env,
        ],
        &[(pass_env, pass_val), (val_env, "orphan-secret-value-1")],
    )?;
    assert!(put.status.success(), "put failed: {}", stderr_str(&put));

    // The key file is somewhere else (here: gone): opening must not mint a new one.
    let keyfile = ws_dir.join(".penta-vault.key.enc");
    fs::remove_file(&keyfile)?;
    let list = run_penta(
        &[
            "protect",
            "vault",
            "list",
            "--workspace",
            &ws,
            "--keyfile-passphrase-env",
            pass_env,
        ],
        &[(pass_env, pass_val)],
    )?;
    assert!(!list.status.success());
    assert!(
        stderr_str(&list).contains("no master key was found"),
        "stderr: {}",
        stderr_str(&list)
    );
    assert!(!keyfile.exists(), "a new key file must not be created");
    Ok(())
}

/// `penta-cli scope`: a scope signed for later stops `replay` of its own host, one for now lets
/// it through, and a file changed after it was signed is not taken over. With nobody to ask, no
/// new key is trusted and no signed scope is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_scope_is_imported_by_its_key_and_holds_replay_to_its_dates()
-> Result<(), Box<dyn std::error::Error>> {
    let lab = start_practice_lab(0).await?;
    let dir = tempfile::tempdir()?;
    let at = |name: &str| path_str(&dir.path().join(name));
    let (ws, other_ws, key) = (at("ws"), at("other-ws"), at("signer.key"));
    let host = lab.addr.to_string();
    let url = format!("http://{host}/");
    let ok = |out: &Output| {
        assert!(out.status.success(), "{}", stderr_str(out));
    };

    for ws in [&ws, &other_ws] {
        ok(&run_penta_async(&["init", ws, "--scope", "other.example"], &[]).await?);
    }
    let made = run_penta_async(&["scope", "new-key", "--out", &key], &[]).await?;
    ok(&made);
    let seed = fs::read_to_string(&key)?;
    assert!(!stdout_str(&made).contains(seed.trim()) && !stderr_str(&made).contains(seed.trim()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(&key)?.permissions().mode() & 0o077, 0);
    }
    for (file, from, until) in [
        ("later.json", "2090-01-01T00:00:00Z", "2091-01-01T00:00:00Z"),
        ("now.json", "2020-01-01T00:00:00Z", "2091-01-01T00:00:00Z"),
    ] {
        let out = at(file);
        ok(&run_penta_async(
            &[
                "scope",
                "sign",
                "--key-file",
                &key,
                "--engagement",
                "ENG-1",
                "--issuer",
                "Shop",
                "--from",
                from,
                "--until",
                until,
                "--allow",
                &host,
                "--loopback-lab",
                "--out",
                &out,
            ],
            &[],
        )
        .await?);
    }
    let signed: Value = serde_json::from_str(&fs::read_to_string(at("now.json"))?)?;
    let public_key = signed["public_key"].as_str().ok_or("no public key")?;
    let changed = fs::read_to_string(at("later.json"))?.replace("ENG-1", "ENG-2");
    fs::write(at("changed.json"), changed)?;

    let import = async |ws: &str, file: &str, trust: bool| {
        let file = at(file);
        let mut args = vec!["scope", "import", &file, "--workspace", ws];
        if trust {
            args.extend(["--trust-key", public_key]);
        }
        run_penta_async(&args, &[]).await
    };
    let replay = async |ws: &str| {
        run_penta_async(
            &[
                "replay",
                "--workspace",
                ws,
                "--method",
                "GET",
                "--url",
                &url,
            ],
            &[],
        )
        .await
    };

    // Nobody trusts the key yet, and there is no terminal to ask at.
    assert!(!import(&ws, "later.json", false).await?.status.success());
    assert!(!import(&ws, "later.json", true).await?.status.success());
    assert!(!import(&ws, "changed.json", true).await?.status.success());

    // As after a yes at the terminal.
    let home = crate::cli()
        .get_envs()
        .find_map(|(name, value)| (name == "PENTA_HOME").then_some(value?.to_owned()))
        .ok_or("no PENTA_HOME")?;
    let signers = Path::new(&home).join("scope-signers.json");
    assert!(!signers.exists(), "the key was not trusted without a yes");
    fs::write(
        &signers,
        serde_json::json!([{ "public_key": public_key, "name": "Shop" }]).to_string(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&signers, fs::Permissions::from_mode(0o600))?;
    }
    assert!(!import(&ws, "changed.json", false).await?.status.success());
    assert!(
        !replay(&ws).await?.status.success(),
        "other.example is still the scope"
    );

    ok(&import(&ws, "later.json", false).await?);
    let refused = replay(&ws).await?;
    assert!(!refused.status.success());
    assert!(
        stderr_str(&refused).contains("2090-01-01"),
        "{}",
        stderr_str(&refused)
    );

    let replaced = import(&ws, "now.json", false).await?;
    assert!(!replaced.status.success(), "replacing one is asked");
    assert!(!replay(&ws).await?.status.success());

    // What a person denied stays denied, and the import says so.
    let layout = WorkspaceLayout::from_root(&other_ws);
    let mut scope = load_manifest(&layout)?.scope;
    scope.deny = vec!["pay.example".to_string()];
    domain::set_manifest_scope(&layout, &scope)?;
    let imported = import(&other_ws, "now.json", false).await?;
    ok(&imported);
    assert!(stdout_str(&imported).contains("pay.example"));
    assert_eq!(load_manifest(&layout)?.scope.deny, ["pay.example"]);
    ok(&replay(&other_ws).await?);
    Ok(())
}
