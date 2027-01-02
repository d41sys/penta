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

const PASS_ENV: &str = "PENTA_TEST_KEYFILE_PASS";
const PASS: &str = "ci-headless-vault-passphrase-99";

/// One workspace whose vault opens with [`PASS`].
struct Vaulted {
    dir: PathBuf,
}

impl Vaulted {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = unique_temp_dir(label);
        let out = run_penta(&["init", &path_str(&dir), "--scope", "127.0.0.1"], &[])?;
        assert!(out.status.success(), "init failed: {}", stderr_str(&out));
        Ok(Self { dir })
    }

    /// `protect <command> --workspace .. --keyfile-passphrase-env ..` with `args` after it.
    async fn protect(
        &self,
        command: &str,
        args: &[&str],
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let workspace = path_str(&self.dir);
        let mut all = vec!["protect"];
        all.extend(command.split(' '));
        all.extend(["--workspace", &workspace]);
        all.extend(["--keyfile-passphrase-env", PASS_ENV]);
        all.extend(args);
        run_penta_async(
            &all,
            &[(PASS_ENV, PASS), ("PENTA_TEST_VALUE", "tok-9Kd2Vn6Qz")],
        )
        .await
    }

    /// The same for a command that must work and prints JSON.
    async fn json(
        &self,
        command: &str,
        args: &[&str],
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let out = self.protect(command, args).await?;
        assert!(
            out.status.success(),
            "{command} failed: {}",
            stderr_str(&out)
        );
        Ok(serde_json::from_str(&stdout_str(&out))?)
    }

    async fn put(&self, name: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.json(
            "vault put",
            &[
                "--env",
                "prod",
                "--name",
                name,
                "--value-env",
                "PENTA_TEST_VALUE",
                "--allow-host",
                "127.0.0.1",
            ],
        )
        .await
        .map(|_| ())
    }

    #[cfg(unix)]
    fn path(&self, name: &str) -> String {
        path_str(&self.dir.join(name))
    }
}

impl Drop for Vaulted {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn assert_owner_only(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{path} is {mode:o}");
    Ok(())
}

#[tokio::test]
async fn an_audit_log_whose_end_was_cut_off_is_found() -> Result<(), Box<dyn std::error::Error>> {
    let home = crate::cli()
        .get_envs()
        .find(|(name, _)| *name == "PENTA_HOME")
        .and_then(|(_, home)| home.map(PathBuf::from))
        .ok_or("no PENTA_HOME")?;
    let anchors = || -> Vec<PathBuf> {
        fs::read_dir(home.join("audit-anchors"))
            .map(|found| found.flatten().map(|entry| entry.path()).collect())
            .unwrap_or_default()
    };
    // Other tests may have kept theirs there.
    let others = anchors();
    let ws = Vaulted::new("audit-cut")?;
    ws.put("first").await?;
    ws.put("second").await?;
    let workspace = path_str(&ws.dir);
    let verify = |more: &'static [&'static str]| {
        let mut args = vec![
            "protect",
            "vault",
            "audit-verify",
            "--workspace",
            &workspace,
        ];
        args.extend(more);
        run_penta(&args, &[])
    };
    let whole = verify(&[])?;
    assert!(whole.status.success(), "{}", stderr_str(&whole));

    let db = rusqlite::Connection::open(WorkspaceLayout::from_root(&ws.dir).db_file)?;
    let cut = db.execute(
        "DELETE FROM protection_audit_log WHERE seq = (SELECT MAX(seq) FROM protection_audit_log)",
        [],
    )?;
    assert_eq!(cut, 1);
    drop(db);

    let short = verify(&[])?;
    assert!(!short.status.success(), "{}", stdout_str(&short));
    assert!(stderr_str(&short).contains("missing or was replaced"));
    // Work that goes on after the cut does not hide it.
    ws.put("third").await?;
    assert!(!verify(&[])?.status.success());
    assert!(verify(&["--accept"])?.status.success());
    assert!(verify(&[])?.status.success());

    // What the computer keeps about the log can be damaged itself; that is said and put right.
    let own: Vec<_> = anchors()
        .into_iter()
        .filter(|anchor| !others.contains(anchor))
        .collect();
    assert_eq!(own.len(), 1);
    fs::write(&own[0], "{")?;
    assert!(stderr_str(&verify(&[])?).contains("damaged"));
    assert!(verify(&["--accept"])?.status.success());
    assert!(verify(&[])?.status.success());
    Ok(())
}

/// Leases are made and ended, and secrets revoked, with the command line while the proxy that
/// fills them in runs; its next request follows.
#[tokio::test]
async fn a_running_proxy_follows_what_other_commands_lend_and_revoke()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::several_writers::{DEADLINE, Proxy};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let target = listener.local_addr()?;
    std::thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let mut buf = [0_u8; 8192];
            let n = client.read(&mut buf).unwrap_or(0);
            let status = match String::from_utf8_lossy(&buf[..n]).contains("tok-9Kd2Vn6Qz") {
                true => "200 OK",
                false => "500 No Secret",
            };
            let answer =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = client.write_all(answer.as_bytes());
        }
    });

    let ws = Vaulted::new("lease-proxy")?;
    let host = target.to_string();
    for name in ["lent", "gone"] {
        let put = ["--env", "prod", "--name", name];
        let value = ["--value-env", "PENTA_TEST_VALUE", "--allow-host", &host];
        let args = [&put[..], &value[..], &["--allow-method", "GET"][..]].concat();
        ws.json("vault put", &args).await?;
    }
    let mut command = crate::cli();
    command
        .args(["proxy", "--listen", "127.0.0.1:0", "--workspace"])
        .arg(&ws.dir)
        .args(["--vault", "--keyfile-passphrase-env", PASS_ENV])
        .env(PASS_ENV, PASS);
    let proxy = Proxy::run(command)?;

    let file = path_str(&ws.dir.join("runner.txt"));
    let added = ws
        .json("identity add", &["--name", "runner", "--out", &file])
        .await?;
    let id = added["identity"]["client_id"].as_str().ok_or("no id")?;
    let credentials = proxy::encode_body_b64(fs::read_to_string(&file)?.trim().as_bytes());
    let ask = |name: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut client = TcpStream::connect(proxy.addr)?;
        client.set_read_timeout(Some(DEADLINE))?;
        write!(
            client,
            "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\
             Proxy-Authorization: Basic {credentials}\r\n\
             X-Key: {{{{vault:prod/{name}}}}}\r\nConnection: close\r\n\r\n"
        )?;
        let mut answer = String::new();
        client.read_to_string(&mut answer)?;
        Ok(answer.lines().next().unwrap_or_default().to_string())
    };
    let mut leases = Vec::new();
    for name in ["lent", "gone"] {
        let secret = format!("prod/{name}");
        let args = ["--identity", id, "--secret", &secret];
        leases.push(ws.json("lease grant", &args).await?);
        assert_eq!(ask(name)?, "HTTP/1.1 200 OK");
    }

    let lease = leases[0]["lease_id"].as_str().ok_or("no lease id")?;
    ws.json("lease revoke", &["--id", lease]).await?;
    assert!(!ask("lent")?.contains(" 200 "));
    let gone = ws
        .protect("vault revoke", &["--env", "prod", "--name", "gone"])
        .await?;
    assert!(gone.status.success(), "{}", stderr_str(&gone));
    assert!(!ask("gone")?.contains(" 200 "));
    Ok(())
}

/// The paths a server was asked for.
type Asked = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// An Infisical server with one secret; it keeps the path of each request. With `redirects` it
/// answers the sign-in with a redirect to itself.
async fn infisical(redirects: bool) -> Result<(String, Asked), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let server = format!("http://{}", listener.local_addr()?);
    let asked = Asked::default();
    let seen = std::sync::Arc::clone(&asked);
    let to = format!("{server}/elsewhere");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = request.split(' ').nth(1).unwrap_or_default().to_string();
            let login = path.contains("/universal-auth/login");
            if let Ok(mut seen) = seen.lock() {
                seen.push(path);
            }
            let (head, body) = if redirects {
                (format!("307 Temporary Redirect\r\nLocation: {to}"), "")
            } else if login {
                ("200 OK".to_string(), r#"{"accessToken":"short-lived"}"#)
            } else {
                (
                    "200 OK".to_string(),
                    r#"{"secrets":[{"secretKey":"stripe","secretValue":"inf-7Hq3Xw9Lm"}]}"#,
                )
            };
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 {head}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    Ok((server, asked))
}

#[tokio::test]
async fn an_infisical_import_shows_names_then_stores_and_follows_no_redirect()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = Vaulted::new("infisical")?;
    ws.put("seed").await?;
    let import = async |server: &str, yes: bool| {
        let mut args = vec![
            "--server",
            server,
            "--project",
            "p1",
            "--environment",
            "prod",
            "--client-id",
            "id-1",
            "--client-secret-env",
            "PENTA_TEST_VALUE",
        ];
        if yes {
            args.push("--yes");
        }
        ws.protect("vault import-infisical", &args).await
    };
    let stored = async || -> Result<bool, Box<dyn std::error::Error>> {
        Ok(ws
            .json("vault list", &[])
            .await?
            .to_string()
            .contains("prod/stripe"))
    };

    let (bouncing, asked) = infisical(true).await?;
    assert!(!import(&bouncing, true).await?.status.success());
    let asked = asked.lock().map_err(|_| "lock")?.clone();
    assert_eq!(asked.len(), 1, "a redirect was followed: {asked:?}");
    assert!(!stored().await?);

    let (server, _) = infisical(false).await?;
    let look = import(&server, false).await?;
    assert!(look.status.success(), "{}", stderr_str(&look));
    assert!(stdout_str(&look).contains("prod/stripe"));
    assert!(!stored().await?, "looking stored something");

    let done = import(&server, true).await?;
    assert!(done.status.success(), "{}", stderr_str(&done));
    assert!(stored().await?);
    for out in [look, done] {
        for text in [stdout_str(&out), stderr_str(&out)] {
            assert!(!text.contains("inf-7Hq3Xw9Lm") && !text.contains("tok-9Kd2Vn6Qz"));
        }
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_rotated_key_still_opens_old_files_and_a_disabled_one_opens_none()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = Vaulted::new("kms")?;
    let (plain, sealed, back) = (ws.path("plain"), ws.path("sealed"), ws.path("back"));
    fs::write(&plain, "quarterly numbers")?;
    ws.json("kms create", &["--key", "files"]).await?;
    let run = async |command: &str, args: &[&str]| -> Result<bool, Box<dyn std::error::Error>> {
        Ok(ws.protect(command, args).await?.status.success())
    };
    assert!(
        run(
            "kms encrypt",
            &["--key", "files", "--in", &plain, "--out", &sealed]
        )
        .await?
    );
    assert!(!fs::read_to_string(&sealed)?.contains("quarterly"));
    ws.json("kms rotate", &["--key", "files"]).await?;
    assert!(run("kms decrypt", &["--in", &sealed, "--out", &back]).await?);
    assert_eq!(fs::read_to_string(&back)?, "quarterly numbers");
    assert_owner_only(&back)?;
    let before = fs::read_to_string(&sealed)?;
    assert!(run("kms rewrap", &["--in", &sealed, "--out", &sealed]).await?);
    assert_ne!(fs::read_to_string(&sealed)?, before);
    assert!(run("kms decrypt", &["--in", &sealed, "--out", &back]).await?);
    ws.json("kms disable", &["--key", "files"]).await?;
    assert!(!run("kms decrypt", &["--in", &sealed, "--out", &back]).await?);

    let signature = ws.path("signature");
    ws.json("kms create", &["--key", "release", "--for", "signing"])
        .await?;
    assert!(
        run(
            "kms sign",
            &["--key", "release", "--in", &plain, "--out", &signature]
        )
        .await?
    );
    let check = ["--in", &plain, "--signature", &signature];
    assert!(run("kms verify", &check).await?);
    fs::write(&plain, "quarterly numbers, changed")?;
    assert!(!run("kms verify", &check).await?);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_certificate_is_written_for_its_owner_only_and_a_revoked_one_is_refused()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = Vaulted::new("pki")?;
    let folder = ws.path("certs");
    let issued = ws
        .json(
            "pki issue",
            &["--cn", "api.test", "--for", "server", "--out-dir", &folder],
        )
        .await?;
    let file = |name: &str| {
        issued["files"][name]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    for name in ["certificate", "private_key", "authority"] {
        assert_owner_only(&file(name))?;
    }
    assert!(!issued.to_string().contains("PRIVATE KEY"));
    let certificate = file("certificate");
    ws.json("pki verify", &["--cert", &certificate]).await?;
    let serial = issued["certificate"]["serial"]
        .as_str()
        .ok_or("no serial")?;
    ws.json("pki revoke", &["--serial", serial]).await?;
    let verify = ws.protect("pki verify", &["--cert", &certificate]).await?;
    assert!(!verify.status.success());
    let crl = ws.path("revoked.crl");
    let wrote = ws.protect("pki crl", &["--out", &crl]).await?;
    assert!(wrote.status.success(), "{}", stderr_str(&wrote));
    assert!(fs::read_to_string(&crl)?.contains("BEGIN X509 CRL"));

    // A new CA is made only when that is said, and the old one's list can still be written.
    let asked = ws.protect("pki new-ca", &[]).await?;
    assert!(!asked.status.success());
    let old = ws.json("pki list-cas", &[]).await?;
    assert_eq!(old.as_array().map(Vec::len), Some(1));
    let new = ws.json("pki new-ca", &["--yes"]).await?;
    assert_ne!(new["name"], old[0]["name"]);
    let name = old[0]["name"].as_str().ok_or("no name")?;
    let wrote = ws
        .protect("pki crl", &["--ca", name, "--out", &crl])
        .await?;
    assert!(wrote.status.success(), "{}", stderr_str(&wrote));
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
