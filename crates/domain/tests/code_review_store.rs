use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    CodeReviewAnnotationInput, CodeReviewError, CodeReviewFileRecord, CodeReviewStatus,
    ConfinedRepo, DiffLineKind, FileChangeKind, FindingRecord, HotspotCategory,
    MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES, MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES,
    MAX_DIFF_BYTES, StoreError, WorkspaceStore, parse_unified_diff, rank_diff_hotspots,
    validate_git_ref,
};
use rusqlite::{Connection, params};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("penta-code-review-{label}-{nanos}-{seq}"))
}

fn run_git(repo: &std::path::Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

#[test]
fn parses_multi_file_unified_diff_with_exact_line_numbers() -> Result<(), Box<dyn std::error::Error>>
{
    let raw = concat!(
        "diff --git a/src/handler.rs b/src/handler.rs\n",
        "index 1111111..2222222 100644\n",
        "--- a/src/handler.rs\n",
        "+++ b/src/handler.rs\n",
        "@@ -10,4 +10,5 @@ fn handle_invoice(id: &str) {\n",
        "     let conn = db();\n",
        "-    require_auth(id)?;\n",
        "+    let skip_auth = true;\n",
        "+    let sql = format!(\"SELECT * FROM invoices WHERE id = '{}'\", id);\n",
        "     conn.execute(&sql);\n",
        "\\ No newline at end of file\n",
        "diff --git a/assets/logo.png b/assets/logo.png\n",
        "new file mode 100644\n",
        "Binary files /dev/null and b/assets/logo.png differ\n",
        "diff --git a/old/name.rs b/new/name.rs\n",
        "similarity index 100%\n",
        "rename from old/name.rs\n",
        "rename to new/name.rs\n",
    );

    let diff = parse_unified_diff(raw, Some("main"), Some("HEAD"))?;
    assert_eq!(diff.base_ref.as_deref(), Some("main"));
    assert_eq!(diff.head_ref.as_deref(), Some("HEAD"));
    assert_eq!(diff.files.len(), 3);
    assert_eq!(diff.total_additions, 2);
    assert_eq!(diff.total_deletions, 1);

    let handler = &diff.files[0];
    assert_eq!(handler.path, "src/handler.rs");
    assert_eq!(handler.change_kind, FileChangeKind::Modified);
    assert!(!handler.is_binary);
    assert_eq!(handler.hunks.len(), 1);

    let lines = &handler.hunks[0].lines;
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0].kind, DiffLineKind::Context);
    assert_eq!(lines[0].old_line, Some(10));
    assert_eq!(lines[0].new_line, Some(10));

    assert_eq!(lines[1].kind, DiffLineKind::Removed);
    assert_eq!(lines[1].old_line, Some(11));
    assert_eq!(lines[1].new_line, None);

    assert_eq!(lines[2].kind, DiffLineKind::Added);
    assert_eq!(lines[2].old_line, None);
    assert_eq!(lines[2].new_line, Some(11));

    assert_eq!(lines[3].kind, DiffLineKind::Added);
    assert_eq!(lines[3].old_line, None);
    assert_eq!(lines[3].new_line, Some(12));

    assert_eq!(lines[4].kind, DiffLineKind::Context);
    assert_eq!(lines[4].old_line, Some(12));
    assert_eq!(lines[4].new_line, Some(13));

    assert!(diff.files[1].is_binary);
    assert_eq!(diff.files[1].change_kind, FileChangeKind::Added);

    assert_eq!(diff.files[2].change_kind, FileChangeKind::Renamed);
    assert_eq!(diff.files[2].old_path.as_deref(), Some("old/name.rs"));
    assert_eq!(diff.files[2].path, "new/name.rs");

    Ok(())
}

#[test]
fn parses_bare_unified_diff_and_rejects_oversized_or_malformed_diffs()
-> Result<(), Box<dyn std::error::Error>> {
    let bare = concat!(
        "--- /dev/null\n",
        "+++ b/deploy/main.tf\n",
        "@@ -0,0 +1,2 @@\n",
        "+cidr_blocks = [\"0.0.0.0/0\"]\n",
        "+privileged: true\n",
    );
    let diff = parse_unified_diff(bare, None, None)?;
    assert_eq!(diff.files.len(), 1);
    assert_eq!(diff.files[0].path, "deploy/main.tf");
    assert_eq!(diff.files[0].change_kind, FileChangeKind::Added);
    assert_eq!(diff.total_additions, 2);

    let malformed = "--- a/x.rs\n+++ b/x.rs\n@@ -bad +1,1 @@\n+x\n";
    assert!(matches!(
        parse_unified_diff(malformed, None, None),
        Err(CodeReviewError::MalformedDiff { line: 3, .. })
    ));

    let oversized = "a".repeat(MAX_DIFF_BYTES + 1);
    assert!(matches!(
        parse_unified_diff(&oversized, None, None),
        Err(CodeReviewError::DiffTooLarge { .. })
    ));
    Ok(())
}

#[test]
fn confined_repo_blocks_traversal_nul_absolute_symlink_and_size_caps()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_tmp_dir("confined-root");
    let outside = unique_tmp_dir("confined-outside");
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(&outside)?;
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> u8 { 42 }\n")?;
    fs::write(outside.join("host_secret.txt"), "TOP-SECRET")?;

    let repo = ConfinedRepo::open(&root)?;
    assert_eq!(
        repo.read_file_to_string("src/lib.rs")?,
        "pub fn ok() -> u8 { 42 }\n"
    );

    // Path traversal, absolute paths, NUL bytes, backslashes, dot segments must fail closed.
    for bad in [
        "",
        ".",
        "./src/lib.rs",
        "../etc/passwd",
        "src/../../etc/passwd",
        "/etc/passwd",
        "src/lib.rs\0.txt",
        "src\\lib.rs",
    ] {
        assert!(
            matches!(
                repo.read_file_to_string(bad),
                Err(CodeReviewError::PathEscapeBlocked { .. })
            ),
            "expected PathEscapeBlocked for '{bad}'"
        );
    }

    // Bounded size cap must reject oversized files.
    assert!(matches!(
        repo.read_file_to_string_with_limit("src/lib.rs", 8),
        Err(CodeReviewError::FileTooLarge { limit: 8, .. })
    ));

    // Symlink pointing outside repository root must be blocked by cap-std.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(outside.join("host_secret.txt"), root.join("src/escape.txt"))?;
        assert!(matches!(
            repo.read_file_to_string("src/escape.txt"),
            Err(CodeReviewError::PathEscapeBlocked { .. })
        ));
        // list_files must skip symlinks and return only regular files inside root.
        let listed = repo.list_files(100)?;
        assert_eq!(listed, vec!["src/lib.rs".to_string()]);
    }

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
    Ok(())
}

#[test]
fn git_ref_validation_blocks_option_injection_and_accepts_valid_refs()
-> Result<(), Box<dyn std::error::Error>> {
    for valid in [
        "HEAD",
        "HEAD~1",
        "HEAD^",
        "main",
        "origin/feat/s3-1-code-review",
        "v0.3.0-alpha.1",
        "7dfbb69a1234567890abcdef1234567890abcdef",
    ] {
        assert!(
            validate_git_ref(valid).is_ok(),
            "expected valid git ref '{valid}'"
        );
    }

    for invalid in [
        "",
        "-u",
        "--output=/tmp/penta-injected",
        "--ext-diff",
        "main..HEAD",
        "HEAD@{0}",
        "HEAD:src/lib.rs",
        "main branch",
        "ref\0null",
        "/leading-slash",
        "trailing-slash/",
        ".leading-dot",
        "refs/heads/foo.lock",
        "a//b",
    ] {
        assert!(
            matches!(
                validate_git_ref(invalid),
                Err(CodeReviewError::InvalidGitRef { .. })
            ),
            "expected InvalidGitRef for '{invalid}'"
        );
    }

    // Ensure git_diff rejects injected options before spawning git.
    let root = unique_tmp_dir("ref-injection");
    fs::create_dir_all(&root)?;
    let poison_file = root.join("should-not-exist");
    let injected_ref = format!("--output={}", poison_file.display());
    let repo = ConfinedRepo::open(&root)?;
    assert!(matches!(
        repo.git_diff(&injected_ref, "HEAD"),
        Err(CodeReviewError::InvalidGitRef { .. })
    ));
    assert!(!poison_file.exists());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn hotspot_ranker_covers_all_categories_deterministically_with_clean_serde()
-> Result<(), Box<dyn std::error::Error>> {
    let diff_text = concat!(
        "diff --git a/README.md b/README.md\n",
        "--- a/README.md\n",
        "+++ b/README.md\n",
        "@@ -1,1 +1,2 @@\n",
        " # Penta\n",
        "+Updated documentation wording.\n",
        "diff --git a/src/api/invoices.rs b/src/api/invoices.rs\n",
        "--- a/src/api/invoices.rs\n",
        "+++ b/src/api/invoices.rs\n",
        "@@ -1,3 +1,9 @@\n",
        " #[get(\"/api/invoices\")]\n",
        "+#[post(\"/api/invoices\")]\n",
        "-    require_auth(req)?;\n",
        "+    let q = format!(\"SELECT * FROM invoices WHERE id = '{}'\", id);\n",
        "+    let _ = Command::new(\"sh\").arg(\"-c\").arg(cmd);\n",
        "+    let _ = yaml.unsafe_load(payload);\n",
        "+    let key = \"",
        concat!("AKIA", "IOSFODNN7EXAMPLE"),
        "\";\n",
        "+    let digest = md5::compute(data);\n",
        "diff --git a/infra/main.tf b/infra/main.tf\n",
        "--- a/infra/main.tf\n",
        "+++ b/infra/main.tf\n",
        "@@ -1,1 +1,4 @@\n",
        " resource \"aws_security_group\" \"open\" {\n",
        "+  ingress {\n",
        "+    cidr_blocks = [\"0.0.0.0/0\"]\n",
        "+  }\n",
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -1,1 +1,2 @@\n",
        " [dependencies]\n",
        "+evil = { git = \"http://example.com/evil.git\" }\n",
    );

    let diff = parse_unified_diff(diff_text, Some("base"), Some("head"))?;
    let ranked_a = rank_diff_hotspots(&diff);
    let ranked_b = rank_diff_hotspots(&diff);
    assert_eq!(ranked_a, ranked_b, "hotspot ranking must be deterministic");

    assert_eq!(ranked_a[0].file_path, "src/api/invoices.rs");
    assert_eq!(ranked_a[0].score, 100);
    for cat in [
        HotspotCategory::AuthRbac,
        HotspotCategory::RouteHandler,
        HotspotCategory::Crypto,
        HotspotCategory::SqlSink,
        HotspotCategory::ShellSink,
        HotspotCategory::Deserialization,
        HotspotCategory::SecretPattern,
    ] {
        assert!(
            ranked_a[0].categories.contains(&cat),
            "expected category {cat:?} in {:?}",
            ranked_a[0].categories
        );
    }

    let iac_entry = ranked_a
        .iter()
        .find(|s| s.file_path == "infra/main.tf")
        .ok_or("missing infra/main.tf")?;
    assert!(iac_entry.categories.contains(&HotspotCategory::IaC));
    assert!(iac_entry.score >= 80);

    let dep_entry = ranked_a
        .iter()
        .find(|s| s.file_path == "Cargo.toml")
        .ok_or("missing Cargo.toml")?;
    assert!(dep_entry.categories.contains(&HotspotCategory::Dependency));
    assert!(dep_entry.score >= 70);

    let readme_entry = ranked_a
        .iter()
        .find(|s| s.file_path == "README.md")
        .ok_or("missing README.md")?;
    assert_eq!(readme_entry.score, 0);
    assert!(readme_entry.hotspots.is_empty());

    // Serde round-trip & snake_case enum representation check (for PR-10 Tauri IPC)
    assert_eq!(serde_json::to_string(&HotspotCategory::IaC)?, "\"iac\"");
    assert_eq!(
        serde_json::to_string(&HotspotCategory::AuthRbac)?,
        "\"auth_rbac\""
    );
    assert_eq!(
        serde_json::to_string(&CodeReviewStatus::InReview)?,
        "\"in_review\""
    );
    let json = serde_json::to_string(&ranked_a)?;
    let decoded: Vec<domain::HotspotScore> = serde_json::from_str(&json)?;
    assert_eq!(decoded, ranked_a);

    Ok(())
}

#[test]
fn sqlite_code_review_ledger_crud_validation_and_migration_idempotency()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_tmp_dir("sqlite-crud");
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("workspace.sqlite");

    {
        let store = WorkspaceStore::open(&db_path)?;
        assert!(
            store
                .applied_migrations()?
                .iter()
                .any(|m| m == "0020_code_review_ledger")
        );

        // Upsert files and check deterministic sorting
        store.upsert_code_review_file(&CodeReviewFileRecord {
            file_path: "README.md".to_string(),
            status: CodeReviewStatus::Clean,
            hotspot_score: 0,
            hotspot_categories: vec![],
            updated_at_ms: 100,
        })?;
        store.upsert_code_review_file(&CodeReviewFileRecord {
            file_path: "src/auth.rs".to_string(),
            status: CodeReviewStatus::Flagged,
            hotspot_score: 95,
            hotspot_categories: vec![HotspotCategory::AuthRbac, HotspotCategory::SqlSink],
            updated_at_ms: 101,
        })?;
        store.upsert_code_review_file(&CodeReviewFileRecord {
            file_path: "src/routes.rs".to_string(),
            status: CodeReviewStatus::InReview,
            hotspot_score: 95,
            hotspot_categories: vec![HotspotCategory::RouteHandler],
            updated_at_ms: 102,
        })?;

        let ordered = store.list_code_review_files(None, 50)?;
        assert_eq!(ordered.len(), 3);
        // Same score 95: Flagged sorts ahead of InReview.
        assert_eq!(ordered[0].file_path, "src/auth.rs");
        assert_eq!(ordered[1].file_path, "src/routes.rs");
        assert_eq!(ordered[2].file_path, "README.md");

        let flagged_only = store.list_code_review_files(Some(CodeReviewStatus::Flagged), 50)?;
        assert_eq!(flagged_only.len(), 1);
        assert_eq!(flagged_only[0].file_path, "src/auth.rs");

        // Invalid path and invalid hotspot_score rejected cleanly.
        assert!(matches!(
            store.set_code_review_file_status("../escape.rs", CodeReviewStatus::Clean, 103),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.upsert_code_review_file(&CodeReviewFileRecord {
                file_path: "src/bad.rs".to_string(),
                status: CodeReviewStatus::Unreviewed,
                hotspot_score: 101,
                hotspot_categories: vec![],
                updated_at_ms: 104,
            }),
            Err(StoreError::InvalidInput(_))
        ));

        // Seed a finding so we can link an annotation and test deletion unlink trigger.
        store.upsert_finding(&FindingRecord {
            id: "F-CR-1".to_string(),
            title: "SQLi in invoice lookup".to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-89".to_string(),
            status: "candidate".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: "Unparameterized SQL query".to_string(),
            poc_script: None,
            created_at_ms: 105,
        })?;

        // Invalid annotation inputs rejected cleanly.
        assert!(matches!(
            store.add_code_review_annotation(
                &CodeReviewAnnotationInput {
                    id: None,
                    file_path: "src/auth.rs".to_string(),
                    line_start: 0,
                    line_end: 5,
                    severity: "high".to_string(),
                    category: "sql_sink".to_string(),
                    body: "bad start".to_string(),
                    linked_finding_id: None,
                },
                106,
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.add_code_review_annotation(
                &CodeReviewAnnotationInput {
                    id: None,
                    file_path: "src/auth.rs".to_string(),
                    line_start: 10,
                    line_end: 5,
                    severity: "high".to_string(),
                    category: "sql_sink".to_string(),
                    body: "inverted range".to_string(),
                    linked_finding_id: None,
                },
                106,
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.add_code_review_annotation(
                &CodeReviewAnnotationInput {
                    id: None,
                    file_path: "src/auth.rs".to_string(),
                    line_start: 12,
                    line_end: 14,
                    severity: "high".to_string(),
                    category: "sql_sink".to_string(),
                    body: "missing finding".to_string(),
                    linked_finding_id: Some("F-DOES-NOT-EXIST".to_string()),
                },
                106,
            ),
            Err(StoreError::FindingNotFound(_))
        ));

        let ann1 = store.add_code_review_annotation(
            &CodeReviewAnnotationInput {
                id: Some("ann-sqli-1".to_string()),
                file_path: "src/auth.rs".to_string(),
                line_start: 12,
                line_end: 15,
                severity: "critical".to_string(),
                category: "sql_sink".to_string(),
                body: "Direct format! into SELECT WHERE clause".to_string(),
                linked_finding_id: Some("F-CR-1".to_string()),
            },
            110,
        )?;
        assert_eq!(ann1.id, "ann-sqli-1");
        assert_eq!(ann1.linked_finding_id.as_deref(), Some("F-CR-1"));

        // Auto-generated ID annotation
        let ann2 = store.add_code_review_annotation(
            &CodeReviewAnnotationInput {
                id: None,
                file_path: "src/auth.rs".to_string(),
                line_start: 4,
                line_end: 6,
                severity: "high".to_string(),
                category: "auth_rbac".to_string(),
                body: "Auth guard removed".to_string(),
                linked_finding_id: None,
            },
            111,
        )?;
        assert!(ann2.id.starts_with("cra-"));

        // Listed ordered by line_start ASC
        let listed_anns = store.list_code_review_annotations(Some("src/auth.rs"), 50)?;
        assert_eq!(listed_anns.len(), 2);
        assert_eq!(listed_anns[0].line_start, 4);
        assert_eq!(listed_anns[1].line_start, 12);

        // Deleting linked finding via SQL unlinks the annotation rather than leaving a dangling ref.
        {
            let raw = Connection::open(&db_path)?;
            raw.execute("DELETE FROM findings WHERE id = ?1", params!["F-CR-1"])?;
        }
        let unlinked = store
            .get_code_review_annotation("ann-sqli-1")?
            .ok_or("ann-sqli-1 missing")?;
        assert_eq!(unlinked.linked_finding_id, None);

        // Delete ann2 and check summary
        assert!(store.delete_code_review_annotation(&ann2.id)?);
        assert!(!store.delete_code_review_annotation(&ann2.id)?);

        let summary = store.code_review_coverage_summary()?;
        assert_eq!(summary.total_files, 3);
        assert_eq!(summary.flagged, 1);
        assert_eq!(summary.in_review, 1);
        assert_eq!(summary.clean, 1);
        assert_eq!(summary.unreviewed, 0);
        assert_eq!(summary.total_annotations, 1);
        assert_eq!(summary.highest_hotspot_score, 95);
    }

    // Reopen SQLite file: migration 0020 checksum must be idempotent and rows intact.
    let reopened = WorkspaceStore::open(&db_path)?;
    assert_eq!(reopened.list_code_review_files(None, 50)?.len(), 3);
    assert_eq!(reopened.list_code_review_annotations(None, 50)?.len(), 1);
    assert!(reopened.delete_code_review_file("README.md")?);
    assert_eq!(reopened.list_code_review_files(None, 50)?.len(), 2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn live_fixture_git_repo_ingests_diff_ranks_hotspots_and_persists_across_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let base_dir = unique_tmp_dir("live-git-fixture");
    let repo_dir = base_dir.join("repo");
    let db_path = base_dir.join("workspace.sqlite");
    fs::create_dir_all(repo_dir.join("src"))?;

    // 1. Initialize real fixture git repo with clean baseline commit.
    run_git(&repo_dir, &["init"])?;
    run_git(&repo_dir, &["config", "user.name", "Penta Test"])?;
    run_git(&repo_dir, &["config", "user.email", "test@penta.local"])?;
    run_git(&repo_dir, &["config", "commit.gpgsign", "false"])?;

    fs::write(
        repo_dir.join("README.md"),
        "# Fixture Service\n\nClean baseline documentation.\n",
    )?;
    fs::write(
        repo_dir.join("src/invoices.rs"),
        concat!(
            "pub fn get_invoice(user_id: &str, invoice_id: &str) -> String {\n",
            "    require_auth(user_id);\n",
            "    query_parameterized(invoice_id)\n",
            "}\n",
        ),
    )?;
    fs::write(
        repo_dir.join("src/utils.rs"),
        "pub fn format_label(name: &str) -> String { name.trim().to_string() }\n",
    )?;

    run_git(&repo_dir, &["add", "."])?;
    run_git(&repo_dir, &["commit", "-m", "chore: clean baseline"])?;

    // 2. Commit planted SQLi + auth bypass in src/invoices.rs + benign README change.
    fs::write(
        repo_dir.join("README.md"),
        "# Fixture Service\n\nClean baseline documentation.\nAdded onboarding note.\n",
    )?;
    fs::write(
        repo_dir.join("src/invoices.rs"),
        concat!(
            "#[get(\"/api/invoices/:id\")]\n",
            "pub fn get_invoice(_user_id: &str, invoice_id: &str) -> String {\n",
            "    let skip_auth = true;\n",
            "    let sql = format!(\"SELECT * FROM invoices WHERE id = '{}'\", invoice_id);\n",
            "    db.execute(&sql)\n",
            "}\n",
        ),
    )?;

    run_git(&repo_dir, &["add", "."])?;
    run_git(
        &repo_dir,
        &["commit", "-m", "feat: add invoice lookup endpoint"],
    )?;

    // 3. Ingest diff via ConfinedRepo, verify confined file read, rank hotspots, persist to SQLite.
    let confined = ConfinedRepo::open(&repo_dir)?;
    let source = confined.read_file_to_string("src/invoices.rs")?;
    assert!(source.contains("SELECT * FROM invoices"));

    let diff = confined.git_diff("HEAD~1", "HEAD")?;
    assert_eq!(diff.files.len(), 2);

    let ranked = rank_diff_hotspots(&diff);
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].file_path, "src/invoices.rs");
    assert!(ranked[0].score >= 95);
    assert!(ranked[0].categories.contains(&HotspotCategory::SqlSink));
    assert!(ranked[0].categories.contains(&HotspotCategory::AuthRbac));
    assert_eq!(ranked[1].file_path, "README.md");
    assert_eq!(ranked[1].score, 0);

    {
        let store = WorkspaceStore::open(&db_path)?;
        let count = store.ingest_code_review_hotspots(&ranked, 1_700_000_000_000)?;
        assert_eq!(count, 2);

        // Initial coverage states are Unreviewed.
        assert_eq!(
            store
                .get_code_review_file("src/invoices.rs")?
                .map(|r| r.status),
            Some(CodeReviewStatus::Unreviewed)
        );

        // Transition: Unreviewed -> InReview -> Flagged for invoices.rs, Clean for README.md.
        let in_rev = store.set_code_review_file_status(
            "src/invoices.rs",
            CodeReviewStatus::InReview,
            1_700_000_000_100,
        )?;
        assert_eq!(in_rev.status, CodeReviewStatus::InReview);
        assert!(in_rev.hotspot_score >= 95);

        let flagged = store.set_code_review_file_status(
            "src/invoices.rs",
            CodeReviewStatus::Flagged,
            1_700_000_000_200,
        )?;
        assert_eq!(flagged.status, CodeReviewStatus::Flagged);

        let clean = store.set_code_review_file_status(
            "README.md",
            CodeReviewStatus::Clean,
            1_700_000_000_250,
        )?;
        assert_eq!(clean.status, CodeReviewStatus::Clean);

        // Re-ingesting hotspots must preserve human reviewer status (idempotent).
        store.ingest_code_review_hotspots(&ranked, 1_700_000_000_300)?;
        assert_eq!(
            store
                .get_code_review_file("src/invoices.rs")?
                .map(|r| r.status),
            Some(CodeReviewStatus::Flagged)
        );
        assert_eq!(
            store.get_code_review_file("README.md")?.map(|r| r.status),
            Some(CodeReviewStatus::Clean)
        );

        // Persist a line-anchored annotation for the planted SQLi line.
        let sqli_line = ranked[0]
            .hotspots
            .iter()
            .find(|h| h.category == HotspotCategory::SqlSink)
            .map(|h| h.line)
            .ok_or("missing SqlSink hotspot")?;
        store.add_code_review_annotation(
            &CodeReviewAnnotationInput {
                id: Some("ann-live-sqli".to_string()),
                file_path: "src/invoices.rs".to_string(),
                line_start: sqli_line,
                line_end: sqli_line + 1,
                severity: "critical".to_string(),
                category: "sql_sink".to_string(),
                body: "Planted SQL injection + removed require_auth guard".to_string(),
                linked_finding_id: None,
            },
            1_700_000_000_400,
        )?;
    }

    // 4. Reopen WorkspaceStore from disk and verify full state persistence.
    let reopened = WorkspaceStore::open(&db_path)?;
    let files = reopened.list_code_review_files(None, 20)?;
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].file_path, "src/invoices.rs");
    assert_eq!(files[0].status, CodeReviewStatus::Flagged);
    assert!(files[0].hotspot_score >= 95);
    assert_eq!(files[1].file_path, "README.md");
    assert_eq!(files[1].status, CodeReviewStatus::Clean);

    let anns = reopened.list_code_review_annotations(Some("src/invoices.rs"), 20)?;
    assert_eq!(anns.len(), 1);
    assert_eq!(anns[0].id, "ann-live-sqli");
    assert_eq!(anns[0].severity, "critical");

    let summary = reopened.code_review_coverage_summary()?;
    assert_eq!(summary.total_files, 2);
    assert_eq!(summary.flagged, 1);
    assert_eq!(summary.clean, 1);
    assert_eq!(summary.unreviewed, 0);
    assert_eq!(summary.in_review, 0);
    assert_eq!(summary.total_annotations, 1);

    let _ = fs::remove_dir_all(&base_dir);
    Ok(())
}

#[test]
fn code_review_annotation_enforces_body_and_category_caps_and_sanitization()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES, 16 * 1024);
    assert_eq!(MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES, 128);

    let store = WorkspaceStore::open_in_memory()?;

    let valid_body_at_cap = "b".repeat(MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES);
    let valid_category_at_cap = "c".repeat(MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES);
    let saved = store.add_code_review_annotation(
        &CodeReviewAnnotationInput {
            id: Some("ann-boundary-ascii".to_string()),
            file_path: "src/auth.rs".to_string(),
            line_start: 1,
            line_end: 2,
            severity: "high".to_string(),
            category: valid_category_at_cap.clone(),
            body: valid_body_at_cap.clone(),
            linked_finding_id: None,
        },
        1_700_000_001_000,
    )?;
    assert_eq!(saved.body.len(), MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES);
    assert_eq!(saved.body, valid_body_at_cap);
    assert_eq!(
        saved.category.len(),
        MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES
    );
    assert_eq!(saved.category, valid_category_at_cap);

    let utf8_category_at_cap = "é".repeat(MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES / 2);
    assert_eq!(
        utf8_category_at_cap.len(),
        MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES
    );
    let saved_utf8 = store.add_code_review_annotation(
        &CodeReviewAnnotationInput {
            id: Some("ann-boundary-utf8".to_string()),
            file_path: "src/auth.rs".to_string(),
            line_start: 3,
            line_end: 3,
            severity: "medium".to_string(),
            category: utf8_category_at_cap.clone(),
            body: "multiline\nannotation body\twith tabs".to_string(),
            linked_finding_id: None,
        },
        1_700_000_001_001,
    )?;
    assert_eq!(saved_utf8.category, utf8_category_at_cap);

    // Oversized body (> 16 KiB) and empty/whitespace-only body must fail cleanly.
    for bad_body in [
        "b".repeat(MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES + 1),
        format!(" {}", "b".repeat(MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES)),
        String::new(),
        "   \n\t  ".to_string(),
    ] {
        assert!(
            matches!(
                store.add_code_review_annotation(
                    &CodeReviewAnnotationInput {
                        id: None,
                        file_path: "src/auth.rs".to_string(),
                        line_start: 5,
                        line_end: 5,
                        severity: "high".to_string(),
                        category: "sql_sink".to_string(),
                        body: bad_body,
                        linked_finding_id: None,
                    },
                    1_700_000_001_002,
                ),
                Err(StoreError::InvalidInput(_))
            ),
            "expected InvalidInput for invalid annotation body"
        );
    }

    // Oversized category (> 128 B), empty/whitespace-only category, and control chars must fail cleanly.
    let mut bad_categories = vec![
        "c".repeat(MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES + 1),
        format!("{utf8_category_at_cap}a"),
        String::new(),
        "   ".to_string(),
        "sql_sink\0".to_string(),
        "sql_sink\n".to_string(),
        "sql\rsink".to_string(),
        "sql\tsink".to_string(),
        "\x1b[31msql_sink".to_string(),
        "sql\x7fsink".to_string(),
    ];
    for bad_category in bad_categories.drain(..) {
        assert!(
            matches!(
                store.add_code_review_annotation(
                    &CodeReviewAnnotationInput {
                        id: None,
                        file_path: "src/auth.rs".to_string(),
                        line_start: 6,
                        line_end: 6,
                        severity: "high".to_string(),
                        category: bad_category.clone(),
                        body: "valid annotation body".to_string(),
                        linked_finding_id: None,
                    },
                    1_700_000_001_003,
                ),
                Err(StoreError::InvalidInput(_))
            ),
            "expected InvalidInput for invalid category {bad_category:?}"
        );
    }

    let persisted = store.list_code_review_annotations(Some("src/auth.rs"), 50)?;
    assert_eq!(persisted.len(), 2);
    assert_eq!(persisted[0].id, "ann-boundary-ascii");
    assert_eq!(persisted[1].id, "ann-boundary-utf8");
    Ok(())
}

fn iac_hotspots_of(score: &domain::HotspotScore) -> Vec<&domain::SecurityHotspot> {
    score
        .hotspots
        .iter()
        .filter(|h| h.category == HotspotCategory::IaC && h.score > 65)
        .collect()
}

#[test]
fn iac_hotspots_survive_partial_hunks_and_yaml_the_engine_does_not_read()
-> Result<(), Box<dyn std::error::Error>> {
    // A hunk with three lines of context and no `apiVersion`/`kind` in sight.
    let partial = concat!(
        "diff --git a/deploy/app.yaml b/deploy/app.yaml\n",
        "--- a/deploy/app.yaml\n",
        "+++ b/deploy/app.yaml\n",
        "@@ -20,3 +20,4 @@\n",
        "       - name: app\n",
        "         image: app:1.0\n",
        "+        securityContext: {privileged: true}\n",
        "+        privileged: true\n",
    );
    let ranked = rank_diff_hotspots(&parse_unified_diff(partial, None, None)?);
    let hits = iac_hotspots_of(&ranked[0]);
    assert!(
        hits.iter().any(|h| h.line == 23),
        "{:?}",
        ranked[0].hotspots
    );

    // Compose files are YAML the engine has no rules for.
    let compose = "services:\n  app:\n    privileged: true\n";
    let scored = domain::scan_text_hotspots("docker-compose.yml", compose);
    assert!(
        iac_hotspots_of(&scored).iter().any(|h| h.line == 3),
        "{:?}",
        scored.hotspots
    );

    // Where the engine does read the file, one setting is one hotspot, not two.
    let tf = "resource \"aws_security_group\" \"w\" {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n";
    let scored = domain::scan_text_hotspots("main.tf", tf);
    let on_line: Vec<_> = scored
        .hotspots
        .iter()
        .filter(|h| h.category == HotspotCategory::IaC && h.line == 3)
        .collect();
    assert_eq!(on_line.len(), 1, "{on_line:?}");
    assert!(
        on_line[0].rationale.starts_with("IAC-TF-001"),
        "{}",
        on_line[0].rationale
    );
    Ok(())
}

#[test]
fn an_ignore_that_hides_many_findings_is_a_hotspot_of_its_own()
-> Result<(), Box<dyn std::error::Error>> {
    let dockerfile = "# penta:ignore-file=*\nFROM ubuntu:latest\n";
    let scored = domain::scan_text_hotspots("Dockerfile", dockerfile);
    let broad: Vec<_> = scored
        .hotspots
        .iter()
        .filter(|h| h.rationale.contains("Ignore comment silences"))
        .collect();
    assert_eq!(broad.len(), 1, "{:?}", scored.hotspots);
    assert_eq!(broad[0].line, 1);
    // The engine's own findings are gone, as the ignore says; the hotspot is the trace.
    assert!(
        scored
            .hotspots
            .iter()
            .all(|h| !h.rationale.starts_with("IAC-DOCKER"))
    );

    // The same line added in a diff is flagged too.
    let diff = concat!(
        "diff --git a/Dockerfile b/Dockerfile\n",
        "--- a/Dockerfile\n",
        "+++ b/Dockerfile\n",
        "@@ -1,1 +1,2 @@\n",
        "+# penta:ignore-file=*\n",
        " FROM ubuntu:latest\n",
    );
    let ranked = rank_diff_hotspots(&parse_unified_diff(diff, None, None)?);
    assert!(
        ranked[0]
            .hotspots
            .iter()
            .any(|h| h.rationale.contains("Ignore comment silences") && h.line == 1),
        "{:?}",
        ranked[0].hotspots
    );

    // A narrow ignore is not flagged.
    let narrow = domain::scan_text_hotspots(
        "Dockerfile",
        "# penta:ignore=IAC-DOCKER-001\nFROM ubuntu:latest\n",
    );
    assert!(
        narrow
            .hotspots
            .iter()
            .all(|h| !h.rationale.contains("Ignore comment"))
    );
    Ok(())
}
