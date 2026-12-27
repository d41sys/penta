//! Opengrep (or Semgrep) as an optional second engine. A button starts it through the
//! sandbox with no network and only the rules the reviewer has here (`--config <file>`, never
//! a registry). Its SARIF report is read by the same importer as any other, so its results are
//! bounded and confined to the folder the same way.

use std::path::{Path, PathBuf};

use domain::review::{Engine, MAX_SARIF_BYTES, SarifImport, parse_sarif};
use policy::{SandboxBackend, SandboxProfile, detect_sandbox_backend, run_sandboxed_command};
use weft::Strings;

/// The longest the tool may run.
pub(super) const TIMEOUT_SECS: u64 = 300;
/// The most of its report that is kept: the importer's own limit, with room for its framing.
pub(super) const MAX_OUTPUT_BYTES: usize = MAX_SARIF_BYTES + 1024 * 1024;
/// The longest rule text that is run.
pub(super) const MAX_RULES_BYTES: usize = 256 * 1024;

/// The tools that are looked for, in order.
pub(super) const TOOLS: [&str; 2] = ["opengrep", "semgrep"];

/// The tool to run: the first of [`TOOLS`] on the search path.
pub(super) fn find() -> Option<(String, PathBuf)> {
    TOOLS.iter().find_map(|name| {
        crate::panes::tools::find_on_path(name).map(|path| ((*name).to_string(), path))
    })
}

/// What the tool may not read, besides the credential stores the sandbox always denies: this
/// workspace's data folder (unless the folder under review holds it) and the places in the home
/// folder that keep keys and tokens. Everything else, the folder under review included, can be
/// read; the tool can write only where the sandbox lets any process write, and has no network.
pub(super) fn denied_folders(root: &Path, data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut deny = Vec::new();
    if let Some(d) = data_dir
        && !root.starts_with(d)
    {
        deny.push(d.to_path_buf());
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.is_absolute()
    {
        for p in [
            ".penta",
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config/gcloud",
            ".azure",
        ] {
            let dir = home.join(p);
            if !root.starts_with(&dir) {
                deny.push(dir);
            }
        }
    }
    deny
}

/// An OS sandbox must be in force: without one the tool is not run (no quiet downgrade).
pub(super) fn require_os_sandbox(backend: SandboxBackend, words: &Strings) -> Result<(), String> {
    match backend {
        SandboxBackend::RestrictedSubprocess => {
            Err(words.get("code.opengrep.no_sandbox").to_string())
        }
        _ => Ok(()),
    }
}

/// How the tool runs: in `root`, with no network, bounded in time and output.
pub(super) fn profile(root: &Path, deny_read: &[PathBuf]) -> SandboxProfile {
    let mut p = SandboxProfile::for_workspace(root.to_path_buf(), None);
    p.allow_network = false;
    p.use_os_sandbox = true;
    p.deny_read = deny_read.to_vec();
    p.timeout_secs = TIMEOUT_SECS;
    p.max_output_bytes = MAX_OUTPUT_BYTES;
    p
}

/// The command line: SARIF out, no metrics, no version check, the one local rule file, the
/// folder as it is the working directory.
pub(super) fn args(rules: &Path) -> Vec<String> {
    vec![
        "scan".to_string(),
        "--sarif".to_string(),
        "--metrics=off".to_string(),
        "--disable-version-check".to_string(),
        "--quiet".to_string(),
        "--config".to_string(),
        rules.display().to_string(),
        ".".to_string(),
    ]
}

/// Runs `program` over `root` with `rules_yaml` and reads its report.
pub(super) async fn run(
    program: &Path,
    root: &Path,
    rules_yaml: &str,
    deny_read: &[PathBuf],
    words: &Strings,
) -> Result<SarifImport, String> {
    require_os_sandbox(detect_sandbox_backend(true), words)?;
    if rules_yaml.trim().is_empty() {
        return Err(words.get("code.opengrep.empty_rule").to_string());
    }
    if rules_yaml.len() > MAX_RULES_BYTES {
        return Err(words.format(
            "code.opengrep.rule_big",
            &[
                ("kib", &(rules_yaml.len() / 1024)),
                ("max", &(MAX_RULES_BYTES / 1024)),
            ],
        ));
    }
    let failed = |key: &str, e: std::io::Error| words.format(key, &[("e", &e)]);
    let dir = tempfile::tempdir().map_err(|e| failed("code.opengrep.no_rule_dir", e))?;
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, rules_yaml).map_err(|e| failed("code.opengrep.rule_unwritten", e))?;
    let outcome = run_sandboxed_command(
        &program.display().to_string(),
        &args(&rules),
        &profile(root, deny_read),
    )
    .await
    .map_err(|e| {
        words.format(
            "code.opengrep.did_not_run",
            &[("program", &program.display()), ("e", &e)],
        )
    })?;
    require_os_sandbox(outcome.backend, words)?;
    if outcome.truncated {
        return Err(words.get("code.opengrep.cut").to_string());
    }
    // 0 is a clean run, 1 a run that found something under `--error`; anything else failed.
    if !matches!(outcome.exit_code, 0 | 1) {
        let why: String = outcome.stderr.trim().chars().take(400).collect();
        return Err(words.format(
            "code.opengrep.stopped",
            &[
                ("program", &program.display()),
                ("status", &outcome.exit_code),
                ("why", &why),
            ],
        ));
    }
    let mut import = parse_sarif(&outcome.stdout, Some(root)).map_err(|e| e.to_string())?;
    for f in &mut import.findings {
        f.engine = Engine::Opengrep;
        domain::review::qualify_fingerprint("opengrep", f);
    }
    Ok(import)
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_tool(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("fake-opengrep");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    const RULE: &str = "rules:\n  - id: demo\n    pattern: foo()\n    message: demo\n    languages: [python]\n    severity: ERROR\n";

    #[test]
    fn no_os_sandbox_means_no_run_and_the_denied_folders_are_the_data_and_the_secrets() {
        assert!(
            require_os_sandbox(SandboxBackend::RestrictedSubprocess, &crate::i18n::words())
                .is_err()
        );
        assert!(require_os_sandbox(SandboxBackend::MacOsSeatbelt, &crate::i18n::words()).is_ok());
        let deny = denied_folders(Path::new("/work/repo"), Some(Path::new("/data/w")));
        assert!(deny.contains(&PathBuf::from("/data/w")));
        // A review of the data folder itself would be blind if it were denied.
        let deny = denied_folders(Path::new("/data/w/sub"), Some(Path::new("/data/w")));
        assert!(!deny.contains(&PathBuf::from("/data/w")));
        assert!(deny.iter().all(|p| p.is_absolute()));
    }

    #[test]
    fn the_profile_has_no_network_and_the_command_line_names_only_a_local_rule_file() {
        let p = profile(Path::new("/tmp/x"), &[PathBuf::from("/tmp/data")]);
        assert_eq!(p.deny_read, vec![PathBuf::from("/tmp/data")]);
        assert!(!p.allow_network);
        assert!(p.use_os_sandbox);
        assert!(p.timeout_secs <= TIMEOUT_SECS);
        let a = args(Path::new("/tmp/r/rules.yaml"));
        assert!(a.contains(&"--sarif".to_string()));
        assert!(a.contains(&"--metrics=off".to_string()));
        assert!(
            !a.iter()
                .any(|x| x == "auto" || x.starts_with("p/") || x.starts_with("http"))
        );
        let at = a.iter().position(|x| x == "--config").unwrap();
        assert_eq!(a[at + 1], "/tmp/r/rules.yaml");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tool_report_becomes_opengrep_findings_at_the_reported_place() {
        let tmp = tempfile::tempdir().unwrap();
        let sarif = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[]}},"results":[{"ruleId":"demo","level":"error","message":{"text":"demo"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":3,"startColumn":5,"endLine":3,"endColumn":10}}}]}]}]}"#;
        let tool = fake_tool(tmp.path(), &format!("cat <<'EOF'\n{sarif}\nEOF"));
        let got = run(&tool, tmp.path(), RULE, &[], &crate::i18n::words())
            .await
            .unwrap();
        assert_eq!(got.findings.len(), 1);
        let f = &got.findings[0];
        assert_eq!((f.file.as_str(), f.line, f.col), ("app.py", 3, 5));
        assert_eq!(f.engine, Engine::Opengrep);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_tool_and_an_unreadable_report_are_errors_not_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let failing = fake_tool(tmp.path(), "echo boom >&2\nexit 7");
        let err = run(&failing, tmp.path(), RULE, &[], &crate::i18n::words())
            .await
            .unwrap_err();
        assert!(err.contains("status 7") && err.contains("boom"), "{err}");
        let junk = fake_tool(tmp.path(), "echo not json");
        assert!(
            run(&junk, tmp.path(), RULE, &[], &crate::i18n::words())
                .await
                .is_err()
        );
        assert!(
            run(&junk, tmp.path(), "  ", &[], &crate::i18n::words())
                .await
                .is_err()
        );
        let huge = "x".repeat(MAX_RULES_BYTES + 1);
        assert!(
            run(&junk, tmp.path(), &huge, &[], &crate::i18n::words())
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_tool_is_started_with_no_registry_config() {
        let tmp = tempfile::tempdir().unwrap();
        // The report's message echoes the arguments the tool was started with.
        let echo = r#"cat <<EOF
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep"}},"results":[{"ruleId":"args","message":{"text":"$*"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]}]}]}
EOF"#;
        let tool = fake_tool(tmp.path(), echo);
        let got = run(&tool, tmp.path(), RULE, &[], &crate::i18n::words())
            .await
            .unwrap();
        let said = &got.findings[0].message;
        // Word by word: the rule file's random folder name may itself hold `p/`.
        let words: Vec<&str> = said.split_whitespace().collect();
        assert!(words.contains(&"--sarif"), "{said}");
        let configs: Vec<&str> = words
            .windows(2)
            .filter(|w| w[0] == "--config")
            .map(|w| w[1])
            .collect();
        assert!(
            matches!(configs[..], [c] if c.starts_with('/') && c.ends_with("/rules.yaml")),
            "{said}"
        );
        assert!(
            !words.iter().any(|w| *w == "auto"
                || w.starts_with("p/")
                || w.starts_with("http")
                || w.starts_with("--config=")),
            "{said}"
        );
    }
}
