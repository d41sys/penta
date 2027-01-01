//! Tier 3 external tools and skills: manifest fields, typed argv, the host runner end to end
//! with a fake tool, output collection and the ingest converters, and Git/skill installs.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use plugins::{
    GitSource, LicenseClass, ParamValue, PluginManifest, RunDirs, RunLimits, RunnerError,
    classify_license, collect_outputs, finding_candidates_to_sarif, installer, parse_asset_records,
    plan_host_action, render_action_argv, resolve_plugin_env, run_host_plan,
};
use policy::{OutputStream, ScopePolicy, StreamedOutcome};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

type TestResult = Result<(), Box<dyn Error>>;

fn temp_workspace(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("penta-ext-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(std::fs::canonicalize(dir)?)
}

fn example(id: &str) -> Result<PluginManifest, Box<dyn Error>> {
    Ok(PluginManifest::load_from_dir(repo_root().join("examples/plugins").join(id))?.0)
}

fn parse(yaml: &str) -> Result<PluginManifest, String> {
    let m: PluginManifest = serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())?;
    m.validate().map_err(|e| e.to_string())?;
    Ok(m)
}

const BASE: &str = r#"
apiVersion: penta/v1
id: fake
name: Fake tool
version: 1.0.0
summary: A fake tool used by the tests.
license: MIT
risk: passive
guide: GUIDE.md
"#;

fn tier3(runtime_and_rest: &str) -> String {
    format!("{BASE}{runtime_and_rest}")
}

const FAKE_RUNTIME: &str = r#"
runtime:
  tier: 3
  network: none
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/fake-tool"]
env:
  FAKE_TOKEN:
    from: vault
    required: true
  FAKE_MODE:
    from: literal
    value: strict
actions:
  - name: scan
    description: Scan a host.
    risk: passive
    args_template: ["--target", "{{target}}", "{{verbose}}", "{{tags}}", "--label={{label}}", "--out", "{{run_dir}}"]
    params:
      target: { type: host, required: true, scope_checked: true }
      verbose: { type: bool, flag: "-v" }
      tags: { type: list, flag: "--tag" }
      label: { type: string }
    outputs:
      - { path_glob: "out/*.json", format: json, ingest_as: finding_candidate }
      - { path_glob: "out/accounts.jsonl", format: jsonl, ingest_as: asset_identity }
      - { path_glob: "out/report.md", format: md, ingest_as: artifact }
"#;

#[test]
fn licence_expressions_classify_by_their_most_permissive_or_strictest_part() -> TestResult {
    assert_eq!(classify_license("MIT"), LicenseClass::Permissive);
    assert_eq!(classify_license("Apache-2.0"), LicenseClass::Permissive);
    assert_eq!(classify_license("AGPL-3.0-only"), LicenseClass::Copyleft);
    assert_eq!(
        classify_license("CC-BY-NC-SA-4.0"),
        LicenseClass::NonCommercial
    );
    assert_eq!(
        classify_license("MIT OR GPL-3.0-only"),
        LicenseClass::Permissive
    );
    assert_eq!(
        classify_license("MIT AND AGPL-3.0-only"),
        LicenseClass::Copyleft
    );
    assert_eq!(classify_license("NOASSERTION"), LicenseClass::Unknown);
    assert_eq!(classify_license(""), LicenseClass::Unknown);
    assert_eq!(classify_license("MIT\nOR GPL"), LicenseClass::Unknown);
    Ok(())
}

#[test]
fn requirements_parse_and_reject_unknown_tools_and_junk() -> TestResult {
    use plugins::{RequiredTool, Requirement};
    let node = Requirement::parse("node>=22")?;
    assert_eq!(node.tool, RequiredTool::Node);
    assert_eq!(node.min, Some((22, 0)));
    assert_eq!(Requirement::parse("python>=3.9")?.min, Some((3, 9)));
    assert_eq!(Requirement::parse("docker")?.min, None);
    for bad in [
        "rust",
        "node>=",
        "node>=abc",
        "node>=22;rm -rf",
        "node <= 3",
        "docker>=1 2",
    ] {
        assert!(Requirement::parse(bad).is_err(), "{bad} must be rejected");
    }
    Ok(())
}

#[test]
fn hostile_manifest_values_are_rejected() -> TestResult {
    let ok = tier3(FAKE_RUNTIME);
    parse(&ok)?;
    let cases: &[(&str, &str)] = &[
        (
            r#"command: ["{{plugin_dir}}/fake-tool"]"#,
            r#"command: ["sh", "-c"]"#,
        ),
        (
            r#"command: ["{{plugin_dir}}/fake-tool"]"#,
            r#"command: ["/usr/bin/env"]"#,
        ),
        (
            r#"command: ["{{plugin_dir}}/fake-tool"]"#,
            r#"command: ["{{plugin_dir}}/../../bin/x"]"#,
        ),
        (
            r#"command: ["{{plugin_dir}}/fake-tool"]"#,
            r#"command: ["{{home}}/x"]"#,
        ),
        ("FAKE_TOKEN:", "LD_PRELOAD:"),
        ("FAKE_TOKEN:", "PATH:"),
        ("value: strict", "value: \"a\\nb\""),
        (r#""out/*.json""#, r#""../escape/*.json""#),
        (r#""out/*.json""#, r#""/etc/*""#),
        ("ingest_as: asset_identity", "ingest_as: asset_bogus"),
        ("ingest_as: artifact", "ingest_as: shell"),
        (
            "format: md, ingest_as: artifact",
            "format: pdf, ingest_as: finding_candidate",
        ),
        (
            "verbose: { type: bool, flag: \"-v\" }",
            "verbose: { type: bool }",
        ),
        (
            "verbose: { type: bool, flag: \"-v\" }",
            "verbose: { type: bool, flag: \"-v\", scope_checked: true }",
        ),
        (
            "verbose: { type: bool, flag: \"-v\" }",
            "verbose: { type: bool, flag: \"-v; rm\" }",
        ),
        (
            "tags: { type: list, flag: \"--tag\" }",
            "tags: { type: enum }",
        ),
        (
            "tags: { type: list, flag: \"--tag\" }",
            "tags: { type: blob }",
        ),
        ("\"{{tags}}\"", "\"--tag={{tags}}\""),
        ("network: none", "network: open"),
    ];
    for (from, to) in cases {
        assert!(ok.contains(from), "fixture lacks {from}");
        let bad = ok.replacen(from, to, 1);
        assert!(parse(&bad).is_err(), "{to} must be rejected");
    }

    let src =
        |git: &str, commit: &str| format!("{ok}\nsource:\n  git: {git}\n  commit: \"{commit}\"\n");
    let good_commit = "471ef970b4cd45378de1270c1b2b06687aa158b7";
    parse(&src("https://github.com/a/b", good_commit))?;
    for (git, commit) in [
        ("http://github.com/a/b", good_commit),
        ("https://user:pw@github.com/a/b", good_commit),
        ("https://github.com/a/b?x=1", good_commit),
        ("ext::sh -c id", good_commit),
        ("https://github.com/a/b", "471ef97"),
        ("https://github.com/a/b", "main"),
    ] {
        assert!(
            parse(&src(git, commit)).is_err(),
            "{git} @ {commit} must be rejected"
        );
    }

    // Host-only fields stay out of the other tiers.
    let tier1 = format!(
        "{BASE}\nruntime:\n  tier: 1\n  network: none\n  filesystem: workspace_ro\n  binary:\n    entrypoint: x\n  host:\n    command: [\"x\"]\nactions: []\n"
    );
    assert!(parse(&tier1).is_err());
    Ok(())
}

fn policy() -> ScopePolicy {
    ScopePolicy::new(vec!["app.test".to_string()], vec![], true)
}

fn values(pairs: &[(&str, ParamValue)]) -> BTreeMap<String, ParamValue> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

/// Blackbird names no target the scope could judge, and asks hundreds of sites.
#[test]
fn a_plugin_with_a_network_does_not_start_while_the_signed_scope_lets_nothing_be_sent() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let held = policy().with_signed_scope(dir.path(), Err::<Option<String>, _>("unreadable"));
    let ran = render_action_argv(
        &example("blackbird")?,
        "search",
        &values(&[("username", ParamValue::List(vec!["alice".into()]))]),
        &BTreeMap::new(),
        &held,
        true,
    );
    assert!(matches!(ran, Err(RunnerError::PolicyDenied(_))), "{ran:?}");
    Ok(())
}

#[test]
fn typed_params_render_flags_lists_and_drop_empty_optionals() -> TestResult {
    let m = example("blackbird")?;
    let p = policy();
    let none = BTreeMap::new();
    let argv = render_action_argv(
        &m,
        "search",
        &values(&[
            (
                "username",
                ParamValue::List(vec!["alice".into(), "bob".into()]),
            ),
            ("no_nsfw", ParamValue::Bool(true)),
            ("timeout", ParamValue::Text("20".into())),
        ]),
        &none,
        &p,
        false,
    )?;
    assert_eq!(
        argv,
        [
            "-u",
            "alice",
            "bob",
            "--no-nsfw",
            "--timeout",
            "20",
            "--json"
        ]
    );

    let argv = render_action_argv(
        &m,
        "search",
        &values(&[
            ("username", ParamValue::List(vec!["alice".into()])),
            ("no_nsfw", ParamValue::Bool(false)),
        ]),
        &none,
        &p,
        false,
    )?;
    assert_eq!(argv, ["-u", "alice", "--json"]);

    let bad =
        |v: BTreeMap<String, ParamValue>| render_action_argv(&m, "search", &v, &none, &p, false);
    assert!(matches!(
        bad(values(&[])),
        Err(RunnerError::MissingParam(_))
    ));
    assert!(
        bad(values(&[(
            "username",
            ParamValue::List(vec!["-rf".into()])
        )]))
        .is_err()
    );
    assert!(
        bad(values(&[(
            "username",
            ParamValue::List(vec!["a\nb".into()])
        )]))
        .is_err()
    );
    assert!(
        bad(values(&[
            ("username", ParamValue::List(vec!["a".into()])),
            ("timeout", ParamValue::Text("ten".into())),
        ]))
        .is_err()
    );
    assert!(
        bad(values(&[
            ("username", ParamValue::List(vec!["a".into()])),
            ("no_nsfw", ParamValue::Text("yes".into())),
        ]))
        .is_err()
    );

    let audit = example("security-audit")?;
    let enum_bad = values(&[
        ("repo", ParamValue::Text("/src/app".into())),
        ("request", ParamValue::Text("everything".into())),
    ]);
    assert!(render_action_argv(&audit, "advise", &enum_bad, &none, &p, false).is_err());

    // A scope-checked URL outside scope is refused before anything runs.
    let shannon = example("shannon")?;
    let out_of_scope = values(&[
        (
            "target_url",
            ParamValue::Text("https://bank.example/".into()),
        ),
        ("repo", ParamValue::Text("/src/app".into())),
    ]);
    assert!(matches!(
        render_action_argv(&shannon, "start", &out_of_scope, &none, &p, true),
        Err(RunnerError::PolicyDenied(_))
    ));
    let in_scope = values(&[
        ("target_url", ParamValue::Text("https://app.test/".into())),
        ("repo", ParamValue::Text("/src/app".into())),
    ]);
    assert_eq!(
        render_action_argv(&shannon, "start", &in_scope, &none, &p, true)?,
        [
            "start",
            "-u",
            "https://app.test/",
            "-r",
            "/src/app",
            "-o",
            "out"
        ]
    );
    Ok(())
}

#[cfg(unix)]
fn install_fake_tool(ws: &Path) -> Result<PluginManifest, Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("plugin.yaml"), tier3(FAKE_RUNTIME))?;
    std::fs::write(
        dir.join("GUIDE.md"),
        "# Fake tool\nUsed by the tests only.\n",
    )?;
    let script = r#"#!/bin/sh
for a in "$@"; do printf 'arg=%s\n' "$a"; done
printf 'token_len=%s\n' "${#FAKE_TOKEN}"
printf 'mode=%s\n' "${FAKE_MODE:-unset}"
printf 'home=%s\n' "$HOME"
mkdir -p out
printf '{"findings":[{"title":"Reflected XSS","severity":"high","description":"q is echoed back","url":"http://app.test/search","line":3}]}' > out/findings.json
printf '{"username":"alice","url":"https://github.com/alice","site":"GitHub"}\n{"username":"alice","url":"https://gitlab.com/alice"}\n' > out/accounts.jsonl
printf '# Report\n' > out/report.md
"#;
    let path = dir.join("fake-tool");
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(PluginManifest::load_from_dir(&dir)?.0)
}

#[cfg(unix)]
#[tokio::test]
async fn fake_tool_runs_end_to_end_with_declared_env_and_ingestable_outputs() -> TestResult {
    let ws = temp_workspace("e2e")?;
    let manifest = install_fake_tool(&ws)?;
    let dirs = RunDirs::prepare(&ws, &manifest, "scan-1")?;
    let vals = values(&[
        ("target", ParamValue::Text("app.test".into())),
        ("verbose", ParamValue::Bool(true)),
        ("tags", ParamValue::List(vec!["xss".into(), "sqli".into()])),
    ]);
    let plan = plan_host_action(&manifest, "scan", &vals, &dirs, &policy(), false)?;
    assert_eq!(
        plan.program,
        dirs.plugin_dir.join("fake-tool").display().to_string()
    );
    let run_dir = dirs.run_dir.display().to_string();
    assert_eq!(
        plan.args,
        [
            "--target",
            "app.test",
            "-v",
            "--tag",
            "xss",
            "sqli",
            "--out",
            run_dir.as_str()
        ]
    );
    assert!(plan.os_sandbox);
    assert_eq!(plan.env_names, ["FAKE_MODE", "FAKE_TOKEN"]);
    assert!(plan.command_line().ends_with(&format!("--out {run_dir}")));

    // A missing vault secret stops the run; undeclared secrets are never passed.
    assert!(matches!(
        resolve_plugin_env(&manifest, "scan", &BTreeMap::new()),
        Err(RunnerError::MissingSecret(_))
    ));
    let mut secrets = BTreeMap::new();
    secrets.insert("FAKE_TOKEN".to_string(), "s3cret-value".to_string());
    secrets.insert("OTHER_SECRET".to_string(), "never".to_string());
    let env = resolve_plugin_env(&manifest, "scan", &secrets)?;
    assert_eq!(env.keys().collect::<Vec<_>>(), ["FAKE_MODE", "FAKE_TOKEN"]);

    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let started = std::time::SystemTime::now();
    let outcome = run_host_plan(
        &plan,
        env,
        None,
        RunLimits {
            timeout_secs: 30,
            max_output_bytes: 64 * 1024,
        },
        Arc::new(move |stream, line: &str| {
            if stream == OutputStream::Stdout
                && let Ok(mut seen) = sink.lock()
            {
                seen.push(line.to_string());
            }
        }),
        cancel_rx,
    )
    .await?;
    let StreamedOutcome::Exited(done) = outcome else {
        panic!("the fake tool was cancelled");
    };
    assert_eq!(done.exit_code, 0, "stderr: {}", done.stderr);
    let seen = lines.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(
        seen,
        [
            "arg=--target",
            "arg=app.test",
            "arg=-v",
            "arg=--tag",
            "arg=xss",
            "arg=sqli",
            "arg=--out",
            &format!("arg={run_dir}"),
            "token_len=12",
            "mode=strict",
            &format!("home={run_dir}"),
        ]
    );

    let collected = collect_outputs(&manifest, "scan", &plan.cwd, &dirs, started)?;
    let rels: Vec<_> = collected
        .files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(
        rels,
        ["out/findings.json", "out/accounts.jsonl", "out/report.md"]
    );

    let findings = std::fs::read_to_string(dirs.run_dir.join("out/findings.json"))?;
    let sarif = finding_candidates_to_sarif(&findings, false, "fake")?;
    let sarif: serde_json::Value = serde_json::from_str(&sarif)?;
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["level"], "error");
    assert_eq!(result["properties"]["security-severity"], "8.0");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "http://app.test/search"
    );

    let accounts = std::fs::read_to_string(dirs.run_dir.join("out/accounts.jsonl"))?;
    let assets = parse_asset_records(
        &accounts,
        true,
        domain::AssetKind::IdentityPrincipal,
        "fake",
    )?;
    assert_eq!(assets.len(), 2);
    assert_eq!(assets[0].label, "https://github.com/alice");
    assert_eq!(assets[0].metadata["site"], "GitHub");
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_dirs_and_outputs_stay_inside_the_workspace() -> TestResult {
    let ws = temp_workspace("confine")?;
    let manifest = install_fake_tool(&ws)?;
    for bad in ["../x", "a/b", "", "UPPER", "-x"] {
        assert!(RunDirs::prepare(&ws, &manifest, bad).is_err(), "{bad:?}");
    }
    let dirs = RunDirs::prepare(&ws, &manifest, "scan-2")?;
    // A symlinked output and a symlinked directory are not followed.
    std::fs::create_dir_all(dirs.run_dir.join("out"))?;
    std::os::unix::fs::symlink("/etc/hosts", dirs.run_dir.join("out/hosts.json"))?;
    std::os::unix::fs::symlink("/etc", dirs.run_dir.join("etc"))?;
    let got = collect_outputs(
        &manifest,
        "scan",
        &dirs.run_dir,
        &dirs,
        std::time::SystemTime::UNIX_EPOCH,
    )?;
    assert!(got.files.is_empty(), "{:?}", got.files);
    assert!(
        collect_outputs(
            &manifest,
            "scan",
            &dirs.run_dir.join("etc"),
            &dirs,
            std::time::SystemTime::UNIX_EPOCH
        )
        .is_err()
    );
    assert!(
        collect_outputs(
            &manifest,
            "scan",
            Path::new("/tmp"),
            &dirs,
            std::time::SystemTime::UNIX_EPOCH
        )
        .is_err()
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn finding_candidates_without_titles_or_with_bad_json_are_refused() -> TestResult {
    assert!(finding_candidates_to_sarif("not json", false, "t").is_err());
    assert!(finding_candidates_to_sarif("[{\"severity\":\"high\"}]", false, "t").is_err());
    let one = finding_candidates_to_sarif("{\"title\":\"Open redirect\"}", false, "t")?;
    assert!(one.contains("Open redirect"));
    Ok(())
}

#[test]
fn bare_skill_repositories_get_a_synthesised_manifest_and_install() -> TestResult {
    let ws = temp_workspace("git")?;
    let incoming = installer::stage_install(&ws)?;
    let src = incoming.dir.join("src");
    std::fs::create_dir_all(src.join("skills/security-audit"))?;
    std::fs::write(
        src.join("skills/security-audit/SKILL.md"),
        "---\nname: security-audit\ndescription: \"Review code for security bugs.\"\n---\n# Security audit\n",
    )?;
    std::fs::write(
        src.join("LICENSE"),
        "MIT License\n\nCopyright (c) 2025 Cloudflare\n",
    )?;
    let source = GitSource {
        git: "https://github.com/cloudflare/security-audit-skill".to_string(),
        commit: "b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6".to_string(),
    };
    let (manifest, synthesized) = installer::checkout_manifest(&incoming, &source)?;
    assert!(synthesized);
    assert_eq!(manifest.id, "security-audit");
    assert_eq!(manifest.license, "MIT");
    assert_eq!(manifest.summary, "Review code for security bugs.");
    assert_eq!(manifest.runtime.tier, 3);
    let skill = manifest.runtime.skill.as_ref().ok_or("no skill")?;
    assert_eq!(skill.dir, "skills/security-audit");
    let dir = installer::finalize_install(
        &ws,
        &incoming,
        &manifest,
        false,
        plugins::ProvenanceCheck {
            trust: &plugins::TrustRoots::default(),
            unsigned: plugins::Unsigned::Allow,
        },
    )?;
    assert_eq!(dir, ws.join("plugins/security-audit"));
    assert!(dir.join("src/skills/security-audit/SKILL.md").is_file());
    let installed = installer::list_installed_plugins(&ws);
    assert_eq!(installed.len(), 1);
    assert_eq!(
        installed[0].as_ref().map_err(|e| format!("{e:?}"))?.0.id,
        "security-audit"
    );

    let steps = installer::git_clone_steps(&source);
    assert!(steps[1].contains(&"protocol.allow=never".to_string()));
    assert!(steps[1].ends_with(&[source.git.clone(), source.commit.clone()]));
    assert!(steps[2].contains(&"core.hooksPath=/dev/null".to_string()));

    assert_eq!(
        installer::detect_license_spdx(
            "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007"
        ),
        Some("AGPL-3.0-only")
    );
    assert_eq!(
        installer::detect_license_spdx("Attribution-NonCommercial-ShareAlike 4.0 International"),
        Some("CC-BY-NC-SA-4.0")
    );
    assert_eq!(installer::detect_license_spdx("All rights reserved."), None);
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

const JSON_RUNTIME: &str = r#"
runtime:
  tier: 3
  network: proxy_required
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/fake-tool"]
actions:
  - name: send
    description: Send to an endpoint.
    risk: passive
    args_template: ["--json", "{\"uri\": \"{{url}}\"}"]
    params:
      url: { type: string, required: true, scope_checked: true }
"#;

#[test]
fn a_value_written_into_a_json_option_cannot_carry_a_quote_or_backslash() -> TestResult {
    let m = parse(&tier3(JSON_RUNTIME))?;
    let render = |u: &str| {
        render_action_argv(
            &m,
            "send",
            &values(&[("url", ParamValue::Text(u.into()))]),
            &BTreeMap::new(),
            &policy(),
            false,
        )
    };
    assert_eq!(
        render("https://app.test/v1")?,
        ["--json", "{\"uri\": \"https://app.test/v1\"}"]
    );
    // The guard follows the quote, wherever the template puts it.
    let mut embedded = parse(&tier3(JSON_RUNTIME))?;
    for action in &mut embedded.actions {
        for tpl in &mut action.args_template {
            *tpl = tpl.replacen('{', "--cfg= {", 1);
        }
    }
    assert!(matches!(
        render_action_argv(
            &embedded,
            "send",
            &values(&[(
                "url",
                ParamValue::Text("https://app.test/\", \"x\": \"1".into())
            )]),
            &BTreeMap::new(),
            &policy(),
            false,
        ),
        Err(RunnerError::Invalid(_))
    ));
    for evil in [
        "https://app.test/\", \"extra\": \"1",
        "https://app.test/\\u0022",
    ] {
        assert!(
            matches!(render(evil), Err(RunnerError::Invalid(_))),
            "accepted {evil}"
        );
    }
    Ok(())
}

const SETUP_RUNTIME: &str = r#"
runtime:
  tier: 3
  network: proxy_required
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/fake-tool"]
    cwd: run
source:
  git: https://example.com/tool.git
  commit: 0123456789abcdef0123456789abcdef01234567
env:
  API_KEY:
    from: vault
    required: true
  BUILD_VERSION:
    from: literal
    value: "1.0"
actions:
  - name: install
    description: Install the tool's packages.
    risk: passive
    setup: true
    args_template: ["{{backend}}"]
    params:
      backend: { type: enum, values: [splunk, loki], required: true }
  - name: scan
    description: Scan.
    risk: passive
    args_template: ["--go"]
"#;

/// A setup step writes to the source folder and downloads directly, so no secret may reach it.
/// Every other action keeps to its run folder and the proxy.
#[cfg(unix)]
#[test]
fn a_setup_step_runs_in_the_source_folder_without_the_vault() -> TestResult {
    let ws = temp_workspace("setup")?;
    install_fake_tool(&ws)?;
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("plugin.yaml"), tier3(SETUP_RUNTIME))?;
    let m = PluginManifest::load_from_dir(&dir)?.0;
    let dirs = RunDirs::prepare(&ws, &m, "setup-1")?;

    let backend = values(&[("backend", ParamValue::Text("splunk".into()))]);
    let setup = plan_host_action(&m, "install", &backend, &dirs, &policy(), true)?;
    assert_eq!(setup.network, "direct");
    assert_eq!(setup.cwd, dir.join("src"));
    assert!(!setup.proxy_enforced);
    assert!(setup.read_denied.contains(&ws), "{:?}", setup.read_denied);
    assert_eq!(setup.env_names, ["BUILD_VERSION"]);
    let scan = plan_host_action(&m, "scan", &BTreeMap::new(), &dirs, &policy(), true)?;
    assert_eq!(scan.network, "proxy_required");
    assert_eq!(scan.cwd, dirs.run_dir);
    assert!(scan.read_allowed.contains(&ws));
    // Neither the agent nor an MCP client may start one.
    let refused = plugins::actions::start_action(plugins::actions::ActionRequest {
        caller: "test",
        workspace: &ws,
        manifest: &m,
        action: "install",
        args: None,
        policy: &policy(),
        proxy_url: None,
        docker: None,
    });
    assert!(refused.err().is_some_and(|e| e.contains("setup step")));

    let secrets = BTreeMap::from([("API_KEY".to_string(), "k".to_string())]);
    let env = resolve_plugin_env(&m, "install", &secrets)?;
    assert_eq!(env.keys().collect::<Vec<_>>(), ["BUILD_VERSION"]);
    let env = resolve_plugin_env(&m, "scan", &secrets)?;
    assert_eq!(env.keys().collect::<Vec<_>>(), ["API_KEY", "BUILD_VERSION"]);
    std::fs::remove_dir_all(&ws)?;
    Ok(())
}

#[test]
fn a_setup_step_takes_only_fixed_choices_and_needs_a_source() {
    assert!(parse(&tier3(SETUP_RUNTIME)).is_ok());
    let free_text = SETUP_RUNTIME.replace("type: enum, values: [splunk, loki]", "type: string");
    assert!(parse(&tier3(&free_text)).is_err());
    let no_source = SETUP_RUNTIME.replace(
        "source:\n  git: https://example.com/tool.git\n  commit: 0123456789abcdef0123456789abcdef01234567\n",
        "",
    );
    assert_ne!(no_source, SETUP_RUNTIME);
    assert!(parse(&tier3(&no_source)).is_err());
    // Two actions of one name would mix the parameters of one with the network of the other.
    let twice = SETUP_RUNTIME.replace("name: scan", "name: install");
    assert!(parse(&tier3(&twice)).is_err());
}

const PROXIED_BINARY: &str = r#"
runtime:
  tier: 1
  network: proxy_required
  filesystem: workspace_ro
  binary:
    entrypoint: fake
actions:
  - name: probe
    description: Probe a URL.
    risk: passive
    args_template: ["-proxy={{proxy_url}}", "-u", "{{url}}"]
    params:
      url: { type: string, required: true, scope_checked: true }
"#;

/// Go tools skip HTTP_PROXY for a loopback target, so a manifest names the proxy itself.
#[test]
fn only_a_proxied_tier_one_plugin_may_name_the_proxy() -> TestResult {
    let m = parse(&tier3(PROXIED_BINARY))?;
    let vals = values(&[("url", ParamValue::Text("https://app.test/".into()))]);
    // The proxy's own address is not in the scope, and must not need to be.
    let args = plugins::render_tier1_argv(
        &m,
        "probe",
        &vals,
        Some("http://127.0.0.1:8788"),
        &policy(),
        true,
    )?;
    assert_eq!(
        args,
        ["-proxy=http://127.0.0.1:8788", "-u", "https://app.test/"]
    );
    assert!(plugins::render_tier1_argv(&m, "probe", &vals, None, &policy(), true).is_err());
    // httpx and nuclei read a comma as a second target, which no scope check saw.
    let two = values(&[(
        "url",
        ParamValue::Text("https://app.test/,https://victim.example".into()),
    )]);
    let proxy = Some("http://127.0.0.1:8788");
    assert!(matches!(
        plugins::render_tier1_argv(&m, "probe", &two, proxy, &policy(), true),
        Err(RunnerError::Invalid(_))
    ));

    let offline = PROXIED_BINARY.replace("network: proxy_required", "network: none");
    assert!(parse(&tier3(&offline)).is_err());
    let as_param = PROXIED_BINARY.replace("      url:", "      proxy_url:");
    assert!(parse(&tier3(&as_param)).is_err());
    let host = PROXIED_BINARY.replace("tier: 1", "tier: 3").replace(
        "binary:\n    entrypoint: fake",
        "host:\n    command: [\"fake\"]",
    );
    assert!(parse(&tier3(&host)).is_err());
    Ok(())
}

/// The parser httpx ships with, over lines as its `-json` prints them.
#[test]
fn httpx_lines_become_a_table_of_what_answered() -> TestResult {
    let parser = std::fs::read_to_string(repo_root().join("examples/plugins/httpx/parser.luau"))?;
    let printed = concat!(
        r#"{"timestamp":"2027-01-01T00:00:00Z","url":"https://shop.example","title":"Shop","webserver":"nginx","tech":["Nginx","React"],"status_code":200,"failed":false}"#,
        "\n[WRN] a line that is no JSON\n",
        r#"{"url":"http://api.shop.example:8080","status_code":404}"#,
    );
    let Some(plugins::ParsedOutput::View(view)) = plugins::run_output_parser(&parser, printed)?
    else {
        return Err("httpx's parser returns a view".into());
    };
    assert_eq!(
        view.props["rows"],
        serde_json::json!([
            [
                "https://shop.example",
                "200",
                "Shop",
                "nginx",
                "Nginx, React"
            ],
            ["http://api.shop.example:8080", "404", "", "", ""]
        ])
    );
    assert_eq!(plugins::run_output_parser(&parser, "\n")?, None);
    Ok(())
}
