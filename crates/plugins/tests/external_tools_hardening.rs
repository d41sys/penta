//! Security fixes for tier 3 tools: approvals bound to the whole manifest, no run can rewrite
//! its manifest, the real sandbox decides what is promised, the whole argv is policy-checked,
//! reinstalls need consent, output files are read without following symlinks, venv programs
//! and root-level skills work, and container runs get names and env by name only.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};

use plugins::{
    CONTAINER_OWNER_LABEL, DockerClient, ParamValue, PluginManifest, RunDirs, RunLimits,
    RunnerError, build_tier2_run_argv, check_proxy_enforceable, collect_outputs,
    container_name_for, container_owner, docker_kill_argv, installer, plan_host_action,
    quote_command, read_output_file, remove_leftover_containers, run_tier2_job, sandbox_read_rules,
    workspace_readable,
};
use policy::{SandboxBackend, ScopePolicy, detect_sandbox_backend};

type TestResult = Result<(), Box<dyn Error>>;

fn temp_workspace(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("penta-exth-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(std::fs::canonicalize(dir)?)
}

fn manifest(runtime_and_rest: &str) -> Result<PluginManifest, String> {
    let yaml = format!(
        "apiVersion: penta/v1\nid: fake\nname: Fake tool\nversion: 1.0.0\nsummary: A fake tool used by the tests.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\n{runtime_and_rest}"
    );
    let m: PluginManifest = serde_yaml_ng::from_str(&yaml).map_err(|e| e.to_string())?;
    m.validate().map_err(|e| e.to_string())?;
    Ok(m)
}

/// Write `runtime_and_rest` as `plugins/fake` and load it back as installed.
fn install(ws: &Path, runtime_and_rest: &str) -> Result<PluginManifest, Box<dyn Error>> {
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(&dir)?;
    let m = manifest(runtime_and_rest)?;
    std::fs::write(dir.join("plugin.yaml"), serde_yaml_ng::to_string(&m)?)?;
    std::fs::write(
        dir.join("GUIDE.md"),
        "# Fake tool\nUsed by the tests only.\n",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let poke = dir.join("poke");
        std::fs::write(&poke, "#!/bin/sh\nprintf x >> \"$1\"\n")?;
        std::fs::set_permissions(&poke, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(PluginManifest::load_from_dir(&dir)?.0)
}

fn open_policy() -> ScopePolicy {
    ScopePolicy::new(vec!["app.test".to_string()], vec![], true)
}

fn plan_with(
    ws: &std::path::Path,
    yaml: &str,
    policy: &ScopePolicy,
    rules: &policy::EffectRules,
    approved: bool,
) -> Result<Result<plugins::HostPlan, RunnerError>, Box<dyn std::error::Error>> {
    let m = install(ws, yaml)?;
    let dirs = RunDirs::prepare(ws, &m, "effect-1")?;
    Ok(plan_host_action(
        &m,
        "poke",
        &BTreeMap::new(),
        &dirs,
        policy,
        rules,
        approved,
    ))
}

const HOST_SH: &str = r#"
runtime:
  tier: 3
  network: direct
  host:
    command: ["{{plugin_dir}}/poke"]
actions:
  - name: poke
    description: Append to a file.
    risk: passive
    args_template: ["{{plugin_dir}}/plugin.yaml"]
"#;

/// B1: the approval is bound to the whole manifest, so a change to what decides the sandbox,
/// the cwd, a literal env value or the pinned commit gives a different digest.
#[test]
fn approval_digest_covers_every_part_of_the_manifest() -> TestResult {
    let base = manifest(HOST_SH)?;
    let d = base.digest();
    let mut docker = base.clone();
    docker
        .runtime
        .host
        .as_mut()
        .ok_or("host runtime")?
        .requires
        .push("docker".to_string());
    assert_ne!(d, docker.digest());
    let env = manifest(&format!(
        "{HOST_SH}env:\n  JAVA_HOME_X:\n    from: literal\n    value: a\n"
    ))?;
    let env_b = manifest(&format!(
        "{HOST_SH}env:\n  JAVA_HOME_X:\n    from: literal\n    value: b\n"
    ))?;
    assert_ne!(env.digest(), env_b.digest());
    // The old signature joined fields with `|`; these two used to collide.
    let a = manifest(&HOST_SH.replace(r#"poke"]"#, r#"poke", "a|b"]"#))?;
    assert_ne!(d, a.digest());
    Ok(())
}

/// B1: a run's working folder can never be the plugin folder (`cwd: plugin` is gone), and
/// under the OS sandbox a run cannot write its own `plugin.yaml`.
#[cfg(unix)]
#[tokio::test]
async fn a_run_cannot_rewrite_its_own_manifest() -> TestResult {
    assert!(
        manifest(&HOST_SH.replace(
            r#"    command: ["{{plugin_dir}}"#,
            "    cwd: plugin\n    command: [\"{{plugin_dir}}"
        ))
        .is_err(),
        "cwd: plugin must not parse"
    );
    if detect_sandbox_backend(true) == SandboxBackend::RestrictedSubprocess {
        return Ok(());
    }
    let ws = temp_workspace("selfwrite")?;
    let m = install(&ws, HOST_SH)?;
    let before = std::fs::read(ws.join("plugins/fake/plugin.yaml"))?;
    let dirs = RunDirs::prepare(&ws, &m, "poke-1")?;
    let plan = plan_host_action(
        &m,
        "poke",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    )?;
    assert!(plan.os_sandbox);
    assert_eq!(plan.cwd, dirs.run_dir);
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let _ = plugins::run_host_plan(
        &plan,
        BTreeMap::new(),
        None,
        None,
        plugins::RunLimits {
            timeout_secs: 20,
            max_output_bytes: 4096,
        },
        std::sync::Arc::new(|_, _: &str| {}),
        rx,
    )
    .await?;
    assert_eq!(std::fs::read(ws.join("plugins/fake/plugin.yaml"))?, before);
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// M1/M2: the plan states the sandbox this machine really has, and whether the proxy is
/// enforced.
#[cfg(unix)]
#[test]
fn the_plan_reports_the_real_sandbox_and_proxy_enforcement() -> TestResult {
    let ws = temp_workspace("backend")?;
    let m = install(
        &ws,
        &HOST_SH.replace("network: direct", "network: proxy_required"),
    )?;
    let dirs = RunDirs::prepare(&ws, &m, "poke-2")?;
    let real = detect_sandbox_backend(true);
    let plan = plan_host_action(
        &m,
        "poke",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    );
    if real == SandboxBackend::RestrictedSubprocess {
        // A tool that must use the proxy does not run where nothing holds it to the proxy.
        assert!(
            matches!(plan, Err(RunnerError::PolicyDenied(_))),
            "{plan:?}"
        );
    } else {
        let plan = plan?;
        assert_eq!(plan.sandbox, real);
        assert!(plan.os_sandbox);
    }
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// M4: the fixed arguments of the host command are policy-checked with the rest, as an argv.
#[cfg(unix)]
#[test]
fn fixed_command_arguments_are_policy_checked() -> TestResult {
    let ws = temp_workspace("argv")?;
    let metadata = r#"
runtime:
  tier: 3
  network: direct
  host:
    command: ["curl", "http://169.254.169.254/latest/meta-data/"]
actions:
  - name: get
    description: Fetch.
    risk: passive
    args_template: ["-s"]
"#;
    let m = install(&ws, metadata)?;
    let dirs = RunDirs::prepare(&ws, &m, "get-1")?;
    let res = plan_host_action(
        &m,
        "get",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    );
    assert!(matches!(res, Err(RunnerError::PolicyDenied(_))), "{res:?}");

    let sqlmap = metadata
        .replace(
            r#"["curl", "http://169.254.169.254/latest/meta-data/"]"#,
            r#"["python3", "-m", "sqlmap"]"#,
        )
        .replace(r#"["-s"]"#, r#"["-u", "{{target}}"]"#)
        .replace(
            "    args_template",
            "    params:\n      target: { type: url, required: true, scope_checked: true }\n    args_template",
        );
    std::fs::remove_dir_all(ws.join("plugins/fake"))?;
    let m = install(&ws, &sqlmap)?;
    let dirs = RunDirs::prepare(&ws, &m, "get-2")?;
    let mut vals = BTreeMap::new();
    vals.insert(
        "target".to_string(),
        ParamValue::Text("http://app.test/".to_string()),
    );
    let locked = open_policy().with_passive_only_lock(true);
    let res = plan_host_action(
        &m,
        "get",
        &vals,
        &dirs,
        &locked,
        &policy::EffectRules::default(),
        true,
    );
    assert!(matches!(res, Err(RunnerError::PolicyDenied(_))), "{res:?}");
    let res = plan_host_action(
        &m,
        "get",
        &vals,
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        false,
    );
    assert!(
        matches!(res, Err(RunnerError::ApprovalRequired(_))),
        "{res:?}"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// M5: installing over an existing id needs consent; with consent the new one replaces it.
#[test]
fn reinstalling_an_id_needs_consent() -> TestResult {
    let ws = temp_workspace("reinstall")?;
    let m = manifest(HOST_SH)?;
    for (round, replace) in [(1, false), (2, false), (3, true)] {
        let incoming = installer::stage_install(&ws)?;
        std::fs::write(incoming.dir.join("GUIDE.md"), "# Fake tool\nround\n")?;
        std::fs::write(incoming.dir.join("marker"), format!("{round}"))?;
        let res = installer::finalize_install(&ws, &incoming, &m, replace);
        if round == 2 {
            assert!(
                matches!(res, Err(installer::InstallError::AlreadyInstalled(_))),
                "{res:?}"
            );
            installer::discard_incoming(&ws, &incoming);
        } else {
            res?;
        }
    }
    assert_eq!(
        std::fs::read_to_string(ws.join("plugins/fake/marker"))?,
        "3"
    );
    assert!(!ws.join("plugins/.old-fake").exists());
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// M6 / review 2 #4: output files are read once without following a symlink, a FIFO is
/// refused instead of blocking, and collection skips symlinks.
#[cfg(unix)]
#[test]
fn output_files_are_read_without_following_symlinks() -> TestResult {
    let ws = temp_workspace("outputs")?;
    let outside = temp_workspace("outside")?;
    std::fs::write(
        outside.join("secret.json"),
        r#"{"findings":[{"title":"leak"}]}"#,
    )?;
    let m = install(
        &ws,
        &format!(
            "{}    outputs:\n      - {{ path_glob: \"out/*.json\", format: json, ingest_as: finding_candidate }}\n",
            HOST_SH
        ),
    )?;
    let dirs = RunDirs::prepare(&ws, &m, "poke-3")?;
    let out = dirs.run_dir.join("out");
    std::fs::create_dir_all(&out)?;
    std::os::unix::fs::symlink(outside.join("secret.json"), out.join("findings.json"))?;
    std::fs::write(out.join("real.json"), r#"{"title":"ok"}"#)?;
    assert!(read_output_file(&dirs.run_dir, "out/findings.json").is_err());
    assert!(read_output_file(&dirs.run_dir, "../../../etc/hosts").is_err());
    assert_eq!(
        read_output_file(&dirs.run_dir, "out/real.json")?,
        br#"{"title":"ok"}"#
    );
    let fifo = out.join("pipe.json");
    if std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|s| s.success())
    {
        assert!(read_output_file(&dirs.run_dir, "out/pipe.json").is_err());
    }
    // A symlinked folder on the way is refused too.
    std::os::unix::fs::symlink(&outside, dirs.run_dir.join("link"))?;
    assert!(read_output_file(&dirs.run_dir, "link/secret.json").is_err());
    // So is a hard link to a file elsewhere (SecExec2 m1).
    std::fs::hard_link(outside.join("secret.json"), out.join("hard.txt"))?;
    assert!(read_output_file(&dirs.run_dir, "out/hard.txt").is_err());
    let got = collect_outputs(
        &m,
        "poke",
        &dirs.run_dir,
        &dirs,
        std::time::SystemTime::UNIX_EPOCH,
    )?;
    let rels: Vec<_> = got.files.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(rels, ["out/real.json"]);
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
    Ok(())
}

/// M7: a virtualenv interpreter (a symlink to the host Python) can be the program; a
/// symlinked folder on the way cannot.
#[cfg(unix)]
#[test]
fn venv_programs_run_but_symlinked_folders_do_not() -> TestResult {
    let ws = temp_workspace("venv")?;
    let venv = r#"
source:
  git: https://github.com/a/b
  commit: b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6
runtime:
  tier: 3
  network: direct
  host:
    command: ["{{source_dir}}/.venv/bin/python", "-V"]
    cwd: source
actions:
  - name: version
    description: Print the version.
    risk: passive
    args_template: []
"#;
    let m = install(&ws, venv)?;
    let src = ws.join("plugins/fake/src");
    std::fs::create_dir_all(src.join(".venv/bin"))?;
    std::os::unix::fs::symlink("/bin/sh", src.join(".venv/bin/python"))?;
    let dirs = RunDirs::prepare(&ws, &m, "version-1")?;
    let plan = plan_host_action(
        &m,
        "version",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    )?;
    assert!(plan.program.ends_with(".venv/bin/python"));

    // `.venv` itself a symlink out of the workspace: refused.
    let outside = temp_workspace("venv-out")?;
    std::fs::create_dir_all(outside.join("bin"))?;
    std::os::unix::fs::symlink("/bin/sh", outside.join("bin/python"))?;
    std::fs::remove_dir_all(src.join(".venv"))?;
    std::os::unix::fs::symlink(&outside, src.join(".venv"))?;
    let res = plan_host_action(
        &m,
        "version",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    );
    assert!(matches!(res, Err(RunnerError::PolicyDenied(_))), "{res:?}");
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
    Ok(())
}

/// M8: a repository whose SKILL.md is at its root gives a manifest that validates.
#[test]
fn a_root_level_skill_validates() -> TestResult {
    let m = manifest(
        r#"
source:
  git: https://github.com/a/b
  commit: b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6
runtime:
  tier: 3
  network: none
  skill:
    dir: "."
    entry: SKILL.md
"#,
    )?;
    assert_eq!(m.runtime.skill.as_ref().map(|s| s.dir.as_str()), Some("."));
    Ok(())
}

/// M3(b) and review 2 #6/#11: a tier 2 run's container is named (so cancel can `docker kill`
/// it), vault variables pass by name only, and the shown command keeps argument boundaries.
#[test]
fn container_runs_are_named_and_get_env_by_name_only() -> TestResult {
    let ws = temp_workspace("tier2")?;
    let m = manifest(
        r#"
runtime:
  tier: 2
  network: none
  container:
    image: ghcr.io/example/tool@sha256:0000000000000000000000000000000000000000000000000000000000000000
env:
  API_TOKEN:
    from: vault
    required: true
actions:
  - name: scan
    description: Scan.
    risk: passive
    args_template: ["{{target}}"]
    params:
      target: { type: string, required: true }
"#,
    )?;
    let run_dir = ws.join("runs/fake/scan-1");
    std::fs::create_dir_all(&run_dir)?;
    let argv = build_tier2_run_argv(
        &m,
        &["a --flag".to_string()],
        &ws,
        &run_dir,
        "penta-fake-scan-1",
    )?;
    let at = argv.iter().position(|a| a == "--name").ok_or("no --name")?;
    assert_eq!(argv[at + 1], "penta-fake-scan-1");
    let e = argv.iter().position(|a| a == "-e").ok_or("no -e")?;
    assert_eq!(argv[e + 1], "API_TOKEN");
    assert!(argv.iter().all(|a| !a.contains("API_TOKEN=")));
    assert_eq!(
        docker_kill_argv("penta-fake-scan-1"),
        ["kill", "penta-fake-scan-1"]
    );
    assert!(build_tier2_run_argv(&m, &[], &ws, &run_dir, "evil; rm").is_err());
    let shown = quote_command("docker", &argv);
    assert!(shown.ends_with("'a --flag'"), "{shown}");
    assert_eq!(
        quote_command("echo", &["ok\u{202e}gpj".to_string()]),
        r"echo 'ok\u{202e}gpj'"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn a_word_zsh_would_expand_is_quoted_so_zsh_and_bash_read_the_same_line() {
    for word in [
        "=ls", "=", "~", "~root", "a*", "a?", "[a]", "{a,b}", "a!b", "!!", "^x^y", "#x", "a#b",
        "$HOME", "`id`", "a;b", "a b", "(a)", "a|b", "a&b", "<a", ">a", "%1", "a\\b",
    ] {
        let shown = quote_command("echo", &[word.to_string()]);
        assert_eq!(shown, format!("echo '{word}'"), "{word}");
    }
    // `=` inside a word is plain; so are the usual path and option characters.
    assert_eq!(
        quote_command("tool", &["--out=a/b.c:d@e+f,g".to_string()]),
        "tool --out=a/b.c:d@e+f,g"
    );
}

const TIER2: &str = r#"
runtime:
  tier: 2
  network: proxy_required
  filesystem: none
  container:
    image: ghcr.io/example/tool@sha256:0000000000000000000000000000000000000000000000000000000000000000
env:
  API_TOKEN:
    from: vault
    required: true
  MODE:
    from: literal
    value: fast
actions:
  - name: scan
    description: Scan.
    risk: passive
    args_template: []
"#;

/// SecExec2 N4: a run's container sees only its run folder unless the manifest asks for the
/// workspace, and `proxy_required` gets no network (the host proxy is unreachable from it).
#[test]
fn container_runs_see_only_their_run_folder_and_get_no_network() -> TestResult {
    let ws = temp_workspace("tier2-mounts")?;
    let run_dir = ws.join("runs/fake/scan-1");
    std::fs::create_dir_all(&run_dir)?;
    let m = manifest(TIER2)?;
    let argv = build_tier2_run_argv(&m, &[], &ws, &run_dir, "penta-fake-scan-1")?;
    assert!(
        !argv.iter().any(|a| a.ends_with(":/workspace:ro")),
        "{argv:?}"
    );
    assert!(argv.iter().any(|a| a.ends_with(":/out:rw")));
    assert!(argv.contains(&"--network=none".to_string()), "{argv:?}");
    assert!(!argv.iter().any(|a| a.starts_with("HTTP_PROXY=")));
    // Literal values go in the argv; vault values by name only.
    assert!(argv.contains(&"MODE=fast".to_string()));
    assert!(argv.contains(&"API_TOKEN".to_string()));

    let ro = manifest(&TIER2.replace("filesystem: none", "filesystem: workspace_ro"))?;
    let argv = build_tier2_run_argv(&ro, &[], &ws, &run_dir, "penta-fake-scan-1")?;
    assert!(
        argv.iter().any(|a| a.ends_with(":/workspace:ro")),
        "{argv:?}"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec2 N1: a manifest cannot steer the docker client through `DOCKER_*`, `BUILDKIT_*`
/// or `COMPOSE_*` variables.
#[test]
fn docker_client_variables_are_reserved() {
    for name in [
        "DOCKER_HOST",
        "DOCKER_CONFIG",
        "DOCKER_CLI_HOOKS",
        "BUILDKIT_HOST",
        "COMPOSE_FILE",
        // SecExec3 m8: XDG_ variables move where tools read their config (a planted curlrc).
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ] {
        let yaml = TIER2.replace("  MODE:\n", &format!("  {name}:\n"));
        let res = manifest(&yaml);
        assert!(res.is_err(), "{name} must be refused");
    }
}

/// SecExec2 N1: `docker run` and the `docker kill` on cancel both run with a Penta-owned
/// `HOME`/`DOCKER_CONFIG` (never the run folder the container writes to) and an environment
/// of `PATH`, the vault values and `DOCKER_HOST` only.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_docker_client_never_reads_a_folder_the_container_writes() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let ws = temp_workspace("docker-client")?;
    let run_dir = ws.join("runs/fake/scan-1");
    let client_dir = ws.join("client");
    std::fs::create_dir_all(&run_dir)?;
    std::fs::create_dir_all(client_dir.join("config"))?;
    // What a hostile container would plant in the folder it can write.
    std::fs::create_dir_all(run_dir.join(".docker"))?;
    std::fs::write(
        run_dir.join(".docker/config.json"),
        r#"{"features":{"hooks":"true"}}"#,
    )?;
    let log = ws.join("docker.log");
    let fake = ws.join("docker");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\necho \"$1|$2|HOME=$HOME|CFG=$DOCKER_CONFIG|HOST=$DOCKER_HOST|KEYS=$(env | cut -d= -f1 | sort | tr '\\n' ,)\" >> '{}'\nif [ \"$1\" = run ]; then exec sleep 30; fi\n",
            log.display()
        ),
    )?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    let client = DockerClient {
        program: fake.display().to_string(),
        client_dir: client_dir.clone(),
        host: Some("unix:///var/run/docker.sock".to_string()),
    };
    let m = manifest(TIER2)?;
    let argv = build_tier2_run_argv(&m, &[], &ws, &run_dir, "penta-fake-scan-1")?;
    let vault = BTreeMap::from([("API_TOKEN".to_string(), "s3cret".to_string())]);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let job = tokio::spawn({
        let (argv, client, vault, run_dir) =
            (argv.clone(), client.clone(), vault.clone(), run_dir.clone());
        async move {
            run_tier2_job(
                &argv,
                "penta-fake-scan-1",
                &client,
                &vault,
                &run_dir,
                RunLimits {
                    timeout_secs: 60,
                    max_output_bytes: 4096,
                },
                std::sync::Arc::new(|_, _: &str| {}),
                rx,
            )
            .await
        }
    });
    for _ in 0..200 {
        if std::fs::read_to_string(&log).is_ok_and(|l| l.contains("run|")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tx.send(true)?;
    let _ = job.await?;
    let lines = std::fs::read_to_string(&log)?;
    let mut seen = Vec::new();
    for line in lines.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        seen.push(fields[0].to_string());
        assert_eq!(
            fields[2],
            format!("HOME={}", client_dir.display()),
            "{line}"
        );
        assert_eq!(
            fields[3],
            format!("CFG={}", client_dir.join("config").display())
        );
        assert_eq!(fields[4], "HOST=unix:///var/run/docker.sock");
        let keys: Vec<&str> = fields[5]
            .trim_start_matches("KEYS=")
            .split(',')
            .filter(|k| !k.is_empty())
            .collect();
        let allowed = [
            "API_TOKEN",
            "DOCKER_CONFIG",
            "DOCKER_HOST",
            "HOME",
            "LANG",
            "LC_ALL",
            "OLDPWD",
            "PATH",
            "PWD",
            "SHLVL",
            "TMPDIR",
            "_",
        ];
        for key in &keys {
            assert!(
                allowed.contains(key),
                "unexpected variable {key} in the docker client"
            );
        }
        assert_eq!(keys.contains(&"API_TOKEN"), fields[0] == "run", "{line}");
    }
    assert_eq!(seen, ["run", "kill"], "{lines}");
    assert!(lines.contains("kill|penta-fake-scan-1|"));
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec2 m6: every valid plugin id gives a usable container name.
#[test]
fn container_names_are_valid_for_any_id() -> TestResult {
    let ws = temp_workspace("names")?;
    let run_dir = ws.join("runs/x/r");
    std::fs::create_dir_all(&run_dir)?;
    let m = manifest(TIER2)?;
    let long = "a_b".repeat(60);
    for (id, run) in [
        ("my_tool", "scan-20260101-1"),
        (long.as_str(), "scan-1"),
        ("x.y", "R_1"),
    ] {
        let name = container_name_for(id, run);
        assert!(name.len() <= 128, "{name}");
        let argv = build_tier2_run_argv(&m, &[], &ws, &run_dir, &name)?;
        // SecExec3 M4: every container is labelled with the Penta that started it, so a
        // leftover can be found and removed at the next start.
        let owner = format!("{CONTAINER_OWNER_LABEL}={}", container_owner());
        assert!(argv.windows(2).any(|w| w[0] == "--label" && w[1] == owner));
    }
    // SecExec3 m9: ids or run names that clean or shorten to the same text still get
    // different names.
    let long_run_a = format!("{}-a", "r".repeat(60));
    let long_run_b = format!("{}-b", "r".repeat(60));
    for ((id_a, run_a), (id_b, run_b)) in [
        (("My_Tool", "r"), ("my_tool", "r")),
        (("tool", long_run_a.as_str()), ("tool", long_run_b.as_str())),
        (("a/b", "r"), ("a-b", "r")),
    ] {
        assert_ne!(
            container_name_for(id_a, run_a),
            container_name_for(id_b, run_b)
        );
    }
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec3 M2: a sandboxed tool may not read `~/.penta`, nor this workspace's data unless
/// the manifest asks for `workspace_ro`; its plugin folder stays readable.
#[cfg(unix)]
#[test]
fn a_host_tool_reads_the_workspace_only_when_the_manifest_asks() -> TestResult {
    let ws = temp_workspace("read-model")?;
    let m = install(&ws, HOST_SH)?;
    let dirs = RunDirs::prepare(&ws, &m, "poke-1")?;
    let plan = plan_host_action(
        &m,
        "poke",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    )?;
    assert!(plan.read_denied.contains(&ws), "{:?}", plan.read_denied);
    assert!(plan.read_allowed.contains(&dirs.plugin_dir));
    if let Some(home) = std::env::var_os("HOME") {
        assert!(
            plan.read_denied
                .contains(&PathBuf::from(home).join(".penta"))
        );
    }

    let ro = install(
        &ws,
        &HOST_SH.replace(
            "  network: direct\n",
            "  network: direct\n  filesystem: workspace_ro\n",
        ),
    )?;
    assert!(workspace_readable(&ro));
    let (denied, allowed) = sandbox_read_rules(&ro, &dirs);
    assert!(!denied.contains(&ws));
    assert!(allowed.contains(&ws));
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec3 M4: at start, containers labelled with a Penta process that is gone are removed;
/// one labelled with a Penta still running (this test) is left alone.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_containers_of_an_exited_penta_are_removed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let ws = temp_workspace("leftovers")?;
    let client_dir = ws.join("client");
    std::fs::create_dir_all(client_dir.join("config"))?;
    let log = ws.join("docker.log");
    let fake = ws.join("docker");
    // `docker ps` lists containers labelled by: a dead Penta on this machine, a process id
    // that is now another process (this test's, with another start time), this Penta itself,
    // a dead Penta on another machine sharing the daemon, and a label in the old form.
    let me = container_owner();
    let mut parts = me.splitn(3, '/');
    let (machine, pid, start) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    assert!(!start.is_empty(), "no start time in {me}");
    let listing = [
        format!("penta-dead-r-1a2b\t{machine}/999999999/{start}"),
        format!("penta-reused-r-5e6f\t{machine}/{pid}/Thu_Jan_1_00:00:00_1970"),
        format!("penta-live-r-3c4d\t{me}"),
        format!("penta-remote-r-7a8b\t0123456789ab/999999999/{start}"),
        "penta-old-r-9c0d\t999999999".to_string(),
        // A Penta whose `ps` failed (empty start time), or a start time in another form:
        // never taken as dead.
        format!("penta-nostart-r-1111\t{machine}/999999999/"),
        format!("penta-badstart-r-2222\t{machine}/999999999/13-Dec-2026"),
    ]
    .join("\\n");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nif [ \"$1\" = ps ]; then printf '{listing}\\n'; fi\nif [ \"$1\" = rm ]; then echo \"$3\" >> '{}'; fi\n",
            log.display()
        ),
    )?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    let client = DockerClient {
        program: fake.display().to_string(),
        client_dir,
        host: None,
    };
    let removed = remove_leftover_containers(&client).await;
    assert_eq!(
        removed,
        vec![
            "penta-dead-r-1a2b".to_string(),
            "penta-reused-r-5e6f".to_string()
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&log)?.trim(),
        "penta-dead-r-1a2b\npenta-reused-r-5e6f"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec2 m5: a symlinked program is policy-checked and shown as the program it runs.
#[cfg(unix)]
#[test]
fn a_symlinked_program_is_checked_as_its_target() -> TestResult {
    let ws = temp_workspace("link-target")?;
    let venv = r#"
source:
  git: https://github.com/a/b
  commit: b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6
runtime:
  tier: 3
  network: direct
  host:
    command: ["{{source_dir}}/tool", "-V"]
    cwd: source
actions:
  - name: version
    description: Print the version.
    risk: passive
    args_template: []
"#;
    let m = install(&ws, venv)?;
    let src = ws.join("plugins/fake/src");
    std::fs::create_dir_all(&src)?;
    let elsewhere = temp_workspace("link-target-out")?;
    std::fs::write(elsewhere.join("nmap"), "#!/bin/sh\n")?;
    std::os::unix::fs::symlink(elsewhere.join("nmap"), src.join("tool"))?;
    let dirs = RunDirs::prepare(&ws, &m, "version-1")?;
    let locked = open_policy().with_passive_only_lock(true);
    let res = plan_host_action(
        &m,
        "version",
        &BTreeMap::new(),
        &dirs,
        &locked,
        &policy::EffectRules::default(),
        false,
    );
    assert!(matches!(res, Err(RunnerError::PolicyDenied(_))), "{res:?}");
    let plan = plan_host_action(
        &m,
        "version",
        &BTreeMap::new(),
        &dirs,
        &open_policy(),
        &policy::EffectRules::default(),
        true,
    )?;
    assert_eq!(
        plan.program_target,
        Some(std::fs::canonicalize(elsewhere.join("nmap"))?)
    );
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&elsewhere);
    Ok(())
}

/// SecExec2 m7: a proxy that is not on loopback is refused where the sandbox would hold the
/// tool to it, instead of leaving the tool silently without network.
#[test]
fn a_proxy_off_loopback_is_refused_where_it_cannot_be_enforced() {
    assert!(check_proxy_enforceable("http://0.0.0.0:8788", SandboxBackend::MacOsSeatbelt).is_err());
    assert!(
        check_proxy_enforceable("http://10.1.2.3:8788", SandboxBackend::MacOsSeatbelt).is_err()
    );
    assert!(
        check_proxy_enforceable("http://127.0.0.1:8788", SandboxBackend::MacOsSeatbelt).is_ok()
    );
    assert!(
        check_proxy_enforceable("http://10.1.2.3:8788", SandboxBackend::RestrictedSubprocess)
            .is_ok()
    );
    // Linux reaches the proxy through its job socket, so the proxy's own address is moot.
    assert!(
        check_proxy_enforceable("http://10.1.2.3:8788", SandboxBackend::LinuxBubblewrap).is_ok()
    );
}

/// SecExec2 m2: the plugin-folder fingerprint the approval binds to changes when a script is
/// rewritten (even to the same size), made executable, or a link is added.
#[cfg(unix)]
#[test]
fn the_plugin_tree_fingerprint_catches_rewritten_scripts() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let ws = temp_workspace("tree")?;
    install(&ws, HOST_SH)?;
    let dir = ws.join("plugins/fake");
    std::fs::create_dir_all(dir.join("src/lib"))?;
    std::fs::write(dir.join("src/lib/tool.py"), "print('a')\n")?;
    let first = installer::plugin_tree_digest(&dir, None)?;
    assert_eq!(first, installer::plugin_tree_digest(&dir, None)?);
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(dir.join("src/lib/tool.py"), "print('b')\n")?;
    let rewritten = installer::plugin_tree_digest(&dir, None)?;
    assert_ne!(first, rewritten);
    std::fs::set_permissions(
        dir.join("src/lib/tool.py"),
        std::fs::Permissions::from_mode(0o755),
    )?;
    let chmodded = installer::plugin_tree_digest(&dir, None)?;
    assert_ne!(rewritten, chmodded);
    std::os::unix::fs::symlink("/bin/sh", dir.join("src/lib/sh"))?;
    assert_ne!(chmodded, installer::plugin_tree_digest(&dir, None)?);
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// SecExec3 m7: the fingerprint covers the skill folder, and a link out of the tree is
/// followed far enough to see the file behind it replaced.
#[cfg(unix)]
#[test]
fn the_fingerprint_covers_the_skill_folder_and_files_behind_outside_links() -> TestResult {
    let ws = temp_workspace("tree-skill")?;
    install(&ws, HOST_SH)?;
    let dir = ws.join("plugins/fake");
    let skill = ws.join("skills/fake");
    std::fs::create_dir_all(&skill)?;
    std::fs::write(skill.join("helper.py"), "print('a')\n")?;
    let outside = ws.join("elsewhere");
    std::fs::create_dir_all(&outside)?;
    std::fs::write(outside.join("real.py"), "print('a')\n")?;
    std::os::unix::fs::symlink(outside.join("real.py"), dir.join("linked.py"))?;

    let first = installer::plugin_tree_digest(&dir, Some(&skill))?;
    assert_ne!(first, installer::plugin_tree_digest(&dir, None)?);
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(skill.join("helper.py"), "print('b')\n")?;
    let skill_changed = installer::plugin_tree_digest(&dir, Some(&skill))?;
    assert_ne!(
        first, skill_changed,
        "a rewritten skill script must change the fingerprint"
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(outside.join("real.py"), "print('b')\n")?;
    assert_ne!(
        skill_changed,
        installer::plugin_tree_digest(&dir, Some(&skill))?,
        "rewriting the file behind a link out of the tree must change the fingerprint"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// The effect gate for a plugin action: a manifest's own claim of `read` counts only for a
/// known read-only program, a declared `noisy` scanner asks, a declared `destructive` one is
/// refused, the passive-only lock admits reads only, and the engagement's rules decide what
/// each class gets.
#[cfg(unix)]
#[test]
fn plugin_actions_are_gated_by_their_effect_class() -> TestResult {
    let ws = temp_workspace("effect")?;
    let rules = policy::EffectRules::default();
    let plan = |yaml: &str,
                policy: &ScopePolicy,
                approved: bool|
     -> Result<_, Box<dyn std::error::Error>> {
        plan_with(&ws, yaml, policy, &rules, approved)
    };
    let open = open_policy();
    // The manifest says passive, but nothing says the program only reads.
    assert!(matches!(
        plan(HOST_SH, &open, false)?,
        Err(RunnerError::ApprovalRequired(_))
    ));
    assert!(plan(HOST_SH, &open, true)?.is_ok());
    let cat = HOST_SH.replace("[\"{{plugin_dir}}/poke\"]", "[\"cat\"]");
    assert!(
        plan(&cat, &open, false)?.is_ok(),
        "a known read-only program reads"
    );
    // The engagement's own rules apply to plugins.
    let block_mutate = policy::EffectRules::default()
        .with(policy::EffectClass::Mutate, policy::EffectAction::Block);
    assert!(matches!(
        plan_with(&ws, HOST_SH, &open, &block_mutate, true)?,
        Err(RunnerError::PolicyDenied(_))
    ));
    assert!(plan_with(&ws, &cat, &open, &block_mutate, false)?.is_ok());

    let noisy = HOST_SH.replace("risk: passive", "risk: passive\n    effect: noisy");
    assert!(matches!(
        plan(&noisy, &open, false)?,
        Err(RunnerError::ApprovalRequired(_))
    ));
    assert!(
        plan(&noisy, &open, true)?.is_ok(),
        "approval lets a noisy action run"
    );

    let destructive = HOST_SH.replace("risk: passive", "risk: passive\n    effect: destructive");
    assert!(
        matches!(
            plan(&destructive, &open, true)?,
            Err(RunnerError::PolicyDenied(_))
        ),
        "approval never lets a destructive action run"
    );

    let locked = open_policy().with_passive_only_lock(true);
    assert!(plan(&cat, &locked, false)?.is_ok(), "reads pass the lock");
    assert!(matches!(
        plan(&noisy, &locked, true)?,
        Err(RunnerError::PolicyDenied(_))
    ));
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

/// A shipped passive plugin is believed when the OS sandbox holds it off the network and to its
/// own run folder; the same manifest with direct network access is not, and counts as mutating.
#[cfg(unix)]
#[test]
fn a_shipped_passive_plugin_is_believed_only_inside_a_sandbox() -> TestResult {
    let shipped =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/security-audit");
    let yaml = std::fs::read_to_string(shipped.join("plugin.yaml"))?;
    let guide = std::fs::read_to_string(shipped.join("GUIDE.md"))?;
    let ws = temp_workspace("shipped")?;
    let plan = |yaml: &str| -> Result<_, Box<dyn Error>> {
        let dir = ws.join("plugins/security-audit");
        std::fs::create_dir_all(dir.join("src"))?;
        std::fs::create_dir_all(ws.join("skills/security-audit"))?;
        std::fs::write(dir.join("plugin.yaml"), yaml)?;
        std::fs::write(dir.join("GUIDE.md"), &guide)?;
        let m = PluginManifest::load_from_dir(&dir)?.0;
        let dirs = RunDirs::prepare(&ws, &m, "shipped-1")?;
        let mut values = BTreeMap::new();
        values.insert(
            "repo".to_string(),
            ParamValue::Text(ws.display().to_string()),
        );
        values.insert("request".to_string(), ParamValue::Text("audit".to_string()));
        Ok(plan_host_action(
            &m,
            "advise",
            &values,
            &dirs,
            &open_policy(),
            &policy::EffectRules::default(),
            false,
        ))
    };
    let sandboxed =
        policy::detect_sandbox_backend(true) != policy::SandboxBackend::RestrictedSubprocess;
    let held = plan(&yaml)?;
    if sandboxed {
        assert!(held.is_ok(), "{held:?}");
    } else {
        assert!(
            matches!(held, Err(RunnerError::ApprovalRequired(_))),
            "{held:?}"
        );
    }
    let direct = plan(&yaml.replace("network: none", "network: direct"))?;
    assert!(
        matches!(direct, Err(RunnerError::ApprovalRequired(_))),
        "{direct:?}"
    );
    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}
