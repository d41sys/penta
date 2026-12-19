//! Does a patch close the hole? The patch is checked as a diff, applied to a copy of the source,
//! built, and run in the lab. The fix earns L4 only when, on the patched build, the PoC and
//! every variant that worked before no longer fire (three runs each, clean control), the
//! application's benign requests still work, and the same holds after a factory reset; and
//! only when the unpatched build shows the PoC working, so the check itself is known to be able
//! to fail.

use std::path::{Path, PathBuf};

use domain::code_review::{parse_unified_diff, validate_confined_relative_path};
use domain::{PoeLevel, WorkspaceStore};
use lab::RunningTarget;
use policy::sandbox::{SandboxProfile, run_sandboxed_command};
use serde::{Deserialize, Serialize};

use crate::poc_intake::PocArtifact;
use crate::repro::{
    ReproEnv, ReproError, ReproReport, ReproStatus, RunLog, RunMode, probe, reproduce,
    target_policy,
};
use crate::verifier::{Oracle, PocRequest};

/// Most files of a source tree copied for patching.
const MAX_COPY_FILES: usize = 50_000;
/// Most bytes of a source tree copied.
const MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PATCH_FILES: usize = 200;

/// A request the application must keep answering correctly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenignCheck {
    pub name: String,
    pub request: PocRequest,
    /// Holds when the application behaves; it is judged on the patched build.
    pub oracle: Oracle,
}

#[derive(Debug)]
pub struct FixCheckInput<'a> {
    /// The unified diff.
    pub patch: &'a str,
    /// The unpatched source; it is copied and never modified.
    pub source_dir: &'a Path,
    pub poc: &'a PocArtifact,
    /// More attacks (a minimized PoC, the original, variants): each that works unpatched must fail
    /// patched.
    pub variants: &'a [PocArtifact],
    pub benign: &'a [BenignCheck],
    pub finding_id: Option<&'a str>,
    /// Scratch space for the patched copy.
    pub work_dir: &'a Path,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FixStatus {
    /// Every check held: the fix is shown to work.
    Verified,
    PatchRejected {
        reason: String,
    },
    PatchDoesNotApply {
        reason: String,
    },
    /// No lab could run the build.
    ConditionBlocked {
        reason: String,
    },
    BuildFailed {
        reason: String,
    },
    /// The unpatched build did not show the problem, so the check proves nothing.
    BaselineNotReproduced {
        baseline: String,
    },
    StillVulnerable {
        what: String,
    },
    BreaksBenign {
        what: String,
    },
    ResetRegressed,
    /// The attack is closed but no benign request was given, so only L3 is shown.
    NoBenignChecks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenignResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixCheckReport {
    pub status: FixStatus,
    pub applies: bool,
    pub files: Vec<String>,
    pub baseline: Option<ReproReport>,
    pub poc_after: Option<ReproReport>,
    pub variants_after: Vec<(String, ReproStatus)>,
    pub benign_after: Vec<BenignResult>,
    pub reset_replay: Option<ReproStatus>,
    /// `L4` only for [`FixStatus::Verified`].
    pub level: Option<PoeLevel>,
}

impl FixCheckReport {
    fn new(status: FixStatus) -> Self {
        Self {
            status,
            applies: false,
            files: Vec::new(),
            baseline: None,
            poc_after: None,
            variants_after: Vec::new(),
            benign_after: Vec::new(),
            reset_replay: None,
            level: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    /// No lab can be started here.
    Unavailable(String),
    Build(String),
}

/// How the unpatched and the patched application are started. The Docker harness builds the
/// source in an isolated step; tests use in-process servers.
#[allow(async_fn_in_trait)]
pub trait FixHarness {
    /// The unpatched build, from `tree`: a copy of the source made for this run.
    async fn baseline(&self, tree: &Path) -> Result<RunningTarget, HarnessError>;
    async fn patched(&self, patched_tree: &Path) -> Result<RunningTarget, HarnessError>;
    /// Factory reset of a running target.
    async fn reset(&self, target: &RunningTarget) -> Result<RunningTarget, HarnessError>;
    async fn tear_down(&self, target: &RunningTarget);
}

/// Builds the application from source in an isolated Docker step and runs it with the compose
/// file `compose_yaml`, in which `{{IMAGE}}` stands for the built image. The images are the
/// operator's own build, so they are not pinned by digest.
#[derive(Debug, Clone)]
pub struct DockerHarness {
    pub client: plugins::DockerClient,
    pub compose_yaml: String,
    /// Local image name the builds are tagged with.
    pub image: String,
    pub dockerfile: String,
    /// Let the build step reach the network (to fetch dependencies). Off by default.
    pub fetch_dependencies: bool,
    pub readiness: lab::Readiness,
    pub run_dir: PathBuf,
}

impl DockerHarness {
    async fn start(
        &self,
        tree: &Path,
        tag: &str,
        run_id: &str,
    ) -> Result<RunningTarget, HarnessError> {
        let image = format!("{}:{tag}", self.image);
        lab::build_image(
            &self.client,
            tree,
            &self.dockerfile,
            &image,
            self.fetch_dependencies,
        )
        .await
        .map_err(|e| HarnessError::Build(e.to_string()))?;
        lab::stand_up(
            &self.client,
            &lab::TargetSpec::Compose {
                yaml: self.compose_yaml.replace("{{IMAGE}}", &image),
            },
            &self.readiness,
            &self.run_dir,
            run_id,
            lab::TargetOptions {
                allow_unpinned_images: true,
            },
        )
        .await
        .map_err(|e| match e {
            lab::TargetError::DockerUnavailable(d) => HarnessError::Unavailable(d),
            other => HarnessError::Build(other.to_string()),
        })
    }
}

impl FixHarness for DockerHarness {
    async fn baseline(&self, tree: &Path) -> Result<RunningTarget, HarnessError> {
        lab::docker_available(&self.client)
            .await
            .map_err(|e| HarnessError::Unavailable(e.to_string()))?;
        self.start(tree, "baseline", "baseline").await
    }

    async fn patched(&self, patched_tree: &Path) -> Result<RunningTarget, HarnessError> {
        self.start(patched_tree, "patched", "patched").await
    }

    async fn reset(&self, target: &RunningTarget) -> Result<RunningTarget, HarnessError> {
        lab::reset(&self.client, target)
            .await
            .map_err(|e| HarnessError::Build(e.to_string()))
    }

    async fn tear_down(&self, target: &RunningTarget) {
        let _ = lab::tear_down(&self.client, target).await;
    }
}

/// The paths a patch touches, after checking each stays inside the tree.
pub fn patch_files(patch: &str) -> Result<Vec<String>, String> {
    let diff = parse_unified_diff(patch, None, None).map_err(|e| e.to_string())?;
    if diff.files.is_empty() {
        return Err("the patch changes no file".into());
    }
    if diff.files.len() > MAX_PATCH_FILES {
        return Err(format!(
            "the patch touches more than {MAX_PATCH_FILES} files"
        ));
    }
    let mut out = Vec::new();
    for f in &diff.files {
        if f.is_binary {
            return Err(format!(
                "{} is a binary change, which is not applied",
                f.path
            ));
        }
        for p in std::iter::once(&f.path).chain(f.old_path.iter()) {
            validate_confined_relative_path(Path::new(p)).map_err(|e| format!("{p}: {e}"))?;
            if p.split('/').any(|c| c == ".git") {
                return Err(format!("{p} is inside .git"));
            }
        }
        out.push(f.path.clone());
    }
    Ok(out)
}

/// Copy `src` to `dst` without `.git` and without following symlinks.
fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    fn walk(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> Result<(), String> {
        std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&entry.path(), &dst.join(&name), files, bytes)?;
            } else if meta.is_file() {
                *files += 1;
                *bytes += meta.len();
                if *files > MAX_COPY_FILES || *bytes > MAX_COPY_BYTES {
                    return Err("the source tree is too large to copy for patching".into());
                }
                std::fs::copy(entry.path(), dst.join(&name)).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    walk(src, dst, &mut 0, &mut 0)
}

async fn git_apply(
    workspace_root: &Path,
    tree: &Path,
    patch_file: &Path,
    check_only: bool,
) -> Result<(), String> {
    let work = patch_file.parent().unwrap_or(tree);
    let (deny_read, allow_read) = crate::repro::read_rules(workspace_root, work);
    let mut args = vec!["apply".to_string()];
    if check_only {
        args.push("--check".into());
    }
    args.push("--whitespace=nowarn".into());
    args.push(patch_file.display().to_string());
    let profile = SandboxProfile {
        working_dir: tree.to_path_buf(),
        allow_network: false,
        use_os_sandbox: true,
        proxy_url: None,
        timeout_secs: 60,
        max_output_bytes: 64 * 1024,
        // `git apply` looks for a repository in every folder above the tree, which includes
        // the workspace folder it may not read; naming a repository that is not there stops
        // the search.
        env_allowlist: [
            (
                "PATH".to_string(),
                "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin".to_string(),
            ),
            (
                "GIT_DIR".to_string(),
                work.join("no-repository").display().to_string(),
            ),
        ]
        .into_iter()
        .collect(),
        proxy_only: false,
        deny_read,
        allow_read,
        egress: None,
        local_ports: Vec::new(),
    };
    let out = run_sandboxed_command("git", &args, &profile)
        .await
        .map_err(|e| e.to_string())?;
    if out.exit_code == 0 {
        Ok(())
    } else {
        Err(out.stderr.chars().take(400).collect())
    }
}

/// Apply `patch` to a copy of `source` inside `work`; the copy's path.
pub async fn apply_patch_copy(
    workspace_root: &Path,
    source: &Path,
    patch: &str,
    work: &Path,
) -> Result<PathBuf, FixStatus> {
    let tree = work.join("patched");
    let _ = std::fs::remove_dir_all(&tree);
    copy_tree(source, &tree).map_err(|reason| FixStatus::PatchDoesNotApply { reason })?;
    let patch_file = work.join("fix.patch");
    std::fs::write(&patch_file, patch).map_err(|e| FixStatus::PatchDoesNotApply {
        reason: e.to_string(),
    })?;
    git_apply(workspace_root, &tree, &patch_file, true)
        .await
        .map_err(|reason| FixStatus::PatchDoesNotApply { reason })?;
    git_apply(workspace_root, &tree, &patch_file, false)
        .await
        .map_err(|reason| FixStatus::PatchDoesNotApply { reason })?;
    Ok(tree)
}

fn env_for<'a>(base: &ReproEnv<'a>, policy: &'a policy::ScopePolicy) -> ReproEnv<'a> {
    ReproEnv { policy, ..*base }
}

fn harness_blocked(e: HarnessError) -> FixStatus {
    match e {
        HarnessError::Unavailable(reason) => FixStatus::ConditionBlocked { reason },
        HarnessError::Build(reason) => FixStatus::BuildFailed { reason },
    }
}

/// Verify `input.patch` with `harness`.
pub async fn verify_fix<H: FixHarness>(
    env: &ReproEnv<'_>,
    harness: &H,
    input: &FixCheckInput<'_>,
) -> Result<FixCheckReport, ReproError> {
    let files = match patch_files(input.patch) {
        Ok(f) => f,
        Err(reason) => return Ok(FixCheckReport::new(FixStatus::PatchRejected { reason })),
    };
    std::fs::create_dir_all(input.work_dir).map_err(|e| ReproError::Invalid(e.to_string()))?;
    let tree = match apply_patch_copy(
        env.workspace_root,
        input.source_dir,
        input.patch,
        input.work_dir,
    )
    .await
    {
        Ok(t) => t,
        Err(status) => {
            let mut r = FixCheckReport::new(status);
            r.files = files;
            return Ok(r);
        }
    };
    let mut report = FixCheckReport::new(FixStatus::Verified);
    report.applies = true;
    report.files = files;

    let base_tree = input.work_dir.join("baseline");
    let _ = std::fs::remove_dir_all(&base_tree);
    if let Err(reason) = copy_tree(input.source_dir, &base_tree) {
        report.status = FixStatus::BuildFailed { reason };
        return Ok(report);
    }
    let baseline_target = match harness.baseline(&base_tree).await {
        Ok(t) => t,
        Err(e) => {
            report.status = harness_blocked(e);
            return Ok(report);
        }
    };
    let outcome = run_checks(env, harness, input, &tree, &baseline_target, &mut report).await;
    harness.tear_down(&baseline_target).await;
    outcome?;
    if report.status == FixStatus::Verified {
        report.level = Some(PoeLevel::L4);
    }
    Ok(report)
}

async fn run_checks<H: FixHarness>(
    env: &ReproEnv<'_>,
    harness: &H,
    input: &FixCheckInput<'_>,
    tree: &Path,
    baseline_target: &RunningTarget,
    report: &mut FixCheckReport,
) -> Result<(), ReproError> {
    // The unpatched build must show the problem, for the PoC and for each variant used.
    let base_policy = target_policy(baseline_target);
    let base_env = env_for(env, &base_policy);
    let baseline = reproduce(&base_env, input.poc, baseline_target).await?;
    let reproduced = matches!(baseline.status, ReproStatus::Reproduced { .. });
    report.baseline = Some(baseline.clone());
    if !reproduced {
        report.status = FixStatus::BaselineNotReproduced {
            baseline: baseline.status.label().to_string(),
        };
        return Ok(());
    }
    let mut live_variants = Vec::new();
    for v in input.variants {
        let r = reproduce(&base_env, v, baseline_target).await?;
        if matches!(r.status, ReproStatus::Reproduced { .. }) {
            live_variants.push(v);
        }
    }

    let patched = match harness.patched(tree).await {
        Ok(t) => t,
        Err(e) => {
            report.status = harness_blocked(e);
            return Ok(());
        }
    };
    let result = judge_patched(env, harness, input, &patched, &live_variants, report).await;
    harness.tear_down(&patched).await;
    result
}

async fn judge_patched<H: FixHarness>(
    env: &ReproEnv<'_>,
    harness: &H,
    input: &FixCheckInput<'_>,
    patched: &RunningTarget,
    variants: &[&PocArtifact],
    report: &mut FixCheckReport,
) -> Result<(), ReproError> {
    let policy = target_policy(patched);
    let penv = env_for(env, &policy);
    let after = reproduce(&penv, input.poc, patched).await?;
    let closed = matches!(after.status, ReproStatus::NotReproduced { .. });
    report.poc_after = Some(after.clone());
    if !closed {
        report.status = FixStatus::StillVulnerable {
            what: format!("the PoC after the patch: {}", after.status.label()),
        };
        return Ok(());
    }
    for v in variants {
        let r = reproduce(&penv, v, patched).await?;
        report.variants_after.push((v.id.clone(), r.status.clone()));
        if !matches!(r.status, ReproStatus::NotReproduced { .. }) {
            report.status = FixStatus::StillVulnerable {
                what: format!("variant {} after the patch: {}", v.id, r.status.label()),
            };
            return Ok(());
        }
    }
    let benign_ok = check_benign(&penv, patched, input.benign, &mut report.benign_after).await?;
    if !benign_ok {
        let broken = report
            .benign_after
            .iter()
            .filter(|b| !b.passed)
            .map(|b| b.name.clone())
            .collect::<Vec<_>>()
            .join(", ");
        report.status = FixStatus::BreaksBenign { what: broken };
        return Ok(());
    }
    // A factory reset must not bring the hole back, and the application must still behave.
    let fresh = match harness.reset(patched).await {
        Ok(t) => t,
        Err(e) => {
            report.status = harness_blocked(e);
            return Ok(());
        }
    };
    let fresh_policy = target_policy(&fresh);
    let fenv = env_for(env, &fresh_policy);
    let again = reproduce(&fenv, input.poc, &fresh).await?;
    report.reset_replay = Some(again.status.clone());
    let mut after_reset = Vec::new();
    let benign_after_reset = check_benign(&fenv, &fresh, input.benign, &mut after_reset).await?;
    harness.tear_down(&fresh).await;
    if !matches!(again.status, ReproStatus::NotReproduced { .. }) || !benign_after_reset {
        report.status = FixStatus::ResetRegressed;
        return Ok(());
    }
    if input.benign.is_empty() {
        report.status = FixStatus::NoBenignChecks;
    }
    Ok(())
}

async fn check_benign(
    env: &ReproEnv<'_>,
    target: &RunningTarget,
    checks: &[BenignCheck],
    out: &mut Vec<BenignResult>,
) -> Result<bool, ReproError> {
    let mut all = true;
    for c in checks {
        let log: Option<RunLog> =
            probe(env, target, &c.request, &c.oracle, RunMode::Control).await?;
        let (passed, detail) =
            log.map_or((false, "no answer".to_string()), |l| (l.fired, l.summary));
        all &= passed;
        out.push(BenignResult {
            name: c.name.clone(),
            passed,
            detail,
        });
    }
    Ok(all)
}

/// Store `report` and, when it verified a fix for a finding, record the retest at L4.
pub fn record_fix(
    store: &WorkspaceStore,
    poc: &PocArtifact,
    finding_id: Option<&str>,
    report: &FixCheckReport,
    now_ms: i64,
) -> Result<(), ReproError> {
    let store_err = |e: domain::StoreError| ReproError::Store(e.to_string());
    let json = serde_json::to_string(report).map_err(|e| ReproError::Store(e.to_string()))?;
    let label = match &report.status {
        FixStatus::Verified => "verified",
        FixStatus::PatchRejected { .. } => "patch_rejected",
        FixStatus::PatchDoesNotApply { .. } => "patch_does_not_apply",
        FixStatus::ConditionBlocked { .. } => "condition_blocked",
        FixStatus::BuildFailed { .. } => "build_failed",
        FixStatus::BaselineNotReproduced { .. } => "baseline_not_reproduced",
        FixStatus::StillVulnerable { .. } => "still_vulnerable",
        FixStatus::BreaksBenign { .. } => "breaks_benign",
        FixStatus::ResetRegressed => "reset_regressed",
        FixStatus::NoBenignChecks => "no_benign_checks",
    };
    store
        .put_poc_report(&poc.id, "fix_check", label, &json, now_ms)
        .map_err(store_err)?;
    let (Some(fid), Some(level)) = (finding_id, report.level) else {
        return Ok(());
    };
    let summary = format!(
        "Patch closes {}: {} after the patch and after a reset, {} benign checks pass",
        poc.id,
        report
            .poc_after
            .as_ref()
            .map_or("not reproduced", |r| r.status.label()),
        report.benign_after.len()
    );
    store
        .record_finding_retest_with_events(
            &domain::FindingRetestInput {
                finding_id: fid,
                timestamp_ms: now_ms,
                verdict: "fixed",
                status_code: report
                    .poc_after
                    .as_ref()
                    .and_then(|r| r.runs.first())
                    .and_then(|r| r.http_status),
                summary: &summary,
                evidence_blob_hash: None,
                poe_level: Some(level),
            },
            None,
        )
        .map_err(store_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poc_intake::{PocOracle, PocSource, parse_poc};
    use lab::{EnvFingerprint, PublishedPort, Readiness};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Vulnerable,
        Patched,
        Broken,
    }

    async fn serve(mode: Mode) -> RunningTarget {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let addr = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let line = req.lines().next().unwrap_or("");
                    let attack = line.contains("%27") || line.contains('\'');
                    let body = match (mode, attack) {
                        (Mode::Broken, _) => "internal error".to_string(),
                        (Mode::Vulnerable, true) => "SQL syntax error".to_string(),
                        (_, true) => "[]".to_string(),
                        (_, false) => "[{\"name\":\"phone\"}]".to_string(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        RunningTarget {
            project: "in-process".into(),
            compose_path: PathBuf::new(),
            ports: vec![PublishedPort {
                service: "app".into(),
                container_port: addr.port(),
                host_port: addr.port(),
            }],
            urls: vec![format!("http://{addr}")],
            fingerprint: EnvFingerprint {
                compose_sha256: "t".into(),
                images: Vec::new(),
                observed_version: None,
            },
            readiness: Readiness::default(),
        }
    }

    /// The patched tree decides what the "build" is: the harness reads `mode.txt` from it.
    struct InProcess {
        reset_regresses: bool,
        no_lab: bool,
        /// The tree the unpatched build was given.
        baseline_tree: std::sync::Mutex<Option<PathBuf>>,
    }

    impl FixHarness for InProcess {
        async fn baseline(&self, tree: &Path) -> Result<RunningTarget, HarnessError> {
            if let Ok(mut seen) = self.baseline_tree.lock() {
                *seen = Some(tree.to_path_buf());
            }
            if self.no_lab {
                return Err(HarnessError::Unavailable("docker is not installed".into()));
            }
            Ok(serve(Mode::Vulnerable).await)
        }
        async fn patched(&self, tree: &Path) -> Result<RunningTarget, HarnessError> {
            let text = std::fs::read_to_string(tree.join("mode.txt"))
                .map_err(|e| HarnessError::Build(e.to_string()))?;
            Ok(serve(match text.trim() {
                "parameterized" => Mode::Patched,
                "broken" => Mode::Broken,
                _ => Mode::Vulnerable,
            })
            .await)
        }
        async fn reset(&self, _: &RunningTarget) -> Result<RunningTarget, HarnessError> {
            Ok(serve(if self.reset_regresses {
                Mode::Vulnerable
            } else {
                Mode::Patched
            })
            .await)
        }
        async fn tear_down(&self, _: &RunningTarget) {}
    }

    fn patch_to(new: &str) -> String {
        format!(
            "diff --git a/mode.txt b/mode.txt\n--- a/mode.txt\n+++ b/mode.txt\n@@ -1 +1 @@\n-concatenated\n+{new}\n"
        )
    }

    struct Fixture {
        dir: PathBuf,
        store: WorkspaceStore,
        poc: PocArtifact,
        benign: Vec<BenignCheck>,
    }

    fn fixture(tag: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("penta-fix-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("src/mode.txt"), "concatenated\n")
            .unwrap_or_else(|e| panic!("{e}"));
        let poc = parse_poc(
            &PocSource::Curl("curl 'http://orig.test/api/products/search?q=%27'".into()),
            Some(PocOracle::Http {
                oracle: Oracle::BodyRegex {
                    pattern: "SQL syntax".into(),
                },
            }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let benign = vec![BenignCheck {
            name: "search for phone".into(),
            request: PocRequest {
                method: "GET".into(),
                url: "http://orig.test/api/products/search?q=phone".into(),
                headers: Default::default(),
                body: None,
            },
            oracle: Oracle::BodyRegex {
                pattern: "phone".into(),
            },
        }];
        Fixture {
            dir,
            store: WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}")),
            poc,
            benign,
        }
    }

    async fn run(fx: &Fixture, patch: &str, harness: &InProcess, benign: bool) -> FixCheckReport {
        let policy = policy::ScopePolicy::new(vec!["127.0.0.1".into()], Vec::new(), true);
        let env = ReproEnv {
            policy: &policy,
            store: &fx.store,
            blobs: None,
            proxy_url: None,
            work_dir: &fx.dir,
            workspace_root: &fx.dir,
            target_binary: None,
            affected: None,
            runs: 3,
        };
        let src = fx.dir.join("src");
        let work = fx.dir.join("work");
        let input = FixCheckInput {
            patch,
            source_dir: &src,
            poc: &fx.poc,
            variants: &[],
            benign: if benign { &fx.benign } else { &[] },
            finding_id: None,
            work_dir: &work,
        };
        verify_fix(&env, harness, &input)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn ok_harness() -> InProcess {
        InProcess {
            reset_regresses: false,
            no_lab: false,
            baseline_tree: std::sync::Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn a_patch_that_closes_the_hole_without_breaking_anything_earns_l4() {
        let fx = fixture("good");
        let harness = ok_harness();
        let r = run(&fx, &patch_to("parameterized"), &harness, true).await;
        assert_eq!(r.status, FixStatus::Verified, "{r:?}");
        // The unpatched build reads a copy, never the source folder it was given.
        let seen = harness.baseline_tree.lock().ok().and_then(|g| g.clone());
        assert!(
            seen.as_ref()
                .is_some_and(|t| t != &fx.dir.join("src") && t.starts_with(fx.dir.join("work"))),
            "{seen:?}"
        );
        assert_eq!(r.level, Some(PoeLevel::L4));
        assert!(r.applies && r.benign_after.iter().all(|b| b.passed));
        assert!(matches!(
            r.reset_replay,
            Some(ReproStatus::NotReproduced { .. })
        ));
        assert!(matches!(
            r.baseline.as_ref().map(|b| &b.status),
            Some(ReproStatus::Reproduced { .. })
        ));
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn a_patch_that_breaks_the_application_earns_no_level() {
        let fx = fixture("broken");
        let r = run(&fx, &patch_to("broken"), &ok_harness(), true).await;
        assert!(
            matches!(r.status, FixStatus::BreaksBenign { .. })
                || matches!(r.status, FixStatus::StillVulnerable { .. }),
            "{:?}",
            r.status
        );
        assert_eq!(r.level, None);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn a_patch_that_changes_nothing_that_matters_leaves_the_hole() {
        let fx = fixture("same");
        let r = run(
            &fx,
            &patch_to("concatenated-with-comment"),
            &ok_harness(),
            true,
        )
        .await;
        assert!(
            matches!(r.status, FixStatus::StillVulnerable { .. }),
            "{:?}",
            r.status
        );
        assert_eq!(r.level, None);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn a_fix_that_the_reset_undoes_is_not_a_fix() {
        let fx = fixture("reset");
        let r = run(
            &fx,
            &patch_to("parameterized"),
            &InProcess {
                reset_regresses: true,
                no_lab: false,
                baseline_tree: std::sync::Mutex::new(None),
            },
            true,
        )
        .await;
        assert_eq!(r.status, FixStatus::ResetRegressed);
        assert_eq!(r.level, None);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn without_benign_checks_the_level_is_withheld() {
        let fx = fixture("nobenign");
        let r = run(&fx, &patch_to("parameterized"), &ok_harness(), false).await;
        assert_eq!(r.status, FixStatus::NoBenignChecks);
        assert_eq!(r.level, None);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn a_patch_that_does_not_apply_or_escapes_the_tree_is_refused_before_any_build() {
        let fx = fixture("refuse");
        let wrong = "diff --git a/mode.txt b/mode.txt\n--- a/mode.txt\n+++ b/mode.txt\n@@ -1 +1 @@\n-something else\n+parameterized\n";
        let r = run(&fx, wrong, &ok_harness(), true).await;
        assert!(
            !r.applies && matches!(r.status, FixStatus::PatchDoesNotApply { .. }),
            "{:?}",
            r.status
        );
        let escape = "diff --git a/../../etc/passwd b/../../etc/passwd\n--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-x\n+y\n";
        let r = run(&fx, escape, &ok_harness(), true).await;
        assert!(
            matches!(r.status, FixStatus::PatchRejected { .. }),
            "{:?}",
            r.status
        );
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn without_a_lab_the_fix_is_blocked_not_verified() {
        let fx = fixture("nolab");
        let r = run(
            &fx,
            &patch_to("parameterized"),
            &InProcess {
                reset_regresses: false,
                no_lab: true,
                baseline_tree: std::sync::Mutex::new(None),
            },
            true,
        )
        .await;
        assert!(
            matches!(r.status, FixStatus::ConditionBlocked { .. }),
            "{:?}",
            r.status
        );
        assert_eq!(r.level, None);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn a_verified_fix_raises_the_finding_to_l4_in_the_ledger() {
        let fx = fixture("ledger");
        let r = run(&fx, &patch_to("parameterized"), &ok_harness(), true).await;
        fx.store
            .upsert_finding(&domain::FindingRecord {
                id: "f-1".into(),
                title: "SQL injection".into(),
                severity: "high".into(),
                vuln_class: "CWE-89".into(),
                status: "verified".into(),
                asset_id: None,
                traffic_id: None,
                summary: "s".into(),
                poc_script: None,
                created_at_ms: 1,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        record_fix(&fx.store, &fx.poc, Some("f-1"), &r, 9).unwrap_or_else(|e| panic!("{e}"));
        let triage = fx
            .store
            .list_finding_triages()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            triage
                .iter()
                .find(|t| t.finding_id == "f-1")
                .map(|t| t.poe_level.as_str()),
            Some("L4")
        );
        let rows = fx
            .store
            .list_poc_reports(&fx.poc.id, "fix_check")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rows.first().map(|r| r.status.as_str()), Some("verified"));
        let _ = std::fs::remove_dir_all(&fx.dir);
    }
}
