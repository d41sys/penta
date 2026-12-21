//! Reproduction of a proof of concept against a lab target, reported plainly.
//!
//! `Reproduced` needs the oracle to fire in every one of the runs (three by default), a control
//! that does not fire, and the environment fingerprint on record. Anything else is one of the
//! other four statuses; a failure to reproduce is never reported as "not vulnerable". HTTP
//! exchanges are sent through the replay path (scope policy, DNS pinning) and stored in History
//! as `poc` traffic; script and binary PoCs run in the OS sandbox with no host secrets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use domain::blobs::BlobStore;
use domain::{HeaderList, PoeLevel, TrafficRecord, TrafficTool, WorkspaceStore, parse_crash_trace};
use lab::{EnvFingerprint, RunningTarget};
use policy::ScopePolicy;
use policy::sandbox::{
    SandboxBackend, SandboxProfile, detect_sandbox_backend, proxy_only_enforced,
    run_sandboxed_command,
};
use proxy::replay::{ReplayError, ReplayOptions, ReplayRequest, replay_with_options};
use proxy::suite::ToolSource;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::cve_advisory::CveAdvisory;
use crate::minimize::{Budget, Part, Verdict, ddmin, join_http, split_http};
use crate::poc_intake::{PocArtifact, PocKind, PocOracle, PocStatus};
use crate::verifier::{Observation, PocRequest};

/// Runs of the attack the oracle must fire in.
pub const DEFAULT_RUNS: u8 = 3;
const SCRIPT_TIMEOUT_SECS: u64 = 30;
const SCRIPT_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ReproError {
    #[error("this PoC is a lead from an advisory and is never run; import its content first")]
    Lead,
    #[error("this PoC has nothing to run for its kind ({0})")]
    NotRunnable(&'static str),
    #[error("the PoC has no oracle")]
    NoOracle,
    #[error("policy denied the PoC: {0}")]
    Policy(String),
    #[error("invalid PoC: {0}")]
    Invalid(String),
    #[error("workspace store error: {0}")]
    Store(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReproStatus {
    Reproduced { runs: u8 },
    NotReproduced { runs: u8 },
    ConditionBlocked { reason: String },
    TargetUnavailable { reason: String },
    Inconclusive { reason: String },
}

impl ReproStatus {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Reproduced { .. } => "reproduced",
            Self::NotReproduced { .. } => "not_reproduced",
            Self::ConditionBlocked { .. } => "condition_blocked",
            Self::TargetUnavailable { .. } => "target_unavailable",
            Self::Inconclusive { .. } => "inconclusive",
        }
    }

    /// One plain sentence for a person, naming what was and was not shown.
    #[must_use]
    pub fn sentence(&self) -> String {
        match self {
            Self::Reproduced { runs } => {
                format!(
                    "Reproduced: the oracle fired in {runs} of {runs} runs and not on the control."
                )
            }
            Self::NotReproduced { runs } => format!(
                "Not reproduced in {runs} runs on this environment. That does not show the target is not vulnerable."
            ),
            Self::ConditionBlocked { reason } => format!("Blocked: {reason}."),
            Self::TargetUnavailable { reason } => format!("Target unavailable: {reason}."),
            Self::Inconclusive { reason } => format!("Inconclusive: {reason}."),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Attack,
    Control,
}

impl RunMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Attack => "attack",
            Self::Control => "control",
        }
    }
}

/// One run of the PoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunLog {
    pub mode: RunMode,
    pub fired: bool,
    pub http_status: Option<u16>,
    pub exit_code: Option<i32>,
    /// The History row of the exchange, for an HTTP PoC.
    pub traffic_id: Option<i64>,
    pub elapsed_ms: u64,
    /// What was seen, short.
    pub summary: String,
    /// A process run whose oracle held but that nothing outside the process confirmed: no
    /// exchange reached the target and the operating system did not see the signal. Its
    /// output is the PoC's own word.
    #[serde(default)]
    pub self_reported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproReport {
    pub status: ReproStatus,
    pub runs: Vec<RunLog>,
    pub control: Option<RunLog>,
    pub fingerprint: EnvFingerprint,
    pub poc_sha256: String,
    pub traffic_ids: Vec<i64>,
    /// What the advisory's affected range said about the observed version, when one was given.
    pub range_note: Option<String>,
}

/// An advisory's claim about the target, checked against what the target reports.
#[derive(Debug, Clone, Copy)]
pub struct AffectedCheck<'a> {
    pub advisory: &'a CveAdvisory,
    pub package: &'a str,
    pub observed_version: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReproEnv<'a> {
    /// The run's scope: it must allow the target's loopback address.
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    /// The Penta proxy, through which a script PoC reaches the target.
    pub proxy_url: Option<&'a str>,
    /// Scratch folder for scripts and binaries; nothing else of the host is visible to them.
    pub work_dir: &'a Path,
    /// The workspace folder. Sandboxed runs cannot read it (nor Penta's home folder); only
    /// their own scratch folder is readable.
    pub workspace_root: &'a Path,
    /// The program a crash input is fed to.
    pub target_binary: Option<&'a Path>,
    pub affected: Option<AffectedCheck<'a>>,
    pub runs: u8,
}

/// What a sandboxed run started by Penta may not read, and the one folder inside it that it may:
/// the workspace and Penta's home folder (settings, workspace list, docker client) are hidden,
/// `run_dir` is readable.
#[must_use]
pub fn read_rules(workspace_root: &Path, run_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut deny = vec![workspace_root.to_path_buf()];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        deny.push(PathBuf::from(home).join(".penta"));
    }
    (deny, vec![run_dir.to_path_buf()])
}

/// Program, arguments, whether it may reach the network, whether only through the proxy, and
/// extra environment variables.
type Launch = (String, Vec<String>, bool, bool, Vec<(&'static str, String)>);

/// The scope a run against `target` needs: the loopback ports the lab published for it, each
/// as `host:port`, and nothing else on the machine.
#[must_use]
pub fn target_policy(target: &RunningTarget) -> ScopePolicy {
    let hosts = target
        .urls
        .iter()
        .filter_map(|u| {
            let url = Url::parse(u).ok()?;
            Some(format!(
                "{}:{}",
                url.host_str()?,
                url.port_or_known_default()?
            ))
        })
        .collect();
    ScopePolicy::new(hosts, Vec::new(), true)
}

/// `req` aimed at `base`: scheme, host and port replaced, path and query kept.
pub fn retarget(req: &PocRequest, base: &str) -> Result<PocRequest, ReproError> {
    let invalid = |e: &dyn std::fmt::Display| ReproError::Invalid(e.to_string());
    let mut url = Url::parse(&req.url).map_err(|e| invalid(&e))?;
    let base = Url::parse(base).map_err(|e| invalid(&e))?;
    url.set_scheme(base.scheme())
        .map_err(|()| ReproError::Invalid("cannot set the scheme".into()))?;
    url.set_host(base.host_str()).map_err(|e| invalid(&e))?;
    url.set_port(base.port())
        .map_err(|()| ReproError::Invalid("cannot set the port".into()))?;
    let mut out = req.clone();
    out.url = url.to_string();
    out.headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
    Ok(out)
}

enum Sent {
    Ok(Box<RunLog>),
    Unavailable(String),
}

async fn send_http(
    env: &ReproEnv<'_>,
    req: &PocRequest,
    mode: RunMode,
    oracle: &crate::verifier::Oracle,
) -> Result<Sent, ReproError> {
    let replay = ReplayRequest {
        method: req.method.clone(),
        url: req.url.clone(),
        headers: req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<HeaderList>(),
        body: req.body.clone().unwrap_or_default().into_bytes(),
    };
    let options = ReplayOptions {
        blobs: env.blobs,
        tool_source: ToolSource::Poc,
        actor_label: "poc",
        redirect_cookies: false,
        ..ReplayOptions::default()
    };
    let resp = match replay_with_options(&replay, env.policy, env.store, options).await {
        Ok(r) => r,
        Err(ReplayError::PolicyDenied(why)) => return Err(ReproError::Policy(why)),
        Err(ReplayError::InvalidUrl(u, why)) => {
            return Err(ReproError::Invalid(format!("{u}: {why}")));
        }
        Err(ReplayError::Store(e)) => return Err(ReproError::Store(e)),
        Err(e) => return Ok(Sent::Unavailable(e.to_string())),
    };
    let obs = Observation {
        status: resp.status_code,
        headers: resp
            .headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: resp.body.clone(),
        elapsed: std::time::Duration::from_millis(resp.duration_ms),
        callbacks: Vec::new(),
    };
    let fired = oracle
        .evaluate(&obs)
        .map_err(|e| ReproError::Invalid(e.to_string()))?;
    Ok(Sent::Ok(Box::new(RunLog {
        mode,
        fired,
        http_status: Some(resp.status_code),
        exit_code: None,
        traffic_id: Some(resp.traffic_id),
        elapsed_ms: resp.duration_ms,
        summary: format!("HTTP {}, {} body bytes", resp.status_code, resp.body.len()),
        self_reported: false,
    })))
}

// ----- process PoCs -------------------------------------------------------------------------

/// Whether a finished process satisfies a [`PocOracle::ProcessExit`].
fn process_oracle_fired(
    oracle: &PocOracle,
    exit_code: i32,
    signal: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> bool {
    let PocOracle::ProcessExit {
        confirm: None,
        signal: want_signal,
        exit_code: want_code,
        stdout_contains,
        stderr_contains,
        crash_fingerprint,
    } = oracle
    else {
        return false;
    };
    let named = |v: &Vec<String>| {
        v.iter()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .collect::<Vec<_>>()
    };
    want_signal.is_none_or(|s| signal == Some(s))
        && want_code.is_none_or(|c| c == exit_code)
        && named(stdout_contains).iter().all(|m| stdout.contains(m))
        && named(stderr_contains).iter().all(|m| stderr.contains(m))
        && crash_fingerprint
            .as_ref()
            .is_none_or(|fp| parse_crash_trace(stderr).is_ok_and(|r| &r.fingerprint == fp))
}

fn sandbox_env(extra: &[(&str, String)]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin".to_string(),
    );
    for (k, v) in extra {
        env.insert((*k).to_string(), v.clone());
    }
    env
}

fn write_private(path: &Path, bytes: &[u8], executable: bool) -> Result<(), ReproError> {
    std::fs::write(path, bytes)
        .map_err(|e| ReproError::Invalid(format!("{}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| ReproError::Invalid(e.to_string()))?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

enum Ran {
    Done(RunLog),
    Blocked(String),
}

/// A script, binary or crash-input run in the OS sandbox.
async fn run_process(
    env: &ReproEnv<'_>,
    poc: &PocArtifact,
    base: &str,
    mode: RunMode,
    oracle: &PocOracle,
) -> Result<Ran, ReproError> {
    let backend = detect_sandbox_backend(true);
    if backend == SandboxBackend::RestrictedSubprocess {
        return Ok(Ran::Blocked(
            "this kind of PoC runs only inside an OS sandbox, and none is available here (requires --sandbox)".into(),
        ));
    }
    let dir = env.work_dir.join(format!("{}-{}", poc.id, mode.as_str()));
    std::fs::create_dir_all(&dir).map_err(|e| ReproError::Invalid(e.to_string()))?;
    // This run's proxy identity, registered until the function returns.
    let mut identity: Option<proxy::poc_identity::PocIdentity> = None;
    let (program, args, allow_network, proxy_only, extra_env): Launch = match poc.kind {
        PocKind::Script => {
            let script = poc
                .script
                .as_ref()
                .ok_or(ReproError::NotRunnable("script"))?;
            let Some(proxy) = env.proxy_url else {
                return Ok(Ran::Blocked(
                    "a script PoC reaches the target only through the Penta proxy, which is not running".into(),
                ));
            };
            if !proxy_only_enforced(backend) {
                return Ok(Ran::Blocked(
                    policy::sandbox::proxy_only_unavailable_reason().to_string(),
                ));
            }
            let id = proxy::poc_identity::PocIdentity::register().map_err(|e| {
                ReproError::Invalid(format!("cannot register the run's identity: {e}"))
            })?;
            let proxy_with_identity = id.proxy_url(proxy);
            identity = Some(id);
            let (interp, pre) = script.lang.interpreter();
            let path = dir.join("poc");
            write_private(&path, script.body.as_bytes(), false)?;
            let mut args: Vec<String> = pre.iter().map(|s| (*s).to_string()).collect();
            args.push(path.display().to_string());
            (
                interp.to_string(),
                args,
                true,
                true,
                vec![
                    ("PENTA_TARGET", base.to_string()),
                    ("PENTA_MODE", mode.as_str().to_string()),
                    ("HTTP_PROXY", proxy_with_identity.clone()),
                    ("http_proxy", proxy_with_identity.clone()),
                    ("HTTPS_PROXY", proxy_with_identity.clone()),
                    ("https_proxy", proxy_with_identity),
                ],
            )
        }
        PocKind::Binary => {
            let bytes = poc.input().ok_or(ReproError::NotRunnable("binary"))?;
            let path = dir.join("poc.bin");
            write_private(&path, &bytes, true)?;
            (
                path.display().to_string(),
                Vec::new(),
                false,
                false,
                vec![("PENTA_MODE", mode.as_str().to_string())],
            )
        }
        PocKind::Crash => {
            let Some(bin) = env.target_binary else {
                return Ok(Ran::Blocked(
                    "a crash input needs the program it crashes; none was given".into(),
                ));
            };
            let bytes = if mode == RunMode::Attack {
                poc.input().ok_or(ReproError::NotRunnable("crash input"))?
            } else {
                b"penta-control\n".to_vec()
            };
            let path = dir.join("input.bin");
            write_private(&path, &bytes, false)?;
            (
                bin.display().to_string(),
                vec![path.display().to_string()],
                false,
                false,
                Vec::new(),
            )
        }
        _ => return Err(ReproError::NotRunnable("this kind of PoC runs no process")),
    };
    let mut env_map = sandbox_env(&extra_env);
    env_map.insert("HOME".to_string(), dir.display().to_string());
    let (deny_read, allow_read) = read_rules(env.workspace_root, &dir);
    let before = newest_traffic_id(env.store);
    let profile = SandboxProfile {
        working_dir: dir,
        allow_network,
        use_os_sandbox: true,
        proxy_url: proxy_only.then(|| env.proxy_url.unwrap_or_default().to_string()),
        timeout_secs: SCRIPT_TIMEOUT_SECS,
        max_output_bytes: SCRIPT_OUTPUT_BYTES,
        env_allowlist: env_map,
        proxy_only,
        deny_read,
        allow_read,
        egress: None,
        local_ports: Vec::new(),
    };
    let out = match run_sandboxed_command(&program, &args, &profile).await {
        Ok(o) => o,
        Err(e) => return Ok(Ran::Blocked(format!("the sandbox could not run it: {e}"))),
    };
    let fired = process_oracle_fired(oracle, out.exit_code, out.signal, &out.stdout, &out.stderr);
    // What the run's own output says is the PoC's word. It counts only with evidence the
    // process cannot write: for a crash input, the signal the operating system saw; for a
    // script, an exchange its own proxy identity recorded whose response satisfies the
    // `confirm` oracle.
    let exchanges = exchanges_since(env.store, before, base);
    drop(identity);
    let os_signal = poc.kind == PocKind::Crash
        && matches!(
            oracle,
            PocOracle::ProcessExit { signal: Some(s), .. } if out.signal == Some(*s)
        );
    // Any one of the run's exchanges may carry the proof (a script can make several requests).
    let proof = confirming_exchange(oracle, poc.kind, env.blobs, &exchanges);
    // On the control run the confirming oracle must not hold on any recorded response: if it
    // does, the oracle does not tell the attack from the control, so the control "fires".
    let self_reported = fired && !os_signal && proof.is_none();
    let fired = fired || (mode == RunMode::Control && proof.is_some());
    let exchange_id = proof.or(exchanges.first()).map(|t| t.id);
    Ok(Ran::Done(RunLog {
        mode,
        fired,
        self_reported,
        http_status: None,
        exit_code: Some(out.exit_code),
        traffic_id: exchange_id,
        elapsed_ms: out.duration_ms,
        summary: format!(
            "exit {}, {} stdout bytes, {} stderr bytes{}",
            out.exit_code,
            out.stdout.len(),
            out.stderr.len(),
            if out.truncated {
                ", output truncated"
            } else {
                ""
            }
        ),
    }))
}

fn newest_traffic_id(store: &WorkspaceStore) -> i64 {
    store
        .list_traffic(1)
        .ok()
        .and_then(|v| v.first().map(|t| t.id))
        .unwrap_or(0)
}

/// Every exchange this run's own PoC traffic recorded after `before` with the target's host
/// and port, newest first. The proxy tags only traffic that carries a registered run identity
/// as `Poc`, so browsing, another tool or a forged credential does not count.
fn exchanges_since(store: &WorkspaceStore, before: i64, base: &str) -> Vec<TrafficRecord> {
    let Ok(url) = Url::parse(base) else {
        return Vec::new();
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Vec::new();
    };
    let authority = format!("{host}:{port}");
    store
        .list_traffic(500)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            t.id > before && t.tool == TrafficTool::Poc && (t.host == authority || t.host == host)
        })
        .collect()
}

/// The first of `exchanges` whose recorded response satisfies the script's `confirm` oracle.
fn confirming_exchange<'a>(
    oracle: &PocOracle,
    kind: PocKind,
    blobs: Option<&BlobStore>,
    exchanges: &'a [TrafficRecord],
) -> Option<&'a TrafficRecord> {
    match (oracle, blobs) {
        (
            PocOracle::ProcessExit {
                confirm: Some(c), ..
            },
            Some(blobs),
        ) if kind == PocKind::Script => exchanges.iter().find(|rec| {
            c.evaluate(&recorded_observation(blobs, rec))
                .unwrap_or(false)
        }),
        _ => None,
    }
}

/// The response a stored exchange recorded, as the oracles read it.
fn recorded_observation(blobs: &BlobStore, rec: &TrafficRecord) -> Observation {
    let headers = HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
    let encoding = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.to_string());
    let raw = rec
        .response_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let mut body = proxy::decode_body_for_text(encoding.as_deref(), &raw).into_bytes();
    if body.is_empty() {
        body = raw;
    }
    Observation {
        status: rec.status_code,
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body,
        elapsed: std::time::Duration::ZERO,
        callbacks: Vec::new(),
    }
}

/// How the runs and the control add up. `range` is the advisory check's verdict: `Some(true)`
/// the observed version is in the affected range, `Some(false)` it is outside, `None` unknown
/// (or no advisory involved, see `range_required`).
fn classify(
    attacks: &[RunLog],
    control: Option<&RunLog>,
    range: Option<bool>,
    range_required: bool,
) -> ReproStatus {
    let n = u8::try_from(attacks.len()).unwrap_or(u8::MAX);
    let fired = attacks.iter().filter(|r| r.fired).count();
    let Some(control) = control else {
        return ReproStatus::Inconclusive {
            reason: "no control run was made, so a hit proves nothing about the payload".into(),
        };
    };
    if control.fired {
        return ReproStatus::Inconclusive {
            reason: "the oracle also fired on the control, so it does not depend on the payload"
                .into(),
        };
    }
    if fired == attacks.len() && !attacks.is_empty() {
        if attacks.iter().any(|r| r.self_reported) {
            return ReproStatus::Inconclusive {
                reason: "process claim: the oracle is self-reported. The process said it worked, but the run recorded no response from the target that satisfies the confirming oracle, and the operating system saw no crash signal".into(),
            };
        }
        return ReproStatus::Reproduced { runs: n };
    }
    if fired > 0 {
        return ReproStatus::Inconclusive {
            reason: format!(
                "the oracle fired in {fired} of {n} runs; the PoC is not reliable here"
            ),
        };
    }
    match range {
        Some(false) => ReproStatus::ConditionBlocked {
            reason: "the target's version is outside the advisory's affected range".into(),
        },
        None if range_required => ReproStatus::Inconclusive {
            reason: "the target's version is unknown, so it cannot be said whether it is in the affected range".into(),
        },
        _ => ReproStatus::NotReproduced { runs: n },
    }
}

enum ProcessRuns {
    Done {
        attacks: Vec<RunLog>,
        control: RunLog,
    },
    Blocked {
        reason: String,
        attacks: Vec<RunLog>,
    },
}

/// `runs` attack runs and one control run of a process PoC.
async fn process_runs(
    env: &ReproEnv<'_>,
    poc: &PocArtifact,
    base: &str,
    oracle: &PocOracle,
    runs: u8,
) -> Result<ProcessRuns, ReproError> {
    let mut attacks = Vec::new();
    for _ in 0..runs {
        match run_process(env, poc, base, RunMode::Attack, oracle).await? {
            Ran::Done(log) => attacks.push(log),
            Ran::Blocked(reason) => return Ok(ProcessRuns::Blocked { reason, attacks }),
        }
    }
    match run_process(env, poc, base, RunMode::Control, oracle).await? {
        Ran::Done(control) => Ok(ProcessRuns::Done { attacks, control }),
        Ran::Blocked(reason) => Ok(ProcessRuns::Blocked { reason, attacks }),
    }
}

/// What a crash-input PoC run on its own, with no lab target, showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessReport {
    pub status: ReproStatus,
    pub runs: Vec<RunLog>,
    pub control: Option<RunLog>,
    pub poc_sha256: String,
}

/// Run a crash-input PoC against `env.target_binary` in the OS sandbox: `env.runs` attack runs
/// and one control run, judged like [`reproduce`] (every run must fire, the control must not,
/// and a run that only says it worked is not accepted). No lab target is involved; the program
/// gets no network.
pub async fn reproduce_process(
    env: &ReproEnv<'_>,
    poc: &PocArtifact,
) -> Result<ProcessReport, ReproError> {
    if poc.kind != PocKind::Crash {
        return Err(ReproError::NotRunnable(
            "only a crash input runs without a lab target",
        ));
    }
    let oracle = poc.oracle.as_ref().ok_or(ReproError::NoOracle)?;
    if !matches!(oracle, PocOracle::ProcessExit { .. }) {
        return Err(ReproError::Invalid(
            "a crash input needs a process oracle".into(),
        ));
    }
    let runs = env.runs.clamp(1, 10);
    let report = |status, runs, control| ProcessReport {
        status,
        runs,
        control,
        poc_sha256: poc.source_sha256.clone(),
    };
    Ok(match process_runs(env, poc, "", oracle, runs).await? {
        ProcessRuns::Blocked { reason, attacks } => {
            report(ReproStatus::ConditionBlocked { reason }, attacks, None)
        }
        ProcessRuns::Done { attacks, control } => {
            let status = classify(&attacks, Some(&control), None, false);
            report(status, attacks, Some(control))
        }
    })
}

/// Run `poc` against `target` and report what happened.
pub async fn reproduce(
    env: &ReproEnv<'_>,
    poc: &PocArtifact,
    target: &RunningTarget,
) -> Result<ReproReport, ReproError> {
    if poc.status == PocStatus::Lead {
        return Err(ReproError::Lead);
    }
    let oracle = poc.oracle.as_ref().ok_or(ReproError::NoOracle)?;
    let runs = env.runs.clamp(1, 10);
    let (range, range_note, range_required) = match env.affected {
        Some(a) => match a.observed_version {
            Some(v) => {
                let verdict = a.advisory.affects(a.package, v);
                let note = match verdict {
                    Some(true) => format!("{} {v} is in the advisory's affected range", a.package),
                    Some(false) => {
                        format!("{} {v} is outside the advisory's affected range", a.package)
                    }
                    None => format!(
                        "the advisory names no range this version of {} can be compared with",
                        a.package
                    ),
                };
                (verdict, Some(note), true)
            }
            None => (
                None,
                Some("the target's version was not observed".to_string()),
                true,
            ),
        },
        None => (None, None, false),
    };
    let mut fingerprint = target.fingerprint.clone();
    if let Some(a) = env.affected {
        fingerprint.observed_version = a.observed_version.map(str::to_string);
    }
    let unavailable = |reason: String, attacks: Vec<RunLog>| ReproReport {
        status: ReproStatus::TargetUnavailable { reason },
        traffic_ids: attacks.iter().filter_map(|r| r.traffic_id).collect(),
        runs: attacks,
        control: None,
        fingerprint: fingerprint.clone(),
        poc_sha256: poc.source_sha256.clone(),
        range_note: range_note.clone(),
    };
    let blocked = |reason: String, attacks: Vec<RunLog>| ReproReport {
        status: ReproStatus::ConditionBlocked { reason },
        traffic_ids: attacks.iter().filter_map(|r| r.traffic_id).collect(),
        runs: attacks,
        control: None,
        fingerprint: fingerprint.clone(),
        poc_sha256: poc.source_sha256.clone(),
        range_note: range_note.clone(),
    };

    let mut attacks = Vec::new();
    let mut control = None;
    match oracle {
        PocOracle::Http { oracle: http } => {
            let base = target
                .base_url(None)
                .ok_or_else(|| ReproError::Invalid("the target publishes no port".into()))?;
            let attack_req = retarget(
                poc.request
                    .as_ref()
                    .ok_or(ReproError::NotRunnable("an HTTP PoC with no request"))?,
                &base,
            )?;
            for _ in 0..runs {
                match send_http(env, &attack_req, RunMode::Attack, http).await? {
                    Sent::Ok(log) => attacks.push(*log),
                    Sent::Unavailable(why) => return Ok(unavailable(why, attacks)),
                }
            }
            if let Some(c) = &poc.control {
                let control_req = retarget(c, &base)?;
                match send_http(env, &control_req, RunMode::Control, http).await? {
                    Sent::Ok(log) => control = Some(*log),
                    Sent::Unavailable(why) => return Ok(unavailable(why, attacks)),
                }
            }
        }
        PocOracle::ProcessExit { .. } => {
            let base = target.base_url(None).unwrap_or_default();
            match process_runs(env, poc, &base, oracle, runs).await? {
                ProcessRuns::Done {
                    attacks: a,
                    control: c,
                } => {
                    attacks = a;
                    control = Some(c);
                }
                ProcessRuns::Blocked { reason, attacks } => return Ok(blocked(reason, attacks)),
            }
        }
    }
    let status = classify(&attacks, control.as_ref(), range, range_required);
    let traffic_ids = attacks
        .iter()
        .chain(control.iter())
        .filter_map(|r| r.traffic_id)
        .collect();
    Ok(ReproReport {
        status,
        runs: attacks,
        control,
        fingerprint,
        poc_sha256: poc.source_sha256.clone(),
        traffic_ids,
        range_note,
    })
}

/// One request sent to `target` and judged by `oracle`, recorded in History like a PoC run.
/// `None` when the target did not answer.
pub async fn probe(
    env: &ReproEnv<'_>,
    target: &RunningTarget,
    req: &PocRequest,
    oracle: &crate::verifier::Oracle,
    mode: RunMode,
) -> Result<Option<RunLog>, ReproError> {
    let base = target
        .base_url(None)
        .ok_or_else(|| ReproError::Invalid("the target publishes no port".into()))?;
    match send_http(env, &retarget(req, &base)?, mode, oracle).await? {
        Sent::Ok(log) => Ok(Some(*log)),
        Sent::Unavailable(_) => Ok(None),
    }
}

/// A PoC cut down to what the oracle needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimizedPoc {
    pub poc: PocArtifact,
    pub kept: Vec<Part>,
    pub original_parts: usize,
    pub tests_run: u32,
    pub one_minimal: bool,
    pub truncated: bool,
    pub unresolved: u32,
    /// The minimal request with its first kept part removed: the oracle must not fire.
    pub key_part_removed: Option<RunLog>,
    /// Three-run reproduction of the minimal PoC with its control.
    pub confirmation: ReproReport,
}

/// Shrink an HTTP PoC with delta debugging against the live target. The minimal request is
/// accepted only when [`reproduce`] confirms it three times with a clean control; otherwise
/// the original is kept and the report says so through its status.
pub async fn minimize_http(
    env: &ReproEnv<'_>,
    poc: &PocArtifact,
    target: &RunningTarget,
    budget: Budget,
) -> Result<MinimizedPoc, ReproError> {
    let (Some(original), Some(PocOracle::Http { oracle })) = (&poc.request, &poc.oracle) else {
        return Err(ReproError::NotRunnable(
            "only an HTTP PoC with an HTTP oracle can be minimized",
        ));
    };
    let base = target
        .base_url(None)
        .ok_or_else(|| ReproError::Invalid("the target publishes no port".into()))?;
    let parts = split_http(original);
    let failure: std::cell::RefCell<Option<ReproError>> = std::cell::RefCell::new(None);
    let judge = |req: PocRequest| {
        let (base, failure) = (&base, &failure);
        async move {
            let aimed = match retarget(&req, base) {
                Ok(r) => r,
                Err(e) => {
                    *failure.borrow_mut() = Some(e);
                    return Verdict::Unresolved;
                }
            };
            match send_http(env, &aimed, RunMode::Attack, oracle).await {
                Ok(Sent::Ok(log)) if log.fired => Verdict::Fail,
                Ok(Sent::Ok(_)) => Verdict::Pass,
                Ok(Sent::Unavailable(_)) => Verdict::Unresolved,
                Err(e) => {
                    *failure.borrow_mut() = Some(e);
                    Verdict::Unresolved
                }
            }
        }
    };
    let result = ddmin(&parts, budget, |c: Vec<Part>| {
        judge(join_http(&c, original))
    })
    .await;
    if let Some(e) = failure.into_inner() {
        return Err(e);
    }
    let minimal_req = join_http(&result.minimal, original);
    let candidate = poc.with_request(
        minimal_req,
        &format!(
            "minimized from {} ({} -> {} parts)",
            poc.id,
            parts.len(),
            result.minimal.len()
        ),
    );
    let key_part_removed = match result.minimal.split_first() {
        Some((_, rest)) => {
            let without = retarget(&join_http(rest, original), &base)?;
            match send_http(env, &without, RunMode::Control, oracle).await? {
                Sent::Ok(log) => Some(*log),
                Sent::Unavailable(_) => None,
            }
        }
        None => None,
    };
    let confirmation = reproduce(env, &candidate, target).await?;
    Ok(MinimizedPoc {
        poc: candidate,
        kept: result.minimal,
        original_parts: parts.len(),
        tests_run: result.tests_run,
        one_minimal: result.one_minimal,
        truncated: result.truncated,
        unresolved: result.unresolved,
        key_part_removed,
        confirmation,
    })
}

/// Store `report` and, when the PoC belongs to a finding, record the retest: `Reproduced` is a
/// `reproduced` verdict at L3; every other status is `inconclusive` (a fix-verification run,
/// which may say `fixed`, goes through [`crate::fixcheck`]).
pub fn record_report(
    store: &WorkspaceStore,
    poc: &PocArtifact,
    finding_id: Option<&str>,
    report: &ReproReport,
    now_ms: i64,
) -> Result<(), ReproError> {
    let store_err = |e: domain::StoreError| ReproError::Store(e.to_string());
    let json = serde_json::to_string(report).map_err(|e| ReproError::Store(e.to_string()))?;
    store
        .put_poc_report(&poc.id, "repro", report.status.label(), &json, now_ms)
        .map_err(store_err)?;
    let Some(fid) = finding_id else {
        return Ok(());
    };
    let reproduced = matches!(report.status, ReproStatus::Reproduced { .. });
    store
        .record_finding_retest_with_events(
            &domain::FindingRetestInput {
                finding_id: fid,
                timestamp_ms: now_ms,
                verdict: if reproduced {
                    "reproduced"
                } else {
                    "inconclusive"
                },
                status_code: report.runs.first().and_then(|r| r.http_status),
                summary: &report.status.sentence(),
                evidence_blob_hash: None,
                poe_level: reproduced.then_some(PoeLevel::L3),
            },
            None,
        )
        .map_err(store_err)?;
    if let Some(tid) = report.traffic_ids.first().filter(|_| reproduced) {
        store
            .bind_finding_evidence(&domain::FindingEvidenceRecord {
                id: 0,
                finding_id: fid.to_string(),
                traffic_id: *tid,
                poe_level: PoeLevel::L3.as_str().to_string(),
                note: format!("PoC {} reproduced in {} runs", poc.id, report.runs.len()),
                created_at_ms: now_ms,
            })
            .map_err(store_err)?;
    }
    Ok(())
}

/// The scratch folder of a run, inside `workspace_dir`.
#[must_use]
pub fn work_dir_in(workspace_dir: &Path, poc_id: &str) -> PathBuf {
    workspace_dir.join("poc-runs").join(poc_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poc_intake::{PocSource, parse_poc};
    use crate::verifier::Oracle;
    use lab::{PublishedPort, Readiness};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn target_for(base: &str) -> RunningTarget {
        let u = Url::parse(base).unwrap_or_else(|e| panic!("{e}"));
        let port = u.port().unwrap_or(80);
        RunningTarget {
            project: "in-process".into(),
            compose_path: PathBuf::new(),
            ports: vec![PublishedPort {
                service: "app".into(),
                container_port: port,
                host_port: port,
            }],
            urls: vec![base.to_string()],
            fingerprint: EnvFingerprint {
                compose_sha256: "test".into(),
                images: Vec::new(),
                observed_version: None,
            },
            readiness: Readiness::default(),
        }
    }

    /// A server that answers every request with `render(request line)`.
    async fn serve(render: fn(&str) -> String) -> String {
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
                    let line = req.lines().next().unwrap_or("").to_string();
                    let body = render(&line);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn vulnerable(line: &str) -> String {
        if line.contains("%27") || line.contains('\'') {
            "SQL syntax error near '".into()
        } else {
            "ok".into()
        }
    }
    fn patched(_: &str) -> String {
        "ok".into()
    }
    fn flaky(line: &str) -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        if (line.contains("%27") || line.contains('\''))
            && N.fetch_add(1, Ordering::SeqCst) % 3 != 2
        {
            "SQL syntax error".into()
        } else {
            "ok".into()
        }
    }

    fn poc() -> PocArtifact {
        parse_poc(
            &PocSource::Curl("curl 'http://orig.test/api/products/search?q=%27'".into()),
            Some(PocOracle::Http {
                oracle: Oracle::BodyRegex {
                    pattern: "SQL syntax".into(),
                },
            }),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    async fn run(base: &str, advisory: Option<AffectedCheck<'_>>) -> (ReproReport, WorkspaceStore) {
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let target = target_for(base);
        let policy = target_policy(&target);
        let dir = std::env::temp_dir();
        let env = ReproEnv {
            policy: &policy,
            store: &store,
            blobs: None,
            proxy_url: None,
            work_dir: &dir,
            workspace_root: &dir,
            target_binary: None,
            affected: advisory,
            runs: DEFAULT_RUNS,
        };
        let report = reproduce(&env, &poc(), &target)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        (report, store)
    }

    #[tokio::test]
    async fn a_vulnerable_target_reproduces_with_traffic_in_history() {
        let base = serve(vulnerable).await;
        let (report, store) = run(&base, None).await;
        assert_eq!(report.status, ReproStatus::Reproduced { runs: 3 });
        assert!(report.control.as_ref().is_some_and(|c| !c.fired));
        assert_eq!(report.traffic_ids.len(), 4);
        let rec = store
            .get_traffic_by_id(report.traffic_ids[0])
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("row"));
        assert_eq!(rec.tool, domain::TrafficTool::Poc);
        assert!(rec.path.contains("search"));
    }

    #[tokio::test]
    async fn a_patched_target_is_not_reproduced_and_never_called_safe() {
        let base = serve(patched).await;
        let (report, _) = run(&base, None).await;
        assert_eq!(report.status, ReproStatus::NotReproduced { runs: 3 });
        assert!(
            report
                .status
                .sentence()
                .contains("does not show the target is not vulnerable")
        );
    }

    #[tokio::test]
    async fn a_flaky_oracle_is_inconclusive() {
        let base = serve(flaky).await;
        let (report, _) = run(&base, None).await;
        assert!(
            matches!(report.status, ReproStatus::Inconclusive { .. }),
            "{:?}",
            report.status
        );
    }

    #[tokio::test]
    async fn a_version_outside_the_range_blocks_instead_of_clearing_the_target() {
        let base = serve(patched).await;
        let adv = CveAdvisory {
            cve: "CVE-2099-0001".into(),
            affected: vec![crate::cve_advisory::VersionRange {
                ecosystem: "npm".into(),
                package: "shopkit".into(),
                introduced: Some("1.0.0".into()),
                after: None,
                fixed: Some("1.4.2".into()),
                last_affected: None,
                source: "osv".into(),
            }],
            fixed: vec!["1.4.2".into()],
            fix_commits: Vec::new(),
            poc_leads: Vec::new(),
            fetched_at_ms: 0,
            sources: Vec::new(),
        };
        let outside = AffectedCheck {
            advisory: &adv,
            package: "shopkit",
            observed_version: Some("1.5.0"),
        };
        let (report, _) = run(&base, Some(outside)).await;
        assert!(
            matches!(report.status, ReproStatus::ConditionBlocked { .. }),
            "{:?}",
            report.status
        );
        let inside = AffectedCheck {
            advisory: &adv,
            package: "shopkit",
            observed_version: Some("1.2.0"),
        };
        let (report, _) = run(&base, Some(inside)).await;
        assert_eq!(report.status, ReproStatus::NotReproduced { runs: 3 });
        let unknown = AffectedCheck {
            advisory: &adv,
            package: "shopkit",
            observed_version: None,
        };
        let (report, _) = run(&base, Some(unknown)).await;
        assert!(matches!(report.status, ReproStatus::Inconclusive { .. }));
    }

    #[tokio::test]
    async fn a_dead_target_is_unavailable() {
        let (report, _) = run("http://127.0.0.1:9", None).await;
        assert!(
            matches!(report.status, ReproStatus::TargetUnavailable { .. }),
            "{:?}",
            report.status
        );
    }

    fn needs_both(line: &str) -> String {
        if line.contains("q=%27") && line.contains("mode=raw") {
            "SQL syntax error".into()
        } else {
            "ok".into()
        }
    }

    #[tokio::test]
    async fn minimizing_keeps_only_the_parameters_the_bug_needs() {
        let base = serve(needs_both).await;
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let target = target_for(&base);
        let policy = target_policy(&target);
        let dir = std::env::temp_dir();
        let env = ReproEnv {
            policy: &policy,
            store: &store,
            blobs: None,
            proxy_url: None,
            work_dir: &dir,
            workspace_root: &dir,
            target_binary: None,
            affected: None,
            runs: 3,
        };
        let poc = parse_poc(
            &PocSource::Curl("curl 'http://orig.test/api/s?page=2&q=%27&sort=asc&mode=raw&lang=en' -H 'X-Trace: 1'".into()),
            Some(PocOracle::Http { oracle: Oracle::BodyRegex { pattern: "SQL syntax".into() } }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let min = minimize_http(&env, &poc, &target, Budget::default())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(min.kept.len(), 2, "{:?}", min.kept);
        assert!(min.one_minimal && !min.truncated);
        assert_eq!(min.confirmation.status, ReproStatus::Reproduced { runs: 3 });
        assert!(min.key_part_removed.is_some_and(|l| !l.fired));
        let url = min
            .poc
            .request
            .as_ref()
            .map(|r| r.url.clone())
            .unwrap_or_default();
        assert!(url.contains("q=%27") && url.contains("mode=raw") && !url.contains("page"));
        assert_ne!(min.poc.id, poc.id);
    }

    #[test]
    fn classification_never_reproduces_without_a_clean_control() {
        let log = |fired| RunLog {
            mode: RunMode::Attack,
            fired,
            http_status: None,
            exit_code: None,
            traffic_id: None,
            elapsed_ms: 0,
            summary: String::new(),
            self_reported: false,
        };
        let hits = vec![log(true), log(true), log(true)];
        assert!(matches!(
            classify(&hits, None, None, false),
            ReproStatus::Inconclusive { .. }
        ));
        assert!(matches!(
            classify(&hits, Some(&log(true)), None, false),
            ReproStatus::Inconclusive { .. }
        ));
        assert_eq!(
            classify(&hits, Some(&log(false)), None, false),
            ReproStatus::Reproduced { runs: 3 }
        );
        assert!(matches!(
            classify(
                &[log(true), log(false), log(true)],
                Some(&log(false)),
                None,
                false
            ),
            ReproStatus::Inconclusive { .. }
        ));
    }

    #[test]
    fn a_process_that_only_says_it_worked_is_not_a_reproduction() {
        let log = |fired, self_reported| RunLog {
            mode: RunMode::Attack,
            fired,
            http_status: None,
            exit_code: Some(0),
            traffic_id: None,
            elapsed_ms: 0,
            summary: String::new(),
            self_reported,
        };
        let said = vec![log(true, true), log(true, true), log(true, true)];
        let status = classify(&said, Some(&log(false, false)), None, false);
        match status {
            ReproStatus::Inconclusive { reason } => {
                assert!(reason.contains("self-reported"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        let seen = vec![log(true, false), log(true, false), log(true, false)];
        assert_eq!(
            classify(&seen, Some(&log(false, false)), None, false),
            ReproStatus::Reproduced { runs: 3 }
        );
    }

    #[tokio::test]
    async fn a_program_that_prints_the_oracle_without_touching_the_target_is_inconclusive()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-selfrep-{}", std::process::id()));
        let work = dir.join("work");
        std::fs::create_dir_all(&work)?;
        let store = WorkspaceStore::open_in_memory()?;
        let base = serve(vulnerable).await;
        let target = target_for(&base);
        let policy = target_policy(&target);
        let env = ReproEnv {
            policy: &policy,
            store: &store,
            blobs: None,
            proxy_url: None,
            work_dir: &work,
            workspace_root: &dir,
            target_binary: None,
            affected: None,
            runs: 3,
        };
        let poc = parse_poc(
            &PocSource::Binary(
                b"#!/bin/sh\nif [ \"$PENTA_MODE\" = attack ]; then echo pwned; fi\n".to_vec(),
            ),
            Some(PocOracle::ProcessExit {
                confirm: None,
                signal: None,
                exit_code: Some(0),
                stdout_contains: vec!["pwned".into()],
                stderr_contains: vec![],
                crash_fingerprint: None,
            }),
        )?;
        let report = reproduce(&env, &poc, &target).await?;
        let _ = std::fs::remove_dir_all(&dir);
        match report.status {
            ReproStatus::Inconclusive { reason } => {
                assert!(reason.contains("self-reported"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_poc_process_reads_its_run_folder_and_not_the_workspace()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = std::env::temp_dir().join(format!("penta-readrules-{}", std::process::id()));
        let run = ws.join("poc-work").join("run");
        std::fs::create_dir_all(&run)?;
        std::fs::write(ws.join("secret.txt"), "workspace secret")?;
        std::fs::write(run.join("input.txt"), "its own input")?;
        let (deny_read, allow_read) = read_rules(&ws, &run);
        let profile = SandboxProfile {
            working_dir: run.clone(),
            allow_network: false,
            use_os_sandbox: true,
            proxy_url: None,
            timeout_secs: 20,
            max_output_bytes: 4096,
            env_allowlist: sandbox_env(&[]),
            proxy_only: false,
            deny_read,
            allow_read,
            egress: None,
            local_ports: Vec::new(),
        };
        let cat = |file: PathBuf| {
            let profile = &profile;
            async move { run_sandboxed_command("cat", &[file.display().to_string()], profile).await }
        };
        let own = cat(run.join("input.txt")).await?;
        assert_eq!((own.exit_code, own.stdout.trim()), (0, "its own input"));
        let other = cat(ws.join("secret.txt")).await?;
        assert_ne!(other.exit_code, 0, "{other:?}");
        assert!(!other.stdout.contains("secret"), "{other:?}");
        let _ = std::fs::remove_dir_all(&ws);
        Ok(())
    }

    #[test]
    fn only_exchanges_the_run_tagged_as_poc_count_and_the_response_must_satisfy_the_oracle()
    -> Result<(), Box<dyn std::error::Error>> {
        use domain::{TrafficRecord, TrafficScheme};
        let dir = std::env::temp_dir().join(format!("penta-confirm-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        let store = WorkspaceStore::open_in_memory()?;
        let body = blobs.put(b"uid=0(root)", &domain::blobs::pin())?;
        let row = |tool: TrafficTool| TrafficRecord {
            method: "GET".into(),
            host: "127.0.0.1:9".into(),
            path: "/x".into(),
            status_code: 200,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            response_blob_hash: Some(body.clone()),
            scheme: TrafficScheme::Http,
            tool,
            http_version: "HTTP/1.1".into(),
            ..TrafficRecord::default()
        };
        let browsing = store.record_traffic(&row(TrafficTool::Proxy))?;
        assert!(exchanges_since(&store, 0, "http://127.0.0.1:9").is_empty());
        let own = store.record_traffic(&row(TrafficTool::Poc))?;
        store.record_traffic(&row(TrafficTool::Proxy))?;
        let all = exchanges_since(&store, 0, "http://127.0.0.1:9");
        assert_eq!(all.iter().map(|t| t.id).collect::<Vec<_>>(), vec![own]);
        assert_ne!(own, browsing);
        assert!(exchanges_since(&store, own, "http://127.0.0.1:9").is_empty());
        let rec = all.first().ok_or("no poc exchange")?;
        let wants = |p: &str| PocOracle::ProcessExit {
            confirm: Some(Oracle::BodyRegex { pattern: p.into() }),
            signal: None,
            exit_code: None,
            stdout_contains: Vec::new(),
            stderr_contains: Vec::new(),
            crash_fingerprint: None,
        };
        let other = blobs.put(b"nothing", &domain::blobs::pin())?;
        let mut miss = rec.clone();
        miss.response_blob_hash = Some(other);
        let two = [miss, rec.clone()];
        // Any one of the run's exchanges may carry the proof; none that does means no proof.
        let found = confirming_exchange(&wants("uid=0"), PocKind::Script, Some(&blobs), &two);
        assert_eq!(
            found.map(|t| t.response_blob_hash.clone()),
            Some(rec.response_blob_hash.clone())
        );
        assert!(
            confirming_exchange(&wants("uid=7"), PocKind::Script, Some(&blobs), &two).is_none()
        );
        assert!(
            confirming_exchange(&wants("uid=0"), PocKind::Binary, Some(&blobs), &two).is_none()
        );
        assert!(confirming_exchange(&wants("uid=0"), PocKind::Script, None, &two).is_none());
        let obs = recorded_observation(&blobs, rec);
        let holds = |p: &str| {
            Oracle::BodyRegex { pattern: p.into() }
                .evaluate(&obs)
                .unwrap_or(false)
        };
        assert!(holds("uid=0"));
        assert!(!holds("uid=1000"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn the_scope_of_a_run_is_the_targets_published_port_and_no_other_loopback_port() {
        let policy = target_policy(&target_for("http://127.0.0.1:40123"));
        assert!(policy.in_scope("127.0.0.1:40123"));
        assert!(!policy.in_scope("127.0.0.1:40124"));
        assert!(!policy.in_scope("127.0.0.1:22"));
    }

    #[test]
    fn a_lead_and_a_missing_oracle_cannot_be_run() {
        let lead = PocArtifact::lead("CVE-2099-0001", "https://example.org/p", "osv");
        assert_eq!(lead.status, PocStatus::Lead);
        assert!(lead.oracle.is_none());
    }

    #[test]
    fn process_oracles_need_every_stated_condition() {
        let o = PocOracle::ProcessExit {
            confirm: None,
            signal: Some(11),
            exit_code: None,
            stdout_contains: vec![],
            stderr_contains: vec!["boom".into()],
            crash_fingerprint: None,
        };
        assert!(process_oracle_fired(&o, -1, Some(11), "", "boom"));
        // An exit code of 139 is a program's own choice, not the signal.
        assert!(!process_oracle_fired(&o, 139, None, "", "boom"));
        assert!(!process_oracle_fired(&o, -1, Some(6), "", "boom"));
        assert!(!process_oracle_fired(&o, 0, None, "", "boom"));
        assert!(!process_oracle_fired(&o, -1, Some(11), "", "quiet"));
    }

    #[tokio::test]
    async fn a_binary_without_an_os_sandbox_or_a_lead_is_refused_honestly() {
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let target = target_for("http://127.0.0.1:1");
        let policy = target_policy(&target);
        let dir = std::env::temp_dir();
        let env = ReproEnv {
            policy: &policy,
            store: &store,
            blobs: None,
            proxy_url: None,
            work_dir: &dir,
            workspace_root: &dir,
            target_binary: None,
            affected: None,
            runs: 3,
        };
        let lead = PocArtifact::lead("CVE-2099-0001", "https://example.org/p", "osv");
        assert!(matches!(
            reproduce(&env, &lead, &target).await,
            Err(ReproError::Lead)
        ));
        // A crash input with no program to feed it to is blocked, never "not reproduced".
        let crash = parse_poc(
            &PocSource::CrashInput(b"==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x1 in f /a.c:1:1\n".to_vec()),
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let report = reproduce(&env, &crash, &target)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            matches!(report.status, ReproStatus::ConditionBlocked { .. }),
            "{:?}",
            report.status
        );
    }
}
