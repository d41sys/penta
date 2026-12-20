//! `penta poc`: take a proof of concept in, reproduce it in a lab, explain it from the source,
//! verify a fix and write detections. Every step stores its report in the workspace; traffic
//! the PoC sends is recorded in History.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use agent::cve_advisory::{CveAdvisory, resolve_cve};
use agent::fixcheck::{BenignCheck, DockerHarness, FixCheckInput, record_fix, verify_fix};
use agent::minimize::Budget;
use agent::poc_fetch::{fetch_script, into_poc};
use agent::poc_intake::{PocArtifact, PocOracle, PocSource, ScriptLang, parse_poc};
use agent::repro::{AffectedCheck, ReproEnv, minimize_http, record_report, reproduce, work_dir_in};
use agent::taxonomy::map_finding;
use agent::verifier::Oracle;
use clap::{Args, Subcommand};
use domain::review::rootcause::{CheckCtx, RootCause, check_claims};
use domain::review::walkthrough::render;
use domain::{BlobStore, WorkspaceLayout, WorkspaceStore};
use lab::{Readiness, RunningLab, RunningTarget, TargetOptions, TargetSpec};
use plugins::{DockerClient, PluginManifest};
use policy::ScopePolicy;
use workflow::nuclei_gen::{
    NucleiBinary, TemplateMeta, Validation, generate_template, validate_template,
};
use workflow::poc_detection::{
    RuleMeta, SuricataRunner, generate_sigma, generate_suricata, generate_yara, raw_exchange,
    test_sigma, test_suricata, test_yara,
};
use workflow::variant_validate::{RuleEngine, input_from_root_cause, validate_variant_rule};
use workflow::{save_root_cause, trace_web};

#[derive(Debug, Subcommand)]
pub enum PocCommands {
    /// Store a proof of concept (curl command, raw HTTP, HAR entry, script, nuclei template, crash input, patch diff, CVE id).
    Import(ImportArgs),
    /// Look up a CVE's affected range, fixed versions and public PoC leads; leads are stored and never run.
    Resolve {
        #[arg(long)]
        workspace: PathBuf,
        cve: String,
        /// Upstream proxy for the feed requests.
        #[arg(long)]
        proxy: Option<String>,
    },
    /// Fetch the public script a stored lead points at (https, allowlisted hosts, size-capped, never executed), screen it for decoys, pin its SHA-256 and store it as a script PoC; with `--run` reproduce it in a lab.
    Fetch(FetchArgs),
    /// Start a target in the lab from a compose file or an image.
    Up(UpArgs),
    /// Reproduce a stored PoC against a target (three runs and a control) and record the result.
    Run(RunArgs),
    /// Stop and remove a lab target started with `up`.
    Down {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Explain a PoC from the source: root cause, cited claims, walkthrough.
    Explain(ExplainArgs),
    /// Verify a patch: the PoC must stop working, the benign checks must keep passing.
    Fix(FixArgs),
    /// Write a Sigma, YARA and Suricata rule for a PoC and test each on attack and benign exchanges.
    Detect(DetectArgs),
    /// Generate the variant rule for a root cause and judge it on the vulnerable and fixed trees.
    Variants(VariantArgs),
    /// Generate a nuclei template from a PoC and, with two targets, validate it.
    Nuclei(NucleiArgs),
    /// Map a CWE to CAPEC and ATT&CK from the offline knowledge base.
    Taxonomy { cwe: String },
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    curl: Option<String>,
    #[arg(long)]
    http_file: Option<PathBuf>,
    #[arg(long)]
    har: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    har_entry: usize,
    #[arg(long)]
    script: Option<PathBuf>,
    /// `python`, `shell` or `node`.
    #[arg(long, default_value = "python")]
    lang: String,
    #[arg(long)]
    nuclei: Option<PathBuf>,
    /// A sanitizer or debugger crash report, or the input bytes that crash a target.
    #[arg(long)]
    crash: Option<PathBuf>,
    #[arg(long)]
    cve: Option<String>,
    #[arg(long)]
    diff: Option<PathBuf>,
    #[arg(long)]
    binary: Option<PathBuf>,
    /// Response body regex that proves the attack worked.
    #[arg(long)]
    oracle_body: Option<String>,
    /// `Name=regex` on a response header.
    #[arg(long)]
    oracle_header: Option<String>,
    /// The whole oracle as JSON (for a process oracle).
    #[arg(long)]
    oracle_json: Option<String>,
    /// Attach the PoC to a finding.
    #[arg(long)]
    finding: Option<String>,
}

#[derive(Debug, Args)]
pub struct FetchArgs {
    #[arg(long)]
    workspace: PathBuf,
    /// A lead id stored by `penta poc resolve` (`poc-...`).
    lead: String,
    /// `python`, `shell` or `node`; by default from the file name or its first line.
    #[arg(long)]
    lang: Option<String>,
    /// Refuse the file unless it has this SHA-256 (the one you reviewed).
    #[arg(long)]
    sha256: Option<String>,
    /// Response body regex that proves the attack worked.
    #[arg(long)]
    oracle_body: Option<String>,
    /// `Name=regex` on a response header.
    #[arg(long)]
    oracle_header: Option<String>,
    /// The whole oracle as JSON (for a process oracle).
    #[arg(long)]
    oracle_json: Option<String>,
    /// Upstream proxy for the fetch.
    #[arg(long)]
    proxy: Option<String>,
    /// After storing, reproduce the PoC against `--target` or `--lab` through the sandboxed repro.
    #[arg(long, default_value_t = false)]
    run: bool,
    #[command(flatten)]
    target: TargetArgs,
}

#[derive(Debug, Args)]
pub struct UpArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    name: String,
    #[arg(long)]
    compose: Option<PathBuf>,
    #[arg(long)]
    image: Option<String>,
    /// Stand up the pinned lab image for the version this stored advisory (`poc resolve`)
    /// says is affected.
    #[arg(long)]
    cve: Option<String>,
    /// Extra lab images for `--cve`: a JSON list of catalog entries.
    #[arg(long, requires = "cve")]
    catalog: Option<PathBuf>,
    #[arg(long = "port")]
    ports: Vec<u16>,
    #[arg(long = "env")]
    env: Vec<String>,
    #[arg(long, default_value = "/")]
    ready_path: String,
    #[arg(long)]
    ready_status: Option<u16>,
    #[arg(long)]
    ready_contains: Option<String>,
    #[arg(long, default_value_t = 120)]
    ready_timeout_s: u64,
    /// Allow images that are not pinned to a digest.
    #[arg(long, default_value_t = false)]
    allow_unpinned: bool,
}

#[derive(Debug, Args)]
pub struct TargetArgs {
    /// A target started with `poc up`.
    #[arg(long)]
    target: Option<String>,
    /// Use the built-in practice lab for this run.
    #[arg(long, default_value_t = false)]
    lab: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long, default_value_t = 3)]
    runs: u8,
    #[arg(long)]
    finding: Option<String>,
    /// The CVE whose stored advisory decides whether the target's version is affected.
    #[arg(long)]
    cve: Option<String>,
    #[arg(long)]
    package: Option<String>,
    #[arg(long)]
    observed_version: Option<String>,
    /// The Penta proxy a script PoC must go through.
    #[arg(long)]
    proxy_url: Option<String>,
    /// The program a crash input is fed to.
    #[arg(long)]
    target_binary: Option<PathBuf>,
    /// After a reproduction, cut the PoC down to what the oracle needs and store the result.
    #[arg(long, default_value_t = false)]
    minimize: bool,
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    /// The source tree.
    #[arg(long)]
    repo: PathBuf,
    /// The recorded exchange to start from; defaults to the first exchange this PoC's own
    /// reproduction recorded, and is required when it has none.
    #[arg(long)]
    traffic: Option<i64>,
    /// The program a crash PoC crashed (its functions are read from the file's symbols).
    #[arg(long)]
    binary: Option<PathBuf>,
    #[arg(long)]
    finding: Option<String>,
    /// Prefer this built-in rule when several flows are found.
    #[arg(long)]
    rule: Option<String>,
    /// 1 (summary), 2 (path) or 3 (every hop with its excerpt).
    #[arg(long, default_value_t = 3)]
    depth: u8,
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct FixArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    /// The unpatched source; it is copied, never changed.
    #[arg(long)]
    source: PathBuf,
    #[arg(long)]
    patch: PathBuf,
    /// A compose file in which `{{IMAGE}}` stands for the built image.
    #[arg(long)]
    compose: PathBuf,
    #[arg(long, default_value = "Dockerfile")]
    dockerfile: String,
    #[arg(long, default_value = "penta-fixcheck")]
    image: String,
    /// JSON array of benign checks (`name`, `request`, `oracle`).
    #[arg(long)]
    benign: PathBuf,
    /// More attacks (stored PoC ids) that must stop working.
    #[arg(long = "variant")]
    variants: Vec<String>,
    #[arg(long)]
    finding: Option<String>,
    /// The container port that answers once the patched build is up.
    #[arg(long)]
    ready_port: u16,
    #[arg(long, default_value = "/")]
    ready_path: String,
    /// Let the image build reach the network to fetch dependencies.
    #[arg(long, default_value_t = false)]
    fetch_dependencies: bool,
}

#[derive(Debug, Args)]
pub struct DetectArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    /// Recorded attack exchanges (traffic ids).
    #[arg(long = "attack", required = true)]
    attacks: Vec<i64>,
    /// The PoC's own control exchange, recorded when it was reproduced.
    #[arg(long)]
    control: i64,
    /// Held-out benign exchanges the rules are tested on and never tuned on; at least three,
    /// at least one on the attacked route.
    #[arg(long = "benign", required = true)]
    benign: Vec<i64>,
    /// Benign exchanges a YARA rule is tuned against; they must not be among `--benign`.
    #[arg(long = "tune", required = true)]
    tune: Vec<i64>,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    cwe: Option<String>,
    #[arg(long, default_value = "A PoC-derived detection")]
    title: String,
    /// The suricata plugin folder (with its plugin.yaml); the rule is also run in its container when given.
    #[arg(long)]
    suricata_plugin: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct VariantArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    #[arg(long)]
    vulnerable: PathBuf,
    #[arg(long)]
    fixed: PathBuf,
    #[arg(long, default_value = "high")]
    severity: String,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct NucleiArgs {
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    poc: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value = "high")]
    severity: String,
    /// Targets started with `poc up`; with both, the template is run against each.
    #[arg(long)]
    vulnerable: Option<String>,
    #[arg(long)]
    fixed: Option<String>,
    #[arg(long)]
    proxy_url: Option<String>,
}

/// The raw request and response bytes of recorded exchanges.
type Exchanges = Vec<(Vec<u8>, Vec<u8>)>;

struct Ws {
    layout: WorkspaceLayout,
    store: WorkspaceStore,
    blobs: BlobStore,
}

fn open(workspace: &Path) -> Result<Ws, String> {
    let layout = WorkspaceLayout::from_root(workspace);
    Ok(Ws {
        store: WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?,
        blobs: BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?,
        layout,
    })
}

fn now() -> i64 {
    crate::now_epoch_ms()
}

fn load_poc(ws: &Ws, id: &str) -> Result<PocArtifact, String> {
    let row = ws
        .store
        .get_poc_artifact(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no PoC {id}; list them with `penta poc import`"))?;
    serde_json::from_str(&row.artifact_json).map_err(|e| e.to_string())
}

fn store_poc(ws: &Ws, poc: &PocArtifact, finding: Option<&str>) -> Result<(), String> {
    ws.store
        .put_poc_artifact(&domain::PocArtifactRow {
            id: poc.id.clone(),
            source_sha256: poc.source_sha256.clone(),
            kind: poc.kind.as_str().to_string(),
            status: match poc.status {
                agent::poc_intake::PocStatus::Lead => "lead",
                agent::poc_intake::PocStatus::Ready => "ready",
            }
            .to_string(),
            artifact_json: serde_json::to_string(poc).map_err(|e| e.to_string())?,
            finding_id: finding.map(str::to_string),
            created_at_ms: now(),
        })
        .map_err(|e| e.to_string())
}

fn target_file(ws: &Ws, name: &str) -> Result<PathBuf, String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("a target name is letters, digits, '-' and '_'".to_string());
    }
    Ok(ws
        .layout
        .root
        .join("poc-targets")
        .join(format!("{name}.json")))
}

fn load_target(ws: &Ws, name: &str) -> Result<RunningTarget, String> {
    let path = target_file(ws, name)?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("no running target '{name}' ({}): {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

struct Live {
    target: RunningTarget,
    lab: Option<RunningLab>,
}

impl Live {
    fn end(self) {
        if let Some(lab) = self.lab {
            lab.shutdown();
        }
    }
}

async fn acquire(ws: &Ws, args: &TargetArgs) -> Result<Live, String> {
    match (&args.target, args.lab) {
        (Some(name), false) => Ok(Live {
            target: load_target(ws, name)?,
            lab: None,
        }),
        (None, true) => {
            let lab = lab::start_practice_lab(0)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Live {
                target: lab.as_target(),
                lab: Some(lab),
            })
        }
        _ => Err("name exactly one target: --target <name> or --lab".to_string()),
    }
}

fn load_advisory(ws: &Ws, cve: &str) -> Result<CveAdvisory, String> {
    let reports = ws
        .store
        .list_poc_reports(&format!("cve:{cve}"), "cve_intel")
        .map_err(|e| e.to_string())?;
    let row = reports.first().ok_or_else(|| {
        format!("no stored advisory for {cve}; run `penta poc resolve {cve}` first")
    })?;
    serde_json::from_str(&row.report_json).map_err(|e| e.to_string())
}

pub async fn run(cmd: PocCommands) -> Result<(), String> {
    match cmd {
        PocCommands::Import(a) => import(a),
        PocCommands::Resolve {
            workspace,
            cve,
            proxy,
        } => resolve(&workspace, &cve, proxy.as_deref()).await,
        PocCommands::Fetch(a) => fetch(a).await,
        PocCommands::Up(a) => up(a).await,
        PocCommands::Run(a) => run_poc(a).await,
        PocCommands::Down { workspace, name } => down(&workspace, &name).await,
        PocCommands::Explain(a) => explain(a),
        PocCommands::Fix(a) => fix(a).await,
        PocCommands::Detect(a) => detect(a).await,
        PocCommands::Variants(a) => variants(a).await,
        PocCommands::Nuclei(a) => nuclei(a).await,
        PocCommands::Taxonomy { cwe } => {
            let m = map_finding(Some(&cwe), None);
            println!(
                "{}",
                serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

fn oracle_from(a: &ImportArgs) -> Result<Option<PocOracle>, String> {
    oracle_of(&a.oracle_json, &a.oracle_body, &a.oracle_header)
}

fn oracle_of(
    json: &Option<String>,
    body: &Option<String>,
    header: &Option<String>,
) -> Result<Option<PocOracle>, String> {
    if let Some(j) = json {
        return serde_json::from_str(j)
            .map(Some)
            .map_err(|e| format!("--oracle-json: {e}"));
    }
    let mut parts = Vec::new();
    if let Some(p) = body {
        parts.push(Oracle::BodyRegex { pattern: p.clone() });
    }
    if let Some(h) = header {
        let (name, pattern) = h.split_once('=').ok_or("--oracle-header is Name=regex")?;
        parts.push(Oracle::HeaderRegex {
            name: name.to_string(),
            pattern: pattern.to_string(),
        });
    }
    Ok(match parts.len() {
        0 => None,
        1 => parts.pop().map(|oracle| PocOracle::Http { oracle }),
        _ => Some(PocOracle::Http {
            oracle: Oracle::All { oracles: parts },
        }),
    })
}

fn import(a: ImportArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let text = |p: &Path| String::from_utf8(read(p)?).map_err(|e| format!("{}: {e}", p.display()));
    let source = if let Some(c) = &a.curl {
        PocSource::Curl(c.clone())
    } else if let Some(p) = &a.http_file {
        PocSource::RawHttp(read(p)?)
    } else if let Some(p) = &a.har {
        PocSource::HarEntry {
            har: text(p)?,
            index: a.har_entry,
        }
    } else if let Some(p) = &a.script {
        let lang = match a.lang.as_str() {
            "python" => ScriptLang::Python,
            "shell" => ScriptLang::Shell,
            "node" => ScriptLang::Node,
            other => return Err(format!("unknown script language '{other}'")),
        };
        PocSource::Script {
            lang,
            body: text(p)?,
        }
    } else if let Some(p) = &a.nuclei {
        PocSource::NucleiTemplate(text(p)?)
    } else if let Some(p) = &a.crash {
        PocSource::CrashInput(read(p)?)
    } else if let Some(c) = &a.cve {
        PocSource::CveId(c.clone())
    } else if let Some(p) = &a.diff {
        PocSource::PatchDiff(text(p)?)
    } else if let Some(p) = &a.binary {
        PocSource::Binary(read(p)?)
    } else {
        return Err("give one source: --curl, --http-file, --har, --script, --nuclei, --crash, --cve, --diff or --binary".to_string());
    };
    let poc = parse_poc(&source, oracle_from(&a)?).map_err(|e| e.to_string())?;
    store_poc(&ws, &poc, a.finding.as_deref())?;
    println!("PoC {} stored ({:?}, {:?})", poc.id, poc.kind, poc.status);
    for n in &poc.notes {
        println!("  note: {n}");
    }
    Ok(())
}

async fn resolve(workspace: &Path, cve: &str, proxy: Option<&str>) -> Result<(), String> {
    let ws = open(workspace)?;
    let client = crate::intel_client(proxy)?;
    let adv = resolve_cve(&client, cve, now())
        .await
        .map_err(|e| e.to_string())?;
    let key = format!("cve:{}", adv.cve);
    let json = serde_json::to_string(&adv).map_err(|e| e.to_string())?;
    ws.store
        .put_poc_report(&key, "cve_intel", "resolved", &json, now())
        .map_err(|e| e.to_string())?;
    for lead in &adv.poc_leads {
        let poc = PocArtifact::lead(&adv.cve, &lead.url, &lead.source);
        store_poc(&ws, &poc, None)?;
        println!(
            "lead {}: {} ({}) - a lead is never run; import its content to make it runnable",
            poc.id, lead.url, lead.source
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&adv).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn fetch(a: FetchArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let lead = load_poc(&ws, &a.lead)?;
    let url = match (lead.status, lead.lead_url.as_deref()) {
        (agent::poc_intake::PocStatus::Lead, Some(u)) => u.to_string(),
        _ => {
            return Err(format!(
                "{} is not a lead; leads come from `penta poc resolve`",
                a.lead
            ));
        }
    };
    let lang = match a.lang.as_deref() {
        None => None,
        Some("python") => Some(ScriptLang::Python),
        Some("shell") => Some(ScriptLang::Shell),
        Some("node") => Some(ScriptLang::Node),
        Some(other) => return Err(format!("unknown script language '{other}'")),
    };
    let oracle = oracle_of(&a.oracle_json, &a.oracle_body, &a.oracle_header)?;
    let client = crate::intel_client(a.proxy.as_deref())?;
    let fetched = fetch_script(&client, &url, lang, a.sha256.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "fetched {} ({} bytes, {:?}); sha256 {} (pass --sha256 to pin it); screened, not executed",
        fetched.url, fetched.bytes, fetched.lang, fetched.sha256
    );
    let Some(oracle) = oracle else {
        println!(
            "unproven: no oracle was declared, so nothing was stored to run. Review the script, then repeat with --oracle-body, --oracle-header or --oracle-json (and --sha256 {})",
            fetched.sha256
        );
        return Ok(());
    };
    let poc = into_poc(&lead, &fetched, oracle).map_err(|e| e.to_string())?;
    store_poc(&ws, &poc, None)?;
    println!(
        "PoC {} stored from lead {}; it runs only in the sandbox, against a lab target",
        poc.id, a.lead
    );
    if !a.run {
        println!(
            "run it with: penta poc run --workspace {} --poc {} --lab",
            a.workspace.display(),
            poc.id
        );
        return Ok(());
    }
    run_poc(RunArgs {
        workspace: a.workspace,
        poc: poc.id,
        target: a.target,
        runs: 3,
        finding: None,
        cve: lead.cve,
        package: None,
        observed_version: None,
        proxy_url: None,
        target_binary: None,
        minimize: false,
        json: false,
    })
    .await
}

/// The warning for a catalogue entry nobody has booted and banner-checked yet.
fn unverified_notice(entry: &agent::lab_catalog::CatalogEntry) -> Option<String> {
    entry.verified_on.is_none().then(|| {
        "UNVERIFIED catalogue entry (not yet booted and checked by `penta lab verify`); the image may not show the version it claims".to_string()
    })
}

async fn up(a: UpArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let mut ports = a.ports.clone();
    let mut ready_path = a.ready_path.clone();
    let mut catalog_entry: Option<agent::lab_catalog::CatalogEntry> = None;
    let spec = match (&a.compose, &a.image, &a.cve) {
        (None, None, Some(cve)) => {
            let catalog = crate::lab_cmd::catalog_with(a.catalog.as_deref())?;
            // A CVE the catalogue lists needs no stored advisory; any other needs the
            // affected range `poc resolve` stored.
            let entry = match agent::lab_catalog::for_cve(cve, &catalog) {
                Some(e) => e,
                None => {
                    let advisory = load_advisory(&ws, cve)?;
                    agent::lab_catalog::choose(&advisory, &catalog).map_err(|e| e.to_string())?
                }
            };
            println!("{cve}: using {} (version {})", entry.image, entry.version);
            if let Some(line) = unverified_notice(entry) {
                println!("{line}");
            }
            catalog_entry = Some(entry.clone());
            ports.clone_from(&entry.ports);
            ready_path.clone_from(&entry.ready_path);
            entry.target_spec()
        }
        (Some(c), None, None) => TargetSpec::Compose {
            yaml: std::fs::read_to_string(c).map_err(|e| e.to_string())?,
        },
        (None, Some(image), None) => {
            let env = a
                .env
                .iter()
                .map(|e| {
                    e.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .ok_or("--env is NAME=value")
                })
                .collect::<Result<BTreeMap<_, _>, _>>()?;
            TargetSpec::Image {
                reference: image.clone(),
                ports: a.ports.clone(),
                env,
            }
        }
        _ => return Err("name exactly one of --compose, --image or --cve".to_string()),
    };
    let ready = match &catalog_entry {
        Some(entry) => entry.readiness(a.ready_timeout_s),
        None => Readiness {
            ports: ports.clone(),
            http: ports.first().map(|p| lab::HttpReady {
                port: *p,
                path: ready_path.clone(),
                status: a.ready_status,
                contains: a.ready_contains.clone(),
            }),
            timeout_s: a.ready_timeout_s,
            interval_s: 2,
        },
    };
    let client = DockerClient::prepare().await.map_err(|e| e.to_string())?;
    let file = target_file(&ws, &a.name)?;
    let run_dir = ws
        .layout
        .root
        .join("poc-targets")
        .join(format!("{}-run", a.name));
    std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    let mut target = lab::stand_up(
        &client,
        &spec,
        &ready,
        &run_dir,
        &a.name,
        TargetOptions {
            allow_unpinned_images: a.allow_unpinned,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(entry) = &catalog_entry {
        // The image tag is a claim; the running service has to say the version too.
        let seen = agent::lab_catalog::probe_target(
            entry,
            &target,
            std::time::Duration::from_secs(a.ready_timeout_s.min(120)),
        )
        .await;
        if seen.confirmed {
            target.fingerprint.observed_version = Some(entry.version.clone());
        } else {
            let _ = lab::tear_down(&client, &target).await;
            return Err(format!(
                "the running image did not confirm version {}: it answered {}; the target was taken down",
                entry.version, seen.observed
            ));
        }
    }
    std::fs::write(
        &file,
        serde_json::to_string_pretty(&target).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("target '{}' is up: {}", a.name, target.urls.join(", "));
    Ok(())
}

async fn down(workspace: &Path, name: &str) -> Result<(), String> {
    let ws = open(workspace)?;
    let target = load_target(&ws, name)?;
    let client = DockerClient::prepare().await.map_err(|e| e.to_string())?;
    lab::tear_down(&client, &target)
        .await
        .map_err(|e| e.to_string())?;
    std::fs::remove_file(target_file(&ws, name)?).map_err(|e| e.to_string())?;
    println!("target '{name}' is down");
    Ok(())
}

async fn run_poc(a: RunArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let poc = load_poc(&ws, &a.poc)?;
    let advisory = match a.cve.as_ref().or(poc.cve.as_ref()) {
        Some(c) => load_advisory(&ws, c).ok(),
        None => None,
    };
    let live = acquire(&ws, &a.target).await?;
    let policy = agent::repro::target_policy(&live.target);
    let work = work_dir_in(&ws.layout.root, &poc.id);
    let affected = match (&advisory, &a.package) {
        (Some(advisory), Some(package)) => Some(AffectedCheck {
            advisory,
            package,
            observed_version: a.observed_version.as_deref().or(live
                .target
                .fingerprint
                .observed_version
                .as_deref()),
        }),
        _ => None,
    };
    let env = ReproEnv {
        policy: &policy,
        store: &ws.store,
        blobs: Some(&ws.blobs),
        proxy_url: a.proxy_url.as_deref(),
        work_dir: &work,
        workspace_root: &ws.layout.root,
        target_binary: a.target_binary.as_deref(),
        affected,
        runs: a.runs,
    };
    let result = async {
        let report = reproduce(&env, &poc, &live.target)
            .await
            .map_err(|e| e.to_string())?;
        record_report(&ws.store, &poc, a.finding.as_deref(), &report, now())
            .map_err(|e| e.to_string())?;
        println!("{}", report.status.sentence());
        println!("traffic recorded in History: {:?}", report.traffic_ids);
        if a.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        if a.minimize && matches!(report.status, agent::repro::ReproStatus::Reproduced { .. }) {
            let m = minimize_http(&env, &poc, &live.target, Budget::default())
                .await
                .map_err(|e| e.to_string())?;
            store_poc(&ws, &m.poc, a.finding.as_deref())?;
            println!(
                "minimal PoC {}: kept {} of {} parts in {} tests ({}); confirmation: {}",
                m.poc.id,
                m.kept.len(),
                m.original_parts,
                m.tests_run,
                if m.one_minimal {
                    "1-minimal"
                } else {
                    "not proven 1-minimal"
                },
                m.confirmation.status.sentence()
            );
        }
        Ok::<(), String>(())
    }
    .await;
    live.end();
    result
}

/// `penta retest --replay <poc>`: run the PoC again and record the retest from what happened.
pub async fn retest_replay(
    workspace: &Path,
    poc_id: &str,
    finding: &str,
    target: Option<String>,
    lab: bool,
) -> Result<(), String> {
    run_poc(RunArgs {
        workspace: workspace.to_path_buf(),
        poc: poc_id.to_string(),
        target: TargetArgs { target, lab },
        runs: 3,
        finding: Some(finding.to_string()),
        cve: None,
        package: None,
        observed_version: None,
        proxy_url: None,
        target_binary: None,
        minimize: false,
        json: false,
    })
    .await
}

/// The exchanges the PoC's own runs recorded, newest report first.
fn poc_traffic(ws: &Ws, poc_id: &str) -> Result<Vec<i64>, String> {
    let reports = ws
        .store
        .list_poc_reports(poc_id, "repro")
        .map_err(|e| e.to_string())?;
    Ok(reports
        .iter()
        .filter_map(|r| serde_json::from_str::<agent::repro::ReproReport>(&r.report_json).ok())
        .flat_map(|r| r.traffic_ids)
        .collect())
}

fn explain(a: ExplainArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let poc = load_poc(&ws, &a.poc)?;
    let repo = domain::code_review::ConfinedRepo::open(&a.repo).map_err(|e| e.to_string())?;
    let (mut rc, binary, crash) = if poc.kind == agent::poc_intake::PocKind::Crash {
        let path = a
            .binary
            .as_ref()
            .ok_or("a crash PoC is explained from the program that crashes: give --binary")?;
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let input = poc.input().ok_or("the PoC carries no crash report")?;
        let crash = domain::crash_triage::parse_crash_trace(&String::from_utf8_lossy(&input))
            .map_err(|e| format!("the PoC holds no crash report to explain: {e}"))?;
        let functions = domain::review::rootcause::binary_functions(&bytes)?;
        let rc = domain::review::rootcause::trace_binary(&a.poc, &crash, &bytes, &functions);
        (rc, Some(bytes), Some(crash))
    } else {
        let own = poc_traffic(&ws, &poc.id)?;
        let id = match a.traffic {
            Some(id) => id,
            None => *own.first().ok_or_else(|| {
                format!(
                    "PoC {} has no recorded exchange (reproduce it with `penta poc run`); name one with --traffic",
                    poc.id
                )
            })?,
        };
        let traffic = ws
            .store
            .get_traffic_by_id(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no exchange #{id}"))?;
        let cancel = AtomicBool::new(false);
        let rc = trace_web(&repo, &a.poc, &traffic, a.rule.as_deref(), &cancel)
            .map_err(|e| e.to_string())?;
        (rc, None, None)
    };
    save_root_cause(&ws.store, &mut rc, a.finding.as_deref(), now()).map_err(|e| e.to_string())?;
    let text_of = |id: i64| {
        ws.store
            .get_traffic_by_id(id)
            .ok()
            .flatten()
            .map(|t| workflow::exchange_text(&t))
    };
    let checks = check_claims(
        &rc,
        &CheckCtx {
            repo: Some(&repo),
            binary: binary.as_deref(),
            crash: crash.as_ref(),
            traffic_text: &text_of,
        },
    );
    let walk = render(&rc, &checks, a.depth);
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&walk).map_err(|e| e.to_string())?
        );
    } else {
        for l in &walk.lines {
            println!("{}", l.text);
        }
        if walk.dropped > 0 {
            println!(
                "({} claim(s) left out: their citation did not hold)",
                walk.dropped
            );
        }
    }
    Ok(())
}

async fn fix(a: FixArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let poc = load_poc(&ws, &a.poc)?;
    let variants = a
        .variants
        .iter()
        .map(|v| load_poc(&ws, v))
        .collect::<Result<Vec<_>, _>>()?;
    let benign: Vec<BenignCheck> =
        serde_json::from_str(&std::fs::read_to_string(&a.benign).map_err(|e| e.to_string())?)
            .map_err(|e| format!("--benign: {e}"))?;
    let patch = std::fs::read_to_string(&a.patch).map_err(|e| e.to_string())?;
    let client = DockerClient::prepare().await.map_err(|e| e.to_string())?;
    let work = work_dir_in(&ws.layout.root, &poc.id);
    let harness = DockerHarness {
        client,
        compose_yaml: std::fs::read_to_string(&a.compose).map_err(|e| e.to_string())?,
        image: a.image.clone(),
        dockerfile: a.dockerfile.clone(),
        fetch_dependencies: a.fetch_dependencies,
        readiness: Readiness {
            ports: vec![a.ready_port],
            http: Some(lab::HttpReady {
                port: a.ready_port,
                path: a.ready_path.clone(),
                status: None,
                contains: None,
            }),
            ..Readiness::default()
        },
        run_dir: work.join("fix-run"),
    };
    // Each target `verify_fix` stands up gets its own scope from its published ports; this one
    // allows no host at all.
    let policy = ScopePolicy::new(Vec::new(), Vec::new(), false);
    let env = ReproEnv {
        policy: &policy,
        store: &ws.store,
        blobs: Some(&ws.blobs),
        proxy_url: None,
        work_dir: &work,
        workspace_root: &ws.layout.root,
        target_binary: None,
        affected: None,
        runs: 3,
    };
    let input = FixCheckInput {
        patch: &patch,
        source_dir: &a.source,
        poc: &poc,
        variants: &variants,
        benign: &benign,
        finding_id: a.finding.as_deref(),
        work_dir: &work.join("fix"),
    };
    let report = verify_fix(&env, &harness, &input)
        .await
        .map_err(|e| e.to_string())?;
    record_fix(&ws.store, &poc, a.finding.as_deref(), &report, now()).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cwe_for(ws: &Ws, poc: &PocArtifact, flag: Option<&str>) -> Option<String> {
    flag.map(str::to_string).or_else(|| {
        let row = ws
            .store
            .latest_root_cause(None, Some(&poc.id))
            .ok()
            .flatten()?;
        serde_json::from_str::<RootCause>(&row.root_cause_json)
            .ok()?
            .cwe
    })
}

/// The exchanges a rule is written from, tuned on and tested on must be different ones.
fn check_detect_ids(
    attacks: &[i64],
    control: i64,
    benign: &[i64],
    tune: &[i64],
) -> Result<(), String> {
    if let Some(id) = attacks
        .iter()
        .find(|x| benign.contains(x) || tune.contains(x) || **x == control)
    {
        return Err(format!(
            "exchange #{id} is listed as an attack and also as benign, tuning or control; a rule cannot be tested against itself"
        ));
    }
    if let Some(id) = tune.iter().find(|t| benign.contains(t) || **t == control) {
        return Err(format!(
            "exchange #{id} is both a tuning sample and held out for testing; the hold-out set must be unseen"
        ));
    }
    Ok(())
}

async fn detect(a: DetectArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let poc = load_poc(&ws, &a.poc)?;
    let cwe = cwe_for(&ws, &poc, a.cwe.as_deref());
    let mapping = map_finding(cwe.as_deref(), None);
    let meta = RuleMeta {
        title: a.title.clone(),
        description: format!("Detects the request pattern of proof of concept {}", poc.id),
        cwe: cwe.clone(),
        cve: poc.cve.clone(),
        attack_ids: mapping.attack.iter().map(|m| m.id.clone()).collect(),
        date: "1970-01-01".to_string(),
    };
    std::fs::create_dir_all(&a.out).map_err(|e| e.to_string())?;
    let fetch = |ids: &[i64]| -> Result<Exchanges, String> {
        ids.iter()
            .map(|id| {
                let rec = ws
                    .store
                    .get_traffic_by_id(*id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("no exchange #{id}"))?;
                Ok(raw_exchange(&ws.blobs, rec))
            })
            .collect()
    };
    check_detect_ids(&a.attacks, a.control, &a.benign, &a.tune)?;
    let (attacks, benign) = (fetch(&a.attacks)?, fetch(&a.benign)?);
    let control = fetch(&[a.control])?.pop().ok_or("no control exchange")?;
    let tuning = fetch(&a.tune)?;
    let mut reports = Vec::new();

    let sigma = generate_sigma(&poc, &meta).map_err(|e| e.to_string())?;
    std::fs::write(a.out.join("rule.sigma.yml"), &sigma).map_err(|e| e.to_string())?;
    reports.push(test_sigma(
        &ws.store,
        &ws.blobs,
        &sigma,
        &meta.title,
        &a.attacks,
        a.control,
        &a.benign,
    )?);

    let attack_req: Vec<Vec<u8>> = attacks.iter().map(|(q, _)| q.clone()).collect();
    let benign_req: Vec<Vec<u8>> = benign.iter().map(|(q, _)| q.clone()).collect();
    let tuning_req: Vec<&[u8]> = tuning
        .iter()
        .map(|(q, _)| q.as_slice())
        .chain(std::iter::once(control.0.as_slice()))
        .collect();
    let first = attack_req.first().ok_or("no attack exchange")?;
    let yara = generate_yara(&poc.id, first, &tuning_req).map_err(|e| e.to_string())?;
    std::fs::write(a.out.join("rule.yar"), &yara).map_err(|e| e.to_string())?;
    reports.push(test_yara(&yara, &attack_req, &control.0, &benign_req)?);

    let suricata = generate_suricata(&poc, &meta).map_err(|e| e.to_string())?;
    std::fs::write(a.out.join("rule.rules"), &suricata).map_err(|e| e.to_string())?;
    match &a.suricata_plugin {
        None => println!(
            "suricata: rule written, not run (give --suricata-plugin to run it in its container)"
        ),
        Some(path) => {
            let (manifest, _) = PluginManifest::load_from_dir(path).map_err(|e| e.to_string())?;
            let client = DockerClient::prepare().await.map_err(|e| e.to_string())?;
            let work = work_dir_in(&ws.layout.root, &poc.id).join("suricata");
            // The run folder is inside the folder mounted read-only at /workspace.
            let inputs = work.clone();
            let out = work.join("out");
            std::fs::create_dir_all(&inputs).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            let sids: Vec<u32> = suricata
                .lines()
                .filter_map(|l| l.split("sid:").nth(1)?.split(';').next()?.parse().ok())
                .collect();
            let runner = SuricataRunner {
                manifest: &manifest,
                client: &client,
                workspace_dir: &inputs,
                run_dir: &out,
                config: &path.join("suricata.yaml"),
            };
            match test_suricata(&runner, &suricata, &sids, &attacks, &control, &benign).await {
                Ok(r) => reports.push(r),
                Err(e) => println!("suricata: condition blocked: {e}"),
            }
        }
    }
    for r in &reports {
        println!(
            "{}: {} (tp {} fp {} tn {} fn {}){}{}",
            r.kind,
            if r.passed { "passed" } else { "failed" },
            r.tp,
            r.fp,
            r.tn,
            r.fn_count,
            if r.synthetic_capture {
                " [synthetic capture]"
            } else {
                ""
            },
            if r.reasons.is_empty() {
                String::new()
            } else {
                format!(": {}", r.reasons.join("; "))
            }
        );
    }
    let all = reports.iter().all(|r| r.passed);
    let json = serde_json::json!({ "rules": reports, "taxonomy": mapping });
    ws.store
        .put_poc_report(
            &poc.id,
            "detection",
            if all { "passed" } else { "failed" },
            &json.to_string(),
            now(),
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn variants(a: VariantArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let row = ws
        .store
        .latest_root_cause(None, Some(&a.poc))
        .map_err(|e| e.to_string())?
        .ok_or("no root cause for this PoC; run `penta poc explain` first")?;
    let rc: RootCause = serde_json::from_str(&row.root_cause_json).map_err(|e| e.to_string())?;
    let repo = domain::code_review::ConfinedRepo::open(&a.vulnerable).map_err(|e| e.to_string())?;
    let input = input_from_root_cause(
        &rc,
        &repo,
        rc.finding_id.as_deref().unwrap_or(&a.poc),
        "PoC variant",
        &a.severity,
    )
    .map_err(|e| e.to_string())?;
    let scratch = work_dir_in(&ws.layout.root, &a.poc).join("variants");
    let (rule, report) = validate_variant_rule(
        &RuleEngine::detect(),
        &input,
        &a.vulnerable,
        &a.fixed,
        &scratch,
        &ws.layout.root,
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(out) = &a.out {
        std::fs::write(out, &rule.yaml).map_err(|e| e.to_string())?;
    }
    ws.store
        .put_poc_report(
            &a.poc,
            "variant",
            &format!("{:?}", report.verdict).to_lowercase(),
            &serde_json::to_string(&report).map_err(|e| e.to_string())?,
            now(),
        )
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn nuclei(a: NucleiArgs) -> Result<(), String> {
    let ws = open(&a.workspace)?;
    let poc = load_poc(&ws, &a.poc)?;
    let cwe = cwe_for(&ws, &poc, None);
    let template = generate_template(
        &poc,
        &TemplateMeta {
            name: format!("PoC {}", poc.id),
            severity: a.severity.clone(),
            cwe,
            cve: poc.cve.clone(),
            tags: vec!["penta".to_string()],
        },
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&a.out, &template.yaml).map_err(|e| e.to_string())?;
    println!("template {} written to {}", template.id, a.out.display());
    if let (Some(v), Some(f)) = (&a.vulnerable, &a.fixed) {
        let proxy = a
            .proxy_url
            .as_deref()
            .ok_or("--proxy-url is needed to run nuclei")?;
        let scratch = work_dir_in(&ws.layout.root, &poc.id).join("nuclei");
        std::fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
        let Some(runner) = NucleiBinary::detect(proxy, &scratch, &ws.layout.root) else {
            println!("validation: condition blocked: nuclei is not installed");
            return Ok(());
        };
        let verdict: Validation = validate_template(
            &runner,
            &template,
            &load_target(&ws, v)?,
            &load_target(&ws, f)?,
        )
        .await;
        println!("validation: {verdict:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_entry_that_was_never_verified_is_flagged() -> Result<(), String> {
        let mut entry = agent::lab_catalog::builtin()
            .into_iter()
            .next()
            .ok_or("empty catalogue")?;
        entry.verified_on = None;
        assert!(unverified_notice(&entry).is_some_and(|l| l.starts_with("UNVERIFIED")));
        entry.verified_on = Some("2026-12-20".into());
        assert_eq!(unverified_notice(&entry), None);
        Ok(())
    }

    #[test]
    fn the_exchange_sets_of_a_detection_test_must_not_overlap() {
        assert!(check_detect_ids(&[1, 2], 3, &[4, 5, 6], &[7]).is_ok());
        assert!(check_detect_ids(&[1, 2], 3, &[2, 5, 6], &[7]).is_err());
        assert!(check_detect_ids(&[1], 3, &[4], &[1]).is_err());
        assert!(check_detect_ids(&[3], 3, &[4], &[7]).is_err());
        assert!(check_detect_ids(&[1], 3, &[4, 5], &[5]).is_err());
    }
}
