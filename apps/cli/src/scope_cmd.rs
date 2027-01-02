//! `penta-cli scope`: scopes somebody signs, good between two dates. Make a key, sign, check,
//! take one over in a workspace, and choose whose signature counts.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use domain::{WorkspaceLayout, load_manifest};
use policy::{
    EngagementScopeSpec, MAX_SIGNED_SCOPE_BYTES, SIGNED_SCOPE_KEY, ScopePolicy, ScopeSigner,
    SignedEngagementScope, SignedRefusal, SignedScope, SigningKeyPair, forget_scope_signer,
    parse_scope_time, scope_signers, scope_time_text, sign_engagement_scope, trust_scope_signer,
};
use zeroize::Zeroizing;

use crate::{local_cmd::ask, printable, read_bounded_utf8_file};

#[derive(Debug, Subcommand)]
pub enum ScopeCommands {
    /// Show a workspace's scope, and the signed scope it is held to.
    Show {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Make a key for signing scopes: the private part goes to a new file only you can read, the
    /// public part is printed for the people who will check your scopes.
    NewKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a scope: which hosts may be tested, and from when until when.
    Sign(SignArgs),
    /// Check who signed a scope file, whether it was changed since, and what it allows.
    Verify {
        file: PathBuf,
        /// The public key it must be signed by. Without it, one of the keys you trust.
        #[arg(long, value_name = "PUBLIC_KEY")]
        key: Option<String>,
    },
    /// Make a signed scope the scope of a workspace. Nothing is sent before it starts or after it
    /// ends.
    Import {
        file: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        /// Trust this public key to sign scopes from now on. Compare it with the one the signer
        /// gave you; a key you did not trust before is asked about on the terminal.
        #[arg(long, value_name = "PUBLIC_KEY")]
        trust_key: Option<String>,
    },
    /// Stop holding a workspace to its signed scope: the hosts stay, the dates go. Asks on the
    /// terminal.
    Remove {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Say that this computer's clock is right now, after it ran ahead and Penta stopped sending
    /// because it went back. Asks on the terminal.
    ClockIsRight {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// List the keys you trust to sign scopes.
    Keys,
    /// Stop trusting a key. Workspaces held to a scope it signed send nothing until you trust it
    /// again or remove that scope.
    ForgetKey { public_key: String },
}

#[derive(Debug, Args)]
pub struct SignArgs {
    /// The file `scope new-key` made.
    #[arg(long)]
    key_file: PathBuf,
    /// Name or number of the engagement.
    #[arg(long)]
    engagement: String,
    /// Who gives the permission.
    #[arg(long)]
    issuer: String,
    /// When testing may start, such as 2027-01-05T09:00:00Z or 2027-01-05T09:00:00+07:00.
    #[arg(long)]
    from: String,
    /// When it must stop.
    #[arg(long)]
    until: String,
    /// A host that may be tested (repeatable).
    #[arg(long = "allow", value_name = "HOST", required = true)]
    allow: Vec<String>,
    /// A host that may never be contacted (repeatable).
    #[arg(long = "deny", value_name = "HOST")]
    deny: Vec<String>,
    /// Also let tools reach this machine, for a local lab.
    #[arg(long)]
    loopback_lab: bool,
    /// Allow passive actions only.
    #[arg(long)]
    passive_only: bool,
    #[arg(long)]
    out: PathBuf,
}

impl ScopeCommands {
    /// The workspace the command changes.
    pub fn writes(&self) -> Option<&Path> {
        match self {
            Self::Import { workspace, .. }
            | Self::Remove { workspace }
            | Self::ClockIsRight { workspace } => Some(workspace),
            _ => None,
        }
    }
}

fn read_signed(file: &Path) -> Result<SignedEngagementScope, String> {
    let raw = read_bounded_utf8_file(file, MAX_SIGNED_SCOPE_BYTES)?;
    SignedEngagementScope::parse(&raw).map_err(|e| format!("{}: {e}", file.display()))
}

fn signers() -> Result<Vec<ScopeSigner>, String> {
    scope_signers().map_err(|e| format!("the keys you trust cannot be read: {e}"))
}

fn same_key(given: &str, signed: &SignedEngagementScope) -> Result<(), String> {
    if given.trim().eq_ignore_ascii_case(&signed.public_key) {
        return Ok(());
    }
    Err(format!(
        "it is signed by {}, not by the key you gave",
        signed.public_key
    ))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn describe(signed: &SignedEngagementScope) {
    let spec = &signed.spec;
    let hosts = |hosts: &[String]| {
        if hosts.is_empty() {
            "none".to_string()
        } else {
            printable(&hosts.join(", "))
        }
    };
    println!("  engagement: {}", printable(&spec.engagement_id));
    println!("  issuer:     {}", printable(&spec.issuer));
    println!("  starts:     {}", scope_time_text(spec.not_before_ms));
    println!("  ends:       {}", scope_time_text(spec.not_after_ms));
    println!("  allowed:    {}", hosts(&spec.allow_hosts));
    println!("  denied:     {}", hosts(&spec.deny_hosts));
    if spec.allow_loopback_lab {
        println!("  local lab:  tools may reach this machine");
    }
    if spec.passive_only_lock {
        println!("  passive actions only");
    }
    println!("  signed by:  {}", signed.public_key);
}

fn new_key(out: &Path) -> Result<(), String> {
    let key = SigningKeyPair::generate();
    let mut seed = Zeroizing::new(String::with_capacity(64));
    for byte in key.signing_key().to_bytes() {
        let _ = write!(seed, "{byte:02x}");
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(out)
        .and_then(|mut file| file.write_all(seed.as_bytes()))
        .map_err(|e| format!("cannot write the key to {}: {e}", out.display()))?;
    println!("Private key: {} (keep it to yourself)", out.display());
    println!("Public key:  {}", key.public_key_hex());
    Ok(())
}

fn sign(args: SignArgs) -> Result<(), String> {
    let seed = Zeroizing::new(
        fs::read_to_string(&args.key_file)
            .map_err(|e| format!("cannot read {}: {e}", args.key_file.display()))?,
    );
    let key = SigningKeyPair::from_seed_hex(&seed)
        .map_err(|e| format!("{} does not hold a key: {e}", args.key_file.display()))?;
    let signed = sign_engagement_scope(
        EngagementScopeSpec {
            engagement_id: args.engagement,
            issuer: args.issuer,
            not_before_ms: parse_scope_time(&args.from)?,
            not_after_ms: parse_scope_time(&args.until)?,
            allow_hosts: args.allow,
            deny_hosts: args.deny,
            allow_loopback_lab: args.loopback_lab,
            passive_only_lock: args.passive_only,
        },
        &key,
    )
    .map_err(|e| e.to_string())?;
    let json = signed.to_json().map_err(|e| e.to_string())?;
    crate::write_private_no_symlink(&args.out, json.as_bytes())?;
    println!("Signed {}:", args.out.display());
    describe(&signed);
    Ok(())
}

fn verify(file: &Path, key: Option<&str>) -> Result<(), String> {
    let signed = read_signed(file)?;
    let signed_by_trusted = match key {
        Some(key) => same_key(key, &signed),
        None => signed.signer(&signers()?).map(|_| ()).ok_or_else(|| {
            format!(
                "it was not changed since it was signed, but you do not trust its key {}",
                signed.public_key
            )
        }),
    };
    describe(&signed);
    signed_by_trusted?;
    println!("The signature is good.");
    if let Some(why) = signed.outside_dates(now_ms()) {
        println!("Not in force now: {}.", printable(&why.to_string()));
    }
    Ok(())
}

fn import(file: &Path, workspace: &Path, trust_key: Option<&str>) -> Result<(), String> {
    let signed = read_signed(file)?;
    if let Some(ended @ SignedRefusal::Ended { .. }) = signed.outside_dates(now_ms()) {
        return Err(ended.to_string());
    }
    let signers = signers()?;
    let known = signed.signer(&signers);
    match trust_key {
        Some(key) => same_key(key, &signed)?,
        None if known.is_none() => {
            return Err(format!(
                "you do not trust the key that signed it. Ask {} for their public key; if it is \
                 the one below, run this again with --trust-key {}",
                printable(&signed.spec.issuer),
                signed.public_key
            ));
        }
        None => {}
    }
    let layout = WorkspaceLayout::from_root(workspace);
    let store = crate::open_store(&layout.db_file)?;
    let now =
        ScopePolicy::default().with_signed_scope(&layout.root, store.get_kv(SIGNED_SCOPE_KEY));
    // Also when the same scope lets nothing be sent: taking it again restarts its clock.
    let replaces = now.signed_scope().is_some_and(|held| {
        now.signed_refusal().is_some()
            || held
                .scope()
                .is_none_or(|held| held.signature_hex != signed.signature_hex)
    });
    println!("The signed scope in this file:");
    describe(&signed);
    if let Some(known) = known.filter(|known| known.name != signed.spec.issuer) {
        println!(
            "You first trusted this key as '{}'; this file calls its issuer '{}'.",
            printable(&known.name),
            printable(&signed.spec.issuer)
        );
    }
    println!(
        "{} At the end of its dates, and when another one replaces it, Penta stops what it is \
         sending: penta commands, scans, agent turns and their tools, browsers, SSH commands, and \
         the network programs it knows in its terminals, except those started with sudo or inside \
         a subshell. Nothing else is stopped.",
        if replaces {
            "Work that runs under the signed scope it replaces is stopped now."
        } else if signed.outside_dates(now_ms()).is_some() {
            "This scope is not in force yet, so what Penta is sending now is stopped."
        } else {
            "Work that is already running goes on under the scope it was started with, also to hosts \
             this scope does not name."
        }
    );
    let beside = host::denied_beside(&layout, &store, &signed.spec)?;
    if !beside.hosts.is_empty() {
        println!(
            "Denied here before, and kept denied also where this scope allows them: {}.",
            printable(&beside.hosts.join(", "))
        );
    }
    if !beside.rules.is_empty() {
        println!(
            "The exclude rules of this workspace stay: {}.",
            beside.rules.len()
        );
    }
    let mut question = String::new();
    if known.is_none() {
        question.push_str("Trust this key to sign scopes on this computer? ");
    }
    if replaces {
        question.push_str("Replace the signed scope this workspace is held to? ");
    }
    if !question.is_empty() {
        ask(question.trim_end())?;
    }
    if known.is_none() {
        trust_scope_signer(&signed)
            .map_err(|e| format!("the key was not added to those you trust: {e}"))?;
    }
    host::take_signed_scope(&layout, &store, &signed)?;
    println!("The workspace is held to this signed scope.");
    if let Some(why) = signed.outside_dates(now_ms()) {
        println!("Not in force yet: {}.", printable(&why.to_string()));
    }
    Ok(())
}

fn show(workspace: &Path) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = crate::open_reader(&layout)?;
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let policy = crate::scope_policy(&layout, &manifest, &store)?;
    println!("Allowed: {}", printable(&policy.allow_hosts().join(", ")));
    // The workspace's file and its saved scope can both name a host.
    let mut denied = policy.deny_hosts().to_vec();
    denied.sort();
    denied.dedup();
    println!("Denied:  {}", printable(&denied.join(", ")));
    for fault in crate::scope_faults(&policy) {
        println!("Not working: {fault}");
    }
    let Some(held) = policy.signed_scope() else {
        println!("Signed scope: none");
        if let Some(problem) = policy::held_file_problem() {
            println!(
                "Penta cannot tell whether it was held to one before: {}",
                printable(&problem)
            );
        }
        return Ok(());
    };
    println!(
        "Signed scope: {}",
        match held {
            SignedScope::Unusable(_) => "cannot be used",
            SignedScope::Untrusted(_) => "signed by a key you do not trust",
            SignedScope::Trusted(_) if policy.is_as_signed() => "signed, unchanged",
            SignedScope::Trusted(_) =>
                "the scope was changed by hand, so it is no longer signed; the dates still hold",
        }
    );
    if let Some(signed) = held.scope() {
        describe(signed);
    }
    if let Some(why) = policy.signed_refusal() {
        println!("Nothing is sent now: {}.", printable(&why));
    }
    Ok(())
}

pub fn run(command: ScopeCommands) -> Result<(), String> {
    match command {
        ScopeCommands::Show { workspace } => show(&workspace),
        ScopeCommands::NewKey { out } => new_key(&out),
        ScopeCommands::Sign(args) => sign(args),
        ScopeCommands::Verify { file, key } => verify(&file, key.as_deref()),
        ScopeCommands::Import {
            file,
            workspace,
            trust_key,
        } => import(&file, &workspace, trust_key.as_deref()),
        ScopeCommands::Remove { workspace } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = crate::open_store(&layout.db_file)?;
            ask(
                "Keep the hosts of this workspace's signed scope without its dates, and without \
                 its passive-only lock if it has one?",
            )?;
            println!(
                "{}",
                if host::drop_signed_scope(&layout, &store)? {
                    "The signed scope was removed. The hosts stay."
                } else {
                    "This workspace has no signed scope."
                }
            );
            Ok(())
        }
        ScopeCommands::ClockIsRight { workspace } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = crate::open_store(&layout.db_file)?;
            let policy = ScopePolicy::default()
                .with_signed_scope(&layout.root, store.get_kv(SIGNED_SCOPE_KEY));
            let Some(SignedRefusal::ClockBehind { seen_ms, .. }) = policy.signed_refusal_why()
            else {
                return Err(
                    "the clock is not what keeps this workspace from sending; see 'penta-cli \
                     scope show'"
                        .to_string(),
                );
            };
            println!("Penta already saw {} here.", scope_time_text(seen_ms));
            let ended = policy
                .signed_scope()
                .and_then(SignedScope::scope)
                .and_then(|signed| signed.outside_dates(seen_ms));
            if matches!(ended, Some(SignedRefusal::Ended { .. })) {
                println!(
                    "The signed scope had ended by then. If that time was right, answer no and ask \
                     for a new signed scope."
                );
            }
            ask(&format!(
                "This computer's clock says {}. Is that right?",
                scope_time_text(now_ms())
            ))?;
            policy::accept_clock(&layout.root).map_err(|e| e.to_string())?;
            println!("The clock counts from now on.");
            Ok(())
        }
        ScopeCommands::Keys => {
            let signers = signers()?;
            if signers.is_empty() {
                println!("You trust no key to sign scopes.");
            }
            for signer in signers {
                println!("{}  {}", signer.public_key, printable(&signer.name));
            }
            Ok(())
        }
        ScopeCommands::ForgetKey { public_key } => {
            if forget_scope_signer(&public_key).map_err(|e| e.to_string())? {
                println!("The key is no longer trusted.");
                Ok(())
            } else {
                Err("that key was not trusted".to_string())
            }
        }
    }
}
