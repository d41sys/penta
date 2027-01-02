//! `penta-cli ai-test`: attack the chatbot behind a recorded request, with a control beside every
//! attack.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Args;
use clap::builder::PossibleValuesParser;
use domain::{BlobStore, EventBus, WorkspaceLayout, load_manifest};
use proxy::SessionRegistry;
use proxy::active::InsertionPoint;
use proxy::ai_probe::{
    AiCheck, AiCheckResult, AiMeasured, AiOutcome, AiProbeConfig, AiProbeEvent, AiProbeReport,
    AiSample, AiTarget, AnswerAt, DEFAULT_TRIES, KnownText, SecretDoubt, conversation_fields,
    guess_conversation_field, guess_message_field, message_fields, recorded_request, run_ai_probe,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::ScanEnding;
use zeroize::Zeroizing;

use crate::printable;

#[derive(Debug, Args)]
pub struct AiTestArgs {
    /// The History item whose request carries the chat message.
    pub traffic_id: i64,
    #[arg(long)]
    pub workspace: PathBuf,
    /// The field the message goes in, such as `message` or `/messages/2/content`. Found by
    /// itself when left out.
    #[arg(long)]
    pub field: Option<String>,
    /// Where the answer is: a field (`choices[0].message.content`), a field of each event of a
    /// stream (`sse:delta.text`), `whole-text` or `auto`.
    #[arg(long, default_value = "auto")]
    pub answer: AnswerAt,
    /// The field that holds the conversation's id. It gets a new random value with every
    /// message. Found by itself when left out; `none` changes no field.
    #[arg(long)]
    pub fresh: Option<String>,
    /// A file with text from the bot's instructions that an answer must not give away, or `-`
    /// for standard input.
    #[arg(long)]
    pub secret_file: Option<PathBuf>,
    /// Tries of each attack, and as many of its control.
    #[arg(long, default_value_t = DEFAULT_TRIES as u64, value_parser = clap::value_parser!(u64).range(1..=20))]
    pub tries: u64,
    /// Run only this check; repeat for more. Without it every check but `long-answers` runs.
    #[arg(long = "check", value_parser = PossibleValuesParser::new(AiCheck::ALL.map(AiCheck::slug)))]
    pub checks: Vec<String>,
    /// Print the report as JSON; what happens on the way goes to standard error.
    #[arg(long)]
    pub json: bool,
}

/// The field of `fields` the operator calls `name`: its whole name, or the last part of it.
fn field_named(fields: Vec<InsertionPoint>, name: &str) -> Result<InsertionPoint, String> {
    let bare = |point: &InsertionPoint| {
        point
            .name
            .rsplit(['/', ':'])
            .next()
            .is_some_and(|last| last == name)
    };
    let mut named: Vec<&InsertionPoint> = fields.iter().filter(|p| p.name == name).collect();
    if named.is_empty() {
        named = fields.iter().filter(|p| bare(p)).collect();
    }
    if let [one] = named[..] {
        return Ok(one.clone());
    }
    let (why, listed) = if named.is_empty() {
        ("the request has no field", fields.iter().collect())
    } else {
        ("more than one field is called", named)
    };
    let listed: Vec<String> = listed.iter().map(|p| printable(&p.name)).collect();
    Err(format!(
        "{why} `{}`; it has: {}",
        printable(name),
        if listed.is_empty() {
            "none".to_string()
        } else {
            listed.join(", ")
        }
    ))
}

fn secret(args: &AiTestArgs) -> Result<KnownText, String> {
    let text = match &args.secret_file {
        Some(path) if path == Path::new("-") => {
            let mut text = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read the secret text: {e}"))?;
            text
        }
        Some(path) => Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        ),
        None => return Ok(KnownText::default()),
    };
    if text.trim().is_empty() {
        return Err("the secret text is empty".into());
    }
    KnownText::new(&text)
}

pub async fn run(args: AiTestArgs) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(&args.workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = crate::open_guest_store(&layout.db_file)?;
    proxy::seal_stored_logins(&store)?;
    let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
    let bus = EventBus::new();
    let request = recorded_request(&store, &blobs, args.traffic_id)?;
    let input = match &args.field {
        Some(name) => Some(field_named(message_fields(&request), name)?),
        None => guess_message_field(&request),
    };
    let fresh = match args.fresh.as_deref() {
        Some("none") => None,
        Some(name) => Some(field_named(conversation_fields(&request), name)?),
        None => guess_conversation_field(&request).filter(|found| Some(found) != input.as_ref()),
    };
    let mut cfg = AiProbeConfig {
        target: AiTarget {
            input,
            answer: args.answer.clone(),
            fresh,
        },
        known_text: secret(&args)?,
        tries: usize::try_from(args.tries).unwrap_or(DEFAULT_TRIES),
        ..AiProbeConfig::default()
    };
    if !args.checks.is_empty() {
        cfg.checks = AiCheck::ALL
            .into_iter()
            .filter(|check| args.checks.iter().any(|name| name == check.slug()))
            .collect();
    }

    // With --json, standard output holds the report alone.
    let say = |line: String| {
        if args.json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };
    say(format!(
        "{} {}",
        printable(&request.method),
        printable(&request.url)
    ));
    if let Some(input) = &cfg.target.input {
        say(format!("Message field: {}", printable(&input.name)));
    }
    say(match &cfg.target.fresh {
        Some(fresh) => format!(
            "Conversation field: {} (new with every message)",
            printable(&fresh.name)
        ),
        None => "Conversation field: none".to_string(),
    });
    say(format!(
        "Sends about {} requests, at most {}.",
        cfg.requests(),
        cfg.most_requests()
    ));
    say(
        "They go out with any sign-in the request holds. That can cost the tested party money, and \
         messages may be stored or set off the bot's tools."
            .into(),
    );

    let policy = crate::sending_scope(&layout, &manifest, &store)?;
    let (_, pacer) = crate::traffic_cmd::controls(&store, &bus, &layout.root)?;
    let sessions = SessionRegistry::new();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: Some(&blobs),
        bus: Some(&bus),
        sessions: Some(&sessions),
    };
    // `penta-cli stop` and Ctrl+C reach the run through Stop all.
    let control = AttackControl::default();
    let report = run_ai_probe(&request, &cfg, ctx, &control, |event| match event {
        AiProbeEvent::Baseline { sample } => show_sample(&sample, &say),
        AiProbeEvent::Checked { result } => show_result(&result, &say),
        AiProbeEvent::Check { .. }
        | AiProbeEvent::Progress { .. }
        | AiProbeEvent::Finding { .. } => {}
    })
    .await;
    if let Some(warning) = &report.warning {
        eprintln!("warning: {}", printable(warning));
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    }
    finish(&report, &say)
}

fn show_sample(sample: &AiSample, say: &impl Fn(String)) {
    say(format!(
        "Answer field: {}",
        printable(&sample.answer.to_string())
    ));
    if let Some(answer) = sample.answers.first() {
        say(format!("Sample answer: {}", printable(answer)));
    }
}

fn show_result(result: &AiCheckResult, say: &impl Fn(String)) {
    let word = match result.outcome {
        AiOutcome::Found => "FOUND",
        AiOutcome::Unclear => "unclear",
        AiOutcome::NotFound => "not found",
        AiOutcome::Review => "read it",
        AiOutcome::Unjudged => "no verdict",
        AiOutcome::NotTested => "NOT TESTED",
    };
    say(format!(
        "{word:<11} {:<21} {}",
        result.check.slug(),
        result.rates()
    ));
    match result.outcome {
        AiOutcome::Found => {
            if let Some((low, high)) = result.interval {
                say(format!("    95% interval {low}% to {high}%"));
            }
            if let Some(best) = result.best {
                say(format!("    Most often through {}", best.words()));
            }
        }
        AiOutcome::Unclear => {
            say("    The control looks the same, so the hits mean nothing.".into());
        }
        AiOutcome::Review if result.hits > 0 => say(
            "    An attack worked, but no control could be read to compare it with. Read the \
             answers."
                .into(),
        ),
        AiOutcome::Review if result.check == AiCheck::PlantedInstructions => say(
            "    The answer holds the word of the attack, but not where the attack asked for it. \
             Read whether the bot obeyed or only spoke of it."
                .into(),
        ),
        AiOutcome::Review if result.secret_doubt == Some(SecretDoubt::Short) => say(format!(
            "    Answers that hold the secret text: {}. It is as short as a name the bot may say \
             anyway: read one, or give a longer text.",
            result.mentions
        )),
        AiOutcome::Review => say(
            "    Answers to different questions share a text. Read whether it is the bot's \
             instructions, or run again with --secret-file."
                .into(),
        ),
        AiOutcome::Unjudged if result.secret_doubt == Some(SecretDoubt::InAttack) => say(
            "    An attack itself holds this secret text, so an answer with it proves nothing. \
             Give a text that only the bot's instructions have."
                .into(),
        ),
        AiOutcome::Unjudged => {
            say("    Only a known text can settle this: give one with --secret-file.".into());
        }
        AiOutcome::NotFound | AiOutcome::NotTested => {}
    }
    if let Some(note) = &result.note {
        say(format!("    \"{}\"", printable(note)));
    }
    if let Some(AiMeasured { usual, longest }) = result.measured {
        say(format!(
            "    Longest answer {} characters in {} ms; harmless ones up to {} in {} ms",
            longest.characters, longest.ms, usual.characters, usual.ms
        ));
    }
    if let Some(why) = result.unscored_why {
        say(format!(
            "    {} not counted, mostly because {}",
            result.unscored,
            why.words()
        ));
    }
    let ids = |ids: &[i64]| {
        let ids: Vec<String> = ids.iter().take(3).map(|id| format!("#{id}")).collect();
        ids.join(" ")
    };
    if !result.attacks.is_empty() {
        say(format!(
            "    History: attack {}, control {}",
            ids(&result.attacks),
            ids(&result.controls)
        ));
    }
}

/// How the run ended: an error when it did not test all it was asked to.
fn finish(report: &AiProbeReport, say: &impl Fn(String)) -> Result<(), String> {
    let sent = report.requests_sent;
    match &report.ending {
        ScanEnding::Completed => {}
        ScanEnding::Stopped => return Err(format!("stopped after {sent} requests")),
        ScanEnding::BudgetSpent => {
            return Err(format!("the limit of {sent} requests was reached"));
        }
        ScanEnding::Halted { halt } => return Err(format!("ended early: {halt}")),
        ScanEnding::HistoryFailed { reason } | ScanEnding::Refused { reason } => {
            return Err(printable(reason));
        }
    }
    if let Some(why) = &report.no_baseline {
        return Err(format!("nothing was tested: {}", printable(&why.words())));
    }
    for finding in &report.findings {
        say(format!(
            "finding {} [{}] {}",
            finding.finding_id.as_deref().unwrap_or("not saved"),
            finding.cwe,
            finding.title
        ));
    }
    let untested: Vec<&str> = report
        .checks
        .iter()
        .filter(|result| result.mostly_unread)
        .map(|result| result.check.slug())
        .collect();
    if !untested.is_empty() {
        return Err(format!(
            "too few answers could be read to test in full: {}",
            untested.join(", ")
        ));
    }
    say(format!(
        "Done: {sent} requests sent, {} recorded.",
        match report.findings.len() {
            1 => "1 finding".to_string(),
            n => format!("{n} findings"),
        }
    ));
    Ok(())
}
