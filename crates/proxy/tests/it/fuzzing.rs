//! Guessing paths, virtual hosts and parameters against servers that make it hard: what is
//! found, what is hidden, and how many requests arrive.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use domain::{HeaderList, WorkspaceStore};
use policy::{
    EgressPacer, NoiseProfile, ScopePolicy, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec,
};
use proxy::active::{ActiveAuditConfig, AuditRequest, run_active_audit};
use proxy::calibrate::{AnswerFilter, Conditions};
use proxy::discovery::{
    DiscoveryConfig, DiscoveryEvent, DiscoveryReport, Hidden, resume_content_discovery,
    run_content_discovery,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::{JwtVariant, run_jwt_attack};
use proxy::param_miner::{
    ParamLocation, ParamMinerConfig, ParamMinerReport, resume_param_miner, run_param_miner,
};
use proxy::scan_report::{Halt, ScanEnding, UntestedReason};
use proxy::wordlists::WordSource;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

type TestResult = Result<(), Box<dyn Error>>;

/// One request as the server got it.
#[derive(Debug, Clone, Default)]
struct Asked {
    method: String,
    target: String,
    host: String,
    /// The name the TLS handshake asked for.
    sni: Option<String>,
    body: String,
    /// How many requests came before it.
    before: usize,
}

struct Page(u16, String, String);

/// The header of a page that says it is longer than what comes.
const CUT: &str = "X-Cut: 1\r\n";

/// An answer that breaks off, with more `headers`.
fn cut(status: u16, headers: &str, body: &str) -> Page {
    Page(status, format!("{CUT}{headers}"), body.into())
}

/// No answer: the connection is closed.
fn silence() -> Page {
    page(0, "")
}

fn page(status: u16, body: impl Into<String>) -> Page {
    Page(status, String::new(), body.into())
}

fn to(location: impl std::fmt::Display) -> Page {
    Page(302, format!("Location: {location}\r\n"), String::new())
}

type Seen = Arc<Mutex<Vec<Asked>>>;

struct Lab {
    addr: SocketAddr,
    seen: Seen,
    store: WorkspaceStore,
    policy: ScopePolicy,
    pacer: EgressPacer,
}

async fn answer_one<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    sni: Option<String>,
    seen: Seen,
    answer: Arc<dyn Fn(&Asked) -> Page + Send + Sync>,
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 8192];
    let end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
    };
    let length: usize = header("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while raw.len() < end + length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let mut line = head.split_whitespace();
    let mut asked = Asked {
        method: line.next().unwrap_or_default().to_string(),
        target: line.next().unwrap_or_default().to_string(),
        host: header("host").unwrap_or_default(),
        sni,
        body: String::from_utf8_lossy(&raw[end..]).into_owned(),
        before: 0,
    };
    {
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        asked.before = seen.len();
        seen.push(asked.clone());
    }
    let Page(status, headers, body) = answer(&asked);
    if status == 0 {
        return Ok(());
    }
    let length = body.len() + if headers.starts_with(CUT) { 50 } else { 0 };
    let sent = if asked.method == "HEAD" { "" } else { &body };
    let body = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {length}\r\nConnection: close\r\n\r\n{sent}"
    );
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

fn acceptor() -> Result<tokio_rustls::TlsAcceptor, Box<dyn Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

impl Lab {
    async fn start(
        answer: impl Fn(&Asked) -> Page + Send + Sync + 'static,
    ) -> Result<Self, Box<dyn Error>> {
        Self::listen(None, answer).await
    }

    async fn listen(
        tls: Option<tokio_rustls::TlsAcceptor>,
        answer: impl Fn(&Asked) -> Page + Send + Sync + 'static,
    ) -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Seen::default();
        let kept = Arc::clone(&seen);
        let answer: Arc<dyn Fn(&Asked) -> Page + Send + Sync> = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (seen, answer, tls) = (Arc::clone(&kept), Arc::clone(&answer), tls.clone());
                tokio::spawn(async move {
                    let Some(tls) = tls else {
                        return answer_one(stream, None, seen, answer).await;
                    };
                    let stream = tls.accept(stream).await?;
                    let sni = stream.get_ref().1.server_name().map(str::to_string);
                    answer_one(stream, sni, seen, answer).await
                });
            }
        });
        Ok(Self {
            addr,
            seen,
            store: WorkspaceStore::open_in_memory()?,
            policy: ScopePolicy::new(
                vec![addr.to_string(), "*.example.test".into()],
                vec!["secret.example.test".into()],
                true,
            ),
            pacer: EgressPacer::from_profile(NoiseProfile::Off),
        })
    }

    fn ctx(&self) -> AttackContext<'_> {
        AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: None,
            bus: None,
            sessions: None,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn seen(&self) -> Vec<Asked> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn arrived(&self) -> usize {
        self.seen().len()
    }

    fn times(&self, target: &str) -> usize {
        self.seen().iter().filter(|a| a.target == target).count()
    }

    fn paths(&self, words: &[&str]) -> DiscoveryConfig {
        DiscoveryConfig {
            base_url: self.url("/"),
            wordlist: list(words),
            max_depth: 0,
            concurrency: 1,
            ..DiscoveryConfig::default()
        }
    }

    async fn discover(&self, cfg: &DiscoveryConfig) -> DiscoveryReport {
        run_content_discovery(cfg, self.ctx(), &AttackControl::default(), |_| {}).await
    }

    async fn mine(&self, requests: &[AuditRequest], cfg: &ParamMinerConfig) -> ParamMinerReport {
        run_param_miner(requests, cfg, self.ctx(), &AttackControl::default(), |_| {}).await
    }
}

fn list(words: &[&str]) -> WordSource {
    WordSource::Words(words.iter().map(ToString::to_string).collect())
}

/// `real` names spread between 40 that are not there.
fn among(real: &[&str]) -> WordSource {
    let mut words: Vec<String> = (0..40).map(|i| format!("guess-{i}")).collect();
    for (at, name) in real.iter().enumerate() {
        words.insert(
            (at + 1) * words.len() / (real.len() + 1),
            (*name).to_string(),
        );
    }
    WordSource::Words(words)
}

fn found(report: &DiscoveryReport) -> Vec<String> {
    let mut found: Vec<String> = report
        .found
        .iter()
        .map(|item| match &item.host {
            Some(host) => host.clone(),
            None => url::Url::parse(&item.url)
                .map(|url| url.path().to_string())
                .unwrap_or_default(),
        })
        .collect();
    found.sort();
    found
}

/// Runs 42 names, two of them real, against a server that answers every other path with
/// `nothing`: both are found, the 40 are hidden, and 47 requests arrive: three to learn, one for
/// each name, and one beside each real one.
async fn finds_two_and_hides_forty(
    nothing: impl Fn(&Asked) -> Page + Send + Sync + 'static,
) -> Result<DiscoveryReport, Box<dyn Error>> {
    let lab = Lab::start(move |asked| match asked.target.as_str() {
        "/admin" => page(200, "<h1>Admin console</h1>"),
        "/js" => page(200, "-- scripts --"),
        _ => nothing(asked),
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            wordlist: among(&["admin", "js"]),
            ..lab.paths(&[])
        })
        .await;
    assert_eq!(report.error, None);
    assert_eq!(report.halt, None);
    assert_eq!(found(&report), ["/admin", "/js"]);
    assert_eq!(report.tally.tried, 42);
    assert_eq!(report.tally.nothing, 40, "{:?}", report.tally);
    assert_eq!(report.hidden.len(), 40);
    assert!(
        report
            .hidden
            .iter()
            .all(|item| item.hidden == Some(Hidden::Nothing) && item.traffic_id > 0)
    );
    let counted: usize = report.learned.iter().map(|l| l.hidden).sum();
    assert_eq!(counted, 40);
    assert_eq!(lab.arrived(), 47);
    assert_eq!(report.requests_sent, 47);
    assert!(report.checkpoint.is_none());
    Ok(report)
}

#[tokio::test]
async fn a_server_that_answers_200_for_everything_hides_its_page() -> TestResult {
    let report = finds_two_and_hides_forty(|_| page(200, "<h1>Welcome to the shop</h1>")).await?;
    let learned = report.learned.first().ok_or("nothing learned")?;
    assert_eq!((learned.status, learned.min_length), (200, 28));
    assert!(!learned.repeats && !learned.varies);
    Ok(())
}

#[tokio::test]
async fn a_page_that_repeats_the_path_is_hidden() -> TestResult {
    let report = finds_two_and_hides_forty(|asked| {
        let name = asked.target.trim_start_matches('/');
        page(
            200,
            format!(
                "<title>{name}</title><p>We looked for {} and for {name}, guess what</p>",
                asked.target
            ),
        )
    })
    .await?;
    assert!(report.learned[0].repeats, "{:?}", report.learned);
    Ok(())
}

#[tokio::test]
async fn a_page_of_a_random_size_is_hidden() -> TestResult {
    let report = finds_two_and_hides_forty(|asked| {
        let size = (asked.before * 7919 + 13) % 6000;
        page(200, format!("<p>Try again later</p>{}", "z".repeat(size)))
    })
    .await?;
    assert!(report.learned[0].varies, "{:?}", report.learned);
    Ok(())
}

#[tokio::test]
async fn a_redirect_for_everything_is_hidden() -> TestResult {
    let report = finds_two_and_hides_forty(|asked| {
        let name = asked.target.trim_start_matches('/');
        to(format!("/login?next=%2F{name}&state=a{}", asked.before))
    })
    .await?;
    let place = report.learned[0].location.clone().unwrap_or_default();
    assert!(place.starts_with("/login?next"), "{place}");
    Ok(())
}

#[tokio::test]
async fn each_folder_extension_and_kind_of_name_has_its_own_nothing() -> TestResult {
    let lab = Lab::start(|asked| {
        let target = asked.target.as_str();
        match target {
            "/app" => to("/app/"),
            "/app/admin" => page(200, "the app's admin page"),
            "/login.php" => page(200, "sign in to go on"),
            "/backup.zip" => page(200, "PK archive bytes"),
            _ if target.starts_with("/.ht") => page(403, "Forbidden by the server"),
            _ if target.ends_with(".php") => page(200, "File not found."),
            _ if target.ends_with(".zip") => page(500, "no such archive"),
            _ if target.starts_with("/app/") => page(200, "<h1>App home</h1>"),
            _ => page(404, "not found"),
        }
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            extensions: vec!["php".into()],
            max_depth: 1,
            ..lab.paths(&[
                "app",
                "admin",
                "login",
                ".htaccess",
                ".htpasswd",
                "backup.zip",
                "old.zip",
                "site.zip",
                "other",
            ])
        })
        .await;
    assert_eq!(report.error, None);
    assert_eq!(report.halt, None);
    assert_eq!(
        found(&report),
        ["/app", "/app/admin", "/backup.zip", "/login.php"]
    );
    let names: Vec<(String, String)> = report
        .learned
        .iter()
        .map(|l| (l.place.replace(&lab.url(""), ""), l.names.clone()))
        .collect();
    for (place, kind) in [("/", ".php"), ("/", ".ht*"), ("/", ".zip"), ("/app/", "")] {
        assert!(
            names.contains(&(place.to_string(), kind.to_string())),
            "{place} {kind}: {names:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_method_has_its_own_nothing() -> TestResult {
    let lab = Lab::start(
        |asked| match (asked.method.as_str(), asked.target.as_str()) {
            ("HEAD", "/admin") => page(200, "x".repeat(900)),
            ("HEAD", _) => page(200, "x".repeat(20)),
            _ => page(404, ""),
        },
    )
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            method: "HEAD".into(),
            ..lab.paths(&["one", "admin", "two"])
        })
        .await;
    assert_eq!(found(&report), ["/admin"]);
    assert_eq!(report.found[0].shape.length, 900);
    assert_eq!(report.tally.nothing, 2);
    assert!(lab.seen().iter().all(|a| a.method == "HEAD"));
    Ok(())
}

/// Turns the server of a test bad and good again.
#[derive(Clone, Default)]
struct Mood(Arc<AtomicUsize>);

impl Mood {
    /// From this many requests on, every answer is the bad one; 0 is never.
    fn from(&self, request: usize) {
        self.0.store(request, Ordering::SeqCst);
    }

    fn is_bad(&self, asked: &Asked) -> bool {
        let from = self.0.load(Ordering::SeqCst);
        from > 0 && asked.before >= from
    }
}

/// A server that answers everything with `bad` while in that mood; it has `/early` and `/late`.
async fn moody(bad: fn(&Asked) -> Page) -> Result<(Lab, Mood), Box<dyn Error>> {
    let mood = Mood::default();
    let held = mood.clone();
    let lab = Lab::start(move |asked| {
        if held.is_bad(asked) {
            return bad(asked);
        }
        match asked.target.as_str() {
            "/" => page(200, "<h1>The front page</h1>"),
            "/early" => page(200, "the early page"),
            "/late" => page(200, "the late page"),
            _ => page(404, "not found"),
        }
    })
    .await?;
    Ok((lab, mood))
}

/// A run the server turns away after 25 requests ends with `halt` and reports nothing of it,
/// ends at once when it goes on too early, and finishes once the server answers again, without
/// sending a finished name a second time.
async fn is_turned_away(bad: fn(&Asked) -> Page, halt: Halt) -> TestResult {
    let (lab, mood) = moody(bad).await?;
    mood.from(25);
    let cfg = DiscoveryConfig {
        wordlist: among(&["early", "late"]),
        concurrency: 4,
        ..lab.paths(&[])
    };
    let report = lab.discover(&cfg).await;
    assert_eq!(report.halt, Some(halt));
    assert_eq!(found(&report), ["/early"]);
    assert_eq!(report.tally.nothing, 0);
    assert!(lab.arrived() <= 45, "{} requests arrived", lab.arrived());
    let good: Vec<String> = lab.seen()[..25].iter().map(|a| a.target.clone()).collect();

    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
    let arrived = lab.arrived();
    let control = AttackControl::default();
    let again =
        resume_content_discovery(&cfg, Some(*checkpoint), lab.ctx(), &control, |_| {}).await;
    assert_eq!(again.halt, Some(halt), "the server still turns it away");
    assert!(again.found.is_empty());
    assert!(lab.arrived() - arrived <= 4, "{}", lab.arrived() - arrived);

    mood.from(0);
    let checkpoint = again.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_content_discovery(&cfg, Some(*checkpoint), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.halt, None);
    assert_eq!(found(&rest), ["/late"]);
    assert_eq!(rest.tally.tried, 42);
    assert!(rest.checkpoint.is_none());
    for target in good.iter().filter(|t| t.starts_with("/guess")) {
        assert_eq!(lab.times(target), 1, "{target} was sent again");
    }
    Ok(())
}

#[tokio::test]
async fn a_server_that_starts_to_answer_429_ends_the_run() -> TestResult {
    is_turned_away(|_| page(429, "slow down"), Halt::RateLimited).await
}

#[tokio::test]
async fn a_block_page_half_way_ends_the_run() -> TestResult {
    is_turned_away(
        |asked| page(403, format!("Request blocked, case {}", asked.before)),
        Halt::Blocked { status: 403 },
    )
    .await
}

#[tokio::test]
async fn a_challenge_page_with_status_200_ends_the_run() -> TestResult {
    is_turned_away(
        |_| page(200, "<h1>Prove that you are human</h1>"),
        Halt::Blocked { status: 200 },
    )
    .await
}

/// Runs `words` against a server that answers 404 at first, and a challenge page with status 200
/// for everything later. `lost` are requests of that time that get no answer.
async fn challenged(
    words: WordSource,
    lost: fn(&Asked, usize) -> bool,
) -> Result<(Lab, DiscoveryReport), Box<dyn Error>> {
    let losable = AtomicUsize::new(0);
    let lab = Lab::start(move |asked| {
        if asked.before < 10 {
            page(404, "not found")
        } else if lost(asked, losable.load(Ordering::SeqCst)) {
            losable.fetch_add(1, Ordering::SeqCst);
            silence()
        } else {
            page(200, "<h1>Prove that you are human</h1>")
        }
    })
    .await?;
    let cfg = DiscoveryConfig {
        wordlist: words,
        ..lab.paths(&[])
    };
    let report = lab.discover(&cfg).await;
    assert!(report.found.is_empty(), "{:?}", found(&report));
    assert_eq!(report.tally.nothing, 0, "a challenge is not an absent page");
    assert_eq!(report.tally.tried, 7);
    assert!(report.checkpoint.is_some());
    Ok((lab, report))
}

#[tokio::test]
async fn a_challenge_page_is_never_nothing_when_the_deciding_answer_is_lost() -> TestResult {
    // Lost once: it is asked for again.
    let (_, report) =
        challenged(among(&[]), |asked, lost| asked.target == "/" && lost == 0).await?;
    assert_eq!(report.halt, Some(Halt::Blocked { status: 200 }));
    // Lost every time: nothing can be said.
    let (lab, report) = challenged(among(&[]), |asked, _| asked.target == "/").await?;
    assert_eq!(report.halt, Some(Halt::NoAnswer));
    assert_eq!(lab.times("/"), 3);
    // For names with an extension a plain one decides.
    let scripts = WordSource::Words((0..40).map(|i| format!("guess-{i}.php")).collect());
    let (_, report) = challenged(scripts, |asked, _| !asked.target.contains('.')).await?;
    assert_eq!(report.halt, Some(Halt::NoAnswer));
    Ok(())
}

#[tokio::test]
async fn every_name_without_an_answer_is_counted_when_the_server_falls_silent() -> TestResult {
    let lab = Lab::start(|asked| {
        if asked.before < 5 {
            page(404, "")
        } else {
            silence()
        }
    })
    .await?;
    let cfg = DiscoveryConfig {
        wordlist: among(&[]),
        ..lab.paths(&[])
    };
    let report = lab.discover(&cfg).await;
    assert_eq!(report.halt, Some(Halt::NoAnswer));
    assert_eq!((report.tally.tried, report.tally.unanswered), (2, 10));
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 10);
    Ok(())
}

#[tokio::test]
async fn a_folder_out_of_scope_is_listed_and_the_others_are_searched() -> TestResult {
    let mut lab = Lab::start(|asked| match asked.target.as_str() {
        "/admin" => page(403, "not for you"),
        "/docs" => to("/docs/"),
        "/docs/inner" => page(200, "the inner page"),
        _ => page(404, "not found"),
    })
    .await?;
    let exclude = ScopeRule::try_from(ScopeRuleSpec {
        kind: ScopeRuleKind::Exclude,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: "127.0.0.1".into(),
        host_regex: false,
        port: None,
        path: "^/admin/.*".into(),
    })?;
    lab.policy = lab.policy.clone().with_rules(vec![exclude]);
    let report = lab
        .discover(&DiscoveryConfig {
            max_depth: 1,
            ..lab.paths(&["admin", "docs", "inner"])
        })
        .await;
    assert_eq!(report.error, None);
    assert_eq!(found(&report), ["/admin", "/docs", "/docs/inner"]);
    assert_eq!(report.untested.count(UntestedReason::NotSent), 1);
    assert_eq!(report.untested.listed()[0].url, lab.url("/admin/"));
    assert!(report.checkpoint.is_none());
    assert!(lab.seen().iter().all(|a| !a.target.starts_with("/admin/")));

    // The folder asked for has to be in scope with its names.
    let base = lab
        .discover(&DiscoveryConfig {
            base_url: lab.url("/admin/"),
            ..lab.paths(&["one"])
        })
        .await;
    assert!(base.error.is_some());
    Ok(())
}

#[tokio::test]
async fn a_new_page_for_nothing_is_learned_half_way() -> TestResult {
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/" => page(200, "<h1>The front page</h1>"),
        "/late" => page(200, "the late page"),
        _ if asked.before < 20 => page(404, "not found"),
        _ => page(200, "<h1>Nobody lives here</h1>"),
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            wordlist: among(&["soon", "late"]),
            ..lab.paths(&[])
        })
        .await;
    assert_eq!(report.halt, None);
    assert_eq!(found(&report), ["/late"]);
    assert_eq!(report.tally.tried, 42);
    assert_eq!(report.tally.missing, 17);
    assert_eq!(report.tally.nothing, 24);
    // The 45 of a quiet server, without the one beside a second real name, three to learn the
    // new page, and the front page to see that it is not a block.
    assert_eq!(lab.arrived(), 50);
    Ok(())
}

#[tokio::test]
async fn answers_without_any_pattern_end_the_run() -> TestResult {
    let lab = Lab::start(|asked| {
        let word = |n: usize| {
            let letter = |shift: usize| char::from(b'a' + ((n >> shift) % 26) as u8);
            [0, 3, 6, 9].map(letter).iter().collect::<String>()
        };
        let text: Vec<String> = (0..(asked.before % 9 + 1) * 12)
            .map(|i| word(asked.before * 977 + i * 131))
            .collect();
        page(200 + (asked.before % 4) as u16, text.join(" "))
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            wordlist: WordSource::Words((0..3_000).map(|i| format!("w{i}")).collect()),
            ..lab.paths(&[])
        })
        .await;
    assert_eq!(report.halt, Some(Halt::Changing));
    assert!(report.found.len() < 40, "{}", report.found.len());
    assert!(lab.arrived() < 200, "{}", lab.arrived());
    Ok(())
}

#[tokio::test]
async fn a_server_that_falls_silent_half_way_ends_the_run() -> TestResult {
    is_turned_away(|_| silence(), Halt::NoAnswer).await
}

#[tokio::test]
async fn a_name_without_an_answer_is_tried_again_when_the_run_goes_on() -> TestResult {
    let mood = Mood::default();
    mood.from(1);
    let held = mood.clone();
    let lab = Lab::start(move |asked| match asked.target.as_str() {
        "/guess-10" | "/late" if held.is_bad(asked) => silence(),
        "/late" => page(200, "the late page"),
        _ => page(404, "not found"),
    })
    .await?;
    let cfg = DiscoveryConfig {
        wordlist: among(&["late"]),
        concurrency: 3,
        ..lab.paths(&[])
    };
    let report = lab.discover(&cfg).await;
    assert_eq!((report.halt, report.spent), (None, false));
    assert!(report.found.is_empty());
    assert_eq!((report.tally.unanswered, report.tally.tried), (2, 39));
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 2);

    // Still silent: they are counted once.
    let control = AttackControl::default();
    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
    let again =
        resume_content_discovery(&cfg, Some(*checkpoint), lab.ctx(), &control, |_| {}).await;
    assert_eq!((again.tally.unanswered, again.tally.tried), (2, 39));
    assert_eq!(again.untested, report.untested);

    mood.from(0);
    let checkpoint = again.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_content_discovery(&cfg, Some(*checkpoint), lab.ctx(), &control, |_| {}).await;
    assert_eq!(found(&rest), ["/late"]);
    assert_eq!((rest.tally.unanswered, rest.tally.tried), (0, 41));
    assert_eq!(rest.untested.total(), 0);
    assert!(rest.checkpoint.is_none());
    for i in (0..40).filter(|i| *i != 10) {
        assert_eq!(lab.times(&format!("/guess-{i}")), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_result_whose_comparison_gets_no_answer_says_so() -> TestResult {
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/admin" => page(200, "the admin page"),
        "/one" => page(404, "not found"),
        // Three are asked for to learn; the one beside `/admin` comes after.
        _ if asked.before < 3 => page(404, "not found"),
        _ => silence(),
    })
    .await?;
    let report = lab.discover(&lab.paths(&["one", "admin"])).await;
    assert_eq!(found(&report), ["/admin"]);
    assert_eq!(report.found[0].unchecked, Some(UntestedReason::NoAnswer));
    Ok(())
}

#[tokio::test]
async fn a_run_that_goes_on_against_a_block_keeps_its_place() -> TestResult {
    let ends: [(fn() -> Page, Halt); 2] = [
        (|| page(429, "slow down"), Halt::RateLimited),
        (silence, Halt::NoAnswer),
    ];
    let blocks: [(fn() -> Page, u16); 2] = [
        (|| page(403, "Forbidden"), 403),
        (|| page(200, "<h1>Prove that you are human</h1>"), 200),
    ];
    for (end, halt) in ends {
        for (block, status) in blocks {
            let (mood, blocks_now) = (Mood::default(), Arc::new(AtomicBool::new(false)));
            let (held, blocking) = (mood.clone(), Arc::clone(&blocks_now));
            let lab = Lab::start(move |asked| {
                if held.is_bad(asked) {
                    return if blocking.load(Ordering::SeqCst) {
                        block()
                    } else {
                        end()
                    };
                }
                match asked.target.as_str() {
                    "/" => page(200, "<h1>The front page</h1>"),
                    "/late" => page(200, "the late page"),
                    _ => page(404, "not found"),
                }
            })
            .await?;
            let cfg = DiscoveryConfig {
                wordlist: among(&["soon", "late"]),
                ..lab.paths(&[])
            };
            mood.from(25);
            let first = lab.discover(&cfg).await;
            assert_eq!(first.halt, Some(halt));

            blocks_now.store(true, Ordering::SeqCst);
            let control = AttackControl::default();
            let from = first.checkpoint.ok_or("the run cannot go on")?;
            let again =
                resume_content_discovery(&cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
            assert_eq!(again.halt, Some(Halt::Blocked { status }), "after {halt:?}");
            assert_eq!(again.tally.nothing, 0);
            assert_eq!(again.tally.tried, first.tally.tried);

            mood.from(0);
            let from = again.checkpoint.ok_or("the run cannot go on")?;
            let rest =
                resume_content_discovery(&cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
            assert_eq!(rest.halt, None);
            assert_eq!(found(&rest), ["/late"]);
            assert_eq!(rest.tally.tried, 42);
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_folder_that_refuses_all_is_told_from_a_server_that_starts_to() -> TestResult {
    for server_wide in [false, true] {
        let blocked = AtomicBool::new(false);
        let lab = Lab::start(move |asked| {
            let inside = asked.target.starts_with("/dir/");
            if inside && server_wide {
                blocked.store(true, Ordering::SeqCst);
            }
            if inside || blocked.load(Ordering::SeqCst) {
                return page(403, "Forbidden");
            }
            match asked.target.as_str() {
                "/dir" => to("/dir/"),
                // The page it blocks with is also what it refuses such names with.
                path if path.starts_with("/.ht") => page(403, "Forbidden"),
                _ => page(404, "not found"),
            }
        })
        .await?;
        let report = lab
            .discover(&DiscoveryConfig {
                max_depth: 1,
                ..lab.paths(&[".htaccess", "dir", "one", "two"])
            })
            .await;
        assert_eq!(found(&report), ["/dir"]);
        if server_wide {
            assert_eq!(report.halt, Some(Halt::Blocked { status: 403 }));
            assert_eq!(report.tally.nothing, 1);
            assert!(report.checkpoint.is_some());
        } else {
            assert_eq!(report.halt, None);
            assert_eq!(report.tally.nothing, 5);
            assert!(report.checkpoint.is_none());
        }
    }
    Ok(())
}

/// What a server does to everything, which a test changes as it goes.
#[derive(Clone, Default)]
struct Ban(Arc<AtomicUsize>);

impl Ban {
    const NONE: usize = 0;
    const LIMITED: usize = 1;
    const BLOCKED: usize = 2;
    /// What was `BLOCKED` is lifted and does not come back.
    const LIFTED: usize = 3;

    fn set(&self, now: usize) {
        self.0.store(now, Ordering::SeqCst);
    }

    /// Goes over to `now` unless something was done already.
    fn start(&self, now: usize) {
        let _ = self
            .0
            .compare_exchange(Self::NONE, now, Ordering::SeqCst, Ordering::SeqCst);
    }

    fn page(&self) -> Option<Page> {
        match self.0.load(Ordering::SeqCst) {
            Self::LIMITED => Some(page(429, "slow down")),
            Self::BLOCKED => Some(page(403, "Forbidden")),
            _ => None,
        }
    }
}

#[tokio::test]
async fn a_page_known_for_other_names_does_not_hide_a_block_when_going_on() -> TestResult {
    let ban = Ban::default();
    let held = ban.clone();
    let lab = Lab::start(move |asked| {
        if asked.target == "/docs/one" {
            held.start(Ban::LIMITED);
        }
        if let Some(page) = held.page() {
            return page;
        }
        match asked.target.as_str() {
            "/docs" => to("/docs/"),
            path if path.starts_with("/.ht") => page(403, "Forbidden"),
            _ => page(404, "not found"),
        }
    })
    .await?;
    let cfg = DiscoveryConfig {
        max_depth: 1,
        ..lab.paths(&[".htaccess", "docs", "one", "two"])
    };
    let first = lab.discover(&cfg).await;
    assert_eq!(first.halt, Some(Halt::RateLimited));

    ban.set(Ban::BLOCKED);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let again = resume_content_discovery(&cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(again.halt, Some(Halt::Blocked { status: 403 }));
    assert_eq!(again.tally.tried, first.tally.tried);

    ban.set(Ban::LIFTED);
    let from = again.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_content_discovery(&cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!((rest.halt, rest.tally.tried), (None, 8));
    Ok(())
}

#[tokio::test]
async fn a_folder_refused_with_the_page_of_a_lifted_block_does_not_end_the_run() -> TestResult {
    let ban = Ban::default();
    let held = ban.clone();
    let lab = Lab::start(move |asked| {
        if asked.target == "/one" {
            held.start(Ban::BLOCKED);
        }
        if let Some(page) = held.page() {
            return page;
        }
        match asked.target.as_str() {
            "/admin" => to("/admin/"),
            "/last" => to("/last/"),
            "/last/two" => page(200, "the second page"),
            path if path.starts_with("/admin/") => page(403, "Forbidden"),
            _ => page(404, "not found"),
        }
    })
    .await?;
    let cfg = DiscoveryConfig {
        max_depth: 1,
        ..lab.paths(&["admin", "last", "one", "two"])
    };
    let first = lab.discover(&cfg).await;
    assert_eq!(first.halt, Some(Halt::Blocked { status: 403 }));

    ban.set(Ban::LIFTED);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_content_discovery(&cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!((rest.halt, rest.tally.tried), (None, 12));
    assert_eq!(found(&rest), ["/last/two"]);
    Ok(())
}

#[tokio::test]
async fn a_block_that_starts_while_a_folder_is_learned_ends_the_run() -> TestResult {
    let absent = [(404, "not found"), (200, "<p>Welcome to the shop</p>")];
    let blocks = [
        (403, "Forbidden"),
        (200, "<h1>Prove that you are human</h1>"),
    ];
    for (nothing, from) in absent.into_iter().flat_map(|a| [(a, 1), (a, 2)]) {
        for (status, body) in blocks {
            let mood = Mood::default();
            let held = mood.clone();
            let lab = Lab::start(move |asked| {
                if held.is_bad(asked) {
                    return page(status, body);
                }
                match asked.target.as_str() {
                    "/" => page(200, "<h1>The front page</h1>"),
                    "/two" => page(200, "the second page"),
                    _ => page(nothing.0, nothing.1),
                }
            })
            .await?;
            let cfg = lab.paths(&["one", "two"]);
            let case = format!("{} then {status} from request {from}", nothing.0);
            mood.from(from);
            let first = lab.discover(&cfg).await;
            assert_eq!(first.halt, Some(Halt::Blocked { status }), "{case}");
            assert_eq!(first.tally.tried, 0, "{case}");

            let control = AttackControl::default();
            let at = first.checkpoint.ok_or("the run cannot go on")?;
            let again =
                resume_content_discovery(&cfg, Some(*at), lab.ctx(), &control, |_| {}).await;
            assert_eq!(
                again.halt,
                Some(Halt::Blocked { status }),
                "{case}, going on"
            );

            mood.from(0);
            let at = again.checkpoint.ok_or("the run cannot go on")?;
            let rest = resume_content_discovery(&cfg, Some(*at), lab.ctx(), &control, |_| {}).await;
            assert_eq!((rest.halt, rest.tally.tried), (None, 2), "{case}");
            assert_eq!(found(&rest), ["/two"], "{case}");
        }
        // A rule for long names is none.
        let lab = Lab::start(move |asked| match asked.target.len() {
            ..12 => page(nothing.0, nothing.1),
            _ => page(403, "Forbidden"),
        })
        .await?;
        let report = lab.discover(&lab.paths(&["one", "two"])).await;
        assert_eq!((report.halt, report.tally.tried), (None, 2));
        assert!(report.found.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_block_that_starts_while_a_folder_below_is_learned_ends_the_run() -> TestResult {
    for banned in [false, true] {
        let below = AtomicUsize::new(0);
        let lab = Lab::start(move |asked| {
            if asked.target.starts_with("/dir/") {
                below.fetch_add(1, Ordering::SeqCst);
            }
            if banned && below.load(Ordering::SeqCst) > 1 {
                return page(403, "Forbidden");
            }
            match asked.target.as_str() {
                "/dir" => to("/dir/"),
                _ => page(200, "<p>Welcome to the shop</p>"),
            }
        })
        .await?;
        let report = lab
            .discover(&DiscoveryConfig {
                max_depth: 1,
                ..lab.paths(&["dir", "one"])
            })
            .await;
        assert_eq!(found(&report), ["/dir"]);
        let halt = banned.then_some(Halt::Blocked { status: 403 });
        assert_eq!(report.halt, halt);
        assert_eq!(report.tally.nothing, if banned { 1 } else { 3 });
    }
    Ok(())
}

#[tokio::test]
async fn a_block_that_looks_like_what_is_not_there_is_warned_about() -> TestResult {
    for banned in [false, true] {
        let ban = Ban::default();
        let lab = Lab::start(move |asked| {
            if banned && asked.target == "/two" {
                ban.start(Ban::BLOCKED);
            }
            if let Some(page) = ban.page() {
                return page;
            }
            match asked.target.as_str() {
                "/" => page(200, "<h1>The front page</h1>"),
                "/one" => page(200, "the first page"),
                _ => page(403, "Forbidden"),
            }
        })
        .await?;
        let report = lab.discover(&lab.paths(&["one", "two", "three"])).await;
        assert_eq!(found(&report), ["/one"]);
        assert_eq!(report.warning.is_some(), banned);
    }
    Ok(())
}

#[tokio::test]
async fn a_run_that_could_tell_nothing_says_so() -> TestResult {
    let says = |warning: Option<String>, what: &str| warning.is_some_and(|w| w.contains(what));
    for status in [200, 403] {
        let lab = Lab::start(move |_| page(status, "Prove that you are human")).await?;
        let report = lab.discover(&lab.paths(&["one", "two"])).await;
        assert_eq!((report.halt, report.tally.nothing), (None, 2));
        let what = format!("itself is answered {status}");
        assert!(says(report.warning, &what), "{status}");
    }
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/" => page(200, "<h1>The front page</h1>"),
        "/items?a=1" => page(200, "items"),
        _ => page(403, "no"),
    })
    .await?;
    let report = lab.discover(&lab.paths(&["one", "two"])).await;
    assert_eq!(report.warning, None, "the front page is there");

    let empty = ["# a list with a comment only"];
    let report = lab.discover(&lab.paths(&empty)).await;
    assert!(says(report.warning, "no names"));
    let report = lab
        .mine(&[get(lab.url("/items?a=1"))], &query_of(&empty))
        .await;
    assert!(says(report.warning, "no names"));
    let report = lab
        .mine(&[get(lab.url("/closed?a=1"))], &query_of(&["one"]))
        .await;
    assert_eq!(report.items_done, 0);
    assert_eq!(report.untested.count(UntestedReason::Refused), 1);
    Ok(())
}

#[tokio::test]
async fn a_folder_is_never_asked_for_with_a_method_that_may_change_it() -> TestResult {
    let lab = Lab::start(|asked| {
        if asked.before < 5 {
            page(404, "not found")
        } else {
            page(200, "done")
        }
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            method: "DELETE".into(),
            confirmed: true,
            ..lab.paths(&["one", "two", "three", "four"])
        })
        .await;
    assert_eq!(lab.times("/"), 0);
    // Without its page a block cannot be told from a new answer, so they are shown.
    assert_eq!(found(&report), ["/four", "/three"]);
    for item in &report.found {
        assert_eq!(item.unchecked, Some(UntestedReason::NotSent));
    }
    Ok(())
}

#[tokio::test]
async fn a_server_that_is_not_there_ends_the_run() -> TestResult {
    // Held and never listened on, so that no other server gets the port.
    let held = TcpSocket::new_v4()?;
    held.bind("127.0.0.1:0".parse()?)?;
    let closed = held.local_addr()?;
    let mut lab = Lab::start(|_| page(404, "")).await?;
    lab.policy = ScopePolicy::new(vec![closed.to_string()], vec![], true);
    let cfg = DiscoveryConfig {
        base_url: format!("http://{closed}/"),
        ..lab.paths(&["a", "b", "c", "d", "e"])
    };
    let report = lab.discover(&cfg).await;
    assert_eq!(report.halt, Some(Halt::NoAnswer));
    assert_eq!(report.requests_sent, 3);
    assert_eq!(report.tally.tried, 0);
    assert!(report.warning.is_some(), "it says why");
    assert!(report.checkpoint.is_some());
    Ok(())
}

#[tokio::test]
async fn a_redirect_out_of_scope_is_shown_and_never_followed() -> TestResult {
    let other = Lab::start(|_| page(200, "elsewhere")).await?;
    let away = format!("http://evil.test:{}/out/", other.addr.port());
    let lab = Lab::start(move |asked| match asked.target.as_str() {
        "/out" => to(&away),
        "/in" => to("/in/"),
        _ => page(404, ""),
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            max_depth: 2,
            ..lab.paths(&["out", "in"])
        })
        .await;
    assert_eq!(found(&report), ["/in", "/out"]);
    let by_path: BTreeMap<&str, (bool, bool)> = report
        .found
        .iter()
        .map(|i| {
            (
                i.url.rsplit('/').next().unwrap_or_default(),
                (i.leaves_scope, i.is_directory),
            )
        })
        .collect();
    assert_eq!(
        by_path,
        BTreeMap::from([("in", (false, true)), ("out", (true, false))])
    );
    assert_eq!(other.arrived(), 0);
    assert!(!lab.seen().iter().any(|a| a.target.starts_with("/out/")));
    assert!(lab.seen().iter().any(|a| a.target.starts_with("/in/")));
    Ok(())
}

fn hosts(lab: &Lab, words: &[&str]) -> DiscoveryConfig {
    DiscoveryConfig {
        hosts: Some("FUZZ.example.test".into()),
        ..lab.paths(words)
    }
}

/// A server with a page for every host: three are its own.
fn by_host(asked: &Asked) -> Page {
    match asked.host.split('.').next().unwrap_or_default() {
        "admin" => page(200, "<h1>Operators only</h1>"),
        "api" => page(404, "{\"error\":\"no such route\"}"),
        "secret" => page(200, "the secret host"),
        _ => page(200, format!("<p>{} is parked here, buy it</p>", asked.host)),
    }
}

#[tokio::test]
async fn virtual_hosts_are_told_from_a_wildcard_and_scope_judges_the_name() -> TestResult {
    let lab = Lab::start(by_host).await?;
    let report = lab
        .discover(&hosts(
            &lab,
            &["www", "admin", "secret", "API", "shop", "not a host", "a/b"],
        ))
        .await;
    assert_eq!(report.error, None);
    assert_eq!(found(&report), ["admin.example.test", "api.example.test"]);
    assert_eq!(report.tally.nothing, 2);
    assert_eq!(report.tally.unusable, 2);
    // The denied name is counted and nothing is sent for it.
    assert_eq!(report.tally.refused, 1);
    let listed = report.untested.listed();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].reason, UntestedReason::NotSent);
    assert!(listed[0].url.starts_with("http://secret.example.test:"));
    assert!(report.warning.is_some());
    let port = lab.addr.port();
    let seen = lab.seen();
    assert!(!seen.iter().any(|a| a.host.starts_with("secret")));
    assert!(
        seen.iter()
            .all(|a| a.host.ends_with(&format!(".example.test:{port}")) && a.target == "/")
    );
    // Three to learn, four names, and one beside each of the two hosts.
    assert_eq!(seen.len(), 9);
    // History has it as it was sent: to the address, asking for the host.
    let row = lab
        .store
        .get_traffic_by_id(report.found[0].traffic_id)?
        .ok_or("not in History")?;
    assert_eq!(row.host, lab.addr.to_string());
    Ok(())
}

#[tokio::test]
async fn a_virtual_host_is_asked_for_in_the_tls_handshake_too() -> TestResult {
    let lab = Lab::listen(Some(acceptor()?), |asked| {
        let named = asked.sni.clone().unwrap_or_default();
        match named.as_str() {
            "admin.example.test" => page(200, "<h1>Operators only</h1>"),
            _ => page(200, "parked"),
        }
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            base_url: format!("https://{}/", lab.addr),
            ..hosts(&lab, &["www", "admin"])
        })
        .await;
    assert_eq!(report.error, None);
    assert_eq!(found(&report), ["admin.example.test"]);
    for asked in lab.seen() {
        let named = asked.host.split(':').next().map(str::to_string);
        assert_eq!(asked.sni, named, "{asked:?}");
    }
    Ok(())
}

#[tokio::test]
async fn hosts_need_their_domain_in_scope_and_the_address_too() -> TestResult {
    let mut lab = Lab::start(by_host).await?;
    // One host of the domain is in scope: what the others are answered cannot be learned.
    lab.policy = ScopePolicy::new(
        vec![lab.addr.to_string(), "admin.example.test".into()],
        vec![],
        true,
    );
    let report = lab.discover(&hosts(&lab, &["admin", "www"])).await;
    assert!(
        report
            .error
            .as_deref()
            .is_some_and(|e| e.contains("in scope")),
        "{report:?}"
    );
    // The domain is, and the address is not.
    lab.policy = ScopePolicy::new(vec!["*.example.test".into()], vec![], false);
    let report = lab.discover(&hosts(&lab, &["admin", "www"])).await;
    assert!(report.error.is_some_and(|e| e.contains("out of scope")));
    assert_eq!(lab.arrived(), 0);
    Ok(())
}

#[tokio::test]
async fn a_wordlist_file_is_sent_as_it_is_written() -> TestResult {
    let lab = Lab::start(|_| page(404, "")).await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("names.txt");
    std::fs::write(
        &path,
        b"# license text\r\nadmin\r\n\r\ncaf\xe9\r\nwith space\r\n100%\r\na%2Fb\r\nq?x=1#y\r\n\
          ../up\r\nhttp://evil.test/x\r\nadmin\r\n\xff\xfe\n",
    )?;
    let cfg = DiscoveryConfig {
        wordlist: WordSource::File(path.clone()),
        ..lab.paths(&[])
    };
    let report = lab.discover(&cfg).await;
    assert_eq!(report.error, None);
    assert_eq!(report.tally.unusable, 1);
    let sent: Vec<String> = lab.seen()[3..].iter().map(|a| a.target.clone()).collect();
    assert_eq!(
        sent,
        [
            "/admin",
            "/caf%E9",
            "/with%20space",
            "/100%25",
            "/a%2Fb",
            "/q?x=1%23y",
            "/http://evil.test/x",
            "/%FF%FE",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_wordlist_file_is_read_as_the_run_goes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("names.txt");
    std::fs::write(
        &path,
        format!("first\nsecond\n{}last0\n", "\n".repeat(1 << 20)),
    )?;
    let written = path.clone();
    // The end of the file changes once the first name arrived.
    let lab = Lab::start(move |asked| {
        if asked.target == "/first" {
            use std::io::{Seek, SeekFrom, Write};
            let changed = std::fs::OpenOptions::new()
                .write(true)
                .open(&written)
                .and_then(|mut file| {
                    file.seek(SeekFrom::End(-6))?;
                    file.write_all(b"last1\n")
                });
            if changed.is_err() {
                return page(500, "the file did not change");
            }
        }
        page(404, "")
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            wordlist: WordSource::File(path),
            ..lab.paths(&[])
        })
        .await;
    assert_eq!(report.error, None);
    assert_eq!(report.tally.tried, 3);
    assert_eq!((lab.times("/last1"), lab.times("/last0")), (1, 0));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_wordlist_that_is_a_link_is_refused() -> TestResult {
    let lab = Lab::start(|_| page(404, "")).await?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("real"), "secret\n")?;
    let link = dir.path().join("names.txt");
    std::os::unix::fs::symlink(dir.path().join("real"), &link)?;
    let report = lab
        .discover(&DiscoveryConfig {
            wordlist: WordSource::File(link),
            ..lab.paths(&[])
        })
        .await;
    assert!(report.error.is_some());
    assert_eq!(lab.arrived(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_run_stops_inside_a_huge_line() -> TestResult {
    let lab = Lab::start(|_| page(404, "")).await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("zeros.bin");
    // It takes no room on the disk, and minutes to read.
    std::fs::File::create(&path)?.set_len(1 << 40)?;
    let words = WordSource::File(path);
    let control = Arc::new(AttackControl::default());
    let later = |control: &Arc<AttackControl>| {
        let control = Arc::clone(control);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            control.stop();
        });
    };
    let started = std::time::Instant::now();
    later(&control);
    let cfg = DiscoveryConfig {
        wordlist: words.clone(),
        ..lab.paths(&[])
    };
    let report = run_content_discovery(&cfg, lab.ctx(), &control, |_| {}).await;
    assert!(report.stopped && report.checkpoint.is_some());

    let control = Arc::new(AttackControl::default());
    later(&control);
    let cfg = ParamMinerConfig {
        wordlist: Some(words),
        ..query_of(&[])
    };
    let requests = [get(lab.url("/?a=1"))];
    let report = run_param_miner(&requests, &cfg, lab.ctx(), &control, |_| {}).await;
    assert_eq!(report.ending, ScanEnding::Stopped);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    Ok(())
}

#[tokio::test]
async fn a_wordlist_of_millions_of_names_stops_at_the_limit() -> TestResult {
    let lab = Lab::start(|_| page(404, "")).await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("many.txt");
    let names: String = (0..3_000_000).map(|i| format!("n{i}\n")).collect();
    std::fs::write(&path, names)?;
    let cfg = DiscoveryConfig {
        wordlist: WordSource::File(path.clone()),
        max_requests: 20,
        ..lab.paths(&[])
    };
    let started = std::time::Instant::now();
    let report = lab.discover(&cfg).await;
    assert_eq!(report.requests_sent, 20);
    assert_eq!(report.tally.tried, 17);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;

    let control = AttackControl::default();
    let rest = resume_content_discovery(
        &cfg,
        Some((*checkpoint).clone()),
        lab.ctx(),
        &control,
        |_| {},
    )
    .await;
    assert_eq!(rest.tally.tried, 34);
    assert_eq!(lab.times("/n16"), 1);
    assert_eq!(lab.times("/n17"), 1);

    // Another file at the same place has other names at the same lines.
    std::fs::write(&path, "one\ntwo\n")?;
    let arrived = lab.arrived();
    let changed =
        resume_content_discovery(&cfg, Some(*checkpoint), lab.ctx(), &control, |_| {}).await;
    assert!(changed.error.is_some_and(|e| e.contains("changed")));
    assert_eq!(lab.arrived(), arrived);
    Ok(())
}

#[tokio::test]
async fn a_method_that_changes_data_is_confirmed_and_never_goes_down() -> TestResult {
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/users" => page(403, "not yours"),
        _ => page(404, ""),
    })
    .await?;
    for method in ["DELETE", "PUT", "POST", "PATCH"] {
        let asks = DiscoveryConfig {
            method: method.into(),
            max_depth: 3,
            ..lab.paths(&["users", "other"])
        };
        let arrived = lab.arrived();
        let refused = lab.discover(&asks).await;
        assert!(refused.error.is_some_and(|e| e.contains("agree")));
        assert_eq!(lab.arrived(), arrived, "{method} was sent unasked");

        let report = lab
            .discover(&DiscoveryConfig {
                confirmed: true,
                ..asks
            })
            .await;
        assert_eq!(found(&report), ["/users"]);
        assert_eq!(report.directories_scanned, 1);
    }
    assert!(!lab.seen().iter().any(|a| a.target.starts_with("/users/")));
    let odd = DiscoveryConfig {
        method: "CONNECT".into(),
        confirmed: true,
        ..lab.paths(&["a"])
    };
    assert!(lab.discover(&odd).await.error.is_some());
    Ok(())
}

#[tokio::test]
async fn a_filter_hides_without_losing_the_answer() -> TestResult {
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/one" => page(200, "first line\nsecond line"),
        "/two" => page(200, "a maintenance page"),
        "/three" => page(301, "moved for good"),
        _ => page(404, ""),
    })
    .await?;
    let report = lab
        .discover(&DiscoveryConfig {
            filter: AnswerFilter {
                only: Conditions {
                    status: "200".parse()?,
                    ..Conditions::default()
                },
                hide: Conditions {
                    regex: "(?i)MAINTENANCE".into(),
                    ..Conditions::default()
                },
            },
            ..lab.paths(&["one", "two", "three"])
        })
        .await;
    assert_eq!(found(&report), ["/one"]);
    assert_eq!(report.found[0].shape.lines, 2);
    assert_eq!(report.found[0].shape.words, 4);
    assert_eq!(report.tally.filtered, 2);

    // A folder the filter hides is searched, one that is not there is not.
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/admin" => Page(301, "Location: /admin/\r\n".into(), String::new()),
        "/admin/users" => page(200, "every user"),
        _ => page(404, ""),
    })
    .await?;
    let below = DiscoveryConfig {
        max_depth: 2,
        filter: AnswerFilter {
            only: Conditions {
                status: "200".parse()?,
                ..Conditions::default()
            },
            ..AnswerFilter::default()
        },
        ..lab.paths(&["admin", "users"])
    };
    assert_eq!(found(&lab.discover(&below).await), ["/admin/users"]);
    assert!(lab.seen().iter().all(|a| !a.target.starts_with("/users/")));
    assert!(
        report
            .hidden
            .iter()
            .all(|i| i.hidden == Some(Hidden::Filter))
    );
    let wrong = DiscoveryConfig {
        filter: AnswerFilter {
            only: Conditions {
                regex: "(".into(),
                ..Conditions::default()
            },
            ..AnswerFilter::default()
        },
        ..lab.paths(&["one"])
    };
    let arrived = lab.arrived();
    assert!(lab.discover(&wrong).await.error.is_some());
    assert_eq!(lab.arrived(), arrived);
    Ok(())
}

#[tokio::test]
async fn a_stopped_run_goes_on_with_the_names_that_are_left() -> TestResult {
    let lab = Lab::start(|asked| match asked.target.as_str() {
        "/dir" => to("/dir/"),
        "/guess-9" | "/dir/guess-30" => page(200, "here it is"),
        _ => page(404, ""),
    })
    .await?;
    let cfg = DiscoveryConfig {
        wordlist: among(&["dir"]),
        concurrency: 5,
        max_depth: 1,
        ..lab.paths(&[])
    };
    let control = AttackControl::default();
    let first = run_content_discovery(&cfg, lab.ctx(), &control, |event| {
        if matches!(event, DiscoveryEvent::Found { ref item } if item.url.ends_with("/dir")) {
            control.stop();
        }
    })
    .await;
    assert!(first.stopped);
    assert_eq!(first.halt, None);
    let checkpoint = first.checkpoint.clone().ok_or("the run cannot go on")?;
    let rest = resume_content_discovery(
        &cfg,
        Some(*checkpoint),
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    let mut all = [found(&first), found(&rest)].concat();
    all.sort();
    assert_eq!(all, ["/dir", "/dir/guess-30", "/guess-9"]);
    assert_eq!(rest.tally.tried, 82);
    assert_eq!(rest.directories_scanned, 2);
    for i in 0..40 {
        // A request under way when the run stopped has no answer, so it goes again.
        let times = lab.times(&format!("/guess-{i}"));
        assert!((1..=2).contains(&times), "guess-{i} was sent {times} times");
        assert_eq!(lab.times(&format!("/dir/guess-{i}")), 1);
    }
    Ok(())
}

// ------------------------------------------------------------------------------- parameters

fn get(url: String) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

fn query(asked: &Asked) -> BTreeMap<String, String> {
    let query = asked.target.split_once('?').map_or("", |(_, q)| q);
    url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

/// Query names only, from `words`.
fn query_of(words: &[&str]) -> ParamMinerConfig {
    ParamMinerConfig {
        headers: false,
        body: false,
        wordlist: Some(list(words)),
        ..ParamMinerConfig::default()
    }
}

fn named(report: &ParamMinerReport) -> Vec<(&str, &str)> {
    let mut named: Vec<(&str, &str)> = report
        .discovered
        .iter()
        .map(|p| (p.name.as_str(), p.reason.as_str()))
        .collect();
    named.sort_unstable();
    named
}

const WORDS: [&str; 16] = [
    "id", "user", "q", "debug", "page", "sort", "lang", "view", "token", "mode", "next", "file",
    "path", "role", "cb", "test",
];

#[tokio::test]
async fn parameters_are_told_from_a_page_of_any_size_that_repeats_the_request() -> TestResult {
    let lab = Lab::start(|asked| {
        let extra = if query(asked).contains_key("debug") {
            "<pre>trace of the query planner follows</pre>"
        } else {
            ""
        };
        let size = (asked.before * 7919 + 13) % 3000;
        page(
            200,
            format!(
                "<p>You asked for {}</p>{extra}{}",
                asked.target,
                "z".repeat(size)
            ),
        )
    })
    .await?;
    let report = lab
        .mine(&[get(lab.url("/search?a=1"))], &query_of(&WORDS))
        .await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(named(&report), [("debug", "content")]);
    let learned = report.learned.first().ok_or("nothing learned")?;
    assert!(learned.varies && learned.repeats, "{learned:?}");
    assert_eq!(learned.hidden, WORDS.len() - 1);
    assert!(lab.arrived() < 20, "{}", lab.arrived());
    // The exchange of a name is the request with that name alone.
    let row = lab
        .store
        .get_traffic_by_id(report.discovered[0].traffic_id)?
        .ok_or("not in History")?;
    assert!(row.path.contains("&debug="), "{}", row.path);
    assert_eq!(row.path.matches('=').count(), 2, "{}", row.path);
    Ok(())
}

#[tokio::test]
async fn a_server_that_refuses_unknown_names_is_asked_one_name_at_a_time() -> TestResult {
    let lab = Lab::start(|asked| {
        let unknown = query(asked)
            .into_keys()
            .find(|name| !["a", "role"].contains(&name.as_str()));
        match unknown {
            Some(name) => page(400, format!("{{\"error\":\"unknown field {name}\"}}")),
            None => page(200, "{\"items\":[]}"),
        }
    })
    .await?;
    let report = lab
        .mine(&[get(lab.url("/api?a=1"))], &query_of(&WORDS))
        .await;
    assert_eq!(named(&report), [("role", "status")]);
    // Five to learn, one for each name, and two to confirm.
    assert_eq!(lab.arrived(), 5 + WORDS.len() + 2);
    Ok(())
}

#[tokio::test]
async fn a_block_that_starts_while_a_request_is_learned_ends_mining() -> TestResult {
    let blocks: [(u16, &str); 2] = [
        (403, "Forbidden"),
        (200, "<h1>Prove that you are human</h1>"),
    ];
    for (status, body) in blocks {
        for from in 1..=4 {
            let mood = Mood::default();
            let held = mood.clone();
            let lab = Lab::start(move |asked| {
                if held.is_bad(asked) {
                    page(status, body)
                } else if query(asked).contains_key("role") {
                    page(500, "broken")
                } else {
                    page(200, "items")
                }
            })
            .await?;
            let (requests, cfg) = ([get(lab.url("/items?a=1"))], query_of(&["one", "role"]));
            let blocked = ScanEnding::Halted {
                halt: Halt::Blocked { status },
            };
            let case = format!("{status} from request {from}");
            mood.from(from);
            let first = lab.mine(&requests, &cfg).await;
            assert_eq!(first.ending, blocked, "{case}");
            assert_eq!((first.items_done, first.tally.tried), (0, 0), "{case}");

            let control = AttackControl::default();
            let from = first.checkpoint.ok_or("the run cannot go on")?;
            let again =
                resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
            assert_eq!(again.ending, blocked, "{case}, going on");

            mood.from(0);
            let from = again.checkpoint.ok_or("the run cannot go on")?;
            let rest =
                resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
            assert_eq!(rest.ending, ScanEnding::Completed, "{case}");
            assert_eq!(named(&rest), [("role", "status")], "{case}");
            assert_eq!(rest.items_done, 1, "{case}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_block_that_looks_like_an_unknown_name_leaves_the_request_untested() -> TestResult {
    for banned in [false, true] {
        let ban = Ban::default();
        let lab = Lab::start(move |asked| {
            let names = query(asked);
            if banned && names.contains_key("three") {
                ban.start(Ban::BLOCKED);
            }
            if let Some(page) = ban.page() {
                page
            } else if names.len() > 1 {
                page(403, "Forbidden")
            } else {
                page(200, "items")
            }
        })
        .await?;
        let report = lab
            .mine(
                &[get(lab.url("/items?a=1"))],
                &query_of(&["one", "two", "three", "four"]),
            )
            .await;
        assert_eq!(report.ending, ScanEnding::Completed);
        assert_eq!(report.items_done, usize::from(!banned));
        assert_eq!(
            report.untested.count(UntestedReason::Refused),
            usize::from(banned)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_challenge_that_starts_between_two_requests_is_said_at_the_end() -> TestResult {
    for from in [0, 5] {
        let mood = Mood::default();
        mood.from(from);
        let lab = Lab::start(move |asked| {
            if mood.is_bad(asked) {
                page(200, "<h1>Prove that you are human</h1>")
            } else {
                page(200, "items")
            }
        })
        .await?;
        let requests = ["/a?x=1", "/b?x=1", "/c?x=1"].map(|path| get(lab.url(path)));
        let report = lab.mine(&requests, &query_of(&["one", "two"])).await;
        assert_eq!(report.ending, ScanEnding::Completed);
        // Five for each request, and the first one once more.
        assert_eq!(lab.arrived(), 16);
        let warned = report.warning.is_some_and(|w| w.contains("another page"));
        assert_eq!(warned, from > 0);
    }
    Ok(())
}

#[tokio::test]
async fn what_tells_of_a_block_is_not_lost_when_the_budget_ends_just_then() -> TestResult {
    let says = |warning: Option<String>| warning.is_some_and(|w| w.contains("another page"));
    let spent = ScanEnding::BudgetSpent;
    // The second place begins with a challenge page, and nothing can be sent after it.
    let mood = Mood::default();
    mood.from(5);
    let lab = Lab::start(move |asked| {
        if mood.is_bad(asked) {
            page(200, "<h1>Prove that you are human</h1>")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let cfg = ParamMinerConfig {
        headers: true,
        max_requests: 6,
        ..query_of(&["one", "two"])
    };
    let report = lab.mine(&[get(lab.url("/items?a=1"))], &cfg).await;
    assert_eq!(report.ending, spent);
    assert!(says(report.warning));

    // Unknown names are refused, then everything is, and the check at the end is not sent.
    let ban = Ban::default();
    let lab = Lab::start(move |asked| {
        let names = query(asked);
        if names.contains_key("two") {
            ban.start(Ban::BLOCKED);
        }
        if let Some(page) = ban.page() {
            page
        } else if names.len() > 1 {
            page(403, "Forbidden")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let cfg = ParamMinerConfig {
        max_requests: 7,
        ..query_of(&["one", "two"])
    };
    let requests = [get(lab.url("/items?a=1"))];
    let first = lab.mine(&requests, &cfg).await;
    assert_eq!(first.ending, spent);
    assert_eq!(first.tally.tried, 2);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.ending, ScanEnding::Completed);
    assert!(says(rest.warning));
    Ok(())
}

fn clock_ms() -> Result<i64, Box<dyn Error>> {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(i64::try_from(since.as_millis())?)
}

/// Waits until `end`, when a signed scope ends, and a little more.
fn outlast(end: i64) {
    let left = end + 20 - clock_ms().unwrap_or(end);
    std::thread::sleep(std::time::Duration::from_millis(
        u64::try_from(left).unwrap_or(0),
    ));
}

/// The scope of `lab`, signed until `end`.
fn signed_until(lab: &Lab, dir: &std::path::Path, end: i64) -> Result<ScopePolicy, Box<dyn Error>> {
    let signed = policy::sign_engagement_scope(
        policy::EngagementScopeSpec {
            engagement_id: "ENG-3".to_string(),
            issuer: "Shop".to_string(),
            not_before_ms: clock_ms()? - 3_600_000,
            not_after_ms: end,
            allow_hosts: vec![lab.addr.to_string()],
            deny_hosts: Vec::new(),
            allow_loopback_lab: true,
            passive_only_lock: false,
        },
        &policy::SigningKeyPair::generate(),
    )?;
    policy::trust_scope_signer(&signed)?;
    Ok(
        ScopePolicy::new(vec![lab.addr.to_string()], vec![], true).with_signed_scope(
            &dir.join(end.to_string()),
            Ok::<_, String>(Some(signed.to_json()?)),
        ),
    )
}

#[tokio::test]
async fn a_signed_scope_that_ends_stops_the_run_at_its_place() -> TestResult {
    let dir = tempfile::tempdir()?;
    let end = clock_ms()? + 2_000;
    let mut lab = Lab::start(move |asked| match asked.target.as_str() {
        "/last-one" => {
            outlast(end);
            page(404, "not found")
        }
        "/late" => page(200, "the late page"),
        target if target.starts_with("/api?") => {
            let names = query(asked);
            if names.contains_key("last") {
                outlast(end);
            }
            if names.contains_key("role") {
                page(500, "broken")
            } else {
                page(200, "items")
            }
        }
        _ => page(404, "not found"),
    })
    .await?;
    let cfg = DiscoveryConfig {
        base_url: lab.url("/"),
        wordlist: list(&["first", "last-one", "other", "late", "more"]),
        concurrency: 1,
        ..DiscoveryConfig::default()
    };
    let params = ParamMinerConfig {
        batch_size: 1,
        ..query_of(&["first", "last", "other", "role"])
    };
    let requests = [get(lab.url("/api?a=1"))];
    lab.policy = signed_until(&lab, dir.path(), end)?;
    let (one, two) = (AttackControl::default(), AttackControl::default());
    let (paths, mined) = tokio::join!(
        resume_content_discovery(&cfg, None, lab.ctx(), &one, |_| {}),
        resume_param_miner(&requests, &params, None, lab.ctx(), &two, |_| {}),
    );
    let says = |warning: Option<String>| warning.is_some_and(|w| w.contains("ENG-3"));
    assert!(paths.stopped && paths.error.is_none());
    assert_eq!(paths.tally.refused, 0);
    assert!(says(paths.warning));
    assert_eq!(mined.ending, ScanEnding::Stopped);
    assert!(says(mined.warning));

    lab.policy = signed_until(&lab, dir.path(), clock_ms()? + 3_600_000)?;
    let from = paths.checkpoint.ok_or("the paths cannot go on")?;
    let rest = resume_content_discovery(&cfg, Some(*from), lab.ctx(), &one, |_| {}).await;
    assert_eq!(rest.found.len(), 1);
    assert_eq!(rest.tally.refused, 0);
    let from = mined.checkpoint.ok_or("the parameters cannot go on")?;
    let rest = resume_param_miner(&requests, &params, Some(*from), lab.ctx(), &two, |_| {}).await;
    assert_eq!(rest.ending, ScanEnding::Completed);
    assert_eq!(named(&rest), [("role", "status")]);
    Ok(())
}

#[tokio::test]
async fn an_audit_and_a_token_attack_say_that_their_signed_scope_ended() -> TestResult {
    let dir = tempfile::tempdir()?;
    let says = |words: Option<String>| words.is_some_and(|w| w.contains("ENG-3"));

    let end = clock_ms()? + 1_500;
    let mut lab = Lab::start(move |asked| {
        // Two answers stand for the request as it is; the scope ends at the first probe.
        if asked.before == 2 {
            outlast(end);
        }
        page(200, "results")
    })
    .await?;
    lab.policy = signed_until(&lab, dir.path(), end)?;
    let report = run_active_audit(
        &[get(lab.url("/search?q=1")), get(lab.url("/other?q=1"))],
        &ActiveAuditConfig::default(),
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.ending, ScanEnding::Stopped);
    assert_eq!(lab.arrived(), 3);
    assert!(report.untested.count(UntestedReason::Stopped) > 0);
    assert_eq!(report.untested.count(UntestedReason::NotSent), 0);
    assert!(says(report.warning));

    let end = clock_ms()? + 1_500;
    let mut lab = Lab::start(move |asked| {
        if asked.target.contains("e30.e30.one") {
            outlast(end);
        }
        page(200, "hello")
    })
    .await?;
    lab.policy = signed_until(&lab, dir.path(), end)?;
    let variants = ["one", "two", "three"].map(|id| JwtVariant {
        id: id.into(),
        description: String::new(),
        token: format!("e30.e30.{id}"),
    });
    let token = "e30.e30.c2lnbmF0dXJl";
    let report = run_jwt_attack(
        &get(lab.url(&format!("/me?token={token}"))),
        token,
        &variants,
        lab.ctx(),
        &AttackControl::default(),
    )
    .await;
    assert_eq!(report.results.len(), 1);
    assert!(says(report.error));
    Ok(())
}

#[tokio::test]
async fn a_name_whose_answer_breaks_off_is_not_tested() -> TestResult {
    // What came of a stream is kept as an answer, which says that it broke off.
    for headers in ["", "Content-Type: text/event-stream\r\n"] {
        let lab = Lab::start(move |asked| {
            if asked.target == "/broken" {
                cut(404, headers, "not found")
            } else if query(asked).contains_key("broken") {
                cut(200, headers, "items")
            } else if asked.target.starts_with("/api?") {
                page(200, "items")
            } else {
                page(404, "not found")
            }
        })
        .await?;
        let report = lab.discover(&lab.paths(&["first", "broken", "last"])).await;
        assert_eq!((report.tally.missing, report.tally.unanswered), (2, 1));
        assert!(report.found.is_empty() && report.checkpoint.is_some());

        let cfg = query_of(&["first", "broken", "last"]);
        let report = lab.mine(&[get(lab.url("/api?a=1"))], &cfg).await;
        assert_eq!((report.tally.nothing, report.tally.unanswered), (2, 1));
        assert_eq!(report.untested.count(UntestedReason::NoAnswer), 1);
        assert!(report.discovered.is_empty() && report.checkpoint.is_some());

        // The look at the front page at the end.
        let lab = Lab::start(move |asked| match asked.target.as_str() {
            "/" => cut(200, headers, "the front page"),
            _ => page(403, "Forbidden"),
        })
        .await?;
        let report = lab.discover(&lab.paths(&["first", "last"])).await;
        let warned = report.warning.unwrap_or_default();
        assert!(warned.contains("could not be checked"), "{warned}");
    }
    Ok(())
}

#[tokio::test]
async fn a_block_that_starts_on_a_confirmed_request_is_said_by_the_next() -> TestResult {
    let lab = Lab::start(|asked| {
        if asked.before == 0 {
            page(200, "the order was made")
        } else {
            page(200, "<h1>Prove that you are human</h1>")
        }
    })
    .await?;
    let post = AuditRequest {
        method: "POST".into(),
        ..get(lab.url("/orders?a=1"))
    };
    let cfg = ParamMinerConfig {
        confirmed: true,
        ..query_of(&["one", "two"])
    };
    let report = lab.mine(&[post, get(lab.url("/items?a=1"))], &cfg).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(report.untested.count(UntestedReason::Unstable), 1);
    let warned = report.warning.unwrap_or_default();
    assert!(warned.contains("earlier request's answer"), "{warned}");
    Ok(())
}

#[tokio::test]
async fn a_request_that_works_only_once_does_not_block_those_behind_it() -> TestResult {
    let lab = Lab::start(|asked| {
        if asked.target.starts_with("/item/5") {
            return if asked.before == 0 {
                page(200, "deleted")
            } else {
                page(404, "no such item")
            };
        }
        if query(asked).contains_key("role") {
            page(500, "broken")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let delete = AuditRequest {
        method: "DELETE".into(),
        ..get(lab.url("/item/5?a=1"))
    };
    let cfg = ParamMinerConfig {
        confirmed: true,
        ..query_of(&["one", "role"])
    };
    let report = lab.mine(&[delete, get(lab.url("/items?a=1"))], &cfg).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(report.untested.count(UntestedReason::Unstable), 1);
    assert_eq!(report.items_done, 1);
    assert_eq!(named(&report), [("role", "status")]);
    assert_eq!(report.warning, None);
    Ok(())
}

#[tokio::test]
async fn another_page_between_two_places_of_a_request_is_said() -> TestResult {
    for from in [0, 5] {
        let mood = Mood::default();
        mood.from(from);
        let lab = Lab::start(move |asked| {
            if mood.is_bad(asked) {
                page(200, "<h1>Prove that you are human</h1>")
            } else {
                page(200, "items")
            }
        })
        .await?;
        let cfg = ParamMinerConfig {
            headers: true,
            ..query_of(&["one", "two"])
        };
        let report = lab.mine(&[get(lab.url("/items?a=1"))], &cfg).await;
        let warned = report.warning.is_some_and(|w| w.contains("another page"));
        assert_eq!(warned, from > 0);
    }
    Ok(())
}

#[tokio::test]
async fn mining_ends_when_the_server_turns_it_away_and_goes_on_later() -> TestResult {
    for (bad, halt) in [
        (429, Halt::RateLimited),
        (403, Halt::Blocked { status: 403 }),
    ] {
        let mood = Mood::default();
        let held = mood.clone();
        let lab = Lab::start(move |asked| {
            if held.is_bad(asked) {
                return page(bad, "Request refused by the firewall");
            }
            let names = query(asked);
            if names.contains_key("w3") {
                page(302, "")
            } else if names.contains_key("w70") {
                page(500, "broken")
            } else {
                page(200, "items")
            }
        })
        .await?;
        let words: Vec<String> = (0..80).map(|i| format!("w{i}")).collect();
        let cfg = ParamMinerConfig {
            batch_size: 8,
            ..query_of(&words.iter().map(String::as_str).collect::<Vec<_>>())
        };
        let requests = [get(lab.url("/items?a=1"))];
        mood.from(16);
        let report = lab.mine(&requests, &cfg).await;
        assert_eq!(report.ending, ScanEnding::Halted { halt });
        assert_eq!(named(&report), [("w3", "status")]);
        assert_eq!(report.items_done, 0);
        assert!(lab.arrived() < 40, "{}", lab.arrived());

        mood.from(0);
        let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
        let control = AttackControl::default();
        let rest = resume_param_miner(
            &requests,
            &cfg,
            Some(*checkpoint),
            lab.ctx(),
            &control,
            |_| {},
        )
        .await;
        assert_eq!(rest.ending, ScanEnding::Completed);
        assert_eq!(named(&rest), [("w70", "status")]);
        assert_eq!(rest.items_done, 1);
        assert!(!rest.untested.is_incomplete());
    }
    Ok(())
}

#[tokio::test]
async fn mining_that_goes_on_against_a_block_keeps_its_place() -> TestResult {
    let (mood, blocks_now) = (Mood::default(), Arc::new(AtomicBool::new(false)));
    let (held, blocking) = (mood.clone(), Arc::clone(&blocks_now));
    let lab = Lab::start(move |asked| {
        if held.is_bad(asked) {
            return if blocking.load(Ordering::SeqCst) {
                page(403, "Forbidden")
            } else {
                page(429, "slow down")
            };
        }
        if query(asked).contains_key("w70") {
            page(500, "broken")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let words: Vec<String> = (0..80).map(|i| format!("w{i}")).collect();
    let cfg = ParamMinerConfig {
        batch_size: 8,
        ..query_of(&words.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let requests = [get(lab.url("/items?a=1"))];
    mood.from(8);
    let first = lab.mine(&requests, &cfg).await;
    let halted = |halt| ScanEnding::Halted { halt };
    assert_eq!(first.ending, halted(Halt::RateLimited));

    blocks_now.store(true, Ordering::SeqCst);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let again = resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(again.ending, halted(Halt::Blocked { status: 403 }));
    assert_eq!(again.tally.tried, first.tally.tried);
    assert_eq!(again.items_done, 0);

    mood.from(0);
    let from = again.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.ending, ScanEnding::Completed);
    assert_eq!(named(&rest), [("w70", "status")]);
    assert_eq!(rest.items_done, 1);
    Ok(())
}

#[tokio::test]
async fn a_request_always_refused_is_not_tested_and_ends_nothing() -> TestResult {
    let ban = Ban::default();
    let held = ban.clone();
    let lab = Lab::start(move |asked| {
        if query(asked).contains_key("two") {
            held.start(Ban::BLOCKED);
        }
        if let Some(page) = held.page() {
            return page;
        }
        if asked.target.starts_with("/closed") {
            page(403, "Forbidden")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let requests = ["/a?x=1", "/closed?x=1", "/b?x=1"].map(|path| get(lab.url(path)));
    let cfg = query_of(&["one", "two"]);
    let first = lab.mine(&requests, &cfg).await;
    let blocked = ScanEnding::Halted {
        halt: Halt::Blocked { status: 403 },
    };
    assert_eq!(first.ending, blocked);

    ban.set(Ban::LIFTED);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.ending, ScanEnding::Completed);
    assert_eq!(rest.items_done, 2);
    assert_eq!(rest.untested.count(UntestedReason::Refused), 1);
    assert_eq!(rest.warning, None);
    Ok(())
}

#[tokio::test]
async fn a_request_always_sent_to_sign_in_is_not_tested() -> TestResult {
    let lab = Lab::start(|asked| {
        if asked.target.starts_with("/account") {
            to("/login?next=/account")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let requests = ["/account?x=1", "/items?x=1"].map(|path| get(lab.url(path)));
    let report = lab.mine(&requests, &query_of(&["one", "two"])).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert!(report.discovered.is_empty());
    assert_eq!(report.items_done, 1);
    assert_eq!(report.untested.count(UntestedReason::Refused), 1);
    Ok(())
}

#[tokio::test]
async fn mining_limited_from_the_start_and_then_blocked_has_tested_nothing() -> TestResult {
    let ban = Ban::default();
    ban.set(Ban::LIMITED);
    let held = ban.clone();
    let lab = Lab::start(move |_| held.page().unwrap_or_else(|| page(200, "items"))).await?;
    let (requests, cfg) = ([get(lab.url("/items?a=1"))], query_of(&["one", "two"]));
    let first = lab.mine(&requests, &cfg).await;
    let limited = ScanEnding::Halted {
        halt: Halt::RateLimited,
    };
    assert_eq!(first.ending, limited);

    ban.set(Ban::BLOCKED);
    let control = AttackControl::default();
    let from = first.checkpoint.ok_or("the run cannot go on")?;
    let rest = resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.items_done, 0);
    assert_eq!(rest.untested.count(UntestedReason::Refused), 1);
    Ok(())
}

#[tokio::test]
async fn mining_that_goes_on_to_another_page_says_so() -> TestResult {
    for other in [false, true] {
        let mood = Mood::default();
        let (held, now) = (mood.clone(), Arc::new(AtomicBool::new(false)));
        let challenged = Arc::clone(&now);
        let lab = Lab::start(move |asked| {
            if challenged.load(Ordering::SeqCst) {
                page(200, "<h1>Prove that you are human</h1>")
            } else if held.is_bad(asked) {
                page(429, "slow down")
            } else {
                page(200, "items")
            }
        })
        .await?;
        let words: Vec<String> = (0..80).map(|i| format!("w{i}")).collect();
        let cfg = ParamMinerConfig {
            batch_size: 8,
            ..query_of(&words.iter().map(String::as_str).collect::<Vec<_>>())
        };
        let requests = [get(lab.url("/items?a=1"))];
        mood.from(8);
        let first = lab.mine(&requests, &cfg).await;
        mood.from(0);
        now.store(other, Ordering::SeqCst);
        let control = AttackControl::default();
        let from = first.checkpoint.ok_or("the run cannot go on")?;
        let rest =
            resume_param_miner(&requests, &cfg, Some(*from), lab.ctx(), &control, |_| {}).await;
        let warned = rest.warning.is_some_and(|w| w.contains("another page"));
        assert_eq!(warned, other);
    }
    Ok(())
}

#[tokio::test]
async fn a_parameter_without_an_answer_is_found_out_and_tried_again() -> TestResult {
    let mood = Mood::default();
    mood.from(1);
    let held = mood.clone();
    let lab = Lab::start(move |asked| {
        let names = query(asked);
        // One request is lost whatever it asks, and those with `token` every time.
        if held.is_bad(asked) && (asked.before == 2 || names.contains_key("token")) {
            silence()
        } else if names.contains_key("debug") || names.contains_key("token") {
            page(500, "broken")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let requests = [get(lab.url("/items?a=1"))];
    let cfg = ParamMinerConfig {
        batch_size: 8,
        ..query_of(&WORDS)
    };
    let report = lab.mine(&requests, &cfg).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(named(&report), [("debug", "status")]);
    assert_eq!((report.tally.unanswered, report.tally.tried), (1, 15));
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 1);
    assert_eq!(report.tally.nothing, 14);
    assert_eq!(report.items_done, 0);

    mood.from(0);
    let arrived = lab.arrived();
    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
    let control = AttackControl::default();
    let rest = resume_param_miner(
        &requests,
        &cfg,
        Some(*checkpoint),
        lab.ctx(),
        &control,
        |_| {},
    )
    .await;
    assert_eq!(named(&rest), [("token", "status")]);
    assert_eq!((rest.tally.unanswered, rest.tally.tried), (0, 16));
    assert_eq!(rest.untested.total(), 0);
    let hidden: usize = rest.learned.iter().map(|l| l.hidden).sum();
    assert_eq!((rest.tally.nothing, hidden), (14, 14));
    assert_eq!(rest.items_done, 1);
    assert!(rest.checkpoint.is_none());
    assert!(
        lab.seen()[arrived..]
            .iter()
            .all(|asked| !query(asked).contains_key("debug")),
        "only the name that is left is tried"
    );
    Ok(())
}

#[tokio::test]
async fn a_server_that_dies_while_mining_keeps_its_place_and_the_others_go_on() -> TestResult {
    let mood = Mood::default();
    let held = mood.clone();
    let mut lab = Lab::start(move |asked| {
        let names = query(asked);
        if held.is_bad(asked) {
            silence()
        } else if names.contains_key("w3") || names.contains_key("w70") {
            page(500, "broken")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let other = Lab::start(|_| page(200, "fine")).await?;
    lab.policy = ScopePolicy::new(
        vec![lab.addr.to_string(), other.addr.to_string()],
        vec![],
        true,
    );
    let words: Vec<String> = (0..80).map(|i| format!("w{i}")).collect();
    let cfg = ParamMinerConfig {
        batch_size: 8,
        ..query_of(&words.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let requests = [
        get(lab.url("/items?a=1")),
        get(lab.url("/more?a=1")),
        get(other.url("/?a=1")),
    ];
    mood.from(16);
    let report = lab.mine(&requests, &cfg).await;
    assert_eq!(
        report.ending,
        ScanEnding::Halted {
            halt: Halt::NoAnswer
        }
    );
    assert_eq!(named(&report), [("w3", "status")]);
    assert_eq!(report.items_done, 1, "the other server was asked");
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 2);
    assert!(lab.arrived() < 30, "{}", lab.arrived());
    assert_eq!(lab.times("/more?a=1"), 0);

    mood.from(0);
    let arrived = lab.arrived();
    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
    let mut unread = (*checkpoint).clone();
    let control = AttackControl::default();
    // A request that was deleted since is listed, and no other is sent in its place.
    let rest = resume_param_miner(
        &[requests[0].clone(), requests[2].clone()],
        &cfg,
        Some(*checkpoint),
        lab.ctx(),
        &control,
        |_| {},
    )
    .await;
    assert_eq!(rest.ending, ScanEnding::Completed);
    assert_eq!(named(&rest), [("w70", "status")]);
    assert_eq!(rest.items_done, 2);
    assert_eq!(rest.untested.count(UntestedReason::Gone), 1);
    assert!(
        rest.warning.is_some_and(|w| w.contains("History")),
        "it says that one is gone"
    );
    assert!(
        lab.seen()[arrived..]
            .iter()
            .all(|asked| !query(asked).contains_key("w3") && asked.target.starts_with("/items")),
        "it goes on where it was"
    );

    // One that is there and could not be read is not said to be gone.
    unread.could_not_read(&[1]);
    let given = [requests[0].clone(), requests[2].clone()];
    let rest = resume_param_miner(&given, &cfg, Some(unread), lab.ctx(), &control, |_| {}).await;
    assert_eq!(rest.untested.count(UntestedReason::NotRead), 1);
    assert_eq!(rest.untested.total(), 1);
    Ok(())
}

#[tokio::test]
async fn a_request_with_several_losses_is_listed_once_and_not_called_done() -> TestResult {
    let mood = Mood::default();
    mood.from(1);
    let held = mood.clone();
    let lab = Lab::start(move |asked| {
        // The query loses a name for a time, and the answers to a form follow no pattern.
        if held.is_bad(asked) && query(asked).contains_key("token") {
            silence()
        } else if asked.body.contains('&') {
            page(200 + (asked.before % 80) as u16, "")
        } else {
            page(200, "items")
        }
    })
    .await?;
    let mut form = get(lab.url("/items?a=1"));
    form.method = "POST".into();
    form.headers
        .set("Content-Type", "application/x-www-form-urlencoded");
    form.body = b"b=1".to_vec();
    let cfg = ParamMinerConfig {
        body: true,
        confirmed: true,
        batch_size: 8,
        ..query_of(&WORDS)
    };
    let requests = [form];
    let report = lab.mine(&requests, &cfg).await;
    assert_eq!(report.untested.total(), 1, "{:?}", report.untested);
    assert_eq!(report.items_done, 0);

    mood.from(0);
    let checkpoint = report.checkpoint.ok_or("the run cannot go on")?;
    let control = AttackControl::default();
    let rest = resume_param_miner(
        &requests,
        &cfg,
        Some(*checkpoint),
        lab.ctx(),
        &control,
        |_| {},
    )
    .await;
    assert_eq!(rest.untested.count(UntestedReason::Unstable), 1);
    assert_eq!((rest.untested.total(), rest.items_done), (1, 0));
    Ok(())
}

#[tokio::test]
async fn mining_a_request_that_changes_data_takes_a_persons_word() -> TestResult {
    let lab = Lab::start(|asked| {
        if query(asked).contains_key("role") {
            page(409, "conflict")
        } else {
            page(200, "gone")
        }
    })
    .await?;
    for method in ["DELETE", "POST", "PUT", "PATCH", "post"] {
        let request = AuditRequest {
            method: method.into(),
            ..get(lab.url("/items/5"))
        };
        let arrived = lab.arrived();
        let report = lab
            .mine(std::slice::from_ref(&request), &query_of(&WORDS))
            .await;
        assert_eq!(report.untested.count(UntestedReason::RequestDestroys), 1);
        assert_eq!(lab.arrived(), arrived, "{method} was sent unasked");
        let report = lab
            .mine(
                &[request],
                &ParamMinerConfig {
                    confirmed: true,
                    ..query_of(&WORDS)
                },
            )
            .await;
        assert_eq!(named(&report), [("role", "status")]);
    }
    Ok(())
}

#[tokio::test]
async fn parameter_names_come_from_a_file_and_pass_the_same_filter() -> TestResult {
    let lab = Lab::start(|asked| {
        let form: BTreeMap<String, String> = url::form_urlencoded::parse(asked.body.as_bytes())
            .into_owned()
            .collect();
        if form.contains_key("admin") {
            page(200, "welcome back, administrator of the whole shop")
        } else if form.contains_key("debug") {
            page(500, "stack trace")
        } else {
            page(200, "saved")
        }
    })
    .await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("names.txt");
    std::fs::write(
        &path,
        b"# names\r\nadmin\r\ncaf\xe9\r\n\r\ndebug\r\nname\r\n",
    )?;
    let request = AuditRequest {
        method: "POST".into(),
        headers: HeaderList::from_iter([("Content-Type", "application/x-www-form-urlencoded")]),
        body: b"name=x".to_vec(),
        ..get(lab.url("/save"))
    };
    let report = lab
        .mine(
            &[request],
            &ParamMinerConfig {
                query: false,
                headers: false,
                wordlist: Some(WordSource::File(path)),
                confirmed: true,
                filter: AnswerFilter {
                    hide: Conditions {
                        status: "5xx".parse()?,
                        ..Conditions::default()
                    },
                    ..AnswerFilter::default()
                },
                ..ParamMinerConfig::default()
            },
        )
        .await;
    let found: Vec<(&str, ParamLocation, bool)> = report
        .discovered
        .iter()
        .map(|p| (p.name.as_str(), p.location, p.hidden))
        .collect();
    assert_eq!(
        found,
        [
            ("admin", ParamLocation::Form, false),
            ("debug", ParamLocation::Form, true)
        ]
    );
    // The line that is no text is counted.
    assert_eq!((report.tally.tried, report.tally.unusable), (3, 1));
    // The name the form has already is not tried.
    assert!(
        lab.seen()
            .iter()
            .all(|a| a.body.matches("name=").count() == 1)
    );
    Ok(())
}
