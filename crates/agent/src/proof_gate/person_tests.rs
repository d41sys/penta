use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::Mutex;

use domain::blobs::BlobStore;
use domain::{
    ControlCheck, FindingTriageRecord, RetestVerdict, TrafficRecord, TrafficScheme, TrafficState,
    TrafficTool, VerdictSource, WorkspaceStore,
};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use proxy::SessionRegistry;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::auth_diff::RunLogins;
use crate::proof_gate::{GateOutcome, parse_submission, submit_finding};
use crate::verifier::{RetestCheck, RetestReport, run_retest};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Every request a lab answered: its line and headers, lower-cased.
type Log = Arc<Mutex<Vec<String>>>;

/// What a lab answers: the status, one extra header line and the body.
type Answer = (u16, String, String);

struct Lab {
    addr: std::net::SocketAddr,
    log: Log,
}

impl Lab {
    /// Serve `answer(request, nth)` on a local port.
    async fn start(
        answer: impl Fn(&str, usize) -> Answer + Send + Sync + 'static,
    ) -> Result<Lab, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let log = Log::default();
        let answer = Arc::new(answer);
        let seen = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let nth = {
                    let mut seen = seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    seen.push(request.clone());
                    seen.len() - 1
                };
                let (status, extra, body) = answer(&request, nth);
                // An answer that says it is gzip is, unless it says it is broken.
                let body = if extra.contains("Content-Encoding: gzip")
                    && !extra.contains("X-Broken")
                {
                    let mut packed = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                    let _ = packed.write_all(body.as_bytes());
                    packed.finish().unwrap_or_default()
                } else {
                    body.into_bytes()
                };
                let mut reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                reply.extend(body);
                let _ = sock.write_all(&reply).await;
            }
        });
        Ok(Lab { addr, log })
    }

    fn sent(&self) -> usize {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn get(&self, path: &str, headers: &[(&str, &str)]) -> PocRequest {
        PocRequest {
            method: "GET".to_string(),
            url: format!("http://{}{path}", self.addr),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: None,
            account: None,
        }
    }
}

struct Bench {
    dir: std::path::PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
    vault: AgentVaultBroker,
    sessions: Arc<SessionRegistry>,
    policy: ScopePolicy,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bench {
    fn new(lab: &Lab) -> Result<Bench, Box<dyn std::error::Error>> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("penta-person-proof-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let store = WorkspaceStore::open(dir.join("workspace.db"))?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        Ok(Bench {
            store,
            blobs,
            vault: AgentVaultBroker::ephemeral(),
            sessions: Arc::default(),
            policy: ScopePolicy::new(vec![lab.addr.to_string()], vec![], true).for_operator(),
            dir,
        })
    }

    /// Save roles `name` → its cookie, allowed to go to the lab.
    fn roles(&self, lab: &Lab, names: &[&str]) -> TestResult {
        let identities: Vec<_> = names
            .iter()
            .map(|name| json!({ "name": name, "headers": { "Cookie": format!("sid={name}") } }))
            .collect();
        let hosts: BTreeMap<_, _> = names
            .iter()
            .map(|name| (*name, vec![format!("http://{}", lab.addr)]))
            .collect();
        self.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": { "identities": identities, "roleHosts": hosts } }).to_string(),
            1,
        )?;
        Ok(())
    }

    /// The app closed and opened again: the vault, and every handle it gave, is gone.
    fn restart(&mut self) {
        self.vault = AgentVaultBroker::ephemeral();
        self.sessions = Arc::default();
    }

    /// The retest of `finding_id` with its saved check changed by `edit`.
    async fn retest_edited(
        &self,
        finding_id: &str,
        edit: impl FnOnce(&str) -> String,
    ) -> Result<RetestReport, Box<dyn std::error::Error>> {
        let saved = self
            .store
            .finding_retest_check(finding_id)?
            .ok_or("no retest check")?;
        let check: RetestCheck = serde_json::from_str(&edit(&saved))?;
        Ok(run_retest(
            &self.policy,
            &check,
            ProxyRoute::History {
                store: &self.store,
                blobs: Some(&self.blobs),
            },
            Some(&self.vault.for_operator()),
            None,
            &self.sessions,
        )
        .await)
    }

    fn ready(&self, claim: Claim) -> Result<Ready, Unproven> {
        ready(
            claim,
            &self.store,
            &self.vault,
            &self.sessions,
            &self.policy,
        )
    }

    async fn try_proof(
        &self,
        claim: Claim,
    ) -> Result<Result<Proven, Unproven>, Box<dyn std::error::Error>> {
        let ready = match self.ready(claim) {
            Ok(ready) => ready,
            Err(why) => return Ok(Err(why)),
        };
        Ok(prove(
            ready,
            &self.policy,
            &self.store,
            &self.blobs,
            &self.sessions,
            10,
        )
        .await?)
    }

    async fn retest(&self, finding_id: &str) -> Result<RetestVerdict, Box<dyn std::error::Error>> {
        let report = self.retest_edited(finding_id, str::to_string).await?;
        eprintln!("{}", report.summary);
        Ok(report.verdict)
    }
}

fn claim(cwe: &str, attack: PocRequest, control: PocRequest, shows: Shows) -> Claim {
    Claim {
        title: "Shows what it should not".to_string(),
        cwe: cwe.to_string(),
        severity: "high".to_string(),
        attack,
        control,
        control_role: None,
        victim_role: None,
        attack_as: None,
        shows,
        status: None,
        control_status: None,
        control_seen: None,
    }
}

const LEAK: &str = "template app/views/results.tpl failed at line 14";

/// An error page on the payload only.
fn leaky(request: &str) -> Answer {
    if request.starts_with("get /search?q=%27") {
        (200, String::new(), format!("<pre>{LEAK}</pre>"))
    } else {
        (200, String::new(), "<p>no results</p>".to_string())
    }
}

fn leak_claim(lab: &Lab) -> Claim {
    claim(
        "CWE-209",
        lab.get("/search?q=%27", &[]),
        lab.get("/search?q=plain", &[]),
        Shows::Text("results.tpl failed".to_string()),
    )
}

#[tokio::test]
async fn a_person_proves_anothers_record_and_retest_follows_the_fix() -> TestResult {
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let now_fixed = Arc::clone(&fixed);
    let lab = Lab::start(move |request, _| {
        let mine = r#"{"owner":"alice@shop.test","note":"alice private memo"}"#;
        if request.starts_with("get /notes/8") && request.contains("sid=bob") {
            (
                200,
                String::new(),
                r#"{"owner":"bob@shop.test","note":"bob memo"}"#.to_string(),
            )
        } else if request.contains("sid=alice") {
            (200, String::new(), mine.to_string())
        } else if request.contains("sid=bob") {
            if now_fixed.load(std::sync::atomic::Ordering::SeqCst) {
                (403, String::new(), r#"{"error":"not yours"}"#.to_string())
            } else {
                (200, String::new(), mine.to_string())
            }
        } else {
            (401, String::new(), r#"{"error":"sign in"}"#.to_string())
        }
    })
    .await?;
    let bench = Bench::new(&lab)?;
    bench.roles(&lab, &["alice", "bob"])?;
    let mut idor = claim(
        "639",
        lab.get("/notes/7", &[("Cookie", "sid=bob")]),
        // The attacker's own record: it shows that the sign-in works, before and after a fix.
        lab.get("/notes/8", &[("Cookie", "sid=bob")]),
        Shows::Text("alice@shop.test".to_string()),
    );
    idor.victim_role = Some("alice".to_string());
    idor.attack_as = Some("bob".to_string());

    let proven = bench
        .try_proof(idor)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(!proven.joined);
    assert_eq!(proven.finding.status, "verified");
    assert_eq!(proven.finding.severity, "high");
    assert_eq!(proven.finding.vuln_class, "CWE-639");
    let evidence = bench
        .store
        .list_finding_evidence(Some(&proven.finding.id))?;
    let notes: Vec<&str> = evidence.iter().map(|e| e.note.as_str()).collect();
    for note in ["The attack.", "The control.", "The attack repeated."] {
        assert!(notes.contains(&note), "{notes:?}");
    }

    let saved = bench
        .store
        .finding_retest_check(&proven.finding.id)?
        .ok_or("no retest check")?;
    assert!(!saved.contains("sid=bob"), "{saved}");
    let mut bench = bench;
    bench.restart();
    assert_eq!(
        bench.retest(&proven.finding.id).await?,
        RetestVerdict::StillVulnerable
    );
    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        bench.retest(&proven.finding.id).await?,
        RetestVerdict::Fixed
    );
    Ok(())
}

#[tokio::test]
async fn a_control_sent_as_another_role_carries_that_roles_credential_only() -> TestResult {
    let lab = Lab::start(|request, _| {
        if request.contains("sid=carol") {
            (403, String::new(), "no".to_string())
        } else {
            (200, String::new(), "quarterly totals".to_string())
        }
    })
    .await?;
    let bench = Bench::new(&lab)?;
    bench.roles(&lab, &["carol"])?;
    let mut as_role = claim(
        "CWE-209",
        lab.get("/report", &[("Cookie", "sid=admin")]),
        lab.get("/report", &[("Cookie", "sid=admin")]),
        Shows::Text("quarterly totals".to_string()),
    );
    as_role.control_role = Some("carol".to_string());
    as_role.control_status = Some(403);
    bench
        .try_proof(as_role)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    let log = lab.log.lock().map_err(|_| "lock")?;
    assert!(
        log[1].contains("sid=carol") && !log[1].contains("sid=admin"),
        "{}",
        log[1]
    );
    Ok(())
}

#[tokio::test]
async fn a_redirect_to_the_input_is_proven_by_its_location() -> TestResult {
    let lab = Lab::start(|request, _| {
        let to = if request.starts_with("get /go?next=https://evil.test") {
            "https://evil.test/x"
        } else {
            "/home"
        };
        (302, format!("Location: {to}\r\n"), String::new())
    })
    .await?;
    let bench = Bench::new(&lab)?;
    let redirect = claim(
        "CWE-601",
        lab.get("/go?next=https://evil.test/x", &[]),
        lab.get("/go?next=/home", &[]),
        Shows::Header(r"location: ^https://evil\.test".to_string()),
    );
    let proven = bench.try_proof(redirect).await?;
    assert!(proven.is_ok(), "{:?}", proven.err());
    assert_eq!(lab.sent(), 3);
    Ok(())
}

#[tokio::test]
async fn what_cannot_prove_is_said_before_anything_leaves() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let why = |claim: Claim| bench.ready(claim).err();

    let mut short = leak_claim(&lab);
    short.shows = Shows::Text(" x ".to_string());
    assert_eq!(why(short), Some(Unproven::TextTooShort));

    let mut echoed = leak_claim(&lab);
    echoed.attack = lab.get("/search?q=zebra-marker", &[]);
    echoed.shows = Shows::Text("zebra-marker".to_string());
    assert_eq!(why(echoed), Some(Unproven::TextIsInput));

    let mut seen = leak_claim(&lab);
    seen.control_seen = Some(Seen {
        status: 200,
        headers: Vec::new(),
        body: LEAK.as_bytes().to_vec(),
    });
    assert_eq!(why(seen), Some(Unproven::ControlShows));

    let mut same = leak_claim(&lab);
    same.control = same.attack.clone();
    assert_eq!(why(same), Some(Unproven::SameRequest));

    let mut outside = leak_claim(&lab);
    outside.attack.url = "http://elsewhere.invalid/search?q=%27".to_string();
    outside.control.url = "http://elsewhere.invalid/search?q=plain".to_string();
    assert!(matches!(why(outside), Some(Unproven::OutOfScope(_))));

    let mut delete = leak_claim(&lab);
    delete.attack.method = "DELETE".to_string();
    delete.control.method = "DELETE".to_string();
    assert_eq!(why(delete), Some(Unproven::Destroys));

    let mut post_access = leak_claim(&lab);
    post_access.cwe = "CWE-862".to_string();
    post_access.attack.method = "POST".to_string();
    assert_eq!(why(post_access), Some(Unproven::WritesNotCompared));

    let mut xss = leak_claim(&lab);
    xss.cwe = "CWE-79".to_string();
    assert_eq!(why(xss), Some(Unproven::NeedsScript));

    assert_eq!(lab.sent(), 0);
    Ok(())
}

#[tokio::test]
async fn an_unproven_try_says_why_and_writes_nothing() -> TestResult {
    // The page gives it away to everyone; only once; never; or asks to sign in.
    for (name, expected, answers) in [
        ("control", Unproven::ControlHolds, 2),
        ("flaky", Unproven::RepeatMissed, 3),
        ("missed", Unproven::AttackMissed, 1),
        ("sign-in", Unproven::SignIn("HTTP 200".to_string()), 1),
    ] {
        let lab = Lab::start(move |request, nth| {
            let body = match name {
                "control" => LEAK.to_string(),
                "flaky" if nth == 0 => LEAK.to_string(),
                "sign-in" if request.contains("q=%27") => {
                    r#"<form><input type="password" name="p"></form>"#.to_string()
                }
                _ => "nothing".to_string(),
            };
            (200, String::new(), body)
        })
        .await?;
        let bench = Bench::new(&lab)?;
        let why = bench.try_proof(leak_claim(&lab)).await?.err();
        assert_eq!(why, Some(expected), "{name}");
        assert_eq!(lab.sent(), answers, "{name}");
        assert!(bench.store.list_findings()?.is_empty(), "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_change_is_counted_before_it_is_sent_three_times() -> TestResult {
    let lab = Lab::start(|request, _| leaky(&request.replacen("post", "get", 1))).await?;
    let bench = Bench::new(&lab)?;
    let mut post = leak_claim(&lab);
    post.attack.method = "POST".to_string();
    post.control.method = "POST".to_string();
    assert_eq!(bench.ready(leak_claim(&lab)).map(|r| r.writes()), Ok(None));
    let ready = bench.ready(post).map_err(|why| format!("{why:?}"))?;
    assert_eq!(ready.writes(), Some((3, false)));
    assert_eq!(lab.sent(), 0);
    let proven = prove(
        ready,
        &bench.policy,
        &bench.store,
        &bench.blobs,
        &bench.sessions,
        10,
    )
    .await?;
    assert!(proven.is_ok(), "{:?}", proven.err());
    assert_eq!(lab.sent(), 3);
    Ok(())
}

#[tokio::test]
async fn a_second_proof_of_the_same_weakness_joins_the_finding_that_is_there() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let first = bench
        .try_proof(leak_claim(&lab))
        .await?
        .map_err(|why| format!("{why:?}"))?;

    // A failed try leaves it as it was.
    let mut failed = leak_claim(&lab);
    failed.shows = Shows::Text("never there".to_string());
    assert!(bench.try_proof(failed).await?.is_err());
    assert_eq!(bench.store.list_findings()?, vec![first.finding.clone()]);

    let mut again = leak_claim(&lab);
    again.title = "Another name".to_string();
    again.severity = "low".to_string();
    again.attack = lab.get("/search?q=%27%27", &[]);
    let second = bench
        .try_proof(again)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(second.joined);
    assert_eq!(second.finding.id, first.finding.id);
    let findings = bench.store.list_findings()?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].title, "Shows what it should not");
    assert_eq!(findings[0].severity, "high");
    Ok(())
}

const GZIP: &str = "Content-Encoding: gzip\r\n";

#[tokio::test]
async fn a_compressed_answer_is_judged_as_it_reads() -> TestResult {
    let lab = Lab::start(|request, _| {
        let (status, _, body) = leaky(request);
        (status, GZIP.to_string(), body)
    })
    .await?;
    let bench = Bench::new(&lab)?;
    let proven = bench.try_proof(leak_claim(&lab)).await?;
    assert!(proven.is_ok(), "{:?}", proven.err());

    // A control that gives it away too is seen to, compressed or not, before and after sending.
    let lab = Lab::start(|_, _| (200, GZIP.to_string(), LEAK.to_string())).await?;
    let bench = Bench::new(&lab)?;
    assert_eq!(
        bench.try_proof(leak_claim(&lab)).await?.err(),
        Some(Unproven::ControlHolds)
    );
    let mut known = leak_claim(&lab);
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    packed.write_all(LEAK.as_bytes())?;
    known.control_seen = Some(Seen {
        status: 200,
        headers: vec![("Content-Encoding".to_string(), "gzip".to_string())],
        body: packed.finish()?,
    });
    assert_eq!(bench.ready(known).err(), Some(Unproven::ControlShows));

    // One that cannot be unpacked proves nothing, on either side.
    let lab = Lab::start(|request, _| {
        if request.starts_with("get /search?q=%27") {
            (200, String::new(), LEAK.to_string())
        } else {
            (200, format!("{GZIP}X-Broken: 1\r\n"), LEAK.to_string())
        }
    })
    .await?;
    let bench = Bench::new(&lab)?;
    assert_eq!(
        bench.try_proof(leak_claim(&lab)).await?.err(),
        Some(Unproven::Unreadable)
    );
    assert!(bench.store.list_findings()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_control_whose_login_ran_out_compares_nothing() -> TestResult {
    for (answer, expected) in [
        ((302, "Location: /login\r\n".to_string(), ""), "HTTP 302"),
        (
            (
                200,
                String::new(),
                r#"<form><input type="password" name="p"></form>"#,
            ),
            "HTTP 200",
        ),
        ((401, String::new(), "sign in"), "HTTP 401"),
    ] {
        let lab = Lab::start(move |request, _| {
            if request.starts_with("get /search?q=%27") {
                leaky(request)
            } else {
                (answer.0, answer.1.clone(), answer.2.to_string())
            }
        })
        .await?;
        let bench = Bench::new(&lab)?;
        let with_cookie = |control_cookie: bool| {
            let cookie: &[(&str, &str)] = &[("Cookie", "sid=stale")];
            let mut claim = leak_claim(&lab);
            if control_cookie {
                claim.control = lab.get("/search?q=plain", cookie);
            }
            claim.control_status = Some(answer.0);
            claim
        };
        assert_eq!(
            bench.try_proof(with_cookie(true)).await?.err(),
            Some(Unproven::ControlSignIn(expected.to_string())),
        );
        assert!(bench.store.list_findings()?.is_empty());
        // Sent without a login by choice, being asked to sign in is the point.
        let proven = bench.try_proof(with_cookie(false)).await?;
        assert!(proven.is_ok(), "{expected}: {:?}", proven.err());
    }
    Ok(())
}

/// Every account gets alice's note; without a login there is nothing.
async fn notes() -> Result<Lab, Box<dyn std::error::Error>> {
    Lab::start(|request, _| {
        if request.contains("sid=") {
            (
                200,
                String::new(),
                r#"{"owner":"alice@shop.test"}"#.to_string(),
            )
        } else {
            (401, String::new(), "sign in".to_string())
        }
    })
    .await
}

#[tokio::test]
async fn an_access_proof_says_who_sends_it_and_is_sent_as_them() -> TestResult {
    let lab = notes().await?;
    let bench = Bench::new(&lab)?;
    bench.roles(&lab, &["alice", "bob"])?;
    // The tab holds alice's own session, beside a cookie that is no login.
    let idor = || {
        let mut idor = claim(
            "639",
            lab.get("/notes/7", &[("Cookie", "sid=alice")]),
            lab.get("/notes/7", &[]),
            Shows::Text("alice@shop.test".to_string()),
        );
        idor.victim_role = Some("alice".to_string());
        idor.control_status = Some(401);
        idor
    };
    assert_eq!(bench.ready(idor()).err(), Some(Unproven::WhoAttacks));
    let mut own = idor();
    own.attack_as = Some("Alice".to_string());
    assert_eq!(bench.ready(own).err(), Some(Unproven::OwnData));
    assert_eq!(lab.sent(), 0);

    let mut as_bob = idor();
    as_bob.attack_as = Some("bob".to_string());
    let proven = bench.try_proof(as_bob).await?;
    assert!(proven.is_ok(), "{:?}", proven.err());
    let log = lab.log.lock().map_err(|_| "lock")?;
    assert!(
        log[0].contains("sid=bob") && !log[0].contains("sid=alice"),
        "{}",
        log[0]
    );
    drop(log);

    let names = ["alice".to_string(), "bob".to_string()];
    let account = |cookie: &str| {
        account_of(
            &names,
            &lab.get("/notes/7", &[("Cookie", cookie)]),
            &bench.store,
            &bench.vault,
            &bench.policy,
        )
    };
    assert_eq!(account("theme=dark; sid=alice"), Some("alice".to_string()));
    assert_eq!(account("sid=mallory"), None);
    Ok(())
}

/// A person's decision on the finding `id`.
fn accept_risk(bench: &Bench, id: &str) -> TestResult {
    let triage = bench
        .store
        .list_finding_triages()?
        .into_iter()
        .find(|t| t.finding_id == id)
        .ok_or("no triage")?;
    bench.store.upsert_finding_triage(
        &FindingTriageRecord {
            triage_status: "accepted_risk".to_string(),
            ..triage
        },
        VerdictSource::Person,
    )?;
    Ok(())
}

#[tokio::test]
async fn joining_keeps_the_stronger_retest_check_and_says_which_one_stays() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    bench.roles(&lab, &["carol"])?;
    let mut by_role = leak_claim(&lab);
    by_role.control_role = Some("carol".to_string());
    let first = bench
        .try_proof(by_role)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    let id = first.finding.id;
    let check = bench.store.finding_retest_check(&id)?;
    let evidence = bench.store.list_finding_evidence(Some(&id))?.len();

    // A check that signs in by a role stays; the new proof is more evidence.
    let mut again = leak_claim(&lab);
    again.attack = lab.get("/search?q=%27%27", &[]);
    let second = bench
        .try_proof(again)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(second.joined && second.retest_kept);
    assert_eq!(bench.store.finding_retest_check(&id)?, check);
    assert_eq!(second.finding.poc_script, first.finding.poc_script);
    assert!(bench.store.list_finding_evidence(Some(&id))?.len() > evidence);

    // A check that can no longer sign in is not the stronger one.
    bench.roles(&lab, &["dave"])?;
    let mut gone = leak_claim(&lab);
    gone.attack = lab.get("/search?q=%27%27", &[]);
    let third = bench
        .try_proof(gone)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(third.joined && !third.retest_kept);

    // A typed check is replaced, until a person has judged the finding.
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let first = bench
        .try_proof(leak_claim(&lab))
        .await?
        .map_err(|why| format!("{why:?}"))?;
    let id = first.finding.id;
    let check = bench.store.finding_retest_check(&id)?;
    let mut again = leak_claim(&lab);
    again.attack = lab.get("/search?q=%27%27", &[]);
    let second = bench
        .try_proof(again)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(second.joined && !second.retest_kept);
    let replaced = bench.store.finding_retest_check(&id)?;
    assert_ne!(replaced, check);

    accept_risk(&bench, &id)?;
    let before = bench.store.list_findings()?;
    let mut third = leak_claim(&lab);
    third.attack = lab.get("/search?q=%27%27%27", &[]);
    let third = bench
        .try_proof(third)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(third.joined && third.retest_kept && third.person.is_some());
    assert_eq!(bench.store.finding_retest_check(&id)?, replaced);
    assert_eq!(bench.store.list_findings()?, before);
    Ok(())
}

#[tokio::test]
async fn a_failed_proofs_score_does_not_stay_on_the_proven_finding() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let attack = lab.get("/search?q=%27", &[]);
    let finding = FindingRecord {
        id: "F-gate".to_string(),
        title: "Guess".to_string(),
        severity: "critical".to_string(),
        vuln_class: "CWE-209".to_string(),
        status: "dismissed".to_string(),
        asset_id: None,
        traffic_id: None,
        summary: String::new(),
        poc_script: None,
        created_at_ms: 1,
    };
    bench.store.record_proven_finding(&domain::ProvenFinding {
        finding: &finding,
        cvss4_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
        lane: domain::FindingLane::Refuted,
        triage: &FindingTriageRecord {
            finding_id: finding.id.clone(),
            fingerprint: fingerprint_for("CWE-209", &attack.method, &attack.url),
            poe_level: "L1".to_string(),
            triage_status: "pending".to_string(),
            verification_note: "Dismissed: not shown".to_string(),
            updated_at_ms: 1,
        },
        evidence: &[],
        replay: None,
        retest_check: None,
    })?;
    assert_eq!(bench.store.list_finding_cvss4_vectors()?.len(), 1);

    let proven = bench
        .try_proof(leak_claim(&lab))
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert_eq!(
        (proven.finding.id.as_str(), proven.joined),
        ("F-gate", false)
    );
    assert!(bench.store.list_finding_cvss4_vectors()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_redirect_that_only_repeats_the_request_is_said_to() -> TestResult {
    let lab = Lab::start(|request, _| {
        let to = if request.starts_with("get /go?next=https://evil.test") {
            "/login?next=https://evil.test/x"
        } else {
            "/home"
        };
        (302, format!("Location: {to}\r\n"), String::new())
    })
    .await?;
    let bench = Bench::new(&lab)?;
    let redirect = claim(
        "CWE-601",
        lab.get("/go?next=https://evil.test/x", &[]),
        lab.get("/go?next=/home", &[]),
        Shows::Header(r"location: evil\.test".to_string()),
    );
    assert_eq!(
        bench.try_proof(redirect).await?.err(),
        Some(Unproven::RedirectEchoed)
    );
    Ok(())
}

#[tokio::test]
async fn secrets_of_a_typed_request_are_masked_and_said_to_be_kept() -> TestResult {
    let lab = Lab::start(|request, _| leaky(&request.replacen("post", "get", 1))).await?;
    let bench = Bench::new(&lab)?;
    let mut post = leak_claim(&lab);
    post.attack.method = "POST".to_string();
    post.control.method = "POST".to_string();
    post.attack.body = Some("password=hunter2hunter2".to_string());
    let proven = bench
        .try_proof(post)
        .await?
        .map_err(|why| format!("{why:?}"))?;
    let words = format!(
        "{}\n{:?}",
        proven.finding.summary, proven.finding.poc_script
    );
    assert!(!words.contains("hunter2"), "{words}");
    assert!(proven.typed_secret);

    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let plain = bench
        .try_proof(leak_claim(&lab))
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(!plain.typed_secret);
    Ok(())
}

#[tokio::test]
async fn a_timed_change_is_counted_at_its_most() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    let mut timed = claim(
        "CWE-89",
        lab.get("/s?q=1;sleep%20{{delay_s}}", &[]),
        lab.get("/s?q=plain", &[]),
        Shows::Delay,
    );
    timed.attack.method = "POST".to_string();
    timed.control.method = "POST".to_string();
    assert_eq!(bench.ready(timed).map(|r| r.writes()), Ok(Some((13, true))));
    Ok(())
}

/// A lab whose report is given to carol until it is `fixed`.
async fn carols_report(
    fixed: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Lab, Box<dyn std::error::Error>> {
    Lab::start(move |request, _| {
        let open = !fixed.load(std::sync::atomic::Ordering::SeqCst);
        if request.contains("sid=carol") && request.contains("q=%27") && open {
            (200, String::new(), format!("<pre>{LEAK}</pre>"))
        } else if request.contains("sid=carol") {
            (200, String::new(), "<p>no results</p>".to_string())
        } else {
            (401, String::new(), "sign in".to_string())
        }
    })
    .await
}

#[tokio::test]
async fn an_agents_retest_signs_in_by_role_after_a_restart() -> TestResult {
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lab = carols_report(Arc::clone(&fixed)).await?;
    let mut bench = Bench::new(&lab)?;
    bench.roles(&lab, &["carol"])?;
    let url = |q: &str| format!("http://{}/search?q={q}", lab.addr);
    let handle = proxy::authz::roles::apply(&bench.store, &bench.vault, "carol", &url("plain"))?
        .headers
        .remove(0)
        .1;
    let submission = |row: i64| {
        parse_submission(&json!({
            "finding_id": "F-AGENT",
            "title": "Error page shows source",
            "cwe": "CWE-209",
            "summary": "A quote breaks the template",
            "cvss_metrics": {
                "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
            },
            "attack": { "method": "GET", "url": url("%27"), "role": "carol" },
            "control": { "method": "GET", "url": url("plain"), "role": "carol" },
            "oracle": { "type": "body_regex", "pattern": "results\\.tpl failed" },
            "evidence": { "traffic_ids": [row] },
            "counterevidence": { "control_traffic_id": row, "note": "A plain q gives no error." }
        }))
    };
    let row = bench.store.record_traffic(&TrafficRecord {
        request_body_missing: false,
        id: 0,
        timestamp_ms: 1,
        method: "GET".to_string(),
        host: lab.addr.to_string(),
        path: "/search?q=plain".to_string(),
        status_code: 200,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: serde_json::to_string(&[("Cookie", handle)])?,
        response_headers_json: "[]".to_string(),
        scheme: TrafficScheme::Http,
        tool: TrafficTool::default(),
        http_version: String::new(),
        state: TrafficState::default(),
        state_reason: String::new(),
    })?;
    let mut parsed = submission(row)?;
    let applied = parsed.apply_roles(&bench.store, &bench.vault)?;
    let logins = RunLogins {
        sessions: Arc::clone(&bench.sessions),
        budget: Arc::default(),
    };
    let ctx = GateContext {
        policy: &bench.policy,
        store: &bench.store,
        blobs: Some(&bench.blobs),
        repo_root: None,
        proxy: None,
        vault: Some(&applied.vault),
        logins: &logins,
        now_ms: 5,
    };
    let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
    let GateOutcome::Verified { finding, .. } = outcome else {
        return Err(format!("{:?}", outcome.to_json()).into());
    };
    bench.restart();
    assert_eq!(
        bench.retest(&finding.id).await?,
        RetestVerdict::StillVulnerable
    );
    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(bench.retest(&finding.id).await?, RetestVerdict::Fixed);
    Ok(())
}

#[tokio::test]
async fn a_dead_handle_is_read_by_its_role_or_said_to_be_gone() -> TestResult {
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lab = carols_report(Arc::clone(&fixed)).await?;
    let mut bench = Bench::new(&lab)?;
    bench.roles(&lab, &["carol"])?;
    let mut by_role = claim(
        "CWE-209",
        lab.get("/search?q=%27", &[]),
        lab.get("/search?q=plain", &[]),
        Shows::Text("results.tpl failed".to_string()),
    );
    by_role.control_role = Some("carol".to_string());
    // The attack typed with the same cookie: the check holds carol's control only.
    by_role.attack = lab.get("/search?q=%27", &[("Cookie", "sid=carol")]);
    let id = bench
        .try_proof(by_role.clone())
        .await?
        .map_err(|why| format!("{why:?} {:?}", lab.log.lock()))?
        .finding
        .id;
    bench.restart();

    // A check saved before it named its roles.
    let unnamed = |saved: &str| {
        let mut check: serde_json::Value = serde_json::from_str(saved).unwrap_or_default();
        if let Some(proof) = check["proof"].as_object_mut() {
            proof.remove("sent_as");
        }
        check.to_string()
    };
    let report = bench.retest_edited(&id, unnamed).await?;
    assert_eq!(
        report.verdict,
        RetestVerdict::StillVulnerable,
        "{}",
        report.summary
    );
    // A handle that names no role.
    let nameless = |saved: &str| unnamed(saved).replace("vault:role/carol_", "vault:identity/");
    let report = bench.retest_edited(&id, nameless).await?;
    assert_eq!(report.control_check, ControlCheck::ExecutionFailed);
    assert!(
        report
            .summary
            .contains("The saved sign-in is gone: prove it again."),
        "{}",
        report.summary
    );

    let sent = lab.sent();
    // `car ol` is spelled `car-ol` in a handle, as other names are: the handle does not say it.
    bench.roles(&lab, &["car ol"])?;
    let alike = |saved: &str| unnamed(saved).replace("vault:role/carol_", "vault:role/car-ol_");
    let report = bench.retest_edited(&id, alike).await?;
    assert_eq!(report.control_check, ControlCheck::ExecutionFailed);
    assert_eq!(lab.sent(), sent);
    bench.roles(&lab, &["dave"])?;
    let report = bench.retest_edited(&id, str::to_string).await?;
    assert_eq!(report.control_check, ControlCheck::ExecutionFailed);
    assert!(report.summary.contains("'carol'"), "{}", report.summary);
    assert_eq!(lab.sent(), sent);

    // The check that cannot sign in again is not kept over a new one.
    let mut again = by_role;
    again.control_role = None;
    again.control = lab.get("/search?q=plain2", &[("Cookie", "sid=carol")]);
    let lab_open = bench.try_proof(again).await?;
    let proven = lab_open.map_err(|why| format!("{why:?}"))?;
    assert!(proven.joined && !proven.retest_kept);
    Ok(())
}

#[tokio::test]
async fn a_declared_refusal_counts_when_the_controls_sign_in_is_shown_to_work() -> TestResult {
    for (page, accepted) in [(200, true), (401, false), (0, false)] {
        let lab = Lab::start(move |request, _| {
            if request.starts_with("get /me") {
                (page, String::new(), "carol@shop.test".to_string())
            } else if request.contains("sid=carol") {
                (401, String::new(), "not for you".to_string())
            } else {
                (200, String::new(), "quarterly totals".to_string())
            }
        })
        .await?;
        let bench = Bench::new(&lab)?;
        let accounts = if page == 0 {
            json!({})
        } else {
            json!({ "carol": {
                "values": ["carol@shop.test"],
                "checkUrl": format!("http://{}/me", lab.addr),
            } })
        };
        bench.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "identities": [{ "name": "carol", "headers": { "Cookie": "sid=carol" } }],
                "roleHosts": { "carol": [format!("http://{}", lab.addr)] },
                "accounts": accounts,
            } })
            .to_string(),
            1,
        )?;
        let mut refused = claim(
            "CWE-209",
            lab.get("/report", &[("Cookie", "sid=admin")]),
            lab.get("/report", &[]),
            Shows::Text("quarterly totals".to_string()),
        );
        refused.control_role = Some("carol".to_string());
        refused.control_status = Some(401);
        let tried = bench.try_proof(refused).await?;
        match tried {
            Ok(_) => assert!(accepted, "check page {page}"),
            Err(why) => {
                assert!(!accepted, "check page {page}: {why:?}");
                assert_eq!(why, Unproven::ControlSignIn("HTTP 401".to_string()));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_control_holding_the_accounts_live_session_is_sent_as_the_account() -> TestResult {
    let lab = Lab::start(|request, _| {
        if request.starts_with("post /login") {
            let user = if request.contains("user=alice") {
                "alice"
            } else {
                "bob"
            };
            (
                200,
                "Content-Type: application/json\r\n".to_string(),
                format!(r#"{{"token":"tok-{user}-9d4f1c"}}"#),
            )
        } else if request.starts_with("get /me") {
            let user = if request.contains("tok-alice") {
                "alice"
            } else if request.contains("tok-bob") {
                "bob"
            } else {
                return (401, String::new(), "sign in".to_string());
            };
            (200, String::new(), format!("signed in as {user}"))
        } else if request.contains("tok-") && request.starts_with("get /notes/8") {
            (
                200,
                String::new(),
                r#"{"owner":"alice@shop.test"}"#.to_string(),
            )
        } else if request.contains("tok-") {
            (
                200,
                String::new(),
                r#"{"owner":"bob@shop.test"}"#.to_string(),
            )
        } else {
            (401, String::new(), "sign in".to_string())
        }
    })
    .await?;
    let bench = Bench::new(&lab)?;
    let origin = format!("http://{}", lab.addr);
    bench.store.set_kv(
        domain::AUTHZ_SETTINGS_KEY,
        &json!({ "config": {
            "identities": [
                { "name": "alice", "headers": {} },
                { "name": "bob", "headers": {} },
            ],
            "roleHosts": { "alice": [origin], "bob": [origin] },
        } })
        .to_string(),
        1,
    )?;
    let rule = |user: &str| {
        serde_json::from_value(json!({
            "id": format!("r-{user}"),
            "name": format!("{user} login"),
            "enabled": true,
            "tools": ["scanner"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": format!("{origin}/login"),
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": format!("user={user}&password=pw-{user}-long"),
                    "extractor": {
                        "kind": "json_pointer",
                        "pointer": "/token",
                        "header_name": "Authorization",
                        "value_prefix": "Bearer "
                    }
                }],
                "check": {
                    "invalid_statuses": [401],
                    "page": { "url": format!("{origin}/me"), "holds": format!("signed in as {user}") }
                },
                "account": user,
                "hosts": [origin]
            }]
        }))
    };
    proxy::session_rules::save_session_rules(&bench.store, &[rule("alice")?, rule("bob")?])?;
    let idor = |held: &str| {
        let mut idor = claim(
            "639",
            lab.get("/notes/7", &[]),
            lab.get("/notes/8", &[("Authorization", held)]),
            Shows::Text("bob@shop.test".to_string()),
        );
        idor.attack_as = Some("alice".to_string());
        idor.victim_role = Some("bob".to_string());
        idor
    };
    bench
        .try_proof(idor("Bearer tok-pasted-from-elsewhere"))
        .await?
        .map_err(|why| format!("{why:?}"))?;

    let control = |held: &str| -> Result<PocRequest, String> {
        Ok(bench
            .ready(idor(held))
            .map_err(|why| format!("{why:?}"))?
            .proof
            .control)
    };
    let live = control("Bearer tok-alice-9d4f1c")?;
    assert_eq!(live.account.as_deref(), Some("alice"));
    assert!(live.headers.is_empty(), "{:?}", live.headers);
    // The victim's session is not the attacker's.
    assert_eq!(control("Bearer tok-bob-9d4f1c")?.account, None);

    // A typed credential that is not the account's session runs out, so no such check is
    // kept as the stronger one.
    let again = bench
        .try_proof(idor("Bearer tok-pasted-from-elsewhere"))
        .await?
        .map_err(|why| format!("{why:?}"))?;
    assert!(again.joined && !again.retest_kept);

    // Bob had a saved header when it was proven, and signs in by a login now.
    let saved = bench
        .store
        .finding_retest_check(&again.finding.id)?
        .ok_or("no retest check")?;
    let mut check: serde_json::Value = serde_json::from_str(&saved)?;
    check["proof"]["victim"]["headers"] = json!({ "Authorization": "{{vault:role/bob_0}}" });
    check["proof"]["victim"]["account"] = serde_json::Value::Null;
    let check: RetestCheck = serde_json::from_value(check)?;
    let (proof, _) = check.signed_in(Some(&bench.store), Some(&bench.vault), &bench.sessions)?;
    let victim = proof.victim.ok_or("no victim")?;
    assert_eq!(victim.account.as_deref(), Some("bob"));
    assert!(victim.headers.is_empty(), "{:?}", victim.headers);
    Ok(())
}

#[tokio::test]
async fn a_role_that_names_a_vault_secret_is_put_on_once() -> TestResult {
    let lab = Lab::start(|request, _| leaky(request)).await?;
    let bench = Bench::new(&lab)?;
    bench.roles(&lab, &["carol"])?;
    let mut by_role = leak_claim(&lab);
    by_role.control_role = Some("carol".to_string());
    let id = bench
        .try_proof(by_role)
        .await?
        .map_err(|why| format!("{why:?}"))?
        .finding
        .id;
    let saved = bench
        .store
        .finding_retest_check(&id)?
        .ok_or("no retest check")?;
    let mut check: serde_json::Value = serde_json::from_str(&saved)?;
    check["proof"]["control"]["headers"]["Cookie"] = json!("{{vault:env/carol}}");
    check["proof"]["control"]["headers"]["X-User-Id"] = json!("");
    bench.store.set_kv(
        domain::AUTHZ_SETTINGS_KEY,
        &json!({ "config": {
            "identities": [{ "name": "carol", "headers": { "Cookie": "{{vault:env/carol}}" } }],
            "roleHosts": { "carol": [format!("http://{}", lab.addr)] },
        } })
        .to_string(),
        2,
    )?;
    let check: RetestCheck = serde_json::from_value(check)?;
    let (proof, _) = check.signed_in(Some(&bench.store), Some(&bench.vault), &bench.sessions)?;
    assert_eq!(proof.control.headers["Cookie"], "{{vault:env/carol}}");
    // What was sent empty is sent empty again: the flaw may need it.
    assert_eq!(proof.control.headers["X-User-Id"], "");
    Ok(())
}
