//! What the model must show before the Coverage Ledger takes its word that a surface was tested.
//! The ledger goes into reports, so "no issue found" has to rest on an exchange with that
//! surface, and "reported" on a finding. This shows that the surface was reached, not that the
//! test was a good one.

use domain::blobs::BlobStore;
use domain::path_fold::Segment;
use domain::{
    CoverageEntryRecord, FindingLane, FindingRecord, StoreError, TrafficRecord, TrafficState,
    TrafficTool, TryActor, TryReason, Verdict, WorkspaceStore,
};
use protect::AgentVaultBroker;

use crate::autonomous::CoverageOutcome;
use crate::evidence::{EvidenceClaim, bare_host, check_evidence};
use crate::ledger;

/// What a `record_coverage` call rests its outcome on.
pub(crate) struct CoverageClaim<'a> {
    pub surface: &'a str,
    pub outcome: CoverageOutcome,
    pub traffic_ids: Vec<i64>,
    pub finding_id: &'a str,
    pub reason: &'a str,
}

/// What the id of an entry that `record_coverage` wrote starts with.
pub(crate) const AGENT_ENTRY: &str = "cov-agent:";

const TRAFFIC_ID: &str = "traffic_id=";
const FINDING_ID: &str = "finding_id=";

impl CoverageClaim<'_> {
    /// The entry's text for evidence. The ledger has one field for it, so the ids that were
    /// checked go before the model's own `words`; [`cited_in`] reads them back.
    pub(crate) fn evidence(&self, words: &str) -> String {
        let mut parts: Vec<String> = self
            .traffic_ids
            .iter()
            .map(|id| format!("{TRAFFIC_ID}{id}"))
            .collect();
        if !self.finding_id.is_empty() {
            parts.push(format!("{FINDING_ID}{}", self.finding_id));
        }
        if !words.is_empty() {
            parts.push(words.to_string());
        }
        parts.join("; ")
    }
}

/// The finding an entry's evidence cites.
pub(crate) fn cited_finding(evidence: &str) -> Option<&str> {
    cited_in(evidence).1
}

/// The exchanges and the finding that [`CoverageClaim::evidence`] put before the words.
fn cited_in(evidence: &str) -> (Vec<i64>, Option<&str>) {
    let mut ids = Vec::new();
    for part in evidence.split("; ") {
        match part.strip_prefix(TRAFFIC_ID).map(str::parse) {
            Some(Ok(id)) => ids.push(id),
            _ => return (ids, part.strip_prefix(FINDING_ID)),
        }
    }
    (ids, None)
}

/// What an entry of the Coverage Ledger shows was tested.
pub(crate) enum Tested<'a> {
    Nothing,
    Exchanges(Vec<TrafficRecord>),
    /// Only its text says so: a person wrote it, or its exchanges are no longer in History.
    Named(Vec<Target<'a>>),
}

/// An import's entry, which has evidence of its own, shows nothing here: that a tool found an
/// address is not a test of it. Nor does one the agent wrote before it had to cite something.
pub(crate) fn tested_by<'a>(
    store: &WorkspaceStore,
    entry: &'a CoverageEntryRecord,
) -> Result<Tested<'a>, StoreError> {
    match CoverageOutcome::parse(&entry.outcome) {
        Some(
            CoverageOutcome::Reported | CoverageOutcome::NoIssueFound | CoverageOutcome::RuledOut,
        ) => {}
        Some(CoverageOutcome::NotApplicable | CoverageOutcome::NeedsFollowup) | None => {
            return Ok(Tested::Nothing);
        }
    }
    let (mut ids, finding_id) = cited_in(&entry.evidence);
    let by_a_person = entry.evidence.is_empty() && !entry.id.starts_with(AGENT_ENTRY);
    if ids.is_empty() && finding_id.is_none() && !by_a_person {
        return Ok(Tested::Nothing);
    }
    // A finding that was dismissed since was tested all the same.
    if let Some(id) = finding_id
        && let Some(finding) = store.get_finding(id)?
    {
        ids.extend(exchanges_of(store, &finding)?);
    }
    let surfaces = targets(&entry.surface);
    let mut exchanges = Vec::with_capacity(ids.len());
    for id in ids {
        exchanges.extend(store.get_traffic_by_id(id)?.filter(|exchange| {
            exchange.state == TrafficState::Complete
                && !exchange.answered_by_penta()
                && (surfaces.is_empty() || surfaces.iter().any(|s| s.was_reached_by(exchange)))
        }));
    }
    Ok(if exchanges.is_empty() {
        Tested::Named(surfaces)
    } else {
        Tested::Exchanges(exchanges)
    })
}

/// `Err` says what is missing, for the model to act on.
pub(crate) fn check_coverage(
    store: &WorkspaceStore,
    claim: &CoverageClaim<'_>,
) -> Result<(), String> {
    let outcome = claim.outcome.as_str();
    if !claim.traffic_ids.is_empty() {
        let cited = EvidenceClaim {
            traffic_ids: claim.traffic_ids.clone(),
            ..EvidenceClaim::default()
        };
        check_evidence(store, None, None, &cited).map_err(|errors| {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            errors.join("; ")
        })?;
    }
    let ids = match claim.outcome {
        CoverageOutcome::NeedsFollowup => return Ok(()),
        CoverageOutcome::NotApplicable => {
            return if claim.reason.is_empty() {
                Err(format!(
                    "'{outcome}' needs a 'reason': why the risk cannot apply to this surface"
                ))
            } else {
                Ok(())
            };
        }
        // Not the ids the call cites: they do not show that the finding is on this surface.
        CoverageOutcome::Reported => reported_in(store, claim.finding_id)?,
        CoverageOutcome::NoIssueFound | CoverageOutcome::RuledOut => {
            if claim.traffic_ids.is_empty() {
                return Err(format!(
                    "'{outcome}' needs 'traffic_ids': the History ids of the exchanges that tested \
                     this surface. If it was not tested, record 'needs_followup'"
                ));
            }
            claim.traffic_ids.clone()
        }
    };
    let mut cited = Vec::with_capacity(ids.len());
    for id in ids {
        cited.extend(store.get_traffic_by_id(id).map_err(|e| e.to_string())?);
    }
    if cited.is_empty() {
        // A finding with no exchange, such as an imported one.
        return Ok(());
    }
    // A cut answer shows that something is there, never that it is not.
    let finds = claim.outcome == CoverageOutcome::Reported;
    cited.retain(|exchange| {
        exchange.state == TrafficState::Complete
            && !exchange.answered_by_penta()
            && (finds || !exchange.response_body_cut())
    });
    if cited.is_empty() {
        return Err(
            "none of the exchanges got a response from the server, so they show nothing"
                .to_string(),
        );
    }
    for target in targets(claim.surface) {
        if !cited.iter().any(|exchange| target.was_reached_by(exchange)) {
            return Err(format!(
                "no completed exchange behind this is with '{}'. Cite one that is, or name the \
                 surface by the path or URL that was tested",
                target.text
            ));
        }
    }
    Ok(())
}

/// The outcome of a try that a claim of `outcome` amounts to. Only a proven finding makes an
/// issue: one that was merely reported is a lead.
fn verdict(outcome: CoverageOutcome, proven: bool) -> Verdict {
    match outcome {
        CoverageOutcome::Reported if proven => Verdict::Issue,
        CoverageOutcome::Reported => Verdict::Unclear(TryReason::LeadOnly),
        CoverageOutcome::NoIssueFound | CoverageOutcome::RuledOut => Verdict::NoIssue,
        CoverageOutcome::NotApplicable => Verdict::NotRun(TryReason::NotApplicable),
        CoverageOutcome::NeedsFollowup => Verdict::Unclear(TryReason::NeedsFollowup),
    }
}

/// Record a claim that [`check_coverage`] took, on the endpoints of the exchanges behind it that
/// the surface it names is at. A claim that names no path says of no endpoint what was tried.
///
/// The other exchanges with the surface, such as a probe whose payload is in the path, are its
/// attacks. So is one a tool may have changed that names an operation, or a method the surface
/// does not name, that nothing referred to before: only what a browser or the crawler sent is a
/// request as it was. Returns why nothing was recorded, when nothing was.
pub(crate) fn record_claim(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    claim: &CoverageClaim<'_>,
    risk_area: &str,
    vault: &AgentVaultBroker,
) -> Result<Option<&'static str>, StoreError> {
    let surfaces = targets(claim.surface);
    if !surfaces.iter().any(|s| s.has_path) {
        return Ok(Some("the surface names no path"));
    }
    let reported = claim.outcome == CoverageOutcome::Reported;
    let ids = if reported {
        match store.get_finding(claim.finding_id)? {
            Some(finding) => exchanges_of(store, &finding)?,
            None => Vec::new(),
        }
    } else {
        claim.traffic_ids.clone()
    };
    let clean = matches!(
        claim.outcome,
        CoverageOutcome::NoIssueFound | CoverageOutcome::RuledOut
    );
    let (mut bases, mut attacks) = (Vec::new(), Vec::new());
    for id in ids {
        let Some(exchange) = store.get_traffic_by_id(id)?.filter(|exchange| {
            exchange.state == TrafficState::Complete
                && !exchange.answered_by_penta()
                && !(clean && exchange.response_body_cut())
                && surfaces.iter().any(|s| s.was_reached_by(exchange))
        }) else {
            continue;
        };
        if surfaces.iter().any(|s| s.has_path && s.is_at(&exchange))
            && is_as_sent(store, blobs, &surfaces, &exchange)?
        {
            bases.push(exchange);
        } else {
            attacks.push(exchange);
        }
    }
    if bases.is_empty() {
        return Ok(Some(
            "none of the cited exchanges is a completed request to the named path as it was \
             sent: name the method (such as `POST /path`), or cite the unchanged request too",
        ));
    }
    let proven = reported
        && store
            .list_finding_lifecycles()?
            .iter()
            .any(|f| f.finding_id == claim.finding_id && f.lane == FindingLane::Exploited);
    ledger::record_on(
        store,
        blobs,
        &bases,
        &attacks,
        &ledger::Claimed {
            role: ledger::TriedAs::Carried(vault),
            check: risk_area,
            actor: TryActor::Agent,
            verdict: verdict(claim.outcome, proven),
            finding: reported.then_some(claim.finding_id),
        },
    )?;
    Ok(None)
}

/// Whether `exchange` is one no tool has changed, or names no operation and no method that
/// is new: `GET`, or one the surface names with this path, or an endpoint referred to before.
fn is_as_sent(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    surfaces: &[Target<'_>],
    exchange: &TrafficRecord,
) -> Result<bool, StoreError> {
    if matches!(exchange.tool, TrafficTool::Proxy | TrafficTool::Crawler) {
        return Ok(true);
    }
    let method_named = exchange.method.eq_ignore_ascii_case("GET")
        || surfaces.iter().any(|s| {
            s.method
                .is_some_and(|m| m.eq_ignore_ascii_case(&exchange.method))
                && s.is_at(exchange)
        });
    for subject in ledger::exchange_subjects(blobs, exchange) {
        let new = subject.key.operation().is_some() || !method_named;
        if new && !store.has_subject(&subject.key)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The exchanges of the finding `id`, which must exist and not be dismissed.
fn reported_in(store: &WorkspaceStore, id: &str) -> Result<Vec<i64>, String> {
    if id.is_empty() {
        return Err("'reported' needs the 'finding_id' of the finding on this surface".to_string());
    }
    let read = |e: StoreError| format!("finding '{id}' could not be read: {e}");
    let finding = store
        .get_finding(id)
        .map_err(read)?
        .ok_or_else(|| format!("finding '{id}' is not in the workspace"))?;
    if !store.finding_stands(id).map_err(read)? {
        return Err(format!(
            "finding '{id}' was dismissed, so nothing was reported on this surface"
        ));
    }
    exchanges_of(store, &finding).map_err(read)
}

fn exchanges_of(store: &WorkspaceStore, finding: &FindingRecord) -> Result<Vec<i64>, StoreError> {
    let evidence = store.list_finding_evidence(Some(&finding.id))?;
    Ok(finding
        .traffic_id
        .into_iter()
        .chain(evidence.iter().map(|item| item.traffic_id))
        .collect())
}

/// An endpoint, or everything below a path, that the text of a surface names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Target<'a> {
    text: &'a str,
    method: Option<&'a str>,
    host: Option<String>,
    segments: Vec<&'a str>,
    /// Whether the text names a path, not only a host.
    has_path: bool,
}

impl Target<'_> {
    /// Whether this text alone names the endpoint of `exchange`: that one and not what is below
    /// it, unless it ends in `*`. Without a method it is about `GET`, and `/users/{id}` is not
    /// about `/users/settings`.
    pub(crate) fn names(&self, exchange: &TrafficRecord) -> bool {
        self.is_at(exchange)
            && (self.method.is_some() || exchange.method.eq_ignore_ascii_case("GET"))
    }

    /// Whether `exchange` is a request to this very path, whatever its method: as many
    /// segments, each the named one or an identifier where an identifier is named.
    fn is_at(&self, exchange: &TrafficRecord) -> bool {
        let below = self
            .segments
            .last()
            .is_some_and(|last| last.starts_with('*'));
        let ids_only = self
            .segments
            .iter()
            .zip(segments(&exchange.path))
            .all(|(named, seen)| {
                *named == seen
                    || named.starts_with('*')
                    || Segment::classify(seen).literal().is_none()
            });
        self.was_reached_by(exchange)
            && ids_only
            && (below || self.segments.len() == segments(&exchange.path).len())
    }

    fn was_reached_by(&self, exchange: &TrafficRecord) -> bool {
        let path = segments(&exchange.path);
        self.method
            .is_none_or(|method| exchange.method.eq_ignore_ascii_case(method))
            && self
                .host
                .as_ref()
                .is_none_or(|host| *host == bare_host(&exchange.host))
            && path.len() >= self.segments.len()
            && self
                .segments
                .iter()
                .zip(path)
                .all(|(named, seen)| is_placeholder(named) || *named == seen)
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.split(['?', '#'])
        .next()
        .unwrap_or_default()
        .split('/')
        // Matrix parameters are a session's, not part of the path.
        .map(|segment| segment.split(';').next().unwrap_or_default())
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// `{id}`, `:id`, `<id>`, `[id]` or `*`.
fn is_placeholder(segment: &str) -> bool {
    segment.starts_with(':') || segment.contains(['{', '<', '[', '*'])
}

/// `text` as a host name when it reads as one: `a.example`, `10.0.0.1:8080`, `localhost`, but not
/// `Node.js`, `robots.txt` or the `1.0` of a version.
fn host_name(text: &str) -> Option<String> {
    const FILES: [&str; 12] = [
        "asp", "aspx", "css", "htm", "html", "js", "json", "jsp", "md", "php", "txt", "xml",
    ];
    if text.contains(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    let host = bare_host(text);
    let (name, last) = host.rsplit_once('.').unwrap_or(("", &host));
    let is_name = !name.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && last.len() > 1
        && last.bytes().all(|b| b.is_ascii_lowercase())
        && !FILES.contains(&last);
    (is_name || host == "localhost" || host.parse::<std::net::Ipv4Addr>().is_ok()).then_some(host)
}

/// The paths, URLs and hosts in `surface`, as in `POST /login`, `https://a.example/users/{id}`
/// or `a.example`. A surface such as `Login form` names none.
fn targets(surface: &str) -> Vec<Target<'_>> {
    const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
    let mut method = None;
    let mut found = Vec::new();
    for word in surface.split_whitespace() {
        let text = word
            .trim_start_matches(['"', '\'', '`', '(', ')', ',', ';'])
            .trim_end_matches(['"', '\'', '`', '(', ')', ',', ';', '.', ':']);
        if METHODS.contains(&text) {
            method = Some(text);
            continue;
        }
        let (host, path, has_path) = if let Some((_, rest)) = text.split_once("://") {
            let path = rest.split_once('/');
            let (host, path, has_path) = path.map_or((rest, "", false), |(h, p)| (h, p, true));
            (Some(bare_host(host)), path, has_path)
        } else if let Some(path) = text.strip_prefix('/') {
            (None, path, true)
        } else {
            let slashed = text.split_once('/');
            let (host, path, has_path) = slashed.map_or((text, "", false), |(h, p)| (h, p, true));
            match host_name(host) {
                Some(host) => (Some(host), path, has_path),
                // `and/or`, `text/html`, `Login`
                None => continue,
            }
        };
        found.push(Target {
            text,
            method: method.take(),
            host,
            segments: segments(path),
            has_path,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::FindingRecord;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn exchange(method: &str, host: &str, path: &str, state: TrafficState) -> TrafficRecord {
        TrafficRecord {
            method: method.into(),
            host: host.into(),
            path: path.into(),
            status_code: 200,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            state,
            ..TrafficRecord::default()
        }
    }

    #[test]
    fn a_cut_answer_cannot_show_that_nothing_is_there() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let cut = store.record_traffic(&TrafficRecord {
            state_reason: format!("{}: the first 1 bytes are kept", domain::CAPTURE_CUT_REASON),
            ..exchange("GET", "a.example", "/api", TrafficState::Complete)
        })?;
        for outcome in [CoverageOutcome::NoIssueFound, CoverageOutcome::RuledOut] {
            assert!(check_coverage(&store, &claim("/api", outcome, vec![cut])).is_err());
        }
        Ok(())
    }

    #[test]
    fn an_answer_of_pentas_own_shows_nothing_of_the_site() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let ours = store.record_traffic(&TrafficRecord {
            state_reason: format!("{}: rule 'Forged'", domain::ANSWERED_REASON),
            ..exchange("GET", "a.example", "/api", TrafficState::Complete)
        })?;
        let claim = claim("/api", CoverageOutcome::NoIssueFound, vec![ours]);
        assert!(check_coverage(&store, &claim).is_err());
        record(&store, &claim, "XSS")?;
        assert!(store.tries()?.is_empty());
        Ok(())
    }

    fn claim(surface: &str, outcome: CoverageOutcome, traffic_ids: Vec<i64>) -> CoverageClaim<'_> {
        CoverageClaim {
            surface,
            outcome,
            traffic_ids,
            finding_id: "",
            reason: "",
        }
    }

    #[test]
    fn a_clean_verdict_needs_a_completed_exchange_with_the_surface() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let done = store.record_traffic(&exchange(
            "GET",
            "a.example:8443",
            "/api/users/7/orders?x=/admin",
            TrafficState::Complete,
        ))?;
        let failed = store.record_traffic(&exchange(
            "GET",
            "a.example",
            "/admin",
            TrafficState::Failed,
        ))?;
        for outcome in [CoverageOutcome::NoIssueFound, CoverageOutcome::RuledOut] {
            for surface in [
                "/api/users/{id}",
                "GET /api/users/:id/orders",
                "https://A.example/api",
                "a.example/api/users/<id>",
                "IDOR on `/api/users/*/orders`.",
                "https://a.example",
                "a.example",
                "(see `/api/users`).",
                "Order history and/or its export",
                "Node.js/Express over TLS 1.0/1.1, robots.txt",
            ] {
                let ok = check_coverage(&store, &claim(surface, outcome, vec![done]));
                assert_eq!(ok, Ok(()), "{surface}");
            }
            for surface in [
                "/admin",
                "POST /api/users/{id}",
                "https://b.example/api",
                "/api/user",
                "/api/users/{id}/orders/{order}",
                "/api/users and /login",
                "admin.example.com",
                "localhost:3000",
                "Admin on 10.0.0.1:8080/admin",
            ] {
                let refused = check_coverage(&store, &claim(surface, outcome, vec![done]));
                assert!(refused.is_err(), "{surface}");
            }
            for surface in ["/admin", "Admin panel"] {
                let refused = check_coverage(&store, &claim(surface, outcome, vec![failed]));
                assert!(refused.is_err(), "no response was seen");
            }
            for ids in [vec![], vec![done, 9_999]] {
                let refused = check_coverage(&store, &claim("/api", outcome, ids));
                assert!(refused.is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn a_report_needs_a_finding_that_stands_and_is_on_the_surface() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id = store.record_traffic(&exchange(
            "GET",
            "a.example",
            "/api/users/7",
            TrafficState::Complete,
        ))?;
        for (finding, traffic_id) in [("F-1", Some(id)), ("F-import", None)] {
            store.upsert_finding(
                &FindingRecord {
                    id: finding.into(),
                    title: "IDOR".into(),
                    severity: "high".into(),
                    vuln_class: "CWE-639".into(),
                    status: "verified".into(),
                    asset_id: None,
                    traffic_id,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )?;
        }
        let ask = |surface: &str, finding_id: &str| {
            check_coverage(
                &store,
                &CoverageClaim {
                    finding_id,
                    ..claim(surface, CoverageOutcome::Reported, vec![])
                },
            )
        };
        assert_eq!(ask("/api/users/{id}", "F-1"), Ok(()));
        assert_eq!(ask("/login", "F-import"), Ok(()));
        assert!(ask("/login", "F-1").is_err(), "a finding elsewhere");
        let login = store.record_traffic(&exchange(
            "GET",
            "a.example",
            "/login",
            TrafficState::Complete,
        ))?;
        let elsewhere = CoverageClaim {
            finding_id: "F-1",
            ..claim("/login", CoverageOutcome::Reported, vec![login])
        };
        assert!(check_coverage(&store, &elsewhere).is_err());
        assert!(ask("/api/users/{id}", "").is_err());
        assert!(ask("/api/users/{id}", "F-2").is_err());
        store.set_findings_lane(&["F-1".to_string()], FindingLane::Refuted)?;
        assert!(ask("/api/users/{id}", "F-1").is_err(), "dismissed");
        Ok(())
    }

    #[test]
    fn what_was_not_tested_needs_no_exchange_but_an_exclusion_needs_a_reason() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let followup = claim("/login", CoverageOutcome::NeedsFollowup, vec![]);
        assert_eq!(check_coverage(&store, &followup), Ok(()));
        let excluded = claim("/login", CoverageOutcome::NotApplicable, vec![]);
        assert!(check_coverage(&store, &excluded).is_err());
        let excluded = CoverageClaim {
            reason: "static file",
            ..excluded
        };
        assert_eq!(check_coverage(&store, &excluded), Ok(()));
        Ok(())
    }

    fn record(
        store: &WorkspaceStore,
        claim: &CoverageClaim<'_>,
        risk_area: &str,
    ) -> Result<Option<&'static str>, StoreError> {
        record_claim(
            store,
            None,
            claim,
            risk_area,
            &AgentVaultBroker::ephemeral(),
        )
    }

    #[test]
    fn a_claim_on_requests_sent_as_a_role_is_a_try_as_that_role() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let vault = AgentVaultBroker::ephemeral();
        let handle = vault.seal_role(
            "alice",
            "Authorization",
            "Bearer alice-token",
            std::sync::Arc::new(|_| None),
        )?;
        let id = store.record_traffic(&TrafficRecord {
            request_headers_json: serde_json::to_string(&[("authorization", handle)])?,
            tool: TrafficTool::Agent,
            ..exchange("GET", "a.example", "/api", TrafficState::Complete)
        })?;
        let surface = claim("/api", CoverageOutcome::NoIssueFound, vec![id]);
        record_claim(&store, None, &surface, "XSS", &vault)?;
        let tried = store.tries()?.pop().ok_or("no try")?;
        assert_eq!(tried.role, domain::Role::Named("alice".into()));
        Ok(())
    }

    #[test]
    fn each_outcome_of_a_claim_is_an_outcome_of_a_try() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id =
            store.record_traffic(&exchange("GET", "a.test", "/api", TrafficState::Complete))?;
        for (at, (outcome, expected)) in [
            (CoverageOutcome::NoIssueFound, "no_issue"),
            (CoverageOutcome::RuledOut, "no_issue"),
            (CoverageOutcome::NotApplicable, "not_run"),
            (CoverageOutcome::NeedsFollowup, "unclear"),
        ]
        .into_iter()
        .enumerate()
        {
            record(&store, &claim("/api", outcome, vec![id]), "XSS")?;
            let tries = store.tries()?;
            assert_eq!(tries.len(), at + 1, "{outcome:?}");
            assert_eq!(tries[at].verdict.outcome(), expected, "{outcome:?}");
        }
        assert_eq!(verdict(CoverageOutcome::Reported, true).outcome(), "issue");
        // What is not with the surface the claim names is not tried by it.
        record(
            &store,
            &claim("/other", CoverageOutcome::NoIssueFound, vec![id]),
            "XSS",
        )?;
        assert_eq!(store.tries()?.len(), 4);
        Ok(())
    }

    /// The `METHOD path outcome reason` of each endpoint, with the number of attacks cited.
    fn on_ledger(store: &WorkspaceStore) -> Result<Vec<String>, StoreError> {
        let mut lines = Vec::new();
        for entry in store.ledger(None)? {
            let Some(endpoint) = entry.subject.endpoint else {
                continue;
            };
            for cell in entry.cells {
                let verdict = cell.standing.verdict;
                let reason = verdict.reason();
                let attacks = cell
                    .standing
                    .exchanges
                    .iter()
                    .filter(|e| e.role == domain::EvidenceRole::Attack)
                    .count();
                lines.push(format!(
                    "{} {} {} {} {attacks}",
                    endpoint.method(),
                    endpoint.template(),
                    verdict.outcome(),
                    reason.as_ref().map_or("-", TryReason::as_str),
                ));
            }
        }
        Ok(lines)
    }

    fn sent(store: &WorkspaceStore, path: &str, tool: TrafficTool) -> Result<i64, StoreError> {
        store.record_traffic(&TrafficRecord {
            tool,
            ..exchange("GET", "a.example", path, TrafficState::Complete)
        })
    }

    #[test]
    fn a_probe_is_an_attack_on_the_endpoint_and_never_an_endpoint() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let ids = [
            "/orders/7",
            "/orders/1%27",
            "/orders/..%2fetc%2fpasswd",
            "/orders/7/items",
        ]
        .map(|path| sent(&store, path, TrafficTool::Agent));
        let ids = ids.into_iter().collect::<Result<Vec<_>, _>>()?;
        let clean = CoverageOutcome::NoIssueFound;
        for surface in ["the order form", "a.example", "/nothing"] {
            let why = record(&store, &claim(surface, clean, ids.clone()), "SQLi")?;
            // A surface without a path is told apart from one no exchange is at.
            let pathless = why.is_some_and(|why| why.contains("names no path"));
            assert_eq!(pathless, surface != "/nothing", "{surface}");
        }
        assert!(on_ledger(&store)?.is_empty());
        let surface = claim("/orders/{id}", clean, ids);
        record(&store, &surface, "SQLi")?;
        assert_eq!(on_ledger(&store)?, ["GET /orders/{id} no_issue - 3"]);
        Ok(())
    }

    #[test]
    fn an_operation_a_tool_may_have_changed_is_recorded_only_once_it_was_seen() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let query = "/graphql?query=%7Bsecrets%7D";
        let by_agent = sent(&store, query, TrafficTool::Agent)?;
        let cited = |id| claim("/graphql", CoverageOutcome::NoIssueFound, vec![id]);
        record(&store, &cited(by_agent), "IDOR")?;
        assert!(on_ledger(&store)?.is_empty());
        let captured = sent(&store, query, TrafficTool::Proxy)?;
        record(&store, &cited(captured), "IDOR")?;
        record(&store, &cited(by_agent), "IDOR")?;
        assert_eq!(store.tries()?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_method_a_tool_may_have_changed_makes_no_endpoint_and_the_claim_says_so() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let delete = store.record_traffic(&TrafficRecord {
            tool: TrafficTool::Agent,
            ..exchange("DELETE", "a.example", "/orders/7", TrafficState::Complete)
        })?;
        let cited = |surface| claim(surface, CoverageOutcome::NoIssueFound, vec![delete]);
        assert!(record(&store, &cited("/orders/{id}"), "IDOR")?.is_some());
        assert!(on_ledger(&store)?.is_empty());
        // A method the claim names is what it says was tested.
        assert_eq!(record(&store, &cited("DELETE /orders/{id}"), "IDOR")?, None);
        assert_eq!(on_ledger(&store)?, ["DELETE /orders/{id} no_issue - 0"]);
        Ok(())
    }

    #[test]
    fn a_reported_finding_is_an_issue_only_once_proven_and_a_verdict_ends_it() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id = sent(&store, "/search", TrafficTool::Agent)?;
        store.upsert_finding(
            &FindingRecord {
                id: "F-1".into(),
                title: "XSS".into(),
                severity: "high".into(),
                vuln_class: "CWE-79".into(),
                status: "candidate".into(),
                asset_id: None,
                traffic_id: Some(id),
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )?;
        let reported = CoverageClaim {
            finding_id: "F-1",
            ..claim("/search", CoverageOutcome::Reported, Vec::new())
        };
        record(&store, &reported, "XSS")?;
        assert_eq!(on_ledger(&store)?, ["GET /search unclear lead_only 0"]);
        store.set_findings_lane(&["F-1".to_string()], FindingLane::Exploited)?;
        record(&store, &reported, "XSS")?;
        assert_eq!(on_ledger(&store)?, ["GET /search issue - 0"]);
        store.set_findings_triage_state(&["F-1".to_string()], "fixed")?;
        assert_eq!(on_ledger(&store)?, ["GET /search no_issue - 0"]);
        Ok(())
    }
}
