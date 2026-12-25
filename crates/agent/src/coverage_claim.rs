//! What the model must show before the Coverage Ledger takes its word that a surface was tested.
//! The ledger goes into reports, so "no issue found" has to rest on an exchange with that
//! surface, and "reported" on a finding. This shows that the surface was reached, not that the
//! test was a good one.

use domain::{
    CoverageEntryRecord, FindingLane, FindingRecord, StoreError, TrafficRecord, TrafficState,
    WorkspaceStore,
};

use proxy::fold_path_template;

use crate::autonomous::CoverageOutcome;
use crate::evidence::{EvidenceClaim, bare_host, check_evidence};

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
        exchange.state == TrafficState::Complete && (finds || !exchange.response_body_cut())
    });
    if cited.is_empty() {
        return Err("none of the exchanges got a response, so they show nothing".to_string());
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

/// The exchanges of the finding `id`, which must exist and not be refuted.
fn reported_in(store: &WorkspaceStore, id: &str) -> Result<Vec<i64>, String> {
    if id.is_empty() {
        return Err("'reported' needs the 'finding_id' of the finding on this surface".to_string());
    }
    let read = |e: StoreError| format!("finding '{id}' could not be read: {e}");
    let finding = store
        .get_finding(id)
        .map_err(read)?
        .ok_or_else(|| format!("finding '{id}' is not in the workspace"))?;
    let refuted = store
        .list_finding_lifecycles()
        .map_err(read)?
        .iter()
        .any(|f| f.finding_id == id && f.lane == FindingLane::Refuted);
    if refuted {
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
}

impl Target<'_> {
    /// Whether this text alone names the endpoint of `exchange`: that one and not what is below
    /// it, unless it ends in `*`. Without a method it is about `GET`, and `/users/{id}` is not
    /// about `/users/settings`.
    pub(crate) fn names(&self, exchange: &TrafficRecord) -> bool {
        let below = self
            .segments
            .last()
            .is_some_and(|last| last.starts_with('*'));
        let path = exchange.path.split(['?', '#']).next().unwrap_or_default();
        let folded = fold_path_template(path).template;
        let ids_only = self
            .segments
            .iter()
            .zip(segments(path).into_iter().zip(segments(&folded)))
            .all(|(named, (seen, folded))| {
                *named == seen || named.starts_with('*') || folded != seen
            });
        self.was_reached_by(exchange)
            && ids_only
            && (below || self.segments.len() == segments(&exchange.path).len())
            && (self.method.is_some() || exchange.method.eq_ignore_ascii_case("GET"))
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
        let (host, path) = if let Some((_, rest)) = text.split_once("://") {
            let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
            (Some(bare_host(host)), path)
        } else if let Some(path) = text.strip_prefix('/') {
            (None, path)
        } else {
            let (host, path) = text.split_once('/').unwrap_or((text, ""));
            match host_name(host) {
                Some(host) => (Some(host), path),
                // `and/or`, `text/html`, `Login`
                None => continue,
            }
        };
        found.push(Target {
            text,
            method: method.take(),
            host,
            segments: segments(path),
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
            store.upsert_finding(&FindingRecord {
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
            })?;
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
}
