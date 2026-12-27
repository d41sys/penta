//! One check: what is sent, and in what order. The answers are judged in [`super::judge`].

use std::time::{Duration, Instant};

use domain::{HeaderList, TryReason, Verdict, is_csrf_name};
use policy::PolicyDecision;
use protect::ResponseRedactor;
use url::Url;

use super::judge::{self, Finding, Judge, Judged, Reading};
use super::sessions::{Checked, PageAnswer, REFUSED};
use super::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzSessions, AuthzVariant,
    AuthzVerdict, Removal, SENT_WITHOUT, Stripped, carries_credential, is_login_redirect, listed,
    roles, says_token_invalid, tries, unknown_note, with_identity, without_session,
};
use crate::audit_config::action_risk_for_method;
use crate::credential_names::normalized_name;
use crate::intruder::{AttackContext, AttackControl};
use crate::is_withheld_body;
use crate::replay::{
    ForeignHost, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, replay_with_options,
};
use crate::suite::ToolSource;
use crate::traffic_schema::{baseline_refusal, unanswered};

/// How a zstd frame begins.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

fn not_sent(identity: String, verdict: AuthzVerdict, why: &str) -> AuthzVariant {
    AuthzVariant {
        identity,
        status: 0,
        length: 0,
        similarity: 0.0,
        verdict,
        traffic_id: None,
        note: Some(why.to_string()),
    }
}

/// Headers that say how to read the body, not who sends it: an identity setting one does not
/// make the captured one part of a session.
fn is_representation_header(name: &str) -> bool {
    [
        "content-type",
        "content-length",
        "accept",
        "accept-encoding",
        "accept-language",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// The name of the row sent with no login.
const VISITOR: &str = "Unauthenticated";

/// An answer to a replay, before it is judged.
struct Got {
    status: u16,
    length: usize,
    traffic_id: i64,
    /// `None` when the body was withheld or cannot be decoded.
    reading: Option<Reading<'static>>,
    withheld: bool,
    token_invalid: bool,
    /// It was asked to sign in.
    signs_in: bool,
    /// Too many requests, or a gateway's page: no answer of the server's.
    not_the_server: Option<TryReason>,
}

/// What became of one identity, or of the visitor.
enum Outcome {
    /// Said without an answer to judge.
    Settled {
        verdict: AuthzVerdict,
        why: String,
        tried: Verdict,
    },
    Answered(Box<Got>),
}

impl Outcome {
    fn not_run(reason: TryReason, verdict: AuthzVerdict, why: &str) -> Self {
        Self::Settled {
            verdict,
            why: why.to_string(),
            tried: Verdict::NotRun(reason),
        }
    }
}

/// What one check sends everything with.
struct Sender<'a> {
    stripped: ReplayRequest,
    /// The request's own status, to tell a new redirect from one it already got.
    original_status: u16,
    origin: String,
    host: Option<String>,
    /// Why nobody else may be sent the request.
    unsendable: Option<&'static str>,
    /// A vault handle outside the headers names a credential whoever sends it.
    names_handle: bool,
    vault: Option<&'a protect::AgentVaultBroker>,
    sessions: &'a AuthzSessions,
    config: &'a AuthzConfig,
    ctx: AttackContext<'a>,
    control: &'a AttackControl,
}

impl Sender<'_> {
    /// Replay `request` with `identity`'s credential in the vault, or none. `None` when the run
    /// was stopped before it could go.
    async fn replay(
        &self,
        request: &ReplayRequest,
        identity: Option<&AuthzIdentity>,
    ) -> Option<Result<ReplayResponse, ReplayError>> {
        let url = Url::parse(&request.url).ok();
        if let Some(host) = url.as_ref().and_then(Url::host_str)
            && !self.control.paced(self.ctx.pacer, host).await
        {
            return None;
        }
        let options = ReplayOptions {
            blobs: self.ctx.blobs,
            bus: self.ctx.bus,
            tool_source: ToolSource::Authz,
            // Without a session there is nothing for the vault to fill in.
            vault_broker: identity.and(self.vault),
            actor_label: "authz",
            foreign_host: ForeignHost::IfInScope,
            ..ReplayOptions::default()
        };
        let sent = self
            .control
            .in_flight(replay_with_options(
                request,
                self.ctx.policy,
                self.ctx.store,
                options,
            ))
            .await;
        if let (Some(host), Ok(response)) = (&self.host, &sent) {
            self.ctx.pacer.record_status(
                host,
                response.status_code,
                response.headers.get("retry-after"),
            );
        }
        Some(sent)
    }

    fn bound_elsewhere(&self, identity: &AuthzIdentity, url: &str) -> bool {
        roles::hosts_of(&self.config.role_hosts, &identity.name).is_some_and(|hosts| {
            !Url::parse(url).is_ok_and(|url| roles::fits(hosts, &url).is_some())
        })
    }

    /// Send the request as `identity`, or with no login. `None` when the run was stopped.
    async fn ask(&self, identity: Option<&AuthzIdentity>) -> Result<Option<Outcome>, ReplayError> {
        if let Some(why) = identity.and_then(|i| self.sessions.expired(&self.origin, i, self.vault))
        {
            return Ok(Some(Outcome::not_run(
                TryReason::SessionExpired,
                AuthzVerdict::Expired,
                why,
            )));
        }
        const HANDLE: &str = "the request itself names a stored credential";
        // Without a session there is no vault, so there the replay itself refuses a handle.
        let why = self
            .unsendable
            .or_else(|| (identity.is_some() && self.names_handle).then_some(HANDLE));
        if let Some(why) = why {
            return Ok(Some(Outcome::not_run(
                TryReason::CredentialInRequest,
                AuthzVerdict::Uncertain,
                why,
            )));
        }
        if identity.is_some_and(|i| self.bound_elsewhere(i, &self.stripped.url)) {
            return Ok(Some(Outcome::not_run(
                TryReason::Blocked,
                AuthzVerdict::Uncertain,
                "left out: this role is not bound to this host",
            )));
        }
        let mut request = self.stripped.clone();
        if let Some(identity) = identity {
            with_identity(&mut request, identity);
        }
        let Some(sent) = self.replay(&request, identity).await else {
            return Ok(None);
        };
        let response = match sent {
            Ok(response) => response,
            Err(ReplayError::Vault(_)) if identity.is_none() => {
                return Ok(Some(Outcome::not_run(
                    TryReason::CredentialInRequest,
                    AuthzVerdict::Uncertain,
                    HANDLE,
                )));
            }
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => return Err(err),
            Err(ReplayError::PolicyDenied(reason)) => {
                return Ok(Some(Outcome::not_run(
                    TryReason::Blocked,
                    AuthzVerdict::Uncertain,
                    &reason,
                )));
            }
            Err(_) => {
                return Ok(Some(Outcome::Settled {
                    verdict: AuthzVerdict::NoAnswer,
                    why: "no answer came back".to_string(),
                    tried: Verdict::Unclear(TryReason::NoAnswer),
                }));
            }
        };
        let token_invalid = says_token_invalid(response.status_code, &response.headers);
        if let Some(identity) = identity
            && token_invalid
        {
            self.sessions.refuse(&self.origin, identity);
        }
        let location = response.headers.get("location").unwrap_or_default();
        let signs_in = unanswered(&request.url, response.status_code, location)
            == Some(TryReason::SessionExpired);
        let not_the_server = unanswered(&request.url, response.status_code, "")
            .filter(|reason| matches!(reason, TryReason::RateLimited | TryReason::GatewayError));
        let length = response.body.len();
        let withheld = is_withheld_body(&response.body);
        let reading = (!withheld)
            .then(|| {
                Reading::replayed(
                    response.status_code,
                    &response.headers,
                    response.body,
                    self.original_status,
                    &self.config.enforced_markers,
                )
            })
            .flatten();
        Ok(Some(Outcome::Answered(Box::new(Got {
            status: response.status_code,
            length: reading.as_ref().map_or(length, |r| r.body.len()),
            traffic_id: response.traffic_id,
            reading,
            withheld,
            token_invalid,
            signs_in,
            not_the_server,
        }))))
    }

    /// Ask `identity`'s check page whether its login works.
    async fn ask_check_page(
        &self,
        identity: &AuthzIdentity,
        check_url: &str,
        values: &[String],
        sent_to_sign_in: bool,
    ) -> Result<(PageAnswer, Duration), ReplayError> {
        let unclear = |why: &str| Ok((PageAnswer::Unclear(why.to_string()), Duration::ZERO));
        if Url::parse(check_url).map(|url| url.origin().ascii_serialization())
            != Ok(self.origin.clone())
        {
            return unclear(
                "the check page is of another origin than the request, so it was not asked",
            );
        }
        // A login sent to sign in may have ended since its page last showed it working.
        if let Some(kept) =
            self.sessions
                .page_answer(&self.origin, identity, check_url, values, Instant::now())
            && !(sent_to_sign_in && kept.0 == PageAnswer::Works)
        {
            return Ok(kept);
        }
        const STOPPED: &str = "the check was stopped before the check page was asked";
        if !self.control.proceed().await {
            return unclear(STOPPED);
        }
        let mut request = ReplayRequest {
            method: "GET".to_string(),
            url: check_url.to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        with_identity(&mut request, identity);
        let answer = match self.replay(&request, Some(identity)).await {
            None => return unclear(STOPPED),
            Some(Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_)))) => {
                return Err(err);
            }
            Some(Err(ReplayError::PolicyDenied(why))) => PageAnswer::Unclear(why),
            // A stop cut the question off: there is no answer to keep.
            Some(Err(_)) if self.control.is_stopped() => return unclear(STOPPED),
            Some(Err(_)) => PageAnswer::Unclear("the check page gave no answer".to_string()),
            Some(Ok(response)) => {
                let status = response.status_code;
                let location = response.headers.get("location").unwrap_or_default();
                if says_token_invalid(status, &response.headers) {
                    self.sessions.refuse(&self.origin, identity);
                    return Ok((PageAnswer::Dead, Duration::ZERO));
                }
                if matches!(status, 401 | 403)
                    || ((300..400).contains(&status) && is_login_redirect(check_url, location))
                {
                    PageAnswer::Dead
                } else if !(200..300).contains(&status) {
                    PageAnswer::Unclear(format!("the check page answered {status}"))
                } else if values.is_empty() {
                    PageAnswer::Unclear(
                        "no value is named for this account to look for on its check page"
                            .to_string(),
                    )
                } else if Reading::replayed(status, &response.headers, response.body, status, &[])
                    .is_some_and(|page| judge::holds_any(&page, values))
                {
                    PageAnswer::Works
                } else {
                    PageAnswer::Unclear(
                        "the check page holds no value named for this account".to_string(),
                    )
                }
            }
        };
        self.sessions.keep_page_answer(Checked {
            origin: self.origin.clone(),
            identity: identity.clone(),
            url: check_url.to_string(),
            values: values.to_vec(),
            at: Instant::now(),
            answer: answer.clone(),
        });
        Ok((answer, Duration::ZERO))
    }

    /// What it means that `identity` was turned away.
    async fn turned_away(
        &self,
        identity: &AuthzIdentity,
        values: &[String],
        signs_in: bool,
        status: u16,
    ) -> Result<Finding, ReplayError> {
        let enforced = |how: String| Finding {
            verdict: AuthzVerdict::Enforced,
            reason: format!("it is turned away, {how}"),
            open: None,
        };
        // A check running beside this one may have had its token refused.
        if self.sessions.is_refused(&self.origin, identity) {
            return Ok(Finding {
                verdict: AuthzVerdict::Expired,
                reason: REFUSED.to_string(),
                open: None,
            });
        }
        // Sent to sign in, the login may have ended since it was seen to work. A 401 of a
        // login known to work is a refusal.
        let sent_to_sign_in = signs_in && status != 401;
        if !sent_to_sign_in
            && let Some(ago) = self
                .sessions
                .seen_working(&self.origin, identity, Instant::now())
        {
            return Ok(enforced(format!(
                "and its login was seen to work {}",
                time_ago(ago)
            )));
        }
        let check_url = self
            .config
            .accounts
            .get(&identity.name)
            .and_then(|account| account.check_url.as_deref())
            .map(str::trim)
            .filter(|url| !url.is_empty());
        let mut why = None;
        if let Some(check_url) = check_url {
            match self
                .ask_check_page(identity, check_url, values, sent_to_sign_in)
                .await?
            {
                (PageAnswer::Works, ago) => {
                    return Ok(enforced(format!(
                        "and its check page showed its login working {}",
                        time_ago(ago)
                    )));
                }
                (PageAnswer::Dead, _) => {
                    return Ok(Finding {
                        verdict: AuthzVerdict::Expired,
                        reason: "it is turned away, and its check page turns it away too, so its \
                                 login no longer works"
                            .to_string(),
                        open: None,
                    });
                }
                (PageAnswer::Unclear(said), _) => why = Some(said),
            }
        }
        let mut reason = "it is turned away, but whether its login still works is not known: name \
                          a value and a check page for this account"
            .to_string();
        if signs_in {
            reason.push_str("; it was asked to sign in");
        }
        if let Some(why) = why {
            reason = format!("{reason}; {why}");
        }
        let open = if signs_in {
            TryReason::SessionExpired
        } else {
            TryReason::NeedsFollowup
        };
        Ok(Finding::uncertain(open, reason))
    }
}

fn time_ago(ago: Duration) -> String {
    match ago.as_secs() {
        0..5 => "just now".to_string(),
        secs @ 5..60 => format!("{secs} s ago"),
        secs => format!("{} min ago", secs / 60),
    }
}

/// The ledger's word for what was said.
fn tried_as(verdict: AuthzVerdict, open: Option<TryReason>) -> Verdict {
    match (verdict, open) {
        (AuthzVerdict::Bypassed, _) => Verdict::Issue,
        (AuthzVerdict::NoAnswer, _) => Verdict::Unclear(TryReason::NoAnswer),
        (AuthzVerdict::Expired, _) => Verdict::Unclear(TryReason::SessionExpired),
        (_, Some(reason)) => Verdict::Unclear(reason),
        (AuthzVerdict::Uncertain, None) => Verdict::Unclear(TryReason::ResponsesDiffer),
        (AuthzVerdict::Enforced | AuthzVerdict::Public, None) => Verdict::NoIssue,
    }
}

/// Replay `original` once per identity, and once with no login (first for a read, also when
/// that row is not asked for; for other methods only when it is), and say of each what was seen.
/// An identity `sessions` or the vault knows to be expired is not sent. Returns `None` when the
/// original is not a successful response, its method is not allowed, nothing is configured to
/// test, or the run was stopped before any variant was sent.
///
/// `original.body` is the decoded body of the captured answer.
///
/// # Errors
/// [`ReplayError::Unrecorded`] when a variant was sent but History could not record it, and
/// [`ReplayError::Vault`] when a handle names no credential; the variants after it are not sent.
/// `vault` fills in the `{{vault:...}}` handles that identity headers carry.
pub async fn check_authorization(
    original: AuthzOriginal<'_>,
    identities: &[AuthzIdentity],
    vault: Option<&protect::AgentVaultBroker>,
    sessions: &AuthzSessions,
    config: &AuthzConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> Result<Option<AuthzResult>, ReplayError> {
    let _work = policy::stop::begin(policy::stop::WorkKind::Authz);
    let refusal = if (200..300).contains(&original.status) {
        (!config.allows_method(&original.request.method)).then_some(TryReason::UnsafeMethod)
    } else {
        // Any other answer is not one to compare with, and says nothing of the endpoint.
        let Some(reason) = baseline_refusal(&original.request.url, original.status, "") else {
            return Ok(None);
        };
        Some(reason)
    };
    if let Some(reason) = refusal {
        tries::refused(ctx.store, &original, identities, config, reason)?;
        return Ok(None);
    }
    // What one identity sends, no other replay may carry over from the captured request.
    let own: Vec<&str> = identities
        .iter()
        .flat_map(|i| i.headers.keys())
        .map(String::as_str)
        .filter(|name| !is_representation_header(name))
        .collect();
    let removal = Removal {
        listed: config
            .session_headers
            .iter()
            .map(|name| normalized_name(name))
            .collect(),
        own: &own,
    };
    let Stripped {
        request: mut stripped,
        sent,
        lost_csrf,
        unremovable,
        unknown,
        removed,
    } = without_session(original.request, &removal);
    // A 304 would say nothing: every send asks for the whole answer.
    stripped.headers.remove("if-none-match");
    stripped.headers.remove("if-modified-since");
    // Only what can be undone here: a browser also offers zstd.
    if stripped.headers.get("accept-encoding").is_some() {
        stripped.headers.set("Accept-Encoding", "gzip, br");
    }
    let unsendable = unremovable
        .or_else(|| carries_credential(&stripped, &ResponseRedactor::from_secrets(sent)));
    let unknown = unknown_note(&unknown);
    // Said of every verdict: an ordinary parameter such as `?sid=17` may be what was taken off.
    let removed = listed(&removed).map(|names| format!("{SENT_WITHOUT}{names}"));
    let runs: Vec<Option<&AuthzIdentity>> = identities
        .iter()
        .map(Some)
        .chain(config.test_unauthenticated.then_some(None))
        .collect();
    if runs.is_empty() {
        return Ok(None);
    }
    let risk = action_risk_for_method(&original.request.method);
    if !matches!(
        ctx.policy.evaluate_url(&original.request.url, risk),
        PolicyDecision::Allow
    ) {
        tries::refused(ctx.store, &original, identities, config, TryReason::Blocked)?;
        return Ok(None);
    }
    let url = Url::parse(&original.request.url).ok();
    let names_handle = [
        stripped.url.as_str(),
        &String::from_utf8_lossy(&stripped.body),
    ]
    .iter()
    .any(|part| part.contains("{{vault:"));
    let sent_text = judge::sent_text(&stripped.url, &stripped.headers, &stripped.body);
    let sender = Sender {
        original_status: original.status,
        host: url.as_ref().and_then(|u| u.host_str().map(str::to_string)),
        origin: url.map_or_else(String::new, |u| u.origin().ascii_serialization()),
        unsendable,
        names_handle,
        stripped,
        vault,
        sessions,
        config,
        ctx,
        control,
    };
    let reads = matches!(
        original.request.method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    );

    // The visitor's place is after the identities. A read asks it first, so that what anyone
    // gets is known; a request that changes data is sent without a login only when asked to.
    let visitor_slot = identities.len();
    let visitor_sent = reads || config.test_unauthenticated;
    let order = (reads.then_some(visitor_slot).into_iter())
        .chain(0..identities.len())
        .chain((!reads && config.test_unauthenticated).then_some(visitor_slot));
    let mut outcomes: Vec<Option<Outcome>> = (0..=visitor_slot).map(|_| None).collect();
    for slot in order {
        if !control.proceed().await {
            break;
        }
        match sender.ask(identities.get(slot)).await? {
            Some(outcome) => outcomes[slot] = Some(outcome),
            None => break,
        }
    }

    let captured = Reading::original(original.status, original.body);
    // Why the captured answer cannot be compared with, if it cannot.
    let unread = if is_withheld_body(original.body) {
        Some("a response body was withheld, so the two cannot be compared")
    } else {
        original.body.starts_with(&ZSTD_MAGIC).then_some(
            "the captured answer is zstd-compressed, which cannot be decoded: capture the request \
             again without zstd",
        )
    };
    let judge = Judge::new(
        captured,
        &config.original_values,
        &sent_text,
        config.similarity_threshold,
    );
    let visitor_outcome = outcomes.pop().flatten();
    // What a visitor gets, or why that is not known.
    let visitor: Result<&Reading<'static>, String> = match &visitor_outcome {
        _ if !visitor_sent => Err(
            "only GET, HEAD and OPTIONS are sent without a login unless \
                                   \"Check without a login\" is on in Options"
                .to_string(),
        ),
        None => Err("the check was stopped".to_string()),
        Some(Outcome::Settled { why, .. }) => Err(why.clone()),
        Some(Outcome::Answered(got)) => match (&got.not_the_server, &got.reading, &unknown) {
            (Some(reason), ..) => Err(reason.words().to_string()),
            (_, None, _) => Err("its answer to a visitor cannot be read".to_string()),
            // One of them may be the captured login, so this is not what a visitor gets.
            (.., Some(names)) => Err(names.clone()),
            (_, Some(reading), None) => Ok(reading),
        },
    };
    let visitor = visitor
        .as_ref()
        .map_or_else(|why| Err(why.as_str()), |r| Ok(*r));
    let values: Vec<Vec<String>> = identities
        .iter()
        .map(|identity| {
            config
                .accounts
                .get(&identity.name)
                .map_or_else(Vec::new, |account| judge::counted(&account.values))
        })
        .collect();
    let open_to_all = unread.is_none() && visitor.is_ok_and(|v| judge.open_to_all(v));
    // For each identity: whether it got the visitor's page as it is now, and whether it got a
    // token of the original that the visitor did not.
    let (same_for, held_back): (Vec<bool>, Vec<bool>) = outcomes
        .iter()
        .map(|outcome| match (outcome, visitor) {
            (Some(Outcome::Answered(got)), Ok(visitor))
                if unread.is_none() && got.not_the_server.is_none() && !got.token_invalid =>
            {
                got.reading.as_ref().map_or((false, false), |reading| {
                    (
                        judge.same_for_both(reading, visitor),
                        judge.holds_original(reading, visitor),
                    )
                })
            }
            _ => (false, false),
        })
        .unzip();
    let visitor_refused = visitor.is_ok_and(|v| v.refused);
    let unreadable = |withheld: bool| {
        Finding::uncertain(
            TryReason::BodyWithheld,
            unread.unwrap_or(if withheld {
                "a response body was withheld, so the two cannot be compared"
            } else {
                "a response body cannot be decoded, so the two cannot be compared"
            }),
        )
    };

    let outcomes = outcomes.iter().chain([&visitor_outcome]);
    let mut variants = Vec::with_capacity(runs.len());
    let mut tried = tries::Recorder::default();
    for (slot, outcome) in outcomes.enumerate() {
        let identity = identities.get(slot);
        if identity.is_none() && !config.test_unauthenticated {
            continue;
        }
        let name = identity.map_or(VISITOR, |i| i.name.as_str()).to_string();
        let Some(outcome) = outcome.as_ref() else {
            tried.add(identity, Verdict::NotRun(TryReason::Stopped), None);
            continue;
        };
        let got = match outcome {
            Outcome::Settled {
                verdict,
                why,
                tried: recorded,
            } => {
                tried.add(identity, recorded.clone(), None);
                variants.push(not_sent(name, *verdict, why));
                continue;
            }
            Outcome::Answered(got) => got,
        };
        let similarity = got
            .reading
            .as_ref()
            .filter(|_| unread.is_none())
            .map_or(0.0, |reading| judge.likeness(reading));
        let finding = if let Some(reason) = &got.not_the_server {
            Finding::uncertain(reason.clone(), reason.words())
        } else if identity.is_some() && got.token_invalid {
            // The refusal is of the credential, not of the access it was to test.
            Finding {
                verdict: AuthzVerdict::Expired,
                reason: REFUSED.to_string(),
                open: None,
            }
        } else if let Some(reading) = got.reading.as_ref().filter(|_| unread.is_none()) {
            match identity {
                None => match &unknown {
                    Some(names) => Finding::uncertain(TryReason::LeadOnly, names.clone()),
                    None => judge.visitor(
                        reading,
                        open_to_all || same_for.contains(&true),
                        held_back.contains(&true),
                    ),
                },
                Some(identity) => {
                    let own = &values[slot];
                    if visitor_refused && judge.shows_login(reading, own) {
                        sessions.saw_working(&sender.origin, identity, Instant::now());
                    }
                    let open = same_for[slot] || (open_to_all && !held_back[slot]);
                    match judge.account(reading, own, visitor, open) {
                        Judged::Said(finding) => finding,
                        Judged::Refused
                            if lost_csrf
                                && !reads
                                && !identity.headers.keys().any(|n| is_csrf_name(n)) =>
                        {
                            Finding::uncertain(
                                TryReason::CsrfRemoved,
                                "the captured CSRF token was removed, so the refusal may be only \
                                 of that",
                            )
                        }
                        Judged::Refused => {
                            sender
                                .turned_away(identity, own, got.signs_in, got.status)
                                .await?
                        }
                    }
                }
            }
        } else {
            unreadable(got.withheld)
        };
        let note = match &removed {
            Some(removed) => format!("{}; {removed}", finding.reason),
            None => finding.reason,
        };
        tried.add(
            identity,
            tried_as(finding.verdict, finding.open),
            Some(got.traffic_id),
        );
        variants.push(AuthzVariant {
            note: Some(note),
            identity: name,
            status: got.status,
            length: got.length,
            similarity,
            verdict: finding.verdict,
            traffic_id: Some(got.traffic_id),
        });
    }
    let unrecorded = tried
        .finish(ctx.store, &original, &runs, TryReason::Stopped)
        .err();
    if variants.is_empty() {
        return match unrecorded {
            Some(why) => Err(ReplayError::Store(why)),
            None => Ok(None),
        };
    }
    Ok(Some(AuthzResult {
        unrecorded: unrecorded.map(|why| format!("What was tried could not be recorded: {why}")),
        original_traffic_id: original.traffic_id,
        method: original.request.method.clone(),
        url: original.request.url.clone(),
        original_status: original.status,
        original_length: original.body.len(),
        variants,
        checked_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    }))
}
