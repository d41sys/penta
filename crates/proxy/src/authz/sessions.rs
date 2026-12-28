//! What is known of the identities' logins, between checks.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::AuthzIdentity;

/// How long a login seen to work is taken to still work.
const SEEN_WORKING_FOR: Duration = Duration::from_secs(5 * 60);
/// How long the answer of a check page is kept.
const CHECK_KEPT_FOR: Duration = Duration::from_secs(60);

/// What a check page showed of a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PageAnswer {
    Works,
    Dead,
    /// Not known, and why.
    Unclear(String),
}

#[derive(Debug)]
pub(super) struct Checked {
    pub origin: String,
    pub identity: AuthzIdentity,
    pub url: String,
    pub values: Vec<String>,
    pub at: Instant,
    pub answer: PageAnswer,
}

/// What is known of the identities' logins: which a server has refused as no longer valid, and
/// which were seen to work. It holds for one origin and for one identity as it was sent, its
/// name and its headers (vault handles, in the app): it says nothing about another server, about
/// any other identity, or about the same one once its credential changes.
#[derive(Debug, Default)]
pub struct AuthzSessions {
    refused: Mutex<Vec<(String, AuthzIdentity)>>,
    working: Mutex<Vec<(String, AuthzIdentity, Instant)>>,
    checked: Mutex<Vec<Checked>>,
    /// Accounts that could not sign in, by name in small letters, and why.
    down: Mutex<Vec<(String, String)>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AuthzSessions {
    /// Try the refused identities again. What was seen of the logins that work stays, so a
    /// check that is running keeps it.
    pub fn retry_refused(&self) {
        locked(&self.refused).clear();
        locked(&self.down).clear();
    }

    /// Try every identity again, and take no login to work until it is seen to.
    pub fn forget(&self) {
        locked(&self.refused).clear();
        locked(&self.working).clear();
        locked(&self.checked).clear();
        locked(&self.down).clear();
    }

    /// Why the account `name` is not to be tried again in this run, if it is not.
    pub(super) fn down(&self, name: &str) -> Option<String> {
        let name = name.to_lowercase();
        locked(&self.down)
            .iter()
            .find(|(held, _)| *held == name)
            .map(|(_, why)| why.clone())
    }

    pub(super) fn mark_down(&self, name: &str, why: &str) {
        if self.down(name).is_none() {
            locked(&self.down).push((name.to_lowercase(), why.to_string()));
        }
    }

    pub(super) fn is_refused(&self, origin: &str, identity: &AuthzIdentity) -> bool {
        locked(&self.refused)
            .iter()
            .any(|(at, who)| at == origin && who == identity)
    }

    /// Why `identity` is not to be sent to `origin`, if it is not.
    pub(super) fn expired(
        &self,
        origin: &str,
        identity: &AuthzIdentity,
        vault: Option<&protect::AgentVaultBroker>,
    ) -> Option<&'static str> {
        if identity.headers.values().all(String::is_empty) {
            return Some("no credential is stored for this identity");
        }
        if self.is_refused(origin, identity) {
            return Some(REFUSED);
        }
        // Only the vault can read the expiry of a credential it holds.
        identity
            .headers
            .values()
            .any(|value| vault.is_some_and(|vault| vault.credential_expired(value)))
            .then_some("its token has expired")
    }

    pub(super) fn refuse(&self, origin: &str, identity: &AuthzIdentity) {
        locked(&self.working).retain(|(at, who, _)| at != origin || who != identity);
        locked(&self.checked).retain(|c| c.origin != origin || &c.identity != identity);
        if !self.is_refused(origin, identity) {
            locked(&self.refused).push((origin.to_string(), identity.clone()));
        }
    }

    pub(super) fn saw_working(&self, origin: &str, identity: &AuthzIdentity, now: Instant) {
        let mut working = locked(&self.working);
        working.retain(|(at, who, when)| {
            now.saturating_duration_since(*when) < SEEN_WORKING_FOR
                && (at != origin || who != identity)
        });
        working.push((origin.to_string(), identity.clone(), now));
    }

    /// How long ago `identity` was seen to work there, when that still counts.
    pub(super) fn seen_working(
        &self,
        origin: &str,
        identity: &AuthzIdentity,
        now: Instant,
    ) -> Option<Duration> {
        locked(&self.working)
            .iter()
            .find(|(at, who, _)| at == origin && who == identity)
            .map(|(_, _, when)| now.saturating_duration_since(*when))
            .filter(|ago| *ago < SEEN_WORKING_FOR)
    }

    pub(super) fn page_answer(
        &self,
        origin: &str,
        identity: &AuthzIdentity,
        url: &str,
        values: &[String],
        now: Instant,
    ) -> Option<(PageAnswer, Duration)> {
        let mut checked = locked(&self.checked);
        checked.retain(|c| now.saturating_duration_since(c.at) < CHECK_KEPT_FOR);
        checked
            .iter()
            .find(|c| {
                c.origin == origin && &c.identity == identity && c.url == url && c.values == values
            })
            .map(|c| (c.answer.clone(), now.saturating_duration_since(c.at)))
    }

    /// Keep `answer`, in place of what the same page said before.
    pub(super) fn keep_page_answer(&self, answer: Checked) {
        let mut checked = locked(&self.checked);
        checked.retain(|c| {
            c.origin != answer.origin || c.identity != answer.identity || c.url != answer.url
        });
        checked.push(answer);
    }
}

pub(super) const REFUSED: &str = "the server says its token is no longer valid";

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "http://app.test";
    const PAGE: &str = "http://app.test/me";

    fn bob() -> AuthzIdentity {
        AuthzIdentity {
            name: "bob".into(),
            headers: [("Cookie".to_string(), "sid=b".to_string())].into(),
        }
    }

    fn keep(sessions: &AuthzSessions, answer: PageAnswer, at: Instant) {
        sessions.keep_page_answer(Checked {
            origin: AT.into(),
            identity: bob(),
            url: PAGE.into(),
            values: Vec::new(),
            at,
            answer,
        });
    }

    fn kept(sessions: &AuthzSessions, now: Instant) -> Option<PageAnswer> {
        sessions
            .page_answer(AT, &bob(), PAGE, &[], now)
            .map(|(answer, _)| answer)
    }

    #[test]
    fn a_login_seen_to_work_counts_for_five_minutes() {
        let sessions = AuthzSessions::default();
        let seen = Instant::now();
        sessions.saw_working(AT, &bob(), seen);
        let later = |secs| sessions.seen_working(AT, &bob(), seen + Duration::from_secs(secs));
        assert_eq!(later(299), Some(Duration::from_secs(299)));
        assert_eq!(later(300), None);
    }

    #[test]
    fn a_check_page_answer_is_kept_for_a_minute_and_the_newest_one() {
        let sessions = AuthzSessions::default();
        let asked = Instant::now();
        keep(&sessions, PageAnswer::Works, asked);
        keep(&sessions, PageAnswer::Dead, asked + Duration::from_secs(1));
        let at = |secs| kept(&sessions, asked + Duration::from_secs(secs));
        assert_eq!(at(2), Some(PageAnswer::Dead));
        assert_eq!(at(60), Some(PageAnswer::Dead));
        assert_eq!(at(61), None);
    }

    #[test]
    fn a_refused_token_takes_back_what_was_seen_of_the_login() {
        let sessions = AuthzSessions::default();
        let now = Instant::now();
        sessions.saw_working(AT, &bob(), now);
        keep(&sessions, PageAnswer::Works, now);
        sessions.refuse(AT, &bob());
        // Tried again, it starts with nothing known of it.
        sessions.retry_refused();
        assert!(!sessions.is_refused(AT, &bob()));
        assert_eq!(sessions.seen_working(AT, &bob(), now), None);
        assert_eq!(kept(&sessions, now), None);
    }

    #[test]
    fn retrying_the_refused_keeps_the_logins_seen_to_work() {
        let sessions = AuthzSessions::default();
        let now = Instant::now();
        sessions.saw_working(AT, &bob(), now);
        keep(&sessions, PageAnswer::Works, now);
        sessions.retry_refused();
        assert_eq!(sessions.seen_working(AT, &bob(), now), Some(Duration::ZERO));
        assert_eq!(kept(&sessions, now), Some(PageAnswer::Works));
    }
}
