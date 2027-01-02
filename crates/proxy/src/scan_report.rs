//! How an audit or a parameter mining run ended, and which inputs it did not test.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::active::{AuditRequest, InsertionKind, InsertionPoint};

/// Entries [`Untested`] lists; [`Untested::count`] covers the rest.
pub const MAX_LISTED_UNTESTED: usize = 1_000;

/// The one way a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScanEnding {
    /// Every request was worked through; [`Untested`] says what got no answer.
    Completed,
    BudgetSpent,
    Stopped,
    /// What the server answers stopped meaning anything, so the run ended itself.
    Halted {
        halt: Halt,
    },
    /// History could not record a request that was sent.
    HistoryFailed {
        reason: String,
    },
    /// The policy or the vault refused the run.
    Refused {
        reason: String,
    },
}

impl ScanEnding {
    /// What went wrong, when the run failed.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::HistoryFailed { reason } | Self::Refused { reason } => Some(reason),
            Self::Completed | Self::BudgetSpent | Self::Stopped | Self::Halted { .. } => None,
        }
    }
}

/// Why a run that guesses names ended itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Halt {
    /// The server turns requests away for being too many, after waiting too.
    RateLimited,
    /// A name that cannot exist is now answered otherwise than before, with this status, and so
    /// is everything else: a block page.
    Blocked { status: u16 },
    /// The answers to names that cannot exist follow no pattern, so nothing can be told apart.
    Changing,
    /// The server stopped answering.
    NoAnswer,
}

impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited => f.write_str("the server is limiting requests"),
            Self::Blocked { status } => write!(
                f,
                "the server began to answer everything with the same page (status {status})"
            ),
            Self::Changing => f.write_str("the answers to names that cannot exist keep changing"),
            Self::NoAnswer => f.write_str("the server does not answer"),
        }
    }
}

/// Why an input was not tested, or not to the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UntestedReason {
    /// The server did not answer.
    NoAnswer,
    BudgetSpent,
    /// The run ended first: it was stopped or History failed.
    Stopped,
    /// Penta did not send the request: scope, policy, the vault or a session rule refused it.
    NotSent,
    /// The request has more inputs than the strategy tests in one.
    OverRequestLimit,
    /// The strategy's number of tries for this input on this route was used.
    Repeated,
    /// Anti-CSRF tokens, framework state and analytics parameters.
    RarelyUseful,
    /// The login the input's requests needed could not sign in.
    SignInFailed,
    /// As an account nothing is sent that looks like signing out or deleting.
    UnsafeAsAccount,
    /// A form a crawl found that is not a GET is not sent as an account: it may change what
    /// the account holds. GET forms and links are tested as the account.
    FormAsAccount,
    /// The server turned the request away as it was, or could not answer it (a refused
    /// anti-CSRF token, say), so what its inputs got back says nothing.
    Refused,
    /// A form a crawl found that says it signs out or deletes is never submitted.
    FormDestroys,
    /// An address a crawl found, or a request a page's script made, that says it signs out or
    /// deletes is never sent again.
    RequestDestroys,
    /// Part of a body could not be read for inputs: it does not parse, is coded in a way that
    /// is not undone, or nests or runs past what is read.
    Unreadable,
    /// Whether the target called back could not be learned: the callbacks could not be fetched,
    /// or some of them were lost.
    CallbacksUnknown,
    /// The answers change by themselves, or with any parameter, so nothing can be compared.
    Unstable,
    /// The time of an answer says nothing: the request is slow by itself, or a sign-in came in
    /// between.
    Untimed,
    /// A History row chosen for the scan is no longer there.
    Gone,
    /// History could not give a chosen row, or the body it recorded.
    NotRead,
    /// The server answered, and the text a check reads was not in the answer.
    AnswerNotFound,
}

impl UntestedReason {
    pub const ALL: [Self; 20] = [
        Self::NoAnswer,
        Self::BudgetSpent,
        Self::Stopped,
        Self::NotSent,
        Self::OverRequestLimit,
        Self::Repeated,
        Self::RarelyUseful,
        Self::SignInFailed,
        Self::UnsafeAsAccount,
        Self::FormAsAccount,
        Self::Refused,
        Self::FormDestroys,
        Self::RequestDestroys,
        Self::Unreadable,
        Self::CallbacksUnknown,
        Self::Unstable,
        Self::Untimed,
        Self::Gone,
        Self::NotRead,
        Self::AnswerNotFound,
    ];

    /// The strategy left the input out; the scan is whole without it.
    #[must_use]
    pub const fn is_by_strategy(self) -> bool {
        matches!(
            self,
            Self::OverRequestLimit | Self::Repeated | Self::RarelyUseful
        )
    }
}

/// One input that was not tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntestedInput {
    pub method: String,
    pub url: String,
    /// The input's kind and name; `None` stands for the request as a whole.
    pub input: Option<(InsertionKind, String)>,
    pub reason: UntestedReason,
}

/// The inputs a run did not test: the first [`MAX_LISTED_UNTESTED`], and how many for each
/// reason in all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Untested {
    listed: Vec<UntestedInput>,
    counts: BTreeMap<UntestedReason, usize>,
}

impl Untested {
    #[must_use]
    pub fn listed(&self) -> &[UntestedInput] {
        &self.listed
    }

    #[must_use]
    pub fn count(&self, reason: UntestedReason) -> usize {
        self.counts.get(&reason).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    /// Something the run meant to test was not tested.
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.counts.keys().any(|reason| !reason.is_by_strategy())
    }

    /// Take in what another phase of the same run left out.
    pub fn merge(&mut self, other: Self) {
        for (reason, count) in other.counts {
            *self.counts.entry(reason).or_default() += count;
        }
        let room = MAX_LISTED_UNTESTED.saturating_sub(self.listed.len());
        self.listed.extend(other.listed.into_iter().take(room));
    }

    /// [`Self::merge`] with what an earlier phase left out of the same requests: a request
    /// this one already lists as not tested is not listed twice.
    pub fn merge_unlisted(&mut self, mut earlier: Self) {
        let listed: BTreeSet<(&str, &str)> = self
            .listed
            .iter()
            .filter(|left| !left.reason.is_by_strategy())
            .map(|left| (left.method.as_str(), left.url.as_str()))
            .collect();
        earlier.listed.retain(|left| {
            let twice = listed.contains(&(left.method.as_str(), left.url.as_str()));
            if twice && let Some(count) = earlier.counts.get_mut(&left.reason) {
                *count -= 1;
            }
            !twice
        });
        earlier.counts.retain(|_, count| *count > 0);
        self.merge(earlier);
    }

    pub(crate) fn add(
        &mut self,
        req: &AuditRequest,
        points: &[InsertionPoint],
        reason: UntestedReason,
    ) {
        for point in points {
            self.push(req, Some(point), reason);
        }
    }

    /// Inputs there are too many of to tell apart: counted, not listed.
    pub(crate) fn add_uncounted(&mut self, count: usize, reason: UntestedReason) {
        if count > 0 {
            *self.counts.entry(reason).or_default() += count;
        }
    }

    /// The request as a whole: it has no input of its own, or what failed was not about one.
    pub fn add_request(&mut self, req: &AuditRequest, reason: UntestedReason) {
        self.push(req, None, reason);
    }

    fn push(&mut self, req: &AuditRequest, point: Option<&InsertionPoint>, reason: UntestedReason) {
        *self.counts.entry(reason).or_default() += 1;
        if self.listed.len() < MAX_LISTED_UNTESTED {
            self.listed.push(UntestedInput {
                method: req.method.clone(),
                url: req.url.clone(),
                input: point.map(|p| (p.kind, p.name.clone())),
                reason,
            });
        }
    }
}
