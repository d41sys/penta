//! What this computer's callback listener answers to the request a payload causes: a status,
//! headers, a body, or a redirect, straight on or through a few steps of its own first.

use std::collections::BTreeMap;

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::header::{HeaderName, HeaderValue, LOCATION};
use hyper::{Response, StatusCode};
use serde::{Deserialize, Serialize};

/// Where the answers are kept, by payload id. Allowed anew in a workspace from elsewhere: until
/// then every payload is answered with a plain `ok`.
const ANSWERS_KEY: &str = "collaborator_answers";
pub const MAX_ANSWER_BODY_BYTES: usize = 64 * 1024;
pub const MAX_ANSWER_HEADERS: usize = 50;
/// Redirects to the listener itself before the last one.
pub const MAX_REDIRECT_STEPS: u8 = 10;
const MAX_TARGET_BYTES: usize = 4096;
const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

/// What a payload's request is answered with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub status: u16,
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub redirect: Option<Redirect>,
}

/// Where a redirect ends, and how many redirects to the listener come before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    /// Taken as written: `file:` or `gopher:` is as good as `http:` against a filter.
    pub to: String,
    #[serde(default)]
    pub steps: u8,
}

/// Why an answer cannot be given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnswerError {
    #[error("The status must be a number from 200 to 599.")]
    Status,
    #[error("A redirect needs status 301, 302, 303, 307 or 308.")]
    RedirectStatus,
    #[error("The redirect needs an address, without spaces or line breaks.")]
    Target,
    #[error("At most {MAX_REDIRECT_STEPS} steps.")]
    Steps,
    #[error("'{0}' is not a header that can be sent.")]
    Header(String),
    #[error("At most {MAX_ANSWER_HEADERS} headers.")]
    TooManyHeaders,
    #[error("The body is larger than 64 KiB.")]
    Body,
    #[error("{0}")]
    Store(String),
}

fn header(name: &str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    let parsed = HeaderName::from_bytes(name.as_bytes()).ok()?;
    // The length and the end of the message are the listener's own to say.
    if [
        "content-length",
        "transfer-encoding",
        "connection",
        "trailer",
        "upgrade",
    ]
    .contains(&parsed.as_str())
    {
        return None;
    }
    Some((parsed, HeaderValue::from_str(value).ok()?))
}

fn target(to: &str) -> Option<HeaderValue> {
    let plain = !to.is_empty()
        && to.len() <= MAX_TARGET_BYTES
        && !to.chars().any(|c| c.is_whitespace() || c.is_control());
    plain.then(|| HeaderValue::from_bytes(to.as_bytes()).ok())?
}

impl Answer {
    /// # Errors
    /// What of it cannot be sent.
    pub fn check(&self) -> Result<(), AnswerError> {
        if !(200..=599).contains(&self.status) {
            return Err(AnswerError::Status);
        }
        if let Some(redirect) = &self.redirect {
            if !REDIRECTS.contains(&self.status) {
                return Err(AnswerError::RedirectStatus);
            }
            if target(&redirect.to).is_none() {
                return Err(AnswerError::Target);
            }
            if redirect.steps > MAX_REDIRECT_STEPS {
                return Err(AnswerError::Steps);
            }
        }
        if self.headers.len() > MAX_ANSWER_HEADERS {
            return Err(AnswerError::TooManyHeaders);
        }
        if let Some((name, _)) = self
            .headers
            .iter()
            .find(|(name, value)| header(name, value).is_none())
        {
            return Err(AnswerError::Header(name.to_string()));
        }
        if self.body.len() > MAX_ANSWER_BODY_BYTES {
            return Err(AnswerError::Body);
        }
        Ok(())
    }

    /// The answer to a request for `rest`, what follows the payload `id` in the path. Steps are
    /// numbered there and named relative to the request, so they hold whatever address the
    /// listener is reached at.
    fn respond(&self, id: &str, rest: &str) -> Option<Response<Full<Bytes>>> {
        self.check().ok()?;
        let mut answer = Response::builder().status(StatusCode::from_u16(self.status).ok()?);
        for (name, value) in &self.headers {
            let (name, value) = header(name, value)?;
            answer = answer.header(name, value);
        }
        if let Some(redirect) = &self.redirect {
            let rest = rest.split('?').next().unwrap_or_default();
            let next = match rest.strip_prefix('/') {
                None => Some((0, format!("{id}/1"))),
                Some("") => Some((0, "1".to_string())),
                Some(step) => step
                    .parse::<u8>()
                    .ok()
                    .map(|step| (step, step.saturating_add(1).to_string())),
            };
            let location = match next {
                Some((step, next)) if step < redirect.steps => HeaderValue::from_str(&next).ok()?,
                _ => target(&redirect.to)?,
            };
            answer = answer.header(LOCATION, location);
        }
        answer.body(Full::new(Bytes::from(self.body.clone()))).ok()
    }
}

/// The answers set, by payload id. None while the workspace's are not allowed here.
#[must_use]
pub fn answers(store: &WorkspaceStore) -> BTreeMap<String, Answer> {
    store
        .get_kv(ANSWERS_KEY)
        .ok()
        .flatten()
        .and_then(|saved| serde_json::from_str(&saved).ok())
        .unwrap_or_default()
}

/// Set what the payload `id` is answered with; `None` for the plain `ok`.
///
/// # Errors
/// The answer cannot be sent or saved.
pub fn set_answer(
    store: &WorkspaceStore,
    id: &str,
    answer: Option<Answer>,
) -> Result<(), AnswerError> {
    let failed = |e: &dyn std::fmt::Display| AnswerError::Store(e.to_string());
    // Read anew and strictly: answers that cannot be read are not written over.
    let saved = store.get_kv(ANSWERS_KEY).map_err(|e| failed(&e))?;
    let mut all: BTreeMap<String, Answer> = match saved {
        Some(saved) => serde_json::from_str(&saved).map_err(|e| failed(&e))?,
        None => BTreeMap::new(),
    };
    match answer {
        Some(answer) => {
            answer.check()?;
            all.insert(id.to_string(), answer);
        }
        None => {
            all.remove(id);
        }
    }
    all.retain(|id, _| !matches!(store.oast_payload(id), Ok(None)));
    let saved = serde_json::to_string(&all).map_err(|e| failed(&e))?;
    store
        .set_kv(ANSWERS_KEY, &saved, crate::now_ms())
        .map_err(|e| failed(&e))
}

/// The answer to a request for `path`, as it came in.
pub(crate) fn answer_to(store: &WorkspaceStore, path: &str) -> Response<Full<Bytes>> {
    path.strip_prefix("/cb/")
        .and_then(|rest| {
            let (id, rest) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
            answers(store)
                .get(&id.to_ascii_lowercase())?
                .respond(id, rest)
        })
        .unwrap_or_else(|| Response::new(Full::new(Bytes::from_static(b"ok"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{EventBus, OastPayload};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn payload(id: &str) -> OastPayload {
        OastPayload {
            id: id.into(),
            created_at_ms: 1,
            server: String::new(),
            run: String::new(),
            probe_json: String::new(),
            settled: false,
        }
    }

    #[tokio::test]
    async fn a_payload_is_answered_as_set_and_redirected_step_by_step() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let (page, chain) = ("aaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb");
        store.add_oast_payloads(&[payload(page), payload(chain)])?;
        set_answer(
            &store,
            page,
            Some(Answer {
                status: 418,
                headers: [("X-Kind", "tea"), ("X-Kind", "pot")].into_iter().collect(),
                body: "<b>short</b>".into(),
                redirect: None,
            }),
        )?;
        set_answer(
            &store,
            chain,
            Some(Answer {
                status: 307,
                headers: HeaderList::default(),
                body: String::new(),
                redirect: Some(Redirect {
                    to: "gopher://127.0.0.1:6379/_x".into(),
                    steps: 2,
                }),
            }),
        )?;
        let mut catcher =
            crate::start_loopback_oast_catcher("127.0.0.1:0", store.clone(), EventBus::new())
                .await?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let answer = client.get(catcher.callback_url(page)).send().await?;
        assert_eq!(answer.status().as_u16(), 418);
        assert_eq!(answer.headers().get_all("x-kind").iter().count(), 2);
        assert_eq!(answer.text().await?, "<b>short</b>");

        // Followed the way a client does, and from an address with a slash after it as well.
        for end in ["", "/"] {
            let mut at = url::Url::parse(&format!("{}{end}", catcher.callback_url(chain)))?;
            let mut asked = 0;
            let last = loop {
                let answer = client.get(at.clone()).send().await?;
                asked += 1;
                assert_eq!(answer.status().as_u16(), 307);
                let to = answer.headers()["location"].to_str()?.to_string();
                if to.starts_with("gopher:") {
                    break to;
                }
                at = at.join(&to)?;
            };
            assert_eq!((last.as_str(), asked), ("gopher://127.0.0.1:6379/_x", 3));
        }
        // Each step is a callback of the payload.
        assert_eq!(store.oast_counts(&[chain])?[chain].kept, 6);

        // Any other is answered as before.
        let other = client.get(catcher.callback_url("nobody")).send().await?;
        assert_eq!(
            (other.status().as_u16(), other.text().await?.as_str()),
            (200, "ok")
        );
        catcher.shutdown().await;
        Ok(())
    }

    #[test]
    fn an_answer_that_would_break_the_message_is_refused() {
        let answer = |status, name: &str, value: &str, to: Option<&str>| Answer {
            status,
            headers: [(name, value)].into_iter().collect(),
            body: String::new(),
            redirect: to.map(|to| Redirect {
                to: to.into(),
                steps: 0,
            }),
        };
        for refused in [
            answer(99, "X-A", "1", None),
            answer(200, "Content-Length", "9", None),
            answer(200, "X-A", "1\r\nX-B: 2", None),
            answer(200, "X-A", "1", Some("http://a.test/")),
            answer(302, "X-A", "1", Some("http://a.test/\r\nX-B: 2")),
            answer(302, "X-A", "1", Some("")),
        ] {
            assert!(refused.check().is_err(), "{refused:?}");
        }
        assert_eq!(
            answer(302, "X-A", "1", Some("file:///etc/passwd")).check(),
            Ok(())
        );
    }
}
