//! HAR 1.2 import. `log.entries` is read one entry at a time, so a file is never held whole.

use std::fmt;
use std::io::Read;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    Body, Bounded, Exchange, ImportError, ImportLimits, ImportReport, Over, Sink, http_version,
    split_traffic_url,
};
use crate::blobs::BlobStore;
use crate::headers::HeaderList;
use crate::store::{TrafficState, WorkspaceStore};

/// Import the exchanges of a HAR 1.2 document. An entry that is not a whole exchange is counted
/// and listed, never guessed at.
pub fn import_traffic_har<R: Read>(
    reader: R,
    store: &WorkspaceStore,
    blobs: &BlobStore,
    limits: &ImportLimits,
) -> Result<ImportReport, ImportError> {
    let reader = Bounded::new(reader, limits)?;
    let budget = std::rc::Rc::clone(&reader.budget);
    let mut run = Run {
        sink: Sink::new(store, blobs),
        limits,
        budget: &budget,
        entries: 0,
        found_entries: false,
        fatal: None,
    };
    let mut de = serde_json::Deserializer::from_reader(reader);
    let parsed = Level::Root(&mut run)
        .deserialize(&mut de)
        .and_then(|()| de.end());
    if let Some(fatal) = run.fatal {
        return Err(fatal);
    }
    let mut report = run.sink.report;
    match parsed {
        Ok(()) if run.found_entries => {}
        Ok(()) => return Err(ImportError::Format("not a HAR file: no log.entries".into())),
        // The entry limit ends the parse; the report already says so.
        Err(_) if report.stopped.is_some() => {}
        Err(err) => match budget.over.get() {
            Some(Over::File) => {
                return Err(ImportError::TooLarge {
                    limit: limits.max_file_bytes,
                });
            }
            Some(Over::Entry) => {
                report.stopped = Some(format!(
                    "entry {} is larger than any exchange may be",
                    run.entries + 1
                ));
            }
            None if err.is_io() => return Err(ImportError::Io(err.into())),
            None if run.entries == 0 => {
                return Err(ImportError::Format(format!("not a HAR file: {err}")));
            }
            None => {
                report.stopped = Some(format!(
                    "the file is broken after entry {}: {err}",
                    run.entries
                ));
            }
        },
    }
    Ok(report)
}

struct Run<'a> {
    sink: Sink<'a>,
    limits: &'a ImportLimits,
    budget: &'a super::Budget,
    entries: usize,
    found_entries: bool,
    /// The storage failure that ends the parse.
    fatal: Option<ImportError>,
}

/// The containers on the way to the entries: the document, its `log`, and `log.entries`.
enum Level<'r, 'a> {
    Root(&'r mut Run<'a>),
    Log(&'r mut Run<'a>),
    Entries(&'r mut Run<'a>),
}

impl<'de> DeserializeSeed<'de> for Level<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        match self {
            Level::Entries(_) => de.deserialize_seq(self),
            Level::Root(_) | Level::Log(_) => de.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for Level<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Root(_) => "a HAR document object",
            Level::Log(_) => "the log object",
            Level::Entries(_) => "the entries array",
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (wanted, run) = match self {
            Level::Root(run) => ("log", run),
            Level::Log(run) => ("entries", run),
            Level::Entries(_) => return Err(A::Error::custom("entries is not an array")),
        };
        loop {
            run.budget.next_entry();
            let Some(key) = map.next_key::<String>()? else {
                return Ok(());
            };
            if key != wanted {
                map.next_value::<IgnoredAny>()?;
            } else if wanted == "log" {
                map.next_value_seed(Level::Log(run))?;
            } else {
                run.found_entries = true;
                map.next_value_seed(Level::Entries(run))?;
            }
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Level::Entries(run) = self else {
            return Err(A::Error::custom("expected an object"));
        };
        loop {
            run.budget.next_entry();
            if run.entries >= run.limits.max_entries {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok(());
                }
                run.sink.report.stopped = Some(format!(
                    "the file has more than {} entries; the rest were not imported",
                    run.limits.max_entries
                ));
                return Err(A::Error::custom("entry limit"));
            }
            let Some(entry) = seq.next_element::<Box<RawValue>>()? else {
                return Ok(());
            };
            run.entries += 1;
            if let Err(err) = run.sink.add(run.entries, exchange_of(&entry, run.limits)) {
                run.fatal = Some(err);
                return Err(A::Error::custom("storage failure"));
            }
        }
    }
}

/// An entry, as far as it is read: each part is the file's own text until it is asked for, and
/// what an exchange does not hold is skipped without being built.
#[derive(Deserialize)]
struct Entry<'a> {
    #[serde(borrow, rename = "startedDateTime")]
    started: Option<&'a RawValue>,
    #[serde(borrow)]
    request: Option<&'a RawValue>,
    #[serde(borrow)]
    response: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Request<'a> {
    #[serde(borrow)]
    method: Option<&'a RawValue>,
    #[serde(borrow)]
    url: Option<&'a RawValue>,
    #[serde(borrow, rename = "httpVersion")]
    http_version: Option<&'a RawValue>,
    #[serde(borrow)]
    headers: Option<&'a RawValue>,
    #[serde(borrow, rename = "queryString")]
    query: Option<&'a RawValue>,
    #[serde(borrow)]
    cookies: Option<&'a RawValue>,
    #[serde(borrow, rename = "postData")]
    post: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    status: Option<&'a RawValue>,
    #[serde(borrow, rename = "httpVersion")]
    http_version: Option<&'a RawValue>,
    #[serde(borrow)]
    headers: Option<&'a RawValue>,
    #[serde(borrow)]
    cookies: Option<&'a RawValue>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

/// A `postData` or `content` object.
#[derive(Deserialize)]
struct BodyPart<'a> {
    #[serde(borrow)]
    text: Option<&'a RawValue>,
    #[serde(borrow)]
    encoding: Option<&'a RawValue>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

fn object<'a, T: Deserialize<'a>>(value: Option<&'a RawValue>, name: &str) -> Result<T, String> {
    let text = value.ok_or_else(|| format!("missing {name}"))?.get();
    // A derived struct would also read an array, field by field.
    if !text.starts_with('{') {
        return Err(format!("{name} is not an object"));
    }
    serde_json::from_str(text).map_err(|e| format!("{name}: {e}"))
}

fn string(value: Option<&RawValue>, name: &str) -> Result<String, String> {
    let text = value.ok_or_else(|| format!("missing {name}"))?.get();
    serde_json::from_str::<String>(text)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{name} is not a non-empty string"))
}

/// The items of an array, at most `max` of them; `None` when it holds more.
struct AtMost<T> {
    max: usize,
    item: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for AtMost<T> {
    type Value = Option<Vec<T>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<T>()? {
            if items.len() == self.max {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(None);
            }
            items.push(item);
        }
        Ok(Some(items))
    }
}

/// The array `name` holds, refused when it has more than `max` items.
fn list<'a, T: Deserialize<'a>>(
    value: &'a RawValue,
    name: &str,
    max: usize,
) -> Result<Vec<T>, String> {
    let mut de = serde_json::Deserializer::from_str(value.get());
    let visitor = AtMost {
        max,
        item: PhantomData,
    };
    serde::Deserializer::deserialize_seq(&mut de, visitor)
        .map_err(|e| format!("{name}: {e}"))?
        .ok_or_else(|| format!("{name} has more than {max} entries"))
}

/// How many items `name` holds, none of them built; 0 when it is not an array.
fn count(value: Option<&RawValue>, name: &str, max: usize) -> Result<usize, String> {
    match value {
        Some(value) if value.get().starts_with('[') => {
            list::<IgnoredAny>(value, name, max).map(|items| items.len())
        }
        _ => Ok(0),
    }
}

fn exchange_of(entry: &RawValue, limits: &ImportLimits) -> Result<Exchange, String> {
    let entry: Entry = object(Some(entry), "entry")?;
    let started = string(entry.started, "startedDateTime")?;
    let timestamp_ms = epoch_ms(&started)
        .ok_or_else(|| format!("startedDateTime '{started}' is not an ISO 8601 time"))?;
    let request: Request = object(entry.request, "request")?;
    let response: Response = object(entry.response, "response")?;

    let max = limits.max_fields;
    count(request.query, "request.queryString", max)?;
    count(request.cookies, "request.cookies", max)?;
    count(response.cookies, "response.cookies", max)?;
    let method = string(request.method, "request.method")?;
    let url = string(request.url, "request.url")?;
    let (scheme, host, path) = split_traffic_url(&url);
    if host.is_empty() {
        return Err(format!("request.url '{url}' has no host"));
    }
    let status_code = response
        .status
        .and_then(|status| serde_json::from_str::<u16>(status.get()).ok())
        .ok_or("response.status is not a status code")?;
    let version = response
        .http_version
        .or(request.http_version)
        .and_then(|v| serde_json::from_str::<String>(v.get()).ok())
        .map_or_else(String::new, |v| http_version(&v));
    let request_headers = headers_of(request.headers, "request", max)?;
    let response_headers = headers_of(response.headers, "response", max)?;

    let mut notes = Vec::new();
    let mut request_fields_only = false;
    let request_body = match request.post {
        None => Body::empty(),
        Some(post) => {
            let post: BodyPart = object(Some(post), "request.postData")?;
            let params = count(post.params, "request.postData.params", max)?;
            if post.text.is_none() && params > 0 {
                notes.push("request body not stored: the HAR gives only form fields".to_string());
                request_fields_only = true;
            }
            body_of(&post, "request", limits)?
        }
    };
    let response_body = match response.content {
        None => Body::empty(),
        Some(content) => body_of(
            &object(Some(content), "response.content")?,
            "response",
            limits,
        )?,
    };
    Ok(Exchange {
        timestamp_ms,
        method,
        scheme,
        host,
        path,
        status_code,
        http_version: version,
        request_headers,
        response_headers,
        request: request_body,
        request_fields_only,
        response: response_body,
        response_text: None,
        state: TrafficState::Complete,
        notes,
        unknown_zone: None,
    })
}

/// The body of a `postData` or `content` object, as its `encoding` says.
fn body_of(part: &BodyPart, which: &str, limits: &ImportLimits) -> Result<Body, String> {
    let Some(text) = part.text else {
        return Ok(Body::empty());
    };
    let text = serde_json::from_str::<String>(text.get())
        .map_err(|e| format!("{which} body text: {e}"))?;
    let Some(encoding) = part.encoding else {
        return Ok(Body::bounded(text.into_bytes(), limits));
    };
    match serde_json::from_str::<String>(encoding.get()) {
        Ok(e) if e.is_empty() => Ok(Body::bounded(text.into_bytes(), limits)),
        Ok(e) if e.eq_ignore_ascii_case("base64") => {
            Body::from_base64(text.as_bytes(), which, limits)
        }
        _ => Err(format!("{which} body has an unknown encoding {encoding}")),
    }
}

fn headers_of(value: Option<&RawValue>, which: &str, max: usize) -> Result<HeaderList, String> {
    let Some(value) = value else {
        return Ok(HeaderList::default());
    };
    let headers: Vec<Header> = list(value, &format!("{which}.headers"), max)?;
    Ok(headers.into_iter().map(|h| (h.name, h.value)).collect())
}

/// Milliseconds since the epoch of an ISO 8601 date and time with a zone.
fn epoch_ms(text: &str) -> Option<i64> {
    let parsed = OffsetDateTime::parse(text, &Rfc3339).ok().or_else(|| {
        // ISO 8601 also writes the zone as +0700.
        let (head, zone) = text.split_at_checked(text.len().checked_sub(5)?)?;
        let plain = zone.starts_with(['+', '-']) && zone[1..].bytes().all(|b| b.is_ascii_digit());
        plain
            .then(|| format!("{head}{}:{}", &zone[..3], &zone[3..]))
            .and_then(|fixed| OffsetDateTime::parse(&fixed, &Rfc3339).ok())
    })?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}
