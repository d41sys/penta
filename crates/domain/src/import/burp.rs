//! Burp Suite "Save items" XML import, read one `<item>` at a time. No DTD is interpreted (see
//! [`super::dtd`]) and no entity is expanded beyond XML's five and character references.

use std::io::{Read, Seek};

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use quick_xml::events::{BytesStart, Event};
use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};

use super::{
    Body, Bounded, Exchange, ImportError, ImportLimits, ImportReport, Over, Sink, dtd,
    http_version, split_traffic_url,
};
use crate::blobs::BlobStore;
use crate::headers::HeaderList;
use crate::store::{TrafficScheme, TrafficState, WorkspaceStore};

/// What one `<item>` holds, as text.
#[derive(Default)]
struct Item {
    time: Vec<u8>,
    url: Vec<u8>,
    method: Vec<u8>,
    status: Vec<u8>,
    request: Vec<u8>,
    request_base64: bool,
    response: Vec<u8>,
    response_base64: bool,
    /// Why the item cannot be imported.
    error: Option<String>,
}

impl Item {
    fn field(&mut self, name: &[u8]) -> Option<&mut Vec<u8>> {
        match name {
            b"time" => Some(&mut self.time),
            b"url" => Some(&mut self.url),
            b"method" => Some(&mut self.method),
            b"status" => Some(&mut self.status),
            b"request" => Some(&mut self.request),
            b"response" => Some(&mut self.response),
            _ => None,
        }
    }
}

/// Refuse a file whose DTD is not the one kind taken, wherever in the file it is. The whole
/// file is looked through before anything of it is stored; where it stops being readable XML,
/// the import itself stops too.
fn check_dtd<R: Read>(reader: R, limits: &ImportLimits) -> Result<(), ImportError> {
    let reader = Bounded::new(reader, limits)?;
    let budget = std::rc::Rc::clone(&reader.budget);
    let mut xml = quick_xml::Reader::from_reader(reader);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    // Whether an element or a DTD has been read, after which no DTD may come.
    let mut late = false;
    loop {
        if depth <= 1 {
            budget.next_entry();
        }
        buf.clear();
        // Whether this is a DTD; `buf` then holds it whole, as written.
        let doctype = match xml.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => true,
            Ok(Event::Start(_)) => {
                depth += 1;
                late = true;
                false
            }
            Ok(Event::Empty(_)) => {
                late = true;
                false
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                false
            }
            Ok(Event::Eof) => return Ok(()),
            Ok(_) => false,
            Err(err) => {
                return match (budget.over.get(), err) {
                    (Some(Over::File), _) => Err(ImportError::TooLarge {
                        limit: limits.max_file_bytes,
                    }),
                    // A DTD the parser could not get to the end of.
                    _ if matches!(buf.get(..3), Some([b'<', b'!', b'D' | b'd'])) => {
                        Err(ImportError::Dtd)
                    }
                    (None, quick_xml::Error::Io(e)) => {
                        Err(ImportError::Io(std::io::Error::other(e)))
                    }
                    _ => Ok(()),
                };
            }
        };
        if doctype {
            if late || !dtd::only_declares(&buf) {
                return Err(ImportError::Dtd);
            }
            late = true;
        }
    }
}

/// Import the items of a Burp Suite XML export. A file with a DTD that does more than declare
/// elements and attributes is refused whole.
pub fn import_burp_items<R: Read + Seek>(
    mut reader: R,
    store: &WorkspaceStore,
    blobs: &BlobStore,
    limits: &ImportLimits,
) -> Result<ImportReport, ImportError> {
    let start = reader.stream_position()?;
    check_dtd(&mut reader, limits)?;
    reader.seek(std::io::SeekFrom::Start(start))?;
    let reader = Bounded::new(reader, limits)?;
    let budget = std::rc::Rc::clone(&reader.budget);
    let mut xml = quick_xml::Reader::from_reader(reader);
    xml.config_mut().expand_empty_elements = true;

    let mut sink = Sink::new(store, blobs);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut root = false;
    let mut entries = 0usize;
    let mut item: Option<Item> = None;
    // The field of the item the text belongs to.
    let mut field: Vec<u8> = Vec::new();
    let broken = loop {
        if depth <= 1 {
            budget.next_entry();
        }
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(start)) => {
                match depth {
                    0 if start.name().as_ref() == b"items" && !root => root = true,
                    0 if entries == 0 => return Err(not_burp()),
                    0 => break Some(format!("a second root element after item {entries}")),
                    1 if start.name().as_ref() == b"item" => {
                        if entries >= limits.max_entries {
                            sink.report.stopped = Some(format!(
                                "the file has more than {} items; the rest were not imported",
                                limits.max_entries
                            ));
                            return Ok(sink.report);
                        }
                        entries += 1;
                        item = Some(Item::default());
                    }
                    2 => {
                        field = start.name().as_ref().to_vec();
                        if let Some(item) = item.as_mut() {
                            let base64 = is_base64(&start);
                            match field.as_slice() {
                                b"request" => item.request_base64 = base64,
                                b"response" => item.response_base64 = base64,
                                _ => {}
                            }
                        }
                    }
                    3.. => {
                        if let Some(item) = item.as_mut() {
                            item.error = Some("an element inside a field".to_string());
                        }
                    }
                    _ => {}
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 2 {
                    field.clear();
                } else if depth == 1
                    && let Some(item) = item.take()
                {
                    sink.add(entries, exchange_of(item, limits))?;
                }
            }
            Ok(Event::Text(text)) if depth >= 3 => append(&mut item, &field, &text),
            Ok(Event::CData(text)) if depth >= 3 => append(&mut item, &field, &text),
            Ok(Event::GeneralRef(reference)) => {
                let resolved = match reference.resolve_char_ref() {
                    Ok(Some(c)) => Some(c.to_string()),
                    Ok(None) => reference
                        .decode()
                        .ok()
                        .and_then(|name| quick_xml::escape::resolve_predefined_entity(&name))
                        .map(str::to_string),
                    Err(_) => None,
                };
                match resolved {
                    Some(text) if depth >= 3 => append(&mut item, &field, text.as_bytes()),
                    Some(_) => {}
                    None => {
                        let name = String::from_utf8_lossy(&reference).into_owned();
                        match item.as_mut() {
                            Some(item) => {
                                item.error = Some(format!(
                                    "entity &{name}; is not defined, and Penta expands none"
                                ));
                            }
                            None => break Some(format!("undefined entity &{name};")),
                        }
                    }
                }
            }
            Ok(Event::Eof) => break (depth > 0).then(|| "the file ends early".to_string()),
            Ok(_) => {}
            Err(err) => match budget.over.get() {
                Some(Over::File) => {
                    return Err(ImportError::TooLarge {
                        limit: limits.max_file_bytes,
                    });
                }
                Some(Over::Entry) => {
                    break Some(format!(
                        "item {} is larger than any exchange may be",
                        entries.max(1)
                    ));
                }
                None => match err {
                    quick_xml::Error::Io(e) => {
                        return Err(ImportError::Io(std::io::Error::other(e)));
                    }
                    err => break Some(format!("broken XML: {err}")),
                },
            },
        }
    };
    if !root {
        return Err(not_burp());
    }
    sink.report.stopped = broken;
    Ok(sink.report)
}

fn not_burp() -> ImportError {
    ImportError::Format("not a Burp Suite items export: the root element is not <items>".into())
}

fn is_base64(start: &BytesStart<'_>) -> bool {
    start
        .attributes()
        .flatten()
        .any(|a| a.key.as_ref() == b"base64" && a.value.as_ref() == b"true")
}

fn append(item: &mut Option<Item>, field: &[u8], text: &[u8]) {
    if let Some(into) = item.as_mut().and_then(|i| i.field(field)) {
        into.extend_from_slice(text);
    }
}

/// A raw HTTP message: its start line, headers and body.
struct Message {
    start_line: String,
    headers: HeaderList,
    body: Vec<u8>,
    malformed_headers: usize,
}

fn split_message(mut raw: Vec<u8>, max_fields: usize) -> Result<Message, String> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    let (head_end, body_at) = match (crlf, lf) {
        (Some(c), Some(l)) if l < c => (l, l + 2),
        (Some(c), _) => (c, c + 4),
        (None, Some(l)) => (l, l + 2),
        (None, None) => (raw.len(), raw.len()),
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    raw.drain(..body_at);
    let mut lines = head.lines();
    let start_line = lines.next().unwrap_or_default().to_string();
    let mut headers = HeaderList::default();
    let mut malformed_headers = 0;
    for (i, line) in lines.filter(|l| !l.is_empty()).enumerate() {
        if i == max_fields {
            return Err(format!("a message has more than {max_fields} header lines"));
        }
        match line.split_once(':') {
            Some((name, value)) => headers.push(name, value.trim()),
            None => malformed_headers += 1,
        }
    }
    Ok(Message {
        start_line,
        headers,
        body: raw,
        malformed_headers,
    })
}

/// The bytes of a `<request>` or `<response>`; `Err` of a size when the message is larger than
/// a body and its headers may be.
fn message_of(
    text: Vec<u8>,
    base64: bool,
    which: &str,
    limits: &ImportLimits,
) -> Result<Result<Message, Body>, String> {
    // Headers come on top of the body limit.
    let whole = ImportLimits {
        max_body_bytes: limits.max_body_bytes.saturating_add(1024 * 1024),
        ..*limits
    };
    let raw = if base64 {
        Body::from_base64(text.trim_ascii(), which, &whole)?
    } else {
        Body::bounded(text, &whole)
    };
    Ok(match raw {
        Body::Bytes(bytes) => Ok(split_message(bytes, limits.max_fields)?),
        too_large @ Body::TooLarge { .. } => Err(too_large),
    })
}

fn exchange_of(item: Item, limits: &ImportLimits) -> Result<Exchange, String> {
    if let Some(error) = item.error {
        return Err(error);
    }
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    let url = text(&item.url);
    if url.is_empty() {
        return Err("missing url".to_string());
    }
    let (scheme, mut host, path) = split_traffic_url(&url);
    let default_port = match scheme {
        TrafficScheme::Http => ":80",
        TrafficScheme::Https => ":443",
        TrafficScheme::Unknown => "",
    };
    if !default_port.is_empty()
        && let Some(bare) = host.strip_suffix(default_port)
    {
        host.truncate(bare.len());
    }
    if host.is_empty() {
        return Err(format!("url '{url}' has no host"));
    }
    let time = text(&item.time);
    if time.is_empty() {
        return Err("missing time".to_string());
    }
    let (timestamp_ms, unknown_zone) =
        burp_time(&time).ok_or_else(|| format!("time '{time}' is not a Burp time"))?;
    let mut notes = Vec::new();

    if item.request.is_empty() {
        return Err("missing request".to_string());
    }
    let mut method = text(&item.method);
    let mut version = String::new();
    let (request_headers, request) =
        match message_of(item.request, item.request_base64, "request", limits)? {
            Ok(message) => {
                let mut words = message.start_line.split_whitespace();
                let first = words.next().unwrap_or_default();
                if method.is_empty() {
                    method = first.to_string();
                }
                version = words.next_back().map_or_else(String::new, http_version);
                if message.malformed_headers > 0 {
                    notes.push(format!(
                        "{} request header line(s) without a colon not imported",
                        message.malformed_headers
                    ));
                }
                (message.headers, Body::bounded(message.body, limits))
            }
            Err(body) => (HeaderList::default(), body),
        };
    if method.is_empty() {
        return Err("missing method".to_string());
    }

    let mut status = text(&item.status);
    let mut state = TrafficState::Complete;
    let mut response_text = None;
    let (response_headers, response) = if item.response.is_empty() {
        state = TrafficState::Failed;
        notes.push("no response in the Burp export".to_string());
        (HeaderList::default(), Body::empty())
    } else {
        match message_of(item.response, item.response_base64, "response", limits)? {
            Ok(message) => {
                let mut words = message.start_line.split_whitespace();
                if let Some(v) = words.next().map(http_version).filter(|v| !v.is_empty()) {
                    version = v;
                }
                if status.is_empty() {
                    status = words.next().unwrap_or_default().to_string();
                }
                if message.malformed_headers > 0 {
                    notes.push(format!(
                        "{} response header line(s) without a colon not imported",
                        message.malformed_headers
                    ));
                }
                response_text = unpacked_text(&message.headers, &message.body, limits)?;
                (message.headers, Body::bounded(message.body, limits))
            }
            Err(body) => (HeaderList::default(), body),
        }
    };
    let status_code = if status.is_empty() {
        0
    } else {
        status
            .parse()
            .map_err(|_| format!("status '{status}' is not a status code"))?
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
        request,
        request_fields_only: false,
        response,
        response_text,
        state,
        notes,
        unknown_zone,
    })
}

/// The text of a compressed response body, for the search index; `None` when it is not
/// compressed in a way read here. A body that unpacks past the expansion limit is an error.
fn unpacked_text(
    headers: &HeaderList,
    body: &[u8],
    limits: &ImportLimits,
) -> Result<Option<String>, String> {
    let Some(encoding) = headers.get_joined("content-encoding") else {
        return Ok(None);
    };
    if body.is_empty() || body.len() > limits.max_body_bytes {
        return Ok(None);
    }
    let allowed = body
        .len()
        .saturating_mul(limits.max_expansion_ratio)
        .max(1024 * 1024);
    let keep = limits.max_body_bytes;
    let read = |from: &mut dyn Read| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        from.take(allowed.min(keep) as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        Some(out)
    };
    let mut current: Option<Vec<u8>> = None;
    // Encodings are undone in the reverse of the order they were applied.
    for coding in encoding.rsplit(',').map(str::trim).take(3) {
        let input = current.as_deref().unwrap_or(body);
        let next = match coding.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => read(&mut GzDecoder::new(input)),
            "deflate" => {
                read(&mut ZlibDecoder::new(input)).or_else(|| read(&mut DeflateDecoder::new(input)))
            }
            "br" => read(&mut brotli_decompressor::Decompressor::new(input, 8192)),
            "" | "identity" => continue,
            _ => return Ok(None),
        };
        let Some(mut next) = next else {
            return Ok(None);
        };
        if next.len() > allowed {
            return Err(format!(
                "response body unpacks to more than {} times its size",
                limits.max_expansion_ratio
            ));
        }
        next.truncate(keep);
        current = Some(next);
    }
    Ok(current.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// Burp's time, Java's `Date` form ("Tue Jan 10 10:00:00 GMT 2023"), as epoch milliseconds,
/// with its zone name when that is not one that names a single offset.
fn burp_time(text: &str) -> Option<(i64, Option<String>)> {
    let mut words = text.split_whitespace().skip(1);
    let month = match words.next()? {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    };
    let day = words.next()?.parse().ok()?;
    let mut clock = words.next()?.split(':').map(str::parse::<u8>);
    let (hour, minute, second) = (
        clock.next()?.ok()?,
        clock.next()?.ok()?,
        clock.next()?.ok()?,
    );
    let zone = words.next()?;
    let year = words.next()?.parse().ok()?;
    let (offset_minutes, unknown) = match zone_minutes(zone) {
        Some(minutes) => (minutes, None),
        None => (0, Some(zone.to_string())),
    };
    let at = PrimitiveDateTime::new(
        Date::from_calendar_date(year, month, day).ok()?,
        Time::from_hms(hour, minute, second).ok()?,
    )
    .assume_offset(UtcOffset::from_whole_seconds(offset_minutes * 60).ok()?);
    Some((at.unix_timestamp().checked_mul(1000)?, unknown))
}

/// Minutes east of UTC of a Java zone name. Names used for several offsets (IST, CST) are
/// not listed.
fn zone_minutes(zone: &str) -> Option<i32> {
    let named = [
        ("GMT", 0),
        ("UTC", 0),
        ("Z", 0),
        ("BST", 60),
        ("CET", 60),
        ("CEST", 120),
        ("EET", 120),
        ("EEST", 180),
        ("ICT", 420),
        ("JST", 540),
        ("KST", 540),
        ("AEST", 600),
        ("AEDT", 660),
        ("EDT", -240),
        ("EST", -300),
        ("CDT", -300),
        ("MDT", -360),
        ("MST", -420),
        ("PDT", -420),
        ("PST", -480),
    ];
    if let Some((_, minutes)) = named.iter().find(|(name, _)| *name == zone) {
        return Some(*minutes);
    }
    // GMT+07:00, +0700
    let offset = zone.strip_prefix("GMT").unwrap_or(zone);
    let sign = match offset.chars().next()? {
        '+' => 1,
        '-' => -1,
        _ => return None,
    };
    let digits: String = offset[1..].chars().filter(|c| *c != ':').collect();
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i32 = digits.parse().ok()?;
    let (hours, minutes) = (value / 100, value % 100);
    (hours <= 23 && minutes <= 59).then(|| sign * (hours * 60 + minutes))
}
