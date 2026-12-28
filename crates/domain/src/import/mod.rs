//! Traffic taken in from another tool's file (HAR 1.2, Burp Suite XML).
//!
//! A file is read entry by entry inside fixed bounds ([`ImportLimits`]). Each entry is stored
//! whole or not at all, once however often the file is imported, and what could not be taken is
//! listed in the [`ImportReport`]. A storage failure ends the import with an [`ImportError`].

mod burp;
mod dtd;
mod har;

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::rc::Rc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::blobs::{BlobError, BlobPin, BlobStore, MAX_BODY_BYTES};
use crate::headers::HeaderList;
use crate::store::{
    StoreError, TrafficRecord, TrafficScheme, TrafficState, TrafficTool, WorkspaceStore,
};

pub use burp::import_burp_items;
pub use har::import_traffic_har;

/// How many problems a report lists; [`ImportReport::failed`] counts them all.
const MAX_PROBLEMS: usize = 100;

/// How many notes a report makes about the file.
const MAX_NOTES: usize = 8;

fn unknown_zone_note(zone: &str) -> String {
    let zone: String = zone.chars().take(32).collect();
    format!("time zone '{zone}' unknown: time read as UTC")
}

/// The bounds one import runs within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    /// Largest file read.
    pub max_file_bytes: u64,
    /// Most entries taken from a file; later ones are left and the report says so.
    pub max_entries: usize,
    /// Largest body stored; a larger one is left out and noted on its exchange.
    pub max_body_bytes: usize,
    /// Most headers, query or form parameters, or cookies of one message; an entry with more
    /// is not imported.
    pub max_fields: usize,
    /// How many times its own size a compressed body may unpack to (1 MiB is always allowed).
    pub max_expansion_ratio: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_entries: 100_000,
            max_body_bytes: MAX_BODY_BYTES,
            max_fields: 10_000,
            max_expansion_ratio: 200,
        }
    }
}

impl ImportLimits {
    /// Most bytes of the file one entry may take: two bodies in Base64 or JSON escapes, and
    /// room for the headers.
    fn max_entry_bytes(&self) -> u64 {
        (self.max_body_bytes as u64)
            .saturating_mul(4)
            .saturating_add(1024 * 1024)
    }
}

/// Why the file as a whole was refused or its import ended.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("cannot read the file: {0}")]
    Io(#[from] io::Error),
    #[error("not a regular file")]
    NotAFile,
    #[error("the file is larger than the {limit} bytes an import reads")]
    TooLarge { limit: u64 },
    #[error(
        "the file has a DTD (<!DOCTYPE>) Penta does not take: only one, above <items>, named \
         items, no larger than {} KiB, that declares elements and attributes and nothing else \
         (no entity, notation, SYSTEM, PUBLIC or % reference), as Burp Suite writes it",
        dtd::MAX_DTD_BYTES / 1024
    )]
    Dtd,
    #[error("{0}")]
    Format(String),
    #[error("import stopped after {imported} exchange(s): {source}")]
    Store { imported: usize, source: StoreError },
    #[error("import stopped after {imported} exchange(s): a body could not be stored: {source}")]
    Blob { imported: usize, source: BlobError },
}

/// An entry that was not imported, or was imported without a part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportProblem {
    /// Position in the file, from 1.
    pub entry: usize,
    pub reason: String,
}

/// What an import did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: usize,
    /// Entries already stored by an earlier import, left as they were.
    pub duplicates: usize,
    /// Entries not imported.
    pub failed: usize,
    /// Bodies left out of their exchange because they are over the size limit.
    pub bodies_not_stored: usize,
    /// The first of the failures and left-out bodies.
    pub problems: Vec<ImportProblem>,
    /// What is true of the imported exchanges that the operator should know, each said once.
    pub notes: Vec<String>,
    /// Why the rest of the file was not read.
    pub stopped: Option<String>,
}

impl ImportReport {
    /// Whether something in the file was not imported.
    #[must_use]
    pub fn is_partial(&self) -> bool {
        self.failed > 0 || self.stopped.is_some()
    }

    fn note(&mut self, entry: usize, reason: String) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(ImportProblem { entry, reason });
        }
    }

    fn fail(&mut self, entry: usize, reason: String) {
        self.failed += 1;
        self.note(entry, reason);
    }
}

impl fmt::Display for ImportReport {
    /// The counts on one line, then why the file was not read to its end.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} imported, {} already imported, {} failed, {} body(ies) not stored",
            self.imported, self.duplicates, self.failed, self.bodies_not_stored
        )?;
        if let Some(why) = &self.stopped {
            write!(f, "; stopped: {why}")?;
        }
        Ok(())
    }
}

/// Open a file to import: a regular file no larger than the limit.
pub fn open_import_file(path: &Path, limits: &ImportLimits) -> Result<File, ImportError> {
    // Looked at before the open, which on a FIFO would wait for a writer.
    if !std::fs::metadata(path)?.is_file() {
        return Err(ImportError::NotAFile);
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ImportError::NotAFile);
    }
    if meta.len() > limits.max_file_bytes {
        return Err(ImportError::TooLarge {
            limit: limits.max_file_bytes,
        });
    }
    Ok(file)
}

/// Whether `file` is XML (a Burp items export) and not JSON (HAR, a Burp options file), by its
/// first character.
pub fn is_xml_file(file: &Path, limits: &ImportLimits) -> Result<bool, ImportError> {
    let mut head = [0u8; 512];
    let n = open_import_file(file, limits)?.read(&mut head)?;
    let first = head[..n]
        .iter()
        .find(|b| !b.is_ascii_whitespace() && !matches!(b, 0xef | 0xbb | 0xbf));
    Ok(first == Some(&b'<'))
}

/// Which bound a read ran into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    File,
    Entry,
}

/// What a [`Bounded`] reader may still read, shared with the parser that drives it.
#[derive(Debug)]
struct Budget {
    file_left: Cell<u64>,
    entry_left: Cell<u64>,
    entry_max: u64,
    over: Cell<Option<Over>>,
}

impl Budget {
    fn next_entry(&self) {
        self.entry_left.set(self.entry_max);
    }
}

/// A reader that fails once the file, or the entry being read, is larger than allowed.
struct Bounded<R> {
    inner: BufReader<R>,
    budget: Rc<Budget>,
}

impl<R: Read> Bounded<R> {
    /// `reader` without a leading UTF-8 byte order mark, inside `limits`.
    fn new(reader: R, limits: &ImportLimits) -> io::Result<Self> {
        let budget = Rc::new(Budget {
            file_left: Cell::new(limits.max_file_bytes),
            entry_left: Cell::new(limits.max_entry_bytes()),
            entry_max: limits.max_entry_bytes(),
            over: Cell::new(None),
        });
        let mut inner = BufReader::with_capacity(64 * 1024, reader);
        if inner.fill_buf()?.starts_with(b"\xef\xbb\xbf") {
            inner.consume(3);
        }
        Ok(Self { inner, budget })
    }
}

impl<R: Read> BufRead for Bounded<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let file = self.budget.file_left.get();
        let entry = self.budget.entry_left.get();
        let buf = self.inner.fill_buf()?;
        let cap = usize::try_from(file.min(entry)).unwrap_or(usize::MAX);
        if cap == 0 && !buf.is_empty() {
            let over = if file == 0 { Over::File } else { Over::Entry };
            self.budget.over.set(Some(over));
            return Err(io::Error::other("import size limit reached"));
        }
        Ok(&buf[..buf.len().min(cap)])
    }

    fn consume(&mut self, amt: usize) {
        let used = amt as u64;
        let budget = &self.budget;
        budget
            .file_left
            .set(budget.file_left.get().saturating_sub(used));
        budget
            .entry_left
            .set(budget.entry_left.get().saturating_sub(used));
        self.inner.consume(amt);
    }
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let buf = self.fill_buf()?;
        let n = buf.len().min(out.len());
        out[..n].copy_from_slice(&buf[..n]);
        self.consume(n);
        Ok(n)
    }
}

/// A message body of an entry.
enum Body {
    Bytes(Vec<u8>),
    /// Over the body limit, so never decoded: its size and a digest of its text in the file.
    TooLarge {
        size: usize,
        limit: usize,
        digest: blake3::Hash,
    },
}

impl Body {
    fn empty() -> Self {
        Self::Bytes(Vec::new())
    }

    /// `bytes`, or their size and digest when they are over the limit.
    fn bounded(bytes: Vec<u8>, limits: &ImportLimits) -> Self {
        if bytes.len() > limits.max_body_bytes {
            Self::TooLarge {
                size: bytes.len(),
                limit: limits.max_body_bytes,
                digest: blake3::hash(&bytes),
            }
        } else {
            Self::Bytes(bytes)
        }
    }

    /// The bytes `text` stands for in Base64. Text that is not Base64 is an error, never taken
    /// as the body itself.
    fn from_base64(text: &[u8], which: &str, limits: &ImportLimits) -> Result<Self, String> {
        use base64::Engine;
        let padding = text.iter().rev().take_while(|&&b| b == b'=').count();
        let size = (text.len() / 4 * 3).saturating_sub(padding);
        if size > limits.max_body_bytes {
            return Ok(Self::TooLarge {
                size,
                limit: limits.max_body_bytes,
                digest: blake3::hash(text),
            });
        }
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map(Self::Bytes)
            .map_err(|e| format!("{which} body is not valid Base64: {e}"))
    }

    fn digest(&self) -> blake3::Hash {
        match self {
            Self::Bytes(bytes) => blake3::hash(bytes),
            Self::TooLarge { digest, .. } => *digest,
        }
    }
}

/// One exchange read from a file, not yet stored.
struct Exchange {
    timestamp_ms: i64,
    method: String,
    scheme: TrafficScheme,
    host: String,
    path: String,
    status_code: u16,
    http_version: String,
    request_headers: HeaderList,
    response_headers: HeaderList,
    request: Body,
    /// The file gave the request body only as form fields, so its bytes are not known.
    request_fields_only: bool,
    response: Body,
    /// The response body as text for the search index, when it differs from the stored bytes
    /// (unpacked).
    response_text: Option<String>,
    state: TrafficState,
    /// What the entry lacked, kept as the exchange's state reason.
    notes: Vec<String>,
    /// The time zone name of the entry that names no one offset, so its time was read as UTC.
    unknown_zone: Option<String>,
}

/// Where the entries of one file go.
struct Sink<'a> {
    store: &'a WorkspaceStore,
    blobs: &'a BlobStore,
    /// How often each content was seen in this file: the same exchange twice in one file is
    /// two exchanges, the same file imported twice is not.
    seen: HashMap<[u8; 32], u32>,
    report: ImportReport,
}

impl<'a> Sink<'a> {
    fn new(store: &'a WorkspaceStore, blobs: &'a BlobStore) -> Self {
        Self {
            store,
            blobs,
            seen: HashMap::new(),
            report: ImportReport::default(),
        }
    }

    /// Store entry number `entry`, or count why it cannot be.
    fn add(&mut self, entry: usize, read: Result<Exchange, String>) -> Result<(), ImportError> {
        let mut exchange = match read {
            Ok(exchange) => exchange,
            Err(reason) => {
                self.report.fail(entry, reason);
                return Ok(());
            }
        };
        if let Some(zone) = exchange.unknown_zone.take() {
            let said = unknown_zone_note(&zone);
            if self.report.notes.len() < MAX_NOTES && !self.report.notes.contains(&said) {
                self.report.notes.push(said.clone());
            }
            exchange.notes.insert(0, said);
        }
        let key = self.identity(&exchange);
        let imported = self.report.imported;
        // Held until the row naming the bodies is stored.
        let pin = crate::blobs::pin();
        let mut unstored = Vec::new();
        let blobs = self.blobs;
        let mut put = |which: &str, body: &Body| {
            put_body(blobs, which, body, &pin, &mut unstored)
                .map_err(|source| ImportError::Blob { imported, source })
        };
        let request_blob_hash = put("request", &exchange.request)?;
        let response_blob_hash = put("response", &exchange.response)?;

        let request_text = match &exchange.request {
            Body::Bytes(bytes) => String::from_utf8_lossy(bytes),
            Body::TooLarge { .. } => "".into(),
        };
        let response_text = match (&exchange.response_text, &exchange.response) {
            (Some(text), _) => text.as_str().into(),
            (None, Body::Bytes(bytes)) => String::from_utf8_lossy(bytes),
            (None, Body::TooLarge { .. }) => "".into(),
        };
        let mut notes = std::mem::take(&mut exchange.notes);
        notes.extend(unstored.iter().cloned());
        let request_body_missing = exchange.request_fields_only
            || (request_blob_hash.is_none()
                && !matches!(&exchange.request, Body::Bytes(bytes) if bytes.is_empty()));
        let record = TrafficRecord {
            id: 0,
            timestamp_ms: exchange.timestamp_ms,
            method: exchange.method,
            host: exchange.host,
            path: exchange.path,
            status_code: exchange.status_code,
            request_blob_hash,
            response_blob_hash,
            request_headers_json: exchange.request_headers.to_json(),
            response_headers_json: exchange.response_headers.to_json(),
            scheme: exchange.scheme,
            tool: TrafficTool::Import,
            http_version: exchange.http_version,
            state: exchange.state,
            state_reason: notes.join("; "),
            request_body_missing,
        };
        let stored = self
            .store
            .record_imported_traffic(&key, &record, &request_text, &response_text)
            .map_err(|source| ImportError::Store { imported, source })?;
        drop(pin);
        if stored {
            self.report.imported += 1;
            self.report.bodies_not_stored += unstored.len();
            for reason in unstored {
                self.report.note(entry, reason);
            }
        } else {
            self.report.duplicates += 1;
        }
        Ok(())
    }

    /// The duplicate identity of an exchange: a digest of its time, method, URL, status,
    /// headers and bodies, and which occurrence of those in this file it is.
    fn identity(&mut self, exchange: &Exchange) -> String {
        let mut hasher = blake3::Hasher::new();
        let mut field = |bytes: &[u8]| {
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        };
        field(&exchange.timestamp_ms.to_le_bytes());
        field(exchange.method.as_bytes());
        field(exchange.scheme.as_http_str().unwrap_or_default().as_bytes());
        field(exchange.host.as_bytes());
        field(exchange.path.as_bytes());
        field(&exchange.status_code.to_le_bytes());
        field(exchange.request_headers.to_json().as_bytes());
        field(exchange.response_headers.to_json().as_bytes());
        field(exchange.request.digest().as_bytes());
        field(exchange.response.digest().as_bytes());
        let digest = hasher.finalize();
        let nth = self.seen.entry(*digest.as_bytes()).or_insert(0);
        *nth += 1;
        format!("{}:{nth}", digest.to_hex())
    }
}

/// Store one body of an entry; `None` when it is empty or too large to store, which `unstored`
/// then says.
fn put_body(
    blobs: &BlobStore,
    which: &str,
    body: &Body,
    pin: &BlobPin,
    unstored: &mut Vec<String>,
) -> Result<Option<String>, BlobError> {
    let stored = match body {
        Body::Bytes(bytes) if bytes.is_empty() => return Ok(None),
        Body::Bytes(bytes) => blobs.put(bytes, pin),
        &Body::TooLarge { size, limit, .. } => Err(BlobError::TooLarge { size, limit }),
    };
    match stored {
        Ok(hash) => Ok(Some(hash)),
        Err(err @ BlobError::TooLarge { .. }) => {
            unstored.push(format!("{which} body not stored: {err}"));
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Normalise an HTTP version token ("HTTP/1.1", "h2", "HTTP/2.0", ...) to the History form;
/// "" when unrecognised.
fn http_version(raw: &str) -> String {
    let raw = raw.trim();
    let known = [
        ("h2", "HTTP/2"),
        ("http/2", "HTTP/2"),
        ("http/2.0", "HTTP/2"),
        ("http/1.1", "HTTP/1.1"),
        ("http/1.0", "HTTP/1.0"),
    ];
    known
        .iter()
        .find(|(name, _)| raw.eq_ignore_ascii_case(name))
        .map_or_else(String::new, |(_, form)| (*form).to_string())
}

fn split_traffic_url(raw: &str) -> (TrafficScheme, String, String) {
    let (prefix, rest) = raw.split_once("://").unwrap_or(("", raw));
    let scheme = TrafficScheme::from_scheme(prefix);
    let without_scheme = if scheme == TrafficScheme::Unknown {
        raw
    } else {
        rest
    };
    match without_scheme.find('/') {
        Some(idx) => (
            scheme,
            without_scheme[..idx].to_string(),
            without_scheme[idx..].to_string(),
        ),
        None => (scheme, without_scheme.to_string(), "/".to_string()),
    }
}
