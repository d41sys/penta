//! No input makes an import panic: every item and entry of a hostile file ends up in the report.
//! Items and entries are whole ones with one field spoiled, so the storing paths are reached too.

use std::io::{self, Cursor, Read, Seek, Write};

use domain::{
    BlobStore, ImportError, ImportLimits, ImportReport, WorkspaceStore, import_burp_items,
    import_traffic_har,
};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};

use crate::traffic_import::Ledger;

/// Times that are almost right, so that the zone and the date are reached, and anything at all.
fn time() -> impl Strategy<Value = String> {
    let burp = (
        select(vec!["Jan", "Feb", "Dec", "Foo"]),
        prop_oneof![6 => Just("10"), 1 => select(vec!["0", "31", "99", "é"])],
        prop_oneof![6 => Just("10:00:00".to_string()), 1 => "[0-9é-]{0,3}(:[0-9é]{0,3}){0,3}"],
        prop_oneof![
            1 => select(vec!["GMT", "CST", "é"]).prop_map(str::to_string),
            4 => "(GMT)?[+-][0-9é€:]{1,5}",
        ],
        prop_oneof![6 => Just("2023"), 1 => select(vec!["-9999", "9999", "99999999999"])],
    )
        .prop_map(|(m, d, c, z, y)| format!("Tue {m} {d} {c} {z} {y}"));
    let iso = (
        "(2023|0000|9999)-(01|02|12|13)-(01|29|31)",
        "(00|23|24):(00|59):(00|59|60)(\\.[0-9]{1,12})?",
        "(Z|z|é|[+-][0-9é€:]{0,6}|)",
    )
        .prop_map(|(d, c, z)| format!("{d}T{c}{z}"));
    prop_oneof![4 => burp, 3 => iso, 1 => any::<String>()]
}

fn url() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => Just("https://a.test/x".to_string()),
        3 => "(https?|ftp|é)?(://)?(a\\.test|\\[::1\\]|é|)(:(80|443|99999))?(/[a-zé%.?#<>]{0,8})?",
        1 => any::<String>(),
    ]
}

fn headers() -> impl Strategy<Value = Vec<(String, String)>> {
    let name = select(vec![
        "Content-Type",
        "Content-Encoding",
        "Content-Length",
        "é",
        "",
    ]);
    let value = prop_oneof![
        select(vec!["text/html", "gzip", "br", "deflate, gzip", "-1", "é;"])
            .prop_map(str::to_string),
        any::<String>(),
    ];
    proptest::collection::vec((name.prop_map(str::to_string), value), 0..3)
}

/// Bytes of a body: text, a title cut anywhere, or noise a decompressor has to survive.
fn body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "(<html><TITLE ?é*</ti?tle)?.{0,20}".prop_map(String::into_bytes),
        proptest::collection::vec(any::<u8>(), 0..64),
    ]
}

/// An XML text node holding `text`; control characters are left for the parser to meet.
fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;")
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A message as an item's element holds it, from the `>` of the start tag or its attribute.
fn hostile_message() -> impl Strategy<Value = String> {
    let start = prop_oneof![
        Just("GET / HTTP/1.1".to_string()),
        Just("HTTP/1.1 200 OK".to_string()),
        any::<String>(),
    ];
    let spoil = select(vec!["", "!", "=", "é"]);
    (start, headers(), body(), any::<bool>(), spoil).prop_map(
        |(start, headers, body, encoded, spoil)| {
            let raw = message(&start, &headers, &body);
            if encoded {
                format!("base64=\"true\">{}{spoil}", base64(&raw))
            } else {
                format!(">{}", xml(&String::from_utf8_lossy(&raw)))
            }
        },
    )
}

fn message(start: &str, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("{start}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut raw = head.into_bytes();
    raw.extend(body);
    raw
}

fn packed<W: Write>(mut encoder: W, data: &[u8], finish: fn(W) -> io::Result<Vec<u8>>) -> Vec<u8> {
    encoder
        .write_all(data)
        .and_then(|()| finish(encoder))
        .unwrap_or_default()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    packed(encoder, data, flate2::write::GzEncoder::finish)
}

/// A response body and its `Content-Encoding`: plain or really compressed, rarely one that
/// unpacks far past the limit.
fn response_body() -> impl Strategy<Value = (&'static str, Vec<u8>)> {
    let text = "(<title>t</title>)?needle_packed [a-z ]{0,40}".prop_map(String::into_bytes);
    let whole = (text, 0..6_u8).prop_map(|(text, how)| {
        let level = flate2::Compression::default();
        match how {
            0 => ("identity", text),
            1 => ("gzip", gzip(&text)),
            2 => {
                let encoder = flate2::write::ZlibEncoder::new(Vec::new(), level);
                (
                    "deflate",
                    packed(encoder, &text, flate2::write::ZlibEncoder::finish),
                )
            }
            3 => {
                let encoder = flate2::write::DeflateEncoder::new(Vec::new(), level);
                (
                    "deflate",
                    packed(encoder, &text, flate2::write::DeflateEncoder::finish),
                )
            }
            4 => ("gzip, gzip", gzip(&gzip(&text))),
            // "hello" as a brotli stream; there is no brotli writer here.
            _ => ("br", b"\x0b\x02\x80hello\x03".to_vec()),
        }
    });
    prop_oneof![
        30 => whole,
        1 => Just(()).prop_map(|()| ("gzip", gzip(&vec![0; 4 * 1024 * 1024]))),
    ]
}

/// One field of a whole item replaced by a hostile one.
#[derive(Debug, Clone)]
enum Spoil {
    Time(String),
    Url(String),
    Method(String),
    Status(String),
    Request(String),
    Response(String),
    /// Compressed bytes cut short or overwritten.
    Packed(prop::sample::Index, Option<u8>),
}

fn spoil() -> impl Strategy<Value = Option<Spoil>> {
    let status = "[0-9é-]{0,7}";
    let one = prop_oneof![
        time().prop_map(Spoil::Time),
        url().prop_map(Spoil::Url),
        any::<String>().prop_map(Spoil::Method),
        status.prop_map(Spoil::Status),
        hostile_message().prop_map(Spoil::Request),
        hostile_message().prop_map(Spoil::Response),
        (any::<prop::sample::Index>(), any::<Option<u8>>())
            .prop_map(|(at, byte)| Spoil::Packed(at, byte)),
    ];
    proptest::option::weighted(0.6, one)
}

/// Cut `bytes` at `at`, or overwrite the byte there.
fn damage(bytes: &mut Vec<u8>, at: prop::sample::Index, byte: Option<u8>) {
    if bytes.is_empty() {
        return;
    }
    let at = at.index(bytes.len());
    match byte {
        Some(byte) => bytes[at] = byte,
        None => bytes.truncate(at),
    }
}

fn item() -> impl Strategy<Value = String> {
    // The number keeps one item from being another's duplicate.
    (any::<u32>(), response_body(), spoil()).prop_map(|(n, (coding, mut body), spoil)| {
        if let Some(Spoil::Packed(at, byte)) = spoil {
            damage(&mut body, at, byte);
        }
        let mut time = "Tue Jan 10 10:00:00 GMT 2023".to_string();
        let mut url = format!("https://a.test/{n}");
        let mut method = "GET".to_string();
        let mut status = "200".to_string();
        let encoded = |raw: Vec<u8>| format!("base64=\"true\">{}", base64(&raw));
        let mut request = encoded(message("GET / HTTP/1.1", &[], b""));
        let headers = [("Content-Encoding".to_string(), coding.to_string())];
        let mut response = encoded(message("HTTP/1.1 200 OK", &headers, &body));
        match spoil {
            Some(Spoil::Time(v)) => time = v,
            Some(Spoil::Url(v)) => url = v,
            Some(Spoil::Method(v)) => method = v,
            Some(Spoil::Status(v)) => status = v,
            Some(Spoil::Request(v)) => request = v,
            Some(Spoil::Response(v)) => response = v,
            Some(Spoil::Packed(..)) | None => {}
        }
        format!(
            "<item><time>{}</time><url>{}</url><method>{}</method><status>{}</status>\
             <request {request}</request><response {response}</response></item>",
            xml(&time),
            xml(&url),
            xml(&method),
            xml(&status),
        )
    })
}

fn pairs(headers: Vec<(String, String)>) -> Value {
    headers
        .into_iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect()
}

/// A `postData` or `content` object that may be anything.
fn hostile_part() -> impl Strategy<Value = Value> {
    let encoding = select(vec!["", "base64", "é"]);
    (body(), encoding).prop_map(
        |(body, encoding)| json!({"text": String::from_utf8_lossy(&body), "encoding": encoding}),
    )
}

/// The field of a whole entry at this JSON pointer, replaced by a hostile value.
fn har_spoil() -> impl Strategy<Value = Option<(&'static str, Value)>> {
    let at = |field: &'static str| move |value: Value| (field, value);
    let text = |field: &'static str| move |value: String| (field, Value::from(value));
    let one = prop_oneof![
        time().prop_map(text("/startedDateTime")),
        url().prop_map(text("/request/url")),
        any::<String>().prop_map(text("/request/method")),
        any::<String>().prop_map(text("/request/httpVersion")),
        headers().prop_map(pairs).prop_map(at("/request/headers")),
        hostile_part().prop_map(at("/request/postData")),
        any::<i64>()
            .prop_map(Value::from)
            .prop_map(at("/response/status")),
        headers().prop_map(pairs).prop_map(at("/response/headers")),
        hostile_part().prop_map(at("/response/content")),
    ];
    proptest::option::weighted(0.6, one)
}

fn entry() -> impl Strategy<Value = Value> {
    (any::<u32>(), response_body(), har_spoil()).prop_map(|(n, (coding, body), spoil)| {
        let mut entry = json!({
            "startedDateTime": "2023-03-04T05:06:07Z",
            "request": {"method": "POST", "url": format!("https://a.test/{n}"),
                "httpVersion": "HTTP/1.1", "headers": [], "postData": {"text": "a=1"}},
            "response": {"status": 200,
                "headers": [{"name": "Content-Encoding", "value": coding}],
                "content": {"text": base64(&body), "encoding": "base64"}},
        });
        if let Some((field, value)) = spoil
            && let Some(slot) = entry.pointer_mut(field)
        {
            *slot = value;
        }
        entry
    })
}

/// The file with a few bytes overwritten, inserted or cut off.
fn mutated(file: impl Strategy<Value = String>) -> impl Strategy<Value = Vec<u8>> {
    let edit = (any::<prop::sample::Index>(), any::<u8>(), 0..3_u8);
    (file, proptest::collection::vec(edit, 1..6)).prop_map(|(file, edits)| {
        let mut bytes = file.into_bytes();
        for (at, byte, how) in edits {
            if bytes.is_empty() {
                break;
            }
            let at = at.index(bytes.len());
            match how {
                0 => bytes[at] = byte,
                1 => bytes.insert(at, byte),
                _ => bytes.truncate(at),
            }
        }
        bytes
    })
}

/// The DTD Burp Suite writes at the top of its exports.
fn burps_dtd() -> &'static str {
    let file = include_str!("../fixtures/burp-items.xml");
    let start = file.find("<!DOCTYPE").unwrap_or_default();
    &file[start..file.find("]>").map_or(start, |at| at + 2)]
}

fn burp_file(items: &[String]) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n{}\n<items>{}</items>",
        burps_dtd(),
        items.concat()
    )
}

fn har_file(entries: &[Value]) -> String {
    json!({"log": {"version": "1.2", "entries": entries}}).to_string()
}

type Import =
    fn(&[u8], &WorkspaceStore, &BlobStore, &ImportLimits) -> Result<ImportReport, ImportError>;

fn run(
    tag: &str,
    import: Import,
    file: &[u8],
) -> Result<Result<ImportReport, ImportError>, TestCaseError> {
    let fail = |e: &dyn std::fmt::Display| TestCaseError::fail(e.to_string());
    let ledger = Ledger::new(tag).map_err(|e| fail(&e))?;
    match import(file, &ledger.store, &ledger.blobs, &ImportLimits::default()) {
        // Storage works here, so a storage error would be the input's doing.
        Err(e @ (ImportError::Store { .. } | ImportError::Blob { .. })) => Err(fail(&e)),
        other => Ok(other),
    }
}

/// The report of a file that is whole around its hostile items.
fn report_of(tag: &str, import: Import, file: &str) -> Result<ImportReport, TestCaseError> {
    run(tag, import, file.as_bytes())?.map_err(|e| TestCaseError::fail(e.to_string()))
}

fn accounted(report: &ImportReport) -> usize {
    report.imported + report.duplicates + report.failed
}

const BURP: Import =
    |file, store, blobs, limits| import_burp_items(Cursor::new(file), store, blobs, limits);
const HAR: Import = |file, store, blobs, limits| import_traffic_har(file, store, blobs, limits);

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn every_hostile_burp_item_is_in_the_report(items in proptest::collection::vec(item(), 1..5)) {
        let report = report_of("hostile-burp", BURP, &burp_file(&items))?;
        // A character XML cannot hold ends the reading, and the report says where.
        if report.stopped.is_none() {
            prop_assert_eq!(accounted(&report), items.len(), "{:?}", report);
        }
    }

    #[test]
    fn every_hostile_har_entry_is_in_the_report(entries in proptest::collection::vec(entry(), 1..5)) {
        let report = report_of("hostile-har", HAR, &har_file(&entries))?;
        prop_assert_eq!(report.stopped.as_deref(), None);
        prop_assert_eq!(accounted(&report), entries.len(), "{:?}", report);
    }

    #[test]
    fn a_mutated_file_never_panics(
        burp in mutated(proptest::collection::vec(item(), 1..3).prop_map(|i| burp_file(&i))),
        har in mutated(proptest::collection::vec(entry(), 1..3).prop_map(|e| har_file(&e))),
    ) {
        // A broken file may be refused, but not take the process down or upset the store.
        let _ = run("mutated-burp", BURP, &burp)?;
        let _ = run("mutated-har", HAR, &har)?;
    }
}

/// Hands the file out a few bytes at a time.
struct Chunked(Cursor<Vec<u8>>, usize);

impl Read for Chunked {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.1);
        self.0.read(&mut out[..n])
    }
}

impl Seek for Chunked {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

/// Burp's file with `edit` made to its DTD, imported in chunks of `chunk` bytes.
fn with_dtd(
    tag: &str,
    edit: impl FnOnce(&mut Vec<u8>),
    chunk: usize,
    item: &str,
) -> Result<(Result<ImportReport, ImportError>, usize), TestCaseError> {
    let fail = |e: &dyn std::fmt::Display| TestCaseError::fail(e.to_string());
    let mut dtd = burps_dtd().as_bytes().to_vec();
    edit(&mut dtd);
    let mut file = dtd;
    file.extend(format!("\n<items>{item}</items>").into_bytes());
    let ledger = Ledger::new(tag).map_err(|e| fail(&e))?;
    let result = import_burp_items(
        Chunked(Cursor::new(file), chunk),
        &ledger.store,
        &ledger.blobs,
        &ImportLimits::default(),
    );
    let rows = ledger.store.list_traffic(10).map_err(|e| fail(&e))?.len();
    Ok((result, rows))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_dtd_with_something_hostile_in_it_is_never_taken(
        hostile in select(vec![
            "<!ENTITY a \"b\">", "<!ENTITY % a SYSTEM \"x\">", "<!NOTATION n SYSTEM \"x\">",
            " SYSTEM \"x\" ", " PUBLIC \"a\" \"b\" ", "%p;", "<![INCLUDE[", "<?x y?>",
            "<!element a ANY>", "<!DOCTYPE items>",
        ]),
        at in any::<prop::sample::Index>(),
        chunk in 1..40_usize,
    ) {
        // Anywhere after the keyword and up to the closing `>`.
        let insert = |dtd: &mut Vec<u8>| {
            let from = "<!DOCTYPE ".len();
            let at = from + at.index(dtd.len() - from);
            dtd.splice(at..at, hostile.bytes());
        };
        let (result, rows) = with_dtd("dtd-hostile", insert, chunk, "")?;
        prop_assert!(matches!(result, Err(ImportError::Dtd)), "{result:?}");
        prop_assert_eq!(rows, 0);
    }

    #[test]
    fn a_damaged_dtd_never_panics(
        edits in proptest::collection::vec(
            (any::<prop::sample::Index>(), select(b"<>![]()\"'-?%&#|,*; aS\n".to_vec()), 0..3_u8),
            1..6,
        ),
        chunk in 1..40_usize,
        item in item(),
    ) {
        let damaged = |dtd: &mut Vec<u8>| {
            for (at, byte, how) in edits {
                let at = at.index(dtd.len());
                match how {
                    0 => dtd[at] = byte,
                    1 => dtd.insert(at, byte),
                    _ => dtd.truncate(at.max(1)),
                }
            }
        };
        let (result, _) = with_dtd("dtd-damaged", damaged, chunk, &item)?;
        prop_assert!(
            !matches!(result, Err(ImportError::Store { .. } | ImportError::Blob { .. })),
            "{result:?}"
        );
    }
}

/// How many of 600 generated entries, in files of three, one workspace took, and why the
/// others failed.
fn imported_of<T: std::fmt::Debug>(
    ledger: &Ledger,
    import: Import,
    entry: impl Strategy<Value = T>,
    file: fn(&[T]) -> String,
) -> Result<(usize, Vec<String>), TestCaseError> {
    let fail = |e: &dyn std::fmt::Display| TestCaseError::fail(e.to_string());
    let mut runner = TestRunner::deterministic();
    let files = proptest::collection::vec(entry, 3);
    let (mut imported, mut reasons) = (0, Vec::new());
    for _ in 0..200 {
        let entries = files.new_tree(&mut runner).map_err(|e| fail(&e))?.current();
        let file = file(&entries);
        let limits = ImportLimits::default();
        let report =
            import(file.as_bytes(), &ledger.store, &ledger.blobs, &limits).map_err(|e| fail(&e))?;
        imported += report.imported;
        reasons.extend(report.problems.into_iter().map(|p| p.reason));
    }
    Ok((imported, reasons))
}

#[test]
fn most_generated_entries_reach_storage() -> Result<(), TestCaseError> {
    let fail = |e: &dyn std::fmt::Display| TestCaseError::fail(e.to_string());
    let ledger = Ledger::new("reach-har").map_err(|e| fail(&e))?;
    let (har, _) = imported_of(&ledger, HAR, entry(), har_file)?;
    let ledger = Ledger::new("reach-burp").map_err(|e| fail(&e))?;
    let (burp, reasons) = imported_of(&ledger, BURP, item(), burp_file)?;
    eprintln!("imported of 600: HAR {har}, Burp {burp}");
    prop_assert!(har >= 300 && burp >= 300, "HAR {har}, Burp {burp}");
    // Compressed bodies were unpacked, and the expansion limit was met.
    let unpacked = ledger
        .store
        .search_traffic_fts("needle_packed", 1000)
        .map_err(|e| fail(&e))?;
    prop_assert!(unpacked.len() > 100, "{} unpacked", unpacked.len());
    prop_assert!(
        reasons.iter().any(|r| r.contains("unpacks to more than")),
        "no bomb was refused"
    );
    Ok(())
}
