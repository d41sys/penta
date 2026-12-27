//! HAR and Burp XML import: what is stored, what is refused, and the bounds both run within.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::{
    BlobStore, ImportError, ImportLimits, ImportReport, TrafficRecord, TrafficScheme, TrafficState,
    TrafficTool, WorkspaceStore, import_burp_items, import_traffic_har, open_import_file,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A workspace ledger and blob store in a directory removed on drop.
pub(crate) struct Ledger {
    dir: PathBuf,
    pub(crate) store: WorkspaceStore,
    pub(crate) blobs: BlobStore,
}

impl Ledger {
    pub(crate) fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir =
            std::env::temp_dir().join(format!("penta-import-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self {
            store: WorkspaceStore::open(dir.join("workspace.sqlite"))?,
            blobs: BlobStore::open(dir.join("blobs"))?,
            dir,
        })
    }

    fn har(&self, text: &str, limits: &ImportLimits) -> Result<ImportReport, ImportError> {
        import_traffic_har(text.as_bytes(), &self.store, &self.blobs, limits)
    }

    fn burp(&self, text: &str, limits: &ImportLimits) -> Result<ImportReport, ImportError> {
        import_burp_items(
            io::Cursor::new(text.as_bytes()),
            &self.store,
            &self.blobs,
            limits,
        )
    }

    /// The stored rows, oldest first.
    fn rows(&self) -> Result<Vec<TrafficRecord>, Box<dyn std::error::Error>> {
        let mut rows = self.store.list_traffic(100)?;
        rows.sort_by_key(|r| r.id);
        Ok(rows)
    }

    fn paths(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        Ok(self.rows()?.into_iter().map(|r| r.path).collect())
    }

    fn body(&self, hash: Option<&String>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(self.blobs.get(hash.ok_or("no body stored")?)?)
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn limits() -> ImportLimits {
    ImportLimits::default()
}

fn entry(path: &str, extra_request: &str, content: &str) -> String {
    format!(
        r#"{{"startedDateTime":"2023-03-04T05:06:07.250Z","request":{{"method":"GET","url":"https://a.test{path}"{extra_request}}},"response":{{"status":200,"content":{content}}}}}"#
    )
}

fn har(entries: &[String]) -> String {
    format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"pages":[],"entries":[{}]}}}}"#,
        entries.join(",")
    )
}

fn ok(path: &str) -> String {
    entry(path, "", r#"{"text":"ok"}"#)
}

#[test]
fn har_times_are_the_files_times() -> TestResult {
    let l = Ledger::new("times")?;
    let at = |time: &str, path: &str| {
        format!(
            r#"{{"startedDateTime":"{time}","request":{{"method":"GET","url":"http://a.test/{path}"}},"response":{{"status":200}}}}"#
        )
    };
    let report = l.har(
        &har(&[
            at("2023-03-04T05:06:07.250Z", "z"),
            at("2023-03-04T12:06:07.250+07:00", "colon"),
            at("2023-03-04T12:06:07.250+0700", "plain"),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (3, 0));
    for row in l.rows()? {
        assert_eq!(row.timestamp_ms, 1_677_906_367_250, "{}", row.path);
        assert_eq!(row.tool, TrafficTool::Import);
    }
    Ok(())
}

#[test]
fn har_base64_bodies_are_decoded_and_bad_base64_is_refused() -> TestResult {
    let l = Ledger::new("b64")?;
    let body = [0u8, 1, 2, 255];
    let post = format!(
        r#","postData":{{"mimeType":"application/octet-stream","encoding":"base64","text":"{}"}}"#,
        STANDARD.encode(body)
    );
    let report = l.har(
        &har(&[
            entry("/good", &post, r#"{"text":"aGVsbG8=","encoding":"base64"}"#),
            entry(
                "/bad-request",
                r#","postData":{"encoding":"base64","text":"not base64!"}"#,
                r#"{"text":"ok"}"#,
            ),
            entry("/bad-response", "", r#"{"text":"***","encoding":"base64"}"#),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (1, 2));
    assert_eq!(report.problems[0].entry, 2);
    assert!(
        report.problems[0]
            .reason
            .contains("request body is not valid Base64")
    );
    assert!(
        report.problems[1]
            .reason
            .contains("response body is not valid Base64")
    );
    let rows = l.rows()?;
    assert_eq!(rows.len(), 1);
    assert_eq!(l.body(rows[0].request_blob_hash.as_ref())?, body);
    assert_eq!(l.body(rows[0].response_blob_hash.as_ref())?, b"hello");
    Ok(())
}

#[test]
fn har_malformed_entries_are_listed_not_skipped() -> TestResult {
    let l = Ledger::new("malformed")?;
    let no_time =
        r#"{"request":{"method":"GET","url":"http://a.test/"},"response":{"status":200}}"#;
    let bad_time = r#"{"startedDateTime":"yesterday","request":{"method":"GET","url":"http://a.test/"},"response":{"status":200}}"#;
    let report = l.har(
        &har(&[
            ok("/first"),
            "17".to_string(),
            r#"{"startedDateTime":"2023-03-04T05:06:07Z","response":{"status":200}}"#.to_string(),
            no_time.to_string(),
            bad_time.to_string(),
            entry("/headers", r#","headers":[{"name":"a"}]"#, "{}"),
            ok("/last"),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (2, 5));
    assert!(report.is_partial());
    let listed: Vec<usize> = report.problems.iter().map(|p| p.entry).collect();
    assert_eq!(listed, [2, 3, 4, 5, 6]);
    assert!(report.problems[2].reason.contains("startedDateTime"));
    assert_eq!(l.paths()?, ["/first", "/last"]);
    Ok(())
}

#[test]
fn a_file_imported_again_adds_nothing_but_repeats_within_it_are_kept() -> TestResult {
    let l = Ledger::new("again")?;
    let file = har(&[ok("/a"), ok("/a"), ok("/b")]);
    assert_eq!(l.har(&file, &limits())?.imported, 3);
    let again = l.har(&file, &limits())?;
    assert_eq!((again.imported, again.duplicates, again.failed), (0, 3, 0));
    assert_eq!(l.rows()?.len(), 3);
    // Purged traffic can be imported again.
    l.store.purge_all_traffic(&l.blobs)?;
    assert_eq!(l.har(&file, &limits())?.imported, 3);
    Ok(())
}

#[test]
fn har_that_breaks_off_keeps_what_it_read_and_says_so() -> TestResult {
    let l = Ledger::new("broken")?;
    let file = format!(r#"{{"log":{{"entries":[{},{{"request":"#, ok("/first"));
    let report = l.har(&file, &limits())?;
    assert_eq!(report.imported, 1);
    assert!(
        report
            .stopped
            .as_deref()
            .is_some_and(|w| w.contains("after entry 1"))
    );
    for not_har in ["not json", "[]", r#"{"log":{}}"#, ""] {
        assert!(
            matches!(l.har(not_har, &limits()), Err(ImportError::Format(_))),
            "{not_har:?}"
        );
    }
    assert_eq!(l.paths()?, ["/first"]);
    Ok(())
}

#[test]
fn har_entry_count_file_size_and_entry_size_are_bounded() -> TestResult {
    let l = Ledger::new("bounds")?;
    let file = har(&[ok("/1"), ok("/2"), ok("/3")]);
    let two = ImportLimits {
        max_entries: 2,
        ..limits()
    };
    let report = l.har(&file, &two)?;
    assert_eq!(report.imported, 2);
    assert!(
        report
            .stopped
            .as_deref()
            .is_some_and(|w| w.contains("more than 2"))
    );
    assert_eq!(l.paths()?, ["/1", "/2"]);

    let small_file = ImportLimits {
        max_file_bytes: 64,
        ..limits()
    };
    assert!(matches!(
        l.har(&file, &small_file),
        Err(ImportError::TooLarge { limit: 64 })
    ));
    let path = l.dir.join("big.har");
    fs::write(&path, &file)?;
    assert!(matches!(
        open_import_file(&path, &small_file),
        Err(ImportError::TooLarge { limit: 64 })
    ));
    assert!(matches!(
        open_import_file(&l.dir, &limits()),
        Err(ImportError::NotAFile)
    ));

    // An entry may take four bodies and 1 MiB of the file, no more.
    let tiny_bodies = ImportLimits {
        max_body_bytes: 16,
        ..limits()
    };
    let huge = "x".repeat(2 * 1024 * 1024);
    let report = l.har(
        &har(&[
            ok("/before"),
            entry("/huge", "", &format!(r#"{{"text":"{huge}"}}"#)),
        ]),
        &tiny_bodies,
    )?;
    assert!(
        report
            .stopped
            .as_deref()
            .is_some_and(|w| w.contains("entry 2 is larger"))
    );
    assert_eq!(l.paths()?, ["/1", "/2", "/before"]);
    Ok(())
}

#[test]
fn a_body_over_the_limit_is_left_out_and_noted() -> TestResult {
    let l = Ledger::new("overcap")?;
    let cap = ImportLimits {
        max_body_bytes: 8,
        ..limits()
    };
    let report = l.har(
        &har(&[
            entry("/plain", "", r#"{"text":"123456789"}"#),
            entry(
                "/b64",
                "",
                &format!(
                    r#"{{"text":"{}","encoding":"base64"}}"#,
                    STANDARD.encode(b"123456789")
                ),
            ),
            entry("/fits", "", r#"{"text":"12345678"}"#),
        ]),
        &cap,
    )?;
    assert_eq!(
        (report.imported, report.failed, report.bodies_not_stored),
        (3, 0, 2)
    );
    let rows = l.rows()?;
    for row in &rows[..2] {
        assert!(row.response_blob_hash.is_none(), "{}", row.path);
        assert!(
            row.state_reason.contains("response body not stored"),
            "{}",
            row.state_reason
        );
    }
    assert_eq!(l.body(rows[2].response_blob_hash.as_ref())?, b"12345678");
    Ok(())
}

#[test]
fn an_entry_that_fails_half_way_leaves_no_row_and_can_be_imported_later() -> TestResult {
    let l = Ledger::new("halfway")?;
    let file = har(&[
        ok("/first"),
        entry(
            "/second",
            r#","postData":{"text":"small request"}"#,
            &format!(r#"{{"text":"{}"}}"#, "r".repeat(200)),
        ),
    ]);
    // The store takes the first response and the second request, then is full.
    let full = l.blobs.clone().with_quota(64);
    let err = import_traffic_har(file.as_bytes(), &l.store, &full, &limits())
        .err()
        .ok_or("a full blob store went unreported")?;
    assert!(
        matches!(err, ImportError::Blob { imported: 1, .. }),
        "{err}"
    );
    assert_eq!(l.paths()?, ["/first"]);

    let report = l.har(&file, &limits())?;
    assert_eq!((report.imported, report.duplicates), (1, 1));
    assert_eq!(l.paths()?, ["/first", "/second"]);
    Ok(())
}

#[test]
fn a_database_failure_rolls_the_whole_entry_back() -> TestResult {
    let l = Ledger::new("dbfail")?;
    let db = rusqlite::Connection::open(l.dir.join("workspace.sqlite"))?;
    // Fails after the row and its search entry were inserted.
    db.execute_batch(
        "CREATE TRIGGER boom BEFORE INSERT ON import_identity WHEN NEW.traffic_id > 1
         BEGIN SELECT RAISE(ABORT, 'boom'); END;",
    )?;
    let file = har(&[ok("/first"), ok("/second")]);
    let err = l.har(&file, &limits()).err().ok_or("no error")?;
    assert!(
        matches!(err, ImportError::Store { imported: 1, .. }),
        "{err}"
    );
    assert_eq!(l.paths()?, ["/first"]);
    let indexed: i64 = db.query_row("SELECT COUNT(*) FROM traffic_fts", [], |r| r.get(0))?;
    assert_eq!(indexed, 1);
    db.execute_batch("DROP TRIGGER boom;")?;
    assert_eq!(l.har(&file, &limits())?.imported, 1);
    Ok(())
}

// ---- Burp --------------------------------------------------------------------------------

fn item(url: &str, request: &[u8], response: &[u8]) -> String {
    format!(
        r#"<item><time>Tue Jan 10 17:00:00 ICT 2023</time><url><![CDATA[{url}]]></url><host ip="10.0.0.1">a.test</host><port>443</port><protocol>https</protocol><method><![CDATA[POST]]></method><path><![CDATA[/]]></path><extension>null</extension><request base64="true"><![CDATA[{}]]></request><status>201</status><responselength>9</responselength><mimetype>JSON</mimetype><response base64="true"><![CDATA[{}]]></response><comment></comment></item>"#,
        STANDARD.encode(request),
        STANDARD.encode(response)
    )
}

fn burp(items: &[String]) -> String {
    format!(
        r#"<?xml version="1.0"?><items burpVersion="2024.1" exportTime="x">{}</items>"#,
        items.concat()
    )
}

const REQUEST: &[u8] =
    b"POST /api/login HTTP/1.1\r\nHost: a.test\r\nX-One: 1\r\nX-One: 2\r\n\r\nuser=alice";
const RESPONSE: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"id\":7}";

#[test]
fn a_burp_export_imports_its_exchanges() -> TestResult {
    let l = Ledger::new("burp")?;
    let plain = r#"<item><time>Tue Jan 10 10:00:00 GMT+01:00 2023</time><url>http://b.test:80/q?a=1&amp;b=2</url><method>GET</method><request base64="false"><![CDATA[GET /q?a=1&b=2 HTTP/1.1
Host: b.test

]]></request><status></status><response base64="true"></response></item>"#;
    let file = burp(&[
        item("https://a.test:443/api/login", REQUEST, RESPONSE),
        plain.to_string(),
    ]);
    let report = l.burp(&file, &limits())?;
    assert_eq!(
        (report.imported, report.failed),
        (2, 0),
        "{:?}",
        report.problems
    );
    assert!(!report.is_partial());

    let rows = l.rows()?;
    let first = &rows[0];
    assert_eq!(first.method, "POST");
    assert_eq!(first.scheme, TrafficScheme::Https);
    assert_eq!(
        (first.host.as_str(), first.path.as_str()),
        ("a.test", "/api/login")
    );
    assert_eq!(first.status_code, 201);
    assert_eq!(first.http_version, "HTTP/1.1");
    // 17:00 ICT is 10:00 UTC.
    assert_eq!(first.timestamp_ms, 1_673_344_800_000);
    assert_eq!(l.body(first.request_blob_hash.as_ref())?, b"user=alice");
    assert_eq!(l.body(first.response_blob_hash.as_ref())?, b"{\"id\":7}");
    let headers = domain::HeaderList::from_json(&first.request_headers_json)?;
    assert_eq!(headers.get_all("x-one").collect::<Vec<_>>(), ["1", "2"]);

    let second = &rows[1];
    assert_eq!(
        (second.host.as_str(), second.path.as_str()),
        ("b.test", "/q?a=1&b=2")
    );
    assert_eq!(second.timestamp_ms, 1_673_341_200_000);
    assert_eq!(second.state, TrafficState::Failed);
    assert!(second.state_reason.contains("no response"));

    let again = l.burp(&file, &limits())?;
    assert_eq!((again.imported, again.duplicates), (0, 2));
    assert_eq!(l.rows()?.len(), 2);
    Ok(())
}

/// A file as Burp Suite's "Save items" writes it, DTD and all.
const BURP_SAVE_ITEMS: &str = include_str!("../fixtures/burp-items.xml");

/// Hands the file out one byte at a time, so every construct crosses a buffer boundary.
struct OneByte<'a>(io::Cursor<&'a [u8]>);

impl io::Read for OneByte<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(1);
        self.0.read(&mut out[..n])
    }
}

impl io::Seek for OneByte<'_> {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

/// A one-item export behind `head` instead of Burp's DTD.
fn behind(head: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>{head}<items>{}</items>"#,
        item("https://a.test/x", REQUEST, RESPONSE)
    )
}

#[test]
fn what_burp_save_items_writes_is_imported_however_it_is_read() -> TestResult {
    let l = Ledger::new("burpreal")?;
    let report = l.burp(BURP_SAVE_ITEMS, &limits())?;
    assert_eq!((report.imported, report.failed), (1, 0), "{report:?}");
    let row = &l.rows()?[0];
    assert_eq!((row.method.as_str(), row.status_code), ("POST", 200));
    assert_eq!(l.body(row.response_blob_hash.as_ref())?, b"{\"id\":7}");

    let l = Ledger::new("burpreal1")?;
    let report = import_burp_items(
        OneByte(io::Cursor::new(BURP_SAVE_ITEMS.as_bytes())),
        &l.store,
        &l.blobs,
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (1, 0), "{report:?}");
    Ok(())
}

#[test]
fn a_dtd_that_only_declares_elements_and_attributes_is_skipped() -> TestResult {
    let padding = "x".repeat(15 * 1024);
    let heads = [
        "<!DOCTYPE items>".to_string(),
        "<!DOCTYPE items []>".to_string(),
        "<!DOCTYPE\r\nitems\t[\r\n]\r\n>".to_string(),
        "<!DOCTYPE items [<!ELEMENT items (item*)><!ELEMENT a (#PCDATA | b)*>\
         <!ELEMENT c ((a, b?) | c+)*><!ELEMENT d EMPTY><!ELEMENT e ANY>\
         <!ATTLIST a k ID #REQUIRED l NMTOKENS #IMPLIED m (x|y) #FIXED 'x'>]>"
            .to_string(),
        // Inert wherever it stands: in a comment, or in a quoted default.
        r#"<!DOCTYPE items [<!-- ]> <!ENTITY a "b"> SYSTEM %p; --><!ATTLIST a k CDATA "]> --> SYSTEM">]>"#
            .to_string(),
        // To XML, `<!-->` opens a comment and does not close it.
        r#"<!DOCTYPE items [<!--> <!ENTITY a "b"> -->]>"#.to_string(),
        format!("<!DOCTYPE items [<!--{padding}-->]>"),
    ];
    for head in &heads {
        let l = Ledger::new("dtdok")?;
        let file = behind(head);
        for report in [
            l.burp(&file, &limits())?,
            import_burp_items(
                OneByte(io::Cursor::new(file.as_bytes())),
                &l.store,
                &l.blobs,
                &limits(),
            )?,
        ] {
            assert_eq!(report.failed, 0, "{head}: {report:?}");
            assert_eq!(report.imported + report.duplicates, 1, "{head}: {report:?}");
        }
    }
    Ok(())
}

#[test]
fn a_default_from_the_dtd_is_never_applied() -> TestResult {
    let l = Ledger::new("dtddefault")?;
    let file = r#"<!DOCTYPE items [<!ATTLIST request base64 (true|false) "true">
        <!ATTLIST url x CDATA "y">]><items><item><time>Tue Jan 10 10:00:00 GMT 2023</time>
        <url>https://a.test/x</url><request>GET /x HTTP/1.1</request></item></items>"#;
    let report = l.burp(file, &limits())?;
    assert_eq!((report.imported, report.failed), (1, 0), "{report:?}");
    assert_eq!(l.rows()?[0].method, "GET");
    Ok(())
}

#[test]
fn any_other_dtd_refuses_the_whole_file() -> TestResult {
    let inside = [
        r#"<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">"#,
        r#"<!ENTITY xxe SYSTEM "file:///etc/passwd">"#,
        r#"<!ENTITY % p SYSTEM "http://127.0.0.1:1/x.dtd">"#,
        "<!NOTATION n SYSTEM \"x\">",
        "%p;",
        "<![INCLUDE[<!ELEMENT a ANY>]]>",
        "<![IGNORE[ ]]>",
        "<?target data?>",
        "<!element items ANY>",
        "<!Entity a \"b\">",
        "<!FOO a>",
        "<!ELEMENT a any>",
        "<!ELEMENT a (b, c | d)>",
        "<!ELEMENT a (#PCDATA | b)>",
        "<!ELEMENT a (%p;)>",
        "<!ATTLIST a b ENTITY #IMPLIED>",
        "<!ATTLIST a b ENTITIES #IMPLIED>",
        "<!ATTLIST a b NOTATION (n) #IMPLIED>",
        "<!ATTLIST a b CDATA \"&xxe;\">",
        "<!ATTLIST a b CDATA \"%p;\">",
        "<!ATTLIST a b CDATA \"<!ENTITY c 'd'>\">",
        "<!ATTLIST a b cdata #IMPLIED>",
        "<!ATTLIST a b CDATA #implied>",
        "<!ATTLIST a b CDATA \"unclosed>",
        "<!-- a -- b -->",
        "<!-- unclosed",
        "<!-- a --!> <!ENTITY a \"b\"> -->",
        "<!-- --> <!ENTITY a \"b\"> <!-- -->",
        "stray",
    ];
    let mut heads: Vec<String> = inside
        .iter()
        .map(|d| format!("<!DOCTYPE items [{d}]>"))
        .collect();
    heads.extend(
        [
            r#"<!DOCTYPE items SYSTEM "http://127.0.0.1:1/evil.dtd">"#,
            r#"<!DOCTYPE items PUBLIC "-//x//y" "http://127.0.0.1:1/evil.dtd">"#,
            r#"<!DOCTYPE items SYSTEM "x" [<!ELEMENT items ANY>]>"#,
            "<!DOCTYPE other []>",
            "<!DOCTYPE Items []>",
            "<!DOCTYPE itemsx []>",
            "<!doctype items []>",
            "<!DocType items []>",
            "<!DOCTYPEitems []>",
            "<!DOCTYPE items [] x>",
            "<!DOCTYPE items []><!DOCTYPE items []>",
        ]
        .map(str::to_string),
    );
    heads.push(format!(
        "<!DOCTYPE items [<!--{}-->]>",
        "x".repeat(16 * 1024)
    ));
    let good = item("https://a.test/1", REQUEST, RESPONSE);
    let mut files: Vec<String> = heads.iter().map(|h| behind(h)).collect();
    // Late: inside the root, after items, after the root.
    files.extend([
        format!("<items><!DOCTYPE items []>{good}</items>"),
        format!("<items>{good}<!DOCTYPE items []>{good}</items>"),
        format!("<items>{good}</items><!DOCTYPE items []>"),
    ]);
    let l = Ledger::new("dtdno")?;
    for file in &files {
        let head: String = file.chars().take(160).collect();
        for result in [
            l.burp(file, &limits()),
            import_burp_items(
                OneByte(io::Cursor::new(file.as_bytes())),
                &l.store,
                &l.blobs,
                &limits(),
            ),
        ] {
            assert!(
                matches!(result, Err(ImportError::Dtd)),
                "{head}: {result:?}"
            );
        }
        assert!(l.rows()?.is_empty(), "{head}");
    }
    Ok(())
}

#[test]
fn an_entity_without_a_dtd_fails_its_item_only() -> TestResult {
    let l = Ledger::new("entity")?;
    let bad = r#"<item><time>Tue Jan 10 10:00:00 GMT 2023</time><url>http://a.test/&xxe;</url><method>GET</method><request base64="false">GET / HTTP/1.1</request></item>"#;
    let report = l.burp(
        &burp(&[
            bad.to_string(),
            item("https://a.test/ok", REQUEST, RESPONSE),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (1, 1));
    assert!(
        report.problems[0].reason.contains("&xxe;"),
        "{:?}",
        report.problems
    );
    assert_eq!(l.paths()?, ["/ok"]);
    Ok(())
}

#[test]
fn burp_items_that_cannot_be_read_are_counted() -> TestResult {
    let l = Ledger::new("burpbad")?;
    let good = item("https://a.test/ok", REQUEST, RESPONSE);
    let bad_base64 = good.replace(&STANDARD.encode(REQUEST), "!!notbase64");
    let no_url = good.replace("https://a.test/ok", "");
    let bad_time = good.replace("Tue Jan 10 17:00:00 ICT 2023", "soon");
    let report = l.burp(&burp(&[bad_base64, no_url, bad_time, good]), &limits())?;
    assert_eq!((report.imported, report.failed), (1, 3));
    assert!(
        report.problems[0]
            .reason
            .contains("request body is not valid Base64")
    );
    assert_eq!(l.paths()?, ["/ok"]);
    Ok(())
}

#[test]
fn burp_bodies_over_the_limit_are_left_out_and_noted() -> TestResult {
    let l = Ledger::new("burpbig")?;
    let cap = ImportLimits {
        max_body_bytes: 9,
        ..limits()
    };
    let report = l.burp(&burp(&[item("https://a.test/x", REQUEST, RESPONSE)]), &cap)?;
    assert_eq!((report.imported, report.bodies_not_stored), (1, 1));
    let row = &l.rows()?[0];
    assert!(row.request_blob_hash.is_none());
    assert!(
        row.state_reason.contains("request body not stored"),
        "{}",
        row.state_reason
    );
    assert_eq!(l.body(row.response_blob_hash.as_ref())?, b"{\"id\":7}");

    // A message far over the limit is not even decoded.
    let mut huge = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    huge.resize(2 * 1024 * 1024, b'a');
    let half = ImportLimits {
        max_body_bytes: 512 * 1024,
        ..limits()
    };
    let report = l.burp(&burp(&[item("https://a.test/huge", REQUEST, &huge)]), &half)?;
    assert_eq!((report.imported, report.bodies_not_stored), (1, 1));
    assert!(l.rows()?[1].response_blob_hash.is_none());
    Ok(())
}

fn gzip_response(body: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(body)?;
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
    out.extend(gz.finish()?);
    Ok(out)
}

#[test]
fn a_compressed_body_is_searchable_and_a_decompression_bomb_is_refused() -> TestResult {
    let l = Ledger::new("bomb")?;
    let normal = gzip_response(b"the needle_in_gzip is here")?;
    let bomb = gzip_response(&vec![0u8; 8 * 1024 * 1024])?;
    let report = l.burp(
        &burp(&[
            item("https://a.test/normal", REQUEST, &normal),
            item("https://a.test/bomb", REQUEST, &bomb),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (1, 1));
    assert!(
        report.problems[0]
            .reason
            .contains("unpacks to more than 200 times")
    );
    assert_eq!(l.paths()?, ["/normal"]);
    assert_eq!(l.store.search_traffic_fts("needle_in_gzip", 10)?.len(), 1);
    Ok(())
}

#[test]
fn burp_item_count_truncation_and_wrong_documents() -> TestResult {
    let l = Ledger::new("burpbounds")?;
    let items = [
        item("https://a.test/1", REQUEST, RESPONSE),
        item("https://a.test/2", REQUEST, RESPONSE),
    ];
    let one = ImportLimits {
        max_entries: 1,
        ..limits()
    };
    let report = l.burp(&burp(&items), &one)?;
    assert_eq!(report.imported, 1);
    assert!(
        report
            .stopped
            .as_deref()
            .is_some_and(|w| w.contains("more than 1"))
    );

    let whole = burp(&items);
    for cut in [whole.len() - "</items>".len(), whole.len() - 40] {
        let report = l.burp(&whole[..cut], &limits())?;
        assert!(report.is_partial(), "cut at {cut}: {report:?}");
    }
    assert_eq!(l.paths()?, ["/1", "/2"]);
    let small = ImportLimits {
        max_file_bytes: 100,
        ..limits()
    };
    assert!(matches!(
        l.burp(&whole, &small),
        Err(ImportError::TooLarge { limit: 100 })
    ));
    for wrong in ["<issues></issues>", "", "{}"] {
        assert!(
            matches!(l.burp(wrong, &limits()), Err(ImportError::Format(_))),
            "{wrong:?}"
        );
    }
    Ok(())
}

#[test]
fn an_entry_with_too_many_headers_or_parameters_fails_alone() -> TestResult {
    let l = Ledger::new("fields")?;
    let two = ImportLimits {
        max_fields: 2,
        ..limits()
    };
    let pairs = r#"[{"name":"a","value":"1"},{"name":"b","value":"2"},{"name":"c","value":"3"}]"#;
    let in_request = |field: &str| entry("/x", &format!(r#","{field}":{pairs}"#), "{}");
    let in_response = |field: &str| {
        format!(
            r#"{{"startedDateTime":"2023-03-04T05:06:07Z","request":{{"method":"GET","url":"https://a.test/y"}},"response":{{"status":200,"{field}":{pairs}}}}}"#
        )
    };
    let report = l.har(
        &har(&[
            in_request("headers"),
            in_request("queryString"),
            in_request("cookies"),
            in_response("headers"),
            in_response("cookies"),
            entry(
                "/form",
                &format!(r#","postData":{{"params":{pairs}}}"#),
                "{}",
            ),
            ok("/kept"),
        ]),
        &two,
    )?;
    assert_eq!((report.imported, report.failed), (1, 6), "{report:?}");
    assert!(
        report
            .problems
            .iter()
            .all(|p| p.reason.contains("more than 2")),
        "{report:?}"
    );
    assert_eq!(l.paths()?, ["/kept"]);

    let many = b"GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3\r\n\r\n";
    let report = l.burp(&burp(&[item("https://a.test/", many, RESPONSE)]), &two)?;
    assert_eq!((report.imported, report.failed), (0, 1), "{report:?}");
    assert!(
        report.problems[0].reason.contains("more than 2"),
        "{report:?}"
    );
    Ok(())
}

#[test]
fn what_a_har_entry_holds_beyond_the_exchange_does_not_stop_the_import() -> TestResult {
    let l = Ledger::new("unknown")?;
    let deep = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
    let report = l.har(
        &har(&[
            entry("/deep", &format!(r#","_x":{deep}"#), "{}"),
            entry("/surrogate", "", r#"{"text":"\ud800"}"#),
            ok("/after"),
        ]),
        &limits(),
    )?;
    assert_eq!((report.imported, report.failed), (2, 1), "{report:?}");
    assert_eq!(l.paths()?, ["/deep", "/after"]);
    Ok(())
}

#[test]
fn a_structural_error_late_in_a_burp_file_keeps_the_report() -> TestResult {
    let l = Ledger::new("late")?;
    let file = format!(
        "<items>{}</items><items>{}</items>",
        item("https://a.test/1", REQUEST, RESPONSE),
        item("https://a.test/2", REQUEST, RESPONSE)
    );
    let report = l.burp(&file, &limits())?;
    assert_eq!(report.imported, 1, "{report:?}");
    assert!(
        report
            .stopped
            .as_deref()
            .is_some_and(|s| s.contains("root")),
        "{report:?}"
    );
    assert_eq!(l.paths()?, ["/1"]);
    Ok(())
}

#[test]
fn an_unknown_time_zone_is_said_once_in_the_report() -> TestResult {
    let l = Ledger::new("zone")?;
    let ist = |url| item(url, REQUEST, RESPONSE).replace(" ICT ", " IST ");
    let report = l.burp(
        &burp(&[ist("https://a.test/1"), ist("https://a.test/2")]),
        &limits(),
    )?;
    assert_eq!(report.imported, 2);
    assert_eq!(report.notes, ["time zone 'IST' unknown: time read as UTC"]);
    Ok(())
}

#[test]
fn a_time_zone_that_is_no_offset_is_read_as_utc_and_reported() -> TestResult {
    let ledger = Ledger::new("zone-offset")?;
    let zones = ["+1é2", "+€1", "GMT+9999", "+2400", "-0060", "+12"];
    let items: String = zones
        .iter()
        .enumerate()
        .map(|(i, zone)| {
            format!(
                "<item><time>Tue Jan 10 10:00:00 {zone} 2023</time><url>https://a.test/{i}</url>\
                 <method>GET</method><request>GET /{i} HTTP/1.1</request></item>"
            )
        })
        .collect();
    let report = ledger.burp(&format!("<items>{items}</items>"), &limits())?;
    assert_eq!(
        (report.imported, report.failed),
        (zones.len(), 0),
        "{report:?}"
    );
    for zone in zones {
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains(&format!("'{zone}'"))),
            "{zone}: {report:?}"
        );
    }
    for row in ledger.rows()? {
        assert_eq!(row.timestamp_ms, 1_673_344_800_000, "{}", row.path);
    }
    Ok(())
}
