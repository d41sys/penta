//! Test points in every kind of request body, and what stays as it was around the tested one.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditReport, AuditRequest, CheckId, InsertionKind, InsertionPoint, inject,
    insertion_points, run_active_audit, target_value_spans,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::may_sign_out_or_destroy;
use proxy::scan_report::UntestedReason;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The declared length and the bytes of every body received.
type Seen = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

async fn recording_app() -> Result<(SocketAddr, Seen), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Seen::default();
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let kept = Arc::clone(&kept);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let kept = Arc::clone(&kept);
                    async move {
                        let declared = req
                            .headers()
                            .get("content-length")
                            .and_then(|v| v.to_str().ok()?.parse().ok())
                            .unwrap_or(0);
                        if let Ok(body) = req.into_body().collect().await
                            && let Ok(mut kept) = kept.lock()
                        {
                            kept.push((declared, body.to_bytes().to_vec()));
                        }
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, seen))
}

fn post(url: &str, content_type: &str, body: impl Into<Vec<u8>>) -> AuditRequest {
    let body = body.into();
    AuditRequest {
        method: "POST".into(),
        url: url.into(),
        headers: HeaderList::from_iter([
            ("Content-Type", content_type.to_string()),
            ("Content-Length", body.len().to_string()),
        ]),
        body,
    }
}

async fn xss_audit(request: AuditRequest) -> Result<AuditReport, Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let config = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    Ok(run_active_audit(&[request], &config, ctx, &AttackControl::default(), |_| {}).await)
}

fn named<'a>(points: &'a [InsertionPoint], name: &str) -> &'a InsertionPoint {
    points
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no point {name} in {points:?}"))
}

fn text(request: Option<AuditRequest>) -> String {
    String::from_utf8(request.expect("the value can be carried there").body).expect("text")
}

const BOUNDARY: &str = "XyZ";

fn upload(title: &[u8], file_name: &[u8], file: &[u8]) -> Vec<u8> {
    [
        b"--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n".as_slice(),
        title,
        b"\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"",
        file_name,
        b"\"\r\nContent-Type: application/octet-stream\r\n\r\n",
        file,
        b"\r\n--XyZ--\r\n",
    ]
    .concat()
}

/// Every byte value, line breaks, dashes and the start of a delimiter among them.
fn binary() -> Vec<u8> {
    let mut file: Vec<u8> = (0..=255).collect();
    file.extend_from_slice(b"\r\n--Xy\r\n\0\r\n\r\n");
    file
}

#[tokio::test]
async fn an_upload_is_replayed_byte_for_byte_but_for_the_tested_value() -> TestResult {
    let (addr, seen) = recording_app().await?;
    let original = upload(b"hello", b"a.bin", &binary());
    let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
    xss_audit(post(
        &format!("http://{addr}/up"),
        &content_type,
        original.clone(),
    ))
    .await?;
    let seen = seen.lock().map_err(|_| "poisoned")?;

    let binary = binary();
    let (mut title, mut file_name, mut content) = (0, 0, 0);
    for (declared, body) in seen.iter() {
        assert_eq!(*declared, body.len());
        if *body == original {
            continue;
        }
        // The body is the original with exactly one of its three values replaced.
        let changed = |before: &[u8], after: &[u8]| {
            body.starts_with(before)
                && body.ends_with(after)
                && body.len() >= before.len() + after.len()
        };
        let around = |value: &[u8]| {
            let at = original
                .windows(value.len())
                .position(|w| w == value)
                .expect("the value is in the original");
            changed(&original[..at], &original[at + value.len()..])
        };
        if around(b"hello") {
            title += 1;
        } else if around(b"a.bin") {
            file_name += 1;
        } else if around(&binary) {
            content += 1;
        } else {
            panic!("more than one value changed: {}", body.escape_ascii());
        }
    }
    assert!(
        title > 0 && file_name > 0 && content > 0,
        "{title} {file_name} {content}"
    );
    Ok(())
}

#[test]
fn a_value_cannot_break_the_framing_of_a_multipart_body() {
    let request = post(
        "http://t/up",
        "multipart/form-data; boundary=XyZ",
        upload(b"hello", b"a.bin", b"data"),
    );
    let points = insertion_points(&request, &[], 100);
    let kinds: Vec<_> = points
        .iter()
        .filter(|p| p.kind == InsertionKind::Multipart)
        .map(|p| (p.name.as_str(), p.base_value.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [("title", "hello"), ("f", "data"), ("f (filename)", "a.bin")]
    );
    assert!(inject(&request, named(&points, "title"), "x\r\n--XyZ--").is_none());

    let renamed = inject(&request, named(&points, "f (filename)"), "a\"\r\nX: 1")
        .expect("a file name is encoded");
    assert_eq!(
        renamed.headers.get("content-length"),
        Some(renamed.body.len().to_string().as_str())
    );
    assert_eq!(
        renamed.body,
        upload(b"hello", b"a%22%0D%0AX: 1", b"data"),
        "quote and line break do not leave the file name"
    );
}

#[test]
fn xml_text_and_attributes_are_points_and_stay_well_formed() {
    let request = post(
        "http://t/x",
        "text/xml",
        "<?xml version=\"1.0\"?><o xmlns=\"urn:x\" id=\"7\"><item>pen</item><item><![CDATA[ink]]></item></o>",
    );
    let points = insertion_points(&request, &[], 100);
    let names: Vec<_> = points
        .iter()
        .filter(|p| p.kind == InsertionKind::Xml)
        .map(|p| (p.name.as_str(), p.base_value.as_str()))
        .collect();
    assert_eq!(
        names,
        [("/o/@id", "7"), ("/o/item", "pen"), ("/o/item[2]", "ink")]
    );
    assert_eq!(
        text(inject(&request, named(&points, "/o/@id"), "\"><a")),
        "<?xml version=\"1.0\"?><o xmlns=\"urn:x\" id=\"&quot;&gt;&lt;a\"><item>pen</item><item><![CDATA[ink]]></item></o>"
    );
}

#[test]
fn a_second_text_and_an_element_called_text_are_two_places() {
    let request = post(
        "http://t/x",
        "text/xml",
        "<p>a<text>1</text>b<text>2</text></p>",
    );
    let points = insertion_points(&request, &[], 100);
    let named_so: Vec<_> = points
        .iter()
        .filter(|p| p.kind == InsertionKind::Xml)
        .map(|p| (p.name.as_str(), p.base_value.as_str()))
        .collect();
    assert_eq!(
        named_so,
        [
            ("/p", "a"),
            ("/p/text", "1"),
            ("/p/#text[2]", "b"),
            ("/p/text[2]", "2")
        ]
    );
    for (name, expected) in [
        ("/p/#text[2]", "<p>a<text>1</text>Z<text>2</text></p>"),
        ("/p/text[2]", "<p>a<text>1</text>b<text>Z</text></p>"),
    ] {
        assert_eq!(text(inject(&request, named(&points, name), "Z")), expected);
    }
}

#[test]
fn json_keeps_its_types_where_nothing_was_put() {
    let body = r#"{"n":5,"ok":true,"deep":{"s":"a"}}"#;
    let request = post("http://t/j", "application/json", body);
    let points = insertion_points(&request, &[], 100);
    assert_eq!(
        text(inject(&request, named(&points, "/deep/s"), "z\"")),
        r#"{"n":5,"ok":true,"deep":{"s":"z\""}}"#
    );
    assert_eq!(
        text(inject(&request, named(&points, "/n"), "5 OR 1=1")),
        r#"{"n":"5 OR 1=1","ok":true,"deep":{"s":"a"}}"#
    );
    assert_eq!(
        text(inject(&request, named(&points, "/n"), "6")),
        r#"{"n":6,"ok":true,"deep":{"s":"a"}}"#
    );
}

#[test]
fn json_in_a_form_value_is_tested_inside() {
    let request = post(
        "http://t/f",
        "application/x-www-form-urlencoded",
        "a=1&q=%7B%22id%22%3A5%2C%22tag%22%3A%22x%22%7D",
    );
    let points = insertion_points(&request, &[], 100);
    let inner = named(&points, "q:/tag");
    assert_eq!(inner.base_value, "x");
    let sent = text(inject(&request, inner, "a&b\"c"));
    let value = url::form_urlencoded::parse(sent.as_bytes())
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned());
    assert_eq!(value.as_deref(), Some(r#"{"id":5,"tag":"a&b\"c"}"#));
    assert!(sent.starts_with("a=1&q="), "{sent}");
}

#[tokio::test]
async fn what_cannot_be_read_for_places_is_counted_as_untested() -> TestResult {
    let (addr, _) = recording_app().await?;
    let url = format!("http://{addr}/");
    let mut coded = post(&url, "application/x-www-form-urlencoded", "a=1");
    coded.headers.set("Content-Encoding", "br-unknown");
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    for request in [
        coded,
        post(&url, "application/json", "{\"a\":"),
        post(&url, "application/json", deep),
        post(&url, "multipart/form-data; boundary=B", "no delimiter"),
        post(&url, "text/xml", "<a>1</a><b"),
        post(&url, "application/json", "{\"a\":\"\\udc00\"}"),
        post(&url, "application/json", "{\"\\udc00\":{\"a\":1},\"b\":2}"),
        post(
            &url,
            "application/json",
            b"{\"a\":\"\xe9\",\"b\":2}".to_vec(),
        ),
        post(
            &url,
            "multipart/form-data; boundary=B",
            "--B\r\nContent-Disposition: form-data\r\n\r\nv\r\n--B--\r\n",
        ),
    ] {
        let said = format!("{request:?}");
        let report = xss_audit(request).await?;
        assert_eq!(
            report.untested.count(UntestedReason::Unreadable),
            1,
            "{said}"
        );
    }
    Ok(())
}

#[test]
fn a_body_still_coded_gets_no_places() {
    let mut request = post(
        "http://lab.test/",
        "application/x-www-form-urlencoded",
        "a=1",
    );
    assert_eq!(insertion_points(&request, &[], 10).len(), 1);
    request.headers.set("Content-Encoding", "identity");
    assert_eq!(insertion_points(&request, &[], 10).len(), 1);
    request.headers.set("Content-Encoding", "gzip");
    assert!(insertion_points(&request, &[], 10).is_empty());
}

#[test]
fn multipart_parameters_may_be_bare_words() {
    let body = "--B\r\nContent-Disposition: form-data; name=file; filename=a.txt\r\n\r\nv\r\n\
                --B\r\nContent-Disposition: form-data; name=other; filename=\"b c\"\r\n\r\nw\r\n--B--\r\n";
    let request = post("http://lab.test/", "multipart/form-data; boundary=B", body);
    let points = insertion_points(&request, &[], 10);
    let found: Vec<(&str, &str)> = points
        .iter()
        .map(|p| (p.name.as_str(), p.base_value.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("file", "v"),
            ("file (filename)", "a.txt"),
            ("other", "w"),
            ("other (filename)", "b c"),
        ]
    );
    let named = named(&points, "file (filename)");
    assert!(text(inject(&request, named, "x")).contains("filename=x\r\n"));
    assert!(text(inject(&request, named, "x y;z")).contains("filename=\"x y;z\"\r\n"));
}

#[test]
fn a_part_with_bare_line_ends_that_deletes_is_held_back() {
    for head in ["name=\"action\"", "name=action"] {
        let request = post(
            "http://lab.test/item",
            "multipart/form-data; boundary=B",
            format!("--B\nContent-Disposition: form-data; {head}\n\ndelete\n--B--\n"),
        );
        assert!(may_sign_out_or_destroy(&request), "{head}");
    }
}

#[test]
fn a_deleting_part_is_seen_however_the_body_is_put_together() {
    let part = "Content-Disposition: form-data; name=\"action\"\r\n\r\ndelete\r\n";
    for (content_type, body) in [
        // A part inside a part.
        (
            "multipart/form-data; boundary=B",
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\n{part}--C--\r\n--B--\r\n"
            ),
        ),
        // The header names a boundary the body is not written with.
        (
            "multipart/form-data; boundary=other",
            format!("--B\r\n{part}--B--\r\n"),
        ),
        // A head that runs into the next part's delimiter.
        (
            "multipart/form-data; boundary=B",
            "--B\r\nContent-Disposition: form-data; name=\"logout\"\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n".to_string(),
        ),
        // A head that has no end.
        (
            "multipart/form-data; boundary=B",
            "--B\r\nContent-Disposition: form-data; name=\"logout\"".to_string(),
        ),
    ] {
        let request = post("http://lab.test/item", content_type, body.clone());
        assert!(may_sign_out_or_destroy(&request), "{body:?}");
    }
}

#[test]
fn an_address_in_a_query_is_not_the_targets_own_scheme() {
    let target = "/a/b?next=http://other.test/y";
    let spans: Vec<&str> = target_value_spans(target)
        .spans
        .into_iter()
        .map(|span| &target[span])
        .collect();
    assert_eq!(spans, ["a", "b", "http://other.test/y"]);
}
