//! The erasure check says "Erased" only of what it saw before and saw gone after, against a local
//! app that keeps, deletes or refuses.

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use domain::{HeaderList, WorkspaceStore};
use policy::ScopePolicy;
use proxy::{
    DsarSurfaceResult, DsarVerdict, DsarVerificationReport, DsarVerifyConfig, PrivacyAuditError,
    compute_dsar_verification_receipt, verify_dsar_erasure,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// What a page answers before the deletion, and after it.
type Page = (Vec<u8>, Vec<u8>);

const MARKER: &str = "canary-7f3a@example.test";

/// A whole answer: its status line and headers, then the body.
fn answer(head: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {head}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn status(head: &str) -> Vec<u8> {
    answer(head, b"nothing here")
}

fn holds() -> Vec<u8> {
    answer("200 OK", format!("mail: {MARKER}").as_bytes())
}

fn gzip(body: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body)?;
    encoder.finish()
}

/// A body packed by the transfer, not the content.
fn chunked_gzip(body: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let packed = gzip(body)?;
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\nconnection: close\r\n\r\n{:x}\r\n",
        packed.len()
    )
    .into_bytes();
    out.extend_from_slice(&packed);
    out.extend_from_slice(b"\r\n0\r\n\r\n");
    Ok(out)
}

/// An app whose page `/N` gives `pages[N].0` until a DELETE and `pages[N].1` from then on. An
/// empty answer closes the connection.
async fn check(
    pages: Vec<Page>,
    look_first: bool,
) -> Result<(DsarVerificationReport, WorkspaceStore), Box<dyn std::error::Error>> {
    check_markers(pages, &[], look_first).await
}

/// [`check`] for [`MARKER`] and then `extra` markers.
async fn check_markers(
    pages: Vec<Page>,
    extra: &[&str],
    look_first: bool,
) -> Result<(DsarVerificationReport, WorkspaceStore), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let count = pages.len();
    let pages: Arc<HashMap<String, Page>> = Arc::new(
        pages
            .into_iter()
            .enumerate()
            .map(|(i, page)| (format!("/{i}"), page))
            .collect(),
    );
    let deleted = Arc::new(AtomicBool::new(false));
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (pages, deleted) = (Arc::clone(&pages), Arc::clone(&deleted));
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut words = request.split(' ');
                let reply = match (words.next(), words.next()) {
                    (Some("DELETE"), _) => {
                        deleted.store(true, Ordering::SeqCst);
                        status("200 OK")
                    }
                    (_, Some(path)) => pages.get(path).map_or_else(Vec::new, |(before, after)| {
                        if deleted.load(Ordering::SeqCst) {
                            after.clone()
                        } else {
                            before.clone()
                        }
                    }),
                    _ => Vec::new(),
                };
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let store = WorkspaceStore::open_in_memory()?;
    let config = DsarVerifyConfig {
        subject_id: "CASE-1".to_string(),
        canary_marker: MARKER.to_string(),
        extra_canary_markers: extra.iter().map(|m| (*m).to_string()).collect(),
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("http://{addr}/erase"),
        erasure_headers: HeaderList::new(),
        erasure_body: Vec::new(),
        verify_headers: HeaderList::new(),
        verify_urls: (0..count).map(|i| format!("http://{addr}/{i}")).collect(),
        run_pre_check: look_first,
        case_insensitive_match: true,
    };
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = verify_dsar_erasure(&config, &policy, &store, None, None).await?;
    server.abort();
    Ok((report, store))
}

fn results(report: &DsarVerificationReport) -> Vec<Option<DsarSurfaceResult>> {
    report.endpoint_statuses.iter().map(|s| s.result).collect()
}

#[tokio::test]
async fn an_error_after_the_deletion_is_not_erasure() -> TestResult {
    for (head, words) in [
        ("401 Unauthorized", "another account"),
        ("403 Forbidden", "another account"),
        ("429 Too Many Requests", "again later"),
        ("302 Found\r\nlocation: /login", "redirect"),
        ("500 Internal Server Error", "again later"),
        ("418 I'm a teapot", "418"),
    ] {
        let (report, store) = check(vec![(holds(), status(head))], true).await?;
        assert_eq!(report.verdict, DsarVerdict::Unconfirmed, "{head}");
        assert_eq!(
            results(&report),
            [Some(DsarSurfaceResult::Unconfirmed)],
            "{head}"
        );
        let page = &report.endpoint_statuses[0];
        assert!(page.reason.contains(words), "{head}: {}", page.reason);
        assert!(report.retained_locations.is_empty());
        // The read before, the deletion and the read after are in History.
        assert_eq!(page.traffic_ids.len(), 2, "{head}");
        let after = store
            .get_traffic_by_id(page.traffic_ids[1])?
            .ok_or("not recorded")?;
        assert_eq!(Some(after.status_code), page.post_erasure_status);
        assert_eq!(
            report.verification_receipt,
            compute_dsar_verification_receipt(
                "CASE-1",
                &report.canary_hash,
                DsarVerdict::Unconfirmed,
                &report.endpoint_statuses,
                &[],
            )
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_page_that_is_gone_or_read_whole_without_the_marker_is_erased() -> TestResult {
    for after in [
        status("404 Not Found"),
        status("410 Gone"),
        status("200 OK"),
        answer("200 OK\r\ncontent-encoding: gzip", &gzip(b"no one")?),
        // A picture, and a page of single control bytes, are read too.
        answer("200 OK\r\ncontent-type: image/png", &[0; 64]),
    ] {
        let (report, _) = check(vec![(holds(), after)], true).await?;
        assert_eq!(report.verdict, DsarVerdict::Erased);
        assert_eq!(results(&report), [Some(DsarSurfaceResult::Gone)]);
    }
    Ok(())
}

#[tokio::test]
async fn a_page_that_was_not_read_whole_is_not_erasure() -> TestResult {
    let large = vec![b'a'; proxy::MAX_PRIVACY_AUDIT_BODY_BYTES + 1];
    let mut cut = holds();
    cut.truncate(cut.len() - MARKER.len());
    for (name, after) in [
        ("larger than is searched", answer("200 OK", &large)),
        ("unpacks past every limit", {
            let bomb = gzip(&vec![b'a'; 80 * 1024 * 1024])?;
            answer("200 OK\r\ncontent-encoding: gzip", &bomb)
        }),
        (
            "a coding Penta cannot unpack",
            answer("200 OK\r\ncontent-encoding: zstd", b"\x28\xb5\x2f\xfd"),
        ),
        (
            "one part",
            answer(
                "206 Partial Content\r\ncontent-range: bytes 0-3/90",
                b"mail",
            ),
        ),
        (
            "a stream",
            answer("200 OK\r\ncontent-type: text/event-stream", b"data: 1\n\n"),
        ),
        ("closed early", cut),
        ("closed at once", Vec::new()),
    ] {
        let (report, _) = check(vec![(holds(), after)], true).await?;
        assert_eq!(report.verdict, DsarVerdict::Unconfirmed, "{name}");
        assert!(!report.endpoint_statuses[0].reason.is_empty(), "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_marker_still_there_wins_whatever_the_status() -> TestResult {
    let mail = format!("mail: {MARKER}");
    for after in [
        holds(),
        answer("500 Internal Server Error", mail.as_bytes()),
        answer("404 Not Found", mail.as_bytes()),
        answer(&format!("302 Found\r\nlocation: /?u={MARKER}"), b""),
        answer("200 OK\r\ncontent-encoding: gzip", &gzip(mail.as_bytes())?),
        chunked_gzip(mail.as_bytes())?,
        // Among bytes that are not text.
        answer("200 OK", &[&[0_u8; 512][..], mail.as_bytes()].concat()),
    ] {
        let (report, _) = check(vec![(holds(), after)], true).await?;
        assert_eq!(report.verdict, DsarVerdict::RetainedPii);
        assert_eq!(results(&report), [Some(DsarSurfaceResult::Kept)]);
        assert_eq!(report.retained_locations.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn the_verdict_follows_the_worst_address() -> TestResult {
    use DsarSurfaceResult::{Gone, Kept, Unconfirmed, Unproven};
    let gone = || (holds(), status("404 Not Found"));
    let never = || (status("200 OK"), status("200 OK"));
    let expired = || (holds(), status("401 Unauthorized"));
    let broken = || (holds(), status("500 Internal Server Error"));
    let kept = || (holds(), holds());
    let large = || {
        let mut body = vec![b'a'; proxy::MAX_PRIVACY_AUDIT_BODY_BYTES + 1];
        body.extend_from_slice(MARKER.as_bytes());
        answer("200 OK", &body)
    };
    for (pages, verdict, expected) in [
        (
            vec![broken(), kept()],
            DsarVerdict::RetainedPii,
            vec![Unconfirmed, Kept],
        ),
        (
            vec![gone(), expired()],
            DsarVerdict::Unconfirmed,
            vec![Gone, Unconfirmed],
        ),
        (
            vec![gone(), never()],
            DsarVerdict::Erased,
            vec![Gone, Unproven],
        ),
        // A page that never held the marker cannot fail to lose it, whatever it answers.
        (
            vec![gone(), (status("200 OK"), status("503 Busy"))],
            DsarVerdict::Erased,
            vec![Gone, Unproven],
        ),
        // One that does not answer at all is not confirmed.
        (
            vec![gone(), (status("200 OK"), Vec::new())],
            DsarVerdict::Unconfirmed,
            vec![Gone, Unconfirmed],
        ),
        // The marker may lie, before and after, in the part of a large page that is not searched.
        (
            vec![gone(), (large(), large())],
            DsarVerdict::Unconfirmed,
            vec![Gone, Unconfirmed],
        ),
        (
            vec![gone(), (large(), status("404 Not Found"))],
            DsarVerdict::Erased,
            vec![Gone, Unproven],
        ),
        // An address that refused the first look was not looked at.
        (
            vec![
                gone(),
                (
                    status("429 Too Many Requests"),
                    status("429 Too Many Requests"),
                ),
            ],
            DsarVerdict::Unconfirmed,
            vec![Gone, Unconfirmed],
        ),
        (
            vec![
                gone(),
                (status("302 Found\r\nlocation: /login"), status("200 OK")),
            ],
            DsarVerdict::Unconfirmed,
            vec![Gone, Unconfirmed],
        ),
        (
            vec![
                gone(),
                (status("401 Unauthorized"), status("404 Not Found")),
            ],
            DsarVerdict::Erased,
            vec![Gone, Unproven],
        ),
        (
            vec![gone(), (status("404 Not Found"), status("503 Busy"))],
            DsarVerdict::Erased,
            vec![Gone, Unproven],
        ),
        // The marker turned up where it was not before.
        (
            vec![gone(), (status("200 OK"), holds())],
            DsarVerdict::RetainedPii,
            vec![Gone, Kept],
        ),
    ] {
        let (report, _) = check(pages, true).await?;
        assert_eq!(report.verdict, verdict);
        let expected: Vec<_> = expected.into_iter().map(Some).collect();
        assert_eq!(results(&report), expected);
    }
    Ok(())
}

#[tokio::test]
async fn without_a_first_look_kept_data_is_found_and_erasure_is_not_claimed() -> TestResult {
    for after in ["404 Not Found", "200 OK"] {
        let (report, _) = check(vec![(holds(), status(after))], false).await?;
        assert_eq!(report.verdict, DsarVerdict::Unconfirmed, "{after}");
        assert_eq!(results(&report), [Some(DsarSurfaceResult::Unproven)]);
    }
    let (report, _) = check(vec![(holds(), holds())], false).await?;
    assert_eq!(report.verdict, DsarVerdict::RetainedPii);
    Ok(())
}

#[tokio::test]
async fn a_page_that_does_not_answer_the_first_look_still_ends_the_check() -> TestResult {
    let failed = check(vec![(Vec::new(), status("404 Not Found"))], true).await;
    let error = failed.err().ok_or("the check went on")?;
    assert!(matches!(
        error.downcast_ref::<PrivacyAuditError>(),
        Some(PrivacyAuditError::Transport(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_marker_the_first_look_never_saw_is_named_by_position_and_not_called_erased() -> TestResult
{
    let pages = vec![(holds(), status("404 Not Found"))];
    let (report, _) = check_markers(pages, &["+1-555-0142"], true).await?;
    assert_eq!(report.verdict, DsarVerdict::Unconfirmed);
    assert_eq!(report.unseen_markers, [2]);
    assert!(!serde_json::to_string(&report)?.contains("+1-555-0142"));
    let receipt = |unseen: &[usize]| {
        compute_dsar_verification_receipt(
            "CASE-1",
            &report.canary_hash,
            report.verdict,
            &report.endpoint_statuses,
            unseen,
        )
    };
    assert_eq!(report.verification_receipt, receipt(&[2]));
    assert_ne!(report.verification_receipt, receipt(&[]));

    // Seen on another page than the first marker, it is covered.
    let phone = answer("200 OK", b"phone: +1-555-0142");
    let pages = vec![
        (holds(), status("404 Not Found")),
        (phone, status("404 Not Found")),
    ];
    let (report, _) = check_markers(pages, &["+1-555-0142"], true).await?;
    assert_eq!(report.verdict, DsarVerdict::Erased);
    assert!(report.unseen_markers.is_empty());

    // A report saved before markers were counted still loads.
    let mut saved = serde_json::to_value(&report)?;
    saved
        .as_object_mut()
        .ok_or("not an object")?
        .remove("unseen_markers");
    assert_eq!(
        serde_json::from_value::<DsarVerificationReport>(saved)?,
        report
    );
    Ok(())
}
