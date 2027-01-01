//! Nothing is left out of the HAR export or the site map's rows, however much History holds.

use domain::{WorkspaceStore, export_traffic_har, write_traffic_har};

/// A workspace with `count` recorded exchanges.
fn history(
    dir: &std::path::Path,
    count: u32,
) -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
    let db = dir.join("penta.db");
    let store = WorkspaceStore::open(&db)?;
    rusqlite::Connection::open(&db)?.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
         INSERT INTO traffic_exchanges
             (timestamp_ms, method, host, path, status_code, request_headers_json,
              response_headers_json, scheme, tool, mime_type)
         SELECT i, 'GET', 'target.test:443', '/api/items/' || i, 200,
                json_array(json_array('accept', printf('%.*c', 400, 'a'))),
                json_array(json_array('content-type', 'application/json'),
                           json_array('x-filler', printf('%.*c', 800, 'b'))),
                'https', 'proxy', 'json'
         FROM n",
        [count],
    )?;
    Ok(store)
}

#[test]
fn a_har_holds_more_exchanges_than_one_query_answers() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let count = 10_050;
    let store = history(dir.path(), count)?;
    let ids = store.traffic_ids()?;
    let mut out = Vec::new();
    let written = write_traffic_har(&store, &ids, &mut out, |record| {
        export_traffic_har(std::slice::from_ref(record), None)
    })?;
    assert_eq!(written.entries, count as usize);
    assert_eq!(written.unreadable_bodies, 0);
    let har: serde_json::Value = serde_json::from_slice(&out)?;
    let entries = har["log"]["entries"].as_array().ok_or("no entries")?;
    assert_eq!(entries.len(), count as usize);
    assert_eq!(
        entries[0]["request"]["url"],
        "https://target.test:443/api/items/10050"
    );
    Ok(())
}

#[test]
fn a_har_says_which_bodies_could_not_be_read() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = history(dir.path(), 1)?;
    rusqlite::Connection::open(dir.path().join("penta.db"))?.execute(
        "UPDATE traffic_exchanges SET response_blob_hash = ?1",
        ["0".repeat(64)],
    )?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    let mut out = Vec::new();
    let written = write_traffic_har(&store, &store.traffic_ids()?, &mut out, |record| {
        export_traffic_har(std::slice::from_ref(record), Some(&blobs))
    })?;
    assert_eq!(written.unreadable_bodies, 1);
    let har: serde_json::Value = serde_json::from_slice(&out)?;
    let comment = &har["log"]["entries"][0]["response"]["content"]["comment"];
    assert!(
        comment
            .as_str()
            .is_some_and(|c| c.contains("could not be read")),
        "{comment}"
    );
    Ok(())
}

#[test]
fn the_site_map_reads_a_hundred_thousand_exchanges() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = history(dir.path(), 100_000)?;
    let started = std::time::Instant::now();
    let rows = store.list_site_exchanges()?;
    let took = started.elapsed();
    eprintln!("site map rows: {} in {took:?}", rows.len());
    assert_eq!(rows.len(), 100_000);
    assert_eq!(rows[0].path, "/api/items/100000");
    assert!(took.as_secs() < 10, "{took:?}");
    Ok(())
}

#[test]
fn a_har_counts_the_exchanges_deleted_before_they_were_written()
-> Result<(), Box<dyn std::error::Error>> {
    let store = domain::WorkspaceStore::open_in_memory()?;
    let mut out = Vec::new();
    let written =
        domain::write_traffic_har(&store, &[41, 42], &mut out, |_| serde_json::Value::Null)?;
    assert_eq!((written.entries, written.missing), (0, 2));
    Ok(())
}

#[test]
fn every_match_of_a_filtered_history_is_listed_however_many()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = domain::WorkspaceStore::open(&db)?;
    // More than one statement can bind as parameters.
    rusqlite::Connection::open(&db)?.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 33000)
         INSERT INTO traffic_exchanges
             (timestamp_ms, method, host, path, status_code, request_headers_json,
              response_headers_json)
         SELECT i, 'GET', 'a.test', '/' || i, 200, '[]', '[]' FROM n",
    )?;
    let keep = |_: &str| true;
    let (ids, unread) = store.matching_traffic_ids(
        &domain::store::TrafficQueryFilter::default(),
        domain::store::TrafficSort::default(),
        Some(domain::store::ScopeCheck {
            contains: &keep,
            only: true,
        }),
    )?;
    assert_eq!((ids.len(), unread), (33_000, 0));
    Ok(())
}
