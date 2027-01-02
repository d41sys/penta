//! Callbacks of every kind, for the layout lint: only the Collaborator's web and mail callbacks
//! can be caused from its own pages, and no scan is over by the next step.

use std::path::Path;

use domain::{OastCallbackRecord, OastPayload, WorkspaceStore};

use crate::common::T0;

/// Callback 1 over HTTP, caused by a scan's payload that more requests carried than are named;
/// 2, a DNS lookup of the same payload; 3, a mail to it; 4, over HTTP, to a payload no request is
/// known to have carried. Many more came and were only counted.
pub fn seed_callbacks(folder: &Path) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let id = "lintpayload000000002";
    let tested = serde_json::json!({
        "issue": {
            "check": "out_of_band",
            "title": "Out-of-band interaction (SSRF / blind injection)",
            "severity": "high",
            "confidence": "certain",
            "method": "GET",
            "url": "http://shop.example/fetch?callback_url=x",
            "insertion_point": {
                "kind": "query", "name": "callback_url", "base_value": "x", "position": 0,
            },
            "payload": format!("http://{id}.oast.example.test/"),
            "evidence": [],
            "detail": "",
            "exchanges": [],
            "finding_id": null,
        },
        "subjects": [],
        "base": null,
        "moved": false,
        "role": "Unknown",
    });
    store
        .add_oast_payloads(&[OastPayload {
            id: id.to_string(),
            created_at_ms: T0,
            server: String::new(),
            run: "the scan of the shop".to_string(),
            probe_json: tested.to_string(),
            settled: true,
        }])
        .unwrap();
    for sent in store.list_traffic(7).unwrap() {
        store.link_oast_attempt(id, sent.id).unwrap();
    }
    let hit = |label: &str, method: &str, path: String, headers_json: String, body: &str| {
        store
            .record_oast_callback(&OastCallbackRecord {
                id: 0,
                token: id.to_string(),
                label: label.to_string(),
                method: method.to_string(),
                path,
                headers_json,
                body_preview: body.to_string(),
                remote_addr: "203.0.113.24:53124".to_string(),
                timestamp_ms: T0 + 3_600_000,
            })
            .unwrap();
    };
    hit(
        "Staging key",
        "GET",
        format!("/cb/{id}?from=worker"),
        serde_json::json!({
            "host": "callbacks.example.test",
            "user-agent": "python-requests/2.32.3",
        })
        .to_string(),
        "",
    );
    hit(
        "dns",
        "DNS AAAA",
        format!("{id}.oast.example.test"),
        serde_json::json!({ "qtype": "AAAA" }).to_string(),
        "",
    );
    hit(
        "smtp",
        "SMTP",
        format!("{id}@oast.example.test"),
        serde_json::json!({
            "helo": "mail.shop.example",
            "mail_from": "no-reply@shop.example",
            "rcpt_to": [format!("{id}@oast.example.test")],
            "outcome": "delivered",
            "message_bytes": 38,
            "turns": [
                { "server": "220 ready" },
                { "client": "EHLO mail.shop.example" },
                "message",
                { "server": "250 2.0.0 OK" },
            ],
        })
        .to_string(),
        "Subject: Your receipt\r\n\r\nThank you.\r\n",
    );
    store
        .record_oast_callback(&OastCallbackRecord {
            id: 0,
            token: "lintpayload000000001".to_string(),
            label: String::new(),
            method: "GET".to_string(),
            path: "/cb/lintpayload000000001".to_string(),
            headers_json: "{}".to_string(),
            body_preview: String::new(),
            remote_addr: "203.0.113.24:53125".to_string(),
            timestamp_ms: T0 + 3_600_000,
        })
        .unwrap();
    rusqlite::Connection::open(&layout.db_file)
        .and_then(|db| db.execute("UPDATE oast_payloads SET dropped = 4812 WHERE id <> ''", []))
        .unwrap();
}
