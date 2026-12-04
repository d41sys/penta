//! Core workspace runtime, SQLite WAL ledger, BLAKE3 blobs, event bus, and `petgraph` dual graphs.

pub mod blobs;
pub mod events;
pub mod graph;
pub mod store;
pub mod workspace;

pub use blobs::{BlobError, BlobStore};
pub use events::{Actor, EventBus, EventKind, OperatingMode, WorkspaceEvent};
pub use graph::{
    AssetGraph, AssetKind, AssetNode, ExplorationGraph, ExplorationKind, ExplorationNode,
    ExplorationStatus, GraphEdgeView, GraphSnapshot,
};
pub use store::{FindingRecord, StoreError, TrafficRecord, WorkspaceStore};
pub use workspace::{
    WorkspaceLayout, WorkspaceManifest, WorkspaceScopeConfig, export_finding_markdown,
    init_workspace, load_manifest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("penta-{label}-{nanos}"))
    }

    #[tokio::test]
    async fn event_bus_broadcasts_and_assigns_monotonic_ids() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        let e1 = bus.publish(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            "curl -I http://127.0.0.1:3000",
        );
        let received = rx.recv().await;
        assert!(received.is_ok());
        assert_eq!(e1.id, 1);
        assert_eq!(bus.snapshot().len(), 1);
    }

    #[test]
    fn blob_store_hashes_dedups_and_verifies() -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("blobs");
        let store = BlobStore::open(&dir)?;
        let h1 = store.put(b"HTTP/1.1 200 OK\r\n\r\nhello")?;
        let h2 = store.put(b"HTTP/1.1 200 OK\r\n\r\nhello")?;
        assert_eq!(h1, h2);
        assert_eq!(store.get(&h1)?, b"HTTP/1.1 200 OK\r\n\r\nhello");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sqlite_wal_persists_dual_graphs_traffic_findings_and_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp("ledger");
        let layout = init_workspace(&dir, "lab-01", &["127.0.0.1:3000".to_string()])?;
        let manifest = load_manifest(&layout)?;
        assert_eq!(manifest.name, "lab-01");
        assert!(manifest.scope.allow_loopback_lab);

        let store = WorkspaceStore::open(&layout.db_file)?;
        assert_eq!(store.applied_migrations()?, vec!["0001_initial_schema"]);

        store.upsert_asset(
            &AssetNode {
                id: "origin:127.0.0.1:3000".to_string(),
                kind: AssetKind::Origin,
                label: "http://127.0.0.1:3000".to_string(),
                metadata: json!({"tech": ["rust"]}),
            },
            1000,
        )?;
        store.upsert_asset(
            &AssetNode {
                id: "endpoint:/api/invoices/101".to_string(),
                kind: AssetKind::Endpoint,
                label: "GET /api/invoices/101".to_string(),
                metadata: json!({"auth": "bearer"}),
            },
            1001,
        )?;
        store.add_asset_edge(
            "origin:127.0.0.1:3000",
            "endpoint:/api/invoices/101",
            "exposes",
        )?;

        let graph = store.load_asset_graph()?;
        assert_eq!(graph.node_count(), 2);
        assert_eq!(
            graph.shortest_path("origin:127.0.0.1:3000", "endpoint:/api/invoices/101"),
            Some(vec![
                "origin:127.0.0.1:3000".to_string(),
                "endpoint:/api/invoices/101".to_string()
            ])
        );

        let traffic_id = store.record_traffic(&TrafficRecord {
            id: 0,
            timestamp_ms: 1002,
            method: "GET".to_string(),
            host: "127.0.0.1:3000".to_string(),
            path: "/api/invoices/101".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
        })?;
        assert!(traffic_id > 0);

        let finding = FindingRecord {
            id: "F-001".to_string(),
            title: "IDOR on /api/invoices/{id}".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("endpoint:/api/invoices/101".to_string()),
            traffic_id: Some(traffic_id),
            summary: "Alice accessed Bob's invoice without authorization check.".to_string(),
            poc_script: Some("curl -s http://127.0.0.1:3000/api/invoices/102".to_string()),
            created_at_ms: 1003,
        };
        store.upsert_finding(&finding)?;
        let md_path = export_finding_markdown(&layout, &finding)?;
        assert!(md_path.exists());
        assert_eq!(store.list_findings()?.len(), 1);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
