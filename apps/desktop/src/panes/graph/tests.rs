//! Tests of the Attack graph pane: its model, and the canvas as a person drives it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{AssetKind, AssetNode, GraphEdgeView, WorkspaceStore};
use serde_json::json;

use super::model::{self, validate_hypothesis};
use super::*;

#[test]
fn dsl_asset_filtering_matches_and_rejects_invalid_syntax() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    store
        .upsert_asset(
            &AssetNode {
                id: "origin:lab.local".into(),
                kind: AssetKind::Origin,
                label: "http://lab.local".into(),
                metadata: json!({"host": "lab.local", "status_code": 200, "tech": ["rust"]}),
            },
            1000,
        )
        .unwrap();
    store
        .upsert_asset(
            &AssetNode {
                id: "ep:post-orders".into(),
                kind: AssetKind::Endpoint,
                label: "POST /api/orders".into(),
                metadata: json!({"host": "api.prod.local", "method": "POST", "status_code": 201}),
            },
            1001,
        )
        .unwrap();
    store
        .add_asset_edge("origin:lab.local", "ep:post-orders", "exposes")
        .unwrap();

    let snap = store.load_asset_graph().unwrap().export_snapshot();
    let hits = filter_asset_snapshot_dsl(&snap, "domain=lab AND status_code>=200").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "origin:lab.local");

    let post_hits = filter_asset_snapshot_dsl(&snap, "method=POST").unwrap();
    assert_eq!(post_hits.len(), 1);
    assert_eq!(post_hits[0].id, "ep:post-orders");

    // Invalid DSL returns an error
    assert!(filter_asset_snapshot_dsl(&snap, "status_code >= not_a_number").is_err());

    // Layout produces distinct positions for connected layers
    let layout = build_asset_node_graph(&snap.nodes, &snap.edges);
    assert_eq!(layout.nodes.len(), 2);
    assert_eq!(layout.edges.len(), 1);
    assert_ne!(layout.nodes[0].x, layout.nodes[1].x);
}

fn asset(id: &str, kind: AssetKind) -> AssetNode {
    AssetNode {
        id: id.into(),
        kind,
        label: id.into(),
        metadata: json!({}),
    }
}

fn edge(source: &str, target: &str, relation: &str) -> GraphEdgeView {
    GraphEdgeView {
        id: format!("{source}->{target}:{relation}"),
        source: source.into(),
        target: target.into(),
        relation: relation.into(),
    }
}

fn column_of(layout: &model::VisualGraphLayout, id: &str) -> f32 {
    layout.nodes.iter().find(|n| n.id == id).unwrap().x
}

#[test]
fn layout_draws_one_wire_per_pair_and_keeps_cycles_left_to_right() {
    let nodes = [
        asset("origin", AssetKind::Origin),
        asset("a", AssetKind::Endpoint),
        asset("b", AssetKind::Endpoint),
        asset("c", AssetKind::Endpoint),
        asset("lone", AssetKind::Technology),
    ];
    let edges = [
        edge("origin", "a", "exposes"),
        edge("origin", "a", "links"),
        edge("origin", "b", "exposes"),
        edge("b", "c", "calls"),
        edge("c", "b", "calls"),
        edge("a", "a", "self"),
        edge("origin", "hidden", "exposes"),
    ];
    let layout = build_asset_node_graph(&nodes, &edges);
    assert_eq!(layout.nodes.len(), 5);
    // origin->a twice is one wire; the self-loop and the edge to a missing node are none.
    assert_eq!(layout.edges.len(), 4);
    // b is one step from the root like a, though it sits on the b <-> c cycle.
    assert_eq!(column_of(&layout, "a"), column_of(&layout, "b"));
    assert!(column_of(&layout, "origin") < column_of(&layout, "b"));
    assert!(column_of(&layout, "b") < column_of(&layout, "c"));
    // The isolated node is drawn, with no edge to or from it.
    assert!(layout.nodes.iter().any(|n| n.id == "lone"));
    assert!(
        !layout
            .edges
            .iter()
            .any(|e| e.source == "lone" || e.target == "lone")
    );
}

#[test]
fn layout_of_a_cycle_with_no_root_uses_default_columns() {
    let nodes = [
        asset("a", AssetKind::Origin),
        asset("b", AssetKind::Endpoint),
    ];
    let edges = [edge("a", "b", "x"), edge("b", "a", "y")];
    let layout = build_asset_node_graph(&nodes, &edges);
    assert_eq!(layout.edges.len(), 2);
    assert!(column_of(&layout, "a") < column_of(&layout, "b"));
}

#[test]
fn hypothesis_validation_requires_close_reason_when_closing() {
    let store = WorkspaceStore::open_in_memory().unwrap();

    // Closing without close_reason must fail
    let missing_reason = validate_hypothesis(
        "hyp-1".into(),
        "Invoice endpoint missing tenant check".into(),
        "IDOR".into(),
        "closed".into(),
        "   ".into(),
        String::new(),
        String::new(),
    );
    assert!(missing_reason.is_err());

    // Opening works and persists
    let open_rec = validate_hypothesis(
        "hyp-1".into(),
        "Invoice endpoint missing tenant check".into(),
        "IDOR".into(),
        "open".into(),
        String::new(),
        String::new(),
        String::new(),
    )
    .unwrap();
    store.upsert_hypothesis(&open_rec).unwrap();

    // Closing with non-empty close_reason succeeds and persists
    let closed_rec = validate_hypothesis(
        "hyp-1".into(),
        open_rec.hypothesis,
        open_rec.direction,
        "closed".into(),
        "Verified 403 returned across tenants".into(),
        String::new(),
        String::new(),
    )
    .unwrap();
    store.upsert_hypothesis(&closed_rec).unwrap();

    let saved = store.list_hypotheses().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].status, "closed");
    assert_eq!(
        saved[0].close_reason,
        "Verified 403 returned across tenants"
    );
}

// ---- Bounded layout --------------------------------------------------------------------------

/// `n` assets: a chain of `chain` hubs ending in `hub`, and the rest each linking to `hub`.
fn fan_in(n: usize, chain: usize) -> (Vec<AssetNode>, Vec<GraphEdgeView>) {
    let mut nodes: Vec<AssetNode> = (0..chain)
        .map(|i| asset(&format!("h{i}"), AssetKind::Endpoint))
        .collect();
    let mut edges: Vec<GraphEdgeView> = (1..chain)
        .map(|i| edge(&format!("h{}", i - 1), &format!("h{i}"), "calls"))
        .collect();
    let hub = format!("h{}", chain - 1);
    for i in chain..n {
        nodes.push(asset(&format!("leaf{i}"), AssetKind::Parameter));
        edges.push(edge(&format!("leaf{i}"), &hub, "targets"));
    }
    (nodes, edges)
}

#[test]
fn five_thousand_nodes_linking_to_one_distant_node_lay_out_under_the_slot_budget() {
    // The hub is nine columns from the leaves: each edge would cross eight columns.
    let (nodes, edges) = fan_in(model::MAX_CANVAS_NODES, 10);
    let layout = build_asset_node_graph(&nodes, &edges);
    assert_eq!(layout.nodes.len(), model::MAX_CANVAS_NODES);
    assert_eq!(layout.edges.len(), edges.len(), "every edge is still drawn");
    assert!(
        layout.placeholders <= model::MAX_PLACEHOLDERS,
        "{} slots",
        layout.placeholders
    );
    // Too long to be given slots, the leaves' edges are one wire from end to end.
    let long: Vec<_> = layout
        .edges
        .iter()
        .filter(|e| e.source.starts_with("leaf"))
        .collect();
    assert_eq!(long.len(), model::MAX_CANVAS_NODES - 10);
    assert!(long.iter().all(|e| e.points.len() == 2));
    assert_eq!(layout.placeholders, 0);

    // Nearer, each edge crosses two columns: the total is held at the budget, and the edges
    // past it are direct wires.
    let (nodes, edges) = fan_in(model::MAX_CANVAS_NODES, 4);
    let layout = build_asset_node_graph(&nodes, &edges);
    assert_eq!(layout.placeholders, model::MAX_PLACEHOLDERS);
    let direct = layout.edges.iter().filter(|e| e.points.len() == 2).count();
    assert!(direct > 900, "{direct} direct wires");
}

#[test]
fn the_edges_drawn_are_capped_and_the_count_says_how_many_there_are() {
    // 150 assets each linked to every other: 22 350 edges.
    let nodes: Vec<AssetNode> = (0..150)
        .map(|i| asset(&format!("n{i}"), AssetKind::Endpoint))
        .collect();
    let mut edges = Vec::new();
    for a in 0..150 {
        for b in 0..150 {
            if a != b {
                edges.push(edge(&format!("n{a}"), &format!("n{b}"), "links"));
            }
        }
    }
    let layout = build_asset_node_graph(&nodes, &edges);
    assert_eq!(layout.edges.len(), model::MAX_CANVAS_EDGES);
    assert_eq!(layout.edges_total, 22_350);
    let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
    assert_eq!(
        drawn_count(
            &words,
            layout.edges.len(),
            layout.edges_total,
            "graph.count.edges"
        ),
        "10000 of 22350 edges"
    );
}

// ---- The canvas, driven through the window --------------------------------------------------

mod window {

    use domain::{GraphSnapshot, WorkspaceLayout};
    use weft::{KeyEvent, Runtime};

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;

    const KINDS: [AssetKind; 4] = [
        AssetKind::Origin,
        AssetKind::Endpoint,
        AssetKind::Parameter,
        AssetKind::Technology,
    ];
    const RELATIONS: [&str; 3] = ["exposes", "links", "calls"];

    /// `n` assets of four kinds in a binary tree whose edges have three relations.
    fn tree(n: usize) -> GraphSnapshot<AssetNode> {
        GraphSnapshot {
            nodes: (0..n)
                .map(|i| asset(&format!("n{i}"), KINDS[i % KINDS.len()]))
                .collect(),
            edges: (1..n)
                .map(|i| {
                    edge(
                        &format!("n{}", (i - 1) / 2),
                        &format!("n{i}"),
                        RELATIONS[i % RELATIONS.len()],
                    )
                })
                .collect(),
        }
    }

    struct Window {
        _temp: tempfile::TempDir,
        rt: Runtime<App>,
    }

    /// The pane open on an asset graph of `n` nodes, in the look `parts` (`lines` or `surfaces`).
    fn window(parts: &str, n: usize) -> Window {
        window_of(parts, tree(n))
    }

    /// The pane open on `graph`, laid out.
    fn window_of(parts: &str, graph: GraphSnapshot<AssetNode>) -> Window {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let layout = WorkspaceLayout::from_root(&dir);
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        store
            .set_kv("weft_appearance", &json!({ "parts": parts }).to_string(), 1)
            .unwrap();
        drop(store);
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let mut w = Window { _temp: temp, rt };
        w.settle();
        w.rt.update(|app, act| app.open_pane(act, Pane::Graph));
        w.settle();
        // The pane has read its (empty) store; the graph under test replaces it.
        w.rt.update(|app, _| {
            let g = &mut app.graph;
            assert!(g.loaded, "the pane has loaded");
            g.asset = Arc::new(graph);
            g.touched();
            rebuild(app);
        });
        w.settle();
        w
    }

    impl Window {
        fn settle(&mut self) {
            for _ in 0..60 {
                let ran = self.rt.run_proxied();
                self.rt.advance(0.05);
                self.rt.finish_rows();
                self.rt.frame();
                if ran == 0 && !self.rt.is_settling() {
                    break;
                }
            }
        }

        fn press(&mut self, key: &str) {
            assert!(self.rt.press_key(key), "{key} is not on screen");
            self.settle();
        }

        fn has(&mut self, key: &str) -> bool {
            self.rt.rect_of(key).is_some_and(|r| r.w > 0.0 && r.h > 0.0)
        }

        fn canvas(&mut self) -> weft::Rect {
            self.rt
                .rect_of("graph-asset-view")
                .expect("the canvas is on screen")
        }

        fn frame(&mut self) -> super::super::viewport::Frame {
            let c = self.canvas();
            let g = &self.rt.state().graph;
            g.asset_view.frame(g.scene().unwrap().content(), (c.w, c.h))
        }
    }

    impl Window {
        /// Runs the window until `done` holds, at most 10 s.
        fn until(&mut self, what: &str, done: impl Fn(&App) -> bool) {
            let start = std::time::Instant::now();
            while !done(self.rt.state()) {
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(10),
                    "{what}: not within 10 s"
                );
                self.settle();
                std::thread::yield_now();
            }
        }

        fn focus(&self) -> Option<String> {
            self.rt.focused().map(|k| k.as_str().to_string())
        }

        fn escape(&mut self) {
            self.rt.key_down(&KeyEvent::new("Escape"));
            self.settle();
        }
    }

    /// Where the pane is, apart from its side part: what a stray Escape must not change.
    fn pane_state(
        w: &mut Window,
    ) -> (
        GraphTab,
        bool,
        Option<bool>,
        (f32, f32),
        f32,
        Option<String>,
    ) {
        let f = w.frame();
        let g = &w.rt.state().graph;
        (
            g.tab,
            g.panel.is_some(),
            g.legend_open,
            f.focus,
            f.scale,
            w.focus(),
        )
    }

    #[test]
    fn escape_closes_the_node_then_the_list_and_leaves_the_focus_on_the_canvas() {
        let mut w = window("lines", 12);
        w.press("graph-nodes");
        w.press("graph-asset-view-node-1");
        assert!(w.has("graph-detail"), "the node's part is open");
        assert!(w.rt.state().graph.list_open);

        w.escape();
        let g = &w.rt.state().graph;
        assert!(
            g.selected_asset_id.is_none(),
            "the first Escape drops the node"
        );
        assert!(g.list_open, "and leaves the node list");
        assert_eq!(w.focus().as_deref(), Some("graph-asset-view"));

        w.escape();
        assert!(!w.rt.state().graph.side_open(), "the second shuts the list");
        assert!(!w.has("graph-detail") && !w.has("graph-canvas-split"));
        assert_eq!(w.focus().as_deref(), Some("graph-asset-view"));

        // With nothing open an Escape acts on nothing else in the pane.
        let before = pane_state(&mut w);
        w.escape();
        w.escape();
        assert_eq!(pane_state(&mut w), before);
        assert!(!w.rt.state().graph.side_open());
        assert!(w.rt.state().graph.selected_asset_id.is_none());
    }

    fn request_graph() -> GraphSnapshot<AssetNode> {
        GraphSnapshot {
            nodes: vec![
                AssetNode {
                    id: "ep".into(),
                    kind: AssetKind::Endpoint,
                    label: "GET /pets".into(),
                    metadata: json!({"method": "GET", "url": "http://127.0.0.1:3000/pets"}),
                },
                asset("tech", AssetKind::Technology),
            ],
            edges: vec![edge("ep", "tech", "uses")],
        }
    }

    /// A right click on `key`'s middle; whether anything took it.
    fn right_click(w: &mut Window, key: &str) -> bool {
        let r =
            w.rt.rect_of(key)
                .unwrap_or_else(|| panic!("{key} is on screen"));
        let taken = w.rt.context_click(r.x + r.w / 2.0, r.y + r.h / 2.0);
        w.settle();
        taken
    }

    #[test]
    fn a_request_node_has_the_message_menu_on_a_right_click_and_a_plain_node_the_panes() {
        let mut w = window_of("lines", request_graph());
        let scene = w.rt.state().graph.scene().unwrap();
        let menus: Vec<(&str, bool)> = scene
            .layout
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.menu))
            .collect();
        assert_eq!(menus, [("ep", true), ("tech", false)]);
        assert!(right_click(&mut w, "graph-asset-view-node-0"));
        assert!(w.has("graph-menu:menu"), "the message menu opened");
        let msg = w.rt.state().graph.menu_message.clone().unwrap();
        assert_eq!(msg.url, "http://127.0.0.1:3000/pets");
        assert_eq!(w.rt.state().graph.selected_asset_id.as_deref(), Some("ep"));

        let mut w = window_of("lines", request_graph());
        // The node has nothing of its own for a right click: the pane's menu takes it.
        assert!(right_click(&mut w, "graph-asset-view-node-1"));
        assert!(w.has("shell-pane-menu:menu"), "the pane's menu opened");
        assert!(
            !w.has("graph-menu:menu"),
            "a node with no request has no menu"
        );
        assert!(w.rt.state().graph.menu_message.is_none());
    }

    #[test]
    fn a_stale_layout_is_dropped_and_the_scene_on_screen_stays_until_the_new_one_lands() {
        let mut w = window("lines", 12);
        let held = w.rt.state().graph.scene().unwrap();
        assert_eq!(held.layout.nodes.len(), 12);
        let stale = w.rt.state().graph.key_of(GraphTab::AssetGraph).unwrap();
        w.rt.update(|app, _| {
            let g = &mut app.graph;
            g.asset = Arc::new(tree(40));
            g.touched();
            // The layout of the graph as it is, arriving under the key of the one before.
            let built = g.job_of(GraphTab::AssetGraph).unwrap().run();
            landed(app, GraphTab::AssetGraph, stale, Ok(built));
        });
        let g = &w.rt.state().graph;
        assert_eq!(
            g.scene().unwrap().layout.nodes.len(),
            12,
            "a result for a graph that changed is not shown; the last scene stays"
        );
        assert!(g.laying_out(), "the layout of the new graph is under way");
        w.until("the new layout", |app| {
            app.graph
                .scene()
                .is_some_and(|s| s.layout.nodes.len() == 40)
        });
        assert!(!w.rt.state().graph.laying_out());
    }

    #[test]
    fn a_chosen_collection_is_imported_and_what_it_cannot_send_is_said() {
        let mut w = window("lines", 3);
        w.press("graph-tabs:3");
        let path = w._temp.path().join("c.json");
        let collection = r#"{"info":{"name":"c"},"event":[{}],"item":[
            {"name":"a","request":{"method":"POST","url":"https://elsewhere.test/a?key=q-s3cret",
                "header":[{"key":"X-Own","value":"1"}]}},
            {"name":"b","request":{"url":"https://elsewhere.test/{{missing}}"}}]}"#;
        std::fs::write(&path, collection).unwrap();
        let choice = weft::FileChoice {
            tag: "api-file-graph".into(),
            kind: weft::PanelKind::Open,
            paths: vec![path],
        };
        w.rt.update(|app, act| crate::panes::on_file_choice(app, act, &choice));
        w.until("the file in the box", |app| {
            app.graph.ingest_payload == collection
        });

        w.press("graph-ingest-run");
        w.until("the import", |app| !app.graph.import_notes.is_empty());
        let notes = w.rt.state().graph.import_notes.join("\n");
        assert!(
            notes.contains("1 script in the collection was not run."),
            "{notes}"
        );
        assert!(!notes.contains("s3cret"), "{notes}");
        let shown = w.rt.tree().to_string();
        assert!(shown.contains("needs missing"), "the variable is named");
        w.rt.update(|app, _| app.graph.ingest_payload = "not a definition".into());
        w.press("graph-ingest-run");
        assert!(
            w.rt.state().graph.import_notes.is_empty(),
            "the notes of the import before are gone"
        );
        w.until("the refusal", |app| !app.graph.ingest_busy);
        assert!(
            !w.rt.press_key("graph-ep-repeater-1"),
            "a request without its variable cannot be sent"
        );

        w.press("graph-ep-repeater-0");
        w.until("the request in Repeater", |app| {
            app.repeater
                .tabs
                .iter()
                .any(|t| t.text.starts_with("POST /a?key=q-s3cret") && t.text.contains("X-Own: 1"))
        });
    }

    #[test]
    fn an_identity_file_shows_the_path_from_an_account_to_a_secret() {
        use weft::kit::Tone;
        let mut w = window("lines", 3);
        w.press("graph-tabs:3");
        let kind = crate::panes::graph::IngestKind::Kubernetes;
        w.rt.update(|app, _| {
            app.graph.ingest_kind = kind;
            app.graph.ingest_cluster = "prod".to_string();
        });
        w.settle();
        let choose = |w: &mut Window, bytes: &[u8]| {
            let path = w._temp.path().join("rbac.yaml");
            std::fs::write(&path, bytes).unwrap();
            let choice = weft::FileChoice {
                tag: "graph-identity-file".into(),
                kind: weft::PanelKind::Open,
                paths: vec![path],
            };
            w.rt.update(|app, act| crate::panes::on_file_choice(app, act, &choice));
            w.until("the import", |app| !app.graph.ingest_busy);
            let toast = w.rt.state().toasts.shown().last().unwrap();
            (toast.tone, toast.text.clone())
        };

        let (tone, text) = choose(&mut w, b"kind: [unclosed");
        assert!(tone == Tone::Danger && text.contains("not valid"), "{text}");
        let over = vec![b' '; usize::try_from(workflow::MAX_IDENTITY_BYTES).unwrap() + 1];
        let (tone, text) = choose(&mut w, &over);
        assert!(tone == Tone::Danger && text.contains("failed"), "{text}");

        let (tone, text) = choose(&mut w, kind.sample_payload().as_bytes());
        assert_eq!(tone, Tone::Success, "{text}");
        let unknown = format!(
            "{}\n---\nkind: RoleBinding\nmetadata: {{name: z, namespace: shop}}\n\
             subjects: [{{kind: User, name: bob}}]\nroleRef: {{kind: Role, name: elsewhere}}\n",
            kind.sample_payload()
        );
        let (tone, text) = choose(&mut w, unknown.as_bytes());
        assert_eq!(tone, Tone::Warning, "{text}");
        let (start, goal) = (
            "k8s:prod:serviceaccount:shop/payments",
            "k8s:prod:secrets:shop",
        );
        w.until("the identities", |app| {
            app.graph.asset.nodes.iter().any(|n| n.id == goal)
        });
        w.press("graph-tabs:0");
        let choose_end = |w: &mut Window, id: &str, button: &str| {
            w.rt.update(|app, _| crate::panes::graph::actions::select_asset(app, id.into()));
            w.settle();
            w.press(button);
        };
        choose_end(&mut w, start, "graph-path-start");
        choose_end(&mut w, goal, "graph-path-goal");
        w.until("the path", |app| app.graph.route.hops().is_some());
        let steps: Vec<String> =
            w.rt.state()
                .graph
                .route
                .hops()
                .unwrap()
                .iter()
                .map(|h| h.id.clone())
                .collect();
        assert_eq!(steps, [start, "k8s:prod:role:shop/secret-reader", goal]);

        // Only the path is drawn, until every node is asked for again.
        w.press("graph-path-only");
        w.until("the path alone", |app| {
            app.graph.scene().is_some_and(|s| s.layout.nodes.len() == 3)
        });
        w.press("graph-path-step-1");
        assert_eq!(
            w.rt.state().graph.selected_asset_id.as_deref(),
            Some("k8s:prod:role:shop/secret-reader")
        );
        choose_end(&mut w, goal, "graph-path-start");
        choose_end(&mut w, start, "graph-path-goal");
        w.until("the answer that there is none", |app| {
            let found = app.graph.route.found.as_ref();
            found.is_some_and(|f| f.hops.is_none())
        });
        // A right the files name and do not hold may still be the way.
        let toast = w.rt.state().toasts.shown().last().unwrap();
        assert!(toast.text.contains("in no imported file"), "{}", toast.text);

        // The file taken out takes its identities with it, and the path between them.
        w.press("graph-tabs:3");
        w.press("graph-identity-remove-0");
        w.until("the identities gone", |app| {
            app.graph.asset.nodes.iter().all(|n| n.id != goal) && app.graph.route.start.is_none()
        });
    }

    #[test]
    fn an_import_that_lost_a_result_warns() {
        use weft::kit::Tone;
        let mut w = window("lines", 3);
        let import = |w: &mut Window| {
            w.rt.update(|app, _| {
                let kind = crate::panes::graph::IngestKind::NucleiJsonl;
                app.graph.ingest_kind = kind;
                app.graph.ingest_payload = kind.sample_payload().to_string();
                app.graph.last_ingest_report = None;
                crate::panes::graph::actions::run_ingest(app);
            });
            w.until("the import", |app| app.graph.last_ingest_report.is_some());
            let toast = w.rt.state().toasts.shown().last().unwrap();
            (toast.tone, toast.text.clone())
        };
        let db =
            w.rt.state()
                .host
                .as_ref()
                .unwrap()
                .workspace_dir
                .join("workspace.sqlite");
        let raw = rusqlite::Connection::open(db).unwrap();
        raw.execute_batch(
            "CREATE TRIGGER lost BEFORE INSERT ON findings
             BEGIN SELECT RAISE(ABORT, 'no room'); END",
        )
        .unwrap();
        let (tone, words) = import(&mut w);
        assert_eq!(tone, Tone::Warning, "{words}");
        assert!(words.contains("no room"), "{words}");
        raw.execute_batch("DROP TRIGGER lost").unwrap();
        assert_eq!(import(&mut w).0, Tone::Success);
    }

    /// Answers every connection on 127.0.0.1 with a small page until the returned flag is set.
    fn serve_page() -> (u16, Arc<std::sync::atomic::AtomicBool>) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = "<html><head><title>Lab shop</title></head><body>hi</body></html>";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: labd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (port, stop)
    }

    #[test]
    fn enriching_a_host_through_the_scope_policy_adds_it_to_the_graph() {
        let (port, stop) = serve_page();
        let mut w = window("lines", 3);
        w.press("graph-tabs:3");
        let target = format!("http://127.0.0.1:{port}");
        w.rt.update(|app, _| app.graph.enrich_target = target.clone());
        w.settle();
        w.press("graph-enrich-btn");
        let origin = format!("origin:127.0.0.1:{port}");
        w.until("the enriched origin in the graph", |app| {
            app.graph.asset.nodes.iter().any(|n| {
                n.id == origin
                    && n.metadata["status_code"] == 200
                    && n.metadata["title"] == "Lab shop"
            })
        });
        assert!(!w.rt.state().graph.enrich_busy, "the button is free again");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    }

    #[test]
    fn a_new_host_is_enriched_only_while_the_switch_is_on_and_stop_all_turns_it_off() {
        let (last, stop_last) = serve_page();
        let (earlier, stop_earlier) = serve_page();
        let (later, stop_later) = serve_page();
        let mut w = window("lines", 3);
        w.press("graph-tabs:3");
        let host = w.rt.state().host.clone().unwrap();
        // An unscoped workspace sends nothing nobody asked for.
        *host.scope.blocking_lock() =
            policy::ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
        let add = |port: u16| {
            host.store
                .upsert_asset(
                    &asset(&format!("http://127.0.0.1:{port}"), AssetKind::Origin),
                    1,
                )
                .unwrap();
        };
        let enriched = |port: u16| {
            host.store
                .asset(&format!("origin:127.0.0.1:{port}"))
                .unwrap()
                .is_some()
        };
        assert!(!host.auto_enriching(), "off until the person turns it on");
        add(earlier);
        w.press("graph-ingest-auto");
        assert!(host.auto_enriching());
        add(later);
        w.until("the new host enriched", |_| enriched(later));
        assert!(!enriched(earlier), "added while off: nothing was sent");

        // What a signed scope that ends or is replaced stops: the switches stay on, and work.
        host.authz.set(true);
        host.runtime()
            .block_on(policy::stop::stop_sending(std::time::Duration::from_secs(
                3,
            )));
        assert!(host.authz.is_on());
        add(last);
        w.until("a host after the stop enriched", |_| enriched(last));
        host.authz.set(false);

        let report = host
            .runtime()
            .block_on(policy::stop::stop_all(std::time::Duration::from_secs(3)));
        assert_eq!(report.notes, [policy::stop::NOTE_ENRICH_OFF]);
        assert!(!host.auto_enriching());

        for (port, stop) in [
            (earlier, stop_earlier),
            (later, stop_later),
            (last, stop_last),
        ] {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        }
    }

    #[test]
    fn the_close_reason_typed_for_one_hypothesis_is_not_the_next_ones() {
        let mut w = window("lines", 3);
        w.press("graph-tabs:2");
        for (n, statement) in ["first", "second"].into_iter().enumerate() {
            w.rt.update(|app, _| {
                app.graph.hyp_statement = statement.into();
                actions::add_hypothesis(app);
            });
            w.until("the hypothesis", |app| app.graph.hypotheses.len() == n + 1);
        }
        let ids: Vec<String> =
            w.rt.state()
                .graph
                .hypotheses
                .iter()
                .map(|h| h.id.clone())
                .collect();
        w.press(&format!("graph-hyp-row-{}", ids[0]));
        w.rt.update(|app, _| app.graph.hyp_transition_note = "holds in every tenant".into());
        w.press(&format!("graph-hyp-row-{}", ids[1]));
        assert!(
            w.rt.state().graph.hyp_transition_note.is_empty(),
            "choosing another hypothesis drops what was typed for the first"
        );
    }
}
