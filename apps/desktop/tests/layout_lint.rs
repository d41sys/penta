//! The layout lint: Hallmark's rules for this app, checked on the element tree.
//!
//! `every_pane` opens each pane (and Settings, and the shell's own menus) in the headless app at
//! 480x820, 680x820, 900x600, 1280x800 and 1512x949, light and dark, in both looks of Parts, over
//! every page its `tests/layout_pages/<id>.pages` lists. It dumps the tree (script step `tree`)
//! and checks it. Each pane's page is also walked in a new workspace's profile, WebApi (the
//! other pages run with All). `LAYOUT_LINT_PANE=<id>` runs one pane; `LAYOUT_LINT_PARTS=lines|surfaces` runs
//! one look; `LAYOUT_LINT_SHOTS=<dir>` also writes a picture of each case
//! (`<case>-<W>x<H>-<theme>.png` in the default look, Lines; `…-surfaces.png` in the other).
//! Findings print as `owner@size theme case: rule: element:
//! detail`. Every rule is 0 for every pane: there is no baseline, and one finding fails.
//!
//! The tree has bounds, roles, keys, labels, texts, tooltips, scroll extents and field values; it
//! has no font size, weight, family, padding or clip. Those are inferred:
//! - a text's size and weight from its width and height, measured with Weft's own text engine
//!   at every candidate size, weight and family (a text whose box is wider or narrower than its
//!   glyphs, or sits under a tooltip, is only checked by its line height);
//! - a clip from the window, the island and every scroll view in an axis it does not scroll.
//!
//! The rules, numbered as `local://penta-weft-hallmark.md` § 6:
//! 1. `control-size`: a control is 32 high in a pane body, 28 in the top bar and an island
//!    header; a control in a row is centred on the row within 0.5 px.
//! 2. `type`: a text's size is on the scale (11, 12, 13, 15, 17, 22) and its weight is 400 or 600
//!    (500 is only looked for inside a tab, a button, a toggle or a tag: a width cannot tell it
//!    from 400 elsewhere). A text inside a checkbox, a switch or a radio is a whole number of
//!    18 px body or 16 px label lines: Weft's own 15 px label (a pane that built one directly,
//!    not through `ui::checkbox`, `ui::switch` or `ui::radio_group`) is neither. A run that saw
//!    no check control with words walked none of them and fails.
//! 3. `spacing`: gaps between siblings, and a row's leading inset, are on the scale
//!    (0, 2, 4, 8, 12, 16, 24, 40).
//! 4. `inset`: what starts within 28 px of a region's left edge (the island's inside edge, or a
//!    vertical hairline in it) starts on the 16 px inset line.
//! 5. `clip`: nothing is cut off by the window, its island or a scroll view; a text that does
//!    not fit truncates under a tooltip; no text in a control wraps; no grid or field scrolls
//!    sideways at rest (a clipped placeholder, a half-cut column); no scroll view in a list's
//!    detail (`<split>-detail`) is squeezed under two rows over empty room.
//! 6. `stretch`: a segmented control's segments, a select and a button hug their labels.
//! 7. `rules`: a boundary has one device. Two parallel rules within 24 px of each other with
//!    nothing but padding between them are one too many, and a rule directly under a section or
//!    region title (a heading, or 15+ px at 600), on its own or opening the group under it,
//!    draws a line under a name for the content it names. The island header's rule is the one
//!    structural rule and is exempt from the second. A rule has room on both sides: text or a
//!    control within 4 px of it is flush. Actions that end a group are parted from its rows by
//!    a gap, never by a rule over them. The tree has no fill or border field, so a rule is a
//!    childless box at most 1.5 px high and 24 px wide, and "a rule plus a surface step" is not
//!    detected.
//!
//! Parts (Settings › Appearance › Parts, `ui::part`); every page runs in both looks, Lines and
//! Surfaces, and a finding of the Surfaces look says `surfaces` after its case:
//! 8. `parts`: a side of a split is a part; two parts are told apart by a divider (Lines) or a
//!    gap (Surfaces), never by touching, and a look draws nothing of the other; no title strip
//!    is made by hand (a `Role::Heading` in a pane's source).
//! 9. `fill`: every grey fill (`color::well`, `color::strip`, `color::surface`, the theme's
//!    sunken or raised fills) has a radius. `ui::part` gives a well its radius, its 1 px line
//!    and its look. The tree has no fill or radius, so this reads a pane's source for a fill
//!    with no `.radius(` in its builder chain.
//! 10. `segment`: a segmented control's segments keep the room of their semibold words, each
//!    digit counted as the widest one, so a segment's width is the same chosen or not and the
//!    same whatever number a count in its words shows.
//! 11. `alone`: a switch or a select is at the end of its label's line, not alone on a line
//!    under it.
//! 12. `card`: in Lines, no keyed box the source fills or outlines with a radius, large, with room
//!    round it on two sides or more inside its region: a card. Lines has parts flush to their
//!    region and told apart by a hairline.
//!
//! Screen readers:
//! 13. `name`: every element a person operates in the accessibility tree (a button, checkbox,
//!    switch, radio, slider, text field, select, tab, link or menu item) has a name: its words,
//!    its `.label(..)`, its tooltip, or the element that labels it. Read from the tree the
//!    script step `a11y` dumps, once per page, at 1512x949 in the dark theme and Lines: the
//!    names do not depend on the size, the theme or the look.
//!
//! Page checks:
//! 14. `region`: where the regions of Site map, Scope, Issue definitions, Scans and Collaborator
//!    lie on the page that shows them (`regions`): a form column centred in its pane with its
//!    bar in it, the parts of a split reaching the pane's edge and bottom with a gutter between.
//!    Run at 1280x800 and 1512x949, light, Lines.
//!
//! § 6's rule 7 (copy: middle dots, eyebrows) is waived: the owner keeps React's words.
//!
//! `LAYOUT_LINT_LOCALE=<tag>` runs the pages under that system language (`vi`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/callbacks.rs"]
mod callbacks;
mod common;
#[path = "common/fill.rs"]
mod fill;
mod net;
#[path = "common/panes.rs"]
mod pane_seed;
#[path = "common/verdicts.rs"]
mod verdicts;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use common::{T0, app, seed_history};
use domain::WorkspaceStore;
use serde_json::Value;
use weft_text::{FontFeatures, FontSystem, LayoutOptions, TextRun, TextStyle};

// ---- The system's numbers ----------------------------------------------------------------

/// The type scale, px.
const TYPE_SCALE: [f32; 6] = [11.0, 12.0, 13.0, 15.0, 17.0, 22.0];
/// The line heights `ui::text` gives its roles, px.
const ROLE_LINES: [f32; 6] = [14.0, 16.0, 18.0, 20.0, 24.0, 28.0];
/// The weights text is set in: regular and semibold.
const WEIGHTS: [u16; 2] = [400, 600];
/// The weight of the words of a tab (`ui::tab_words`) and of weft's own buttons, toggles and tags.
const TAB_WEIGHT: u16 = 500;
const SPACE_SCALE: [f32; 8] = [0.0, 2.0, 4.0, 8.0, 12.0, 16.0, 24.0, 40.0];
const INSET: f32 = 16.0;
/// The width of a well's line in Lines (`ui::part`'s `LINE`).
const WELL_LINE: f32 = 1.0;
const CONTROL_H: f32 = 32.0;
const CHROME_CONTROL_H: f32 = 28.0;
/// A segment's room each side of its label.
const SEGMENT_PAD: f32 = 12.0;
/// How much wider than its shown label a select may be: room for a longer option.
const SELECT_SLACK: f32 = 160.0;
/// How much wider than its words a button may be: its padding, an icon and its gap, and room
/// for the longer words of another state ("Run" / "Running…").
const BUTTON_SLACK: f32 = 96.0;
const SIZES: [(u32, u32); 5] = [(480, 820), (680, 820), (900, 600), (1280, 800), (1512, 949)];
const EPS: f32 = 0.5;
/// The line heights of the body role (18) and the label role (16, a segmented control's cells,
/// which also carry the radio role) at the 13 px UI font.
const BODY_LINE: f32 = 18.0;
const LABEL_LINE: f32 = 16.0;
/// The check controls seen with their words at a whole number of lines: a run that saw none
/// walked none of them.
static CHECK_WORDS: AtomicUsize = AtomicUsize::new(0);
/// A grid cell's padding at its end.
const CELL_PAD: f32 = 8.0;
/// The longest thing a label calls a word.
const DATA_TOKEN: usize = 32;
/// The panes, by the prefix of their keys, and Settings, a panel over the window that is no pane.
static PANES: LazyLock<Vec<String>> = LazyLock::new(|| {
    panes()
        .into_iter()
        .map(|(id, _)| id)
        .chain(["settings".to_string()])
        .collect()
});
/// One echo server for every page that sends a request.
static ECHO: LazyLock<u16> = LazyLock::new(net::echo_server);

/// The words of the window in `language`.
fn catalog(language: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("locales/{language}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `steps` with each `{word:key}` as the catalog says it, so that a page expects a label in the
/// language it runs in. `{word:key name=value}` fills the `{name}` of the message.
fn say(steps: &str, words: &Value) -> String {
    let mut out = String::new();
    let mut rest = steps;
    while let Some((before, after)) = rest.split_once("{word:") {
        let (word, tail) = after.split_once('}').expect("a {word:key} is closed");
        let mut parts = word.split(' ');
        let key = parts.next().unwrap_or_default();
        let mut said = words[key]
            .as_str()
            .unwrap_or_else(|| panic!("no catalog says {key}"))
            .to_string();
        for (name, value) in parts.filter_map(|p| p.split_once('=')) {
            said = said.replace(&format!("{{{name}}}"), value);
        }
        out.push_str(before);
        out.push_str(&said);
        rest = tail;
    }
    out.push_str(rest);
    out
}

// ---- Shots -------------------------------------------------------------------------------

/// How the window tells its parts apart (Settings › Appearance › Parts). Every case runs in
/// both; `LAYOUT_LINT_PARTS=lines` or `surfaces` runs one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Look {
    Lines,
    Surfaces,
}

impl Look {
    const ALL: [Look; 2] = [Look::Lines, Look::Surfaces];

    fn id(self) -> &'static str {
        match self {
            Look::Lines => "lines",
            Look::Surfaces => "surfaces",
        }
    }

    /// The looks this run lints.
    fn wanted() -> Vec<Look> {
        match std::env::var("LAYOUT_LINT_PARTS").ok().as_deref() {
            Some(only) => Look::ALL.into_iter().filter(|l| l.id() == only).collect(),
            None => Look::ALL.to_vec(),
        }
    }
}

/// One dumped tree and where it came from.
struct Shot {
    case: String,
    page: String,
    size: (u32, u32),
    dark: bool,
    look: Look,
    tree: Node,
    /// The accessibility tree (script step `a11y`), taken at one size per page.
    names: Option<Value>,
}

impl Shot {
    fn place(&self) -> String {
        let theme = if self.dark { "dark" } else { "light" };
        let mut s = format!("{}x{} {theme} {}", self.size.0, self.size.1, self.case);
        if !self.page.is_empty() {
            s.push('/');
            s.push_str(&self.page);
        }
        if self.look == Look::Surfaces {
            s.push_str(" surfaces");
        }
        s
    }
}

/// A case run in a new workspace's profile, WebApi, has this before its name; every other runs
/// with All, as `seed` leaves it.
const WEB_API: &str = "webapi-";

/// A workspace held to a scope somebody signed, whose key nobody trusted on this computer yet,
/// and which denies more than that scope does.
fn seed_signed_scope(folder: &Path) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let signed = policy::sign_engagement_scope(
        policy::EngagementScopeSpec {
            engagement_id: "ENG-2027-04".to_string(),
            issuer: "Shop Example Ltd".to_string(),
            not_before_ms: policy::parse_scope_time("2026-01-05T09:00:00Z").unwrap(),
            not_after_ms: policy::parse_scope_time("2096-01-05T18:00:00Z").unwrap(),
            allow_hosts: vec!["shop.example".to_string(), "*.api.shop.example".to_string()],
            deny_hosts: vec!["pay.shop.example".to_string()],
            allow_loopback_lab: false,
            passive_only_lock: false,
        },
        &policy::SigningKeyPair::from_seed_hex(&"5a".repeat(32)).unwrap(),
    )
    .unwrap();
    store
        .set_kv(policy::SIGNED_SCOPE_KEY, &signed.to_json().unwrap(), T0)
        .unwrap();
    let saved = serde_json::json!({
        "allow": ["shop.example", "*.api.shop.example"],
        "deny": [
            "pay.shop.example", "ads.shop.example", "bank.shop.example", "chat.shop.example",
            "login.shop.example", "mail.shop.example", "status.shop.example",
        ],
        "allow_loopback_lab": false,
        "rules": [{ "kind": "exclude", "host": "shop.example", "path": "/logout" }],
    });
    store
        .set_kv(policy::SAVED_SCOPE_KEY, &saved.to_string(), T0)
        .unwrap();
}

/// An installed plugin that prints three lines and turns them into a table.
fn seed_parsed_plugin(folder: &Path) {
    let dir = folder.join(".penta/workspace/plugins/port-report");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, text) in [
        (
            "plugin.yaml",
            include_str!("fixtures/port-report/plugin.yaml"),
        ),
        (
            "GUIDE.md",
            "# Port report\n\nPrints the ports of a saved scan.\n",
        ),
        (
            "parser.luau",
            include_str!("fixtures/port-report/parser.luau"),
        ),
    ] {
        std::fs::write(dir.join(name), text).unwrap();
    }
}

/// The seeded workspace a case runs over: History's exchanges and two Repeater tabs, with the
/// Appearance › Parts look saved the way Settings saves it.
fn workspace(case: &str, look: Look) -> PathBuf {
    // One folder per process: two runs at once must not wipe each other's workspace and trees.
    let folder = seed_history(&format!("lint-{case}-{}-{}", look.id(), std::process::id()));
    pane_seed::seed_panes(&folder);
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    // The payload of a scan that is over: what the Collaborator page's request carries.
    store
        .add_oast_payloads(&[domain::OastPayload {
            id: "lintpayload000000001".to_string(),
            created_at_ms: 1,
            server: String::new(),
            run: "earlier scan".to_string(),
            probe_json: String::new(),
            settled: false,
        }])
        .unwrap();
    // The proxy on a port of the case's own: the default one may be the owner's running app's.
    // Its upstream rules, certificate and passthrough host name no host another case sends to.
    let listener = serde_json::json!({
        "bind_address": "127.0.0.1",
        "port": net::free_port(),
        "upstream_rules": [
            {"id": "rule-1", "enabled": true, "destination": "*.corp.example", "kind": "http",
             "proxy_host": "proxy.corp.example", "proxy_port": 3128},
            {"id": "rule-2", "enabled": false, "destination": "*.onion", "kind": "socks5",
             "proxy_host": "127.0.0.1", "proxy_port": 9050, "username": "analyst"},
        ],
        "client_certs": [{"id": "cert-1", "enabled": false, "destination": "api.corp.example",
                          "subject": "CN=analyst, O=Corp"}],
        "tls_passthrough": ["pinned.bank.example"],
        "host_overrides": [
            {"id": "host-1", "enabled": true, "host": "*.shop.corp.example", "address": "10.20.0.5"},
            {"id": "host-2", "enabled": false, "host": "old.corp.example:8443", "address": "2001:db8::5"},
            {"id": "host-3", "enabled": false, "host": "*.shop.corp.example", "address": "10.20.0.6"},
        ],
        "timeouts": {"connect": 20, "idle": 120},
    })
    .to_string();
    store.set_kv("proxy_listener_json", &listener, T0).unwrap();
    if case.ends_with("sitemap") {
        seed_scripts(&folder, &store);
    }
    if case.ends_with("scans") {
        seed_chat(&folder, &store);
    }
    // The account column, its filter and the Open browser menu only show with accounts.
    if case.ends_with("history") || case.ends_with("shell") {
        seed_accounts(&store);
    }
    if case.ends_with("settings") {
        seed_profiles(&folder, &store);
    }
    if case.ends_with("workflows") {
        seed_baseline(&store);
    }
    if case.starts_with(WEB_API) {
        store.set_kv("weft_profile", "web_api", T0).unwrap();
    }
    // A picture for the pages to attach, outside the workspace folder the Files pane lists.
    std::fs::write(
        attachable(&folder),
        include_bytes!("fixtures/screenshot.png"),
    )
    .unwrap();
    store
        .set_kv(
            "weft_appearance",
            &serde_json::json!({ "parts": look.id() }).to_string(),
            T0,
        )
        .unwrap();
    folder
}

/// A baseline no run of this build meets: its distiller made a few bytes of context.
fn seed_baseline(store: &WorkspaceStore) {
    let checks = workflow::REGRESSION_CHECK_IDS.map(|id| workflow::BenchmarkCheckResult {
        id: id.to_string(),
        name: id.to_string(),
        passed: true,
        correct: true,
        detail: String::new(),
        duration_ms: 10,
        deterministic: true,
        max_latency_ms: 5_000,
        within_latency_budget: true,
        context_bytes: (id == "BENCH-04").then_some(10),
        max_context_bytes: None,
        metrics: None,
    });
    workflow::BenchmarkBaseline::from_checks(&checks, &workflow::BenchmarkBudget::default(), T0)
        .unwrap()
        .save(store)
        .unwrap();
}

/// A host of the Site map's own, after every other: a page's inline script and a bundle that
/// name endpoints (one of them called), hold a key and packages and point to a source map.
fn seed_scripts(folder: &Path, store: &WorkspaceStore) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let blobs = domain::BlobStore::open(&layout.blobs_dir).unwrap();
    let key = format!("AKIA{}", "Z3MTL7QKD5WJ9R2P");
    let bundle = format!(
        "var k=\"{key}\";fetch(\"/api/orders\");fetch(`/api/orders/${{id}}/refunds`);\
         fetch(\"/api/session\");r(\"./node_modules/@scope/logger/index.js\")\n\
         //# sourceMappingURL=app.js.map\n"
    );
    for (host, path, content_type, body) in [
        (
            "zz.example",
            "/",
            "text/html",
            "<script src=\"/static/jquery-1.8.3.min.js\"></script>\
             <script>fetch(\"/rest/admin/users\")</script>",
        ),
        (
            "zz.example",
            "/static/app.js",
            "application/javascript",
            bundle.as_str(),
        ),
        ("zz.example", "/api/session", "application/json", "{}"),
        // A script of another host that only the page loaded.
        (
            "cdn.example",
            "/widget.js",
            "application/javascript",
            "fetch(\"/api/widget/config\")",
        ),
    ] {
        let mut headers = domain::HeaderList::new();
        headers.push("Content-Type", content_type);
        let record = domain::TrafficRecord {
            timestamp_ms: T0,
            method: "GET".to_string(),
            host: format!("{host}:443"),
            path: path.to_string(),
            status_code: 200,
            response_blob_hash: Some(blobs.put(body.as_bytes(), &domain::blobs::pin()).unwrap()),
            request_headers_json: format!(
                r#"[["Host","{host}"],["Referer","https://zz.example/"]]"#
            ),
            response_headers_json: headers.to_json(),
            scheme: domain::TrafficScheme::Https,
            state: domain::TrafficState::Complete,
            ..domain::TrafficRecord::default()
        };
        store
            .record_traffic_timed(&record, "", body, Some(5))
            .unwrap();
    }
}

/// History's numbers of the requests [`seed_chat`] adds: a chatbot that works, one that fails on
/// every message, and one that fails after the two harmless questions.
const CHAT: i64 = 50;
const CHAT_DOWN: i64 = 51;
const CHAT_LIMIT: i64 = 52;

/// Messages to the echo server's chatbots, for the test of an AI app.
fn seed_chat(folder: &Path, store: &WorkspaceStore) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let blobs = domain::BlobStore::open(&layout.blobs_dir).unwrap();
    let asked = r#"{"message":"Where is my order?","conversation":"c-1"}"#;
    for (number, path) in [
        (CHAT, "/chat"),
        (CHAT_DOWN, "/chat/down"),
        (CHAT_LIMIT, "/chat/limit"),
    ] {
        let record = domain::TrafficRecord {
            timestamp_ms: T0,
            method: "POST".to_string(),
            host: format!("127.0.0.1:{}", *ECHO),
            path: path.to_string(),
            status_code: 200,
            request_blob_hash: Some(blobs.put(asked.as_bytes(), &domain::blobs::pin()).unwrap()),
            request_headers_json: r#"[["Content-Type","application/json"]]"#.to_string(),
            scheme: domain::TrafficScheme::Http,
            state: domain::TrafficState::Complete,
            ..domain::TrafficRecord::default()
        };
        let id = store
            .record_traffic_timed(&record, asked, "", Some(5))
            .unwrap();
        assert_eq!(id, number, "the seeded History grew: change the numbers");
    }
}

/// Two saved identities and an exchange from each one's browser.
fn seed_accounts(store: &WorkspaceStore) {
    let names = ["admin", "a-viewer-with-a-rather-long-name@customer.example"];
    let identities: Vec<Value> = names
        .iter()
        .map(|name| serde_json::json!({ "name": name, "headers": { "Cookie": "sid=1" } }))
        .collect();
    let settings = serde_json::json!({ "config": { "identities": identities } }).to_string();
    store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings, T0)
        .unwrap();
    for name in names {
        let record = domain::TrafficRecord {
            timestamp_ms: T0,
            method: "GET".to_string(),
            host: "shop.example:443".to_string(),
            path: "/account".to_string(),
            status_code: 200,
            scheme: domain::TrafficScheme::Https,
            state: domain::TrafficState::Complete,
            ..domain::TrafficRecord::default()
        };
        store
            .recording_as(name)
            .record_traffic_timed(&record, "", "", Some(5))
            .unwrap();
    }
}

/// The profiles of two account browsers in the app's own home, one of an account that is gone.
fn seed_profiles(folder: &Path, store: &WorkspaceStore) {
    let place = format!(
        "{}\0{}",
        store.local_key().unwrap(),
        store.workspace_id().unwrap()
    );
    let key = blake3::hash(place.as_bytes()).to_hex();
    let root = folder
        .parent()
        .unwrap()
        .join("home/.penta/account-browsers")
        .join(&key.as_str()[..32]);
    let names = ["admin", "a-viewer-with-a-rather-long-name@customer.example"];
    for (folder, name) in ["one", "two"].into_iter().zip(names) {
        let profile = root.join(folder);
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("penta-account"), name).unwrap();
    }
}

/// What `{attach}` in a page's steps names.
fn attachable(folder: &Path) -> PathBuf {
    folder.parent().unwrap().join("login-page.png")
}

/// Runs `setup` then each page's steps once, in the light theme, over a fresh seeded workspace
/// named for `slot`, and reads back the trees: one per page, theme and size. Shots are reported
/// under `case`.
fn run(
    slot: &str,
    case: &str,
    setup: &str,
    pages: &[(&str, &str)],
    unreadable: bool,
    look: Look,
) -> Vec<Shot> {
    let folder = workspace(slot, look);
    if unreadable {
        // What a pane keeps in the store, saved as something it cannot read.
        let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        for kv in ["blue_incidents_v1", "remote_mcp_servers_json"] {
            store.set_kv(kv, "{ not json", T0).unwrap();
        }
        // Policy & GRC: a chosen framework whose saved posture does not parse.
        store.set_kv("grc.active", "nist_csf_2", T0).unwrap();
        store
            .set_kv("grc.posture.nist_csf_2", "{ not json", T0)
            .unwrap();
        // A vault row with no key file to open it: the vault reads "Unreadable".
        store
            .upsert_vault_secret_row(&domain::VaultSecretRow {
                canonical_key: "engagement/api/token".into(),
                env: "engagement".into(),
                folder: "api".into(),
                name: "token".into(),
                sealed_record_json: "{}".into(),
                updated_at_ms: T0,
            })
            .unwrap();
        // A repository whose configuration includes another file, as a CI checkout's does: the
        // Files panel says why it shows no git marks.
        let git = folder.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(
            git.join("config"),
            "[includeIf \"gitdir:/\"]\n\tpath = elsewhere\n",
        )
        .unwrap();
    }
    if case.ends_with(".judged") {
        verdicts::seed_verdicts(&folder);
    }
    match case {
        "scope.seeded" => seed_signed_scope(&folder),
        "extensions.seeded" => seed_parsed_plugin(&folder),
        "collaborator.called" => callbacks::seed_callbacks(&folder),
        _ => {}
    }
    let dir = folder.parent().unwrap().join("trees");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    let shots = std::env::var_os("LAYOUT_LINT_SHOTS").map(PathBuf::from);
    if let Some(s) = &shots {
        std::fs::create_dir_all(s).unwrap();
    }
    let (widest_w, widest_h) = SIZES[SIZES.len() - 1];
    // `LAYOUT_LINT_LOCALE=vi` lints the pages in that language.
    let language = std::env::var("LAYOUT_LINT_LOCALE").ok();
    let words = catalog(language.as_deref().unwrap_or("en"));
    let locale = language.map_or(String::new(), |l| format!("locale {l}\n"));
    let mut script =
        format!("size {widest_w} {widest_h}\na11y on\n{locale}settle\n{setup}tick 100\nsettle\n");
    let mut wanted = Vec::new();
    let attach = attachable(&folder).canonicalize().unwrap();
    for (page, steps) in pages {
        let steps = steps.replace("{attach}", &attach.display().to_string());
        let steps = say(&steps, &words);
        script.push_str(&format!(
            "dark off\nsize {widest_w} {widest_h}\nsettle\n{steps}tick 100\nsettle\n"
        ));
        for dark in [false, true] {
            script.push_str(if dark { "dark on\n" } else { "dark off\n" });
            let theme = if dark { "dark" } else { "light" };
            for (w, h) in SIZES {
                let name = if page.is_empty() {
                    format!("{case}-{w}x{h}-{theme}")
                } else {
                    format!("{case}-{page}-{w}x{h}-{theme}")
                };
                let file = dir.join(format!("{name}.json"));
                script.push_str(&format!("size {w} {h}\nsettle\ntree {}\n", file.display()));
                if let Some(s) = &shots {
                    let look = match look {
                        Look::Lines => "",
                        Look::Surfaces => "-surfaces",
                    };
                    script.push_str(&format!(
                        "shot {}\n",
                        s.join(format!("{name}{look}.png")).display()
                    ));
                }
                // The names a screen reader says do not depend on the size or the look: one
                // dump per page, at the widest size in the dark theme, in Lines.
                let names = (look == Look::Lines && dark && (w, h) == (widest_w, widest_h))
                    .then(|| dir.join(format!("{name}-a11y.json")));
                if let Some(file) = &names {
                    script.push_str(&format!("a11y {}\n", file.display()));
                }
                wanted.push((*page, (w, h), dark, file, names));
            }
        }
    }
    let path = dir.join(format!("{case}.weft"));
    std::fs::write(&path, script).unwrap();
    let mut command = app(&folder);
    if slot.starts_with("pane-terminal") {
        // The terminal's pages replay recorded sessions: a shell's speed is no part of a layout.
        command.env(
            "PENTA_TERMINAL_REPLAY",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/layout_pages/terminal-replay"
            ),
        );
    }
    let out = command
        .args(["--script", &path.display().to_string()])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "the {case} case did not run:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shots = wanted
        .into_iter()
        .map(|(page, size, dark, file, names)| {
            let read = |file: &Path| -> Value {
                serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
            };
            let json = read(&file);
            Shot {
                case: case.to_string(),
                page: page.to_string(),
                size,
                dark,
                look,
                tree: Node::from(&json),
                names: names.map(|f| read(&f)),
            }
        })
        .collect();
    // A case that ran leaves nothing behind: its workspace, home and trees are tens of
    // megabytes, and there is one per pane. One that failed above keeps them to be read.
    std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    shots
}

/// Every pane the app has, as (id, title), read from the `Pane` enum's own tables so a new pane
/// is linted the day it is added.
fn panes() -> Vec<(String, String)> {
    let src = std::fs::read_to_string("src/panes/mod.rs").unwrap();
    let src = src.split("impl Pane {").nth(1).unwrap();
    let table = |func: &str| -> Vec<(String, String)> {
        let body = src.split(func).nth(1).unwrap();
        body[..body.find("\n    }\n").unwrap()]
            .lines()
            .filter_map(|l| {
                let (variant, value) = l.trim().strip_prefix("Pane::")?.split_once(" => \"")?;
                Some((variant.to_string(), value.strip_suffix("\",")?.to_string()))
            })
            .collect()
    };
    let titles: HashMap<String, String> = table("pub fn title(self)").into_iter().collect();
    table("pub fn id(self)")
        .into_iter()
        .map(|(variant, id)| (id, titles[&variant].clone()))
        .collect()
}

/// A pane's pages beyond the one it opens on: `tests/layout_pages/<id>.pages`, blocks of
/// `== name` over the script steps that reach the page from the one before. In the steps,
/// `{echo}` is the port of a server that answers every request, `{chat}` the History number of a
/// request to its chatbot (`{chat_down}` and `{chat_limit}`: to one that fails at once, or after
/// two messages), and `{free1}` and `{free2}` are ports nothing listens on: a page never names a
/// port of its own. `{fixtures}` is the absolute path of `tests/fixtures`: a page never names a
/// path of the machine it was written on.
fn pane_pages(id: &str) -> Vec<(String, String)> {
    let mut pages = vec![(String::new(), String::new())];
    let files = std::iter::once(id).chain(
        SUB_PAGES
            .iter()
            .filter(|(pane, _)| *pane == id)
            .map(|(_, sub)| *sub),
    );
    for name in files {
        pages_of(name, &mut pages);
    }
    pages
}

/// Panes that host another surface: the pages of `.1` (`tests/layout_pages/<.1>.pages`) are
/// walked in the pane `.0` after its own, each file's first page opening its sub-tab.
const SUB_PAGES: [(&str, &str); 1] = [("dynamic-re", "protocols")];

/// Adds the pages of `tests/layout_pages/<name>.pages` to `pages`.
fn pages_of(name: &str, pages: &mut Vec<(String, String)>) {
    let id = name;
    let file = Path::new("tests/layout_pages").join(format!("{id}.pages"));
    let steps = std::fs::read_to_string(file).unwrap_or_default();
    assert!(
        !steps.contains("/Users/") && !steps.contains("/home/"),
        "{id}.pages names a path of one machine; use {{fixtures}} or the workspace"
    );
    let steps = if steps.contains('{') {
        steps
            .replace("{echo}", &ECHO.to_string())
            .replace("{jwt}", &fill::lab_jwt())
            .replace("{chat}", &CHAT.to_string())
            .replace("{chat_down}", &CHAT_DOWN.to_string())
            .replace("{chat_limit}", &CHAT_LIMIT.to_string())
            .replace("{free1}", &net::free_port().to_string())
            .replace("{free2}", &net::free_port().to_string())
            .replace(
                "{fixtures}",
                &Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .display()
                    .to_string(),
            )
    } else {
        steps
    };
    let mut open = false;
    for line in steps.lines() {
        match line.strip_prefix("== ") {
            Some(name) => {
                open = true;
                pages.push((name.trim().to_string(), String::new()));
            }
            None if open => {
                let steps = &mut pages.last_mut().unwrap().1;
                steps.push_str(line);
                steps.push('\n');
            }
            None => {}
        }
    }
}

/// Opens `title` from the command palette, walks the pages of `id` (a pane, or `shell` for the
/// chrome's own menus, palette and tab strip) and lints them for what `id` draws. A pane with a
/// `<id>.unreadable.pages` file is walked a second time, over a workspace whose stored lists do
/// not parse, for the notices only that state shows; one with a `<id>.judged.pages` file over
/// findings a person judged and a newer result disagrees on; one with a `<id>.seeded.pages` file
/// over what [`run`] seeds for that case alone, `<id>.called.pages` over callbacks of every kind.
fn pane_findings(id: &str, title: &str) -> Vec<Finding> {
    // Settings opens from its shortcut; a pane from the command palette.
    let setup = if id == "settings" {
        "key , cmd\ntick 300\n".to_string()
    } else {
        format!("key k cmd\ntick 100\nsettle\ntype {title}\ntick 100\nkey Enter\ntick 200\n")
    };
    let mut found = Vec::new();
    // As the pane opens in the WebApi profile: what differs there is what the lists and the
    // group tabs hold, so the shell also shows its + menu.
    let web_api: &[(&str, &str)] = if id == "shell" {
        &[("", ""), ("add-menu", "press shell-add\n")]
    } else {
        &[("", "")]
    };
    for look in Look::wanted() {
        let mut cases = Vec::new();
        for (name, unreadable) in [
            (id.to_string(), false),
            (format!("{id}.unreadable"), true),
            (format!("{id}.judged"), false),
            (format!("{id}.called"), false),
            (format!("{id}.seeded"), false),
        ] {
            let pages = pane_pages(&name);
            if name != id && pages.len() == 1 {
                continue;
            }
            let pages: Vec<(&str, &str)> = pages.iter().map(|(n, s)| (&**n, &**s)).collect();
            cases.extend(run(
                &format!("pane-{name}"),
                &name,
                &setup,
                &pages,
                unreadable,
                look,
            ));
        }
        cases.extend(run(
            &format!("{WEB_API}pane-{id}"),
            &format!("{id}.webapi"),
            &setup,
            web_api,
            false,
            look,
        ));
        found.extend(
            cases
                .iter()
                .flat_map(|shot| {
                    let mut found = lint_shot(shot);
                    found.extend(names(shot));
                    found.extend(regions(shot));
                    found
                })
                .filter(|f| f.owner == id),
        );
    }
    found.extend(source_findings(id));
    found
}

// ---- The tree ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
struct Rect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl Rect {
    fn right(&self) -> f32 {
        self.x + self.w
    }
    fn bottom(&self) -> f32 {
        self.y + self.h
    }
    fn cy(&self) -> f32 {
        self.y + self.h / 2.0
    }
    fn empty(&self) -> bool {
        self.w <= 0.0 || self.h <= 0.0
    }
    /// Not even a spacer: no width and no height.
    fn nothing(&self) -> bool {
        self.w <= 0.0 && self.h <= 0.0
    }
    fn overlaps_y(&self, o: &Rect) -> bool {
        self.y < o.bottom() - EPS && o.y < self.bottom() - EPS
    }
    fn overlaps_x(&self, o: &Rect) -> bool {
        self.x < o.right() - EPS && o.x < self.right() - EPS
    }
    fn clip(&self, o: &Rect) -> Rect {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        Rect {
            x,
            y,
            w: self.right().min(o.right()) - x,
            h: self.bottom().min(o.bottom()) - y,
        }
    }
}

#[derive(Debug)]
struct Node {
    role: String,
    key: String,
    text: Option<String>,
    label: Option<String>,
    tooltip: Option<String>,
    placeholder: Option<String>,
    value: Option<String>,
    multiline: bool,
    /// It reads pressed or not (a toggle or a chip): the kit sets its words medium.
    toggle: bool,
    overlay: bool,
    leaving: bool,
    /// It is held (`draggable`) and drawn where the pointer has it, over what is there.
    held: bool,
    /// The scroll's (max_x, max_y), for a scroll view.
    scroll: Option<(f32, f32)>,
    b: Rect,
    kids: Vec<Node>,
}

impl Node {
    fn from(v: &Value) -> Node {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let f = |o: &Value, k: &str| o.get(k).and_then(Value::as_f64).unwrap_or(0.0) as f32;
        let b = &v["bounds"];
        Node {
            role: s("role").unwrap_or_default(),
            key: s("key").unwrap_or_default(),
            text: s("text"),
            label: s("label"),
            tooltip: s("tooltip"),
            placeholder: s("placeholder"),
            value: s("value"),
            multiline: v.get("multiline").and_then(Value::as_bool) == Some(true),
            toggle: v.get("checked").is_some_and(|c| !c.is_null()),
            overlay: v.get("overlay").and_then(Value::as_bool) == Some(true),
            leaving: v.get("leaving").and_then(Value::as_bool) == Some(true),
            held: v.get("held").and_then(Value::as_bool) == Some(true),
            scroll: v.get("scroll").map(|sc| (f(sc, "max_x"), f(sc, "max_y"))),
            b: Rect {
                x: f(b, "x"),
                y: f(b, "y"),
                w: f(b, "w"),
                h: f(b, "h"),
            },
            kids: v
                .get("children")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(Node::from).collect())
                .unwrap_or_default(),
        }
    }

    /// A control a person operates: measured as one box, not looked inside.
    fn control(&self) -> bool {
        matches!(
            self.role.as_str(),
            "button" | "combobox" | "textbox" | "switch" | "checkbox" | "spinbutton" | "slider"
        ) || self.composite()
    }

    /// A row of segments or tabs, measured as one control.
    fn composite(&self) -> bool {
        matches!(self.role.as_str(), "radiogroup" | "tablist") && self.horizontal_kids()
    }

    /// A kit component's parts are keyed `<key>:<part>`; the component is one thing here.
    fn kit(&self) -> bool {
        let n = self.key.len();
        n > 0
            && self.kids.iter().any(|k| {
                k.key.len() > n && k.key.starts_with(&self.key) && k.key.as_bytes()[n] == b':'
            })
    }

    fn horizontal_kids(&self) -> bool {
        let kids: Vec<&Node> = self.kids.iter().filter(|k| !k.b.nothing()).collect();
        kids.len() >= 2 && kids.windows(2).all(|p| p[0].b.overlaps_y(&p[1].b))
    }

    fn vertical_kids(&self) -> bool {
        let kids: Vec<&Node> = self.kids.iter().filter(|k| !k.b.nothing()).collect();
        kids.len() >= 2 && kids.windows(2).all(|p| p[0].b.overlaps_x(&p[1].b))
    }

    /// A hairline: a box with nothing in it, one pixel across.
    fn vline(&self) -> bool {
        self.kids.is_empty() && self.b.w <= 1.5 && self.b.w > 0.0 && self.b.h >= 24.0
    }

    fn content(&self) -> bool {
        self.control()
            || (self.role == "text" && self.text.as_deref().is_some_and(|t| !t.trim().is_empty()))
            || self.role == "image"
    }

    fn name(&self) -> String {
        if !self.key.is_empty() {
            return self.key.clone();
        }
        let words = self.text.as_ref().or(self.label.as_ref());
        match words {
            Some(w) => {
                let short: String = w.chars().take(28).collect();
                format!("{}\"{short}\"", self.role)
            }
            None => self.role.clone(),
        }
    }
}

// ---- Text ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
struct Face {
    size: f32,
    weight: u16,
    mono: bool,
}

enum Ident {
    /// Measured: the face it is drawn in.
    Known(Face),
    /// The box is not the text's own width: only the line height says anything.
    Unknown,
}

/// A face's size and weight (as bits), family, tabular figures and spacing (as bits).
type FaceKey = (u32, u16, bool, bool, u32);

type Measured = HashMap<FaceKey, HashMap<String, (f32, f32)>>;

/// What was measured, by face and then text, so a lookup of a `&str` allocates nothing. Every
/// pane's thread reads and fills the one table: a text is measured once per run.
static MEASURED: LazyLock<RwLock<Measured>> = LazyLock::new(Default::default);

thread_local! {
    /// Loading the system's fonts is slow: once per thread, not once per pane.
    static FONTS: RefCell<FontSystem> = RefCell::new(FontSystem::new());
}

/// Weft's text engine, measuring what the tree's texts would be at each candidate face.
#[derive(Clone, Copy)]
struct Typer;

impl Typer {
    fn measure(&self, s: &str, f: Face, tabular: bool, spacing: f32) -> (f32, f32) {
        let key = (
            (f.size * 100.0) as u32,
            f.weight,
            f.mono,
            tabular,
            (spacing * 100.0) as u32,
        );
        if let Some(hit) = MEASURED
            .read()
            .unwrap()
            .get(&key)
            .and_then(|texts| texts.get(s))
        {
            return *hit;
        }
        let family = if f.mono { "ui-monospace" } else { "system-ui" };
        let style = TextStyle {
            families: Arc::new(vec![family.to_string()]),
            size: f.size,
            weight: f.weight,
            letter_spacing: spacing,
            features: FontFeatures {
                tabular_nums: tabular,
                ..FontFeatures::NONE
            },
            ..TextStyle::default()
        };
        let size = FONTS.with_borrow_mut(|fonts| {
            fonts.measure(
                s,
                &[TextRun {
                    range: 0..s.len(),
                    style,
                }],
                &LayoutOptions::default(),
            )
        });
        let out = (size.w, size.h);
        MEASURED
            .write()
            .unwrap()
            .entry(key)
            .or_default()
            .insert(s.to_string(), out);
        out
    }

    /// The face whose glyphs are exactly `b` wide, on the scale first; `medium` (inside a tab)
    /// also tries the tab weight.
    fn identify(&self, s: &str, b: Rect, medium: bool) -> Ident {
        if s.contains('\n') {
            return Ident::Unknown;
        }
        let fits = |nw: f32, nh: f32, size: f32| (nw - b.w).abs() <= 0.35 && line_ok(b.h, nh, size);
        // A box up to a pixel wider than a scale face's glyphs was given their width rounded up.
        let mut stretched = false;
        for size in TYPE_SCALE {
            for weight in WEIGHTS.into_iter().chain([TAB_WEIGHT]) {
                for mono in [false, true] {
                    for tabular in [false, true] {
                        let face = Face { size, weight, mono };
                        let (nw, nh) = self.measure(s, face, tabular, 0.0);
                        if weight == TAB_WEIGHT && !medium {
                            continue;
                        }
                        if line_ok(b.h, nh, size) && (-0.35..=1.0).contains(&(b.w - nw)) {
                            return Ident::Known(face);
                        }
                        stretched |= line_ok(b.h, nh, size) && nw < b.w;
                    }
                }
            }
        }
        // A text wider than its box at every scale size its line fits is cut, not small; one
        // whose box has room for a scale face on its line may be that face, stretched by its
        // column (a wrapping paragraph's last measure), not a larger one.
        if stretched || self.narrowest(s, b.h).is_some_and(|n| n > b.w + EPS) {
            return Ident::Unknown;
        }
        for weight in [400, 500, 600, 700] {
            for mono in [false, true] {
                for tabular in [false, true] {
                    let base = Face {
                        size: 13.0,
                        weight,
                        mono,
                    };
                    let (w13, _) = self.measure(s, base, tabular, 0.0);
                    if w13 <= 0.0 {
                        continue;
                    }
                    let guess = (13.0 * b.w / w13 * 2.0).round() / 2.0;
                    if !(8.0..=32.0).contains(&guess) {
                        continue;
                    }
                    for size in [guess - 0.5, guess, guess + 0.5] {
                        let face = Face { size, weight, mono };
                        let (nw, nh) = self.measure(s, face, tabular, 0.0);
                        if fits(nw, nh, size) {
                            return Ident::Known(face);
                        }
                    }
                }
            }
        }
        Ident::Unknown
    }

    /// The narrowest the text can be at a scale size whose line is `h` high.
    fn narrowest(&self, s: &str, h: f32) -> Option<f32> {
        let mut best: Option<f32> = None;
        for size in TYPE_SCALE {
            for mono in [false, true] {
                let face = Face {
                    size,
                    weight: 400,
                    mono,
                };
                let (nw, nh) = self.measure(s, face, false, 0.0);
                if line_ok(h, nh, size) {
                    best = Some(best.map_or(nw, |b| b.min(nw)));
                }
            }
        }
        best
    }
}

/// A line `h` high is the font's own at `size`, or the role's line height for it.
fn line_ok(h: f32, natural: f32, size: f32) -> bool {
    if (h - natural).abs() <= EPS {
        return true;
    }
    TYPE_SCALE
        .iter()
        .position(|s| *s == size)
        .is_some_and(|i| (h - ROLE_LINES[i]).abs() <= EPS)
}

/// Every height one line of a scale size can have.
static SINGLE_LINES: LazyLock<Vec<f32>> = LazyLock::new(|| {
    let mut out: Vec<f32> = ROLE_LINES.to_vec();
    for size in TYPE_SCALE {
        let face = Face {
            size,
            weight: 400,
            mono: false,
        };
        out.push(Typer.measure("Hg", face, false, 0.0).1);
    }
    out
});

fn on_scale(v: f32, scale: &[f32]) -> bool {
    scale.iter().any(|s| (v - s).abs() <= EPS)
}

// ---- The rules ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    ControlSize = 1,
    Type,
    Spacing,
    Inset,
    Clip,
    Stretch,
    Rules,
    Parts,
    Fill,
    Segment,
    Alone,
    Card,
    Name,
    Region,
}

impl Rule {
    const ALL: [Rule; 14] = [
        Rule::ControlSize,
        Rule::Type,
        Rule::Spacing,
        Rule::Inset,
        Rule::Clip,
        Rule::Stretch,
        Rule::Rules,
        Rule::Parts,
        Rule::Fill,
        Rule::Segment,
        Rule::Alone,
        Rule::Card,
        Rule::Name,
        Rule::Region,
    ];

    fn name(self) -> &'static str {
        match self {
            Rule::ControlSize => "1 control-size",
            Rule::Type => "2 type",
            Rule::Spacing => "3 spacing",
            Rule::Inset => "4 inset",
            Rule::Clip => "5 clip",
            Rule::Stretch => "6 stretch",
            Rule::Rules => "7 rules",
            Rule::Parts => "8 parts",
            Rule::Fill => "9 fill",
            Rule::Segment => "10 segment",
            Rule::Alone => "11 alone",
            Rule::Card => "12 card",
            Rule::Name => "13 name",
            Rule::Region => "14 region",
        }
    }
}

#[derive(Debug)]
struct Finding {
    owner: String,
    place: String,
    rule: Rule,
    element: String,
    detail: String,
}

/// Which part of the window a node is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Zone {
    /// The top bar and an island's header: 28 px controls.
    Chrome,
    /// A pane's body: 32 px controls.
    Body,
    /// Anything else (the stage, toasts, the palette).
    Other,
}

#[derive(Clone)]
struct Ctx {
    owner: String,
    zone: Zone,
    clip: Rect,
    clip_by: String,
    in_control: Option<Rect>,
    /// In a select, whose shown option sits in a box as wide as its longest option.
    in_select: bool,
    tip: bool,
    /// How many levels up the nearest tooltip is (0: the node's own).
    tip_dist: Option<u8>,
    overlay: bool,
    in_cell: bool,
    /// Inside a tab: its close button is 24 px.
    in_tab: bool,
    /// Inside a tab, a button or a tag: the kit's own words there are medium weight.
    medium: bool,
    /// The grid cell a node is in.
    cell: Option<Rect>,
    /// Inside a kit component's parts: its spacing is the kit's.
    in_kit: bool,
    /// A field's frame, the parent of its `:input`, while visiting the input.
    frame: Option<Rect>,
    /// Inside a checkbox, a switch or a radio.
    in_check: bool,
    /// Under a form field (keyed `…-field`): a select there fills its column of the grid.
    in_field: bool,
}

struct Lint {
    typer: Typer,
    lines: &'static [f32],
    place: String,
    window: Rect,
    look: Look,
    out: Vec<Finding>,
}

impl Lint {
    fn report(&mut self, ctx: &Ctx, rule: Rule, node: &Node, detail: String) {
        self.out.push(Finding {
            owner: ctx.owner.clone(),
            place: self.place.clone(),
            rule,
            element: node.name(),
            detail,
        });
    }

    /// Rule 5, an open menu: its panel is inside the window and every item of its own inside
    /// the panel (a menu the kit cut to the room beside the pointer draws its last items past
    /// its edge).
    fn menu(&mut self, menu: &Node, ctx: &Ctx) {
        fn items<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
            for k in &n.kids {
                // A submenu is a menu of its own.
                if k.role == "menu" || k.leaving {
                    continue;
                }
                if k.role == "menuitem" && !k.b.empty() {
                    out.push(k);
                }
                items(k, out);
            }
        }
        let inside = |inner: &Rect, outer: &Rect| {
            inner.x >= outer.x - EPS
                && inner.y >= outer.y - EPS
                && inner.right() <= outer.right() + EPS
                && inner.bottom() <= outer.bottom() + EPS
        };
        if !inside(&menu.b, &self.window) {
            self.report(ctx, Rule::Clip, menu, "leaves the window".to_string());
        }
        let mut own = Vec::new();
        items(menu, &mut own);
        for item in own {
            if !inside(&item.b, &menu.b) {
                self.report(
                    ctx,
                    Rule::Clip,
                    item,
                    "drawn past its menu's panel".to_string(),
                );
            }
        }
    }

    fn walk(&mut self, n: &Node, ctx: &Ctx) {
        // A box of no size that holds things hides them (a sizer, a folded part).
        if n.leaving || (n.b.empty() && !n.kids.is_empty()) {
            return;
        }
        let mut ctx = ctx.clone();
        if let Some(pane) = n
            .key
            .strip_prefix("shell-island-")
            .and_then(|k| k.strip_suffix("-body"))
        {
            ctx.owner = pane.to_string();
            ctx.zone = Zone::Body;
        } else if n.key == "shell-topbar"
            || (n.key.starts_with("shell-island-") && n.key.ends_with("-bar"))
        {
            ctx.zone = Zone::Chrome;
        }
        // A pane's dialog or menu is drawn above the shell, but the pane drew it.
        if ctx.owner == "shell"
            && let Some(pane) = PANES
                .iter()
                .filter(|p| {
                    n.key
                        .strip_prefix(p.as_str())
                        .is_some_and(|k| k.starts_with('-'))
                })
                .max_by_key(|p| p.len())
        {
            ctx.owner = pane.clone();
        }
        if n.key.starts_with("shell-island-")
            && !n.key.contains("-bar")
            && !n.key.ends_with("-body")
            && !n.key.ends_with("-close")
        {
            ctx.clip = ctx.clip.clip(&n.b);
            ctx.clip_by = n.key.clone();
        }
        if n.overlay {
            ctx.overlay = true;
            ctx.clip = Rect {
                x: 0.0,
                y: 0.0,
                w: f32::MAX / 4.0,
                h: f32::MAX / 4.0,
            };
            ctx.clip_by = "window".to_string();
        }
        if n.role == "menu" {
            self.menu(n, &ctx);
        }
        // Rule 5, a scroll fade: it is drawn from a point of the view it fades, in that view's
        // own layer. One lifted to the window is drawn under the popup that holds its view,
        // and over whatever lies beside a view scrolled out of sight.
        for fade in n.kids.iter().filter(|k| k.key.contains("-fade-")) {
            let b = &fade.b;
            let inside = b.x >= n.b.x - EPS
                && b.y >= n.b.y - EPS
                && b.x <= n.b.right() + EPS
                && b.y <= n.b.bottom() + EPS;
            if fade.overlay {
                self.report(
                    &ctx,
                    Rule::Clip,
                    fade,
                    "a fade lifted out of its scroll view's layer".to_string(),
                );
            } else if !inside {
                self.report(
                    &ctx,
                    Rule::Clip,
                    fade,
                    format!("a fade drawn outside the view it fades ({})", n.key),
                );
            }
        }
        // The head of the Settings pane is chrome: the section's name and the settings file.
        if n.key == "settings-head" {
            ctx.zone = Zone::Chrome;
        }
        // The words a tooltip repeats are its element's own or that element's one child.
        ctx.tip_dist = match n.tooltip {
            Some(_) => Some(0),
            None => ctx.tip_dist.map(|d| d.saturating_add(1)),
        };
        if n.tooltip.is_some() {
            ctx.tip = true;
        }
        if n.role == "tab" {
            ctx.in_tab = true;
        }
        if n.role == "tab" || n.control() || n.toggle || pill(n) {
            ctx.medium = true;
        }
        if matches!(n.role.as_str(), "checkbox" | "switch" | "radio") {
            ctx.in_check = true;
        }
        if n.key.ends_with("-field") {
            ctx.in_field = true;
        }
        if n.role == "cell" || n.role == "columnheader" {
            ctx.in_cell = true;
            ctx.cell = Some(n.b);
        }

        if n.role == "text" {
            self.text(n, &ctx);
        }
        if n.content() && !n.b.empty() {
            self.clipped(n, &ctx);
        }
        if n.control() && ctx.in_control.is_none() {
            self.control(n, &ctx);
        }
        if ctx.in_control.is_none() && !ctx.in_kit {
            self.spacing(n, &ctx);
            if matches!(ctx.zone, Zone::Body) && !ctx.overlay {
                self.alone(n, &ctx);
            }
        }
        self.stretch(n, &ctx);

        if n.role == "combobox" {
            ctx.in_select = true;
        }
        if n.control() && ctx.in_control.is_none() {
            ctx.in_control = Some(ctx.frame.unwrap_or(n.b));
        }
        if n.kit() {
            ctx.in_kit = true;
        }
        // A scroll view clips what is in it in the axis it does not scroll.
        let mut inner = ctx.clone();
        if let Some((max_x, max_y)) = n.scroll
            && n.role != "textbox"
        {
            let mut c = n.b;
            // A grid is laid out to show its columns: one that scrolls sideways at rest cuts the
            // column at its edge in half.
            let max_x = if n.role == "grid" { 0.0 } else { max_x };
            if max_x > EPS {
                c.x = -f32::MAX / 4.0;
                c.w = f32::MAX / 2.0;
            }
            if max_y > EPS {
                c.y = -f32::MAX / 4.0;
                c.h = f32::MAX / 2.0;
            }
            inner.clip = ctx.clip.clip(&c);
            // What scrolls past the view's edge (and the island's, there) is scrolled, not cut.
            if max_x > EPS {
                inner.clip.x = c.x;
                inner.clip.w = c.w;
            }
            if max_y > EPS {
                inner.clip.y = c.y;
                inner.clip.h = c.h;
            }
            inner.clip_by = n.name();
        }
        // A field's frame, not its inner box, is the control: through its parts (`<key>:body`).
        // A wrapper with no key of its own is still inside the frame.
        if field(n) {
            inner.frame = Some(n.b);
        } else if !n.key.is_empty() && !n.key.contains(':') {
            inner.frame = None;
        }
        // A kit code editor (`ui::code_editor`) is checked as one well: its gutter, line
        // paragraphs, header strip and the field laid over its lines are the kit's.
        // Rendered Markdown is its content's typography and a pan-and-zoom canvas its own
        // space: the kit lays both out, the pane only places them.
        if code_editor(n) || markdown(n) || canvas(n) {
            return;
        }
        for k in &n.kids {
            self.walk(k, &inner);
        }
    }

    // Rules 2 and 5 (wraps, truncation).
    fn text(&mut self, n: &Node, ctx: &Ctx) {
        let Some(t) = n.text.as_deref().filter(|t| !t.trim().is_empty()) else {
            return;
        };
        if n.b.empty() {
            return;
        }
        // A select's shown option is drawn in a box sized for its longest one, a cell's words that
        // fill it in a box the column's width: only the line tells their size.
        // A cell's words that grow to its padding (to truncate) are as wide as the column.
        let fills_cell = ctx
            .cell
            .is_some_and(|c| c.right() - n.b.right() <= CELL_PAD + EPS);
        // Words under a tooltip are meant to be cut: their box is the room they were given.
        let ident = if ctx.in_select || fills_cell || ctx.tip_dist.is_some_and(|d| d <= 1) {
            Ident::Unknown
        } else {
            self.typer.identify(t, n.b, ctx.medium)
        };
        match ident {
            Ident::Known(face) => {
                if !TYPE_SCALE.contains(&face.size) {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!(
                            "{} px {} is off the scale",
                            face.size,
                            if face.mono { "mono" } else { "sans" }
                        ),
                    );
                } else if !WEIGHTS.contains(&face.weight)
                    && !(face.weight == TAB_WEIGHT && ctx.medium)
                {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!("weight {} at {} px", face.weight, face.size),
                    );
                }
            }
            Ident::Unknown => {
                let single = self.lines.iter().any(|l| (n.b.h - l).abs() <= EPS);
                let multi = self.lines.iter().any(|l| {
                    let k = (n.b.h / l).round();
                    k >= 2.0 && (n.b.h - k * l).abs() <= EPS
                });
                if multi && !single && self.breaks_a_word(t, n.b.w) {
                    self.report(
                        ctx,
                        Rule::Clip,
                        n,
                        format!("too narrow ({:.0} px) for its longest word", n.b.w),
                    );
                }
                if !single && !multi {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!("a {} px line is no scale size's", n.b.h),
                    );
                } else if single
                    // A height that is also a whole number of smaller lines may be a wrapped
                    // text, which is not cut.
                    && !multi
                    && !t.contains('\n')
                    && let Some(narrow) = self.typer.narrowest(t, n.b.h)
                    && narrow > n.b.w + EPS
                    && !ctx.tip
                {
                    self.report(
                        ctx,
                        Rule::Clip,
                        n,
                        format!(
                            "truncated ({:.0} of {:.0} px) with no tooltip",
                            n.b.w, narrow
                        ),
                    );
                }
            }
        }
        // A check control's words are the body size (`ui::checkbox`, `ui::switch`,
        // `ui::radio_group`), not Weft's own 15 px label: a whole number of body or label lines.
        if ctx.in_check {
            let whole = [BODY_LINE, LABEL_LINE]
                .iter()
                .any(|l| ((n.b.h / l) - (n.b.h / l).round()).abs() * l <= EPS);
            if !whole {
                self.report(
                    ctx,
                    Rule::Type,
                    n,
                    format!(
                        "a check control's label is {} px high, not a whole number of {BODY_LINE} px body lines",
                        n.b.h
                    ),
                );
            } else {
                CHECK_WORDS.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(c) = ctx.in_control {
            let wrapped = n.b.h > c.h + EPS
                || (!self
                    .lines
                    .iter()
                    .filter(|l| **l < 26.0)
                    .any(|l| (n.b.h - l).abs() <= EPS)
                    && n.b.h >= 26.0);
            if wrapped {
                self.report(
                    ctx,
                    Rule::Clip,
                    n,
                    format!("wraps inside its control ({} px high)", n.b.h),
                );
            }
        }
    }

    // Rule 5: cut off.
    fn clipped(&mut self, n: &Node, ctx: &Ctx) {
        let b = if n.control() {
            ctx.frame.unwrap_or(n.b)
        } else {
            n.b
        };
        let c = ctx.clip;
        let over = [
            c.x - b.x,
            b.right() - c.right(),
            c.y - b.y,
            b.bottom() - c.bottom(),
        ];
        let worst = over.iter().cloned().fold(0.0f32, f32::max);
        // Wholly outside is scrolled away (or a hidden part), not cut.
        let outside =
            b.right() <= c.x || b.x >= c.right() || b.bottom() <= c.y || b.y >= c.bottom();
        if worst > EPS && !outside {
            self.report(
                ctx,
                Rule::Clip,
                n,
                format!("cut off by {} ({worst:.1} px)", ctx.clip_by),
            );
        }
        if n.role == "textbox"
            && !n.multiline
            && n.value.as_deref().is_some_and(str::is_empty)
            && n.placeholder.is_some()
            && n.scroll.is_some_and(|(x, _)| x > EPS)
        {
            self.report(ctx, Rule::Clip, n, "its placeholder is cut off".to_string());
        }
    }

    // Rule 1.
    fn control(&mut self, n: &Node, ctx: &Ctx) {
        // A tab's close button is the tab's own part, 24 px; every other control in a tab is
        // measured.
        if ctx.overlay || ctx.in_cell || (ctx.in_tab && n.key.ends_with("-close")) {
            return;
        }
        let want = match ctx.zone {
            Zone::Chrome => CHROME_CONTROL_H,
            Zone::Body => CONTROL_H,
            Zone::Other => return,
        };
        // Switches, checkboxes and multi-line fields have heights of their own.
        if matches!(n.role.as_str(), "switch" | "checkbox" | "slider") || n.multiline {
            return;
        }
        // A tab strip is as high as the strip it is in: its tabs end on the strip's rule.
        if n.role == "tablist" {
            return;
        }
        // A part of a field (its input, a toggle in it) is as high as the field's frame.
        let b = match ctx.frame {
            Some(frame) if n.key.contains(':') => frame,
            _ => n.b,
        };
        if (b.h - want).abs() > EPS {
            self.report(
                ctx,
                Rule::ControlSize,
                n,
                format!("{} px high, not {want}", b.h),
            );
        }
    }

    // Rules 1 (centres), 3 (gaps, leading inset).
    fn spacing(&mut self, n: &Node, ctx: &Ctx) {
        if ctx.overlay
            || n.kids.len() < 2
            || n.role == "row"
            || n.role == "grid"
            || n.control()
            || n.kit()
        {
            return;
        }
        let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.leaving && !k.overlay).collect();
        if n.horizontal_kids() {
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.b.x.total_cmp(&b.b.x));
            for p in sorted.windows(2) {
                let gap = p[1].b.x - p[0].b.right();
                if gap >= -EPS
                    && !on_scale(gap, &SPACE_SCALE)
                    && !p[0].b.nothing()
                    && !p[1].b.nothing()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        p[1],
                        format!("{gap:.1} px after {}", p[0].name()),
                    );
                }
            }
            if let Some(first) = sorted.iter().find(|k| !k.b.nothing()) {
                // A bordered box adds its 1 px line to the inset.
                let lead = first.b.x - n.b.x;
                if lead > EPS
                    && !on_scale(lead, &SPACE_SCALE)
                    && !on_scale(lead - 1.0, &SPACE_SCALE)
                    && !n.b.empty()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        first,
                        format!("{lead:.1} px inset in {}", n.name()),
                    );
                }
            }
            // Centres: the controls and texts of a row that has a control in it.
            let has_control = kids.iter().any(|k| unwrap_control(k).is_some());
            // A form row of fields under their labels: its button sits on the fields' line, the
            // row's bottom.
            let stacked = kids.iter().any(|k| {
                unwrap_control(k).is_none() && k.vertical_kids() && k.kids.iter().any(field)
            });
            if has_control && matches!(ctx.zone, Zone::Body | Zone::Chrome) && !ctx.in_cell {
                for k in &kids {
                    let control = unwrap_control(k).map(|c| c.b);
                    let on_fields_line = stacked
                        && control.is_some_and(|b| {
                            b.h <= CONTROL_H + EPS && (b.bottom() - n.b.bottom()).abs() <= EPS
                        });
                    let item =
                        control.or_else(|| (k.role == "text" && !k.b.empty()).then_some(k.b));
                    if let Some(b) = item
                        && (b.cy() - n.b.cy()).abs() > EPS
                        && !on_fields_line
                    {
                        self.report(
                            ctx,
                            Rule::ControlSize,
                            k,
                            format!(
                                "centre {:.1} px off its row ({})",
                                b.cy() - n.b.cy(),
                                n.name()
                            ),
                        );
                    }
                }
            }
        } else if n.vertical_kids() {
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.b.y.total_cmp(&b.b.y));
            for p in sorted.windows(2) {
                let gap = p[1].b.y - p[0].b.bottom();
                if gap >= -EPS && !on_scale(gap, &SPACE_SCALE) && !p[0].b.empty() && !p[1].b.empty()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        p[1],
                        format!("{gap:.1} px below {}", p[0].name()),
                    );
                }
            }
        }
    }

    // Rule 11: a switch or a select goes at the end of its label's line (a settings row), not
    // alone on a line of its own under the label.
    fn alone(&mut self, n: &Node, ctx: &Ctx) {
        if n.control() || n.kit() || !n.vertical_kids() {
            return;
        }
        let mut kids: Vec<&Node> = n
            .kids
            .iter()
            .filter(|k| !k.leaving && !k.overlay && !k.b.empty())
            .collect();
        kids.sort_by(|a, b| a.b.y.total_cmp(&b.b.y));
        for pair in kids.windows(2) {
            let (label, line) = (pair[0], pair[1]);
            let Some(control) = unwrap_control(line) else {
                continue;
            };
            if !matches!(control.role.as_str(), "switch" | "combobox") {
                continue;
            }
            if words_only(label) && line.b.y >= label.b.bottom() - EPS {
                self.report(
                    ctx,
                    Rule::Alone,
                    control,
                    format!(
                        "alone on its line under {}; put it at the end of the label's line",
                        label.name()
                    ),
                );
            }
        }
    }

    // Rule 6.
    fn stretch(&mut self, n: &Node, ctx: &Ctx) {
        if n.role == "radiogroup" && n.horizontal_kids() {
            for seg in &n.kids {
                let Some(label) = first_text(seg) else {
                    continue;
                };
                let words = label.text.as_deref().unwrap_or("");
                // A segment's words are the body size, and semibold when it is chosen: every
                // segment keeps the room of its bold words (the kit's 13 px either side), so
                // its width is the same chosen or not, and hugs them.
                let bold = Face {
                    size: 13.0,
                    weight: 600,
                    mono: false,
                };
                // Its digits count as the widest digit (`ui::layout::strong_w`): a count in the
                // words moves nothing while it keeps its number of digits.
                let widest = ('0'..='9')
                    .max_by(|a, b| {
                        let w = |d: &char| self.typer.measure(&d.to_string(), bold, false, 0.0).0;
                        w(a).total_cmp(&w(b))
                    })
                    .unwrap_or('0');
                let held: String = words
                    .chars()
                    .map(|c| if c.is_ascii_digit() { widest } else { c })
                    .collect();
                let (bold_w, _) = self.typer.measure(&held, bold, false, 0.0);
                let want = bold_w + 2.0 * (SEGMENT_PAD + 1.0);
                if seg.b.w + EPS < want {
                    self.report(
                        ctx,
                        Rule::Segment,
                        seg,
                        format!(
                            "segment {:.1} px but its bold label {words:?} needs {want:.1} px: choosing it moves the others",
                            seg.b.w
                        ),
                    );
                    return;
                }
                // The kit measures its words to a whole pixel more.
                if seg.b.w > want + 1.0 + EPS {
                    self.report(
                        ctx,
                        Rule::Stretch,
                        seg,
                        format!("segment {:.0} px for a {:.0} px label", seg.b.w, bold_w),
                    );
                    return;
                }
            }
        }
        if n.role == "combobox" && !ctx.in_field {
            let Some(body) = n.kids.iter().find(|k| k.key.ends_with(":body")) else {
                return;
            };
            let Some(label) = first_text(body) else {
                return;
            };
            let words = label.text.as_deref().unwrap_or("");
            let content = self.content_width(label, words);
            let slack = body.b.w - content;
            if slack > SELECT_SLACK {
                self.report(
                    ctx,
                    Rule::Stretch,
                    n,
                    format!("{:.0} px wide for a {content:.0} px label", n.b.w),
                );
            }
        }
        // A button with words hugs them (its padding, an icon and its gap): one stretched across
        // a column, its words in the middle, reads as a bar, not a button. A row that is a
        // button (a list's header, its words at the start) is not one.
        if n.role == "button"
            && let Some(label) = first_text(n)
        {
            let words = label.text.as_deref().unwrap_or("");
            let content = self.content_width(label, words);
            let start = label.b.x - n.b.x;
            let end = n.b.right() - (label.b.x + content);
            let centred = (start - end).abs() < 0.25 * (start + end);
            if !words.trim().is_empty() && centred && n.b.w - content > BUTTON_SLACK {
                self.report(
                    ctx,
                    Rule::Stretch,
                    n,
                    format!("button {:.0} px wide for a {content:.0} px label", n.b.w),
                );
            }
        }
    }

    /// The box is narrower than the text's longest word at the smallest scale size. A run of
    /// [`DATA_TOKEN`] characters or more is data (a URL, a hash, minified JSON), which a box is
    /// right to break.
    fn breaks_a_word(&mut self, t: &str, w: f32) -> bool {
        let Some(word) = t.split_whitespace().max_by_key(|w| w.chars().count()) else {
            return false;
        };
        if word.chars().count() >= DATA_TOKEN {
            return false;
        }
        let face = Face {
            size: TYPE_SCALE[0],
            weight: 400,
            mono: false,
        };
        let (nw, _) = self.typer.measure(word, face, false, 0.0);
        nw > w + EPS
    }

    fn content_width(&mut self, label: &Node, words: &str) -> f32 {
        match self.typer.identify(words, label.b, false) {
            Ident::Known(..) => label.b.w,
            Ident::Unknown => self.typer.narrowest(words, label.b.h).unwrap_or(label.b.w),
        }
    }
}

/// A label: text and boxes round it, no control and nothing but words in it.
fn words_only(n: &Node) -> bool {
    fn walk(n: &Node, words: &mut bool) -> bool {
        if n.control() || n.role == "image" {
            return false;
        }
        if n.role == "text" && n.text.as_deref().is_some_and(|t| !t.trim().is_empty()) {
            *words = true;
        }
        n.kids.iter().all(|k| walk(k, words))
    }
    let mut words = false;
    walk(n, &mut words) && words
}

fn first_text(n: &Node) -> Option<&Node> {
    if n.role == "text" && n.text.as_deref().is_some_and(|t| !t.is_empty()) {
        return Some(n);
    }
    n.kids.iter().find_map(first_text)
}

/// The control a child of a row is, through wrappers that hold only it.
fn unwrap_control(n: &Node) -> Option<&Node> {
    if n.control() {
        return Some(n);
    }
    if n.kit() {
        return n.kids.iter().find(|k| k.control()).map(|_| n);
    }
    match n.kids.as_slice() {
        [only] => unwrap_control(only),
        _ => None,
    }
}

/// Rule 4 over one pane body: what starts near a region's left edge starts on the inset.
fn insets(lint: &mut Lint, body: &Node, owner: &str) {
    let mut edges = vec![(body.b.x, body.b.y, body.b.bottom())];
    collect_vlines(body, &mut edges);
    // Only what shows: a virtual list's overscan rows lie past its clip.
    let mut leaves = Vec::new();
    collect_seen(body, body.b, owner, &mut leaves);
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Body,
        clip: body.b,
        clip_by: String::new(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        in_tab: false,
        medium: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
        in_check: false,
        in_field: false,
    };
    let mut centred = Vec::new();
    collect_centred(body, &mut centred);
    let mut continued = Vec::new();
    collect_continued(body, &mut continued);
    let mut cut_tabs = Vec::new();
    collect_cut_tabs(body, body.b, &mut cut_tabs);
    // Only what is inside a cut tab (its own words and close button).
    let mut in_cut_tab = Vec::new();
    for tab in cut_tabs {
        collect_all(tab, &mut in_cut_tab);
    }
    for (shown, leaf, _) in leaves {
        // What is centred lands where its width puts it, not on the inset; a run that starts
        // where the one before it ends is the same line of text going on.
        if centred.iter().any(|c| std::ptr::eq(*c, leaf))
            || continued.iter().any(|c| std::ptr::eq(*c, leaf))
        {
            continue;
        }
        let b = leaf.b;
        // Something a sideways scroll has cut on the left is scrolled content, not laid out
        // there.
        if shown.x > b.x + EPS || in_cut_tab.iter().any(|p| std::ptr::eq(*p, leaf)) {
            continue;
        }
        for (edge, top, bottom) in &edges {
            // A leaf a scroll view cuts is in the region its shown part is in.
            if shown.cy() < *top || shown.cy() > *bottom {
                continue;
            }
            let off = b.x - edge;
            // Up to 28: a region's words 12 in a well that is itself 16 in are double padding.
            if !(-EPS..29.0).contains(&off) {
                continue;
            }
            // An icon 28 in is an indent among rows, not words in a padded well.
            if leaf.role == "image" && off >= 28.0 - EPS {
                continue;
            }
            // A well and a pan-and-zoom canvas may fill their region edge to edge.
            let flush_well =
                (leaf.multiline || code_editor(leaf) || canvas(leaf)) && off.abs() <= EPS;
            // A well in Lines is held in by the inset and its own 1 px line: its text area or
            // editor starts inside that line.
            let in_a_line = (leaf.multiline || code_editor(leaf))
                && lint.look == Look::Lines
                && (off - INSET - WELL_LINE).abs() <= EPS;
            if !flush_well && !in_a_line && (off - INSET).abs() > EPS {
                lint.report(
                    &ctx,
                    Rule::Inset,
                    leaf,
                    format!("starts {off:.1} px from its region's edge, not {INSET}"),
                );
            }
        }
    }
}

/// The text runs of a row that start where the run before them ends, on its line: one line of
/// text in several colours (a terminal row).
fn collect_continued<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    if !n.vertical_kids() {
        let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.b.empty()).collect();
        for p in kids.windows(2) {
            if p[1].kids.is_empty()
                && (p[0].b.right() - p[1].b.x).abs() <= EPS
                && (p[0].b.y - p[1].b.y).abs() <= EPS
            {
                out.push(p[1]);
            }
        }
    }
    for k in &n.kids {
        collect_continued(k, out);
    }
}

/// The tabs a sideways scroll has cut on the left: what is left of one in view is scrolled
/// content, not laid out at the region's edge.
fn collect_cut_tabs<'a>(n: &'a Node, clip: Rect, out: &mut Vec<&'a Node>) {
    if n.role == "tab" && n.b.x < clip.x - EPS && n.b.right() > clip.x {
        out.push(n);
    }
    let clip = if n.scroll.is_some() {
        clip.clip(&n.b)
    } else {
        clip
    };
    for k in &n.kids {
        collect_cut_tabs(k, clip, out);
    }
}

/// `n` and everything under it.
fn collect_all<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    out.push(n);
    for k in &n.kids {
        collect_all(k, out);
    }
}

/// The children of every column that centres them (an empty state's title over its message).
fn collect_centred<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.b.empty()).collect();
    let cx = |k: &Node| k.b.x + k.b.w / 2.0;
    if n.vertical_kids()
        && kids.windows(2).all(|p| (cx(p[0]) - cx(p[1])).abs() <= EPS)
        && kids.windows(2).any(|p| (p[0].b.w - p[1].b.w).abs() > EPS)
    {
        out.extend(kids.iter().copied());
    }
    for k in &n.kids {
        collect_centred(k, out);
    }
}

fn collect_vlines(n: &Node, out: &mut Vec<(f32, f32, f32)>) {
    if n.overlay || n.leaving {
        return;
    }
    for k in &n.kids {
        // An editor's parts (its one-pixel source node, its caret) are not rules of the pane.
        if code_editor(k) || markdown(k) || canvas(k) {
            continue;
        }
        // A split's divider is a bar with its rule in the middle: the region on its far side
        // starts where the bar ends, as the one before it ends where the bar starts.
        if k.role == "splitter" {
            if k.b.h > k.b.w {
                out.push((k.b.right(), k.b.y, k.b.bottom()));
            }
            continue;
        }
        if k.vline() || k.role == "separator" && k.b.h > k.b.w {
            out.push((k.b.right(), k.b.y, k.b.bottom()));
        }
        collect_vlines(k, out);
    }
}

/// A text field's frame: what holds `<key>:input` with its icons and affixes.
fn field(n: &Node) -> bool {
    fn has(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || has(k, key))
    }
    n.kit() && has(n, &format!("{}:input", n.key))
}

/// A kit code editor: its source for assistive tech and its Copy button are parts of it.
fn code_editor(n: &Node) -> bool {
    fn has(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || has(k, key))
    }
    // Its parts sit below its frame's own wrappers, not on its children: Copy, and the source
    // for assistive tech (read-only) or the field over its lines (editable).
    let part = |p: &str| has(n, &format!("{}:{p}", n.key));
    !n.key.is_empty() && part("copy") && (part("source") || part("input"))
}

/// A kit Markdown view: its blocks are keyed `<key>/b<n>`.
fn markdown(n: &Node) -> bool {
    !n.key.is_empty()
        && n.kids.iter().any(|k| {
            k.key
                .strip_prefix(&n.key)
                .is_some_and(|rest| rest.starts_with("/b"))
        })
}

/// A kit pan-and-zoom view: it holds its canvas and its `<key>:reset` button.
fn canvas(n: &Node) -> bool {
    fn holds(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || holds(k, key))
    }
    !n.key.is_empty() && !n.key.contains(':') && holds(n, &format!("{}:reset", n.key))
}

/// A tag or a badge: a small box hugging one text, which starts where the box does. A full-width
/// row holding one text (an editor's line) is not one.
fn pill(n: &Node) -> bool {
    matches!(n.kids.as_slice(), [only] if only.role == "text")
        && n.b.h <= 24.0
        && n.b.h > n.kids[0].b.h + 2.0
        && n.b.w <= n.kids[0].b.w + 2.0 * SEGMENT_PAD + EPS
}

fn find<'a>(n: &'a Node, pred: &dyn Fn(&Node) -> bool, out: &mut Vec<&'a Node>) {
    if pred(n) {
        out.push(n);
    }
    for k in &n.kids {
        find(k, pred, out);
    }
}

fn lint_shot(shot: &Shot) -> Vec<Finding> {
    let window = Rect {
        x: 0.0,
        y: 0.0,
        w: shot.size.0 as f32,
        h: shot.size.1 as f32,
    };
    let mut lint = Lint {
        typer: Typer,
        lines: &SINGLE_LINES,
        place: shot.place(),
        window,
        look: shot.look,
        out: Vec::new(),
    };
    let ctx = Ctx {
        owner: "shell".to_string(),
        zone: Zone::Other,
        clip: window,
        clip_by: "window".to_string(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        in_tab: false,
        medium: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
        in_check: false,
        in_field: false,
    };
    lint.walk(&shot.tree, &ctx);
    // Under the window's least size a dialog is not expected to fit.
    if window.w >= ui::MIN_WINDOW.0 && window.h >= ui::MIN_WINDOW.1 {
        dialog_buttons(&mut lint, &shot.tree, &ctx, window, false);
    }
    let mut bodies = Vec::new();
    find(
        &shot.tree,
        &|n| n.key.starts_with("shell-island-") && n.key.ends_with("-body"),
        &mut bodies,
    );
    for body in bodies {
        let owner = body
            .key
            .trim_start_matches("shell-island-")
            .trim_end_matches("-body")
            .to_string();
        insets(&mut lint, body, &owner);
    }
    overlaps(&mut lint, &shot.tree, window);
    let mut scopes = Vec::new();
    rule_scopes(&shot.tree, "shell", &mut scopes);
    for (scope, owner) in scopes {
        rules(&mut lint, scope, &owner);
        part_rules(&mut lint, scope, &owner);
        if shot.look == Look::Lines {
            cards(&mut lint, scope, &owner);
        }
    }
    lint.out
}

/// Every button of a dialog that is not scrolled is inside the window: one that is not can be
/// neither seen nor pressed, and the clip rule takes what is wholly outside for scrolled away.
fn dialog_buttons(lint: &mut Lint, n: &Node, ctx: &Ctx, window: Rect, in_dialog: bool) {
    if n.leaving || n.scroll.is_some() {
        return;
    }
    let in_dialog = in_dialog || n.role == "dialog";
    if in_dialog
        && n.role == "button"
        && (n.b.x < window.x - EPS
            || n.b.y < window.y - EPS
            || n.b.right() > window.right() + EPS
            || n.b.bottom() > window.bottom() + EPS)
    {
        lint.report(
            ctx,
            Rule::Clip,
            n,
            "a dialog button outside the window".to_string(),
        );
    }
    for k in &n.kids {
        dialog_buttons(lint, k, ctx, window, in_dialog);
    }
}

/// What rule 7 looks at as one piece: an island (its header, toolbar and body) or an overlay (a
/// popover, a dialog, a menu), with its owner. Overlays are scopes of their own and are not part
/// of what they open from.
fn rule_scopes<'a>(n: &'a Node, owner: &str, out: &mut Vec<(&'a Node, String)>) {
    if n.leaving {
        return;
    }
    let body = n
        .kids
        .iter()
        .find(|k| k.key.starts_with("shell-island-") && k.key.ends_with("-body"));
    let mut owner = owner.to_string();
    if let Some(body) = body {
        owner = body
            .key
            .trim_start_matches("shell-island-")
            .trim_end_matches("-body")
            .to_string();
        out.push((n, owner.clone()));
    } else if n.overlay {
        let pane = PANES
            .iter()
            .filter(|p| {
                n.key
                    .strip_prefix(p.as_str())
                    .is_some_and(|k| k.starts_with('-'))
            })
            .max_by_key(|p| p.len());
        owner = pane.cloned().unwrap_or_else(|| "shell".to_string());
        out.push((n, owner.clone()));
    }
    for k in &n.kids {
        rule_scopes(k, &owner, out);
    }
}

/// Whether `n` is a part (`ui::part`): it has a body keyed `<its key>-body`.
fn is_part(n: &Node) -> bool {
    !n.key.is_empty() && n.kids.iter().any(|k| k.key == format!("{}-body", n.key))
}

/// The header row `n` opens with (a row of words with its hairline along its bottom), through
/// the first thing drawn in each wrapper.
fn opening_head(n: &Node) -> Option<&Node> {
    if n.role == "row" {
        let ruled = n
            .kids
            .last()
            .is_some_and(|k| hline(k) && (k.b.bottom() - n.b.bottom()).abs() <= 1.0);
        return (ruled && !has_control(n)).then_some(n);
    }
    opening_head(n.kids.iter().find(|k| !k.b.nothing())?)
}

/// Whether `n` holds a control.
fn has_control(n: &Node) -> bool {
    !n.b.nothing() && (n.control() || n.kids.iter().any(has_control))
}

/// Whether `n` holds a heading: a title strip does, whatever its key.
fn has_heading(n: &Node) -> bool {
    !n.b.nothing() && (n.role == "heading" || n.kids.iter().any(has_heading))
}

/// Whether `n`, or the one thing it wraps, is keyed `key`.
fn holds(n: &Node, key: &str) -> bool {
    n.key == key || matches!(n.kids.as_slice(), [only] if holds(only, key))
}

/// The part `n` is or opens with: through wrappers that hold one thing, to a depth of five. A
/// nested split (three regions: one beside two) counts when both its sides do; the gutter round
/// it is the split's own, a rule in Lines and the gap in Surfaces.
fn opening_part(n: &Node) -> Option<&Node> {
    if is_part(n) {
        return Some(n);
    }
    for (i, bar) in n.kids.iter().enumerate() {
        if bar.role == "splitter" && bar.key.ends_with(":divider") {
            let side = |j: Option<usize>| j.and_then(|j| n.kids.get(j)).and_then(opening_part);
            return (side(i.checked_sub(1)).is_some() && side(Some(i + 1)).is_some()).then_some(n);
        }
    }
    let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.b.nothing()).collect();
    match kids.as_slice() {
        [only] => opening_part(only),
        _ => None,
    }
}

/// Two rows: a scroll view lower than this shows nothing useful.
const TWO_ROWS: f32 = 64.0;

/// Rule 5, a detail that does not fill its column: a scroll view in a `<split>-detail` that hides
/// some of its content, is lower than two rows, and has two rows or more of nothing under it.
fn squeezed(lint: &mut Lint, n: &Node, ctx: &Ctx) {
    fn lowest(n: &Node, floor: f32) -> f32 {
        if n.leaving || n.overlay {
            return 0.0;
        }
        let floor = if n.scroll.is_some() {
            floor.min(n.b.bottom())
        } else {
            floor
        };
        let own = if n.text.is_some() || n.value.is_some() || n.control() {
            n.b.bottom().min(floor)
        } else {
            0.0
        };
        n.kids.iter().fold(own, |low, k| low.max(lowest(k, floor)))
    }
    fn walk(lint: &mut Lint, n: &Node, ctx: &Ctx, detail: &Node, low: f32) {
        if n.leaving || n.overlay {
            return;
        }
        if n.scroll.is_some_and(|(_, y)| y > EPS)
            && n.b.h < TWO_ROWS
            && detail.b.bottom() - low.max(n.b.bottom()) >= TWO_ROWS
        {
            lint.report(
                ctx,
                Rule::Clip,
                n,
                format!(
                    "{:.0} px high with {:.0} px empty under it in {}",
                    n.b.h,
                    detail.b.bottom() - low.max(n.b.bottom()),
                    detail.key
                ),
            );
        }
        for k in &n.kids {
            walk(lint, k, ctx, detail, low);
        }
    }
    if n.leaving || n.overlay {
        return;
    }
    if n.key.ends_with("-detail") {
        return walk(lint, n, ctx, n, lowest(n, f32::MAX));
    }
    for k in &n.kids {
        squeezed(lint, k, ctx);
    }
}

/// Rule 8, over an island or an overlay: every side of a split is a part; two parts are told
/// apart by a divider (Lines) or a gap (Surfaces), never by touching; a look draws nothing of
/// the other (no rule between surfaces, no gap between lines).
fn part_rules(lint: &mut Lint, scope: &Node, owner: &str) {
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Body,
        clip: scope.b,
        clip_by: scope.key.clone(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        in_tab: false,
        medium: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
        in_check: false,
        in_field: false,
    };
    squeezed(lint, scope, &ctx);
    fn walk(lint: &mut Lint, n: &Node, ctx: &Ctx) {
        if n.leaving || n.b.empty() {
            return;
        }
        // Another scope (an overlay) is judged as its own.
        if n.overlay {
            return;
        }
        // A split: side, bar, side.
        for (i, bar) in n.kids.iter().enumerate() {
            if bar.role != "splitter" || !bar.key.ends_with(":divider") {
                continue;
            }
            for side in [i.checked_sub(1), Some(i + 1)]
                .into_iter()
                .flatten()
                .filter_map(|j| n.kids.get(j))
            {
                // A master-detail split's two sides are the pane's own: the rail and the detail.
                let split = bar.key.trim_end_matches(":divider");
                let own = [format!("{split}-rail"), format!("{split}-detail")];
                if !own.iter().any(|k| holds(side, k)) && opening_part(side).is_none() {
                    lint.report(
                        ctx,
                        Rule::Parts,
                        side,
                        format!(
                            "a side of {} is not a part",
                            bar.key.trim_end_matches(":divider")
                        ),
                    );
                }
            }
        }
        // Two parts side by side in one box with nothing between them.
        for pair in n.kids.windows(2) {
            if is_part(&pair[0]) && is_part(&pair[1]) {
                let gap_y = pair[1].b.y - pair[0].b.bottom();
                let gap_x = pair[1].b.x - pair[0].b.right();
                if gap_y.abs() < 1.0 + EPS && pair[0].b.overlaps_x(&pair[1].b)
                    || gap_x.abs() < 1.0 + EPS && pair[0].b.overlaps_y(&pair[1].b)
                {
                    lint.report(
                        ctx,
                        Rule::Parts,
                        &pair[1],
                        format!("touches {}: no divider and no gap", pair[0].name()),
                    );
                }
            }
        }
        // A part's strip and a table's header row one on the other are two headers for one
        // list: the columns' names are the strip (`grid::Table::part`). A strip with tools is
        // the part's bar and stays.
        if is_part(n)
            && let Some(at) = n.kids.iter().position(|k| k.key == format!("{}-body", n.key))
            && let Some(strip) = n.kids[..at].iter().rfind(|k| !k.b.nothing())
            && has_heading(strip)
            && !has_control(strip)
            && let body = &n.kids[at]
            && let Some(head) = opening_head(body)
            // Flush in Lines; a well's gap under the strip in Surfaces.
            && head.b.y <= strip.b.bottom() + 16.0 + EPS
        {
            lint.report(
                ctx,
                Rule::Parts,
                head,
                format!(
                    "a header row under the title strip {}: make the columns' names the strip",
                    strip.name()
                ),
            );
        }
        if lint.look == Look::Surfaces && n.key.ends_with(":divider") && n.b.w.min(n.b.h) <= 1.5 {
            lint.report(ctx, Rule::Parts, n, "a line between surfaces".to_string());
        }
        for k in &n.kids {
            walk(lint, k, ctx);
        }
    }
    walk(lint, scope, &ctx);
}

/// Rules 8 and 9 for what a pane's source draws by hand: a strip made from a heading (the part's
/// title strip is `ui::part`'s), and a grey fill or surface that is not a well or a part (a
/// fill the kit gave no radius, border or look). Each is a finding at its line in the pane's
/// files. `owner` is a pane id, `shell`, or `settings`.
fn source_findings(owner: &str) -> Vec<Finding> {
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.map(|e| e.unwrap().path()).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let id_of = |p: &Path| -> Option<String> {
        let rel = p.strip_prefix("src").ok()?;
        let mut parts = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string());
        match parts.next()?.as_str() {
            "shell" => Some("shell".to_string()),
            "panes" => {
                let first = parts.next()?;
                let stem = first
                    .strip_suffix(".rs")
                    .unwrap_or(&first)
                    .replace('_', "-");
                PANES.contains(&stem).then_some(stem)
            }
            _ => None,
        }
    };
    let mut all = Vec::new();
    files(Path::new("src/panes"), &mut all);
    files(Path::new("src/shell"), &mut all);
    let mut out = Vec::new();
    for path in all {
        if id_of(&path).as_deref() != Some(owner) {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        // Test modules draw nothing the window shows.
        let live = src.split("#[cfg(test)]").next().unwrap_or("");
        let lines: Vec<&str> = live.lines().collect();
        let mut hits: Vec<(usize, Rule, &str)> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if line
                .split("//")
                .next()
                .unwrap_or("")
                .contains("Role::Heading")
            {
                hits.push((
                    i + 1,
                    Rule::Parts,
                    "a title strip made by hand: use ui::part",
                ));
            }
        }
        for at in unrounded_fills(live) {
            hits.push((at, Rule::Fill, "a grey fill with no radius: use ui::part"));
        }
        for (line, rule, detail) in hits {
            out.push(Finding {
                owner: owner.to_string(),
                place: format!("{}:{line}", path.display()),
                rule,
                element: lines[line - 1].trim().chars().take(60).collect(),
                detail: detail.to_string(),
            });
        }
    }
    out
}

/// The lines (1-based) of the grey fills (`color::well`, `color::strip`, `color::surface`, the
/// theme's sunken or raised colours) that have no `.radius(` in their own builder chain: the
/// same parenthesis group and the same statement, so a `.fill(` split over lines is read whole
/// and a radius in another statement or another call does not count.
///
/// What it cannot see: a radius given by a helper the builder is passed to, or by the caller
/// the builder is returned to; a fill by a colour that does not carry one of those names; a
/// chain split over two statements (`let a = col().fill(..); a.radius(..)`) is a finding.
fn unrounded_fills(src: &str) -> Vec<usize> {
    const GREY: [&str; 5] = [
        "color::well",
        "color::strip",
        "color::surface",
        "colors.sunken",
        "colors.raised",
    ];
    // Comments and the insides of strings are blanked, so their brackets and words count for nothing.
    let mut c: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                c[i] = ' ';
                i += 1;
            }
        } else if c[i] == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    c[i] = ' ';
                    i += 1;
                }
                if c[i] != '\n' {
                    c[i] = ' ';
                }
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    let text: String = c.iter().collect();
    let starts = |at: usize, pat: &str| text[at..].starts_with(pat);
    // Each position's chain: the innermost bracket group it is in and that group's statement.
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    let mut groups = 0;
    let mut fills: Vec<((usize, usize), usize, usize)> = Vec::new();
    let mut rounded: HashSet<(usize, usize)> = HashSet::new();
    for (at, ch) in text.char_indices() {
        let top = stack.last().copied().unwrap_or((0, 0));
        match ch {
            '(' | '[' | '{' => {
                groups += 1;
                stack.push((groups, 0));
            }
            ')' | ']' | '}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            ';' => {
                if let Some(t) = stack.last_mut() {
                    t.1 += 1;
                }
            }
            '.' if starts(at, ".radius(") => {
                rounded.insert(top);
            }
            '.' if starts(at, ".fill(") => fills.push((top, at, at + ".fill(".len())),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (chain, at, arg_from) in fills {
        let mut depth = 1;
        let mut end = arg_from;
        for (k, ch) in text[arg_from..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = arg_from + k;
                break;
            }
        }
        let arg = &text[arg_from..end];
        if GREY.iter().any(|m| arg.contains(m)) && !rounded.contains(&chain) {
            out.push(text[..at].matches('\n').count() + 1);
        }
    }
    out
}

/// Where the source draws a filled or bordered box with a radius that has a key: the file and
/// line, the key's literal start, and whether the key goes on past it (a `format!` key).
struct CardKey {
    place: String,
    key: String,
    prefix: bool,
}

/// Every keyed box the panes, the shell and the kit draw with a fill or a border and a radius
/// (in either look: which look draws it is not told by the source).
static CARD_KEYS: LazyLock<Vec<CardKey>> = LazyLock::new(|| {
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.map(|e| e.unwrap().path()).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut all = Vec::new();
    for dir in [
        "src/panes",
        "src/shell",
        "../../crates/ui/src",
        "../../crates/settings_ui/src",
    ] {
        files(Path::new(dir), &mut all);
    }
    let mut out = Vec::new();
    for path in all {
        let src = std::fs::read_to_string(&path).unwrap();
        let live = src.split("#[cfg(test)]").next().unwrap_or("");
        for (line, key, prefix) in card_chains(live) {
            out.push(CardKey {
                place: format!("{}:{line}", path.display()),
                key,
                prefix,
            });
        }
    }
    out
});

/// The keyed builder chains of `src` that give a fill or a border and a radius above 0: the
/// line of the radius, the key's literal start and whether it goes on (`format!("{k}-x")` is
/// the empty start, so it is no key). A chain is the same parenthesis group and the same
/// statement, as in [`unrounded_fills`], with the same limits: a key or a radius given by a
/// helper the chain is passed to, or by the caller it is returned to, is not seen.
fn card_chains(src: &str) -> Vec<(usize, String, bool)> {
    let orig: Vec<char> = src.chars().collect();
    let mut c = orig.clone();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                c[i] = ' ';
                i += 1;
            }
        } else if c[i] == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    c[i] = ' ';
                    i += 1;
                }
                if c[i] != '\n' {
                    c[i] = ' ';
                }
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    let starts = |at: usize, pat: &str| {
        pat.chars()
            .enumerate()
            .all(|(k, ch)| c.get(at + k) == Some(&ch))
    };
    #[derive(Default)]
    struct Chain {
        key: Option<usize>,
        fill: bool,
        radius: Option<usize>,
    }
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    let mut groups = 0;
    let mut chains: HashMap<(usize, usize), Chain> = HashMap::new();
    for (at, &ch) in c.iter().enumerate() {
        let top = stack.last().copied().unwrap_or((0, 0));
        match ch {
            '(' | '[' | '{' => {
                groups += 1;
                stack.push((groups, 0));
            }
            ')' | ']' | '}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            ';' => {
                if let Some(t) = stack.last_mut() {
                    t.1 += 1;
                }
            }
            '.' if starts(at, ".key(") => chains.entry(top).or_default().key = Some(at + 5),
            '.' if starts(at, ".fill(") || starts(at, ".border(") => {
                chains.entry(top).or_default().fill = true
            }
            '.' if starts(at, ".radius(") && !starts(at, ".radius(0.0)") => {
                chains.entry(top).or_default().radius = Some(at)
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for chain in chains.into_values() {
        let (Some(key), true, Some(radius)) = (chain.key, chain.fill, chain.radius) else {
            continue;
        };
        // The key's words: `"abc"`, `&format!("abc{x}")`, `format!("abc")`.
        let mut at = key;
        while orig
            .get(at)
            .is_some_and(|ch| ch.is_whitespace() || *ch == '&')
        {
            at += 1;
        }
        let rest: String = orig[at..orig.len().min(at + 8)].iter().collect();
        if rest.starts_with("format!(") {
            at += "format!(".len();
        }
        if orig.get(at) != Some(&'"') {
            continue;
        }
        let mut word = String::new();
        let mut prefix = false;
        for ch in &orig[at + 1..] {
            match ch {
                '"' => break,
                '{' => {
                    prefix = true;
                    break;
                }
                _ => word.push(*ch),
            }
        }
        if word.is_empty() {
            continue;
        }
        let line = orig[..radius].iter().filter(|ch| **ch == '\n').count() + 1;
        out.push((line, word, prefix));
    }
    out.sort();
    out
}

/// The room a box has inside its region on each side (left, top, right, bottom), and on how
/// many sides it is more than a hairline's.
fn room_round(b: &Rect, region: &Rect) -> ([f32; 4], usize) {
    let gaps = [
        b.x - region.x,
        b.y - region.y,
        region.right() - b.right(),
        region.bottom() - b.bottom(),
    ];
    (gaps, gaps.iter().filter(|g| **g > 1.5).count())
}

/// What the kit calls what it frames as a box: a part's well, a group of settings rows, a card.
const CARD_SUFFIXES: [&str; 2] = ["-well", "-card"];

/// The least a box is to be a card: wider than 160 px and taller than 96.
const CARD_MIN: (f32, f32) = (160.0, 96.0);

/// Rule 12, Lines only: a keyed box the source fills or outlines with a radius, large, with room
/// round it on two sides or more inside its region, is a card; Lines has parts flush to their
/// region and told apart by a hairline. A control (a field, a button, a chip), a floating
/// thing (a popover, a menu, a dialog) and what is in one are not looked at.
fn cards(lint: &mut Lint, scope: &Node, owner: &str) {
    if scope.overlay {
        return;
    }
    fn walk<'a>(lint: &mut Lint, n: &'a Node, up: &mut Vec<&'a Node>, ctx: &Ctx) {
        if n.leaving || n.overlay || n.b.empty() {
            return;
        }
        if n.b.w > CARD_MIN.0 && n.b.h > CARD_MIN.1 && !n.control() && !n.multiline {
            let hit = CARD_KEYS
                .iter()
                .find(|k| {
                    if k.prefix {
                        n.key.starts_with(&k.key)
                    } else {
                        n.key == k.key
                    }
                })
                .map(|k| k.place.as_str())
                .or_else(|| {
                    // The kit keys what it frames: a well, a settings group, a card.
                    CARD_SUFFIXES
                        .iter()
                        .any(|s| n.key.ends_with(s))
                        .then_some("the kit")
                });
            // The region: the nearest box that is bigger than this one.
            let region = up.iter().rev().find(|a| {
                a.b.x < n.b.x - EPS
                    || a.b.y < n.b.y - EPS
                    || a.b.right() > n.b.right() + EPS
                    || a.b.bottom() > n.b.bottom() + EPS
            });
            if let (Some(hit), Some(region)) = (hit, region) {
                let (gaps, room) = room_round(&n.b, &region.b);
                if room >= 2 {
                    lint.report(
                        ctx,
                        Rule::Card,
                        n,
                        format!(
                            "{} draws a filled, rounded box {:.0}x{:.0} inset in `{}` (room {:.0}/{:.0}/{:.0}/{:.0}): a part is flush in Lines",
                            hit, n.b.w, n.b.h, region.key, gaps[0], gaps[1], gaps[2], gaps[3]
                        ),
                    );
                }
            }
        }
        up.push(n);
        for k in &n.kids {
            walk(lint, k, up, ctx);
        }
        up.pop();
    }
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Body,
        clip: scope.b,
        clip_by: String::new(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        in_tab: false,
        medium: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
        in_check: false,
        in_field: false,
    };
    walk(lint, scope, &mut Vec::new(), &ctx);
}

/// A rule: a box with nothing in it, at most 1.5 px high and 24 px wide.
fn hline(n: &Node) -> bool {
    n.kids.is_empty()
        && n.b.h > 0.0
        && n.b.h <= 1.5
        && n.b.w >= 24.0
        && n.role != "splitter"
        && !n.key.contains("-fade")
}

/// What a rule sits among: its rules and what shows between them.
#[derive(Default)]
struct Drawn {
    rules: Vec<(Rect, String)>,
    content: Vec<Rect>,
}

fn collect_rules(n: &Node, anchor: &str, root: bool, clip: Rect, out: &mut Drawn) {
    if n.leaving || n.b.empty() && !n.kids.is_empty() || (n.overlay && !root) {
        return;
    }
    // What a scroll view cuts is not drawn: a rule scrolled out of its body is not a rule.
    let clip = if n.scroll.is_some() {
        clip.clip(&n.b)
    } else {
        clip
    };
    let shown = n.b.clip(&clip);
    if code_editor(n) || markdown(n) || canvas(n) {
        if !shown.empty() {
            out.content.push(shown);
        }
        return;
    }
    let anchor = if n.key.is_empty() { anchor } else { &n.key };
    if hline(n) {
        if !shown.empty() {
            out.rules
                .push((n.b, format!("{anchor}/rule@y{:.0}", n.b.y)));
        }
        return;
    }
    if (n.content()
        || matches!(
            n.role.as_str(),
            "menuitem" | "row" | "cell" | "gridcell" | "listitem" | "option" | "tab" | "image"
        ))
        && !shown.empty()
    {
        out.content.push(shown);
    }
    for k in &n.kids {
        collect_rules(k, anchor, false, clip, out);
    }
}

/// Rule 7. See the module comment.
fn rules(lint: &mut Lint, scope: &Node, owner: &str) {
    let mut seen = Drawn::default();
    collect_rules(scope, &scope.key, true, scope.b, &mut seen);
    let mut sorted: Vec<&(Rect, String)> = seen.rules.iter().collect();
    sorted.sort_by(|a, b| a.0.y.total_cmp(&b.0.y).then(a.0.x.total_cmp(&b.0.x)));
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Other,
        clip: lint.window,
        clip_by: "window".to_string(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        in_tab: false,
        medium: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
        in_check: false,
        in_field: false,
    };
    for (i, (a, an)) in sorted.iter().enumerate() {
        for (b, bn) in &sorted[i + 1..] {
            let dy = (b.y - a.bottom()).max(0.0);
            if dy >= 24.0 {
                break;
            }
            let shared = a.right().min(b.right()) - a.x.max(b.x);
            if shared < 0.5 * a.w.min(b.w) {
                continue;
            }
            let (lo, hi) = (a.x.max(b.x), a.right().min(b.right()));
            let between = seen.content.iter().any(|c| {
                c.bottom() > a.bottom() + EPS
                    && c.y < b.y - EPS
                    && c.x < hi - EPS
                    && c.right() > lo + EPS
                    && !c.nothing()
            });
            if between {
                continue;
            }
            lint.out.push(Finding {
                owner: ctx.owner.clone(),
                place: lint.place.clone(),
                rule: Rule::Rules,
                element: an.clone(),
                detail: format!(
                    "parallel rules {dy:.0} px apart with only padding between them: {an} and {bn}"
                ),
            });
        }
    }
    title_rules(lint, scope, &ctx, false);
}

/// The text or control of `n` nearest its top (`top`) or its bottom edge: its y (top) or
/// bottom, and its name. A region that fills to its edges (an editor, a canvas) has none.
fn edge_leaf(n: &Node, top: bool) -> Option<(f32, String)> {
    if n.leaving || n.overlay || n.b.nothing() || code_editor(n) || markdown(n) || canvas(n) {
        return None;
    }
    if n.content() {
        // A text area fills its region to the edges, as an editor does; a one-line field is a
        // row's content.
        let multiline = n.role == "textbox" && n.b.h > 48.0;
        return (!multiline).then(|| (if top { n.b.y } else { n.b.bottom() }, n.name()));
    }
    let edges = n.kids.iter().filter_map(|k| edge_leaf(k, top));
    if top {
        edges.min_by(|a, b| a.0.total_cmp(&b.0))
    } else {
        edges.max_by(|a, b| a.0.total_cmp(&b.0))
    }
}

/// Whether `n` holds a control within `depth` levels of it: a header bar's tools sit on the bar's
/// own line, where a help icon deep in a section's title does not make the title a bar.
fn bar_control(n: &Node, depth: u8) -> bool {
    !n.b.nothing() && (n.control() || depth > 0 && n.kids.iter().any(|k| bar_control(k, depth - 1)))
}

/// The rule `n` starts with: its first drawn descendant, when that is a rule.
fn lead_rule(n: &Node) -> Option<&Node> {
    if hline(n) {
        return Some(n);
    }
    lead_rule(n.kids.iter().find(|k| !k.b.nothing())?)
}

/// Whether `n` holds buttons and nothing else that shows: an action row.
fn only_buttons(n: &Node) -> bool {
    fn walk(n: &Node, buttons: &mut usize) -> bool {
        if n.b.nothing() || n.leaving {
            return true;
        }
        if n.role == "button" {
            *buttons += 1;
            return true;
        }
        if n.content() || hline(n) {
            return false;
        }
        n.kids.iter().all(|k| walk(k, buttons))
    }
    let mut buttons = 0;
    walk(n, &mut buttons) && buttons > 0
}

/// A title in `n` that ends within 24 px above `y`: a heading, or text of 15+ px at 600.
fn title_above(lint: &mut Lint, n: &Node, y: f32) -> Option<String> {
    if n.leaving || n.overlay || n.b.empty() && !n.kids.is_empty() {
        return None;
    }
    let near = n.b.bottom() <= y + EPS && y - n.b.bottom() <= 24.0;
    if near && n.role == "heading" {
        return Some(n.name());
    }
    if near
        && n.role == "text"
        && let Some(t) = n.text.as_deref().filter(|t| !t.trim().is_empty())
        && let Ident::Known(face) = lint.typer.identify(t, n.b, false)
        && face.size >= 15.0
        && face.weight >= 600
    {
        return Some(n.name());
    }
    n.kids.iter().find_map(|k| title_above(lint, k, y))
}

fn title_rules(lint: &mut Lint, n: &Node, ctx: &Ctx, lifted: bool) {
    // Menus and the palette (overlays) keep their own separators; the checks of a pane's
    // groups below skip them.
    let lifted = lifted || n.overlay;
    if n.leaving || n.b.empty() && !n.kids.is_empty() {
        return;
    }
    if code_editor(n) || markdown(n) || canvas(n) {
        return;
    }
    // The rule under an island's header is its one structural rule.
    let tile = n
        .kids
        .iter()
        .any(|k| k.key.starts_with("shell-island-") && k.key.ends_with("-body"));
    if !tile {
        let mut before: Option<&Node> = None;
        for k in &n.kids {
            if k.b.nothing() {
                continue;
            }
            // The rule may open a wrapper (a group under its title) rather than stand alone; a
            // header bar's rule (a title with its tools) is the bar's edge, not a line under it.
            if let Some(rule) = lead_rule(k)
                && let Some(p) = before
                && lead_rule(p).is_none()
                // A split's divider bar is a handle, not a line under what sits above it.
                && !k.key.contains(":divider")
                && !rule.key.contains(":divider")
                && (hline(k) || !bar_control(p, 2) && !lifted)
                && let Some(title) = title_above(lint, p, rule.b.y)
            {
                let anchor = if n.key.is_empty() { "row" } else { &n.key };
                lint.out.push(Finding {
                    owner: ctx.owner.clone(),
                    place: lint.place.clone(),
                    rule: Rule::Rules,
                    element: format!("{anchor}/rule@y{:.0}", rule.b.y),
                    detail: format!("a rule directly under the title {title}"),
                });
            }
            before = Some(k);
        }
        // Actions end a group parted from its rows by a gap, not by a rule over them.
        let shown: Vec<&Node> = n.kids.iter().filter(|k| !k.b.nothing()).collect();
        // A rule between rows has room on both sides: text or a control of the row next to it
        // within 4 px is flush (content put among rows without a row's padding).
        for (i, r) in shown.iter().enumerate() {
            if lifted || !hline(r) || r.key.contains(":divider") {
                continue;
            }
            let above = i
                .checked_sub(1)
                .and_then(|j| edge_leaf(shown[j], false))
                .map(|(y, name)| (r.b.y - y, name));
            let below = shown
                .get(i + 1)
                .and_then(|k| edge_leaf(k, true))
                .map(|(y, name)| (y - r.b.bottom(), name));
            if let Some((d, name)) = [above, below]
                .into_iter()
                .flatten()
                .find(|(d, _)| (-EPS..4.0).contains(d))
            {
                let anchor = if n.key.is_empty() { "row" } else { &n.key };
                lint.out.push(Finding {
                    owner: ctx.owner.clone(),
                    place: lint.place.clone(),
                    rule: Rule::Rules,
                    element: format!("{anchor}/rule@y{:.0}", r.b.y),
                    detail: format!(
                        "{name} is {:.0} px from the rule: give it a row's padding",
                        d.max(0.0)
                    ),
                });
            }
        }
        if !lifted
            && let [.., p, last] = shown[..]
            && hline(p)
            && only_buttons(last)
        {
            let anchor = if n.key.is_empty() { "row" } else { &n.key };
            lint.out.push(Finding {
                owner: ctx.owner.clone(),
                place: lint.place.clone(),
                rule: Rule::Rules,
                element: format!("{anchor}/rule@y{:.0}", p.b.y),
                detail: format!(
                    "a rule over the actions {}: part them from the rows by a gap",
                    last.name()
                ),
            });
        }
    }
    for k in &n.kids {
        if !(k.overlay && !n.overlay) {
            title_rules(lint, k, ctx, lifted);
        }
    }
}

/// Rule 5, drawn over: two things that show do not cover one another (a segment's words over
/// the next region's title).
fn overlaps(lint: &mut Lint, tree: &Node, window: Rect) {
    let mut seen = Vec::new();
    collect_seen(tree, window, "shell", &mut seen);
    seen.sort_by(|a, b| a.0.x.total_cmp(&b.0.x));
    for i in 0..seen.len() {
        let (a, an, _) = &seen[i];
        for (b, bn, owner) in &seen[i + 1..] {
            if b.x >= a.right() - 1.0 {
                break;
            }
            let w = a.right().min(b.right()) - b.x;
            let h = a.bottom().min(b.bottom()) - a.y.max(b.y);
            if w > 1.0 && h > 1.0 {
                let ctx = Ctx {
                    owner: owner.clone(),
                    zone: Zone::Other,
                    clip: window,
                    clip_by: String::new(),
                    in_control: None,
                    tip: false,
                    tip_dist: None,
                    overlay: false,
                    in_cell: false,
                    in_tab: false,
                    medium: false,
                    cell: None,
                    in_kit: false,
                    in_select: false,
                    frame: None,
                    in_check: false,
                    in_field: false,
                };
                lint.report(&ctx, Rule::Clip, bn, format!("drawn over {}", an.name()));
            }
        }
    }
}

/// What shows: each text, picture and control, cut to the scroll views and the island it is in.
fn collect_seen<'a>(n: &'a Node, clip: Rect, owner: &str, out: &mut Vec<(Rect, &'a Node, String)>) {
    // A tab's hover copy of its words sits exactly over the words it replaces.
    // A held element follows the pointer over whatever it passes; it covers things by design.
    // An illustration is layers drawn one over another.
    if n.overlay
        || n.leaving
        || n.held
        || n.b.empty()
        || n.key.starts_with("tab-ink:")
        || n.key.ends_with("-art")
    {
        return;
    }
    let owner = n
        .key
        .strip_prefix("shell-island-")
        .and_then(|k| k.strip_suffix("-body"))
        .unwrap_or(owner);
    let island = n.key.strip_prefix("shell-island-").is_some_and(|id| {
        !id.ends_with("-bar") && !id.ends_with("-body") && !id.ends_with("-close")
    });
    let clip = if n.scroll.is_some() || island {
        clip.clip(&n.b)
    } else {
        clip
    };
    let unit = n.control()
        || field(n)
        || code_editor(n)
        || markdown(n)
        || canvas(n)
        || n.role == "image"
        || (n.kit() && unwrap_control(n).is_some())
        || pill(n);
    if unit || n.content() {
        let shown = n.b.clip(&clip);
        if !shown.empty() {
            out.push((shown, n, owner.to_string()));
        }
        if unit {
            return;
        }
    }
    for k in &n.kids {
        collect_seen(k, clip, owner, out);
    }
}

// ---- Rule 13: names ------------------------------------------------------------------------

/// The roles of the accessibility tree (AccessKit's, in kebab case) a person operates.
const OPERATED: [&str; 18] = [
    "button",
    "toggle-button",
    "check-box",
    "switch",
    "radio-button",
    "slider",
    "spin-button",
    "text-input",
    "multiline-text-input",
    "password-input",
    "search-input",
    "combo-box",
    "editable-combo-box",
    "tab",
    "link",
    "menu-item",
    "menu-item-check-box",
    "menu-item-radio",
];

/// Rule 13, `name`: every element a person operates has a name a screen reader says. A control
/// is named by its words, its `.label(..)` or its tooltip, a field by its label or by an element
/// that labels it. Read from the accessibility tree of the shots that have one.
fn names(shot: &Shot) -> Vec<Finding> {
    fn walk(v: &Value, owner: &str, parent: &str, shot: &Shot, out: &mut Vec<Finding>) {
        let key = v.get("key").and_then(Value::as_str).unwrap_or_default();
        let mut owner = owner;
        if let Some(pane) = key
            .strip_prefix("shell-island-")
            .and_then(|k| k.strip_suffix("-body"))
        {
            owner = pane;
        } else if owner == "shell"
            && let Some(pane) = PANES
                .iter()
                .filter(|p| {
                    key.strip_prefix(p.as_str())
                        .is_some_and(|k| k.starts_with('-'))
                })
                .max_by_key(|p| p.len())
        {
            owner = pane;
        }
        let role = v.get("role").and_then(Value::as_str).unwrap_or_default();
        let said = |field: &str| match v.get(field) {
            Some(Value::String(s)) => !s.trim().is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        };
        if OPERATED.contains(&role) && !said("name") && !said("labelled_by") {
            out.push(Finding {
                owner: owner.to_string(),
                place: shot.place(),
                rule: Rule::Name,
                element: if key.is_empty() { role } else { key }.to_string(),
                detail: format!(
                    "a {role} with no name for a screen reader, under {parent} at {}",
                    v.get("bounds").map_or(String::new(), Value::to_string)
                ),
            });
        }
        for k in v
            .get("children")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            walk(
                k,
                owner,
                if key.is_empty() { parent } else { key },
                shot,
                out,
            );
        }
    }
    let mut out = Vec::new();
    if let Some(tree) = &shot.names {
        walk(tree, "shell", "the window", shot, &mut out);
    }
    out
}

// ---- Rule 14: regions ----------------------------------------------------------------------

/// The gutter between two parts of a split.
const DIVIDER: f32 = 10.0;
/// The widest a form column is.
const COLUMN_W: f32 = 880.0;
const REGION_EPS: f32 = 1.0;

/// The places of a region's boxes, read from one shot's tree by key.
struct Region<'a> {
    shot: &'a Shot,
    boxes: HashMap<&'a str, Rect>,
    out: Vec<Finding>,
}

impl<'a> Region<'a> {
    fn new(shot: &'a Shot) -> Self {
        fn first<'a>(n: &'a Node, out: &mut HashMap<&'a str, Rect>) {
            if !n.key.is_empty() {
                out.entry(n.key.as_str()).or_insert(n.b);
            }
            for k in &n.kids {
                first(k, out);
            }
        }
        let mut boxes = HashMap::new();
        first(&shot.tree, &mut boxes);
        Region {
            shot,
            boxes,
            out: Vec::new(),
        }
    }

    fn fail(&mut self, element: &str, detail: String) {
        self.out.push(Finding {
            owner: self.shot.case.clone(),
            place: self.shot.place(),
            rule: Rule::Region,
            element: element.to_string(),
            detail,
        });
    }

    fn at(&mut self, key: &str) -> Option<Rect> {
        let b = self.boxes.get(key).copied();
        if b.is_none() {
            self.fail(key, "is not drawn".to_string());
        }
        b
    }

    fn absent(&mut self, key: &str, what: &str) {
        if self.boxes.contains_key(key) {
            self.fail(key, what.to_string());
        }
    }

    fn near(&mut self, a: f32, b: f32, what: &str) {
        if (a - b).abs() > REGION_EPS {
            self.fail(what, format!("{a} is not {b}"));
        }
    }

    fn ensure(&mut self, ok: bool, what: &str, detail: String) {
        if !ok {
            self.fail(what, detail);
        }
    }

    /// A form column in the middle of its pane with its bar in it: equal room each side, no
    /// wider than a column, no more empty at the side than a pane's inset or a centred column
    /// leaves.
    fn column(&mut self, pane: Rect, column: Rect, footer: Rect, bar: &str) {
        let (left, right) = (column.x - pane.x, pane.right() - column.right());
        self.near(left, right, "equal room each side of the column");
        self.ensure(
            column.w <= COLUMN_W + REGION_EPS,
            "the column",
            format!("{} wide", column.w),
        );
        let margin = INSET.max((pane.w - COLUMN_W) / 2.0);
        self.ensure(
            left <= margin + REGION_EPS,
            "the column",
            format!("{left} px empty at the side, {margin} allowed"),
        );
        self.near(
            footer.x,
            column.x,
            &format!("the {bar} starts with the column"),
        );
        self.near(
            footer.right(),
            column.right(),
            &format!("the {bar} ends with the column"),
        );
    }

    fn sitemap(&mut self) -> Option<()> {
        let (pane, tree, requests) = (
            self.at("sitemap-pane")?,
            self.at("sitemap-tree")?,
            self.at("sitemap-requests")?,
        );
        self.near(tree.x, pane.x, "tree starts at the pane's edge");
        self.near(requests.right(), pane.right(), "requests reach the edge");
        self.near(tree.bottom(), pane.bottom(), "tree reaches the bottom");
        self.near(
            requests.bottom(),
            pane.bottom(),
            "requests reach the bottom",
        );
        self.near(tree.y, requests.y, "tree and requests start together");
        let gap = requests.x - tree.right();
        self.ensure(
            gap <= DIVIDER + REGION_EPS,
            "tree and requests",
            format!("a {gap} px gap"),
        );
        self.absent("sitemap-pair", "the pair shows before a request is chosen");
        Some(())
    }

    fn sitemap_js(&mut self) -> Option<()> {
        let (pane, tree, js) = (
            self.at("sitemap-pane")?,
            self.at("sitemap-tree")?,
            self.at("sitemap-js")?,
        );
        self.near(js.right(), pane.right(), "the report reaches the edge");
        self.near(js.bottom(), pane.bottom(), "the report reaches the bottom");
        self.near(tree.y, js.y, "tree and report start together");
        let gap = js.x - tree.right();
        self.ensure(
            gap <= DIVIDER + REGION_EPS,
            "tree and report",
            format!("a {gap} px gap"),
        );
        Some(())
    }

    fn sitemap_pair(&mut self) -> Option<()> {
        let (pane, requests, pair) = (
            self.at("sitemap-pane")?,
            self.at("sitemap-requests")?,
            self.at("sitemap-pair")?,
        );
        self.near(pair.bottom(), pane.bottom(), "pair reaches the bottom");
        self.near(pair.right(), pane.right(), "pair reaches the edge");
        self.near(pair.x, requests.x, "pair and requests share a column");
        let gap = pair.y - requests.bottom();
        self.ensure(
            gap <= DIVIDER + REGION_EPS,
            "requests and pair",
            format!("a {gap} px gap"),
        );
        self.at("sitemap-hide")?;
        Some(())
    }

    fn scope(&mut self, rule_open: bool) -> Option<()> {
        let (pane, sections, footer) = (
            self.at("scope-pane")?,
            self.at("scope-sections")?,
            self.at("scope-footer")?,
        );
        self.column(pane, sections, footer, "Save bar");
        if rule_open {
            let (panel, row) = (self.at("scope-rule")?, self.at("scope-rule-0")?);
            self.ensure(
                panel.y >= row.bottom() - REGION_EPS || panel.bottom() <= row.y + REGION_EPS,
                "the rule's panel",
                "covers its row".to_string(),
            );
        }
        Some(())
    }

    fn issues(&mut self) -> Option<()> {
        let (pane, list, table, detail) = (
            self.at("issues-pane")?,
            self.at("issues-master-rail")?,
            self.at("issues-defs-scroll")?,
            self.at("issues-def-detail")?,
        );
        self.near(
            table.bottom(),
            pane.bottom(),
            "the table reaches the pane's bottom",
        );
        self.near(
            list.bottom(),
            pane.bottom(),
            "the list part reaches the bottom",
        );
        self.near(
            detail.bottom(),
            pane.bottom(),
            "the detail part reaches the bottom",
        );
        self.near(detail.right(), pane.right(), "the detail reaches the edge");
        let gap = detail.x - list.right();
        self.ensure(
            gap <= DIVIDER + REGION_EPS,
            "list and detail",
            format!("a {gap} px gap"),
        );
        Some(())
    }

    /// Scan's form: one centred column with its run bar in it.
    fn scan_form(&mut self) -> Option<()> {
        let (pane, column, footer) = (
            self.at("scans-pane")?,
            self.at("scans-wizard-sections")?,
            self.at("scans-wizard-footer")?,
        );
        self.column(pane, column, footer, "run bar");
        self.at("scans-wizard-start")?;
        Some(())
    }

    /// Scans listed under the form share its column.
    fn scan_form_with_results(&mut self) -> Option<()> {
        self.scan_form();
        let (column, results) = (self.at("scans-wizard-sections")?, self.at("scans-results")?);
        self.near(results.x, column.x, "results start with the column");
        self.near(
            results.right(),
            column.right(),
            "results end with the column",
        );
        self.ensure(
            results.y >= column.y,
            "results",
            "above the form".to_string(),
        );
        Some(())
    }

    /// The results over the chosen scan fill the pane, a gutter apart.
    fn scan_results(&mut self) -> Option<()> {
        let (pane, results, detail) = (
            self.at("scans-pane")?,
            self.at("scans-results")?,
            self.at("scans-detail")?,
        );
        self.near(results.x, pane.x, "results start at the pane's edge");
        self.near(results.right(), pane.right(), "results reach the edge");
        self.near(detail.x, pane.x, "detail starts at the pane's edge");
        self.near(detail.right(), pane.right(), "detail reaches the edge");
        self.near(detail.bottom(), pane.bottom(), "detail reaches the bottom");
        let gap = detail.y - results.bottom();
        self.ensure(
            (0.0..=DIVIDER + REGION_EPS).contains(&gap),
            "results and detail",
            format!("a {gap} px gap"),
        );
        Some(())
    }

    fn collaborator_empty(&mut self) -> Option<()> {
        let (pane, payload, rest) = (
            self.at("collaborator-pane")?,
            self.at("collaborator-payload")?,
            self.at("collaborator-interactions")?,
        );
        self.near(payload.x, pane.x, "payload starts at the pane's edge");
        self.near(payload.right(), pane.right(), "payload reaches the edge");
        self.near(
            rest.bottom(),
            pane.bottom(),
            "interactions reach the bottom",
        );
        let gap = rest.y - payload.bottom();
        self.ensure(
            gap <= DIVIDER + REGION_EPS && rest.y >= payload.bottom(),
            "payload and interactions",
            format!("{gap} px between"),
        );
        Some(())
    }

    /// Interactions listed, no row chosen: no detail, the table fills the pane.
    fn collaborator_listed(&mut self) -> Option<()> {
        self.absent(
            "collaborator-detail",
            "the detail shows before a row is chosen",
        );
        let (pane, table) = (
            self.at("collaborator-pane")?,
            self.at("collaborator-interactions")?,
        );
        self.near(table.right(), pane.right(), "the table reaches the edge");
        self.near(
            table.bottom(),
            pane.bottom(),
            "the table reaches the bottom",
        );
        Some(())
    }

    fn collaborator_chosen(&mut self) -> Option<()> {
        let (pane, table, detail, pair) = (
            self.at("collaborator-pane")?,
            self.at("collaborator-interactions")?,
            self.at("collaborator-detail")?,
            self.at("collaborator-pair")?,
        );
        self.near(detail.bottom(), pane.bottom(), "detail reaches the bottom");
        self.near(pair.right(), pane.right(), "the request reaches the edge");
        self.near(table.x, pane.x, "the table starts at the edge");
        let (below, beside) = (detail.y - table.bottom(), detail.x - table.right());
        self.ensure(
            (0.0..=DIVIDER + REGION_EPS).contains(&below)
                || (0.0..=DIVIDER + REGION_EPS).contains(&beside),
            "detail",
            "neither a gutter below nor beside the table".to_string(),
        );
        self.ensure(
            pair.x >= detail.right() - REGION_EPS || pair.y >= detail.bottom() - REGION_EPS,
            "the request",
            "overlaps the facts".to_string(),
        );
        Some(())
    }
}

/// Where a few panes' regions lie on the page that shows them, at the two larger sizes in the
/// light theme and Lines: a column in the middle of its pane, a region that reaches the pane's
/// bottom and edge, the gutter between two parts.
fn regions(shot: &Shot) -> Vec<Finding> {
    if shot.dark || shot.look != Look::Lines || !matches!(shot.size, (1280, 800) | (1512, 949)) {
        return Vec::new();
    }
    let mut r = Region::new(shot);
    let _ = match (shot.case.as_str(), shot.page.as_str()) {
        ("sitemap", "javascript") => r.sitemap_js(),
        ("sitemap", "selected") => r.sitemap(),
        ("sitemap", "request-chosen") => r.sitemap_pair(),
        ("scope", "") => r.scope(false),
        ("scope", "rule-editing") => r.scope(true),
        ("issues", "definitions") => r.issues(),
        ("scans", "wizard-crawl") => r.scan_form(),
        ("scans", "started") => r.scan_results(),
        ("scans", "new-with-results") => r.scan_form_with_results(),
        ("collaborator", "") => r.collaborator_empty(),
        ("collaborator", "interaction") => r.collaborator_listed(),
        ("collaborator", "chosen") => r.collaborator_chosen(),
        ("collaborator", "hidden") => r.collaborator_listed(),
        _ => None,
    };
    r.out
}

// ---- The tests ----------------------------------------------------------------------------

/// Prints `owner`'s findings; fails on any.
fn verdict(owner: &str, found: &[Finding]) {
    let mut counts: BTreeMap<Rule, usize> = BTreeMap::new();
    for f in found {
        *counts.entry(f.rule).or_default() += 1;
    }
    let summary: Vec<String> = Rule::ALL
        .iter()
        .map(|r| format!("{}={}", r.name(), counts.get(r).copied().unwrap_or(0)))
        .collect();
    println!("{owner}: {} findings: {}", found.len(), summary.join(", "));
    for f in found {
        println!(
            "{}@{}: {}: {}: {}",
            f.owner,
            f.place,
            f.rule.name(),
            f.element,
            f.detail
        );
    }
    assert!(found.is_empty(), "{owner}: {} findings", found.len());
}

/// A view that sets its own `on_scroll` replaces the one `fade_scroll_*` set, and its fades
/// stop following the view unless the handler calls `ui::track`.
#[test]
fn every_scroll_handler_that_replaces_the_fades_keeps_them_tracked() {
    fn walk(dir: &Path, found: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let src = std::fs::read_to_string(&path).unwrap();
                if src.contains(".on_scroll_with(") && !src.contains("track(") {
                    found.push(path.display().to_string());
                }
            }
        }
    }
    let mut found = Vec::new();
    for dir in ["src", "../../crates/ui/src", "../../crates/settings_ui/src"] {
        walk(Path::new(dir), &mut found);
    }
    assert!(found.is_empty(), "no `track` in {found:?}");
}

/// The tests [`every_pane`] is split into. The whole walk in one test took longer than the
/// test runner's limit on a CI runner; side by side each part is within it.
const PARTS: usize = 8;

/// Every pane, every page it lists, at every size and theme, for the panes of one of the
/// [`PARTS`]: `LAYOUT_LINT_PANE=<id>` runs one pane.
fn every_pane(part: usize) {
    let only = std::env::var("LAYOUT_LINT_PANE").ok();
    // The shell's own pages are walked over HTTP History; Settings opens over any pane.
    let mut panes = panes();
    panes.extend([
        ("shell".to_string(), "HTTP History".to_string()),
        ("settings".to_string(), "Settings".to_string()),
    ]);
    assert!(
        only.as_deref()
            .is_none_or(|o| panes.iter().any(|p| p.0 == o)),
        "no pane is named {only:?}"
    );
    let mut failed = Vec::new();
    let mut broken = Vec::new();
    for (id, title) in panes
        .iter()
        .skip(part)
        .step_by(PARTS)
        .filter(|(id, _)| only.as_deref().is_none_or(|o| o == id))
    {
        // A pane whose script cannot run is reported with the rest, not instead of them.
        match std::panic::catch_unwind(|| pane_findings(id, title)) {
            Ok(list) => {
                if std::panic::catch_unwind(|| verdict(id, &list)).is_err() {
                    failed.push(id);
                }
            }
            Err(_) => broken.push(id),
        }
    }
    assert!(
        broken.is_empty(),
        "the script of {broken:?} did not run (layout findings in {failed:?})"
    );
    assert!(failed.is_empty(), "layout findings in {failed:?}");
    // The run walked check controls with their words: else rule 2 saw none of them.
    let words = CHECK_WORDS.load(Ordering::Relaxed);
    assert!(
        only.is_some() || words >= 5,
        "only {words} check control labels found: the walk reaches none of them"
    );
}

macro_rules! every_pane_parts {
    ($($name:ident: $part:literal),*) => {
        $(
            #[test]
            fn $name() {
                every_pane($part);
            }
        )*
    };
}

every_pane_parts!(
    every_pane_1: 0, every_pane_2: 1, every_pane_3: 2, every_pane_4: 3,
    every_pane_5: 4, every_pane_6: 5, every_pane_7: 6, every_pane_8: 7
);

#[cfg(test)]
mod units {
    use super::*;

    #[test]
    fn a_box_inset_on_two_sides_is_room_and_a_flush_one_is_not() {
        let region = Rect {
            x: 0.0,
            y: 40.0,
            w: 800.0,
            h: 500.0,
        };
        let inset = Rect {
            x: 16.0,
            y: 56.0,
            w: 768.0,
            h: 400.0,
        };
        let flush = Rect {
            x: 0.0,
            y: 40.0,
            w: 800.0,
            h: 400.0,
        };
        assert_eq!(room_round(&inset, &region).1, 4);
        // Flush on the left, top and right, with the foot of the region below it: one side.
        assert_eq!(room_round(&flush, &region).1, 1);
    }

    #[test]
    fn a_keyed_chain_with_a_fill_and_a_radius_is_a_card_and_the_rest_is_not() {
        let src = "fn a() {\n    col().key(\"card-a\").fill(color::well(t)).radius(8.0);\n    col().key(format!(\"card-{i}-x\")).border(1.0, c).radius(r);\n    col().key(\"square\").fill(c).radius(0.0);\n    col().key(\"bare\").radius(8.0);\n    col().fill(c).radius(8.0);\n    col().key(format!(\"{k}-w\")).fill(c).radius(8.0);\n    // col().key(\"gone\").fill(c).radius(8.0);\n}\n";
        assert_eq!(
            card_chains(src),
            vec![
                (2, "card-a".to_string(), false),
                (3, "card-".to_string(), true)
            ]
        );
    }

    #[test]
    fn a_fill_is_rounded_by_a_radius_in_its_own_chain_only() {
        let rounded = "fn a() { col().radius(8.0).fill(ui::color::well(t)).child(x) }";
        assert!(unrounded_fills(rounded).is_empty());
        let split = "fn a() {\n    col()\n        .fill(\n            ui::color::well(t),\n        )\n        .child(x)\n}";
        assert_eq!(unrounded_fills(split), vec![3]);
        let elsewhere = "fn a() {\n    let a = col().fill(ui::color::well(t));\n    let b = col().radius(8.0);\n}";
        assert_eq!(unrounded_fills(elsewhere), vec![2]);
        let inner = "fn a() { col().radius(8.0).child(el().fill(ui::color::well(t))) }";
        assert_eq!(unrounded_fills(inner), vec![1]);
        let commented =
            "fn a() {\n    // .fill(color::well(t))\n    let s = \".fill(color::well(t))\";\n}";
        assert!(unrounded_fills(commented).is_empty());
    }
}

#[cfg(test)]
mod rules_self {
    use super::*;
    use serde_json::json;

    fn ctx(zone: Zone, in_tab: bool) -> Ctx {
        Ctx {
            owner: "p".to_string(),
            zone,
            clip: Rect {
                x: 0.0,
                y: 0.0,
                w: 2000.0,
                h: 2000.0,
            },
            clip_by: "window".to_string(),
            in_control: None,
            tip: false,
            tip_dist: None,
            overlay: false,
            in_cell: false,
            in_tab,
            medium: in_tab,
            cell: None,
            in_kit: false,
            in_select: false,
            frame: None,
            in_check: false,
            in_field: false,
        }
    }

    fn b(x: f32, y: f32, w: f32, h: f32) -> Value {
        json!({ "x": x, "y": y, "w": w, "h": h })
    }

    fn with_lint<T>(f: impl FnOnce(&mut Lint) -> T) -> (T, Vec<Finding>) {
        let mut lint = Lint {
            typer: Typer,
            lines: &SINGLE_LINES,
            place: "1280x800 light t".to_string(),
            window: Rect {
                x: 0.0,
                y: 0.0,
                w: 2000.0,
                h: 2000.0,
            },
            look: Look::Lines,
            out: Vec::new(),
        };
        let r = f(&mut lint);
        (r, lint.out)
    }

    fn words_at(weight: u16, in_tab: bool) -> Vec<Finding> {
        with_lint(|lint| {
            let face = Face {
                size: 13.0,
                weight,
                mono: false,
            };
            let (w, h) = lint.typer.measure("Request", face, false, 0.0);
            let n = Node::from(&json!({
                "role": "text", "text": "Request", "bounds": b(16.0, 10.0, w, h)
            }));
            lint.text(&n, &ctx(Zone::Body, in_tab));
        })
        .1
    }

    #[test]
    fn medium_weight_words_are_only_looked_for_where_the_kit_sets_them() {
        let typer = Typer;
        let face = Face {
            size: 13.0,
            weight: 500,
            mono: false,
        };
        let (w, h) = typer.measure("Request", face, false, 0.0);
        let at = Rect {
            x: 16.0,
            y: 10.0,
            w,
            h,
        };
        assert!(matches!(typer.identify("Request", at, true), Ident::Known(f) if f.weight == 500));
        assert!(
            !matches!(typer.identify("Request", at, false), Ident::Known(f) if f.weight == 500),
            "outside a tab, button, toggle or tag a width cannot say 500"
        );
        assert!(!WEIGHTS.contains(&500), "rule 2 allows 400 and 600 only");
        assert_eq!(words_at(500, true).len(), 0);
        assert_eq!(words_at(400, false).len() + words_at(600, false).len(), 0);
    }

    #[test]
    fn a_control_in_a_tab_is_measured_unless_it_is_the_close_button() {
        let measured = |key: &str| {
            with_lint(|lint| {
                let n = Node::from(&json!({
                    "role": "button", "key": key, "bounds": b(100.0, 0.0, 24.0, 24.0)
                }));
                lint.control(&n, &ctx(Zone::Body, true));
            })
            .1
        };
        assert!(measured("t-tab-1-close").is_empty());
        let out = measured("t-tab-1-pin");
        assert!(
            out.len() == 1 && out[0].rule == Rule::ControlSize,
            "{out:?}"
        );
    }

    #[test]
    fn a_detail_squeezed_to_a_line_over_empty_room_is_a_finding() {
        let found = |scroll_h: f32, foot: f32| {
            let body = Node::from(&json!({
                "role": "generic", "key": "shell-island-t-body", "bounds": b(0.0, 0.0, 800.0, 400.0),
                "children": [{
                    "role": "generic", "key": "t-split-detail", "bounds": b(240.0, 0.0, 560.0, 400.0),
                    "children": [
                        { "role": "generic", "key": "page", "scroll": { "max_x": 0.0, "max_y": 300.0 },
                          "bounds": b(240.0, 0.0, 560.0, scroll_h), "children": [
                            { "role": "text", "text": "long", "bounds": b(256.0, 0.0, 100.0, 330.0) }] },
                        { "role": "text", "text": "foot", "bounds": b(256.0, foot, 100.0, 16.0) },
                    ]
                }]
            }));
            with_lint(|lint| part_rules(lint, &body, "t"))
                .1
                .into_iter()
                .filter(|f| f.rule == Rule::Clip)
                .count()
        };
        assert_eq!(found(30.0, 40.0), 1, "a line of a long page, then nothing");
        assert_eq!(found(30.0, 380.0), 0, "the foot is at the bottom");
        assert_eq!(found(360.0, 370.0), 0, "the page fills the column");
    }

    /// A body 800 wide with one sideways-scrolling strip holding a tab scrolled out on the
    /// left (its close button at 17.5 px) and a stray word at 5 px.
    fn inset_findings(stray_at: f32, cut_tab: bool) -> Vec<Finding> {
        let text = |t: &str, x: f32| json!({ "role": "text", "text": t, "bounds": b(x, 10.0, 40.0, 16.0) });
        let tab_x = if cut_tab { -100.0 } else { 100.0 };
        let tab_inner = if cut_tab { 17.5 } else { 116.0 };
        let strip = json!({
            "role": "generic", "key": "strip", "scroll": { "max_x": 300.0, "max_y": 0.0 },
            "bounds": b(0.0, 0.0, 800.0, 40.0),
            "children": [
                { "role": "tab", "key": "tab", "bounds": b(tab_x, 0.0, 200.0, 40.0),
                  "children": [text("close", tab_inner)] },
                text("stray", stray_at),
            ]
        });
        let body = Node::from(&json!({
            "role": "generic", "key": "shell-island-t-body", "bounds": b(0.0, 0.0, 800.0, 400.0),
            "children": [strip]
        }));
        with_lint(|lint| insets(lint, &body, "t")).1
    }

    #[test]
    fn the_inset_rule_skips_only_what_a_sideways_scroll_cut_on_the_left() {
        // Nothing cut: both a tab's words at 17.5 and a stray word at 5 are findings.
        let out = inset_findings(5.0, false);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(out[0].detail.contains("5.0 px"), "{out:?}");
        // The cut tab's own words are skipped; the stray word in the same scroll view is not.
        let out = inset_findings(5.0, true);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(out[0].detail.contains("5.0 px"), "{out:?}");
        // With nothing stray, the cut tab alone is clean; an uncut tab's words at 17.5 are not.
        assert!(inset_findings(16.0, true).is_empty());
    }
}
