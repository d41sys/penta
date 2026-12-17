//! Session rules edited in the pane and saved: the rule the store holds afterwards is the one
//! the script built (`tests/sessions_live.weft`), with the login steps in the order they were
//! left in.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{app, seed_history};
use penta_core::{WorkspaceLayout, WorkspaceStore};
use penta_proxy::session_rules::{SessionAction, load_session_rules};

#[test]
fn a_rule_built_in_the_pane_is_saved_with_its_steps_in_order() {
    let folder = seed_history("sessions_live");
    let out = app(&folder)
        .args(["--script", "tests/sessions_live.weft"])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "tests/sessions_live.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let layout = WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let rules = load_session_rules(&store).unwrap();
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule.name, "Refresh the token");
    assert!(matches!(
        &rule.actions[1],
        SessionAction::SetHeader { name, value } if name == "X-Api-Version" && value == "2"
    ));
    let SessionAction::LoginMacro { steps, check } = &rule.actions[2] else {
        panic!("the third action is the login macro: {:?}", rule.actions);
    };
    assert_eq!(
        steps.iter().map(|s| s.url.as_str()).collect::<Vec<_>>(),
        ["http://127.0.0.1:9/second", "http://127.0.0.1:9/first"]
    );
    assert_eq!(check.invalid_statuses, [401, 403]);
}
