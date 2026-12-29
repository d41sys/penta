//! The limits of logins and the rewriting of stored rules.

use domain::{LoginGate, WorkspaceStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn an_attempt_left_open_in_the_future_does_not_hold_the_login() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.begin_login("k", 10_000_000, 1_000, 10, false)?;
    // The clock was set back.
    let gate = store.begin_login("k", 1_000, 1_000, 10, false)?;
    assert!(matches!(gate, LoginGate::Open(_)), "{gate:?}");
    Ok(())
}

#[test]
fn sealing_brings_back_no_rule_that_changed_or_was_deleted() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let [kept, changed, deleted] = [r#"{"id":"a"}"#, r#"{"id":"b"}"#, r#"{"id":"c"}"#];
    store.replace_session_rules_json(&[kept.into(), changed.into(), deleted.into()])?;
    // What was read, then what another window saved before the rewrite.
    // As the store reads it back.
    let off = r#"{"enabled":false,"id":"b"}"#;
    store.replace_session_rules_json(&[kept.into(), off.into()])?;

    let replaced = store.replace_session_rules_text(&[
        (kept.into(), r#"{"id":"a","sealed":true}"#.into()),
        (changed.into(), r#"{"id":"b","sealed":true}"#.into()),
        (deleted.into(), r#"{"id":"c","sealed":true}"#.into()),
    ])?;

    assert_eq!(replaced, 1);
    assert_eq!(
        store.session_rules_json()?,
        [r#"{"id":"a","sealed":true}"#, off]
    );
    Ok(())
}
