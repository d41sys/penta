//! Saved `view` hooks: what a message's view is made from, and what may not run.

use std::error::Error;

use domain::{BlobStore, EventBus, HeaderList, LuauHookRecord, TrafficRecord, WorkspaceStore};
use plugins::{HookTrial, SavedHooks, run_view_hook, save_hook, switch_hook, view_hooks};
use proxy::viewers::{Head, plain_body};

type TestResult = Result<(), Box<dyn Error>>;

fn hook(id: &str, script: &str) -> LuauHookRecord {
    LuauHookRecord {
        id: id.to_string(),
        name: format!("Name of {id}"),
        phase: "view".to_string(),
        enabled: false,
        version: 1,
        script: script.to_string(),
        updated_at_ms: 1,
    }
}

fn plain(body: &[u8]) -> proxy::viewers::Plain<'_> {
    plain_body(&head().headers, body)
}

fn head() -> Head {
    Head::parse("HTTP/1.1 201 Created\nContent-Type: application/octet-stream\n")
}

#[test]
fn a_view_hook_saved_and_switched_on_reads_the_bytes_and_shows_its_text() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let script = r#"function on_view(msg)
        return msg.side .. " " .. msg.status .. " " .. msg.headers["content-type"]
            .. " " .. penta.hex_encode(msg.body)
    end"#;
    save_hook(&store, &hook("a", script))?;
    let body = [0u8, 0xff, 0x80];
    assert_eq!(
        view_hooks(&store, &head(), &plain(&body))?,
        [],
        "off until switched on"
    );
    switch_hook(&store, "a", true)?;
    let shown = view_hooks(&store, &head(), &plain(&body))?;
    assert_eq!(shown[0].name, "Name of a");
    assert_eq!(
        shown[0].text.as_deref(),
        Ok("response 201 application/octet-stream 00ff80")
    );
    // A traffic hook set has nothing to do with it.
    assert!(SavedHooks::load(&store, EventBus::new())?.is_none());
    switch_hook(&store, "a", false)?;
    assert_eq!(view_hooks(&store, &head(), &plain(&body))?, []);
    Ok(())
}

#[test]
fn nil_shows_nothing_and_a_failing_script_says_why() -> TestResult {
    let run = |script: &str| run_view_hook(script, &head(), &plain(b"x"));
    assert_eq!(run("function on_view() return nil end")?, None);
    assert_eq!(run("function on_view() return '' end")?, None);
    for (script, why) in [
        ("function on_view() error('no luck') end", "no luck"),
        ("function on_view() while true do end end", "budget"),
        ("function on_view() return {} end", "text or nil"),
        ("function on_view() return penta.send({}) end", "nil"),
        ("function on_view() penta.finding({}) end", "nil"),
        (
            "function on_view() return string.rep('x', 2^30) end",
            "memory",
        ),
    ] {
        let said = run(script).err().ok_or(script)?;
        assert!(said.contains(why), "{script}: {said}");
    }
    let long = run("function on_view() return string.rep('é', 200000) end")?.ok_or("text")?;
    assert!(long.chars().count() < 2_100 && long.ends_with("(cut)"));
    let big = vec![0; 1024 * 1024 + 1];
    assert!(run_view_hook("function on_view() return 'x' end", &head(), &plain(&big)).is_err());
    assert!(save_hook(&WorkspaceStore::open_in_memory()?, &hook("b", "x = 1")).is_err());
    Ok(())
}

#[test]
fn a_scripts_text_and_error_are_cut_and_say_so() -> TestResult {
    let run = |script: &str| run_view_hook(script, &head(), &plain(b"x"));
    let lines = run("function on_view() return string.rep('a\\n', 6000) end")?.ok_or("text")?;
    assert_eq!(lines.lines().count(), 5_001);
    assert!(lines.ends_with("\n… (cut)"));
    let bytes = "function on_view() return string.rep(string.rep('a', 1999) .. '\\n', 200) end";
    let wide = run(bytes)?.ok_or("text")?;
    assert!(
        wide.len() < 263_000 && wide.ends_with("(cut)"),
        "{}",
        wide.len()
    );
    let why = run("function on_view() error(string.rep('x', 1000000)) end")
        .err()
        .ok_or("an error")?;
    assert!(why.len() < 2_100, "{}", why.len());
    Ok(())
}

#[test]
fn a_script_that_stays_in_helpers_is_stopped_by_the_clock() -> TestResult {
    let script = "function on_view() local s = string.rep('x', 500000) \
                  for i = 1, 4000 do penta.sha256(s) end return 'done' end";
    let started = std::time::Instant::now();
    let why = run_view_hook(script, &head(), &plain(b"x"))
        .err()
        .ok_or("it finished")?;
    assert!(why.contains("budget"), "{why}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    Ok(())
}

#[test]
fn a_body_that_cannot_be_unpacked_is_told_as_encoded() -> TestResult {
    let script = "function on_view(msg) return tostring(msg.encoded) .. ' ' .. #msg.body end";
    let mut coded = head();
    coded.headers.push("Content-Encoding", "zstd");
    let body = [0x28, 0xb5, 0x2f, 0xfd, 0x00];
    let said = run_view_hook(script, &coded, &plain_body(&coded.headers, &body))?;
    assert_eq!(said.as_deref(), Some("true 5"));
    let said = run_view_hook(script, &head(), &plain(&body))?;
    assert_eq!(said.as_deref(), Some("false 5"));
    Ok(())
}

#[test]
fn a_view_hook_that_came_with_the_workspace_never_runs() -> TestResult {
    let temp = tempfile::tempdir()?;
    let author = temp.path().join("author.db");
    let received = temp.path().join("received.db");
    {
        let store = WorkspaceStore::open(&author)?;
        save_hook(&store, &hook("a", "function on_view() return 'ran' end"))?;
        switch_hook(&store, "a", true)?;
        assert_eq!(view_hooks(&store, &head(), &plain(b"x"))?.len(), 1);
    }
    // What may run is recorded by path, so the copy starts with nothing allowed.
    std::fs::copy(&author, &received)?;
    let store = WorkspaceStore::open(&received)?;
    assert_eq!(view_hooks(&store, &head(), &plain(b"x"))?, []);
    let refused = switch_hook(&store, "a", true).err().ok_or("allowed")?;
    assert!(refused.contains("came with the workspace"), "{refused}");
    assert_eq!(view_hooks(&store, &head(), &plain(b"x"))?, []);
    Ok(())
}

#[test]
fn trying_a_view_hook_shows_both_messages() -> TestResult {
    let temp = tempfile::tempdir()?;
    let blobs = BlobStore::open(temp.path().join("blobs"))?;
    let record = TrafficRecord {
        method: "GET".into(),
        host: "t.test".into(),
        path: "/".into(),
        status_code: 200,
        request_headers_json: HeaderList::default().to_json(),
        response_headers_json: HeaderList::default().to_json(),
        ..TrafficRecord::default()
    };
    let script = "function on_view(msg) if msg.side == 'response' then return 'seen' end end";
    assert_eq!(
        plugins::try_hook("view", script, &record, &blobs)?,
        HookTrial::View {
            request: Ok(None),
            response: Ok(Some("seen".into())),
        }
    );
    Ok(())
}
