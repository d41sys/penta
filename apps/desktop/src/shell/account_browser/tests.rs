//! Account browser tests: folder names, the profile's settings, and renames on a real store.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use proxy::authz::AuthzIdentity;

use super::*;

const RGB: [u8; 3] = [0x12, 0x34, 0x56];

fn preferences(dir: &Path) -> serde_json::Value {
    let bytes = std::fs::read(dir.join("Default/Preferences")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn every_name_gets_a_folder_of_its_own_inside_the_workspace() {
    let long = "x".repeat(4000);
    let longer = format!("{long}y");
    let names = [
        "alice",
        "Alice",
        "../../etc",
        "..",
        ".",
        "/",
        "a/b",
        "ab",
        "người dùng",
        "n\u{302}",
        "con",
        "a\0b",
        &long,
        &longer,
    ];
    let root = Path::new("/ws").join(PROFILES_DIR);
    let mut seen = BTreeSet::new();
    for name in names {
        let dir = profile_dir(Path::new("/ws"), name);
        assert_eq!(dir.parent(), Some(root.as_path()), "{name:?}");
        let folder = dir.file_name().unwrap().to_str().unwrap();
        assert!(folder.len() <= 49, "{folder}");
        assert!(
            folder
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')),
            "{folder}"
        );
        // Apart even on a file system that ignores case.
        assert!(seen.insert(folder.to_ascii_lowercase()), "{name:?}");
    }
    assert_eq!(
        profile_dir(Path::new("/ws"), "alice"),
        profile_dir(Path::new("/ws"), "alice")
    );
}

#[test]
fn a_new_profile_is_named_and_coloured_and_an_old_one_keeps_what_it_holds() {
    let ws = tempfile::tempdir().unwrap();
    let dir = profile_dir(ws.path(), "alice");
    assert!(prepare_profile(&dir, "alice", RGB).unwrap());
    let prefs = preferences(&dir);
    assert_eq!(prefs["profile"]["name"], "alice");
    assert_eq!(prefs["browser"]["theme"]["user_color2"], -15_584_170);
    assert_eq!(prefs["extensions"]["theme"]["id"], "user_color_theme_id");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("Default/Preferences")), 0o600);
    }

    // What the browser and the operator set since is theirs.
    let mut kept = prefs;
    kept["browser"]["theme"]["user_color2"] = 7.into();
    kept["session"] = serde_json::json!({"mine": true});
    std::fs::write(
        dir.join("Default/Preferences"),
        serde_json::to_vec(&kept).unwrap(),
    )
    .unwrap();
    assert!(!prepare_profile(&dir, "alice", RGB).unwrap());
    assert_eq!(preferences(&dir), kept);
    // A renamed account's profile says the new name.
    assert!(!prepare_profile(&dir, "bob", RGB).unwrap());
    let renamed = preferences(&dir);
    assert_eq!(renamed["profile"]["name"], "bob");
    assert_eq!(renamed["browser"]["theme"]["user_color2"], 7);
    assert_eq!(renamed["session"]["mine"], true);
}

#[cfg(unix)]
#[test]
fn a_link_in_a_profiles_place_is_not_written_through() {
    let ws = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let dir = profile_dir(ws.path(), "alice");
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), &dir).unwrap();
    assert!(prepare_profile(&dir, "alice", RGB).is_err());
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

#[test]
fn the_start_page_shows_a_name_as_text_and_keeps_it_out_of_the_address() {
    let url = start_page("Account: <script>&#?% é");
    let body = url.strip_prefix("data:text/html;charset=utf-8,").unwrap();
    assert!(
        body.chars().all(|c| c.is_ascii_alphanumeric() || c == '%'),
        "{body}"
    );
    let decoded = percent_decoded(body);
    assert!(decoded.contains("<title>Account: &lt;script>&amp;#?% é</title>"));
    assert!(!decoded.contains("<script"));
    assert!(shown_name(&"é".repeat(500)).chars().count() == MAX_SHOWN_NAME + 1);
}

fn percent_decoded(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let hex = std::str::from_utf8(&tail[..2]).unwrap();
            bytes.push(u8::from_str_radix(hex, 16).unwrap());
            rest = &tail[2..];
        } else {
            bytes.push(first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_name_has_one_browser_until_that_process_is_gone() {
    let open = OpenBrowsers::default();
    assert!(matches!(open.claim("alice"), Claim::New));
    assert!(matches!(open.claim("alice"), Claim::Opening));
    // The place taken for a browser that never started is free again.
    drop(Opening {
        browsers: &open,
        name: "alice",
    });
    assert!(!open.is_open("alice"));
    assert!(matches!(open.claim("alice"), Claim::New));
    open.slots().get_mut("alice").unwrap().pid = 41;
    open.forget("alice", 40);
    assert!(open.is_open("alice"), "another process does not free it");
    open.forget("alice", 41);
    assert!(!open.is_open("alice"));
}

fn identities(names: &[&str]) -> AuthzSettings {
    let mut settings = AuthzSettings::default();
    settings.config.identities = names
        .iter()
        .map(|name| AuthzIdentity {
            name: (*name).to_string(),
            headers: BTreeMap::from([("Cookie".to_string(), format!("sid={name}"))]),
        })
        .collect();
    settings
}

fn mark(dir: &Path, text: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("mark"), text).unwrap();
}

fn marked(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("mark")).ok()
}

#[test]
fn renaming_an_account_takes_its_sign_in_along_and_removing_it_removes_it() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    let ws = host.workspace_dir.as_path();
    let save = |names: &[&str], renames: &[(&str, &str)]| {
        let renames = renames
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        host.runtime
            .block_on(host.save_identities(identities(names), renames))
    };
    let dir = |name: &str| profile_dir(ws, name);
    save(&["alice", "bob"], &[]).unwrap();
    let listed = host.runtime.block_on(host.browser_accounts()).unwrap();
    let names: Vec<&str> = listed.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["alice", "bob"]);
    assert_ne!(listed[0].color, listed[1].color);
    mark(&dir("alice"), "alice's");
    mark(&dir("bob"), "bob's");

    // Two accounts changing names keep each its own sign-in.
    save(&["bob", "alice"], &[("alice", "bob"), ("bob", "alice")]).unwrap();
    assert_eq!(marked(&dir("bob")).as_deref(), Some("alice's"));
    assert_eq!(marked(&dir("alice")).as_deref(), Some("bob's"));
    save(&["bob", "carol"], &[("alice", "carol")]).unwrap();
    assert_eq!(marked(&dir("carol")).as_deref(), Some("bob's"));
    assert!(!dir("alice").exists());

    // Not while its browser is open.
    assert!(matches!(host.account_browsers.claim("carol"), Claim::New));
    let refused = save(&["bob"], &[]).unwrap_err();
    assert!(refused.contains("carol"), "{refused}");
    assert_eq!(
        load_settings(&host.store).config.identities.len(),
        2,
        "nothing was saved"
    );
    host.account_browsers.forget("carol", 0);

    save(&["bob"], &[]).unwrap();
    assert!(!dir("carol").exists(), "a removed account's cookies go");
    assert_eq!(marked(&dir("bob")).as_deref(), Some("alice's"));
}

#[test]
fn a_restarted_proxy_listens_again_where_an_open_browser_looks() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    host.runtime.block_on(async {
        host.save_listener("127.0.0.1".to_string(), free)
            .await
            .unwrap();
        host.start_proxy().await.unwrap();
        // A browser open for alice, as far as its listener goes.
        let listener = match &*host.proxy.lock().await {
            Some(running) => running.account_listener("alice", 0).await.unwrap(),
            None => unreachable!("the proxy was just started"),
        };
        let at = listener.addr;
        assert!(matches!(host.account_browsers.claim("alice"), Claim::New));
        host.account_browsers.slots().insert(
            "alice".to_string(),
            Slot {
                pid: 41,
                port: at.port(),
                listener: Some(listener),
            },
        );

        host.stop_proxy().await;
        assert!(tokio::net::TcpStream::connect(at).await.is_err());
        host.start_proxy().await.unwrap();
        assert!(tokio::net::TcpStream::connect(at).await.is_ok());
        assert!(matches!(
            host.account_browsers.claim("alice"),
            Claim::Open {
                listening: true,
                ..
            }
        ));
        host.stop_proxy().await;
    });
}
