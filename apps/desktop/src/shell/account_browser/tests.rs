//! Account browser tests: where profiles are and what becomes of them, and the processes of
//! open browsers, with a script for a browser.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use proxy::authz::AuthzIdentity;

use super::*;

const RGB: [u8; 3] = [0x12, 0x34, 0x56];

fn preferences(dir: &Path) -> serde_json::Value {
    let bytes = std::fs::read(dir.join("Default/Preferences")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn every_name_gets_a_folder_of_its_own() {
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
    let root = Path::new("/profiles");
    let mut seen = BTreeSet::new();
    for name in names {
        let dir = profile_dir(root, name);
        assert_eq!(dir.parent(), Some(root), "{name:?}");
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
    assert_eq!(profile_dir(root, "alice"), profile_dir(root, "alice"));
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
    assert_eq!(read_name(&dir).as_deref(), Some("bob"));
    let renamed = preferences(&dir);
    assert_eq!(renamed["profile"]["name"], "bob");
    assert_eq!(renamed["browser"]["theme"]["user_color2"], 7);
    assert_eq!(renamed["session"]["mine"], true);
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
    open.slots().open.get_mut("alice").unwrap().pid = 41;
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

/// A profile as a browser of `name` leaves it.
fn signed_in(root: &Path, name: &str) {
    let dir = profile_dir(root, name);
    prepare_profile(&dir, name, RGB).unwrap();
    mark(&dir, name);
}

fn pairs(renames: &[(&str, &str)]) -> Vec<(String, String)> {
    renames
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn a_profile_follows_a_rename_and_is_never_deleted_by_one() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    let root = profiles_root(&host.store).unwrap();
    // Penta's own folder on this computer, a place of this workspace's alone.
    assert!(root.starts_with(os::penta_home().unwrap()));
    assert!(!root.starts_with(folder.path()));
    let other = tempfile::tempdir().unwrap();
    let other = Host::open(other.path()).unwrap();
    assert_ne!(profiles_root(&other.store).unwrap(), root);

    let save = |names: &[&str], renames: &[(&str, &str)]| {
        host.runtime
            .block_on(host.save_identities(identities(names), pairs(renames)))
    };
    let dir = |name: &str| profile_dir(&root, name);
    let holds = |name: &str| marked(&dir(name));
    save(&["alice", "bob"], &[]).unwrap();
    let listed = host.runtime.block_on(host.browser_accounts()).unwrap();
    let names: Vec<&str> = listed.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["alice", "bob"]);
    assert_ne!(listed[0].color, listed[1].color);
    signed_in(&root, "alice");
    signed_in(&root, "bob");

    // Each name has a profile: neither takes the other's, and the save says so of both.
    let (_, warnings) = save(&["bob", "alice"], &[("alice", "bob"), ("bob", "alice")]).unwrap();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings[0].contains("bob") && warnings[1].contains("alice"),
        "{warnings:?}"
    );
    assert_eq!(holds("alice").as_deref(), Some("alice"));
    assert_eq!(holds("bob").as_deref(), Some("bob"));

    let (_, warnings) = save(&["bob", "carol"], &[("alice", "carol")]).unwrap();
    assert_eq!(warnings, [""; 0], "moved, so nothing to tell");
    assert_eq!(holds("carol").as_deref(), Some("alice"));
    assert_eq!(read_name(&dir("carol")).as_deref(), Some("carol"));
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
    assert_eq!(
        holds("carol").as_deref(),
        Some("alice"),
        "a removed account's profile stays"
    );
}

#[test]
fn a_rename_moves_only_what_nothing_else_owns() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let holds = |name: &str| marked(&profile_dir(root, name));
    signed_in(root, "alice");
    signed_in(root, "bob");
    let accounts = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
    let quiet = Moved::default();

    // A Vault role or a login rule still has the name, in whatever case.
    let moved = move_renamed(
        root,
        &pairs(&[("alice", "dave")]),
        &accounts(&["Alice", "dave"]),
    );
    assert_eq!(moved, quiet);
    assert_eq!(holds("alice").as_deref(), Some("alice"));
    assert_eq!(holds("dave"), None);
    // A change of case is a rename like any other.
    let moved = move_renamed(root, &pairs(&[("alice", "Alice")]), &accounts(&["Alice"]));
    assert_eq!(moved, quiet);
    assert_eq!(holds("Alice").as_deref(), Some("alice"));
    // In a chain, the one that moves first makes room, and only what was there goes on.
    let chain = pairs(&[("Alice", "bob"), ("bob", "erin")]);
    let moved = move_renamed(root, &chain, &accounts(&["bob", "erin"]));
    assert_eq!(moved, quiet);
    assert_eq!(holds("erin").as_deref(), Some("bob"));
    assert_eq!(holds("bob").as_deref(), Some("alice"));
    assert_eq!(holds("Alice"), None);
    // A name with a profile of its own, whether the renamed account had one or not.
    for old in ["bob", "never-opened"] {
        let moved = move_renamed(root, &pairs(&[(old, "erin")]), &accounts(&["erin"]));
        assert_eq!(moved.kept, ["erin"], "{old}");
        assert_eq!(moved.failed, None);
        assert_eq!(holds("erin").as_deref(), Some("bob"));
    }
}

#[test]
fn another_workspace_in_the_same_place_finds_no_profile() {
    let folder = tempfile::tempdir().unwrap();
    let open = || Host::open(folder.path()).unwrap();
    let first = open();
    let root = profiles_root(&first.store).unwrap();
    signed_in(&root, "alice");
    drop(first);
    let again = open();
    assert_eq!(
        profiles_root(&again.store).unwrap(),
        root,
        "the same workspace"
    );
    drop(again);

    std::fs::remove_dir_all(folder.path().join(".penta")).unwrap();
    let other = open();
    assert_ne!(profiles_root(&other.store).unwrap(), root);
    let listed = other.runtime.block_on(other.account_profiles()).unwrap();
    assert!(listed.is_empty(), "{listed:?}");
}

#[test]
fn leaving_a_workspace_while_a_browser_opens_frees_open_browser() {
    let folder = tempfile::tempdir().unwrap();
    let next = tempfile::tempdir().unwrap();
    let mut app = crate::App::new(folder.path(), true);
    app.shell.opening_browser = true;
    app.switch_workspace(&mut weft::Act::default(), next.path().to_path_buf());
    assert!(!app.shell.opening_browser);
}

#[cfg(unix)]
#[test]
fn a_profile_that_cannot_move_stays_and_the_save_says_so() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    let root = profiles_root(&host.store).unwrap();
    let save = |name: &str, renames: &[(&str, &str)]| {
        host.runtime
            .block_on(host.save_identities(identities(&[name]), pairs(renames)))
            .unwrap()
    };
    save("alice", &[]);
    signed_in(&root, "alice");
    let mode = |mode| {
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o500);
    let (stored, warnings) = save("bob", &[("alice", "bob")]);
    mode(0o700);
    assert_eq!(
        stored.config.identities[0].name, "bob",
        "saved all the same"
    );
    assert!(warnings[0].contains("alice"), "{warnings:?}");
    let folders: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        folders,
        [profile_dir(&root, "alice")],
        "nothing is stranded"
    );
}

#[test]
fn settings_lists_profiles_and_deletes_one_that_is_not_in_use() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    let root = profiles_root(&host.store).unwrap();
    let list = || host.runtime.block_on(host.account_profiles()).unwrap();
    let delete = |folder: &str| {
        host.runtime
            .block_on(host.delete_account_profile(folder.to_string()))
    };
    assert!(list().is_empty());
    // No account has these names: a profile whose account is gone is listed all the same.
    signed_in(&root, "zed");
    signed_in(&root, "gone");
    let listed = list();
    let names: Vec<&str> = listed.iter().map(|p| p.account.as_str()).collect();
    assert_eq!(names, ["gone", "zed"]);

    assert!(matches!(host.account_browsers.claim("gone"), Claim::New));
    let refused = delete(&listed[0].folder).unwrap_err();
    assert!(refused.contains("gone"), "{refused}");
    assert!(profile_dir(&root, "gone").is_dir());
    host.account_browsers.forget("gone", 0);

    for outside in ["", ".", "..", "a/b"] {
        assert!(delete(outside).is_err(), "{outside:?}");
    }
    delete(&listed[0].folder).unwrap();
    assert_eq!(list(), listed[1..]);
    assert!(
        !host.account_browsers.is_open("gone"),
        "its place is given up"
    );
}

/// A script that stands in for a browser: it notes its arguments, and like one it stays unless
/// one is running already.
#[cfg(unix)]
fn stand_in(folder: &Path, script: &str) -> InstalledBrowser {
    let path = folder.join("browser");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    InstalledBrowser {
        id: "stand-in".into(),
        name: "Stand-in".into(),
        path: path.to_string_lossy().into_owned(),
        for_testing: true,
        user_data_dir: None,
        profiles: Vec::new(),
        running: false,
    }
}

#[cfg(unix)]
fn on_a_free_port(host: &Host) {
    let free = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    host.runtime
        .block_on(host.save_listener("127.0.0.1".to_string(), free))
        .unwrap();
}

#[cfg(unix)]
fn alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[cfg(unix)]
#[test]
fn a_second_open_is_a_window_of_the_browser_and_leaving_the_workspace_ends_it() {
    let folder = tempfile::tempdir().unwrap();
    let mut app = crate::App::new(folder.path(), true);
    let host = app.host.clone().unwrap();
    on_a_free_port(&host);
    let chosen = stand_in(
        folder.path(),
        "echo \"$@\" >> \"$0.args\"\n[ -e \"$0.pid\" ] && exit 0\necho $$ > \"$0.pid\"\nexec sleep 30",
    );
    let open = || {
        let chosen = chosen.clone();
        host.runtime
            .block_on(host.account_browser_of("alice".to_string(), RGB, async { Ok(chosen) }))
    };
    let first = open().unwrap();
    let second = open().unwrap();
    assert_eq!(
        first.proxy_addr, second.proxy_addr,
        "one port for the account"
    );
    let beside = |end: &str| std::fs::read_to_string(format!("{}.{end}", chosen.path)).unwrap();
    let launched = std::time::Instant::now();
    while beside("args").lines().count() < 2 {
        assert!(
            launched.elapsed() < Duration::from_secs(5),
            "no second launch"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let args = beside("args");
    let profile = profile_dir(&profiles_root(&host.store).unwrap(), "alice");
    for line in args.lines() {
        assert!(
            line.contains(&format!("--proxy-server=http://{}", first.proxy_addr)),
            "{line}"
        );
        assert!(line.contains(&profile.display().to_string()), "{line}");
    }
    let pid = beside("pid");
    assert!(alive(&pid));

    // Quitting and switching both take the workspace's services down this way.
    app.shutdown_for_exit();
    assert!(!alive(&pid), "the browser is ended");
    assert!(!host.account_browsers.is_open("alice"));
    let refused = open().unwrap_err();
    assert_eq!(beside("args"), args, "nothing is started after: {refused}");
}

#[cfg(unix)]
#[test]
fn a_browser_still_starting_is_ended_with_the_rest() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    on_a_free_port(&host);
    let chosen = stand_in(folder.path(), "echo $$ > \"$0.pid\"\nexec sleep 30");
    let pid_file = PathBuf::from(format!("{}.pid", chosen.path));
    let open = host
        .runtime
        .spawn(host.account_browser_of("alice".to_string(), RGB, async { Ok(chosen) }));
    let started = std::time::Instant::now();
    let pid = loop {
        match std::fs::read_to_string(&pid_file) {
            Ok(pid) if pid.ends_with('\n') => break pid,
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
        assert!(started.elapsed() < Duration::from_secs(10), "never started");
    };
    // It is not yet told apart from one that hands off.
    assert!(!open.is_finished());
    host.runtime.block_on(host.account_browsers.end());
    assert!(!alive(&pid), "guarded from the start");
    assert!(host.runtime.block_on(open).unwrap().is_err());
}

#[cfg(unix)]
#[test]
fn a_browser_that_leaves_at_once_is_told_and_leaves_no_place_taken() {
    let folder = tempfile::tempdir().unwrap();
    let host = Host::open(folder.path()).unwrap();
    on_a_free_port(&host);
    let chosen = stand_in(folder.path(), "exit 0");
    let told = host
        .runtime
        .block_on(host.account_browser_of("alice".to_string(), RGB, async { Ok(chosen) }))
        .unwrap_err();
    assert!(told.contains("alice"), "{told}");
    assert!(!host.account_browsers.is_open("alice"));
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
        host.account_browsers.slots().open.insert(
            "alice".to_string(),
            Slot {
                pid: 41,
                port: at.port(),
                listener: Some(listener),
                guard: None,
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
