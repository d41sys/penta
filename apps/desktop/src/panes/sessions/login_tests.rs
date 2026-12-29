//! The login's part of the pane, driven by its own controls against a server in this process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use proxy::session_rules::CheckPage;
use proxy::{CheckResult, LoginState, Proof, SignInWhy};
use weft::Runtime;

use super::*;

const PASSWORD: &str = "pw-7Qz!unrepeated";

/// `POST /login` signs in with [`PASSWORD`], `GET /account` says whether the cookie is good,
/// `POST /slow` never answers.
fn serve(stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let length = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body);
    let body = String::from_utf8_lossy(&body);
    if head.starts_with("POST /slow") {
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, extra, page) = if head.starts_with("POST /login") {
        if body.contains(PASSWORD) {
            ("200 OK", "Set-Cookie: sid=good; Path=/\r\n", "welcome")
        } else {
            ("401 Unauthorized", "", "wrong password")
        }
    } else if head.contains("sid=good") {
        ("200 OK", "", "Sign out")
    } else {
        ("401 Unauthorized", "", "sign in")
    };
    let mut stream = stream;
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
}

fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
    base
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(rt.state()) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        rt.run_proxied();
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn open(folder: &std::path::Path) -> Runtime<App> {
    let mut rt = Runtime::new(
        App::new(folder, true),
        crate::view,
        (1280.0, 2400.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    rt.update(|app, act| app.open_pane(act, Pane::Sessions));
    until(&mut rt, "the rules", |a| {
        a.sessions.loaded && !a.sessions.busy
    });
    rt
}

fn workspace() -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let folder =
        crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
            .unwrap();
    let rt = open(&folder);
    (temp, rt)
}

/// One unsaved rule whose login posts `body` to `path` and checks `/account`.
fn add_login(rt: &mut Runtime<App>, base: &str, path: &str, body: String) {
    let mut step = new_login_step();
    step.url = format!("{base}{path}");
    step.body = body;
    let mut rule = new_rule(1, "rule-login".to_string());
    let mut action = new_action(ActionKind::LoginMacro);
    if let SessionAction::LoginMacro { steps, check, .. } = &mut action {
        *steps = vec![step];
        check.page = Some(CheckPage {
            url: format!("{base}/account"),
            holds: "Sign out".to_string(),
        });
    }
    rule.actions = vec![action];
    rt.update(move |app, _| {
        app.sessions.rules = vec![rule];
        app.sessions.selected_id = Some("rule-login".to_string());
        app.sessions.dirty = true;
    });
}

fn typed(password: &str) -> String {
    format!("{{\"username\":\"a\",\"password\":\"{password}\"}}")
}

fn press(rt: &mut Runtime<App>, key: &str) {
    assert!(rt.press_key(key), "{key}");
}

fn test_ended(rt: &mut Runtime<App>) {
    until(rt, "the test", |a| {
        a.sessions.test.as_ref().is_some_and(|t| !t.running) && !a.sessions.busy
    });
}

fn state(rt: &mut Runtime<App>) -> Option<LoginState> {
    let app = rt.state();
    app.sessions.logins.get("rule-login").map(|i| i.state())
}

fn outcome(rt: &Runtime<App>) -> (CheckResult, Result<Proof, SignInWhy>) {
    let report = rt.state().sessions.test.as_ref().unwrap().report().unwrap();
    (report.check, report.outcome.clone())
}

fn stored(rt: &Runtime<App>) -> Vec<SessionRule> {
    load_session_rules(&rt.state().host.as_ref().unwrap().store).unwrap()
}

/// Everything a tool or a tooltip could read off the screen.
fn spoken(rt: &mut Runtime<App>) -> String {
    rt.a11y_tree_update();
    rt.a11y_json().expect("the tree").to_string()
}

#[test]
fn a_tested_login_passes_and_its_password_is_never_shown_again() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", typed(PASSWORD));
    press(&mut rt, "sessions-test");
    test_ended(&mut rt);
    assert_eq!(outcome(&rt), (CheckResult::Passed, Ok(Proof::Proven)));
    until(&mut rt, "the state", |a| {
        matches!(
            a.sessions.logins.get("rule-login").map(|i| i.state()),
            Some(LoginState::SignedIn { .. })
        )
    });
    // The test saved the rule first, sealed.
    let rules = stored(&rt);
    let json = serde_json::to_string(&rules).unwrap();
    assert!(json.contains("{{secret:password}}"), "{json}");
    assert!(!json.contains(PASSWORD), "{json}");
    press(&mut rt, "sessions-act-0-step-0");
    let seen = spoken(&mut rt);
    assert!(seen.contains("Sealed"), "{seen}");
    assert!(!seen.contains(PASSWORD), "{seen}");
}

#[test]
fn a_login_with_no_check_page_says_it_is_not_proven() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", typed(PASSWORD));
    rt.update(|app, _| {
        if let Some(SessionAction::LoginMacro { check, .. }) = app
            .sessions
            .rules
            .first_mut()
            .and_then(|rule| rule.actions.first_mut())
        {
            check.page = None;
        }
    });
    press(&mut rt, "sessions-test");
    test_ended(&mut rt);
    assert_eq!(outcome(&rt), (CheckResult::NotProven, Ok(Proof::NotProven)));
    until(&mut rt, "the state", |a| {
        matches!(
            a.sessions.logins.get("rule-login").map(|i| i.state()),
            Some(LoginState::SignedIn { proven: false, .. })
        )
    });
    assert!(spoken(&mut rt).contains(", not proven"));
}

#[test]
fn a_wrong_password_fails_at_its_step_and_three_stop_the_login() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", typed("not-it"));
    for _ in 0..3 {
        press(&mut rt, "sessions-test");
        test_ended(&mut rt);
        assert_eq!(
            outcome(&rt),
            (
                CheckResult::NotRun,
                Err(SignInWhy::Status {
                    step: 1,
                    status: 401
                })
            )
        );
        until(&mut rt, "the buttons", |a| !a.sessions.busy);
    }
    until(&mut rt, "the stop", |a| {
        a.sessions.logins.get("rule-login").map(|i| i.state()) == Some(LoginState::Stopped)
    });
}

#[test]
fn a_running_test_can_be_stopped() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/slow", typed(PASSWORD));
    press(&mut rt, "sessions-save");
    until(&mut rt, "the save", |a| {
        !a.sessions.dirty && !a.sessions.busy
    });
    // A run that goes on beside the window, as in the app: inline, it would end before Stop.
    rt.update(|app, _| app.inline = false);
    press(&mut rt, "sessions-test");
    until(&mut rt, "the run", |a| {
        a.sessions.test.as_ref().is_some_and(|t| t.running)
    });
    let started = Instant::now();
    press(&mut rt, "sessions-test-stop");
    test_ended(&mut rt);
    assert!(started.elapsed() < Duration::from_secs(5));
    let test = rt.state().sessions.test.as_ref().unwrap();
    assert!(test.was_stopped(), "{:?}", test.report());
}

#[test]
fn an_edit_drops_a_running_test() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/slow", typed(PASSWORD));
    press(&mut rt, "sessions-save");
    until(&mut rt, "the save", |a| {
        !a.sessions.dirty && !a.sessions.busy
    });
    rt.update(|app, _| app.inline = false);
    press(&mut rt, "sessions-test");
    until(&mut rt, "the run", |a| {
        a.sessions.test.as_ref().is_some_and(|t| t.running)
    });

    rt.update(|app, _| super::edit_selected(app, |rule| rule.name = "Other".into()));

    assert!(rt.state().sessions.test.is_none());
}

#[test]
fn a_missing_password_is_asked_for_and_replace_stores_it() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", typed("{{secret:password}}"));
    press(&mut rt, "sessions-test");
    test_ended(&mut rt);
    assert_eq!(
        outcome(&rt),
        (CheckResult::NotRun, Err(SignInWhy::NeedsSecret))
    );
    until(&mut rt, "the state", |a| {
        a.sessions.logins.get("rule-login").map(|i| i.state()) == Some(LoginState::NeedsSecret)
    });
    // A wrong one first, then Replace puts the right one in its place.
    for password in ["not-it", PASSWORD] {
        rt.update(|app, _| app.sessions.step = Some((0, 0)));
        press(&mut rt, "sessions-secret-0-replace");
        assert!(rt.focus("sessions-secret-0-input:input"));
        assert!(rt.type_text(password));
        let seen = spoken(&mut rt);
        assert!(!seen.contains(password), "{seen}");
        press(&mut rt, "sessions-secret-0-save");
        until(&mut rt, "the password", |a| {
            a.sessions.logins.get("rule-login").map(|i| i.state()) != Some(LoginState::NeedsSecret)
        });
    }
    press(&mut rt, "sessions-test");
    test_ended(&mut rt);
    assert_eq!(outcome(&rt), (CheckResult::Passed, Ok(Proof::Proven)));
    assert!(state(&mut rt).is_some());
}

#[test]
fn a_workspace_that_was_moved_says_its_password_was_saved_elsewhere() {
    let base = server();
    let (_temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", typed("{{secret:password}}"));
    let store = rt.state().host.as_ref().unwrap().store.clone();
    store.set_kv("secrets_place", "another-place", 1).unwrap();

    press(&mut rt, "sessions-test");
    test_ended(&mut rt);
    until(&mut rt, "the state", |a| {
        a.sessions.logins.get("rule-login").map(|i| i.state()) == Some(LoginState::NeedsSecret)
    });

    let seen = spoken(&mut rt);
    for said in [
        "Needs its password again: step 1",
        "Saved for a workspace at another place: type it again",
    ] {
        assert!(seen.to_lowercase().contains(&said.to_lowercase()), "{seen}");
    }
}

#[test]
fn opening_tells_of_an_old_secret_file_that_stays() {
    let (temp, rt) = workspace();
    let store = rt.state().host.as_ref().unwrap().store.clone();
    let folder = store.folder().unwrap();
    proxy::decoder_crypto::save_jwt_keys(&store, &[]).unwrap();
    std::fs::write(folder.join(proxy::decoder_crypto::JWT_KEYS_FILE), "[ ]").unwrap();
    drop((store, rt));

    let mut rt = open(&folder);

    let seen = spoken(&mut rt);
    assert!(seen.contains("differs from the saved secrets"), "{seen}");
    drop(temp);
}

#[test]
fn the_account_and_hosts_chosen_are_saved_and_read_back() {
    let base = server();
    let (temp, mut rt) = workspace();
    let mut settings = crate::panes::authz::AuthzSettings::default();
    settings
        .config
        .identities
        .push(proxy::authz::AuthzIdentity {
            name: "alice".to_string(),
            headers: [("X-User".to_string(), "alice".to_string())].into(),
        });
    let saving = rt
        .state()
        .host
        .as_ref()
        .unwrap()
        .save_authz_settings(settings);
    rt.state().spawn(saving, |_, _, saved| {
        saved.expect("the identity is saved");
    });
    add_login(&mut rt, &base, "/login", typed(PASSWORD));
    press(&mut rt, "sessions-save");
    until(&mut rt, "the save", |a| {
        !a.sessions.dirty && !a.sessions.busy
    });
    let first = rt.state().sessions.accounts[0].clone();
    press(&mut rt, "sessions-act-0-account");
    press(&mut rt, "sessions-act-0-account:list:1");
    assert!(rt.focus("sessions-act-0-hosts:input"));
    let host = base.clone();
    assert!(rt.type_text(&format!("{host}, app.example.test")));
    press(&mut rt, "sessions-save");
    until(&mut rt, "the save", |a| {
        !a.sessions.dirty && !a.sessions.busy
    });

    let mut again = open(&temp.path().join("w"));
    let rules = stored(&again);
    let SessionAction::LoginMacro { account, hosts, .. } = &rules[0].actions[0] else {
        panic!("a login: {rules:?}");
    };
    assert_eq!(account.as_deref(), Some(first.as_str()));
    assert_eq!(hosts, &[host.clone(), "app.example.test".to_string()]);
    let seen = spoken(&mut again);
    assert!(
        seen.contains(&format!("{host}, app.example.test")),
        "{seen}"
    );
}

#[test]
fn what_is_typed_in_a_login_step_is_what_is_saved_and_read_back() {
    let base = server();
    let (temp, mut rt) = workspace();
    add_login(&mut rt, &base, "/login", String::new());
    rt.update(|app, _| {
        edit_step(app, 0, 0, |step| {
            step.method.clear();
            step.url.clear();
            step.headers.clear();
        });
    });
    let url = format!("{base}/login");
    let pattern = r#""token":"([^"]+)""#;
    press(&mut rt, "sessions-act-0-step-0");
    let type_in = |rt: &mut Runtime<App>, field: &str, text: &str| {
        let part = if matches!(field, "headers" | "body") {
            "area"
        } else {
            "input"
        };
        assert!(
            rt.focus(&format!("sessions-act-0-step-0-{field}:{part}")),
            "{field}"
        );
        assert!(rt.type_text(text), "{field}");
    };
    type_in(&mut rt, "method", "PUT");
    type_in(&mut rt, "url", &url);
    type_in(&mut rt, "headers", "X-Client: penta");
    type_in(&mut rt, "body", &typed(PASSWORD));
    for (choice, field, value) in [(3, "re", pattern), (4, "res-hdr", "X-Token")] {
        press(&mut rt, "sessions-act-0-step-0-ext");
        press(&mut rt, &format!("sessions-act-0-step-0-ext:list:{choice}"));
        type_in(&mut rt, field, value);
        press(&mut rt, "sessions-save");
        until(&mut rt, "the save", |a| {
            !a.sessions.dirty && !a.sessions.busy
        });

        let again = open(&temp.path().join("w"));
        let rules = stored(&again);
        let SessionAction::LoginMacro { steps, .. } = &rules[0].actions[0] else {
            panic!("a login: {rules:?}");
        };
        let step = &steps[0];
        assert_eq!((step.method.as_str(), &step.url), ("PUT", &url));
        assert_eq!(
            step.headers,
            [("X-Client".to_string(), "penta".to_string())]
        );
        assert!(step.body.contains("{{secret:password}}"), "{}", step.body);
        assert!(!step.body.contains(PASSWORD));
        let header_name = "Authorization".to_string();
        let value_prefix = "Bearer ".to_string();
        assert_eq!(
            step.extractor,
            if choice == 3 {
                TokenExtractor::Regex {
                    pattern: value.to_string(),
                    header_name,
                    value_prefix,
                }
            } else {
                TokenExtractor::Header {
                    name: value.to_string(),
                    header_name,
                    value_prefix,
                }
            }
        );
    }
}
