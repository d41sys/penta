//! A Burp target scope read as scope rules: never wider than what Burp had.

use policy::{BurpScope, ScopePolicy, parse_burp_scope};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scope(include: &str, exclude: &str) -> Result<BurpScope, policy::BurpScopeError> {
    parse_burp_scope(&format!(
        r#"{{"target":{{"scope":{{"advanced_mode":true,"include":[{include}],"exclude":[{exclude}]}}}}}}"#
    ))
}

fn covers(found: &BurpScope, url: &str) -> bool {
    ScopePolicy::new(Vec::new(), Vec::new(), false)
        .with_rules(found.rules.clone())
        .url_in_scope(url)
}

#[test]
fn advanced_rules_keep_their_protocol_host_port_and_path() -> TestResult {
    let found = scope(
        r#"{"enabled":true,"protocol":"https","host":"^shop\\.example$","port":"^443$","file":"^/.*"},
           {"enabled":false,"protocol":"any","host":"^off\\.example$"}"#,
        r#"{"enabled":true,"protocol":"any","host":"shop\\.example","port":"","file":"^/logout"}"#,
    )?;
    assert_eq!(found.rules.len(), 3, "{:?}", found.notes);
    assert!(covers(&found, "https://shop.example/cart"));
    for out in [
        "http://shop.example/cart",
        "https://shop.example:8443/cart",
        "https://evil-shop.example/cart",
        "https://shop.example.evil.test/",
        "https://shop.example/logout?next=/cart",
        "https://shop.example/LogOut",
        "https://off.example/",
    ] {
        assert!(!covers(&found, out), "{out}");
    }
    Ok(())
}

#[test]
fn simple_prefixes_become_narrow_includes() -> TestResult {
    let found = scope(
        r#"{"enabled":true,"prefix":"https://shop.example/api/"}"#,
        r#"{"enabled":true,"prefix":"shop.example/api/admin"}"#,
    )?;
    assert!(covers(&found, "https://shop.example/api/cart"));
    assert!(!covers(&found, "https://shop.example/other"));
    assert!(!covers(&found, "http://shop.example/api/cart"));
    assert!(!covers(&found, "https://shop.example:8443/api/cart"));
    assert!(!covers(&found, "https://shop.example/api/admin/users"));
    Ok(())
}

#[test]
fn an_include_that_cannot_be_said_exactly_is_left_out() -> TestResult {
    let found = scope(
        r#"{"enabled":true,"host":""},
           {"enabled":true,"host":"10.0.0.0/8"},
           {"enabled":true,"host":"^a$","port":"^80|443$"},
           {"enabled":true,"host":"(","port":""}"#,
        "",
    )?;
    assert!(found.rules.is_empty(), "{:?}", found.rules);
    assert_eq!(found.notes.len(), 4, "{:?}", found.notes);
    Ok(())
}

#[test]
fn an_exclude_that_cannot_be_said_keeps_every_include_out() -> TestResult {
    let found = scope(
        r#"{"enabled":true,"host":"^shop\\.example$"}"#,
        r#"{"enabled":true,"host":"10.0.0.1-9"}"#,
    )?;
    assert!(found.rules.is_empty());
    assert!(
        found.notes.iter().any(|n| n.contains("include 1 left out")),
        "{:?}",
        found.notes
    );
    Ok(())
}

fn entry(fields: &str) -> String {
    format!(r#"{{"enabled":true,{fields}}}"#)
}

/// An include of every host under `.test`, with one exclude.
fn everything_but(exclude: &str) -> Result<BurpScope, policy::BurpScopeError> {
    scope(&entry(r#""host":".*\\.test""#), &entry(exclude))
}

#[test]
fn an_exclude_refuses_at_least_what_burp_does() -> TestResult {
    for (exclude, url) in [
        // Unanchored patterns and the other branches of an anchored one.
        (r#""host":"internal""#, "http://db.internal.test/"),
        (r#""host":"^admin\\.|internal""#, "http://db.internal.test/"),
        (
            r#""host":"^a\\.test$|internal""#,
            "http://db.internal.test/",
        ),
        (r#""port":"443""#, "http://a.test:4430/"),
        (r#""port":"^443""#, "http://a.test:4430/"),
        (r#""port":"^0443$""#, "http://a.test/"),
        // What may match in the query takes every path with it.
        (r#""file":"action=delete""#, "http://a.test/x?action=delete"),
        (
            r#""file":"^/admin|/logout""#,
            "http://a.test/account/logout",
        ),
        (r#""file":"logout""#, "http://a.test/account"),
        (r#""file":"^/x\\?y""#, "http://a.test/x?y"),
        (r#""file":"^/a.*delete""#, "http://a.test/a?do=delete"),
        (r#""prefix":"a.test/x?y""#, "http://a.test/x?y"),
        (r#""prefix":"a.test/a b""#, "http://a.test/a%20b"),
        // A prefix without a port is excluded on every port.
        (
            r#""prefix":"https://a.test/admin""#,
            "https://a.test:8443/admin",
        ),
        (
            r#""prefix":"http://[0::1]","include_subdomains":true"#,
            "http://[::1]/",
        ),
    ] {
        assert!(covers(
            &everything_but(r#""host":"^other$""#)?,
            "http://a.test/"
        ));
        let found = if url.contains("[::1]") {
            scope(&entry(r#""host":".*""#), &entry(exclude))?
        } else {
            everything_but(exclude)?
        };
        assert!(
            !covers(&found, url),
            "{exclude} lets {url} through: {found:?}"
        );
    }
    Ok(())
}

#[test]
fn a_path_exclude_anchored_at_the_start_stays_a_path() -> TestResult {
    let found = everything_but(r#""file":"^/admin|^/logout$""#)?;
    assert!(covers(&found, "http://a.test/cart?next=/admin"));
    assert!(!covers(&found, "http://a.test/admin/users"));
    assert!(!covers(&found, "http://a.test/logout?x=1"));
    assert!(found.notes.is_empty(), "{:?}", found.notes);
    Ok(())
}

#[test]
fn an_include_with_an_end_anchor_is_left_out_unless_any_query_follows() -> TestResult {
    for file in [r"^/api/users$", r"users$|^/b", r"^/a\\.*$", r"^/a\\z"] {
        let found = scope(&entry(&format!(r#""host":"a","file":"{file}""#)), "")?;
        assert!(found.rules.is_empty(), "{file}: {found:?}");
        assert!(found.notes[0].contains("ends where the query"), "{found:?}");
    }
    let found = scope(&entry(r#""host":"^a\\.test$","file":"^/api/.*$""#), "")?;
    assert!(covers(&found, "http://a.test/api/users?x=1"), "{found:?}");
    Ok(())
}

#[test]
fn includes_are_refused_when_they_would_mean_something_else() -> TestResult {
    for (include, why) in [
        (r#""host":"a","file":"^/x\\?y""#, "matches on the query"),
        (r#""host":"a)|(b""#, "invalid host regex"),
        (r#""host":"a","file":"/a)|(/b""#, "invalid file regex"),
        (r#""host":"a","protocol":"ftp""#, "unknown protocol"),
        (r#""prefix":"ftp://a.test/""#, "unknown scheme"),
        (r#""prefix":"https://u@a.test/""#, "not a plain URL prefix"),
        (r#""prefix":"https://*.a.test/""#, "not a plain URL prefix"),
        (r#""prefix":"https://a.test/x?y""#, "matches on the query"),
    ] {
        let found = scope(&entry(include), "")?;
        assert!(found.rules.is_empty(), "{include}: {found:?}");
        assert!(found.notes[0].contains(why), "{include}: {:?}", found.notes);
    }
    Ok(())
}

#[test]
fn a_prefix_covers_its_own_text_and_subdomains_only_when_asked() -> TestResult {
    let found = scope(&entry(r#""prefix":"https://a.test/x.y""#), "")?;
    assert!(covers(&found, "https://a.test/x.y"));
    assert!(!covers(&found, "https://a.test/xzy"));
    assert!(!covers(&found, "https://sub.a.test/x.y"));
    let found = scope(
        &entry(r#""prefix":"https://a.test/","include_subdomains":true"#),
        "",
    )?;
    assert!(covers(&found, "https://sub.a.test/"));
    Ok(())
}

#[test]
fn only_an_enabled_exclude_that_cannot_be_said_drops_the_includes() -> TestResult {
    let found = scope(
        &entry(r#""host":"a""#),
        r#"{"enabled":false,"host":"10.0.0.0/8"}"#,
    )?;
    assert_eq!(found.rules.len(), 1, "{:?}", found.notes);
    // Penta sees hosts as punycode, which this pattern never matches.
    let found = scope(&entry(r#""host":"a""#), &entry(r#""host":"shöp""#))?;
    assert!(found.rules.is_empty(), "{:?}", found.rules);
    Ok(())
}

#[test]
fn more_than_a_thousand_entries_are_refused() {
    let many = vec![entry(r#""host":"a""#); 1001].join(",");
    assert_eq!(
        scope(&many, "").err(),
        Some(policy::BurpScopeError::TooManyRules)
    );
}

#[test]
fn other_json_is_not_a_scope() {
    for raw in ["{}", "[]", "nope", r#"{"target":{}}"#] {
        assert!(parse_burp_scope(raw).is_err(), "{raw}");
    }
}
