//! The invariant of a Burp scope import, checked against a reference matcher with Burp's
//! semantics: a regex is found anywhere in its part of the URL, and `file` is the path with its
//! query. An imported exclude refuses at least what Burp's does, and an imported include allows
//! at most what Burp's does.

use policy::{BurpScope, ScopePolicy, parse_burp_scope};
use proptest::prelude::*;
use proptest::sample::select;
use regex::RegexBuilder;
use serde_json::{Value, json};

const HOSTS: &[&str] = &[
    "",
    r"^admin\.|internal",
    r"shop\.example",
    r"^shop\.example$",
    "SHOP",
    r"^(www|api)\.",
    r"example$|^db",
    r"\.invalid$",
    r"\.example\.$",
    r"^\[::1\]$",
    r"a)|(b",
    "shöp",
];
const PORTS: &[&str] = &[
    "",
    "^443$",
    "443",
    "^443",
    "80$",
    "^80|443$",
    "^(80|8080)$",
    "^0443$",
];
const FILES: &[&str] = &[
    "",
    "^/.*",
    "^/.*$",
    "^/admin",
    "^/admin|/logout",
    "^/admin|^/logout$",
    "logout",
    "action=delete",
    "^/api/users$",
    "users$",
    "^/a.b",
    "^/a.*delete",
    r"^/x\?y",
    r"/a)|(/b",
    "^/LOGOUT",
    r"^/api\.json",
    r"^/api\z",
];
const PROTOCOLS: &[&str] = &["any", "http", "https"];

const PREFIX_SCHEMES: &[&str] = &["", "http://", "https://"];
const PREFIX_HOSTS: &[&str] = &["shop.example", "www.shop.example", "SHOP.example", "[0::1]"];
const PREFIX_PORTS: &[&str] = &["", ":443", ":8080"];
const PREFIX_PATHS: &[&str] = &[
    "", "/", "/admin", "/a.b", "/a b", "/é", "/x?y", "/x#y", "/LogOut",
];

const URL_HOSTS: &[&str] = &[
    "shop.example",
    "www.shop.example",
    "shop.example.",
    "db.internal.invalid",
    "admin.test",
    "api.test",
    "[::1]",
];
const URL_PORTS: &[Option<u16>] = &[None, Some(80), Some(443), Some(4430), Some(8080)];
const URL_PATHS: &[&str] = &[
    "/",
    "/admin",
    "/admin/x",
    "/account/logout",
    "/LogOut",
    "/api/users",
    "/api/users/1",
    "/api.json",
    "/a.b",
    "/axb",
    "/a",
    "/b",
    "/x",
    "/a%20b",
    "/%C3%A9",
];
const QUERIES: &[&str] = &["", "action=delete", "next=/logout", "y", "q=users"];

#[derive(Debug, Clone)]
struct Url {
    scheme: &'static str,
    host: &'static str,
    port: Option<u16>,
    path: &'static str,
    query: &'static str,
}

impl Url {
    fn text(&self) -> String {
        let port = self.port.map_or_else(String::new, |p| format!(":{p}"));
        let query = match self.query {
            "" => String::new(),
            q => format!("?{q}"),
        };
        format!("{}://{}{port}{}{query}", self.scheme, self.host, self.path)
    }

    fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }

    fn file(&self) -> String {
        match self.query {
            "" => self.path.to_string(),
            q => format!("{}?{q}", self.path),
        }
    }
}

fn url() -> impl Strategy<Value = Url> {
    (
        select(&["http", "https"][..]),
        select(URL_HOSTS),
        select(URL_PORTS),
        select(URL_PATHS),
        select(QUERIES),
    )
        .prop_map(|(scheme, host, port, path, query)| Url {
            scheme,
            host,
            port,
            path,
            query,
        })
}

#[derive(Debug, Clone)]
enum Line {
    Advanced {
        protocol: &'static str,
        host: &'static str,
        port: &'static str,
        file: &'static str,
    },
    Prefix {
        scheme: &'static str,
        host: &'static str,
        port: &'static str,
        path: &'static str,
        subdomains: bool,
    },
}

fn line() -> impl Strategy<Value = Line> {
    prop_oneof![
        3 => (
            select(PROTOCOLS),
            select(HOSTS),
            select(PORTS),
            select(FILES)
        )
            .prop_map(|(protocol, host, port, file)| Line::Advanced {
                protocol,
                host,
                port,
                file,
            }),
        1 => (
            select(PREFIX_SCHEMES),
            select(PREFIX_HOSTS),
            select(PREFIX_PORTS),
            select(PREFIX_PATHS),
            any::<bool>()
        )
            .prop_map(|(scheme, host, port, path, subdomains)| Line::Prefix {
                scheme,
                host,
                port,
                path,
                subdomains,
            }),
    ]
}

impl Line {
    fn json(&self) -> Value {
        match *self {
            Self::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                json!({"enabled": true, "protocol": protocol, "host": host, "port": port, "file": file})
            }
            Self::Prefix {
                scheme,
                host,
                port,
                path,
                subdomains,
            } => json!({"enabled": true, "include_subdomains": subdomains,
                        "prefix": format!("{scheme}{host}{port}{path}")}),
        }
    }

    /// Whether Burp puts `url` under this line. `exclude` picks the reading that covers more
    /// where Burp's is not certain (letter case of the file, a prefix without a port).
    fn burp_matches(&self, url: &Url, exclude: bool) -> bool {
        let find = |pattern: &str, text: &str, any_case: bool| {
            pattern.is_empty()
                || RegexBuilder::new(pattern)
                    .case_insensitive(any_case)
                    .build()
                    .is_ok_and(|re| re.is_match(text))
        };
        // An include for a name covers the same name written with its root dot.
        let name = if exclude {
            url.host
        } else {
            url.host.trim_end_matches('.')
        };
        match *self {
            Self::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                (protocol == "any" || protocol == url.scheme)
                    && find(host, name, true)
                    && find(port, &url.effective_port().to_string(), false)
                    && find(file, &url.file(), exclude)
            }
            Self::Prefix {
                scheme,
                host,
                port,
                path,
                subdomains,
            } => {
                let scheme = scheme.trim_end_matches("://");
                let want = match host {
                    "[0::1]" => "[::1]".to_string(),
                    other => other.to_ascii_lowercase(),
                };
                let name = name.trim_end_matches('.');
                let host_ok = name == want || (subdomains && name.ends_with(&format!(".{want}")));
                let port_ok = match port.trim_start_matches(':') {
                    "" => {
                        scheme.is_empty() || url.port.is_none() || {
                            url.effective_port() == if scheme == "https" { 443 } else { 80 }
                        }
                    }
                    port => port == url.effective_port().to_string(),
                };
                // A request never carries the fragment or an unencoded character.
                let path = match path {
                    "/a b" => "/a%20b",
                    "/é" => "/%C3%A9",
                    other => other,
                };
                let file = url.file();
                let path_ok = path.len() <= 1
                    || if exclude {
                        file.to_ascii_lowercase()
                            .starts_with(&path.to_ascii_lowercase())
                    } else {
                        file.starts_with(path)
                    };
                (scheme.is_empty() || scheme == url.scheme) && host_ok && port_ok && path_ok
            }
        }
    }
}

fn import(include: &Value, exclude: Option<&Value>) -> BurpScope {
    let exclude: Vec<&Value> = exclude.into_iter().collect();
    let raw = json!({"target": {"scope": {"include": [include], "exclude": exclude}}});
    parse_burp_scope(&raw.to_string()).unwrap_or_default()
}

fn allows(found: &BurpScope, url: &str) -> bool {
    ScopePolicy::new(Vec::new(), Vec::new(), false)
        .with_rules(found.rules.clone())
        .url_in_scope(url)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1500))]

    #[test]
    fn an_imported_exclude_refuses_what_burp_excludes(
        exclude in line(),
        urls in proptest::collection::vec(url(), 40),
    ) {
        let everything = json!({"enabled": true, "host": ".*"});
        let found = import(&everything, Some(&exclude.json()));
        for url in urls.iter().filter(|u| exclude.burp_matches(u, true)) {
            let text = url.text();
            prop_assert!(!allows(&found, &text), "{text} allowed; {found:?}");
        }
    }

    #[test]
    fn an_imported_include_allows_only_what_burp_includes(
        include in line(),
        urls in proptest::collection::vec(url(), 40),
    ) {
        let found = import(&include.json(), None);
        for url in &urls {
            let text = url.text();
            if allows(&found, &text) {
                prop_assert!(include.burp_matches(url, false), "{text} allowed; {found:?}");
            }
        }
    }
}
