//! Vulnerable JavaScript library detection (software composition analysis for front-end code).
//!
//! Libraries and versions are read from script file names and CDN paths (`jquery-1.8.3.min.js`,
//! `/ajax/libs/jquery/1.8.3/`, `lodash@4.17.4`), from `<script src>` URLs in HTML, and from the
//! license banners libraries ship in their builds. Versions are checked against a small built-in
//! advisory list (Penta-authored from public CVE records; affected ranges cross-checked against
//! NVD and the retire.js repository).

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// How much of a body banner detection reads; banners sit at the top of builds.
const BANNER_WINDOW: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedLibrary {
    /// Canonical name, e.g. `jquery`.
    pub name: String,
    pub version: String,
    /// `filename`, `script-src` or `banner`.
    pub source: String,
    /// The URL or banner text the version came from.
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advisory {
    pub library: &'static str,
    pub id: &'static str,
    pub severity: &'static str,
    pub summary: &'static str,
    /// Affected range: `introduced <= version < fixed`.
    pub introduced: &'static str,
    pub fixed: &'static str,
}

const ADVISORIES: &[Advisory] = &[
    Advisory {
        library: "jquery",
        id: "CVE-2012-6708",
        severity: "medium",
        summary: "XSS: selector strings starting with text before '<' are parsed as HTML",
        introduced: "0",
        fixed: "1.9.0",
    },
    Advisory {
        library: "jquery",
        id: "CVE-2015-9251",
        severity: "medium",
        summary: "XSS: cross-domain ajax responses with a text/javascript type are executed",
        introduced: "1.4.0",
        fixed: "1.12.0",
    },
    Advisory {
        library: "jquery",
        id: "CVE-2015-9251",
        severity: "medium",
        summary: "XSS: cross-domain ajax responses with a text/javascript type are executed",
        introduced: "1.12.3",
        fixed: "3.0.0",
    },
    Advisory {
        library: "jquery",
        id: "CVE-2019-11358",
        severity: "medium",
        summary: "Prototype pollution in jQuery.extend(true, ...)",
        introduced: "1.1.4",
        fixed: "3.4.0",
    },
    Advisory {
        library: "jquery",
        id: "CVE-2020-11022",
        severity: "medium",
        summary: "XSS: untrusted HTML passed to DOM manipulation methods runs through htmlPrefilter",
        introduced: "1.2.0",
        fixed: "3.5.0",
    },
    Advisory {
        library: "jquery",
        id: "CVE-2020-11023",
        severity: "medium",
        summary: "XSS: <option> elements in untrusted HTML passed to DOM manipulation methods",
        introduced: "1.0.3",
        fixed: "3.5.0",
    },
    Advisory {
        library: "jquery-ui",
        id: "CVE-2021-41182",
        severity: "medium",
        summary: "XSS in the altField option of the Datepicker widget",
        introduced: "0",
        fixed: "1.13.0",
    },
    Advisory {
        library: "jquery-ui",
        id: "CVE-2021-41183",
        severity: "medium",
        summary: "XSS in *Text options of the Datepicker widget",
        introduced: "0",
        fixed: "1.13.0",
    },
    Advisory {
        library: "jquery-ui",
        id: "CVE-2021-41184",
        severity: "medium",
        summary: "XSS in the of option of .position()",
        introduced: "0",
        fixed: "1.13.0",
    },
    Advisory {
        library: "jquery-ui",
        id: "CVE-2022-31160",
        severity: "medium",
        summary: "XSS when refreshing a checkboxradio with an HTML label",
        introduced: "0",
        fixed: "1.13.2",
    },
    Advisory {
        library: "angularjs",
        id: "CVE-2019-10768",
        severity: "high",
        summary: "Prototype pollution in angular.merge",
        introduced: "0",
        fixed: "1.7.9",
    },
    Advisory {
        library: "angularjs",
        id: "CVE-2020-7676",
        severity: "medium",
        summary: "XSS: <option> elements in <select> are not sanitised in jqLite",
        introduced: "0",
        fixed: "1.8.0",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2018-14040",
        severity: "medium",
        summary: "XSS in the data-parent attribute of collapse",
        introduced: "2.3.0",
        fixed: "3.4.0",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2018-14042",
        severity: "medium",
        summary: "XSS in the data-container attribute of tooltip",
        introduced: "2.3.0",
        fixed: "3.4.0",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2018-14040",
        severity: "medium",
        summary: "XSS in the data-parent attribute of collapse",
        introduced: "4.0.0",
        fixed: "4.1.2",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2018-14042",
        severity: "medium",
        summary: "XSS in the data-container attribute of tooltip",
        introduced: "4.0.0",
        fixed: "4.1.2",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2019-8331",
        severity: "medium",
        summary: "XSS in the tooltip and popover data-template attribute",
        introduced: "3.0.0",
        fixed: "3.4.1",
    },
    Advisory {
        library: "bootstrap",
        id: "CVE-2019-8331",
        severity: "medium",
        summary: "XSS in the tooltip and popover data-template attribute",
        introduced: "4.0.0",
        fixed: "4.3.1",
    },
    Advisory {
        library: "lodash",
        id: "CVE-2019-10744",
        severity: "high",
        summary: "Prototype pollution in defaultsDeep",
        introduced: "0",
        fixed: "4.17.12",
    },
    Advisory {
        library: "lodash",
        id: "CVE-2020-8203",
        severity: "high",
        summary: "Prototype pollution in zipObjectDeep",
        introduced: "3.7.0",
        fixed: "4.17.19",
    },
    Advisory {
        library: "lodash",
        id: "CVE-2021-23337",
        severity: "high",
        summary: "Command injection through the template function",
        introduced: "0",
        fixed: "4.17.21",
    },
    Advisory {
        library: "handlebars",
        id: "CVE-2019-19919",
        severity: "high",
        summary: "Prototype pollution leading to remote code execution in templates",
        introduced: "0",
        fixed: "3.0.8",
    },
    Advisory {
        library: "handlebars",
        id: "CVE-2019-19919",
        severity: "high",
        summary: "Prototype pollution leading to remote code execution in templates",
        introduced: "4.0.0",
        fixed: "4.3.0",
    },
    Advisory {
        library: "handlebars",
        id: "CVE-2021-23369",
        severity: "high",
        summary: "Remote code execution when compiling untrusted templates",
        introduced: "0",
        fixed: "4.7.7",
    },
    Advisory {
        library: "moment",
        id: "CVE-2017-18214",
        severity: "high",
        summary: "Regular expression denial of service when parsing dates",
        introduced: "0",
        fixed: "2.19.3",
    },
    Advisory {
        library: "moment",
        id: "CVE-2022-24785",
        severity: "high",
        summary: "Path traversal in locale loading with user-supplied locale names",
        introduced: "1.0.1",
        fixed: "2.29.2",
    },
    Advisory {
        library: "underscore",
        id: "CVE-2021-23358",
        severity: "high",
        summary: "Arbitrary code execution through the template function",
        introduced: "1.3.2",
        fixed: "1.12.1",
    },
    Advisory {
        library: "dompurify",
        id: "CVE-2020-26870",
        severity: "medium",
        summary: "Mutation XSS bypass of the sanitiser",
        introduced: "0",
        fixed: "2.0.17",
    },
];

/// Canonical name for a file-name or path stem.
fn canonical(stem: &str) -> Option<&'static str> {
    Some(match stem.to_ascii_lowercase().as_str() {
        "jquery" => "jquery",
        "jquery-ui" | "jquery.ui" | "jqueryui" => "jquery-ui",
        "angular" | "angularjs" | "angular.js" => "angularjs",
        "bootstrap" | "twitter-bootstrap" => "bootstrap",
        "lodash" | "lodash.js" => "lodash",
        "handlebars" | "handlebars.js" => "handlebars",
        "moment" | "moment.js" => "moment",
        "underscore" | "underscore.js" => "underscore",
        "dompurify" | "purify" => "dompurify",
        _ => return None,
    })
}

const STEMS: &str = r"jquery-ui|jquery\.ui|jqueryui|jquery|angularjs|angular\.js|angular|twitter-bootstrap|bootstrap|lodash\.js|lodash|handlebars\.js|handlebars|moment\.js|moment|underscore\.js|underscore|dompurify|purify";
const VERSION: &str = r"v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)";

fn build(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .build()
        .unwrap_or_else(|_| unreachable!("static pattern"))
}

/// `name-1.2.3(.min).js`, `/name/1.2.3/`, `name@1.2.3`.
static URL_PATTERNS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        build(&format!(
            r"(?:^|[/=])({STEMS})[.-]{VERSION}(?:[.-](?:min|slim|bundle|custom))*\.js"
        )),
        build(&format!(r"/({STEMS})/{VERSION}/")),
        build(&format!(r"(?:^|/)({STEMS})@{VERSION}(?:/|$)")),
    ]
});

static BANNERS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("jquery-ui", r"jQuery UI(?: Widget| -)? v?(\d+\.\d+\.\d+)"),
        ("jquery", r"jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)"),
        ("angularjs", r"AngularJS v(\d+\.\d+\.\d+)"),
        ("bootstrap", r"Bootstrap v(\d+\.\d+\.\d+)"),
        ("lodash", r"lodash(?:\.js)? v?(\d+\.\d+\.\d+)"),
        ("handlebars", r"handlebars v(\d+\.\d+\.\d+)"),
        (
            "moment",
            r"moment\.js[\s\S]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)",
        ),
        ("underscore", r"Underscore\.js (\d+\.\d+\.\d+)"),
        ("dompurify", r"DOMPurify (\d+\.\d+\.\d+)"),
    ]
    .into_iter()
    .map(|(name, p)| (name, build(p)))
    .collect()
});

static SCRIPT_SRC: LazyLock<Regex> =
    LazyLock::new(|| build(r#"<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)"#));

fn from_url(url: &str, source: &str, out: &mut Vec<DetectedLibrary>) {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    for re in URL_PATTERNS.iter() {
        if let Some(c) = re.captures(path)
            && let Some(name) = canonical(&c[1])
        {
            out.push(DetectedLibrary {
                name: name.into(),
                version: c[2].to_string(),
                source: source.into(),
                evidence: url.to_string(),
            });
            return;
        }
    }
}

/// Libraries in a response: the request path (for scripts), banners in script bodies, and
/// `<script src>` URLs in HTML. One entry per library and version.
#[must_use]
pub fn detect_libraries(path: &str, content_type: &str, body: &str) -> Vec<DetectedLibrary> {
    let ct = content_type.to_ascii_lowercase();
    let file = path.split(['?', '#']).next().unwrap_or(path);
    let is_script = ct.contains("javascript") || ct.contains("ecmascript") || file.ends_with(".js");
    let mut out = Vec::new();
    if is_script {
        from_url(path, "filename", &mut out);
        let mut end = body.len().min(BANNER_WINDOW);
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        let head = &body[..end];
        for (name, re) in BANNERS.iter() {
            if let Some(c) = re.captures(head) {
                out.push(DetectedLibrary {
                    name: (*name).into(),
                    version: c[1].to_string(),
                    source: "banner".into(),
                    evidence: c[0].chars().take(120).collect(),
                });
                // "jQuery UI ... v1.12" also matches the jQuery banner pattern.
                if *name == "jquery-ui" {
                    break;
                }
            }
        }
    } else if ct.contains("html") {
        for c in SCRIPT_SRC.captures_iter(body) {
            from_url(&c[1], "script-src", &mut out);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|l| seen.insert((l.name.clone(), l.version.clone())));
    out
}

/// Numeric components plus whether the version is a pre-release (`3.0.0-rc1`).
fn parse_version(v: &str) -> (Vec<u64>, bool) {
    let (core, pre) = v.split_once('-').map_or((v, false), |(c, _)| (c, true));
    (
        core.split('.').map(|p| p.parse().unwrap_or(0)).collect(),
        pre,
    )
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    let ((mut av, apre), (mut bv, bpre)) = (parse_version(a), parse_version(b));
    let len = av.len().max(bv.len());
    av.resize(len, 0);
    bv.resize(len, 0);
    av.cmp(&bv).then(match (apre, bpre) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => Ordering::Equal,
    })
}

/// Advisories affecting `library` at `version`.
#[must_use]
pub fn advisories_for(library: &str, version: &str) -> Vec<&'static Advisory> {
    ADVISORIES
        .iter()
        .filter(|a| a.library == library)
        .filter(|a| {
            compare_versions(version, a.introduced) != Ordering::Less
                && compare_versions(version, a.fixed) == Ordering::Less
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(path: &str, ct: &str, body: &str) -> Vec<(String, String, String)> {
        detect_libraries(path, ct, body)
            .into_iter()
            .map(|l| (l.name, l.version, l.source))
            .collect()
    }

    fn t(a: &str, b: &str, c: &str) -> (String, String, String) {
        (a.into(), b.into(), c.into())
    }

    #[test]
    fn libraries_are_found_in_names_paths_banners_and_script_tags() {
        assert_eq!(
            found("/js/jquery-1.8.3.min.js", "", ""),
            [t("jquery", "1.8.3", "filename")]
        );
        assert_eq!(
            found(
                "/ajax/libs/lodash.js/4.17.4/lodash.min.js?v=2",
                "application/javascript",
                ""
            ),
            [t("lodash", "4.17.4", "filename")]
        );
        assert_eq!(
            found("/npm/handlebars@4.0.11/dist/h.js", "", ""),
            [t("handlebars", "4.0.11", "filename")]
        );
        assert_eq!(
            found(
                "/static/app.js",
                "text/javascript",
                "/*! jQuery v3.3.1 | (c) JS Foundation */!function(e){}"
            ),
            [t("jquery", "3.3.1", "banner")]
        );
        assert_eq!(
            found(
                "/v.js",
                "text/javascript",
                "/*! jQuery UI - v1.12.1 - 2016-09-14\n* includes: jQuery v1.12"
            ),
            [t("jquery-ui", "1.12.1", "banner")]
        );
        assert_eq!(
            found(
                "/m.js",
                "text/javascript",
                "//! moment.js\n//! version : 2.18.1\n"
            ),
            [t("moment", "2.18.1", "banner")]
        );
        let html = r#"<script src="https://cdn.test/bootstrap/3.3.7/js/bootstrap.min.js"></script><script src=/js/app.js></script><script src='/angular-1.5.8.js'></script>"#;
        assert_eq!(
            found("/", "text/html; charset=utf-8", html),
            [
                t("bootstrap", "3.3.7", "script-src"),
                t("angularjs", "1.5.8", "script-src")
            ]
        );
        assert!(found("/js/app-1.2.3.js", "", "").is_empty());
        assert!(found("/", "application/json", r#"{"jquery":"1.8.3"}"#).is_empty());
    }

    #[test]
    fn advisories_respect_introduced_and_fixed_bounds() {
        let ids = |lib: &str, v: &str| -> Vec<&str> {
            advisories_for(lib, v).iter().map(|a| a.id).collect()
        };
        assert_eq!(ids("jquery", "1.8.3").len(), 5);
        assert_eq!(ids("jquery", "3.4.1"), ["CVE-2020-11022", "CVE-2020-11023"]);
        assert!(ids("jquery", "3.5.0").is_empty());
        assert_eq!(
            ids("jquery", "3.0.0-rc1").len(),
            4,
            "a 3.0.0 pre-release is before the 3.0.0 fix"
        );
        assert_eq!(ids("bootstrap", "4.3.0"), ["CVE-2019-8331"]);
        assert!(ids("bootstrap", "3.4.1").is_empty());
        assert!(ids("bootstrap", "4.3.1").is_empty());
        assert_eq!(ids("lodash", "4.17.20"), ["CVE-2021-23337"]);
        assert_eq!(
            ids("jquery", "1.12.1"),
            ["CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023"],
            "CVE-2015-9251 was fixed in 1.12.0 and came back in 1.12.3"
        );
        assert!(
            ids("handlebars", "3.0.8")
                .iter()
                .all(|id| *id != "CVE-2019-19919")
        );
        assert_eq!(ids("bootstrap", "4.1.1").len(), 3);
        assert!(
            ids("underscore", "1.3.1").is_empty(),
            "before the introduced version"
        );
        assert!(ids("unknown", "1.0").is_empty());
    }
}
