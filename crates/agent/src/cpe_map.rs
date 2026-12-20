//! Observed banners, headers and script URLs mapped to a product, a version and a CPE 2.3 name.
//!
//! A mapping says what the evidence claims, not what runs: a version in a banner is a claim the
//! operator may have changed, and a distribution build may carry a fix the version does not.
//! Evidence with a full version is [`Confidence::Exact`]; a product with no version, or only a
//! major number, is [`Confidence::ProductOnly`] and never selects CVEs.

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;

/// One observation: where it was seen and what it said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// `header:Server`, `banner`, `script`, `meta:generator` and the like.
    pub source: String,
    pub value: String,
    /// The URL or `host:port` it was observed at.
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A version with at least major and minor numbers was observed.
    Exact,
    /// The product is named; no usable version.
    ProductOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cpe {
    pub vendor: String,
    pub product: String,
    pub version: Option<String>,
    pub confidence: Confidence,
    /// `cpe:2.3:a:<vendor>:<product>:<version>:...`
    pub cpe: String,
    /// The evidence text the mapping rests on, with where it came from.
    pub evidence: String,
    pub endpoint: Option<String>,
    /// The evidence names a distribution build, whose fixes may be backported.
    pub distro_build: Option<String>,
}

struct Rule {
    /// Evidence sources the rule reads: a prefix of the source name, or `*` for any.
    sources: &'static [&'static str],
    version_re: &'static str,
    /// Matches the product without a version.
    product_re: Option<&'static str>,
    vendor: &'static str,
    product: &'static str,
}

const SERVER: &[&str] = &["header:server", "banner", "header:via"];
const POWERED: &[&str] = &["header:x-powered-by", "header:server", "banner"];
const PAGE: &[&str] = &["script", "html", "meta", "link"];

const RULES: &[Rule] = &[
    Rule {
        sources: SERVER,
        version_re: r"(?i)apache-coyote/(\d[\w.\-]*)",
        product_re: Some(r"(?i)apache-coyote"),
        vendor: "apache",
        product: "tomcat",
    },
    Rule {
        sources: &["*"],
        version_re: r"(?i)apache tomcat/(\d[\w.\-]*)",
        product_re: None,
        vendor: "apache",
        product: "tomcat",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bapache/(\d[\w.\-]*)",
        product_re: Some(r"(?i)^\s*apache\s*(\(.*\))?\s*$"),
        vendor: "apache",
        product: "http_server",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bnginx/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bnginx\b"),
        vendor: "f5",
        product: "nginx",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bopenresty/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bopenresty\b"),
        vendor: "openresty",
        product: "openresty",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)microsoft-iis/(\d[\w.\-]*)",
        product_re: Some(r"(?i)microsoft-iis"),
        vendor: "microsoft",
        product: "internet_information_services",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\blighttpd/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\blighttpd\b"),
        vendor: "lighttpd",
        product: "lighttpd",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bjetty[ (/](\d[\w.\-]*)",
        product_re: Some(r"(?i)\bjetty\b"),
        vendor: "eclipse",
        product: "jetty",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bwerkzeug/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bwerkzeug\b"),
        vendor: "palletsprojects",
        product: "werkzeug",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bgunicorn/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bgunicorn\b"),
        vendor: "gunicorn",
        product: "gunicorn",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bcaddy/(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bcaddy\b"),
        vendor: "caddyserver",
        product: "caddy",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bopenssh[_ /-](\d[\w.]*)",
        product_re: Some(r"(?i)\bopenssh\b"),
        vendor: "openbsd",
        product: "openssh",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bproftpd[ /](\d[\w.]*)",
        product_re: Some(r"(?i)\bproftpd\b"),
        vendor: "proftpd",
        product: "proftpd",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bvsftpd[ /](\d[\w.]*)",
        product_re: Some(r"(?i)\bvsftpd\b"),
        vendor: "vsftpd_project",
        product: "vsftpd",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bexim[ /](\d[\w.]*)",
        product_re: Some(r"(?i)\bexim\b"),
        vendor: "exim",
        product: "exim",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)redis_version:(\d[\w.]*)",
        product_re: None,
        vendor: "redis",
        product: "redis",
    },
    Rule {
        sources: SERVER,
        version_re: r"(?i)\bmariadb[ /-](\d[\w.]*)",
        product_re: Some(r"(?i)\bmariadb\b"),
        vendor: "mariadb",
        product: "mariadb",
    },
    Rule {
        sources: POWERED,
        version_re: r"(?i)\bphp/(\d[\w.\-]*)",
        product_re: Some(r"(?i)^php\b"),
        vendor: "php",
        product: "php",
    },
    Rule {
        sources: POWERED,
        version_re: r"(?i)\bexpress\b()",
        product_re: None,
        vendor: "expressjs",
        product: "express",
    },
    Rule {
        sources: &["header:x-aspnet-version"],
        version_re: r"^\s*(\d+\.\d+[\d.]*)\s*$",
        product_re: Some(r"(?s).*"),
        vendor: "microsoft",
        product: "asp.net",
    },
    Rule {
        sources: &["header:x-powered-by"],
        version_re: r"(?i)asp\.net[ /](\d+\.\d+[\d.]*)",
        product_re: Some(r"(?i)asp\.net"),
        vendor: "microsoft",
        product: "asp.net",
    },
    Rule {
        sources: &["header:x-jenkins"],
        version_re: r"^\s*(\d[\w.\-]*)\s*$",
        product_re: Some(r"(?s).*"),
        vendor: "jenkins",
        product: "jenkins",
    },
    Rule {
        sources: &["header:x-influxdb-version"],
        version_re: r"^\s*(\d[\w.\-]*)\s*$",
        product_re: Some(r"(?s).*"),
        vendor: "influxdata",
        product: "influxdb",
    },
    Rule {
        sources: &["header:x-generator", "meta", "html"],
        version_re: r"(?i)\bwordpress[ /]+(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bwordpress\b"),
        vendor: "wordpress",
        product: "wordpress",
    },
    Rule {
        sources: &["header:x-generator", "meta", "html"],
        version_re: r"(?i)\bdrupal[ /]+(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bdrupal\b"),
        vendor: "drupal",
        product: "drupal",
    },
    Rule {
        sources: &["header:x-generator", "meta", "html"],
        version_re: r"(?i)\bjoomla!?[ /-]+(\d[\w.\-]*)",
        product_re: Some(r"(?i)\bjoomla\b"),
        vendor: "joomla",
        product: "joomla!",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)jquery[-.@/ ]v?(\d+\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "jquery",
        product: "jquery",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)bootstrap[-.@/ ]v?(\d+\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "getbootstrap",
        product: "bootstrap",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)angular(?:js)?[-.@/ ]v?(1\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "angularjs",
        product: "angular.js",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)lodash[-.@/ ]v?(\d+\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "lodash",
        product: "lodash",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)moment(?:\.js)?[-.@/ ]v?(\d+\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "momentjs",
        product: "moment",
    },
    Rule {
        sources: PAGE,
        version_re: r"(?i)\bvue(?:\.js)?[-.@/ ]v?(\d+\.\d+(?:\.\d+)*)",
        product_re: None,
        vendor: "vuejs",
        product: "vue",
    },
];

struct Compiled {
    rule: &'static Rule,
    version: Regex,
    product: Option<Regex>,
}

fn compiled() -> &'static [Compiled] {
    static CELL: OnceLock<Vec<Compiled>> = OnceLock::new();
    CELL.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|rule| {
                Some(Compiled {
                    rule,
                    version: Regex::new(rule.version_re).ok()?,
                    product: match rule.product_re {
                        Some(p) => Some(Regex::new(p).ok()?),
                        None => None,
                    },
                })
            })
            .collect()
    })
}

/// Longest evidence value read; banners are short and a page is not a banner.
const MAX_VALUE: usize = 1024;

/// Parenthesised distribution tags in `Server: Apache/2.4.49 (Ubuntu)` and the like.
fn distro_of(value: &str) -> Option<String> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE
        .get_or_init(|| {
            Regex::new(r"(?i)\b(ubuntu|debian|centos|red hat|rhel|fedora|amazon|suse|alpine|oracle linux|rocky|almalinux)\b").ok()
        })
        .as_ref()?;
    re.find(value).map(|m| m.as_str().to_string())
}

fn source_matches(rule: &Rule, source: &str) -> bool {
    rule.sources
        .iter()
        .any(|s| *s == "*" || source.starts_with(s))
}

/// `8.2p1` is the version `8.2` with the update `p1` in a CPE name.
fn split_patch(v: &str) -> Option<(&str, &str)> {
    let (base, patch) = v.split_at(v.rfind('p')?);
    let digits = patch.get(1..)?;
    (!base.is_empty()
        && base.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit()))
    .then_some((base, patch))
}

fn cpe_name(vendor: &str, product: &str, version: Option<&str>) -> String {
    let clean = |v: &str| -> String {
        v.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '!'))
            .flat_map(|c| if c == '!' { vec!['\\', '!'] } else { vec![c] })
            .collect()
    };
    let (version, update) = match version {
        Some(v) => match split_patch(v) {
            Some((base, patch)) => (clean(base), clean(patch)),
            None => (clean(v), "*".to_string()),
        },
        None => ("*".to_string(), "*".to_string()),
    };
    format!(
        "cpe:2.3:a:{}:{}:{version}:{update}:*:*:*:*:*:*",
        clean(vendor),
        clean(product)
    )
}

/// A version with major and minor numbers is exact; `8` or `Drupal 8` is not.
fn is_full_version(v: &str) -> bool {
    v.split('.')
        .filter(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .count()
        >= 2
}

/// Map every observation to the products it names. Duplicates (the same product and version) are
/// merged, keeping the first evidence; an exact version replaces a product-only mapping of the
/// same product.
#[must_use]
pub fn map_evidence(items: &[Evidence]) -> Vec<Cpe> {
    let mut out: Vec<Cpe> = Vec::new();
    for item in items {
        let source = item.source.trim().to_ascii_lowercase();
        let value: String = item
            .value
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .take(MAX_VALUE)
            .collect();
        for c in compiled() {
            if !source_matches(c.rule, &source) {
                continue;
            }
            let found = c.version.captures(&value).map(|caps| {
                caps.get(1)
                    .map(|m| {
                        m.as_str()
                            .trim_end_matches(['.', '-', ';', ','])
                            .to_string()
                    })
                    .filter(|v| !v.is_empty())
            });
            let version = match found {
                Some(v) => v,
                None if c.product.as_ref().is_some_and(|p| p.is_match(&value)) => None,
                None => continue,
            };
            let (confidence, version) = match version {
                Some(v) if is_full_version(&v) => (Confidence::Exact, Some(v)),
                other => (Confidence::ProductOnly, other),
            };
            let cpe = Cpe {
                vendor: c.rule.vendor.to_string(),
                product: c.rule.product.to_string(),
                cpe: cpe_name(
                    c.rule.vendor,
                    c.rule.product,
                    version
                        .as_deref()
                        .filter(|_| confidence == Confidence::Exact),
                ),
                version,
                confidence,
                evidence: format!("{}: {}", item.source.trim(), value.trim()),
                endpoint: item.endpoint.clone(),
                distro_build: distro_of(&value),
            };
            match out.iter_mut().find(|o| {
                o.vendor == cpe.vendor && o.product == cpe.product && o.version == cpe.version
            }) {
                Some(_) => {}
                None => {
                    if cpe.confidence == Confidence::Exact {
                        out.retain(|o| {
                            !(o.vendor == cpe.vendor
                                && o.product == cpe.product
                                && o.confidence == Confidence::ProductOnly)
                        });
                    } else if out
                        .iter()
                        .any(|o| o.vendor == cpe.vendor && o.product == cpe.product)
                    {
                        continue;
                    }
                    out.push(cpe);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(source: &str, value: &str) -> Evidence {
        Evidence {
            source: source.into(),
            value: value.into(),
            endpoint: Some("https://shop.example/".into()),
        }
    }

    fn one(source: &str, value: &str) -> Cpe {
        let mut got = map_evidence(&[ev(source, value)]);
        assert_eq!(got.len(), 1, "{source}: {value} -> {got:?}");
        got.remove(0)
    }

    #[test]
    fn banners_headers_and_script_urls_map_to_the_right_cpe() {
        let a = one("header:Server", "Apache/2.4.49 (Unix)");
        assert_eq!(a.cpe, "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
        assert_eq!(a.confidence, Confidence::Exact);
        assert_eq!(a.endpoint.as_deref(), Some("https://shop.example/"));
        assert_eq!(
            one("header:X-Powered-By", "PHP/8.1.2").cpe,
            "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*"
        );
        let ssh = one("banner", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5");
        assert_eq!(ssh.cpe, "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*");
        assert_eq!(ssh.version.as_deref(), Some("8.2p1"));
        assert_eq!(ssh.distro_build.as_deref(), Some("Ubuntu"));
        let jq = one("script", "https://cdn.example/js/jquery-3.4.1.min.js");
        assert_eq!(jq.cpe, "cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*");
        assert_eq!(
            one(
                "script",
                "https://x/ajax/libs/bootstrap/4.3.1/js/bootstrap.min.js"
            )
            .version
            .as_deref(),
            Some("4.3.1")
        );
        assert_eq!(one("header:X-Jenkins", "2.441").product, "jenkins");
        assert_eq!(one("header:Server", "nginx/1.13.2").vendor, "f5");
        assert_eq!(
            one("meta:generator", "WordPress 5.8.1").cpe,
            "cpe:2.3:a:wordpress:wordpress:5.8.1:*:*:*:*:*:*:*"
        );
        assert_eq!(
            one("header:Server", "Apache Tomcat/9.0.30").product,
            "tomcat"
        );
    }

    #[test]
    fn a_product_without_a_full_version_is_product_only_and_has_no_version_in_its_cpe() {
        let nginx = one("header:Server", "nginx");
        assert_eq!(nginx.confidence, Confidence::ProductOnly);
        assert_eq!(nginx.cpe, "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*");
        assert!(nginx.version.is_none());
        let drupal = one("header:X-Generator", "Drupal 8 (https://www.drupal.org)");
        assert_eq!(drupal.confidence, Confidence::ProductOnly);
        assert_eq!(drupal.version.as_deref(), Some("8"));
        assert!(drupal.cpe.contains("drupal:*"), "{}", drupal.cpe);
        assert!(map_evidence(&[ev("header:Server", "SomethingCustom")]).is_empty());
    }

    #[test]
    fn repeated_evidence_merges_and_an_exact_version_replaces_a_bare_product() {
        let got = map_evidence(&[
            ev("header:Server", "Apache"),
            ev("header:Server", "Apache/2.4.49 (Debian)"),
            ev("banner", "Apache/2.4.49"),
            ev("header:Server", "Apache"),
        ]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].confidence, Confidence::Exact);
        assert_eq!(got[0].distro_build.as_deref(), Some("Debian"));
    }

    #[test]
    fn a_rule_only_reads_the_sources_it_is_meant_for() {
        // A page that merely mentions a product is not a banner.
        assert!(map_evidence(&[ev("header:Content-Type", "nginx/1.13.2")]).is_empty());
        assert!(map_evidence(&[ev("script", "Apache/2.4.49")]).is_empty());
    }
}
