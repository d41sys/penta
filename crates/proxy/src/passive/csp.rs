//! What a response's Content-Security-Policy lets run, decided the way a browser does (CSP Level 3).

use domain::HeaderList;

/// A page may run something only when each of its enforced policies does.
pub(super) struct Policies<'a>(Vec<Policy<'a>>);

/// Directives as `(name, sources)`, in header order.
struct Policy<'a>(Vec<(&'a str, &'a str)>);

/// The directives that rule on each way a script gets into a page. A policy applies the first of
/// them it has, and does not limit that way in when it has none.
const SCRIPT_TAGS: [&str; 3] = ["script-src-elem", "script-src", "default-src"];
const HANDLERS: [&str; 3] = ["script-src-attr", "script-src", "default-src"];
const EVAL: [&str; 2] = ["script-src", "default-src"];

/// Kinds of URL a script can load from.
const URL_KINDS: [&str; 3] = ["https:", "http:", "data:"];

impl<'a> Policies<'a> {
    /// The policies of every `Content-Security-Policy` line, those joined by a comma included.
    /// One without a directive counts for nothing, as in a browser.
    pub(super) fn of(headers: &'a HeaderList) -> Self {
        Self(
            headers
                .get_all("content-security-policy")
                .flat_map(|line| line.split(','))
                .map(Policy::parse)
                .filter(|policy| !policy.0.is_empty())
                .collect(),
        )
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn limit_framing(&self) -> bool {
        self.0
            .iter()
            .any(|policy| policy.first_of(&["frame-ancestors"]).is_some())
    }

    /// What the policies together allow that lets injected script run, or `None` when they hold.
    /// What no directive limits counts only on a page (`is_html`): nothing runs script elsewhere.
    pub(super) fn weakness(&self, is_html: bool) -> Option<String> {
        let inline = |sources: &[&str]| allows_inline(sources).then_some("'unsafe-inline'");
        let eval = |sources: &[&str]| has(sources, "'unsafe-eval'").then_some("'unsafe-eval'");
        let mut ways: Vec<(String, Vec<String>)> = [
            ("inline scripts", self.allowed_by(&SCRIPT_TAGS, inline)),
            ("on… attributes", self.allowed_by(&HANDLERS, inline)),
            ("eval", self.allowed_by(&EVAL, eval)),
        ]
        .into_iter()
        .filter_map(|(name, reasons)| Some((name.to_string(), reasons?)))
        .collect();

        let mut kinds = Vec::new();
        let mut url_reasons = Vec::new();
        for kind in URL_KINDS {
            let any_url = |sources: &[&'a str]| {
                let mut found = sources.iter().copied().filter(|s| allows_any(s, kind));
                found.next().filter(|_| !has(sources, "'strict-dynamic'"))
            };
            if let Some(reasons) = self.allowed_by(&SCRIPT_TAGS, any_url) {
                kinds.push(kind);
                for reason in reasons {
                    if !url_reasons.contains(&reason) {
                        url_reasons.push(reason);
                    }
                }
            }
        }
        if !kinds.is_empty() {
            let name = format!("scripts from any {} URL", kinds.join(" or "));
            ways.push((name, url_reasons));
        }

        if ways.len() == 4 && ways.iter().all(|(_, reasons)| reasons.is_empty()) {
            return is_html.then(|| {
                "has no script directive (script-src or default-src), so any script runs".into()
            });
        }
        let ways: Vec<String> = ways
            .into_iter()
            .filter(|(_, reasons)| is_html || !reasons.is_empty())
            .map(|(name, reasons)| match reasons.as_slice() {
                [] => format!("{name} (no script-src or default-src)"),
                _ => format!("{name} ({})", reasons.join(", ")),
            })
            .collect();
        (!ways.is_empty()).then(|| format!("allows {}", ways.join("; ")))
    }

    /// The directives and sources that let something through every policy, or `None` when a policy
    /// blocks it. Empty when no policy has any of `directives`.
    fn allowed_by(
        &self,
        directives: &[&'static str],
        grants: impl Fn(&[&'a str]) -> Option<&'a str>,
    ) -> Option<Vec<String>> {
        let mut reasons = Vec::new();
        for policy in &self.0 {
            if let Some((name, sources)) = policy.first_of(directives) {
                let reason = format!("{name} {}", grants(&sources)?.to_ascii_lowercase());
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
        }
        Some(reasons)
    }
}

impl<'a> Policy<'a> {
    fn parse(text: &'a str) -> Self {
        Self(
            text.split(';')
                .map(str::trim_ascii)
                .filter(|directive| !directive.is_empty())
                .map(|directive| {
                    directive
                        .split_once(|c: char| c.is_ascii_whitespace())
                        .unwrap_or((directive, ""))
                })
                .collect(),
        )
    }

    /// The first of `names` this policy has, with its sources. A repeated directive is ignored.
    fn first_of(&self, names: &[&'static str]) -> Option<(&'static str, Vec<&'a str>)> {
        names.iter().find_map(|name| {
            let (_, sources) = self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
            Some((*name, sources.split_ascii_whitespace().collect()))
        })
    }
}

fn has(sources: &[&str], wanted: &str) -> bool {
    sources.iter().any(|s| s.eq_ignore_ascii_case(wanted))
}

/// Whether `source` allows a URL of `kind` on any host. `http` stands for `https` too, and a
/// wildcard host without a scheme for both.
fn allows_any(source: &str, kind: &str) -> bool {
    let source = source.to_ascii_lowercase();
    let scheme = match source.split_once("://") {
        Some((scheme, host)) if is_wildcard_host(host) => scheme,
        None if is_wildcard_host(&source) => "http",
        _ => source.strip_suffix(':').unwrap_or_default(),
    };
    match kind {
        "https:" => matches!(scheme, "https" | "http"),
        _ => kind.strip_suffix(':') == Some(scheme),
    }
}

/// `*`, with or without a port.
fn is_wildcard_host(host: &str) -> bool {
    host.strip_prefix('*')
        .is_some_and(|port| port.is_empty() || port.starts_with(':'))
}

/// `'unsafe-inline'`, unless a source beside it makes browsers ignore it.
fn allows_inline(sources: &[&str]) -> bool {
    has(sources, "'unsafe-inline'")
        && !has(sources, "'strict-dynamic'")
        && !sources.iter().any(|s| is_nonce_or_hash(s))
}

/// A quoted `nonce-…` or `sha…-…` whose value is Base64; browsers drop any other.
fn is_nonce_or_hash(source: &str) -> bool {
    let quoted = source
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''));
    let Some((kind, value)) = quoted.and_then(|inner| inner.split_once('-')) else {
        return false;
    };
    let digits = value.trim_end_matches('=');
    ["nonce", "sha256", "sha384", "sha512"]
        .iter()
        .any(|known| kind.eq_ignore_ascii_case(known))
        && !digits.is_empty()
        && value.len() - digits.len() <= 2
        && digits
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(&b))
}

#[cfg(test)]
mod tests {
    use domain::HeaderList;

    use crate::passive::analyze_response;

    const WEAK: &str = "PASSIVE-HDR-CSP-WEAK";
    const MISSING: &str = "PASSIVE-HDR-CSP";
    const FRAMING: &str = "PASSIVE-HDR-XFO";

    /// What the scanner says about a response with these CSP headers, by rule.
    fn alerts(content_type: &str, policies: &[&str]) -> Vec<(String, String)> {
        let mut headers = HeaderList::new();
        headers.push("Content-Type", content_type);
        for policy in policies {
            headers.push("Content-Security-Policy", *policy);
        }
        analyze_response(Some(1), "app.local", "/p", &headers, "", 0)
            .into_iter()
            .map(|a| (a.rule_id, a.evidence))
            .filter(|(rule, _)| [WEAK, MISSING, FRAMING].contains(&rule.as_str()))
            .collect()
    }

    /// The evidence of the weak-CSP alert on an HTML page, if there is one.
    fn weak(policies: &[&str]) -> Option<String> {
        let mut found = alerts("text/html", policies).into_iter();
        found.find(|(rule, _)| rule == WEAK).map(|(_, text)| text)
    }

    #[test]
    fn a_policy_that_holds_in_the_browser_is_not_weak() {
        for policies in [
            &["script-src 'nonce-r4nd0m' 'unsafe-inline'"] as &[&str],
            &["script-src 'SHA256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob/Tng=' 'unsafe-inline'"],
            &["script-src 'strict-dynamic' 'unsafe-inline' https: http: data: *"],
            &["script-src 'nonce-r4nd0m' 'strict-dynamic' https:"],
            &["default-src *; script-src 'self'"],
            &["script-src 'self'; script-src * 'unsafe-inline' 'unsafe-eval'"],
            &["script-src 'self' unsafe-inline unsafe-eval"],
            &["default-src 'self'; img-src * data:; style-src 'unsafe-inline'"],
            &["script-src *.app.local https://*.cdn.test https://cdn.test:* blob:"],
            // Every policy must let a source through, in either header order.
            &["script-src https:", "script-src data:"],
            &["script-src https:, script-src data:"],
            &[
                "script-src 'self'",
                "script-src * 'unsafe-inline' 'unsafe-eval'",
            ],
            &[
                "script-src * 'unsafe-inline' 'unsafe-eval'",
                "script-src 'self'",
            ],
        ] {
            assert_eq!(weak(policies), None, "{policies:?}");
        }
    }

    #[test]
    fn a_weak_policy_names_what_runs_and_the_directive_that_lets_it() {
        for (policies, expected) in [
            (
                &["script-src https:"] as &[&str],
                "scripts from any https: URL (script-src https:)",
            ),
            (
                &["script-src http:"],
                "scripts from any https: or http: URL (script-src http:)",
            ),
            (
                &["default-src *"],
                "scripts from any https: or http: URL (default-src *)",
            ),
            (
                &["script-src 'self' DATA:"],
                "scripts from any data: URL (script-src data:)",
            ),
            (
                &["script-src 'self' https://*"],
                "scripts from any https: URL (script-src https://*)",
            ),
            (
                &["script-src *:* https://*.cdn.test"],
                "scripts from any https: or http: URL (script-src *:*)",
            ),
            (
                &["script-src *", "default-src https:"],
                "scripts from any https: URL (script-src *, default-src https:)",
            ),
            (
                &["script-src-elem 'self'; script-src 'unsafe-eval'"],
                "eval (script-src 'unsafe-eval')",
            ),
            (
                &["script-src 'self'; script-src-attr 'unsafe-inline'"],
                "on… attributes (script-src-attr 'unsafe-inline')",
            ),
            (
                &["Script-Src 'self' 'UNSAFE-INLINE'"],
                "inline scripts (script-src 'unsafe-inline'); on… attributes (script-src 'unsafe-inline')",
            ),
            // Not a nonce to a browser, so 'unsafe-inline' still counts.
            (
                &["script-src 'nonce-{{nonce}}' 'unsafe-inline'"],
                "inline scripts (script-src 'unsafe-inline'); on… attributes (script-src 'unsafe-inline')",
            ),
            (
                &["script-src-elem 'self'"],
                "on… attributes (no script-src or default-src); eval (no script-src or default-src)",
            ),
            (
                &["frame-ancestors 'self'", "script-src 'self' 'unsafe-eval'"],
                "eval (script-src 'unsafe-eval')",
            ),
        ] {
            assert_eq!(
                weak(policies),
                Some(format!("CSP at /p allows {expected}")),
                "{policies:?}"
            );
        }
    }

    #[test]
    fn a_policy_without_a_script_directive_limits_no_script() {
        let unlimited =
            "CSP at /p has no script directive (script-src or default-src), so any script runs";
        assert_eq!(
            alerts("text/html", &["frame-ancestors 'self'"]),
            [(WEAK.to_string(), unlimited.to_string())]
        );
        // Nothing runs a JSON answer, so only a directive that is itself weak is worth a word there.
        assert_eq!(alerts("application/json", &["frame-ancestors 'none'"]), []);
        assert_eq!(alerts("application/json", &["default-src *"]).len(), 1);
    }

    #[test]
    fn frame_ancestors_counts_in_any_policy() {
        for policies in [
            &["default-src 'self'", "frame-ancestors 'none'"] as &[&str],
            &["default-src 'self', frame-ancestors 'none'"],
        ] {
            assert_eq!(alerts("text/html", policies), [], "{policies:?}");
        }
        let rules = alerts("text/html", &["default-src 'self'"]);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0, FRAMING);
    }

    #[test]
    fn a_page_whose_csp_enforces_nothing_has_none() {
        let mut headers = HeaderList::new();
        headers.push("Content-Type", "text/html");
        headers.push(
            "Content-Security-Policy-Report-Only",
            "default-src 'self'; frame-ancestors 'none'",
        );
        let found = analyze_response(Some(1), "app.local", "/p", &headers, "", 0);
        let rules: Vec<_> = found.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(&MISSING) && rules.contains(&FRAMING));
        assert!(!rules.contains(&WEAK));

        let empty = alerts("text/html", &[" ; ,"]);
        assert_eq!(empty[0].0, MISSING);
    }
}
