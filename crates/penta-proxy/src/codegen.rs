//! Multi-language HTTP Request Code Snippet Generator (`curl`, Python `requests`,
//! JavaScript `fetch`, Go `net/http`, and `HTTPie`) with optional auth header redaction.

use serde::{Deserialize, Serialize};

use crate::replay::ReplayRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetLang {
    Curl,
    PythonRequests,
    JsFetch,
    GoNetHttp,
    Httpie,
}

/// Generate a cleanly escaped client snippet reproducing `req` in `lang`.
#[must_use]
pub fn generate_request_snippet(
    req: &ReplayRequest,
    lang: SnippetLang,
    redact_auth: bool,
) -> String {
    let method = req.method.to_ascii_uppercase();
    let body_str = String::from_utf8_lossy(&req.body).into_owned();
    let headers: Vec<(String, String)> = req
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length")
        })
        .map(|(k, v)| {
            let val = if redact_auth && is_sensitive_header(k) {
                "<REDACTED>".to_string()
            } else {
                v.clone()
            };
            (k.clone(), val)
        })
        .collect();

    match lang {
        SnippetLang::Curl => {
            let mut parts = vec![format!("curl -i -X {method} '{}'", shell_escape(&req.url))];
            for (k, v) in &headers {
                parts.push(format!("  -H '{}: {}'", shell_escape(k), shell_escape(v)));
            }
            if !body_str.is_empty() {
                parts.push(format!("  --data-raw '{}'", shell_escape(&body_str)));
            }
            parts.join(" \\\n")
        }
        SnippetLang::PythonRequests => {
            let mut out = String::from("import requests\n\n");
            out.push_str(&format!("url = {:?}\n", req.url));
            out.push_str("headers = {\n");
            for (k, v) in &headers {
                out.push_str(&format!("    {k:?}: {v:?},\n"));
            }
            out.push_str("}\n");
            if body_str.is_empty() {
                out.push_str(&format!(
                    "resp = requests.request({method:?}, url, headers=headers, timeout=15)\n"
                ));
            } else {
                out.push_str(&format!("data = {body_str:?}\n"));
                out.push_str(&format!(
                    "resp = requests.request({method:?}, url, headers=headers, data=data, timeout=15)\n"
                ));
            }
            out.push_str("print(resp.status_code, resp.text)\n");
            out
        }
        SnippetLang::JsFetch => {
            let mut out = format!("const res = await fetch({:?}, {{\n", req.url);
            out.push_str(&format!("  method: {method:?},\n"));
            if !headers.is_empty() {
                out.push_str("  headers: {\n");
                for (k, v) in &headers {
                    out.push_str(&format!("    {k:?}: {v:?},\n"));
                }
                out.push_str("  },\n");
            }
            if !body_str.is_empty() {
                out.push_str(&format!("  body: {body_str:?},\n"));
            }
            out.push_str("});\nconsole.log(res.status, await res.text());\n");
            out
        }
        SnippetLang::GoNetHttp => {
            let mut out = String::from(
                "package main\n\nimport (\n\t\"fmt\"\n\t\"io\"\n\t\"net/http\"\n\t\"strings\"\n)\n\nfunc main() {\n",
            );
            if body_str.is_empty() {
                out.push_str(&format!(
                    "\treq, _ := http.NewRequest({method:?}, {:?}, nil)\n",
                    req.url
                ));
            } else {
                out.push_str(&format!(
                    "\treq, _ := http.NewRequest({method:?}, {:?}, strings.NewReader({body_str:?}))\n",
                    req.url
                ));
            }
            for (k, v) in &headers {
                out.push_str(&format!("\treq.Header.Set({k:?}, {v:?})\n"));
            }
            out.push_str(
                "\tresp, err := http.DefaultClient.Do(req)\n\tif err != nil { panic(err) }\n\tdefer resp.Body.Close()\n\tbody, _ := io.ReadAll(resp.Body)\n\tfmt.Println(resp.StatusCode, string(body))\n}\n",
            );
            out
        }
        SnippetLang::Httpie => {
            let mut parts = vec![format!("http {method} '{}'", shell_escape(&req.url))];
            for (k, v) in &headers {
                parts.push(format!("  '{}:{}'", shell_escape(k), shell_escape(v)));
            }
            if !body_str.is_empty() {
                format!(
                    "printf '%s' '{}' | \\\n{}",
                    shell_escape(&body_str),
                    parts.join(" \\\n")
                )
            } else {
                parts.join(" \\\n")
            }
        }
    }
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "authorization" || lower == "cookie" || lower == "x-api-key" || lower.contains("token")
}

fn shell_escape(raw: &str) -> String {
    raw.replace('\'', "'\\''")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn generates_snippets_across_all_five_languages_with_redaction() {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret-jwt".to_string());
        headers.insert("Content-Type".to_string(), "application/json".to_string());
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://127.0.0.1:3000/api/invoices".to_string(),
            headers,
            body: b"{\"amount\":10}".to_vec(),
        };
        let py = generate_request_snippet(&req, SnippetLang::PythonRequests, true);
        assert!(py.contains("<REDACTED>"));
        assert!(!py.contains("secret-jwt"));
        assert!(generate_request_snippet(&req, SnippetLang::Curl, false).contains("secret-jwt"));
        assert!(
            generate_request_snippet(&req, SnippetLang::JsFetch, true).contains("await fetch(")
        );
        assert!(
            generate_request_snippet(&req, SnippetLang::GoNetHttp, true)
                .contains("http.NewRequest")
        );
        assert!(generate_request_snippet(&req, SnippetLang::Httpie, true).contains("http POST"));
    }
}
