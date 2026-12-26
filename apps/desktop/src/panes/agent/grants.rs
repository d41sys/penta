//! What a tool call asks for, as an [`ApprovalScope`]: the thing "Always allow" saves and a saved
//! one is matched against. A call whose whole effect cannot be read off its arguments has none,
//! so it is asked about every time.

use std::path::Path;

use agent::acp_client::{has_unread_command, penta_mcp_tool, tool_call_command};
use base64::Engine as _;
use domain::HeaderList;
use policy::{ApprovalScope, FileAccess, Grantee, Lifetime, ReWriteKind, holds_vault_handle};
use serde_json::{Map, Value};

use super::model::ChatId;

/// The actor of Penta's own agent.
const PENTA_AGENT: &str = "agent";

/// Who is asking in chat `chat_id`: Penta's agent, or the external agent `acp_agent`.
pub fn grantee(workspace_dir: &Path, chat_id: ChatId, acp_agent: Option<&str>) -> Grantee {
    Grantee {
        workspace_id: workspace_dir.display().to_string(),
        actor: acp_agent.map_or_else(|| PENTA_AGENT.to_string(), |id| format!("acp:{id}")),
        lifetime: Lifetime::Chat(chat_id),
    }
}

/// The scope of a call of one of Penta's agent tools. Only the tools that send HTTP to a URL
/// they are given have one.
pub fn tool_scope(who: Grantee, tool: &str, arguments: &Value) -> Option<ApprovalScope> {
    if holds_vault_handle(arguments) {
        return None;
    }
    // Read the arguments as the tool itself does.
    let text = |key: &str| arguments.get(key).and_then(Value::as_str);
    let roles: Vec<&str> = match tool {
        "http_request" => text("role").into_iter().collect(),
        "diff_auth_roles" => vec![
            text("baseline_role").unwrap_or("user_b"),
            text("test_role").unwrap_or("user_a"),
        ],
        _ => return None,
    };
    // Every role named counts, `anon` included: it can hold a stored credential too.
    let roles = roles
        .into_iter()
        .map(|role| match role.to_ascii_lowercase().as_str() {
            "usera" => "user_a".to_string(),
            "userb" => "user_b".to_string(),
            other => other.to_string(),
        })
        .collect();
    let headers = sent_headers(arguments.get("headers"))?;
    // Only `http_request` sends a body.
    let body = match tool {
        "http_request" => sent_body(arguments.get("body"), None)?,
        _ => Vec::new(),
    };
    ApprovalScope::http(
        who,
        tool,
        text("method").unwrap_or("GET"),
        text("url")?,
        roles,
        headers.iter(),
        &body,
    )
}

/// The headers a call sends; `None` when they cannot be read off its arguments.
fn sent_headers(headers: Option<&Value>) -> Option<HeaderList> {
    match headers {
        None | Some(Value::Null) => Some(HeaderList::default()),
        Some(headers) => serde_json::from_value(headers.clone()).ok(),
    }
}

/// The bytes a call sends as its body; `None` when they cannot be read off its arguments.
fn sent_body(body: Option<&Value>, encoding: Option<&Value>) -> Option<Vec<u8>> {
    let text = match body {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(body) => body.as_str()?,
    };
    match encoding {
        None | Some(Value::Null) => Some(text.as_bytes().to_vec()),
        Some(encoding) => match encoding.as_str()? {
            "utf8" => Some(text.as_bytes().to_vec()),
            "base64" => base64::engine::general_purpose::STANDARD.decode(text).ok(),
            _ => None,
        },
    }
}

/// Keys of a `rawInput` that hold the file a `read` or `edit` call works on.
const PATH_KEYS: &[&str] = &["path", "file_path", "filePath", "abs_path"];
/// Keys of a `rawInput` that say what of the file, not which file.
const READ_KEYS: &[&str] = &["offset", "limit", "line"];
const EDIT_KEYS: &[&str] = &[
    "content",
    "old_string",
    "new_string",
    "oldText",
    "newText",
    "replace_all",
];

/// The scope of what an external agent asks permission for. Arguments Penta does not know could
/// change what happens (a working folder, variables, a second file), so a call that has any gets
/// no scope. Touches the filesystem for file calls.
pub fn acp_scope(who: Grantee, folder: &Path, tool_call: &Value) -> Option<ApprovalScope> {
    let empty = Map::new();
    let input = match tool_call.get("rawInput") {
        None | Some(Value::Null) => &empty,
        Some(input) => input.as_object()?,
    };
    let only = |known: &[&[&str]]| {
        input
            .keys()
            .all(|key| known.iter().any(|keys| keys.contains(&key.as_str())))
    };
    let text = |key: &str| input.get(key).and_then(Value::as_str);
    let http = |tool: &str, known: &[&str]| {
        if !only(&[known]) || input.values().any(holds_vault_handle) {
            return None;
        }
        let headers = sent_headers(input.get("headers"))?;
        ApprovalScope::http(
            who.clone(),
            tool,
            text("method").unwrap_or("GET"),
            text("url")?,
            Vec::new(),
            headers.iter(),
            &sent_body(input.get("body"), input.get("body_encoding"))?,
        )
    };
    if let Some(tool) = penta_mcp_tool(tool_call) {
        let (kind, field) = match tool.as_str() {
            "re_rename" => (ReWriteKind::Rename, "name"),
            "re_comment" => (ReWriteKind::Comment, "comment"),
            // A followed redirect goes to a place the scope does not name.
            "send_http" if input.get("follow_redirects") != Some(&Value::Bool(true)) => {
                return http(
                    "send_http",
                    &[
                        "method",
                        "url",
                        "headers",
                        "body",
                        "body_encoding",
                        "follow_redirects",
                    ],
                );
            }
            _ => return None,
        };
        return only(&[&["handle", "address", field]])
            .then(|| ApprovalScope::re_project(who, text("handle")?, kind))
            .flatten();
    }
    match tool_call.get("kind").and_then(Value::as_str)? {
        // Never from the title: only a command that was sent, and is read in full.
        "execute"
            if only(&[&["command", "description", "timeout", "timeout_ms"]])
                && input.get("command").is_some_and(|c| !c.is_null())
                && !has_unread_command(tool_call) =>
        {
            ApprovalScope::shell(who, &tool_call_command(tool_call)?)
        }
        "fetch" => http(
            "fetch",
            &[
                "url", "method", "headers", "body", "prompt", "format", "timeout",
            ],
        ),
        kind @ ("read" | "edit") => {
            let (access, extra) = if kind == "read" {
                (FileAccess::Read, READ_KEYS)
            } else {
                (FileAccess::Write, EDIT_KEYS)
            };
            if !only(&[PATH_KEYS, extra]) {
                return None;
            }
            let listed = |key: &str| {
                tool_call
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|item| item.get("path"))
            };
            let mut scopes = PATH_KEYS
                .iter()
                .filter_map(|key| input.get(*key))
                .chain(listed("locations"))
                .chain(listed("content"))
                .map(|path| ApprovalScope::file(who.clone(), folder, path.as_str()?, access));
            let first = scopes.next()??;
            scopes
                .all(|other| other.as_ref() == Some(&first))
                .then_some(first)
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn who() -> Grantee {
        grantee(Path::new("/ws"), 1, Some("omp"))
    }

    fn scope(tool_call: Value) -> Option<ApprovalScope> {
        acp_scope(who(), &std::env::temp_dir(), &tool_call)
    }

    #[test]
    fn a_grant_for_one_role_does_not_cover_another() {
        let call = |role: &str| {
            tool_scope(
                grantee(Path::new("/ws"), 1, None),
                "http_request",
                &json!({ "url": "http://a.test/", "role": role }),
            )
            .unwrap()
        };
        assert!(!call("anon").covers(&call("admin")));
        assert!(!call("user_a").covers(&call("admin")));
        assert!(call("userA").covers(&call("user_a")));
    }

    fn agent_scope(tool: &str, arguments: Value) -> Option<ApprovalScope> {
        tool_scope(grantee(Path::new("/ws"), 1, None), tool, &arguments)
    }

    #[test]
    fn a_grant_without_a_role_does_not_cover_the_stored_anon_credential() {
        let url = "http://a.test/";
        let http = |args: Value| agent_scope("http_request", args).unwrap();
        let plain = http(json!({ "url": url }));
        let anon = http(json!({ "url": url, "role": "anon" }));
        assert!(!plain.covers(&anon));
        assert!(anon.to_string().ends_with("as anon"), "{anon}");
        let diff = |baseline: &str| {
            agent_scope(
                "diff_auth_roles",
                json!({ "url": url, "baseline_role": baseline, "test_role": "user_a" }),
            )
            .unwrap()
        };
        assert!(diff("anon").to_string().ends_with("as anon and user_a"));
        assert!(!diff("anon").covers(&diff("user_b")));
    }

    #[test]
    fn a_body_that_overrides_the_method_gets_no_scope() {
        let url = "http://a.test/u/1";
        // The same request as each tool that sends one is asked for it.
        let scopes = |body: Value, encoding: Option<&str>| {
            let mut args = json!({ "method": "POST", "url": url, "body": body });
            let http = agent_scope("http_request", args.clone());
            let fetch = scope(json!({ "kind": "fetch", "rawInput": args }));
            if let Some(encoding) = encoding {
                args["body_encoding"] = json!(encoding);
            }
            let send = scope(json!({ "title": "mcp__penta__send_http", "rawInput": args }));
            (http, fetch, send)
        };
        for body in [
            "_method=DELETE",
            "a=1&%5Fmethod=delete",
            "a=1;_method=DELETE",
            ".method=DELETE",
            "[_method]=DELETE",
            "_method]=DELETE",
            "[[_method=DELETE",
            "--x\r\nContent-Disposition: form-data;\r\n name=\"_method\"\r\n\r\nDELETE\r\n--x--",
            "--x\r\nContent-Disposition: form-data; name*0=\"_me\"; name*1=\"thod\"\r\n\r\nDELETE\r\n--x--",
            "note=use+_method+later",
            "data=X21ldGhvZD1ERUxFVEU%3D",
            "<a>1</a> <b/>",
            "--x\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--x--",
            "--x\r\ncontent-disposition: form-data; name=_method\r\n\r\nDELETE\r\n--x--",
            r#"{"_method":"DELETE"}"#,
            r#"{"\u005fmethod":"DELETE"}"#,
            "X-HTTP-Method-Override=DELETE",
            // Not readable as what it says it is.
            r#"{"_method":"DELETE",}"#,
            "a\u{0}=1",
        ] {
            assert_eq!(scopes(json!(body), None), (None, None, None), "{body}");
        }
        for body in [json!({ "_method": "DELETE" }), json!(7)] {
            assert_eq!(scopes(body.clone(), None), (None, None, None), "{body}");
        }
        for plain in [
            "payment_method=card",
            r#"{"payment_method":"card"}"#,
            "note=use+it+later",
            "",
        ] {
            let (http, fetch, send) = scopes(json!(plain), None);
            assert!(
                http.is_some() && fetch.is_some() && send.is_some(),
                "{plain}"
            );
        }
        let send = |body: &str, encoding: &str| scopes(json!(body), Some(encoding)).2;
        // "_method=DELETE" and "a=1".
        assert_eq!(send("X21ldGhvZD1ERUxFVEU=", "base64"), None);
        assert!(send("YT0x", "base64").is_some());
        // Not base64, bytes that are no text, and an encoding the tool does not have.
        assert_eq!(send("***", "base64"), None);
        assert_eq!(send("H4sI/w==", "base64"), None);
        assert_eq!(send("a=1", "gzip"), None);
    }

    #[test]
    fn a_vault_handle_anywhere_in_a_call_leaves_it_without_a_scope() {
        const HANDLE: &str = "{{vault:role/admin_d2bd4a7b976d1583}}";
        let url = "http://a.test/";
        for call in [
            json!({ "url": url, "headers": { "Authorization": HANDLE } }),
            json!({ "url": url, "headers": [["Cookie", HANDLE]] }),
            json!({ "url": format!("{url}?t={HANDLE}") }),
            json!({ "url": url, "method": "POST", "body": format!("t={HANDLE}") }),
            json!({ "url": url, "role": "user_a", "headers": { "X-Api-Key": HANDLE } }),
            json!({ "url": url, "role": HANDLE }),
        ] {
            assert_eq!(agent_scope("http_request", call.clone()), None, "{call}");
            assert_eq!(agent_scope("diff_auth_roles", call.clone()), None, "{call}");
        }
        for call in [
            json!({ "url": url, "headers": { "Authorization": HANDLE } }),
            json!({ "url": url, "body": "e3t2YXVsdDphL2J9fQ==", "body_encoding": "base64" }),
        ] {
            let send = json!({ "title": "mcp__penta__send_http", "rawInput": call });
            assert_eq!(scope(send), None, "{call}");
        }
    }

    #[test]
    fn a_command_known_only_from_the_title_gets_no_shell_grant() {
        for input in [
            json!({}),
            json!({ "command": null }),
            json!({ "description": "x" }),
        ] {
            let call = json!({ "kind": "execute", "title": "git status", "rawInput": input });
            assert_eq!(scope(call.clone()), None, "{call}");
        }
        assert_eq!(
            scope(json!({ "kind": "execute", "title": "git status" })),
            None
        );
    }

    /// `text` as it may be written so that a server reads it back.
    fn written(text: &str, encoding: u8) -> String {
        let percent = |t: &str| t.bytes().map(|b| format!("%{b:02X}")).collect::<String>();
        match encoding {
            0 => text.to_string(),
            1 => text.to_ascii_uppercase(),
            2 => percent(text),
            3 => percent(text).replace('%', "%25"),
            4 => text
                .chars()
                .map(|c| format!("\\u{:04x}", c as u32))
                .collect(),
            5 => base64::engine::general_purpose::STANDARD.encode(text),
            6 => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("a=1&{text}")),
            _ => percent(&base64::engine::general_purpose::STANDARD.encode(text)),
        }
    }

    /// The calls of `http_request` that are offered "Always allow" day to day.
    fn ordinary() -> [Value; 3] {
        let headers = json!({ "Content-Type": "application/json", "Accept": "*/*",
                              "Authorization": "Bearer own", "User-Agent": "x" });
        [
            json!({ "url": "http://a.test/u?id=1" }),
            json!({ "url": "http://a.test/u", "method": "POST", "headers": headers,
                    "body": r#"{"payment_method":"card","note":"a b"}"# }),
            json!({ "url": "http://a.test/u", "method": "POST",
                    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
                    "body": "payment_method=card&note=a+b%21" }),
        ]
    }

    proptest::proptest! {
        #[test]
        fn a_call_with_something_added_is_not_covered_by_the_grant_of_the_plain_one(
            base in 0..3_usize,
            name in proptest::sample::select(vec![
                "_method", ".method", " method", "[_method]", "_method]", "[[_method", "[method",
                "x-http-method", "x-http-method-override", "x-method-override",
            ]),
            encoding in 0..8_u8,
            place in 0..4_u8,
            header in "x-[a-z]{3,12}",
        ) {
            let plain = ordinary()[base].clone();
            let grant = agent_scope("http_request", plain.clone()).unwrap();
            let refused = |call: &Value| {
                agent_scope("http_request", call.clone())
                    .is_none_or(|asked| !grant.covers(&asked))
            };
            let url = plain["url"].as_str().unwrap();
            let join = if url.contains('?') { '&' } else { '?' };
            let name = written(name, encoding);
            let handle = written("{{vault:role/admin_1}}", encoding);
            for added in [name.as_str(), handle.as_str()] {
                let mut call = plain.clone();
                match place {
                    0 => call["url"] = json!(format!("{url}{join}{added}=DELETE")),
                    1 => call["url"] = json!(format!("{url}{join}a=1;{added}=DELETE")),
                    2 => call["body"] = json!(format!("{added}=DELETE")),
                    _ => call["body"] = json!(format!(r#"{{"{added}":"DELETE"}}"#)),
                }
                proptest::prop_assert!(refused(&call), "{call}");
            }
            let mut call = plain.clone();
            call["headers"][header.as_str()] = json!("1");
            proptest::prop_assert!(refused(&call), "{call}");
            for at in ["url", "headers", "body"] {
                let mut call = plain.clone();
                if at == "headers" {
                    call["headers"]["Cookie"] = json!(handle);
                } else {
                    call[at] = json!(format!("{url}{join}t={handle}"));
                }
                proptest::prop_assert!(refused(&call), "{call}");
            }
        }
    }

    #[test]
    fn an_ordinary_call_is_offered_a_scope() {
        for call in ordinary() {
            assert!(
                agent_scope("http_request", call.clone()).is_some(),
                "{call}"
            );
        }
    }

    #[test]
    fn a_header_that_reroutes_a_call_leaves_it_without_a_scope() {
        for header in ["Host", "X-HTTP-Method-Override", "Forwarded"] {
            let headers = json!({ header: "x" });
            let call = json!({ "url": "http://a.test/", "headers": headers });
            assert_eq!(agent_scope("http_request", call.clone()), None, "{header}");
            assert_eq!(
                scope(json!({ "kind": "fetch", "rawInput": call })),
                None,
                "{header}"
            );
        }
        let pairs = json!({ "url": "http://a.test/", "headers": [["Host", "b.test"]] });
        assert_eq!(agent_scope("http_request", pairs), None);
    }

    #[test]
    fn a_command_that_is_not_plain_text_gets_no_shell_grant_from_the_title() {
        for command in [
            json!({ "program": "rm" }),
            json!(["git", { "arg": "push" }]),
            json!(1),
        ] {
            let call = json!({ "kind": "execute", "title": "git status",
                               "rawInput": { "command": command } });
            assert_eq!(scope(call.clone()), None, "{call}");
        }
    }

    #[test]
    fn a_call_with_an_argument_penta_does_not_know_gets_no_scope() {
        let plain = json!({ "kind": "execute", "rawInput": { "command": "git status" } });
        assert!(scope(plain).is_some());
        for call in [
            json!({ "kind": "execute", "rawInput": { "command": "git status", "cwd": "/" } }),
            json!({ "kind": "execute", "rawInput": { "command": "git status", "env": {} } }),
            json!({ "kind": "read", "rawInput": { "paths": ["a", "b"] } }),
            json!({ "kind": "edit", "rawInput": { "path": "a", "new_path": "b" } }),
            json!({ "kind": "edit", "rawInput": { "path": "a" }, "locations": [{ "path": "b" }] }),
            json!({ "kind": "delete", "rawInput": { "path": "a" } }),
            json!({ "title": "mcp__penta__send_http",
                    "rawInput": { "url": "http://a.test/", "follow_redirects": true } }),
        ] {
            assert_eq!(scope(call.clone()), None, "{call}");
        }
    }

    #[test]
    fn a_rename_grant_of_one_project_covers_neither_comments_nor_another_project() {
        let edit = |tool: &str, handle: &str, field: &str| {
            let mut input = json!({ "handle": handle, "address": "0x1" });
            input[field] = json!("x");
            scope(json!({ "title": format!("mcp__penta__{tool}"), "rawInput": input })).unwrap()
        };
        let grant = edit("re_rename", "aaaa", "name");
        assert!(grant.covers(&edit("re_rename", "aaaa", "name")));
        assert!(!grant.covers(&edit("re_rename", "bbbb", "name")));
        assert!(!grant.covers(&edit("re_comment", "aaaa", "comment")));
    }
}
