//! Which requests sign out or delete, going by their names: what no automatic tool sends
//! again. One set of words for forms, the requests a page's script makes and the addresses a
//! crawl finds.

use std::borrow::Cow;

use domain::HeaderList;
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;
use url::Url;

use super::wire::{is_form, looks_like_json};
use crate::active::AuditRequest;
use crate::credential_names::normalized_name;
use crate::graphql_doc::graphql_operations_with_fields;
use crate::intercept::STATIC_FILE_EXTENSIONS;

/// Headers by which a server takes a request for another method.
pub(crate) const METHOD_OVERRIDES: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// How deep into a JSON body names are read.
const MAX_JSON_DEPTH: usize = 8;

/// How many root fields of one GraphQL operation are read.
const MAX_JUDGED_FIELDS: usize = 256;

/// How far into a mutation's selections a namespaced command (`user { delete }`) is read.
const MAX_MUTATION_DEPTH: usize = 4;

/// Words which, at either end of a parameter's name, make it one that says what to do.
const ACTION_NAME_WORDS: &[&str] = &["action", "intent", "command", "cmd", "operation"];

/// Parameter names whose value is a route to what is to be done.
const ROUTE_PARAMS: &[&str] = &["route", "r", "page", "path", "controller"];

/// Path segments and action values that sign out: a segment that starts with one does.
const SIGN_OUT: &[&str] = &["logout", "signout", "logoff", "signoff"];

/// Path segments and action values that take something away.
const DESTROYS: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "revoke",
    "deactivate",
    "disable",
    "reset",
];

/// The words of [`DESTROYS`] that count as one part of an action's value too.
const DESTROYS_IN_PART: &[&str] = &["delete", "destroy", "revoke", "deactivate"];

/// Parameter names (as [`normalized_name`] writes them) whose value says what to do.
const ACTION_PARAMS: &[&str] = &[
    "action",
    "act",
    "cmd",
    "command",
    "do",
    "op",
    "operation",
    "method",
    "task",
    "mode",
];

/// Whether `word` starts with one of [`SIGN_OUT`]; the `off` of `log-offset`, `log-offer` and
/// `log-official` is no `off`.
fn signs_out(word: &str) -> bool {
    SIGN_OUT.iter().any(|out| {
        word.strip_prefix(out).is_some_and(|rest| {
            !(out.ends_with("off") && ["set", "er", "ic"].iter().any(|end| rest.starts_with(end)))
        })
    })
}

/// Whether one of `words` signs out, or two that follow each other, as in `log off`.
fn words_sign_out(words: &[String]) -> bool {
    words.iter().any(|word| signs_out(word)) || words.windows(2).any(|two| signs_out(&two.concat()))
}

fn signs_out_or_destroys(word: &str) -> bool {
    let word = normalized_name(word);
    DESTROYS.contains(&word.as_str()) || signs_out(&word)
}

/// Whether a path segment, or a part of it between `-`, `_` and `.`, is such a word, or signs
/// out by two of its words (`user-log-off`, `doSignOut`). The two are just the sign-out: a
/// path may well name a `build-log-output`.
fn segment_signs_out_or_destroys(segment: &str) -> bool {
    let words = value_words(segment);
    signs_out_or_destroys(segment.split(['.', ';']).next().unwrap_or_default())
        || segment
            .split(['-', '_', '.', ';'])
            .any(signs_out_or_destroys)
        || words.iter().any(|word| signs_out(word))
        || words
            .windows(2)
            .any(|two| SIGN_OUT.contains(&two.concat().as_str()))
}

fn is_static_file(segment: &str) -> bool {
    segment.rsplit_once('.').is_some_and(|(_, extension)| {
        STATIC_FILE_EXTENSIONS
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

/// The words of an action's value: split at `-`, `_`, `.`, `:` and before a capital.
fn value_words(value: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut low = false;
    // Composed, so a Vietnamese word typed in parts is still one word.
    for c in value.nfc() {
        let parts = !c.is_alphanumeric();
        if parts || (low && c.is_uppercase()) {
            words.push(String::new());
        }
        low = c.is_lowercase() || c.is_numeric();
        if let Some(word) = words.last_mut()
            && !parts
        {
            word.extend(c.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether an action's value signs out or deletes: as a whole, or by one of its words.
/// `remove`, `reset` and `disable` name too much of a screen's own (`remove-filter`) to
/// count as a part.
fn action_signs_out_or_destroys(value: &str) -> bool {
    let words = value_words(value);
    signs_out_or_destroys(value)
        || words
            .iter()
            .any(|word| DESTROYS_IN_PART.contains(&word.as_str()))
        || words_sign_out(&words)
}

fn names_the_action(name: &str, value: &str) -> bool {
    ACTION_PARAMS.contains(&normalized_name(name).as_str()) && action_signs_out_or_destroys(value)
}

/// Whether a request signs out or looks like it deletes, by the names in its method and
/// address: an automatic tool never sends such a one as an account. A check of names, so a
/// request that does either under other words passes.
#[must_use]
pub fn unsafe_to_follow(method: &str, url: &Url) -> bool {
    let method = method.trim();
    if method.eq_ignore_ascii_case("delete") {
        return true;
    }
    let path = decoded_path(url);
    judged_segments(method, &path)
        .into_iter()
        .any(segment_signs_out_or_destroys)
        || url
            .query_pairs()
            .any(|(name, value)| names_the_action(&name, &value))
}

/// [`unsafe_to_follow`] for an address a crawl found, whose query names what it does in more
/// ways, as in `?page=logout` or `?delete=5`.
pub(crate) fn found_address_unsafe(url: &Url) -> bool {
    unsafe_to_follow("GET", url) || pairs_sign_out_or_destroy(false, url.query_pairs())
}

fn decoded_path(url: &Url) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy()
}

/// The path's segments that say something about what a request does.
fn judged_segments<'a>(method: &str, path: &'a str) -> Vec<&'a str> {
    let mut segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // Reading a file such as `reset-styles.css` does nothing.
    if ["get", "head", "options"]
        .iter()
        .any(|read| method.eq_ignore_ascii_case(read))
        && segments.last().is_some_and(|last| is_static_file(last))
    {
        segments.pop();
    }
    segments
}

/// [`unsafe_to_follow`], and the action a form body names.
pub(crate) fn request_unsafe_to_follow(
    method: &str,
    url: &Url,
    headers: &HeaderList,
    body: &[u8],
) -> bool {
    unsafe_to_follow(method, url)
        || is_form(headers)
            && url::form_urlencoded::parse(body)
                .any(|(name, value)| names_the_action(&name, &value))
}

/// A value of more words than this, written with spaces, is prose.
const MAX_VALUE_WORDS: usize = 4;

/// What a control says when using it signs out or takes something away, in lower case. A form
/// that says one is not submitted, and the browser crawl does not click what does. Addresses
/// that account scans skip are judged by the shorter lists above.
pub(crate) const DESTRUCTIVE_WORDS: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "drop",
    "revoke",
    "deactivate",
    "unsubscribe",
    "purge",
    "erase",
    "terminate",
    "cancel account",
    "close account",
    "logout",
    "log out",
    "signout",
    "sign out",
    "logoff",
    "log off",
    "signoff",
    "sign off",
    "xóa",
    "xoá",
    "hủy tài khoản",
    "huỷ tài khoản",
    "đăng xuất",
];

/// Whether the `drop` at `at` is that of a drop-down or of drag and drop.
fn drops_nothing(words: &[String], at: usize) -> bool {
    let is = |i: Option<usize>, any: &[&str]| {
        i.and_then(|i| words.get(i))
            .is_some_and(|word| any.contains(&word.as_str()))
    };
    words[at] == "drop"
        && (is(at.checked_add(1), &["down", "drag"])
            || is(at.checked_sub(1), &["drag"])
            || is(at.checked_sub(1), &["and"]) && is(at.checked_sub(2), &["drag"]))
}

/// Whether `text` holds one of [`DESTRUCTIVE_WORDS`] as whole words.
fn says_destructive(text: &str) -> bool {
    let words = value_words(text);
    let kept: Vec<&str> = words
        .iter()
        .enumerate()
        .map(|(at, word)| {
            if drops_nothing(&words, at) {
                "-"
            } else {
                word.as_str()
            }
        })
        .collect();
    let said = format!(" {} ", kept.join(" "));
    DESTRUCTIVE_WORDS
        .iter()
        .any(|word| said.contains(&format!(" {word} ")))
}

/// Whether a value names signing out or deleting; many words with spaces between them are
/// prose.
fn short_value_signs_out_or_destroys(value: &str) -> bool {
    (!value.trim().contains(char::is_whitespace) || value_words(value).len() <= MAX_VALUE_WORDS)
        && (action_signs_out_or_destroys(value) || says_destructive(value))
}

/// Whether the name of a command (a button's words, a GraphQL mutation) signs out or deletes:
/// any word of the lists counts, as in `Yes, remove my account` and `resetPassword`.
fn command_signs_out_or_destroys(command: &str) -> bool {
    says_destructive(command)
        || action_signs_out_or_destroys(command)
        || value_words(command)
            .iter()
            .any(|word| signs_out_or_destroys(word))
}

/// Whether the parameter `name` is one that says what to do. GraphQL's `operationName` only
/// names a document, which is judged by what it asks for.
fn is_action_name(name: &str) -> bool {
    if name == "operationName" {
        return false;
    }
    let words = value_words(name);
    ACTION_PARAMS.contains(&normalized_name(name).as_str())
        || [words.first(), words.last()]
            .into_iter()
            .flatten()
            .any(|word| ACTION_NAME_WORDS.contains(&word.as_str()))
}

/// Whether a `name=value` of a query or a body says the request signs out or deletes.
fn field_signs_out_or_destroys(name: &str, value: &str) -> bool {
    let plain = normalized_name(name);
    let action = is_action_name(name);
    plain == "query" && mutation_signs_out_or_destroys(value)
        || action && short_value_signs_out_or_destroys(value)
        // A route is judged as the path it stands for, `page=logout` as `/logout`.
        || (ROUTE_PARAMS.contains(&plain.as_str()) || action && value.contains('/'))
            && value.split('/').any(segment_signs_out_or_destroys)
}

/// Whether a parameter's name says it by itself: `?logout`, `delete=5`.
fn name_signs_out_or_destroys(name: &str) -> bool {
    let words = value_words(name);
    ["delete", "destroy"].contains(&normalized_name(name).as_str())
        || words.last().is_some_and(|word| signs_out(word))
        || words
            .last_chunk::<2>()
            .is_some_and(|two| signs_out(&two.concat()))
}

/// [`name_signs_out_or_destroys`], or [`field_signs_out_or_destroys`].
fn pair_signs_out_or_destroys(name: &str, value: &str) -> bool {
    name_signs_out_or_destroys(name) || field_signs_out_or_destroys(name, value)
}

/// Whether the pairs of one query or body say the request signs out or deletes. A saved
/// GraphQL query, sent without its document, has only its `operationName` to say what it is.
/// `document`: whether the request holds one elsewhere.
fn pairs_sign_out_or_destroy<'a>(
    mut document: bool,
    pairs: impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)>,
) -> bool {
    let mut operation = false;
    for (name, value) in pairs {
        if pair_signs_out_or_destroys(&name, &value) {
            return true;
        }
        document |= name == "query" && !value.trim().is_empty();
        operation |= name == "operationName" && command_signs_out_or_destroys(&value);
    }
    operation && !document
}

/// Whether a field nested in a mutation is a command: it starts with such a word. A result's
/// `canDelete` or `deletedAt` is not one.
fn field_starts_as_command(field: &str) -> bool {
    let words = value_words(field);
    let Some(first) = words.first() else {
        return false;
    };
    signs_out_or_destroys(first)
        || DESTRUCTIVE_WORDS.contains(&first.as_str()) && !drops_nothing(&words, 0)
        || words.get(..2).is_some_and(|two| signs_out(&two.concat()))
}

/// Whether a GraphQL document holds a mutation named, or asking for a field named, after
/// signing out or deleting.
fn mutation_signs_out_or_destroys(document: &str) -> bool {
    let read = |depth| graphql_operations_with_fields(document, MAX_JUDGED_FIELDS, depth);
    read(1)
        .iter()
        .filter(|operation| operation.kind == "mutation")
        .any(|operation| {
            operation
                .name
                .iter()
                .chain(&operation.root_fields)
                .any(|name| command_signs_out_or_destroys(name))
        })
        || read(MAX_MUTATION_DEPTH)
            .iter()
            .filter(|operation| operation.kind == "mutation")
            .any(|operation| {
                operation
                    .root_fields
                    .iter()
                    .any(|name| field_starts_as_command(name))
            })
}

/// Whether a JSON object holds a GraphQL document.
fn has_document(members: &serde_json::Map<String, Value>) -> bool {
    members
        .get("query")
        .and_then(Value::as_str)
        .is_some_and(|document| !document.trim().is_empty())
}

/// Whether a JSON body holds a GraphQL document, which is then judged itself.
fn holds_document(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .is_ok_and(|json| json.as_object().is_some_and(has_document))
}

/// Whether a JSON member's value turns off what its name says, as in `"delete": false`.
fn says_no(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(on) => !on,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => ["", "0", "false"].contains(&text.trim()),
        Value::Array(items) => items.is_empty(),
        Value::Object(members) => members.is_empty(),
    }
}

fn json_signs_out_or_destroys(value: &Value, depth: usize) -> bool {
    let Some(below) = depth.checked_sub(1) else {
        return false;
    };
    match value {
        Value::Array(items) => items
            .iter()
            .any(|item| json_signs_out_or_destroys(item, below)),
        Value::Object(members) => members.iter().any(|(name, value)| match value {
            // Without its document, a saved GraphQL query has only its name to say what it is.
            Value::String(text) if name == "operationName" => {
                !has_document(members) && command_signs_out_or_destroys(text)
            }
            _ if name_signs_out_or_destroys(name) && !says_no(value) => true,
            Value::String(text) => field_signs_out_or_destroys(name, text),
            _ => json_signs_out_or_destroys(value, below),
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

fn body_signs_out_or_destroys(headers: &HeaderList, body: &[u8]) -> bool {
    let kind = headers
        .get("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let text = String::from_utf8_lossy(body);
    let text = text.trim_start_matches('\u{feff}');
    if kind.contains("application/graphql") && !looks_like_json(text) {
        return mutation_signs_out_or_destroys(text);
    }
    if looks_like_json(text) {
        return serde_json::from_str(text)
            .is_ok_and(|json| json_signs_out_or_destroys(&json, MAX_JSON_DEPTH));
    }
    if kind.contains("multipart/") {
        let written = headers.get("content-type").unwrap_or_default();
        return pairs_sign_out_or_destroy(
            false,
            crate::active::multipart_fields(written, text.as_bytes()).into_iter(),
        );
    }
    // A script often sends a form's fields under no form content type.
    (is_form(headers) || text.contains('=') && !text.contains(char::is_whitespace))
        && pairs_sign_out_or_destroy(false, url::form_urlencoded::parse(text.as_bytes()))
}

/// Whether a request may sign out or delete, going by everything it says: the rule for what
/// no person chose to send, a form or a script's request or an address a crawl found. Stricter
/// than [`unsafe_to_follow`]; still a check of names, so other words pass.
fn may_sign_out_or_destroy_parts(
    method: &str,
    url: &Url,
    headers: &HeaderList,
    body: &[u8],
) -> bool {
    let method = method.trim();
    request_unsafe_to_follow(method, url, headers, body)
        || says_destructive(&judged_segments(method, &decoded_path(url)).join("/"))
        || headers.iter().any(|(name, value)| {
            METHOD_OVERRIDES
                .iter()
                .any(|header| name.eq_ignore_ascii_case(header))
                && value.trim().eq_ignore_ascii_case("delete")
        })
        || pairs_sign_out_or_destroy(holds_document(body), url.query_pairs())
        || body_signs_out_or_destroys(headers, body)
}

/// Whether an audit of what a crawl found must leave `request` out: it may sign out or
/// delete. An address that does not parse is nothing the audit can send.
#[must_use]
pub fn may_sign_out_or_destroy(request: &AuditRequest) -> bool {
    Url::parse(&request.url).is_ok_and(|url| {
        may_sign_out_or_destroy_parts(&request.method, &url, &request.headers, &request.body)
    })
}

/// Whether submitting a form signs out or looks like deleting: by its method and address
/// ([`may_sign_out_or_destroy`]), the name or value of a field or button (a method override
/// among them), or the words on a button.
pub(crate) fn form_signs_out_or_destroys(
    method: &str,
    action: &Url,
    names: &[String],
    values: &[(String, String)],
    buttons: &[String],
) -> bool {
    may_sign_out_or_destroy_parts(method, action, &HeaderList::new(), &[])
        || names.iter().any(|name| action_signs_out_or_destroys(name))
        || values.iter().any(|(name, value)| {
            // Any field's value may be what a button says; a longer one is a slug or an address.
            names_the_action(name, value)
                || field_signs_out_or_destroys(name, value)
                || value_words(value).len() <= MAX_VALUE_WORDS
                    && short_value_signs_out_or_destroys(value)
        })
        || buttons
            .iter()
            .any(|label| command_signs_out_or_destroys(label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_that_signs_out_or_deletes_is_seen_in_parts_and_form_bodies() {
        let unsafe_to = |method: &str, path: &str, body: &str| {
            let headers: HeaderList = [("Content-Type", "application/x-www-form-urlencoded")]
                .into_iter()
                .collect();
            Url::parse(&format!("http://app.test{path}"))
                .is_ok_and(|url| request_unsafe_to_follow(method, &url, &headers, body.as_bytes()))
        };
        for (method, path, body) in [
            ("GET", "/delete-account", ""),
            ("GET", "/account_remove", ""),
            ("POST", "/users/password.reset", ""),
            ("GET", "/account/log-off", ""),
            ("GET", "/user-log-off", ""),
            ("GET", "/users/account_sign_off", ""),
            ("GET", "/doLogoff", ""),
            ("GET", "/doSignOut.action", ""),
            ("GET", "/items?_method=delete", ""),
            ("GET", "/items?cmd=destroy", ""),
            ("POST", "/items/5", "_method=delete"),
            ("POST", "/items/5", "name=x&action=remove"),
            ("GET", "/items?op=delete-user", ""),
            ("GET", "/items?op=deleteUser", ""),
            ("GET", "/items?action=user_revoke", ""),
            ("GET", "/items?action=user-log-out", ""),
            ("GET", "/items?action=user_log_outs", ""),
            ("POST", "/items", "cmd=userSignOut"),
            ("GET", "/items?do=user:logout", ""),
            ("POST", "/static/delete.png", ""),
        ] {
            assert!(unsafe_to(method, path, body), "{method} {path} {body}");
        }
        for (method, path, body) in [
            ("GET", "/undelete", ""),
            ("GET", "/reset-styles.css", ""),
            ("GET", "/img/delete.png", ""),
            ("GET", "/reports/deleted-items", ""),
            ("POST", "/notes", "title=delete"),
            ("GET", "/jobs/build-log-output", ""),
            ("GET", "/log-offset", ""),
            ("GET", "/kafka/logOffsets", ""),
            ("GET", "/blog-offers", ""),
            ("GET", "/catalog-official", ""),
            ("GET", "/log-official", ""),
            ("GET", "/sign/official", ""),
            ("GET", "/items?op=remove-filter", ""),
            ("GET", "/items?action=resetPage", ""),
            ("GET", "/items?mode=disable_preview", ""),
            ("GET", "/items?action=undelete", ""),
        ] {
            assert!(!unsafe_to(method, path, body), "{method} {path} {body}");
        }
    }

    #[test]
    fn a_button_that_says_log_off_or_sign_off_is_not_pressed() {
        for label in ["Log off", "Sign off", "LOGOFF", "Yes, log off now"] {
            assert!(says_destructive(label), "{label}");
        }
        for label in ["Log offset", "Special offers", "Turn off"] {
            assert!(!says_destructive(label), "{label}");
        }
    }

    #[test]
    fn a_route_or_a_json_name_that_signs_out_or_deletes_is_held_back() {
        let held = |path: &str, body: &str| {
            may_sign_out_or_destroy(&AuditRequest {
                method: if body.is_empty() { "GET" } else { "POST" }.to_string(),
                url: format!("http://app.test{path}"),
                headers: [("Content-Type", "application/json")].into_iter().collect(),
                body: body.as_bytes().to_vec(),
            })
        };
        for (path, body) in [
            ("/index.php?page=logout", ""),
            ("/index.php?r=signout", ""),
            ("/?controller=delete-user", ""),
            ("/?route=account/logout", ""),
            ("/items", r#"{"delete":[1,2]}"#),
            ("/items", r#"{"delete":5}"#),
            ("/items", r#"{"delete":"5"}"#),
            ("/items", r#"{"logout":true}"#),
            ("/items", r#"{"item":{"id":5,"_destroy":1}}"#),
        ] {
            assert!(held(path, body), "{path} {body}");
        }
        for (path, body) in [
            ("/index.php?page=2", ""),
            ("/index.php?page=login", ""),
            ("/?path=/docs/undelete", ""),
            ("/items", r#"{"delete":false,"_destroy":0,"logout":null}"#),
            ("/items", r#"{"delete":[],"_destroy":"false"}"#),
            ("/items", r#"{"canDelete":true,"deletedAt":5}"#),
        ] {
            assert!(!held(path, body), "{path} {body}");
        }
    }
}
