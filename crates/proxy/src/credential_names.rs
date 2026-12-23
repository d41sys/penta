//! Whether the name of a header, cookie or parameter says that its value is a credential.
//!
//! One rule for every position, by meaning rather than by a list of exact names, so that
//! `api_token`, `apiToken` and `Api-Token` are the same name.

/// Words that make a name a credential wherever they stand in it.
const MEANINGS: &[&str] = &[
    "session",
    "sessid",
    "token",
    "jwt",
    "bearer",
    "cookie",
    "credential",
    "secret",
    "password",
    "passwd",
    "signature",
    "csrf",
    "xsrf",
    "antiforgery",
    "apikey",
    "accesskey",
    "subscriptionkey",
    "functionkey",
    "functionskey",
    "masterkey",
    "privatekey",
    "clientkey",
    "appkey",
    "loggedin",
    "remember",
    "wpnonce",
];

/// Names that hold one of those words and are ordinary all the same.
const ORDINARY: &[&str] = &[
    "pagetoken",
    "nexttoken",
    "prevtoken",
    "previoustoken",
    "continuationtoken",
    "paginationtoken",
    "synctoken",
    "canceltoken",
    "cancellationtoken",
    "maxtokens",
    "totaltokens",
    "inputtokens",
    "outputtokens",
    "prompttokens",
    "completiontokens",
    "numtokens",
    "tokentype",
    "cookieconsent",
    "cookiepolicy",
    "secretary",
    "cookieconsentstatus",
    "lastauthprovider",
];

/// Names (as [`normalized_name`] writes them) that hold a secret and nothing else.
const SECRET_FIELDS: &[&str] = &[
    "accesskey",
    "accesstoken",
    "apikey",
    "apisecret",
    "apitoken",
    "authorization",
    "authtoken",
    "awsaccesskeyid",
    "bearertoken",
    "clientsecret",
    "idtoken",
    "jsessionid",
    "jwt",
    "passwd",
    "password",
    "phpsessid",
    "privatekey",
    "privatetoken",
    "pwd",
    "refreshtoken",
    "secret",
    "secretkey",
    "session",
    "sessionid",
    "sessiontoken",
    "sid",
    "sig",
    "signature",
    "subscriptionkey",
    "token",
    "usertoken",
    "xamzcredential",
    "xamzsecuritytoken",
    "xamzsignature",
];

/// Whether `name=value` in a URL is a secret in plain sight, a narrower question than
/// [`is_credential_name`]: a report of it must not be of a count, a flag or a word.
#[must_use]
pub fn is_secret_in_url(name: &str, value: &str) -> bool {
    !is_ordinary_value(value) && SECRET_FIELDS.contains(&normalized_name(name).as_str())
}

/// Whether `value` is a number, a flag or a short word rather than something generated.
#[must_use]
pub fn is_ordinary_value(value: &str) -> bool {
    let value = value.trim();
    value.len() < 8
        || value.parse::<f64>().is_ok()
        || matches!(value, "true" | "false")
        || (value.len() <= 16
            && value
                .chars()
                .all(|c| c.is_alphabetic() || matches!(c, '-' | '_')))
}

/// Whether `name` holds a secret and nothing else, such as `token` or `client_secret`. Of
/// `user[token]` it is the field in the brackets that is asked about.
#[must_use]
pub fn is_secret_field(name: &str) -> bool {
    let field = name.strip_suffix(']').and_then(|n| n.rsplit_once('['));
    let field = field.map_or(name, |(_, field)| field);
    SECRET_FIELDS.contains(&normalized_name(field).as_str())
}

/// The words of a field name: `user[passwordConfirm2]` is `user`, `password` and `confirm`.
fn name_parts(name: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut chars = name.chars().peekable();
    let mut small = false;
    let mut capital = false;
    while let Some(c) = chars.next() {
        let separator = matches!(c, '[' | ']' | '_' | '-' | '.') || c.is_ascii_digit();
        // `userPass`, and the `Code` of `OTPCode`.
        let starts = c.is_uppercase()
            && (small || (capital && chars.peek().is_some_and(|n| n.is_lowercase())));
        if separator || starts {
            parts.push(String::new());
        }
        if !separator && let Some(part) = parts.last_mut() {
            part.extend(c.to_lowercase());
        }
        small = c.is_lowercase();
        capital = c.is_uppercase();
    }
    parts.retain(|part| !part.is_empty());
    parts
}

/// Whether the field `name` is for a password or a one-time code, however weak its value is.
#[must_use]
pub fn is_password_field(name: &str) -> bool {
    let whole = normalized_name(name);
    let parts = name_parts(name);
    ["password", "passwd", "pwd"]
        .iter()
        .any(|word| whole.contains(word))
        || parts
            .iter()
            .any(|p| matches!(p.as_str(), "pass" | "passcode" | "otp" | "totp"))
        // `pin` only at the end: `pin_id` and `pin_code` (a postal code) are ordinary.
        || parts.last().is_some_and(|p| p == "pin")
}

/// `name` in lower case without `-`, `_` and `.`, the form names are compared in.
#[must_use]
pub fn normalized_name(name: &str) -> String {
    name.trim()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Whether the header, cookie, query, path or form field `name` carries a credential.
#[must_use]
pub fn is_credential_name(name: &str) -> bool {
    let whole = normalized_name(name);
    if ORDINARY.iter().any(|ordinary| whole.ends_with(ordinary)) {
        return false;
    }
    // `author` and `authority` are not about authentication; `authorization` is.
    let auth = whole
        .replace("authority", "")
        .replace("authoriz", "auth")
        .replace("authoris", "auth")
        .replace("author", "");
    auth.contains("auth")
        || MEANINGS.iter().any(|word| whole.contains(word))
        || matches!(whole.as_str(), "sig" | "pass")
        // Too short to look for inside other words: `aside`, `outside`.
        || name
            .split(['-', '_', '.'])
            .any(|part| part.eq_ignore_ascii_case("sid") || part.eq_ignore_ascii_case("pwd"))
}

/// Whether `name` is that of an anti-forgery token, which belongs to a session.
#[must_use]
pub fn is_csrf_name(name: &str) -> bool {
    let whole = normalized_name(name);
    [
        "csrf",
        "xsrf",
        "antiforgery",
        "requestverificationtoken",
        "authenticitytoken",
        "wpnonce",
    ]
        .iter()
        .any(|word| whole.contains(word))
        // Laravel's form field.
        || name == "_token"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_judged_by_meaning_however_they_are_written() {
        for name in [
            // Headers
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "X-API-Key",
            "Api-Key",
            "apikey",
            "X-Auth-Token",
            "X-Access-Token",
            "Private-Token",
            "X-Session",
            "X-Session-Token",
            "X-Amz-Security-Token",
            "X-Amz-Credential",
            "X-Goog-Api-Key",
            "Ocp-Apim-Subscription-Key",
            "X-Functions-Key",
            "X-Access-Key",
            "X-Parse-Master-Key",
            "X-Parse-REST-API-Key",
            "X-Sid",
            "X-CSRF-Token",
            "X-XSRF-TOKEN",
            "X-Anti-CSRF",
            "RequestVerificationToken",
            "Stripe-Signature",
            "X-Hub-Signature-256",
            // Query, path and form fields
            "access_token",
            "api_token",
            "apitoken",
            "user_token",
            "authToken",
            "session_token",
            "sessionToken",
            "session-id",
            "sid",
            "auth",
            "sig",
            "pwd",
            "password",
            "client_secret",
            "jsessionid",
            "AWSAccessKeyId",
            "X-Amz-Signature",
            "subscription-key",
            "authenticity_token",
            "csrfmiddlewaretoken",
            "__RequestVerificationToken",
            "_token",
            // Cookies
            "PHPSESSID",
            "connect.sid",
            "laravel_session",
            "_app_session",
            "sessionid",
            "ASP.NET_SessionId",
            ".AspNetCore.Cookies",
            ".AspNetCore.Antiforgery.x1",
            "wordpress_logged_in_9f",
            "remember_web_59ba",
            "__Host-SID",
        ] {
            assert!(is_credential_name(name), "{name}");
        }
        for name in [
            "pageToken",
            "cookieconsent_status",
            "last_auth_provider",
            "page_token",
            "next_token",
            "NextToken",
            "nextPageToken",
            "continuationToken",
            "cancelToken",
            "max_tokens",
            "token_type",
            "author",
            "author_id",
            "authority",
            "keyword",
            "keywords",
            "sort_key",
            "public_key",
            "primary_key",
            "Idempotency-Key",
            "Sec-WebSocket-Key",
            "X-Key",
            "key",
            "code",
            "aside",
            "outside",
            "passenger",
            "userId",
            "active_org",
            "role",
            "theme",
            "locale",
            "last_page",
            "username",
            "Accept",
            "Host",
            "X-Tenant-ID",
        ] {
            assert!(!is_credential_name(name), "{name}");
        }
    }
}
