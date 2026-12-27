//! Folding the parts of a URL path that are a value into a parameter: numbers, UUIDs and token
//! shapes. A name such as `alice` stays as it is.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Parameter extracted while folding dynamic path segments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedPathParam {
    pub name: String,
    pub schema_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Result of linear `O(N)` path parameter folding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedPath {
    pub template: String,
    pub params: Vec<FoldedPathParam>,
}

/// Linear `O(N)` path parameter folding (zero backtracking regexes).
///
/// Folds:
/// - Standard 36-character UUIDs -> `{uuid}` (`string`, `format: "uuid"`)
/// - Pure ASCII digit segments -> `{id}` (`integer`)
/// - Long hex / base64-like opaque IDs (`>= 16` chars), JWTs, emails, and prefixed secrets
///   -> `{token_id}` (`string`)
///
/// Repeated placeholder names within a single path receive deterministic suffixes
/// (`{id}`, `{id_2}`, `{id_3}`, ...) so the resulting OpenAPI 3.1.0 path template is valid.
#[must_use]
pub fn fold_path_template(raw_path: &str) -> FoldedPath {
    render_path(&split_path(raw_path))
}

/// One path segment. Only `Literal` holds captured text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment {
    Literal(String),
    Uuid,
    Id,
    Token,
    Slug,
}

impl Segment {
    #[must_use]
    pub fn classify(raw: &str) -> Self {
        if is_uuid(raw) {
            Self::Uuid
        } else if is_pure_digits(raw) {
            Self::Id
        } else if is_opaque_token_segment(raw) {
            Self::Token
        } else {
            Self::Literal(raw.to_string())
        }
    }

    #[must_use]
    pub fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal(text) => Some(text),
            Self::Uuid | Self::Id | Self::Token | Self::Slug => None,
        }
    }
}

#[must_use]
pub fn split_path(raw_path: &str) -> Vec<Segment> {
    raw_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(Segment::classify)
        .collect()
}

#[must_use]
pub fn render_path(segments: &[Segment]) -> FoldedPath {
    let mut template = String::new();
    let mut params: Vec<FoldedPathParam> = Vec::new();
    let mut base_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for segment in segments {
        template.push('/');
        let (base, schema_type, format) = match segment {
            Segment::Literal(text) => {
                template.push_str(text);
                continue;
            }
            Segment::Uuid => ("uuid", "string", Some("uuid")),
            Segment::Id => ("id", "integer", None),
            Segment::Token => ("token_id", "string", None),
            Segment::Slug => ("slug", "string", None),
        };
        let name = next_param_name(base, &mut base_counts);
        template.push('{');
        template.push_str(&name);
        template.push('}');
        params.push(FoldedPathParam {
            name,
            schema_type: schema_type.to_string(),
            format: format.map(str::to_string),
        });
    }
    if template.is_empty() {
        template.push('/');
    }
    FoldedPath { template, params }
}

fn next_param_name(base: &'static str, counts: &mut BTreeMap<&'static str, usize>) -> String {
    let entry = counts.entry(base).or_insert(0);
    *entry += 1;
    if *entry == 1 {
        base.to_string()
    } else {
        format!("{base}_{}", *entry)
    }
}

fn is_pure_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[must_use]
pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// A ULID: 26 characters of Crockford's base 32 in upper case, the first at most `7`. It changes
/// its character class too rarely to be told by that.
fn is_ulid(seg: &str) -> bool {
    seg.len() == 26
        && seg.starts_with(|c| ('0'..='7').contains(&c))
        && seg
            .bytes()
            .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)))
}

fn is_opaque_token_segment(seg: &str) -> bool {
    // Fold email-like segments so raw PII never lands in path templates.
    if is_email_like_segment(seg) {
        return true;
    }

    // Fold JWT-like 3-part dot-separated base64url segments.
    if is_jwt_like_segment(seg) {
        return true;
    }

    // Fold well-known prefixed API token / credential segments.
    if has_sensitive_token_prefix(seg) {
        return true;
    }

    if is_ulid(seg) {
        return true;
    }

    let bytes = seg.as_bytes();
    if bytes.len() < 16 {
        return false;
    }

    // Pure hex >= 16 chars (with at least one digit, or >= 24 hex chars).
    let all_hex = bytes.iter().all(|b| b.is_ascii_hexdigit());
    let digit_count = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    if all_hex && (digit_count > 0 || bytes.len() >= 24) {
        return true;
    }

    // Base64 / base64url / opaque token >= 16 chars with mixed letters and digits.
    let all_token_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'=' | b'~'));
    if !all_token_chars {
        return false;
    }

    let lower_count = bytes.iter().filter(|b| b.is_ascii_lowercase()).count();
    let upper_count = bytes.iter().filter(|b| b.is_ascii_uppercase()).count();
    let has_letter = lower_count > 0 || upper_count > 0;
    if !has_letter || digit_count == 0 {
        return false;
    }
    if bytes.ends_with(b"=") {
        return true;
    }
    let digit_runs = bytes
        .split(|b| !b.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .count();
    let has_hyphen = bytes.contains(&b'-');
    let mixed_case = lower_count > 0 && upper_count > 0;
    if !has_hyphen && !bytes.contains(&b'_') {
        // A name in camel case, such as `getS3UploadUrlV2`, is mostly words and holds its
        // digits in one or two places. Single case shows no words: digits in two places make a
        // token of it, since a word folded by mistake only shares its records and a token kept
        // can never be taken out again.
        return if mixed_case {
            digit_runs > 2 || bytes_in_words(bytes) * 100 < bytes.len() * 55
        } else {
            digit_runs >= 2
        };
    }
    // Separated words, with a number in one, change their character class far less often than
    // a random token does.
    if count_char_class_transitions(bytes) * 5 < bytes.len() * 2 {
        return false;
    }
    // A random token changes often, even one with base64url's hyphens in it.
    mixed_case || (!has_hyphen && digit_count >= 2) || digit_count * 5 >= bytes.len()
}

/// How many of `bytes` are in words as camel case writes them: two or more lower case letters,
/// with the upper case letter before them.
fn bytes_in_words(bytes: &[u8]) -> usize {
    let mut in_words = 0;
    let mut upper_before = 0;
    for run in bytes.chunk_by(|a, b| a.is_ascii_lowercase() && b.is_ascii_lowercase()) {
        if run.len() >= 2 && run[0].is_ascii_lowercase() {
            in_words += run.len() + upper_before;
        }
        upper_before = usize::from(run.len() == 1 && run[0].is_ascii_uppercase());
    }
    in_words
}

/// Whether `part` of a parameter name is surely a value: a UUID, a JWT, an address, a secret
/// with a known prefix or a long hexadecimal string. Names are otherwise kept as written, so
/// that two of them are never taken for one.
#[must_use]
pub fn is_certain_value(part: &str) -> bool {
    is_uuid(part)
        || is_email_like_segment(part)
        || is_jwt_like_segment(part)
        || has_sensitive_token_prefix(part)
        || (part.len() >= 16
            && part.bytes().all(|b| b.is_ascii_hexdigit())
            && part.bytes().any(|b| b.is_ascii_digit()))
}

fn count_char_class_transitions(bytes: &[u8]) -> usize {
    let mut transitions = 0usize;
    let mut prev_class = 0u8;
    for (idx, &b) in bytes.iter().enumerate() {
        let cls = if b.is_ascii_digit() {
            1
        } else if b.is_ascii_uppercase() {
            2
        } else if b.is_ascii_lowercase() {
            3
        } else {
            4
        };
        if idx > 0 && cls != prev_class {
            transitions += 1;
        }
        prev_class = cls;
    }
    transitions
}

fn is_email_like_segment(seg: &str) -> bool {
    let decoded = if seg.contains("%40") || seg.contains("%40".to_ascii_lowercase().as_str()) {
        seg.replace("%40", "@")
    } else {
        seg.to_string()
    };
    let Some((local, domain)) = decoded.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_jwt_like_segment(seg: &str) -> bool {
    let mut parts = seg.split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.starts_with("eyJ")
        && p1.len() >= 8
        && p2.len() >= 8
        && p3.len() >= 8
        && [p1, p2, p3].iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

fn has_sensitive_token_prefix(seg: &str) -> bool {
    seg.len() >= 12
        && (seg.starts_with("sk-")
            || seg.starts_with("sk_")
            || seg.starts_with("pk_")
            || seg.starts_with("ghp_")
            || seg.starts_with("gho_")
            || seg.starts_with("ghu_")
            || seg.starts_with("ghs_")
            || seg.starts_with("ghr_")
            || seg.starts_with("glpat-")
            || seg.starts_with("AKIA")
            || seg.starts_with("ASIA")
            || seg.starts_with("xoxb-")
            || seg.starts_with("xoxp-")
            || seg.starts_with("AIza"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Path words APIs really use, numbers in them or not.
    const WORDS: &str = "
    account accounts activate activity address admin alerts analytics announcements api apps
    archive articles assets attachments audit auth authorize avatar backup balance banners batch
    billing blocks blog bookings branches brands bulk cache calendar callback campaigns cancel
    cards carts catalog categories certificates channels charges chats checkout clients clone
    collections comments commits companies compare complete config configurations confirm
    connect contacts content contracts conversations copy count countries coupons courses create
    credentials credits currencies customers dashboard data datasets deactivate debug delete
    deliveries departments deploy deployments details devices diff disable discounts discovery
    dismiss docs documents domains download downloads draft drafts duplicate edit emails
    employees enable endpoints entries environments errors events exchange executions expenses
    experiments export exports favorites features feed feedback fields files filters finalize
    findings folders followers following forgot forms forward friends functions gateways
    generate goals grants graphql groups health healthz history hooks hosts images import
    imports inbox incidents industries info insights install installations integrations
    inventory invitations invite invoices issues items jobs join keys labels languages latest
    leads leave ledger levels licenses like limits lines links list live locale locations lock
    locks login logout logs mail manage manifest map mark markets media meetings members
    memberships menu merge messages metadata metrics migrate mobile models modules monitor
    monitoring move mute namespaces networks new news notes notifications oauth objects offers
    onboarding options orders organizations overview owners packages pages partners password
    patch pause payment payments payouts periods permissions phone ping pipelines plans
    platforms plugins policies polls portal positions posts preferences preview prices pricing
    print privacy products profile profiles programs projects promotions properties providers
    public publish purchases query queue quotas quotes ratings reactions read ready receipts
    recent recommendations records recover redeem refresh refunds regions register registry
    reject releases reminders remove rename renew reorder replies reports repositories requests
    reservations reset resolve resources restart restore results resume retry returns reviews
    revoke roles rooms root routes rules runs sales sample save schedules schemas scopes search
    secrets sections security segments send sessions settings setup share shipments shipping
    sign signin signout signup sites skills snapshots sources spaces sponsors stages start state
    states static stats status stock stop storage stores streams subscribe subscriptions
    suggestions summary support suspend sync system tables tags tasks taxes teams templates
    tenants terms test tests themes threads tickets timeline tokens tools topics total track
    tracking traffic transactions transfer translations trash trends trigger triggers trials
    types unarchive unassign unblock undo uninstall units unlock unmute unpublish unsubscribe
    update updates upgrade upload uploads usage users validate values variables variants vendors
    verify versions videos views visibility votes wallets warehouses watch webhooks widgets
    wishlists workflows workspaces zones v1 v2 v3 v1.0 v2.1 v1beta1 v2alpha1 v1alpha apiv2
    oauth2 oauth2callback oauth2PermissionGrants s3 ec2 k8s i18n l10n a11y utf8 base64 base64url
    sha1 sha256 sha512 md5 http2 http3 ipv4 ipv6 log4j2 es2015 html5 css3 mp3 mp4 h264 x509
    pkcs12 ed25519 2fa mfa2 b2b b2c p2p web3 3ds2 3d-secure oauth2-callback-url saml2 openid4vc
    fido2 webauthn2 iso8601 rfc3339 ga4 m365 office365 win32 x86_64 arm64 log4shell
    s3BucketPolicies ec2InstanceTypes getUserByIdV2 listOAuth2Clients billingAddressLine1
    shippingAddressLine2 customField10Values quarterlyReport2024Summary
    api_v2_users user_profile_v2 getTop10ProductsByRegion updateLevel2Approvers createS3Bucket
    oauth2AuthorizationServers microsoft365Applications directoryRoleTemplates2
    sha256Fingerprints userProfileSettings applicationRegistrations servicePrincipals
    conditionalAccessPolicies identityProtection getCurrentUserPermissions
    listAllOrganizationMembers transitiveMemberOf deviceManagement managedDevices
    passwordResetRequests twoFactorAuthentication emailVerificationStatus
    paymentMethodConfigurations subscriptionSchedules financialConnections
    terminalConfigurations checkoutSessions setupIntents paymentIntents creditNoteLineItems
    upcomingInvoice userManagement search-and-replace user-profile-settings
    forgot-password-request reset_password_confirm password-reset-tokens
    privacy-policy-and-terms swagger-resources openid-configuration management.endpoints.metrics
    com.example.application application.wsdl favicon.ico robots.txt sitemap.xml manifest.json
    service-worker.js application.configuration.properties
    getS3UploadUrlV2 getOAuth2TokenForUser getAPIKeysForOrgV2 getUserByIdAndOrgV2
    findByIdAndUserIdV2 batchGetItemsByIdV3 addToMyBagV2Action setUpMfaForMyOrgV2
    getXmlHttpReqV2Data getUserProfileV2 listEc2InstanceTypes createS3UploadSession
    updateOAuth2Client getInvoiceByIdV2 searchProductsV2Api getOrderStatusV3 deleteUserByIdV2
    listS3BucketObjects getOpenIdConfigV2 refreshOAuth2Token validateJwtTokenV2
    getSaml2Metadata listK8sNamespaces getI18nTranslations uploadBase64Image getSha256Checksum
    exportUtf8CsvReport getIpv4Allowlist listHttp2Settings getMd5HashOfFile createWebAuthn2Key
    getB2bCustomerList listOffice365Users getLog4jVersionInfo x509CertificateChain
    getTop100Customers getLast30DaysMetrics getYear2024Summary getM365LicenseUsage
    listV2ApiKeysForUser postV1AuthLoginCallback getUsersByRoleIdV2 syncAzureAdB2cUsers
    getCustomerPiiFieldsV2
    ";

    /// A key is kept for good: a word taken for a token would be lost in it.
    #[test]
    fn words_of_real_paths_stay_words() {
        let folded: Vec<&str> = WORDS
            .split_whitespace()
            .filter(|word| Segment::classify(word) != Segment::Literal((*word).to_string()))
            .collect();
        assert!(folded.is_empty(), "{folded:?}");
        assert!(WORDS.split_whitespace().all(|word| !is_certain_value(word)));
    }

    #[test]
    fn tokens_are_still_folded() {
        for token in [
            "aZ3xK9qLm2Pn7RtY4w",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            // Its digits are in one place, so only its format tells.
            "01ARZNDEKTSVRRFFQGFAVXYZAB",
            // Mixed case with digits in three places, changing class too rarely to count.
            "kdjfhqwPm3zqk7vnbxt9w",
            // One run of digits and no words.
            "qZxKvBnM7RtYpLwQs",
            "9f86d081884c7d659a2feaa0c55ad015",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4",
            "YWJjZGVmZ2hpamtsbW5vcDEyMzQ=",
            "qwkzmvbxr7pltnh2d",
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
        ] {
            assert_eq!(Segment::classify(token), Segment::Token, "{token}");
        }
    }
}
