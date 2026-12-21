//! Terraform rules over the blocks of a `.tf` file. Values are the text the file has, so a rule
//! acts on literals (`"0.0.0.0/0"`, `true`) and leaves anything computed (`var.x`) alone.

use std::sync::LazyLock;

use regex::Regex;

use super::Sink;
use super::hcl::{Block, parse, unquote};

/// Attribute names that hold a credential when given a literal.
const CREDENTIAL_ATTRS: [&str; 12] = [
    "password",
    "master_password",
    "admin_password",
    "administrator_login_password",
    "db_password",
    "secret_key",
    "access_key",
    "secret",
    "client_secret",
    "api_key",
    "token",
    "private_key",
];

fn is_open_cidr(value: &str) -> bool {
    value.contains("\"0.0.0.0/0\"") || value.contains("\"::/0\"")
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

static WILDCARD_ACTION: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?:^|[^a-z])\\?"?(action|actions)\\?"?[:=]\[?\\?"\*\\?""#).ok());
static WILDCARD_RESOURCE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[^a-z])\\?"?(resource|resources)\\?"?[:=]\[?\\?"\*\\?""#).ok()
});
static AWS_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").ok());

/// The objects of a policy's `Statement` list, each as text. A policy without one is one
/// statement as a whole.
fn statements(policy: &str) -> Vec<&str> {
    let lower = policy.to_ascii_lowercase();
    let Some(at) = lower.find("statement") else {
        return vec![policy];
    };
    let rest = &policy[at..];
    let mut out = Vec::new();
    let (mut depth, mut start, mut in_string, mut escaped) = (0_i32, None, false, false);
    let mut list_depth: Option<i32> = None;
    for (i, c) in rest.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '[' => {
                depth += 1;
                list_depth.get_or_insert(depth);
            }
            '{' => {
                depth += 1;
                // An element of the list (or the one object after `Statement =`).
                if start.is_none() && depth == list_depth.map_or(1, |l| l + 1) {
                    start = Some(i);
                }
            }
            '}' | ']' => {
                if c == '}'
                    && let Some(s0) = start
                    && depth == list_depth.map_or(1, |l| l + 1)
                {
                    out.push(&rest[s0..=i]);
                    start = None;
                }
                depth -= 1;
                if depth < list_depth.unwrap_or(0) {
                    break;
                }
            }
            _ => {}
        }
    }
    if out.is_empty() { vec![policy] } else { out }
}

/// A statement that allows every action on every resource.
fn wildcard_statement(statement: &str) -> bool {
    let c = compact(statement);
    WILDCARD_ACTION.as_ref().is_some_and(|r| r.is_match(&c))
        && WILDCARD_RESOURCE.as_ref().is_some_and(|r| r.is_match(&c))
        && !c.contains("effect:\"deny\"")
        && !c.contains("\"effect\":\"deny\"")
}

fn wildcard_policy(value: &str) -> bool {
    statements(value).into_iter().any(wildcard_statement)
}

pub(super) fn check(sink: &mut Sink<'_>, text: &str) {
    for block in parse(text) {
        match block.kind.as_str() {
            "resource" => resource(sink, &block),
            "provider" => credentials(sink, &block, &block.address(), block.start_line),
            "data"
                if block.labels.first().map(String::as_str) == Some("aws_iam_policy_document") =>
            {
                policy_document(sink, &block);
            }
            _ => {}
        }
    }
}

fn resource(sink: &mut Sink<'_>, b: &Block) {
    let Some(kind) = b.labels.first().map(String::as_str) else {
        return;
    };
    let label = b.address();
    let scope = b.start_line;
    let block_span = (b.start_line, b.end_line);

    credentials(sink, b, &label, scope);

    match kind {
        "aws_security_group" => {
            for ingress in b.children("ingress") {
                for key in ["cidr_blocks", "ipv6_cidr_blocks"] {
                    if let Some(a) = ingress.attr(key).filter(|a| is_open_cidr(&a.value)) {
                        sink.push(
                            "IAC-TF-001",
                            &label,
                            (a.line, a.end_line),
                            scope,
                            "An ingress rule allows 0.0.0.0/0.",
                            None,
                        );
                    }
                }
            }
        }
        "aws_security_group_rule" if b.string("type").as_deref() == Some("ingress") => {
            for key in ["cidr_blocks", "ipv6_cidr_blocks"] {
                if let Some(a) = b.attr(key).filter(|a| is_open_cidr(&a.value)) {
                    sink.push(
                        "IAC-TF-001",
                        &label,
                        (a.line, a.end_line),
                        scope,
                        "An ingress rule allows 0.0.0.0/0.",
                        None,
                    );
                }
            }
        }
        "aws_vpc_security_group_ingress_rule" => {
            for key in ["cidr_ipv4", "cidr_ipv6"] {
                if let Some(a) = b.attr(key).filter(|a| is_open_cidr(&a.value)) {
                    sink.push(
                        "IAC-TF-001",
                        &label,
                        (a.line, a.end_line),
                        scope,
                        "An ingress rule allows 0.0.0.0/0.",
                        None,
                    );
                }
            }
        }
        _ => {}
    }

    if matches!(kind, "aws_s3_bucket" | "aws_s3_bucket_acl")
        && let (Some(a), Some(acl)) = (b.attr("acl"), b.string("acl"))
        && matches!(
            acl.as_str(),
            "public-read" | "public-read-write" | "authenticated-read"
        )
    {
        sink.push(
            "IAC-TF-002",
            &label,
            (a.line, a.end_line),
            scope,
            format!("The bucket ACL is `{acl}`."),
            None,
        );
    }

    if kind == "aws_s3_bucket_public_access_block" {
        for key in [
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        ] {
            if let Some(a) = b.attr(key).filter(|_| b.boolean(key) == Some(false)) {
                sink.push(
                    "IAC-TF-003",
                    &label,
                    (a.line, a.end_line),
                    scope,
                    format!("`{key}` is false."),
                    None,
                );
            }
        }
    }

    if matches!(
        kind,
        "aws_db_instance"
            | "aws_rds_cluster_instance"
            | "aws_redshift_cluster"
            | "aws_dms_replication_instance"
    ) && let Some(a) = b
        .attr("publicly_accessible")
        .filter(|_| b.boolean("publicly_accessible") == Some(true))
    {
        sink.push(
            "IAC-TF-004",
            &label,
            (a.line, a.end_line),
            scope,
            "The database can be reached from the internet.",
            None,
        );
    }

    let encryption_key = match kind {
        "aws_db_instance" | "aws_rds_cluster" => Some("storage_encrypted"),
        "aws_ebs_volume" | "aws_efs_file_system" | "aws_redshift_cluster" => Some("encrypted"),
        _ => None,
    };
    if let Some(key) = encryption_key
        && b.attr("replicate_source_db").is_none()
        && b.attr("snapshot_identifier").is_none()
        && b.attr("kms_key_id").is_none()
    {
        match b.attr(key) {
            Some(a) if b.boolean(key) == Some(false) => sink.push(
                "IAC-TF-005",
                &label,
                (a.line, a.end_line),
                scope,
                format!("`{key}` is false."),
                None,
            ),
            None => sink.push(
                "IAC-TF-005",
                &label,
                block_span,
                scope,
                format!("`{key}` is not set, so the storage is not encrypted."),
                None,
            ),
            Some(_) => {}
        }
    }

    if matches!(
        kind,
        "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy"
    ) && let Some(a) = b.attr("policy").filter(|a| wildcard_policy(&a.value))
    {
        sink.push(
            "IAC-TF-006",
            &label,
            (a.line, a.end_line),
            scope,
            "The policy allows `*` on resource `*`.",
            None,
        );
    }

    if matches!(
        kind,
        "aws_instance" | "aws_launch_template" | "aws_launch_configuration"
    ) {
        match b.children("metadata_options").next() {
            Some(m) => match m.attr("http_tokens") {
                Some(a) if m.string("http_tokens").as_deref() == Some("optional") => sink.push(
                    "IAC-TF-007",
                    &label,
                    (a.line, a.end_line),
                    scope,
                    "`http_tokens = \"optional\"` accepts IMDSv1 requests.",
                    None,
                ),
                // `http_tokens` defaults to `optional`; with the endpoint off nothing answers.
                None if m.string("http_endpoint").as_deref() != Some("disabled") => sink.push(
                    "IAC-TF-007",
                    &label,
                    (m.start_line, m.end_line),
                    scope,
                    "`metadata_options` does not set `http_tokens`, which defaults to `optional`.",
                    None,
                ),
                _ => {}
            },
            None => sink.push(
                "IAC-TF-007",
                &label,
                block_span,
                scope,
                "No `metadata_options` block, so IMDSv1 stays enabled.",
                None,
            ),
        }
    }

    if matches!(kind, "aws_lb_listener" | "aws_alb_listener")
        && let Some(a) = b
            .attr("protocol")
            .filter(|_| b.string("protocol").as_deref() == Some("HTTP"))
        && !b
            .children("default_action")
            .any(|d| d.string("type").as_deref() == Some("redirect"))
    {
        sink.push(
            "IAC-TF-008",
            &label,
            (a.line, a.end_line),
            scope,
            "The listener serves plain HTTP and does not redirect to HTTPS.",
            None,
        );
    }

    if kind == "aws_kms_key" {
        // Provider 5 spells the spec `key_spec`; imported key material is not rotated by KMS.
        let spec = b
            .string("key_spec")
            .or_else(|| b.string("customer_master_key_spec"));
        let symmetric = spec.is_none_or(|s| s == "SYMMETRIC_DEFAULT")
            && b.string("key_usage").is_none_or(|u| u == "ENCRYPT_DECRYPT")
            && b.string("origin").is_none_or(|o| o == "AWS_KMS");
        match b.attr("enable_key_rotation") {
            Some(a) if b.boolean("enable_key_rotation") == Some(false) && symmetric => sink.push(
                "IAC-TF-009",
                &label,
                (a.line, a.end_line),
                scope,
                "`enable_key_rotation` is false.",
                None,
            ),
            None if symmetric => sink.push(
                "IAC-TF-009",
                &label,
                block_span,
                scope,
                "`enable_key_rotation` is not set; the key is never rotated.",
                None,
            ),
            _ => {}
        }
    }

    if kind == "azurerm_storage_account" {
        for key in ["enable_https_traffic_only", "https_traffic_only_enabled"] {
            if let Some(a) = b.attr(key).filter(|_| b.boolean(key) == Some(false)) {
                sink.push(
                    "IAC-TF-010",
                    &label,
                    (a.line, a.end_line),
                    scope,
                    format!("`{key}` is false."),
                    None,
                );
            }
        }
    }

    if kind == "google_compute_firewall"
        && b.string("direction").is_none_or(|d| d == "INGRESS")
        && let Some(a) = b.attr("source_ranges").filter(|a| is_open_cidr(&a.value))
    {
        sink.push(
            "IAC-TF-011",
            &label,
            (a.line, a.end_line),
            scope,
            "The rule allows ingress from 0.0.0.0/0.",
            None,
        );
    }

    if kind == "aws_cloudfront_distribution" {
        for behavior in b
            .children("default_cache_behavior")
            .chain(b.children("ordered_cache_behavior"))
        {
            if let Some(a) = behavior.attr("viewer_protocol_policy").filter(|_| {
                behavior.string("viewer_protocol_policy").as_deref() == Some("allow-all")
            }) {
                sink.push(
                    "IAC-TF-013",
                    &label,
                    (a.line, a.end_line),
                    scope,
                    "`viewer_protocol_policy = \"allow-all\"` serves plain HTTP.",
                    None,
                );
            }
        }
    }

    if kind == "aws_eks_cluster" {
        for vpc in b.children("vpc_config") {
            let cidrs_open = vpc
                .attr("public_access_cidrs")
                .is_none_or(|a| is_open_cidr(&a.value));
            if let Some(a) = vpc
                .attr("endpoint_public_access")
                .filter(|_| vpc.boolean("endpoint_public_access") == Some(true))
                && cidrs_open
            {
                sink.push(
                    "IAC-TF-014",
                    &label,
                    (a.line, a.end_line),
                    scope,
                    "The API server endpoint is public and open to every address.",
                    None,
                );
            }
        }
    }
}

fn policy_document(sink: &mut Sink<'_>, b: &Block) {
    let label = b.address();
    for st in b.children("statement") {
        if st.string("effect").as_deref() == Some("Deny") {
            continue;
        }
        let star = |key: &str| st.attr(key).is_some_and(|a| compact(&a.value) == "[\"*\"]");
        if star("actions") && star("resources") {
            sink.push(
                "IAC-TF-006",
                &label,
                (st.start_line, st.end_line),
                b.start_line,
                "The statement allows `*` on resource `*`.",
                None,
            );
        }
    }
}

/// Literal credentials in the attributes of `b` and its nested blocks.
fn credentials(sink: &mut Sink<'_>, b: &Block, label: &str, scope: u32) {
    for (name, attr) in &b.attrs {
        let Some(literal) = unquote(&attr.value) else {
            continue;
        };
        let by_name = CREDENTIAL_ATTRS.contains(&name.as_str()) && !literal.is_empty();
        let by_shape = AWS_KEY.as_ref().is_some_and(|r| r.is_match(&literal));
        if by_name || by_shape {
            sink.push(
                "IAC-TF-012",
                label,
                (attr.line, attr.end_line),
                scope,
                format!("`{name}` is a literal in the configuration."),
                Some(format!("{name} = \"***\"")),
            );
        }
    }
    for child in &b.blocks {
        credentials(sink, child, label, scope);
    }
}
