#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use super::*;

const TODAY: IacOptions<'static> = IacOptions {
    today: "2026-12-20",
};

fn ids(report: &IacReport) -> BTreeSet<&str> {
    report.findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn lines_of(report: &IacReport, rule: &str) -> Vec<(u32, u32)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| (f.start_line, f.end_line))
        .collect()
}

#[test]
fn the_catalogue_has_at_least_thirty_distinct_rules_each_with_a_fix() {
    assert!(RULES.len() >= 30, "{} rules", RULES.len());
    let unique: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(unique.len(), RULES.len());
    for r in RULES {
        assert!(
            !r.title.is_empty() && !r.resolution.is_empty() && r.cwe.starts_with("CWE-"),
            "{}",
            r.id
        );
    }
    for kind in [IacKind::Dockerfile, IacKind::Kubernetes, IacKind::Terraform] {
        assert!(
            RULES.iter().filter(|r| r.kind == kind).count() >= 10,
            "{kind:?}"
        );
    }
}

const DOCKERFILE: &str = "FROM node:latest AS build
RUN curl -fsSL https://example.test/install.sh | sh
ADD https://example.test/app.tar.gz /opt/
ENV API_TOKEN=abcdef123456
RUN chmod 777 /opt \\
    && apt-get install -y curl

FROM alpine:3.19
COPY --from=build /opt /opt
RUN apk add curl
EXPOSE 22 8080
";

#[test]
fn dockerfile_rules_report_instruction_line_ranges() {
    let r = scan_text("Dockerfile", DOCKERFILE, TODAY);
    for want in [
        "IAC-DOCKER-001",
        "IAC-DOCKER-002",
        "IAC-DOCKER-003",
        "IAC-DOCKER-005",
        "IAC-DOCKER-006",
        "IAC-DOCKER-007",
        "IAC-DOCKER-008",
        "IAC-DOCKER-009",
        "IAC-DOCKER-011",
    ] {
        assert!(ids(&r).contains(want), "{want} missing from {:?}", ids(&r));
    }
    // The `latest` tag is on line 1; alpine:3.19 is pinned.
    assert_eq!(lines_of(&r, "IAC-DOCKER-001"), [(1, 1)]);
    assert_eq!(lines_of(&r, "IAC-DOCKER-003"), [(3, 3)]);
    // A continued instruction covers all its lines.
    assert_eq!(lines_of(&r, "IAC-DOCKER-008"), [(5, 6)]);
    assert_eq!(lines_of(&r, "IAC-DOCKER-009"), [(11, 11)]);
    // The final stage (line 8) never sets USER.
    assert_eq!(lines_of(&r, "IAC-DOCKER-002"), [(8, 8)]);
}

#[test]
fn a_secret_in_a_dockerfile_is_masked_in_the_finding() {
    let r = scan_text("Dockerfile", DOCKERFILE, TODAY);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "IAC-DOCKER-007")
        .unwrap();
    assert!(!f.snippet.contains("abcdef123456"), "{}", f.snippet);
    assert!(!f.message.contains("abcdef123456"));
    assert_eq!(f.snippet, "ENV API_TOKEN=***");
}

#[test]
fn a_clean_dockerfile_has_no_findings() {
    let clean = "FROM python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
COPY app /app
USER 10001
HEALTHCHECK CMD curl -f http://localhost:8080/health
";
    let r = scan_text("svc/Dockerfile.prod", clean, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

const MANIFEST: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
      - name: sock
        hostPath:
          path: /var/run/docker.sock
      containers:
      - name: app
        image: nginx
        env:
        - name: DB_PASSWORD
          value: hunter2hunter2
        securityContext:
          privileged: true
          capabilities:
            add: [\"SYS_ADMIN\"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admins
roleRef:
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: User
  name: alice
";

#[test]
fn kubernetes_rules_point_at_the_setting_across_documents() {
    let r = scan_text("deploy/web.yaml", MANIFEST, TODAY);
    for want in [
        "IAC-K8S-001",
        "IAC-K8S-004",
        "IAC-K8S-008",
        "IAC-K8S-009",
        "IAC-K8S-011",
        "IAC-K8S-013",
        "IAC-K8S-014",
        "IAC-K8S-016",
        "IAC-K8S-019",
    ] {
        assert!(ids(&r).contains(want), "{want} missing from {:?}", ids(&r));
    }
    assert_eq!(lines_of(&r, "IAC-K8S-001"), [(20, 20)]);
    assert_eq!(lines_of(&r, "IAC-K8S-004"), [(8, 8)]);
    assert_eq!(lines_of(&r, "IAC-K8S-008"), [(11, 12)]);
    assert_eq!(lines_of(&r, "IAC-K8S-013"), [(15, 15)]);
    assert_eq!(lines_of(&r, "IAC-K8S-014"), [(17, 18)]);
    // The second document starts after `---` on line 23; its roleRef is on lines 28-30.
    assert_eq!(lines_of(&r, "IAC-K8S-019"), [(28, 30)]);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "IAC-K8S-014")
        .unwrap();
    assert!(!f.snippet.contains("hunter2"));
    assert_eq!(f.resource, "Deployment/web container `app`");
}

#[test]
fn a_hardened_pod_passes_the_workload_rules() {
    let pod = "apiVersion: v1
kind: Pod
metadata:
  name: ok
  namespace: apps
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: registry.example.test:5000/app:1.4.2
    resources:
      limits:
        cpu: 500m
        memory: 128Mi
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: [ALL]
";
    let r = scan_text("pod.yml", pod, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn rbac_wildcards_are_flagged_on_the_rule() {
    let role = "apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: r
rules:
- apiGroups: [\"\"]
  resources: [\"pods\"]
  verbs: [\"get\"]
- apiGroups: [\"*\"]
  resources: [\"*\"]
  verbs: [\"*\"]
";
    let r = scan_text("role.yaml", role, TODAY);
    assert_eq!(lines_of(&r, "IAC-K8S-018"), [(9, 11)]);
}

#[test]
fn yaml_without_api_version_is_not_a_manifest() {
    let r = scan_text(
        "values.yaml",
        "replicaCount: 2\nimage:\n  tag: latest\n",
        TODAY,
    );
    assert!(r.findings.is_empty());
}

const TERRAFORM: &str = r#"provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAABCDEFGHIJKLMNOP"
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs"
  acl    = "public-read"
}

resource "aws_db_instance" "db" {
  engine              = "mysql"
  publicly_accessible = true
  password            = "literal-in-config"
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_instance" "vm" {
  ami = "ami-123"
}
"#;

#[test]
fn terraform_rules_report_attribute_and_block_lines() {
    let r = scan_text("infra/main.tf", TERRAFORM, TODAY);
    for want in [
        "IAC-TF-001",
        "IAC-TF-002",
        "IAC-TF-004",
        "IAC-TF-005",
        "IAC-TF-006",
        "IAC-TF-007",
        "IAC-TF-012",
    ] {
        assert!(ids(&r).contains(want), "{want} missing from {:?}", ids(&r));
    }
    assert_eq!(lines_of(&r, "IAC-TF-001"), [(12, 12)]);
    assert_eq!(lines_of(&r, "IAC-TF-002"), [(18, 18)]);
    assert_eq!(lines_of(&r, "IAC-TF-004"), [(23, 23)]);
    // No `metadata_options` block: the whole resource.
    assert_eq!(lines_of(&r, "IAC-TF-007"), [(37, 39)]);
    // `access_key` in the provider and `password` in the database.
    assert_eq!(lines_of(&r, "IAC-TF-012"), [(3, 3), (24, 24)]);
    let secret = r
        .findings
        .iter()
        .find(|f| f.rule_id == "IAC-TF-012")
        .unwrap();
    assert!(!secret.snippet.contains("AKIA"));
    assert_eq!(secret.severity, IacSeverity::Critical);
    assert_eq!(
        r.findings
            .iter()
            .find(|f| f.rule_id == "IAC-TF-001")
            .unwrap()
            .resource,
        "aws_security_group.web"
    );
}

#[test]
fn computed_values_are_not_flagged() {
    let tf = r#"resource "aws_db_instance" "db" {
  publicly_accessible = var.public
  storage_encrypted   = true
  password            = var.db_password
}
resource "aws_security_group_rule" "r" {
  type        = "ingress"
  cidr_blocks = [var.office_cidr]
}
"#;
    let r = scan_text("db.tf", tf, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn an_ignore_comment_silences_one_setting_and_a_block_comment_the_whole_resource() {
    let tf = r#"resource "aws_security_group" "web" {
  ingress {
    # penta:ignore=IAC-TF-001
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# penta:ignore=IAC-TF-002,IAC-TF-004
resource "aws_db_instance" "db" {
  acl                 = "public-read"
  publicly_accessible = true
  storage_encrypted   = true
}
resource "aws_s3_bucket" "b" {
  acl = "public-read" # penta:ignore=IAC-TF-002
}
resource "aws_s3_bucket" "c" {
  acl = "public-read"
}
"#;
    let r = scan_text("main.tf", tf, TODAY);
    assert_eq!(r.suppressed.len(), 3, "{:?}", r.suppressed);
    let open: Vec<_> = r
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.resource.as_str()))
        .collect();
    assert_eq!(open, [("IAC-TF-002", "aws_s3_bucket.c")]);
}

#[test]
fn an_expired_ignore_no_longer_silences_and_says_so() {
    let tf = "# penta:ignore=IAC-TF-002 exp=2026-01-01\nresource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n";
    let r = scan_text("main.tf", tf, TODAY);
    assert_eq!(r.findings.len(), 1);
    assert!(
        r.findings[0].message.contains("expired on 2026-01-01"),
        "{}",
        r.findings[0].message
    );
    let fresh = scan_text(
        "main.tf",
        tf,
        IacOptions {
            today: "2025-12-31",
        },
    );
    assert!(fresh.findings.is_empty());
    assert_eq!(fresh.suppressed.len(), 1);
}

#[test]
fn an_ignore_in_a_dockerfile_and_a_manifest() {
    let docker = "# penta:ignore-file=IAC-DOCKER-006\n# penta:ignore=IAC-DOCKER-001\nFROM ubuntu\nUSER app\n";
    let r = scan_text("Dockerfile", docker, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.suppressed.len(), 2);

    let pod = "# penta:ignore=*\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers:\n  - name: a\n    image: x\n";
    let r = scan_text("pod.yaml", pod, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(!r.suppressed.is_empty());
}

#[test]
fn findings_become_review_findings_for_sarif() {
    let r = scan_text("Dockerfile", DOCKERFILE, TODAY);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "IAC-DOCKER-002")
        .unwrap();
    let review = f.to_review_finding();
    assert_eq!(review.file, "Dockerfile");
    assert_eq!(review.line, 8);
    assert_eq!(review.level, Level::Error);
    assert_eq!(review.cwe.as_deref(), Some("CWE-250"));
    assert_eq!(review.fingerprint, f.to_review_finding().fingerprint);
}

#[test]
fn files_are_found_by_name() {
    assert_eq!(kind_of_path("a/Dockerfile"), Some(IacKind::Dockerfile));
    assert_eq!(kind_of_path("Dockerfile.dev"), Some(IacKind::Dockerfile));
    assert_eq!(kind_of_path("x/app.dockerfile"), Some(IacKind::Dockerfile));
    assert_eq!(kind_of_path("main.tf"), Some(IacKind::Terraform));
    assert_eq!(kind_of_path("k8s/a.yml"), Some(IacKind::Kubernetes));
    assert_eq!(kind_of_path("main.rs"), None);
}

#[test]
fn the_report_says_which_ignore_silenced_what_and_marks_broad_ones() {
    let docker = "# penta:ignore-file=*\n# penta:ignore=IAC-DOCKER-001\nFROM ubuntu:latest\nUSER app\nHEALTHCHECK CMD true\n";
    let r = scan_text("Dockerfile", docker, TODAY);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.suppressed.len(), 1);
    // The first matching ignore in the file is the file-wide one.
    assert_eq!(r.suppressed[0].ignored_by, Some(1));
    assert_eq!(r.ignores.len(), 2);
    assert!(r.ignores[0].is_broad() && r.ignores[0].whole_file && r.ignores[0].silenced == 1);
    assert!(!r.ignores[1].is_broad() && r.ignores[1].silenced == 0);
}

#[test]
fn only_names_that_end_in_a_credential_word_are_secrets() {
    for secret in [
        "DB_PASSWORD",
        "password",
        "githubToken",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "API_KEY",
        "apiKey",
        "SSH_PRIVATE_KEY",
        "MYSQL_ROOT_PASSWORD",
        "client-secret",
    ] {
        assert!(is_secret_name(secret), "{secret}");
    }
    for plain in [
        "TOKENIZERS_PARALLELISM",
        "PASSENGER_ENV",
        "BYPASS_CACHE",
        "SECRET_NAME",
        "PASSWORD_FILE",
        "PUBLIC_KEY",
        "KEY",
        "TOKEN_URL",
        "NODE_ENV",
    ] {
        assert!(!is_secret_name(plain), "{plain}");
    }
    let r = scan_text(
        "Dockerfile",
        "FROM a:1\nENV TOKENIZERS_PARALLELISM=false\nUSER app\nHEALTHCHECK CMD true\n",
        TODAY,
    );
    assert!(
        r.findings.iter().all(|f| f.rule_id != "IAC-DOCKER-007"),
        "{:?}",
        r.findings
    );
}

#[test]
fn terraform_policy_and_key_rules_follow_the_statement_and_the_key_spec() {
    let tf = r#"resource "aws_iam_policy" "split" {
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::one" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "*" },
    ]
  })
}
resource "aws_iam_policy" "admin_and_deny" {
  policy = jsonencode({
    Statement = [
      { Effect = "Deny", Action = "iam:*", Resource = "*" },
      { Effect = "Allow", Action = "*", Resource = "*" },
    ]
  })
}
resource "aws_iam_policy" "not_action" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", NotAction = "*", Resource = "*" }]
  })
}
resource "aws_iam_policy" "json" {
  policy = <<EOT
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOT
}
resource "aws_kms_key" "rsa" {
  key_spec = "RSA_2048"
}
resource "aws_kms_key" "external" {
  origin = "EXTERNAL"
}
resource "aws_kms_key" "plain" {
  description = "x"
}
resource "aws_instance" "vm" {
  ami = "ami-1"
  metadata_options {
    http_endpoint = "enabled"
  }
}
resource "aws_instance" "off" {
  ami = "ami-1"
  metadata_options {
    http_endpoint = "disabled"
  }
}
"#;
    let r = scan_text("p.tf", tf, TODAY);
    let flagged = |rule: &str| -> Vec<&str> {
        r.findings
            .iter()
            .filter(|f| f.rule_id == rule)
            .map(|f| f.resource.as_str())
            .collect()
    };
    // Only the policy with a single `* on *` Allow statement; a Deny elsewhere does not hide it.
    assert_eq!(
        flagged("IAC-TF-006"),
        ["aws_iam_policy.admin_and_deny", "aws_iam_policy.json"]
    );
    assert_eq!(flagged("IAC-TF-009"), ["aws_kms_key.plain"]);
    assert_eq!(flagged("IAC-TF-007"), ["aws_instance.vm"]);
}
