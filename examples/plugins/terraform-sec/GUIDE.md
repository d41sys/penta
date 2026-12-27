# Plugin Guide: `terraform-sec`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Infra, AD & Cloud Suite)  
**Risk:** Passive (offline Terraform HCL static security analysis; `passive_only_lock` safe)

## What It Does
`terraform-sec` runs static Terraform HCL auditing inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to detect over-privileged cloud IAM policies, public storage buckets, unencrypted data stores, permissive security groups, and missing audit logs across AWS, Azure, and GCP modules. Emits OASIS SARIF 2.1.0 and structured JSON for Penta Findings ingestion. Mapped to **CIS Cloud Foundations Benchmarks**, **NIST SP 800-207 (ZTA)**, and **SOC 2**.

## Image Provenance
The container image is Aqua Security's own, `aquasec/tfsec` tag `v1.28.1`, pinned by the digest of its multi-arch index. Aqua has folded tfsec into Trivy; the image still pulls and runs. Review the pin before bumping it.

## When to Use
- Reviewing Terraform infrastructure repositories during `cloud-k8s-iac` assessments before provisioning cloud resources.
- Generating offline SARIF 2.1.0 evidence for continuous control-drift snapshots and compliance scorecards.
- Auditing sensitive IaC repositories in air-gapped or `passive_only_lock` workspaces without downloading remote Terraform modules.

## Common Flags
| Flag | Meaning |
|---|---|
| `--format sarif` | Emit OASIS SARIF 2.1.0 findings for direct Penta Findings ingestion |
| `--format json` | Emit detailed JSON rule matches with severity, resource, and line numbers |
| `--no-module-downloads` | Prevent remote Terraform registry fetches so scans stay strictly offline |
| `--soft-fail` | Return structured findings cleanly without aborting automation pipelines |
| `-- <repo_path>` | End option parsing before passing the local Terraform directory path |

## Safety Notes
- **Strictly offline static analysis:** Executes with `network: none`, `filesystem: workspace_ro`, and `--no-module-downloads`; never invokes `terraform apply`, never touches remote state, and never queries cloud provider APIs.
- **Argument boundary separation:** Uses `--` before positional workspace paths to prevent untrusted directory names from being parsed as CLI flags.

## Scoped Example
```bash
# Audit local Terraform HCL modules offline and emit SARIF 2.1.0
tfsec --format sarif --no-module-downloads --soft-fail -- /workspace/infra/terraform

# Audit local Terraform HCL modules offline with JSON output
tfsec --format json --no-module-downloads --soft-fail -- /workspace/infra/terraform
```
