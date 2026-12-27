# Plugin Guide: `opa`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Infra, AD & Cloud Suite)  
**Risk:** Passive (offline Rego policy-as-code evaluation and compliance linting; `passive_only_lock` safe)

## What It Does
`opa` runs Open Policy Agent inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to evaluate Rego compliance rules against Terraform plan JSON, Kubernetes manifests, IAM snapshots, and SaaS posture exports (SSPM) without contacting live cloud control planes. Mapped to **NIST SP 800-207 (ZTA)**, **SOC 2**, and **ISO 27001** Policy-as-Code workflows.

## Image Provenance
The container image is the Open Policy Agent project's own, `openpolicyagent/opa` tag `1.2.0-static`, pinned by the digest of its multi-arch index. The image holds one static binary at `/opa`. Review the pin before bumping it.

## When to Use
- Auditing exported cloud IAM, Okta/Entra ID/GitHub Org SSPM snapshots, or Terraform plan JSON against custom Rego guardrails.
- Validating Rego policy bundles in strict mode before gating CI/CD deployments or GRC compliance baselines.
- Running deterministic read-only policy checks when `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `eval --data <path>` | Load Rego policy files or bundle directory from the read-only workspace |
| `--input <path>` | Supply the JSON or YAML configuration snapshot to evaluate |
| `--format json` | Emit structured JSON evaluation results for Penta Findings ingestion |
| `check --strict` | Enforce strict Rego compilation, unused-variable, and type checks |
| `-- <query/path>` | End option parsing before passing the Rego query or policy path |

## Safety Notes
- **Strictly offline evaluation:** Executes with `network: none` and `filesystem: workspace_ro`; never fetches remote bundles or queries external metadata endpoints.
- **Argument boundary separation:** Uses `--` before positional queries and paths so untrusted filenames or expressions cannot be parsed as CLI flags.

## Scoped Example
```bash
# Evaluate a Rego cloud guardrail bundle against a Terraform plan snapshot offline
opa eval --format json --data /workspace/policies/cloud --input /workspace/tfplan.json -- data.cloud.deny

# Lint Rego policies with strict compilation checks
opa check --strict --format json -- /workspace/policies/cloud
```
