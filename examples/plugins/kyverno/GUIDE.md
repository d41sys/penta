# Plugin Guide: `kyverno`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Infra, AD & Cloud Suite)  
**Risk:** Passive (offline Kubernetes admission policy dry-run and manifest validation; `passive_only_lock` safe)

## What It Does
`kyverno` runs the Kyverno CLI inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to dry-run Kubernetes `ClusterPolicy` and `Policy` rules against exported workload manifests and verify Pod Security Standards, RBAC hygiene, and image provenance controls without touching a live API server. Mapped to **CIS Kubernetes Benchmarks** and **NIST SP 800-207 (ZTA)**.

## When to Use
- Auditing Kubernetes Deployment, DaemonSet, Ingress, and RBAC YAML manifests offline against Pod Security Standards (`restricted`/`baseline`).
- Running Kyverno policy unit-test suites before rolling admission webhooks out to production clusters.
- Generating PolicyReport JSON evidence during `cloud-k8s-iac` assessments with `passive_only_lock` active.

## Common Flags
| Flag | Meaning |
|---|---|
| `apply --resource <path>` | Evaluate Kyverno policies against local Kubernetes YAML manifest files or directories |
| `--policy-report` | Emit a standardized Kubernetes `PolicyReport` summary of pass/fail/warn results |
| `--output-format json` | Format evaluation or test results as structured JSON for Penta Findings ingestion |
| `test <dir>` | Execute `kyverno-test.yaml` policy test suites offline |
| `-- <policy/test_path>` | End option parsing before passing positional workspace policy paths |

## Safety Notes
- **Zero cluster mutation:** Runs strictly offline with `network: none` and `filesystem: workspace_ro`; never connects to `kube-apiserver` or mutates live cluster objects.
- **Argument boundary separation:** Uses `--` before positional workspace paths to prevent untrusted filenames from being parsed as CLI flags.

## Scoped Example
```bash
# Dry-run Kyverno admission policies against local workload manifests offline
kyverno apply --resource /workspace/k8s/manifests --policy-report --output-format json -- /workspace/policies/kyverno

# Execute Kyverno policy unit tests offline
kyverno test --output-format json -- /workspace/policies/kyverno-tests
```
