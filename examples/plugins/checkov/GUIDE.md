# Plugin Guide: `checkov`

**Tier:** 3 (runs the `checkov` program installed on this machine · Infra, AD & Cloud Suite)
**Risk:** Passive (reads the directory you give it; nothing is changed or deployed)

## What It Does
`checkov` checks Terraform, CloudFormation, Kubernetes manifests, Helm charts and Dockerfiles against built-in policies. Penta ingests every **failed** check as a finding whose rule is the check id (`CKV_AWS_24`), with the resource, file and line range in the summary. Passed checks are counted in a coverage entry, not stored one by one. A check without a severity (the free edition does not set one) is ingested as medium.

## When to Use
- To review Terraform, CloudFormation, Kubernetes and Docker files in a repository before deployment.
- To list failed policy checks with their ids for triage.

## Install
No release binary exists for this tool. Install it with `pip install checkov` (Python 3.9 or newer); Penta then runs the `checkov` found on the search path.

## Common Flags
| Parameter | Meaning |
|---|---|
| `path` | Directory to scan. |

## Output
`checkov-out/results_json.json` in the run folder. A scan of several frameworks writes a list of reports; Penta ingests all of them.

## Scoped Example
Run `scan_dir` with `path=/work/infra`.

```text
scan_dir path=/work/infra
```

## Notes
`--soft-fail` keeps the exit code at zero when checks fail, so a run with findings still counts as a successful run.
