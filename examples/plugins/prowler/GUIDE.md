# Plugin Guide: `prowler`

**Tier:** 3 (runs the `prowler` program installed on this machine · Infra, AD & Cloud Suite)
**Risk:** Passive (read-only API calls to the cloud provider with an audit identity)

## What It Does
`prowler` checks a cloud account against posture and compliance rules. Penta ingests the OCSF JSON report: each **FAIL** becomes a finding whose rule is the check id (`accessanalyzer_enabled`), with the resource, the account, the remediation text and the compliance controls it maps to (for example `CIS-1.5: 1.20`) in the summary. The resource becomes a cloud asset. PASS results are counted in a coverage entry; MANUAL results are not findings.

## Install
`pip install prowler` (Python 3.9 or newer). Penta runs the `prowler` found on the search path.

## Credentials
Store them in the vault under the names the manifest lists (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, or the `AZURE_*` set). Use a read-only audit identity. Nothing else from your environment reaches the tool. For GCP prowler uses its own default credentials.

## Parameters
| Parameter | Meaning |
|---|---|
| `provider` | `aws`, `azure` or `gcp`. |
| `sp_env_auth` | Azure: sign in with the service principal variables. |

## Output
`prowler-out/prowler.ocsf.json` in the run folder.

## Scope
Cloud accounts are not hosts, so the scope allowlist cannot name one; the run needs your approval and you pick the account by the credentials you store. The tool's network mode is `direct` because the provider endpoints are many and change.

## Scoped Example
Run `scan` with `provider=aws`.
