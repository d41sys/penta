# Plugin Guide: `osv-scanner`

**Tier:** 1 (single Go binary, no Docker needed · AppSec & Supply Chain Suite)
**Risk:** Passive (reads lockfiles; the online scan sends package names and versions to the public advisory service)

## What It Does
`osv-scanner` matches the packages in lockfiles and manifests against the OSV advisory database. Penta ingests each advisory as a **finding** whose rule is the advisory id (for example `GHSA-…`), with the CVE aliases, the fixed version and a severity taken from the advisory group's score. Reports of malicious packages (`MAL-…`) are always critical. A package in a distro ecosystem whose installed version already includes the fix is kept at info as patched by backport.

## When to Use
- To check a repository's dependency tree before or during a code review.
- Offline, on a machine that must not send data out: download the databases once, then scan.

## Actions
| Action | Meaning |
|---|---|
| `scan` | Online scan of the `path` tree. |
| `download_offline_db` | Fetch the advisory databases for the ecosystems found under `path`. |
| `scan_offline` | Scan using the downloaded databases only. |

## Output
`osv.json` in the run folder, the tool's JSON report. Findings deduplicate across runs by package, version and advisory.

## Common Flags
The run form lists each parameter of the action with its type.

## Scoped Example
Run `scan` with `path=/work/app`.

```text
scan path=/work/app
```

## Notes
The online scan needs the network egress the plugin declares (`proxy_required`), so the workspace proxy must allow the advisory service.
