# Plugin Guide: `syft`

**Tier:** 1 (single Go binary, no Docker needed · AppSec & Supply Chain Suite)
**Risk:** Passive (reads files; makes no network calls)

## What It Does
`syft` catalogues the packages in a directory and writes a software bill of materials. Penta ingests the **CycloneDX 1.6** document: every component becomes a package asset (id is its package URL) and every `dependencies` entry becomes a `depends_on` edge. The SPDX document is kept as an artifact only.

## When to Use
- To inventory what a repository ships before matching it against advisories (`osv-scanner`, `trivy`).
- To keep an SBOM as an evidence artifact.

## Common Flags
| Parameter | Meaning |
|---|---|
| `source` | What to catalogue, written the way syft reads it, for example `dir:/work/app`. |

## Output
`sbom.cdx.json` (CycloneDX 1.6, ingested) and `sbom.spdx.json` (SPDX, artifact). The CycloneDX output is checked in the test suite against the official 1.6 JSON schema.

## Scoped Example
Run `sbom_dir` with `source=dir:/work/app`.

```text
sbom_dir source=dir:/work/app
```

## Notes
Only `dir:` and file sources are meant here; scan a container image with `trivy`.
