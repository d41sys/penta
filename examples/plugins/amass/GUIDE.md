# Plugin Guide: `amass`

**Tier:** 1 (single Go binary, no Docker needed · App & Web Suite)
**Risk:** Passive (public data sources plus DNS lookups; no brute forcing and no traffic to the target's services)

## What It Does
`amass enum` collects names and DNS records for a domain from public sources. Penta ingests the output as **unreviewed host and address assets** with their relations (`a_record`, `ns_record`, `cname_record` and so on) as graph edges. Netblocks, ASNs and organisations are not turned into hosts. Nothing it finds is added to scope.

## When to Use
- To map how a domain's names point at addresses and name servers.
- Together with `subfinder`: names from both land on the same graph.

## Common Flags
| Parameter | Meaning |
|---|---|
| `domain` | The domain to enumerate. It must already be in scope. |
| `minutes` | Stop after this many minutes. |

## Output
`amass.txt` holds the relation lines amass prints, for example `example.com (FQDN) --> ns_record --> a.iana-servers.net (FQDN)`. The enumeration database is written to `amass-db` inside the run folder.

## Scoped Example
Run `enumerate` with `domain=example.com`, `minutes=2`.

```text
enumerate domain=example.com minutes=2
```

## Notes
Release 4.2.0 is pinned because later major releases changed the command line. Run live against `example.com` (without `-passive`), `enum -dir <dir> -nocolor` wrote `amass.txt` and its database inside the given folder and left the home directory untouched. The plugin adds `-passive`, so names come from public data sources over HTTPS, which the policy proxy carries. Name resolution uses UDP DNS, which a proxy cannot carry: under proxy-only networking expect names without address records. This proxy-only run was not exercised live. Output beyond 2,000 records is cut and marked with a coverage entry.
