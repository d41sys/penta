# Plugin Guide: `amass`

**Tier:** 1 (single Go binary, no Docker needed · App & Web Suite)
**Risk:** Passive (passive sources only; nothing is sent to the target's own hosts)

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
Release 4.2.0 is pinned because later major releases changed the command line. Passive mode is the default in this release; the deprecated `-passive` flag is not used. Output beyond 2,000 records is cut and marked with a coverage entry.
