# Plugin Guide: `subfinder`

**Tier:** 1 (single Go binary, no Docker needed · App & Web Suite)
**Risk:** Passive (asks public data sources such as certificate logs; sends nothing to the target)

## What It Does
`subfinder` lists subdomains of a domain you name. Every name it returns becomes a **host asset marked unreviewed** in the asset graph. A discovered name is never added to the scope allowlist: scope stays what you set, and an active tool refuses a name you have not added yourself.

## When to Use
- At the start of an engagement to see what hangs off a domain you are authorized to test.
- Before choosing which hosts to add to scope.

## Common Flags
| Parameter | Meaning |
|---|---|
| `domain` | The domain to enumerate. It must already be in scope. |

## Output
`subfinder.jsonl` in the run folder, one JSON object per line (`host`, `input`, `source`). A large domain can return tens of thousands of names; Penta keeps the first 2,000 per run and shows a "truncated" coverage entry when it cuts the list.

## Scoped Example
Run `enumerate` with `domain=example.com`. Open Assets afterwards and review the new hosts.

```text
enumerate domain=example.com
```

## Notes
Some sources need API keys in subfinder's own provider config; without keys it uses the free sources only.
