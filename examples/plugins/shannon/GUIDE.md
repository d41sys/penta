# Plugin Guide: `shannon`

**Tier:** 3 (host process · OS sandbox off because Shannon drives Docker · direct network)
**Risk:** Active (sends real attack traffic to the target)
**Licence:** AGPL-3.0 (copyleft). Penta shows a warning before you install it.
**Source:** the npm package `@keygraph/shannon`, pinned to version 3.7.0 ([KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon))

## What It Does
Shannon is an autonomous AI pentester. Given a web app's URL and its source code, it plans attacks, runs them from its own Docker workers and reports only the exploits it could prove.

- **start** runs an assessment. It can take an hour or more; the run keeps going while you use other panes, and you can follow its output or cancel it from the Runs page. When it ends, its deliverables are copied to `out/` in the run folder: SARIF findings go to Findings, Markdown and PDF reports stay with the run.
- **stop** stops Shannon's workers.

## When to Use
- A white-box test of a web app you are authorised to attack, when you have its source code.

You need Docker running and Node.js 22 or newer (Penta checks both before the first run), and an Anthropic or OpenAI API key in the Extensions vault. Keys are passed to Shannon as environment variables and are never shown or logged.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <url>` | Base URL of the app under test (must be in scope) |
| `-r <path>` | The app's source code |
| `-w <name>` | Shannon workspace name, to resume a run |
| `-o <dir>` | Where deliverables are copied when the run ends |

## Safety Notes
- Only test apps you are authorised to test. The target URL is checked against your scope before the run starts.
- Shannon talks to the target directly, not through the Penta proxy, so its traffic does not appear in History.

## Scoped Example
```bash
npx --yes @keygraph/shannon@3.7.0 start -u https://staging.shop.test/ -r /src/shop -o out
```
