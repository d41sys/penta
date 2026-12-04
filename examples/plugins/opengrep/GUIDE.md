# Plugin Guide: `opengrep`

**Tier:** 1 (Single Binary · Offline · No Docker needed)  
**Risk:** Passive (read-only local static analysis)

## What is it?
`opengrep` scans source code locally using semantic pattern rules to spot SQL injection sinks, missing auth middleware, and unsafe deserialization—ideal for **grey-box** testing where you have both source code and a live app.

## Try It Yourself
```bash
opengrep scan --json ./target-repo
```
