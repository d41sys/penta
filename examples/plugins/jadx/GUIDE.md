# Plugin Guide: `jadx`

**Tier:** 1 (Offline Single-Tool CLI · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (read-only static decompilation)

## What It Does
`jadx` unpacks `AndroidManifest.xml`, compiled resources, and DEX bytecode into readable Java and Kotlin sources so Penta's white-box route extractor and 3-stage `SecretScanner` can audit mobile API endpoints, deep links, and hardcoded keys. Mapped to **OWASP MASVS v2.1** (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-NETWORK`).

## When to Use
- At the start of an Android APK security review before instrumenting runtime traffic.
- When correlating mobile client API calls with server-side endpoints captured in Penta's HTTP History.

## Common Flags
| Flag | Meaning |
|---|---|
| `-d <out_dir>` | Output directory for decompiled Java/Kotlin sources and resources |
| `--deobf` | Enable basic identifier deobfuscation for minified packages |
| `--no-res` | Skip resource decoding when you only need DEX bytecode |
| `--threads-count <n>` | Limit worker threads for predictable CPU usage |

## Scoped Example
```bash
jadx -d ./workspace/mobile-src ./workspace/artifacts/target-app.apk
```
