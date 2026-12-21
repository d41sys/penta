# Binary & Firmware Triage

## Objective
Decide where a binary deserves a closer look, without running it against anything out of scope.

## Checklist
1. Record format, architecture and exploit mitigations (PIE, NX, RELRO, stack canaries).
2. Look for hard-coded credentials, keys and update URLs in strings.
3. List risky imports (unbounded copies, format strings, command execution).
4. Record each result in the Coverage Ledger and keep unconfirmed leads as open hypotheses.

## Penta tools
- plugin `binwalk`, action `scan_signatures`: identify embedded content.
- plugin `ghidra`, action `audit_imports`: list risky imports.
- plugin `floss`, action `extract_strings`: recover strings.
- plugin `capa`, action `detect_capabilities`: summarize capabilities.
- plugin `yara-x`, action `scan_artifact`: match rules.
