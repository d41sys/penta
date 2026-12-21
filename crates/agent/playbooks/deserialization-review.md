# Insecure Deserialization Review

## Objective
Locate deserialization of attacker-influenced data and judge whether a gadget chain could be reached (CWE-502).

## Checklist
1. Search the code for the sinks of the language: Java object streams and XML decoders, Python pickle and unsafe YAML loaders, PHP unserialize, .NET binary and type-name-handling formatters, Ruby Marshal and unsafe YAML.
2. Trace the bytes back to the request: cookies, hidden form fields, message queue bodies, cache entries, uploaded files and JWT-like custom tokens.
3. Recognize serialized data in traffic by its magic bytes or prefixes (base64 of a stream header, a type name field).
4. Check for mitigations: allow-lists of classes, signed or encrypted payloads with a secret the attacker lacks, safe loaders.
5. List the dependencies on the classpath and check them against known gadget-bearing versions.
6. Prove reachability with a harmless, out-of-band probe such as a DNS lookup, never a command that changes state.
7. Report the sink, the input path, the missing control, and the fix: use data-only formats and verify signatures before parsing.

## Penta tools
- `code_review`: taint analysis for deserialization sinks.
- `read_repo_file`: read the surrounding code of each sink.
- plugin `opengrep`, action `scan_repo`: language-specific deserialization rules.
- plugin `osv-scanner`, action `scan`: find libraries with known gadget advisories.
- `oast_create_payload`: out-of-band proof of reachability.
