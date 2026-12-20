# Memory & Artifact Forensics Triage

## Objective
Decide quickly what happened on a host or what a sample does, working on copies in a confined folder (incident response).

## Checklist
1. Record hashes and acquisition details for the image or sample before anything else.
2. List processes and their parents, command lines and loaded modules; look for unexpected parents, masquerading names and injected regions.
3. List network connections and listening sockets; tie them to processes.
4. Look for persistence: services, scheduled tasks, autoruns and startup entries.
5. Match files and memory regions against rules; recover strings and decode obfuscated ones.
6. Summarize capabilities of a sample, then build a timeline of the events found.
7. State confidence per conclusion and what evidence would settle each doubt.

## Penta tools
- plugin `volatility`, action `run_plugin`: run an analysis plugin over a memory image.
- plugin `volatility`, action `build_timeline`: build a timeline.
- plugin `yara-x`, action `scan_artifact`: scan files with rules.
- plugin `capa`, action `detect_capabilities`: list the capabilities of a sample.
- plugin `floss`, action `extract_strings`: recover plain and obfuscated strings.
