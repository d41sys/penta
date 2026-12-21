# Firmware Extraction & Analysis

## Objective
Understand what a device image contains and where it can be attacked, working only on images you may analyze, offline (CWE-798, CWE-494).

## Checklist
1. Identify the image: signatures, compression and filesystem layout; record the hash.
2. Extract confined to a work folder, then list the filesystem: init scripts, services started at boot, web roots, configuration and key files.
3. Search for hard-coded credentials, private keys, certificates, default accounts and debug backdoors.
4. Inspect update logic: is an image verified with a signature before it is flashed, over what channel is it fetched, and can a downgrade happen?
5. Review network services and their versions against known vulnerabilities; list the web handlers and command-execution helpers.
6. Triage the main binaries for mitigations and risky imports; emulate a service in user mode only to confirm a lead.
7. Record each finding with the file path inside the image.

## Penta tools
- plugin `binwalk`, action `scan_signatures`: identify embedded files and filesystems.
- plugin `binwalk`, action `extract_confined`: unpack into a confined folder.
- plugin `ghidra`, action `audit_imports`: risky imports of a binary.
- plugin `qemu`, action `emulate_user_mode`: run a single binary in user mode.
- plugin `yara-x`, action `scan_artifact`: match rules over extracted files.
- `secret_scan`: find credentials in the extracted tree.
