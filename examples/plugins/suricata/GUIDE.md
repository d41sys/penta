# Plugin Guide: `suricata`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (offline PCAP inspection and IDS rule testing; `passive_only_lock` safe)

## What It Does
`suricata` runs Suricata 7 inside a zero-network, read-only Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to dissect offline PCAP/PCAPNG captures (including IT and OT/ICS protocols), emit structured EVE JSON metadata and alerts, and validate custom IDS signature sets without opening raw host sockets.

## Image Provenance
The container image is third-party, not published by the Suricata project: `jasonish/suricata` 7.0.8, maintained by a Suricata developer and pinned by the digest of the 7.0.8 multi-arch index. Review the pin before bumping it. The image keeps `/etc/suricata` readable by uid 994 only, so the manifest runs the container as `994:994` (`runtime.container.user`); root cannot read it once `--cap-drop=ALL` removes its override. Even so, the plugin ships a minimal `suricata.yaml` (alerts, HTTP, DNS and TLS to `eve.json`) and every action passes it with `-c`.

## When to Use
- Auditing captured OT/ICS or enterprise PCAP traffic under NIST SP 800-82 passive-only constraints.
- Verifying that newly authored Suricata IDS signatures compile cleanly and trigger accurately on recorded traffic captures.
- Extracting HTTP, TLS, DNS, SMB, and Modbus/DNP3 protocol metadata into EVE JSONL for DFIR correlation.

## Common Flags
| Flag | Meaning |
|---|---|
| `-r <pcap>` | Read packets offline from a `.pcap` or `.pcapng` capture file in `/workspace` |
| `-S <rules>` | Load only the specified Suricata rules file for deterministic signature testing |
| `-l <dir>` | Write `eve.json` and engine logs into `/out`, the run directory |
| `-k none` | Ignore TCP/UDP checksum offload artifacts common in SPAN/TAP packet captures |
| `-T` | Run configuration and signature self-test mode without reading live interfaces |

## Safety Notes
- **Zero packet emission:** Executes with `--cap-drop=ALL`, `network: none`, and `filesystem: workspace_ro`; cannot bind live NICs, sniff host traffic, or inject packets.
- **NIST SP 800-82 compliant:** Safe for passive-only OT/ICS forensic workflows when `passive_only_lock` is enabled.

## Scoped Example
```bash
# Validate a custom Suricata ruleset offline
suricata -T -S /workspace/detections/suricata/ot.rules -l /out

# Analyze a captured PCAP file against a ruleset and write EVE JSON logs to the run directory
suricata -r /workspace/captures/plant-span.pcap -S /workspace/detections/suricata/ot.rules -l /out -k none
```
