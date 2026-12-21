# External Exposure & Subdomain Takeover Review

## Objective
Map the externally visible surface and find names that point to resources nobody controls (CWE-1230).

## Checklist
1. Enumerate names passively from certificate logs and public data, inside the scope's domains only.
2. Resolve every name; flag records that point to deprovisioned cloud resources, unclaimed storage or hosting services, and expired domains.
3. Probe live hosts for status, title, technology and certificate names; group by owner and function.
4. Check forgotten services: staging and test hosts, admin panels, monitoring, old versions, directory listings.
5. For a dangling record, prove the claimability by reading the provider's error fingerprint; do not claim the resource without explicit approval.
6. Check cookies scoped to the parent domain, which make a takeover more serious.
7. Add every confirmed host to the asset graph.

## Penta tools
- plugin `subfinder` or `amass`, action `enumerate`: passive name enumeration.
- plugin `httpx`, action `probe_origin`: probe each name.
- plugin `nmap`, action `service_scan`: fingerprint non-web services.
- plugin `nuclei`, action `scan_templates`: takeover and exposure templates.
- `list_assets`: review what is already known.
