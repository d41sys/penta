# API Surface & Endpoint Review

## Objective
Document every authorized host, route, HTTP method, and authentication requirement before deeper testing.

## Checklist
1. Confirm workspace scope allowlist and Noise Profile (`quiet` or `balanced`).
2. Record baseline requests through the local MITM proxy and verify Asset Graph nodes.
3. Inspect response headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `CORS`) in HTTP History.
4. Log tested routes and negative outcomes in the Coverage Ledger.

## Penta tools
- `http_request`: probe routes and record responses.
- `list_assets`: review the asset graph.
- `search_traffic`: find routes in captured traffic.
- plugin `httpx`, action `probe_origin`: probe each origin.
- `record_coverage`: record each tested route.
