# gRPC Service Security Review

## Objective
Find unauthenticated or over-permissive methods in gRPC services, which are easy to hide from web-focused scans (CWE-306, CWE-862).

## Checklist
1. Find the endpoints: HTTP/2 ports on in-scope hosts, `application/grpc` content type, and gRPC-Web gateways.
2. Enumerate methods: server reflection if enabled, otherwise protocol definitions found in the repository, client code or mobile app.
3. Call every method without credentials and with a low-privilege token; the status code `UNAUTHENTICATED` or `PERMISSION_DENIED` must come from the server for each.
4. Check object-level access: change identifiers in request messages to another user's.
5. Check input handling: oversized messages, deeply nested messages, unexpected enum values and missing required fields; look for panics and stack traces in status details.
6. Check transport: TLS on every listener, mutual TLS where services are internal, and metadata headers that are trusted without verification.
7. Check the gateway: a gRPC-Web or JSON transcoding layer that applies different authorization than the native service.

## Penta tools
- plugin `nmap`, action `service_scan`: find HTTP/2 and gRPC listeners.
- plugin `httpx`, action `probe_origin`: probe an origin's protocol and TLS details.
- `tls_grade`: grade the transport configuration of a listener.
- `http_request`: send gRPC-Web or transcoded JSON requests when a gateway exists.
- `record_coverage`: record each method and the roles it was tried under.
