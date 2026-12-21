# HTTP Request Smuggling & Desync Review

## Objective
Detect whether two HTTP parsers in a chain read request boundaries differently, so one user's request can be glued to another's (CWE-444).

## Checklist
1. Map the chain: CDN, load balancer, reverse proxy, application server, from response headers and error pages; note HTTP/2 to HTTP/1.1 downgrades.
2. Run the timing-based desync probe first; it sends no complete poisoned request and is the safe way to find a candidate.
3. Check each framing variant: conflicting `Content-Length` and `Transfer-Encoding`, obfuscated `Transfer-Encoding` values, duplicate length headers, and HTTP/2 requests carrying length headers or forbidden characters in header values.
4. Treat a positive probe as a hypothesis. Confirm on a path and with a header only you use, never with a request that could reach another user's connection.
5. State the impact in terms the chain allows: request capture, bypass of a front-end control, response queue poisoning, cache poisoning.
6. Record what was not tested, in particular anything that would touch shared connections, as an open item.

## Penta tools
- `desync_probe`: timing-based desync detection against a URL list.
- `http_request`: send the confirming request with your own marker header.
- `verify_poc`: record the confirmed behavior with its evidence.
- `search_traffic`: compare responses across the chain's hops.
