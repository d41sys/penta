# XML External Entity Review

## Objective
Find XML parsers that resolve external entities or expand entities without limit (CWE-611, CWE-776).

## Checklist
1. Find XML inputs: SOAP and REST bodies that accept XML, SAML, RSS and sitemap import, Office and SVG uploads, configuration import, PDF and image conversion.
2. Switch content types: a JSON endpoint may also accept `application/xml` and parse it.
3. Prove entity processing with an out-of-band reference first; that shows the parser fetches external resources without reading anything.
4. If the engagement allows local reads, request a single harmless file and stop at proof; try a parameter-entity form for blind cases.
5. Check entity expansion limits with a small nested definition, never a large one.
6. Check XInclude and stylesheet processing in the same parser.
7. Fix: disable DTDs and external entities in the parser configuration; do not rely on input filtering.

## Penta tools
- `oast_create_payload`: create an address for an entity reference to fetch.
- `oast_poll`: read the callback.
- `http_request`: send XML bodies and switched content types.
- `code_review`: find unsafe parser configuration in the source.
- `verify_poc`: record the proof.
