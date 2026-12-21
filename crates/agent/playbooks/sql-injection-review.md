# SQL & NoSQL Injection Review

## Objective
Find queries built from user input in relational and document databases (CWE-89, CWE-943).

## Checklist
1. List every input that can reach a database: query and path parameters, JSON fields, headers, cookies, sort and filter parameters, search boxes.
2. Differential tests: a quote, a comment marker and a boolean pair that changes the result without errors; compare status, length and timing.
3. Document databases: operator objects in JSON (`$ne`, `$gt`, `$where`) where a string was expected.
4. Second-order cases: a value stored safely and used later in a query by another feature.
5. Confirm with a read-only technique and stop at the proof; do not dump tables. The tool-driven scan is bounded by the engagement and asks first when it sends many requests.
6. In source, search for string concatenation and formatting into query text; parameterized calls are the fix, with allow-lists for identifiers such as sort columns.
7. Check database account rights: a read-only account limits the damage.

## Penta tools
- plugin `sqlmap`, action `detect_sqli`: bounded detection against one request.
- `http_request`: hand-test differential payloads.
- `intruder_attack`: vary payloads across a parameter.
- `active_scan`: built-in active checks over a URL list.
- `code_review`: taint analysis from request to query.
