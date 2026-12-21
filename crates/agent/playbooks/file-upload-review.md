# File Upload Security Review

## Objective
Find ways an uploaded file could run as code, overwrite another file, or attack the next person who opens it (CWE-434, CWE-22, CWE-79).

## Checklist
1. Map where uploads go: the storage path, the URL they are served from, whether the host executes that type, and what content type the response carries.
2. Type checks: change the extension, the content type and the magic bytes independently; double extensions, trailing dots or spaces, null-byte forms, and case.
3. Name handling: path separators and traversal sequences in the file name; names that collide with existing files; reserved names.
4. Content that attacks readers: HTML and SVG with script served from the application origin, archives that expand beyond their size, image and document parsers fed malformed input.
5. Size and count limits, and the behavior on a very large or unfinished upload.
6. Serving: uploads from a separate origin with `Content-Disposition: attachment` and `nosniff`, no execute permission on the storage folder.
7. Use a harmless marker file as the proof; an executable test file is allowed only on a target the engagement names for it.

## Penta tools
- `http_request`: submit multipart uploads with changed names and types.
- `intruder_attack`: vary extensions and content types across a list.
- `browser_xss_check`: check that an uploaded markup file does not execute on the origin.
- `verify_poc`: record the request and the retrieval that proves the issue.
