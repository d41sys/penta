# WebSocket Security Review

## Objective
Find ways to hijack or abuse a WebSocket connection or the messages inside it (CWE-1385, CWE-639, CWE-79).

## Checklist
1. Find the upgrade requests in captured traffic and list the message formats and the actions they trigger.
2. Origin check: a handshake from another origin with the victim's cookies must be refused, else cross-site hijacking is possible when authentication is cookie-based.
3. Authentication: the token is checked at connect time and on every privileged message; a token in the URL leaks through logs and referrers.
4. Authorization: change channel names, room ids and object ids inside messages to another user's.
5. Injection: message fields that reach a database, a template or another user's browser; test with a marker first.
6. Limits: message size, message rate and the number of connections per user.
7. Lifecycle: a connection stays open after logout or token expiry; a subscription outlives its permission.

## Penta tools
- `search_traffic`: list upgrade requests and recorded frames.
- `http_request`: send the upgrade request with changed Origin and credentials.
- `browser_xss_check`: check that message fields rendered into pages are encoded.
- plugin `playwright`, action `launch_proxied`: drive a browser through the proxy to record the channel.
- `verify_poc`: prove a cross-origin or cross-user action.
