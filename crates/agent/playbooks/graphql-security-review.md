# GraphQL API Security Review

## Objective
Find authorization gaps and abuse paths that GraphQL's single endpoint and flexible queries make easy to miss (CWE-639, CWE-400, CWE-89).

## Checklist
1. Locate the endpoint (`/graphql`, `/api/graphql`, `/query`) and check whether introspection or schema suggestions are on in production; use the schema to list every query, mutation and type.
2. Authorization: replay each query and mutation as an anonymous user, a normal user and another user's object id; resolvers, not the route, must enforce access (including nested fields and connections).
3. Resource limits: depth, aliases, array batching and field duplication; a bounded query cost and a request timeout should exist. Test with small multiples, not a flood.
4. Injection: pass quotes and operators in arguments that reach a database, a search backend or a shell.
5. Mutations: mass assignment of fields (role, owner), and mutations that skip the checks of the REST equivalent.
6. Subscriptions and uploads: authentication at connection time and per message, file type and size checks.
7. Error messages: stack traces and field-name hints that disclose the schema when introspection is off.

## Penta tools
- `http_request`: send queries and mutations under the roles you hold.
- `diff_auth_roles`: compare one query between two users.
- `intruder_attack`: walk object ids in a single argument.
- plugin `nuclei`, action `scan_templates`: run its GraphQL exposure templates.
- `verify_poc`: prove a cross-user read or write.
