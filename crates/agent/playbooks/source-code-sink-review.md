# Source Code Sink Review

## Objective
Find code paths where attacker-controlled input reaches a dangerous sink, and cite them.

## Checklist
1. List the repository files and read the routing, authentication and input-parsing code first.
2. Trace each request parameter to queries, shell calls, file paths, template rendering, deserialization and outbound fetches.
3. Note the check that should stand between the input and the sink, and whether it is missing or bypassable.
4. Cite file and line range as evidence, then prove reachability over HTTP with `verify_poc`.

## Penta tools
- `list_repo_files`: list the repository files.
- `read_repo_file`: read code and cite lines.
- `code_review`: taint analysis from input to sink.
- `verify_poc`: prove reachability over HTTP.
