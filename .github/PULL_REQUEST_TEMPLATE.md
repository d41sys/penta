## Summary

- What changed and why?
- Closes #<issue>

## Security & Architecture Checklist

- [ ] No bypass of the `policy` crate (scope, dial-time DNS pin, Shell AST, `cap-std`, nonce boundary)
- [ ] Zero unnecessary default bloat (external tools remain on-demand plugins)
- [ ] `just check` (`fmt`, `lint`, `test`, `spec`) passes
- [ ] `just live` passes when the change touches the PTY, Terminal, Dynamic RE, Tools, agent chat or Intercept
