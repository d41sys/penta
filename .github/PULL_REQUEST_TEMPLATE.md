## Summary

- What changed and why?
- Closes #<issue>

## Security & Architecture Checklist

- [ ] No bypass of `penta-policy` (scope, dial-time DNS pin, Shell AST, `cap-std`, nonce boundary)
- [ ] Zero unnecessary default bloat (external tools remain on-demand plugins)
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass
- [ ] `cargo test --workspace` passes
- [ ] `apps/desktop` (`npm run check`) passes (if UI touched)
