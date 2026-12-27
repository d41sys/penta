//! The crate's integration tests build into this one binary: one link, not one per file.

#[cfg(unix)]
mod alone;
mod burp_scope;
mod burp_scope_property;
mod path_scope;
mod properties;
mod properties_dns_pin;
mod properties_fs_root;
mod retry_after;
#[cfg(unix)]
mod stop;
