//! Deterministic headless / CI mock platform descriptor.

use super::{HostOs, OsCapabilities};

pub const fn capabilities() -> OsCapabilities {
    OsCapabilities {
        os: HostOs::Other,
        file_manager_label: "Show folder",
        supports_secure_keyboard_entry: false,
        supports_unix_sockets: true,
        supports_conpty: false,
        keychain_may_need_file_fallback: true,
    }
}
