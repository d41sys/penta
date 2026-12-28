//! macOS platform capabilities.

use super::{HostOs, OsCapabilities};

pub const fn capabilities() -> OsCapabilities {
    OsCapabilities {
        os: HostOs::MacOs,
        file_manager_label: "Show in Finder",
        supports_secure_keyboard_entry: true,
        supports_unix_sockets: true,
        supports_conpty: false,
        keychain_may_need_file_fallback: false,
    }
}
