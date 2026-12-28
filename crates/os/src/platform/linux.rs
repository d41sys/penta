//! Linux platform capabilities (Secret Service may be absent on headless SSH/Docker/CI nodes).

use super::{HostOs, OsCapabilities};

pub const fn capabilities() -> OsCapabilities {
    OsCapabilities {
        os: HostOs::Linux,
        file_manager_label: "Show in Files",
        supports_secure_keyboard_entry: false,
        supports_unix_sockets: true,
        supports_conpty: false,
        keychain_may_need_file_fallback: true,
    }
}
