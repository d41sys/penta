//! Windows platform capabilities (ConPTY + Named Pipes + Credential Manager).

use super::{HostOs, OsCapabilities};

pub const fn capabilities() -> OsCapabilities {
    OsCapabilities {
        os: HostOs::Windows,
        file_manager_label: "Show in Explorer",
        supports_secure_keyboard_entry: false,
        supports_unix_sockets: false,
        supports_conpty: true,
        keychain_may_need_file_fallback: false,
    }
}
