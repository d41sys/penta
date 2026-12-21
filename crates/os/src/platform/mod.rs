//! Isolated per-OS capability descriptors and headless test mock.

pub mod headless;
pub mod linux;
pub mod macos;
pub mod windows;

/// Operating system target class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostOs {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl HostOs {
    pub fn as_str(self) -> &'static str {
        match self {
            HostOs::MacOs => "macos",
            HostOs::Linux => "linux",
            HostOs::Windows => "windows",
            HostOs::Other => "other",
        }
    }
}

/// Static platform capabilities used to adapt UI labels and fallbacks without scattering `#[cfg]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsCapabilities {
    pub os: HostOs,
    pub file_manager_label: &'static str,
    pub supports_secure_keyboard_entry: bool,
    pub supports_unix_sockets: bool,
    pub supports_conpty: bool,
    pub keychain_may_need_file_fallback: bool,
}

/// Return the compiled host operating system.
pub fn current_os() -> HostOs {
    #[cfg(target_os = "macos")]
    {
        HostOs::MacOs
    }
    #[cfg(target_os = "linux")]
    {
        HostOs::Linux
    }
    #[cfg(target_os = "windows")]
    {
        HostOs::Windows
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        HostOs::Other
    }
}

/// Return the capability descriptor for the compiled host OS.
pub fn current_os_capabilities() -> OsCapabilities {
    match current_os() {
        HostOs::MacOs => macos::capabilities(),
        HostOs::Linux => linux::capabilities(),
        HostOs::Windows => windows::capabilities(),
        HostOs::Other => headless::capabilities(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_descriptors_are_well_formed() {
        assert_eq!(macos::capabilities().file_manager_label, "Show in Finder");
        assert!(macos::capabilities().supports_secure_keyboard_entry);
        assert!(linux::capabilities().keychain_may_need_file_fallback);
        assert!(windows::capabilities().supports_conpty);
        assert!(!windows::capabilities().supports_unix_sockets);
        assert!(!current_os_capabilities().file_manager_label.is_empty());
    }
}
