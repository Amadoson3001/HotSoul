//! Corporate NAT policy, configuration, DNS and diagnostics.
//!
//! This module is platform independent so policy decisions can be unit-tested
//! without a physical Wi-Fi Direct adapter. Windows-specific enforcement lives
//! in the binary crate (`src/platform`).
pub mod config;
pub mod diagnostics;
pub mod dns;
pub mod policy;

pub use config::{
    ApprovedResource, CorporateAccess, CorporateConfig, Ipv4Network, MAX_CONFIG_BYTES,
};
pub use diagnostics::CorporateDiagnosticReport;
pub use policy::{DenyReason, DeviceLevel, PolicyContext, evaluate};

/// HotSoul's local configuration directory (`%LOCALAPPDATA%\HotSoul`).
///
/// Elevation can switch the process to a different Windows profile. The
/// interactive launcher passes `--data-dir` to the elevated process and calls
/// `set_default_directory` so both processes share the same settings/rules.
static DATA_DIRECTORY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub fn default_directory() -> std::path::PathBuf {
    if let Some(path) = DATA_DIRECTORY.get() {
        return path.clone();
    }
    let root = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    root.join("HotSoul")
}

pub fn set_default_directory(path: std::path::PathBuf) {
    let _ = DATA_DIRECTORY.set(path);
}
