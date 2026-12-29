//! Keep opt-in diagnostics out of the checkout and the release directory.
use std::{fs, io::Write, path::PathBuf, sync::OnceLock};

pub fn path(name: &str) -> PathBuf {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    DIRECTORY
        .get_or_init(|| {
            #[cfg(windows)]
            let root = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            #[cfg(not(windows))]
            let root = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| std::env::home_dir().map(|home| home.join(".local/state")))
                .unwrap_or_else(std::env::temp_dir);
            let directory = root.join("HotSoul").join("Diagnostics");
            // The caller decides whether a failed diagnostic write is fatal.
            let _ = fs::create_dir_all(&directory);
            directory
        })
        .join(name)
}

#[cfg(windows)]
pub fn new_log(name: &str) -> Option<fs::File> {
    fs::File::create_new(path(name)).ok()
}

/// Append one sanitized line to a local diagnostics log. Used for startup and
/// enforcement events without blocking the caller if the directory is read-only.
pub fn append_log(name: &str, message: &str) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let clean: String = message
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path(name))
    {
        let _ = writeln!(file, "{stamp} {clean}");
    }
}
