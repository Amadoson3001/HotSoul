//! Keep opt-in diagnostics out of the checkout and the release directory.
use std::{fs, path::PathBuf, sync::OnceLock};

pub fn path(name: &str) -> PathBuf {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    DIRECTORY
        .get_or_init(|| {
            let root = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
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
