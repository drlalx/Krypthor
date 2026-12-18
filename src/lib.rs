pub mod cli;
#[cfg(feature = "egui-ui")]
pub mod egui_ui;
#[cfg(all(unix, feature = "fuse"))]
pub mod fs_fuse;
pub mod mirror;
#[cfg(feature = "tui")]
pub mod tui_app;
pub mod vault;
#[cfg(feature = "web")]
pub mod web_server;
#[cfg(feature = "web")]
pub mod webdav_fs;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "vaults.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SavedVault {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
}

/// Returns the deduplicated list of replica paths (`[primary, ...mirrors]`) for `vault_path`
/// based on the provided saved vault list.
pub fn vault_replicas_for_path(vault_path: &Path, saved: &[SavedVault]) -> Vec<PathBuf> {
    let mut replicas = vec![vault_path.to_path_buf()];
    let primary_str = vault_path.to_string_lossy();
    if let Some(entry) = saved.iter().find(|v| v.path == primary_str.as_ref()) {
        for m in &entry.mirrors {
            let trimmed = m.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mirror_path = PathBuf::from(trimmed);
            if !replicas.iter().any(|existing| existing == &mirror_path) {
                replicas.push(mirror_path);
            }
        }
    }
    replicas
}

/// Resolves `[primary, ...mirrors]` for `vault_path` using the default `vaults.json`.
pub fn resolve_vault_replicas(vault_path: &Path) -> Vec<PathBuf> {
    let saved = load_saved_vaults();
    vault_replicas_for_path(vault_path, &saved)
}

/// Loads saved vault registrations from the specified JSON config file.
pub fn load_saved_vaults_from(path: &Path) -> Vec<SavedVault> {
    if path.exists()
        && let Ok(content) = fs::read_to_string(path)
        && let Ok(vaults) = serde_json::from_str::<Vec<SavedVault>>(&content)
    {
        return vaults;
    }
    Vec::new()
}

/// Persists saved vault registrations to the specified JSON config file.
pub fn save_saved_vaults_to(path: &Path, vaults: &[SavedVault]) {
    if let Ok(content) = serde_json::to_string_pretty(vaults) {
        let _ = fs::write(path, content);
    }
}

pub fn load_saved_vaults() -> Vec<SavedVault> {
    load_saved_vaults_from(Path::new(CONFIG_FILE))
}

pub fn save_saved_vaults(vaults: &[SavedVault]) {
    save_saved_vaults_to(Path::new(CONFIG_FILE), vaults);
}
