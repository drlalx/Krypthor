use crate::vault::{self, CompressionMode, MasterKeyFile};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const MIRROR_STATE_FILE: &str = "mirror_state.json";

static MIRROR_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EntryState {
    Present,
    Deleted,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MirrorEntry {
    pub state: EntryState,
    pub revision: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MirrorState {
    pub version: u32,
    #[serde(default)]
    pub masterkey_revision: u64,
    #[serde(default)]
    pub masterkey_updated_at_ms: u64,
    #[serde(default)]
    pub entries: BTreeMap<String, MirrorEntry>,
}

impl Default for MirrorState {
    fn default() -> Self {
        Self {
            version: 1,
            masterkey_revision: 0,
            masterkey_updated_at_ms: 0,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReplicaWriteReport {
    pub succeeded: Vec<PathBuf>,
    pub failed: Vec<(PathBuf, String)>,
}

impl ReplicaWriteReport {
    pub fn is_degraded(&self) -> bool {
        !self.failed.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirroredReadResult {
    pub content: Vec<u8>,
    pub source_replica: PathBuf,
    pub healed_replicas: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MirrorHealth {
    Healthy,
    Degraded,
    Critical,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReplicaStatus {
    pub path: String,
    pub is_primary: bool,
    pub online: bool,
    pub masterkey_valid: bool,
    pub masterkey_revision: u64,
    pub present_files: usize,
    pub missing_files: usize,
    pub stale_files: usize,
    pub corrupted_files: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MirrorStatusReport {
    pub health: MirrorHealth,
    pub total_replicas: usize,
    pub online_replicas: usize,
    pub total_logical_files: usize,
    pub replicas: Vec<ReplicaStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ResilverReport {
    pub dry_run: bool,
    pub online_replicas: usize,
    pub offline_replicas: Vec<String>,
    pub files_copied: usize,
    pub files_healed: usize,
    pub files_deleted: usize,
    pub masterkeys_synced: usize,
    pub unrecoverable_corruptions: Vec<String>,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn atomic_write_bytes(target: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create directory: {e}"))?;
    }
    let count = MIRROR_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp_name = format!("{file_name}.tmp.{}.{count}", std::process::id());
    let tmp_path = target.with_file_name(tmp_name);
    fs::write(&tmp_path, data)
        .map_err(|e| format!("Failed to write {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to rename into {}: {e}", target.display())
    })?;
    Ok(())
}

/// Checks whether a replica directory is mounted/accessible and contains vault structure.
pub fn is_replica_online(replica: &Path) -> bool {
    replica.is_dir()
        && (replica.join("masterkey.json").is_file()
            || replica.join("masterkey.json.bkup").is_file()
            || replica.join("d").is_dir())
}

pub fn load_mirror_state(replica: &Path) -> MirrorState {
    let state_path = replica.join(MIRROR_STATE_FILE);
    if let Ok(content) = fs::read_to_string(&state_path)
        && let Ok(parsed) = serde_json::from_str::<MirrorState>(&content)
    {
        return parsed;
    }
    MirrorState::default()
}

fn save_mirror_state(replica: &Path, state: &MirrorState) -> Result<(), String> {
    let content = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Failed to serialize mirror state: {e}"))?;
    atomic_write_bytes(&replica.join(MIRROR_STATE_FILE), content.as_bytes())
}

fn validate_c9r_payload(
    master_key: &[u8; 32],
    expected_phys_name: &str,
    payload: &[u8],
) -> Result<(String, Vec<u8>), String> {
    let (rel_path, content) = vault::decrypt_file_payload(master_key, payload)?;
    let computed_phys = vault::get_physical_filename(master_key, &rel_path);
    if computed_phys != expected_phys_name {
        return Err(format!(
            "Physical filename mismatch: expected '{expected_phys_name}', decrypted path '{rel_path}' maps to '{computed_phys}'"
        ));
    }
    Ok((rel_path, content))
}

fn scan_c9r_files(replica: &Path) -> BTreeMap<String, u64> {
    let mut found = BTreeMap::new();
    let d_dir = replica.join("d");
    let Ok(entries) = fs::read_dir(&d_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path.extension().is_some_and(|ext| ext == "c9r")
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            let mtime_ms = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            found.insert(name.to_string(), mtime_ms);
        }
    }
    found
}

fn read_valid_masterkey_bytes(replica: &Path) -> Option<(Vec<u8>, String)> {
    for candidate in ["masterkey.json", "masterkey.json.bkup"] {
        let path = replica.join(candidate);
        if let Ok(bytes) = fs::read(&path)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && serde_json::from_str::<MasterKeyFile>(text).is_ok()
        {
            let hash = sha256_hex(&bytes);
            return Some((bytes, hash));
        }
    }
    None
}

/// Initializes a new mirror directory as an exact replica of `primary`.
pub fn initialize_mirror(primary: &Path, mirror_dir: &Path) -> Result<(), String> {
    if !is_replica_online(primary) {
        return Err(format!(
            "Primary vault '{}' is not accessible",
            primary.display()
        ));
    }
    if primary == mirror_dir {
        return Err("Mirror path cannot be identical to primary vault path".to_string());
    }
    if let (Ok(p_canon), Ok(m_canon)) = (primary.canonicalize(), mirror_dir.canonicalize())
        && p_canon == m_canon
    {
        return Err("Mirror path resolves to the same directory as primary vault".to_string());
    }

    let (mk_bytes, _) = read_valid_masterkey_bytes(primary).ok_or_else(|| {
        format!(
            "Primary vault '{}' has no valid masterkey.json",
            primary.display()
        )
    })?;

    fs::create_dir_all(mirror_dir.join("d")).map_err(|e| {
        format!(
            "Failed to create mirror directory '{}': {e}",
            mirror_dir.display()
        )
    })?;

    atomic_write_bytes(&mirror_dir.join("masterkey.json"), &mk_bytes)?;
    atomic_write_bytes(&mirror_dir.join("masterkey.json.bkup"), &mk_bytes)?;

    let vault_json_src = primary.join("vault.json");
    if vault_json_src.is_file() {
        let vbytes = fs::read(&vault_json_src)
            .map_err(|e| format!("Failed to read vault.json from primary: {e}"))?;
        atomic_write_bytes(&mirror_dir.join("vault.json"), &vbytes)?;
    } else {
        atomic_write_bytes(&mirror_dir.join("vault.json"), b"{\"version\": 8}")?;
    }

    let mut primary_state = load_mirror_state(primary);
    let mut state_updated = false;
    let disk_files = scan_c9r_files(primary);
    let now = now_millis();

    for (phys_name, mtime_ms) in &disk_files {
        let src_path = primary.join("d").join(phys_name);
        let bytes = fs::read(&src_path)
            .map_err(|e| format!("Failed to read '{}': {e}", src_path.display()))?;
        let hash = sha256_hex(&bytes);
        atomic_write_bytes(&mirror_dir.join("d").join(phys_name), &bytes)?;

        let needs_entry = match primary_state.entries.get(phys_name) {
            Some(existing) => {
                existing.state != EntryState::Present || existing.sha256.as_deref() != Some(&hash)
            }
            None => true,
        };
        if needs_entry {
            let next_rev = primary_state
                .entries
                .get(phys_name)
                .map(|e| e.revision.saturating_add(1))
                .unwrap_or(1);
            primary_state.entries.insert(
                phys_name.clone(),
                MirrorEntry {
                    state: EntryState::Present,
                    revision: next_rev,
                    updated_at_ms: if *mtime_ms > 0 { *mtime_ms } else { now },
                    sha256: Some(hash),
                },
            );
            state_updated = true;
        }
    }

    if state_updated || !primary.join(MIRROR_STATE_FILE).is_file() {
        save_mirror_state(primary, &primary_state)?;
    }
    save_mirror_state(mirror_dir, &primary_state)?;

    Ok(())
}

/// Verifies a recovery key against the first online replica that accepts it.
pub fn verify_recovery_key_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<PathBuf, String> {
    let mut last_err = "No online vault replica available".to_string();
    for replica in replicas {
        if !is_replica_online(replica) {
            continue;
        }
        match vault::verify_recovery_key_for_vault(replica, master_key) {
            Ok(()) => return Ok(replica.clone()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Unlocks the vault by attempting each online replica in order until one succeeds.
pub fn unlock_vault_mirrored(
    replicas: &[PathBuf],
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<([u8; 32], PathBuf), String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let mut last_error = String::from("All vault replicas are offline or inaccessible");
    let mut saw_online = false;

    for replica in replicas {
        if !is_replica_online(replica) {
            continue;
        }
        saw_online = true;
        match vault::unlock_vault(replica, password, keyfile_path) {
            Ok(key) => return Ok((key, replica.clone())),
            Err(e) => {
                last_error = e;
            }
        }
    }

    if !saw_online {
        return Err("All vault replicas are offline".to_string());
    }
    Err(last_error)
}

fn max_revision_for_phys(replicas: &[PathBuf], phys_name: &str) -> u64 {
    replicas
        .iter()
        .filter(|r| is_replica_online(r))
        .filter_map(|r| {
            load_mirror_state(r)
                .entries
                .get(phys_name)
                .map(|e| e.revision)
        })
        .max()
        .unwrap_or(0)
}

/// Writes an encrypted file to all online replicas (Degraded Mode if a subset is offline).
pub fn write_file_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    relative_path: &str,
    content: &[u8],
    compression_mode: CompressionMode,
) -> Result<ReplicaWriteReport, String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let safe_path = vault::validate_safe_relative_path(relative_path)?;
    let phys_name = vault::get_physical_filename(master_key, &safe_path);
    let payload = vault::encrypt_file_payload_with_compression(
        master_key,
        &safe_path,
        content,
        compression_mode,
    )?;
    let payload_hash = sha256_hex(&payload);
    let now = now_millis();
    let next_rev = max_revision_for_phys(replicas, &phys_name).saturating_add(1);

    let entry = MirrorEntry {
        state: EntryState::Present,
        revision: next_rev,
        updated_at_ms: now,
        sha256: Some(payload_hash),
    };

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();

    for replica in replicas {
        if !is_replica_online(replica) {
            failed.push((replica.clone(), "Replica is offline".to_string()));
            continue;
        }

        let target = replica.join("d").join(&phys_name);
        match atomic_write_bytes(&target, &payload) {
            Ok(()) => {
                let mut state = load_mirror_state(replica);
                state.entries.insert(phys_name.clone(), entry.clone());
                if let Err(e) = save_mirror_state(replica, &state) {
                    failed.push((
                        replica.clone(),
                        format!("Wrote file but failed updating mirror state: {e}"),
                    ));
                } else {
                    succeeded.push(replica.clone());
                }
            }
            Err(e) => failed.push((replica.clone(), e)),
        }
    }

    if succeeded.is_empty() {
        let details: Vec<String> = failed
            .iter()
            .map(|(p, e)| format!("{}: {e}", p.display()))
            .collect();
        return Err(format!(
            "Failed to write to any vault replica: {}",
            details.join("; ")
        ));
    }

    Ok(ReplicaWriteReport { succeeded, failed })
}

pub fn write_file_from_reader_mirrored<R: Read>(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    relative_path: &str,
    mut reader: R,
    compression_mode: CompressionMode,
) -> Result<(u64, ReplicaWriteReport), String> {
    let mut buffer = Vec::new();
    reader.read_to_end(&mut buffer).map_err(|e| e.to_string())?;
    let len = buffer.len() as u64;
    let report = write_file_mirrored(
        replicas,
        master_key,
        relative_path,
        &buffer,
        compression_mode,
    )?;
    Ok((len, report))
}

/// Reads and authenticates a file across replicas, failing over on I/O or AEAD corruption
/// and automatically self-healing corrupted/missing copies on online replicas.
pub fn read_file_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<MirroredReadResult, String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let phys_name = vault::get_physical_filename(master_key, relative_path);
    let mut needs_heal: Vec<PathBuf> = Vec::new();
    let mut winner: Option<(PathBuf, Vec<u8>, Vec<u8>, MirrorEntry)> = None;

    for replica in replicas {
        if !is_replica_online(replica) {
            continue;
        }
        let file_path = replica.join("d").join(&phys_name);
        match fs::read(&file_path) {
            Ok(payload) => match validate_c9r_payload(master_key, &phys_name, &payload) {
                Ok((dec_path, content)) if dec_path == relative_path => {
                    let hash = sha256_hex(&payload);
                    let existing = load_mirror_state(replica).entries.get(&phys_name).cloned();
                    let entry = match existing {
                        Some(mut e) if e.state == EntryState::Present => {
                            e.sha256 = Some(hash);
                            e
                        }
                        _ => MirrorEntry {
                            state: EntryState::Present,
                            revision: 1,
                            updated_at_ms: now_millis(),
                            sha256: Some(hash),
                        },
                    };
                    winner = Some((replica.clone(), payload, content, entry));
                    break;
                }
                _ => {
                    needs_heal.push(replica.clone());
                }
            },
            Err(_) => {
                needs_heal.push(replica.clone());
            }
        }
    }

    let Some((source_replica, good_payload, content, good_entry)) = winner else {
        return Err("File not found or corrupted across all online replicas".to_string());
    };

    let mut healed_replicas = Vec::new();
    for bad_replica in needs_heal {
        let target = bad_replica.join("d").join(&phys_name);
        if atomic_write_bytes(&target, &good_payload).is_ok() {
            let mut st = load_mirror_state(&bad_replica);
            st.entries.insert(phys_name.clone(), good_entry.clone());
            let _ = save_mirror_state(&bad_replica, &st);
            healed_replicas.push(bad_replica);
        }
    }

    Ok(MirroredReadResult {
        content,
        source_replica,
        healed_replicas,
    })
}

/// Deletes a file across all online replicas and records a zero-knowledge tombstone in
/// `mirror_state.json` so offline mirrors do not resurrect the file during resilver.
pub fn delete_file_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<ReplicaWriteReport, String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let phys_name = vault::get_physical_filename(master_key, relative_path);
    let now = now_millis();
    let next_rev = max_revision_for_phys(replicas, &phys_name).saturating_add(1);

    let tombstone = MirrorEntry {
        state: EntryState::Deleted,
        revision: next_rev,
        updated_at_ms: now,
        sha256: None,
    };

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();

    for replica in replicas {
        if !is_replica_online(replica) {
            failed.push((replica.clone(), "Replica is offline".to_string()));
            continue;
        }

        let target = replica.join("d").join(&phys_name);
        let remove_res = if target.exists() {
            fs::remove_file(&target).map_err(|e| e.to_string())
        } else {
            Ok(())
        };

        match remove_res {
            Ok(()) => {
                let mut state = load_mirror_state(replica);
                state.entries.insert(phys_name.clone(), tombstone.clone());
                if let Err(e) = save_mirror_state(replica, &state) {
                    failed.push((
                        replica.clone(),
                        format!("Deleted file but failed updating mirror state: {e}"),
                    ));
                } else {
                    succeeded.push(replica.clone());
                }
            }
            Err(e) => failed.push((replica.clone(), e)),
        }
    }

    if succeeded.is_empty() {
        let details: Vec<String> = failed
            .iter()
            .map(|(p, e)| format!("{}: {e}", p.display()))
            .collect();
        return Err(format!(
            "Failed to delete file on any vault replica: {}",
            details.join("; ")
        ));
    }

    Ok(ReplicaWriteReport { succeeded, failed })
}

pub fn create_dir_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    folder_path: &str,
) -> Result<ReplicaWriteReport, String> {
    let trimmed = folder_path.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err("Folder name cannot be empty".to_string());
    }
    let keep_file = format!("{trimmed}/.keep");
    write_file_mirrored(replicas, master_key, &keep_file, b"", CompressionMode::Auto)
}

pub fn rename_file_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    old_rel_path: &str,
    new_rel_path: &str,
) -> Result<ReplicaWriteReport, String> {
    if old_rel_path == new_rel_path {
        return Ok(ReplicaWriteReport {
            succeeded: replicas
                .iter()
                .filter(|r| is_replica_online(r))
                .cloned()
                .collect(),
            failed: Vec::new(),
        });
    }
    let read_res = read_file_mirrored(replicas, master_key, old_rel_path)?;
    let write_rep = write_file_mirrored(
        replicas,
        master_key,
        new_rel_path,
        &read_res.content,
        CompressionMode::Auto,
    )?;
    let _ = delete_file_mirrored(replicas, master_key, old_rel_path)?;
    Ok(write_rep)
}

pub fn copy_file_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    src_rel_path: &str,
    dst_rel_path: &str,
) -> Result<ReplicaWriteReport, String> {
    let src = src_rel_path.trim().trim_matches('/');
    let dst = dst_rel_path.trim().trim_matches('/');
    if src == dst {
        return Ok(ReplicaWriteReport {
            succeeded: replicas
                .iter()
                .filter(|r| is_replica_online(r))
                .cloned()
                .collect(),
            failed: Vec::new(),
        });
    }
    let read_res = read_file_mirrored(replicas, master_key, src)?;
    write_file_mirrored(
        replicas,
        master_key,
        dst,
        &read_res.content,
        CompressionMode::Auto,
    )
}

/// Lists files across all online replicas (union of decryptable entries, respecting
/// mirror_state.json revisions and tombstones so bit-rot on one replica does not hide
/// files and deleted files do not reappear as zombies before resilvering).
pub fn list_files_with_details_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<Vec<vault::FileItem>, String> {
    let online_replicas: Vec<&PathBuf> = replicas.iter().filter(|r| is_replica_online(r)).collect();
    if online_replicas.is_empty() {
        return Err("No online vault replica available to list files".to_string());
    }

    let states: Vec<MirrorState> = online_replicas
        .iter()
        .map(|r| load_mirror_state(r))
        .collect();

    // Collect highest tombstone (revision, updated_at_ms) per physical filename across online replicas
    let mut tombstones: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for state in &states {
        for (phys, entry) in &state.entries {
            if entry.state == EntryState::Deleted {
                let key_rank = (entry.revision, entry.updated_at_ms);
                tombstones
                    .entry(phys.clone())
                    .and_modify(|cur| {
                        if key_rank > *cur {
                            *cur = key_rank;
                        }
                    })
                    .or_insert(key_rank);
            }
        }
    }

    let mut merged: BTreeMap<String, ((u64, u64), vault::FileItem)> = BTreeMap::new();
    let mut any_ok = false;

    for (idx, replica) in online_replicas.iter().enumerate() {
        if let Ok(items) = vault::list_files_with_details(replica, master_key) {
            any_ok = true;
            for item in items {
                let phys = vault::get_physical_filename(master_key, &item.path);
                let present_rank = match states[idx].entries.get(&phys) {
                    Some(e) if e.state == EntryState::Present => (e.revision, e.updated_at_ms),
                    _ => (0, item.modified.unwrap_or(0).saturating_mul(1000)),
                };

                if let Some(&del_rank) = tombstones.get(&phys)
                    && del_rank > present_rank
                {
                    continue;
                }

                merged
                    .entry(item.path.clone())
                    .and_modify(|(cur_rank, cur_item)| {
                        if present_rank > *cur_rank {
                            *cur_rank = present_rank;
                            *cur_item = item.clone();
                        }
                    })
                    .or_insert((present_rank, item));
            }
        }
    }

    if !any_ok {
        return Err("No online vault replica available to list files".to_string());
    }

    Ok(merged.into_values().map(|(_, item)| item).collect())
}

pub fn list_files_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<Vec<String>, String> {
    Ok(list_files_with_details_mirrored(replicas, master_key)?
        .into_iter()
        .map(|i| i.path)
        .collect())
}

/// Returns the first online replica path, useful for read-only vault operations.
pub fn first_online_replica(replicas: &[PathBuf]) -> Option<&Path> {
    replicas
        .iter()
        .find(|r| is_replica_online(r))
        .map(PathBuf::as_path)
}

fn empty_online_report(replicas: &[PathBuf]) -> ReplicaWriteReport {
    ReplicaWriteReport {
        succeeded: replicas
            .iter()
            .filter(|r| is_replica_online(r))
            .cloned()
            .collect(),
        failed: replicas
            .iter()
            .filter(|r| !is_replica_online(r))
            .map(|r| (r.clone(), "Replica is offline".to_string()))
            .collect(),
    }
}

fn merge_write_reports(
    base: Option<ReplicaWriteReport>,
    next: ReplicaWriteReport,
) -> ReplicaWriteReport {
    match base {
        None => next,
        Some(mut acc) => {
            for s in next.succeeded {
                if !acc.succeeded.contains(&s) && !acc.failed.iter().any(|(p, _)| p == &s) {
                    acc.succeeded.push(s);
                }
            }
            for (p, err) in next.failed {
                acc.succeeded.retain(|s| s != &p);
                if !acc.failed.iter().any(|(fp, _)| fp == &p) {
                    acc.failed.push((p, err));
                }
            }
            acc
        }
    }
}

pub fn rename_dir_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    old_prefix: &str,
    new_prefix: &str,
) -> Result<ReplicaWriteReport, String> {
    let old_p = old_prefix.trim().trim_matches('/');
    let new_p = new_prefix.trim().trim_matches('/');
    if old_p == new_p {
        return Ok(empty_online_report(replicas));
    }
    let files = list_files_mirrored(replicas, master_key)?;
    let old_with_slash = format!("{old_p}/");
    let mut combined: Option<ReplicaWriteReport> = None;

    for file in files {
        if let Some(suffix) = file.strip_prefix(&old_with_slash) {
            let new_path = format!("{new_p}/{suffix}");
            let rep = rename_file_mirrored(replicas, master_key, &file, &new_path)?;
            combined = Some(merge_write_reports(combined, rep));
        } else if file == old_p {
            let rep = rename_file_mirrored(replicas, master_key, &file, new_p)?;
            combined = Some(merge_write_reports(combined, rep));
        }
    }

    Ok(combined.unwrap_or_else(|| empty_online_report(replicas)))
}

pub fn copy_dir_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    src_prefix: &str,
    dst_prefix: &str,
) -> Result<(usize, ReplicaWriteReport), String> {
    let src_p = src_prefix.trim().trim_matches('/');
    let dst_p = dst_prefix.trim().trim_matches('/');
    if src_p == dst_p {
        return Ok((0, empty_online_report(replicas)));
    }
    let files = list_files_mirrored(replicas, master_key)?;
    let src_with_slash = format!("{src_p}/");
    let mut count = 0usize;
    let mut combined: Option<ReplicaWriteReport> = None;

    for file in files {
        if let Some(suffix) = file.strip_prefix(&src_with_slash) {
            let new_path = format!("{dst_p}/{suffix}");
            let rep = copy_file_mirrored(replicas, master_key, &file, &new_path)?;
            combined = Some(merge_write_reports(combined, rep));
            if !file.ends_with("/.keep") && file != ".keep" {
                count += 1;
            }
        } else if file == src_p {
            let rep = copy_file_mirrored(replicas, master_key, &file, dst_p)?;
            combined = Some(merge_write_reports(combined, rep));
            count += 1;
        }
    }

    Ok((
        count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

pub fn delete_dir_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    dir_prefix: &str,
) -> Result<(usize, ReplicaWriteReport), String> {
    let p = dir_prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Err("Cannot delete root directory".to_string());
    }
    let files = list_files_mirrored(replicas, master_key)?;
    let p_with_slash = format!("{p}/");
    let mut deleted_count = 0usize;
    let mut combined: Option<ReplicaWriteReport> = None;

    for file in files {
        if file.starts_with(&p_with_slash) || file == p {
            let rep = delete_file_mirrored(replicas, master_key, &file)?;
            combined = Some(merge_write_reports(combined, rep));
            deleted_count += 1;
        }
    }

    Ok((
        deleted_count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

pub fn move_to_trash_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<(String, ReplicaWriteReport), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let clean = relative_path.trim().trim_matches('/');
    if clean.is_empty() {
        return Err("Cannot move root directory to trash".to_string());
    }
    let trash_path = format!(".trash/{now}##{clean}");
    let rep = rename_file_mirrored(replicas, master_key, clean, &trash_path)?;
    Ok((trash_path, rep))
}

pub fn move_dir_to_trash_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    dir_prefix: &str,
) -> Result<(String, usize, ReplicaWriteReport), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let p = dir_prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Err("Cannot move root directory to trash".to_string());
    }
    let trash_dir = format!(".trash/{now}##{p}");
    let files = list_files_mirrored(replicas, master_key)?;
    let p_with_slash = format!("{p}/");
    let mut moved_count = 0usize;
    let mut combined: Option<ReplicaWriteReport> = None;

    for file in files {
        if let Some(suffix) = file.strip_prefix(&p_with_slash) {
            let new_path = format!("{trash_dir}/{suffix}");
            let rep = rename_file_mirrored(replicas, master_key, &file, &new_path)?;
            combined = Some(merge_write_reports(combined, rep));
            if !file.ends_with("/.keep") && file != ".keep" {
                moved_count += 1;
            }
        } else if file == p {
            let rep = rename_file_mirrored(replicas, master_key, &file, &trash_dir)?;
            combined = Some(merge_write_reports(combined, rep));
            moved_count += 1;
        }
    }

    Ok((
        trash_dir,
        moved_count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

pub fn list_trash_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<Vec<vault::TrashItem>, String> {
    let all = list_files_with_details_mirrored(replicas, master_key)?;
    let mut items = Vec::new();

    for item in all {
        if let Some(rest) = item.path.strip_prefix(".trash/") {
            if item.path.ends_with("/.keep") {
                continue;
            }
            if let Some((ts_str, orig_path)) = rest.split_once("##") {
                let deleted_at = ts_str.parse::<u64>().unwrap_or(0);
                items.push(vault::TrashItem {
                    trash_path: item.path.clone(),
                    original_path: orig_path.to_string(),
                    deleted_at,
                    size_bytes: item.size,
                });
            } else {
                items.push(vault::TrashItem {
                    trash_path: item.path.clone(),
                    original_path: rest.to_string(),
                    deleted_at: 0,
                    size_bytes: item.size,
                });
            }
        }
    }

    items.sort_by_key(|item| std::cmp::Reverse(item.deleted_at));
    Ok(items)
}

pub fn restore_trash_item_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    trash_path: &str,
) -> Result<(String, ReplicaWriteReport), String> {
    let rest = trash_path
        .strip_prefix(".trash/")
        .ok_or_else(|| "Invalid trash path: must start with .trash/".to_string())?;
    let original_path = rest.split_once("##").map(|(_, orig)| orig).unwrap_or(rest);
    let phys_name = vault::get_physical_filename(master_key, original_path);
    let exists_anywhere = replicas
        .iter()
        .any(|r| is_replica_online(r) && r.join("d").join(&phys_name).exists());

    let final_dest = if exists_anywhere {
        let p = Path::new(original_path);
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = p.extension().and_then(|s| s.to_str());
        let parent = p.parent().and_then(|s| s.to_str()).unwrap_or("");
        let new_filename = match ext {
            Some(e) => format!("{stem} (restored).{e}"),
            None => format!("{stem} (restored)"),
        };
        if parent.is_empty() {
            new_filename
        } else {
            format!("{parent}/{new_filename}")
        }
    } else {
        original_path.to_string()
    };

    let rep = rename_file_mirrored(replicas, master_key, trash_path, &final_dest)?;
    Ok((final_dest, rep))
}

pub fn empty_trash_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<(usize, ReplicaWriteReport), String> {
    let all = list_files_mirrored(replicas, master_key)?;
    let mut deleted_count = 0usize;
    let mut combined: Option<ReplicaWriteReport> = None;

    for path in all {
        if path.starts_with(".trash/") {
            let rep = delete_file_mirrored(replicas, master_key, &path)?;
            combined = Some(merge_write_reports(combined, rep));
            deleted_count += 1;
        }
    }

    Ok((
        deleted_count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

pub fn prune_trash_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    older_than_secs: u64,
) -> Result<(usize, ReplicaWriteReport), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let trash_items = list_trash_mirrored(replicas, master_key)?;
    let mut deleted_count = 0usize;
    let mut combined: Option<ReplicaWriteReport> = None;

    for item in trash_items {
        if item.deleted_at > 0 && now.saturating_sub(item.deleted_at) >= older_than_secs {
            let rep = delete_file_mirrored(replicas, master_key, &item.trash_path)?;
            combined = Some(merge_write_reports(combined, rep));
            deleted_count += 1;
        }
    }

    Ok((
        deleted_count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

pub fn get_vault_stats_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
) -> Result<vault::VaultStats, String> {
    for replica in replicas {
        if is_replica_online(replica)
            && let Ok(stats) = vault::get_vault_stats(replica, master_key)
        {
            return Ok(stats);
        }
    }
    Err("No online vault replica available to compute statistics".to_string())
}

pub fn find_files_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    query: &str,
) -> Result<Vec<vault::FileItem>, String> {
    let q = query.trim().to_lowercase();
    let items = list_files_with_details_mirrored(replicas, master_key)?;
    if q.is_empty() {
        return Ok(items);
    }
    Ok(items
        .into_iter()
        .filter(|i| i.path.to_lowercase().contains(&q))
        .collect())
}

/// Recursively imports a local directory into all online replicas.
pub fn import_dir_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    src_dir: &Path,
    dest_prefix: Option<&str>,
    compression_mode: CompressionMode,
) -> Result<(usize, ReplicaWriteReport), String> {
    if !src_dir.is_dir() {
        return Err(format!("'{}' is not a directory", src_dir.display()));
    }

    fn walk_and_import(
        replicas: &[PathBuf],
        master_key: &[u8; 32],
        current_dir: &Path,
        base_dir: &Path,
        dest_prefix: Option<&str>,
        compression_mode: CompressionMode,
        combined: &mut Option<ReplicaWriteReport>,
    ) -> Result<usize, String> {
        let mut count = 0usize;
        for entry in fs::read_dir(current_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.is_dir() {
                count += walk_and_import(
                    replicas,
                    master_key,
                    &path,
                    base_dir,
                    dest_prefix,
                    compression_mode,
                    combined,
                )?;
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base_dir)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let target_path = match dest_prefix {
                    Some(prefix) if !prefix.trim().trim_matches('/').is_empty() => {
                        format!("{}/{}", prefix.trim().trim_matches('/'), rel)
                    }
                    _ => rel,
                };
                let bytes = fs::read(&path).map_err(|e| e.to_string())?;
                let rep = write_file_mirrored(
                    replicas,
                    master_key,
                    &target_path,
                    &bytes,
                    compression_mode,
                )?;
                *combined = Some(merge_write_reports(combined.take(), rep));
                count += 1;
            }
        }
        Ok(count)
    }

    let mut combined = None;
    let count = walk_and_import(
        replicas,
        master_key,
        src_dir,
        src_dir,
        dest_prefix,
        compression_mode,
        &mut combined,
    )?;
    Ok((
        count,
        combined.unwrap_or_else(|| empty_online_report(replicas)),
    ))
}

/// Migrates legacy v0/v1 `.c9r` files across all online replicas to the v2 payload format.
pub fn migrate_vault_to_v2_mirrored(
    replicas: &[PathBuf],
    master_key: &[u8; 32],
    dry_run: bool,
) -> Result<vault::MigrationReport, String> {
    let online: Vec<&PathBuf> = replicas.iter().filter(|r| is_replica_online(r)).collect();
    if online.is_empty() {
        return Err("No online vault replica available for migration".to_string());
    }

    let mut phys_names = BTreeSet::new();
    for replica in &online {
        for phys in scan_c9r_files(replica).into_keys() {
            phys_names.insert(phys);
        }
    }

    let mut migrated = 0usize;
    let mut already_v2 = 0usize;
    let mut failed = Vec::new();

    for phys_name in phys_names {
        let mut any_legacy = false;
        let mut all_v2 = true;
        let mut decoded: Option<(String, Vec<u8>)> = None;
        let mut last_err: Option<String> = None;

        for replica in &online {
            let file_path = replica.join("d").join(&phys_name);
            let Ok(payload) = fs::read(&file_path) else {
                continue;
            };
            let ver = vault::payload_format_version(&payload);
            if ver != vault::PAYLOAD_VERSION_2 {
                any_legacy = true;
                all_v2 = false;
            }
            if decoded.is_none() {
                match validate_c9r_payload(master_key, &phys_name, &payload) {
                    Ok(pair) => decoded = Some(pair),
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if all_v2 && !any_legacy {
            already_v2 += 1;
            continue;
        }

        match decoded {
            Some((rel_path, content)) => {
                if !dry_run
                    && let Err(e) = write_file_mirrored(
                        replicas,
                        master_key,
                        &rel_path,
                        &content,
                        CompressionMode::Auto,
                    )
                {
                    failed.push(format!("{phys_name}: rewrite failed: {e}"));
                    continue;
                }
                migrated += 1;
            }
            None => {
                failed.push(format!(
                    "{phys_name}: {}",
                    last_err.unwrap_or_else(|| "unable to decrypt on any online replica".into())
                ));
            }
        }
    }

    Ok(vault::MigrationReport {
        migrated,
        already_v2,
        failed,
        dry_run,
    })
}

/// Rotates the vault password/keyfile across all online replicas and bumps `masterkey_revision`.
pub fn change_vault_password_mirrored(
    replicas: &[PathBuf],
    old_password: &str,
    old_keyfile: Option<&Path>,
    new_password: &str,
    new_keyfile: Option<&Path>,
) -> Result<ReplicaWriteReport, String> {
    let (mut master_key, _) = unlock_vault_mirrored(replicas, old_password, old_keyfile)?;

    let mut new_salt = [0u8; 32];
    rand::rng().fill_bytes(&mut new_salt);
    let mut derived_key = vault::derive_final_key(new_password, &new_salt, new_keyfile)
        .inspect_err(|_| {
            master_key.zeroize();
        })?;

    let cipher = Aes256Gcm::new((&derived_key).into());
    derived_key.zeroize();
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let encrypted = cipher.encrypt(&nonce, master_key.as_ref()).map_err(|e| {
        master_key.zeroize();
        format!("Master key re-encryption failed: {e}")
    })?;

    let mut encrypted_payload = Vec::with_capacity(12 + encrypted.len());
    encrypted_payload.extend_from_slice(&nonce_bytes);
    encrypted_payload.extend_from_slice(&encrypted);

    let key_check = vault::compute_master_key_check(&master_key, &new_salt);
    master_key.zeroize();

    let key_file = MasterKeyFile {
        salt: hex::encode(new_salt),
        encrypted_master_key: hex::encode(encrypted_payload),
        keyfile_required: Some(new_keyfile.is_some()),
        key_check: Some(key_check),
    };
    let key_file_content = serde_json::to_string_pretty(&key_file)
        .map_err(|e| format!("Failed to serialize masterkey.json: {e}"))?;

    let now = now_millis();
    let next_mk_rev = replicas
        .iter()
        .filter(|r| is_replica_online(r))
        .map(|r| load_mirror_state(r).masterkey_revision)
        .max()
        .unwrap_or(0)
        .saturating_add(1);

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();

    for replica in replicas {
        if !is_replica_online(replica) {
            failed.push((replica.clone(), "Replica is offline".to_string()));
            continue;
        }

        let primary_mk = replica.join("masterkey.json");
        let bkup_mk = replica.join("masterkey.json.bkup");
        if primary_mk.exists() {
            let _ = fs::copy(&primary_mk, &bkup_mk);
        }

        match atomic_write_bytes(&primary_mk, key_file_content.as_bytes()) {
            Ok(()) => {
                let mut state = load_mirror_state(replica);
                state.masterkey_revision = next_mk_rev;
                state.masterkey_updated_at_ms = now;
                if let Err(e) = save_mirror_state(replica, &state) {
                    failed.push((
                        replica.clone(),
                        format!("Updated masterkey.json but failed saving mirror state: {e}"),
                    ));
                } else {
                    succeeded.push(replica.clone());
                }
            }
            Err(e) => failed.push((replica.clone(), e)),
        }
    }

    if succeeded.is_empty() {
        return Err("Failed to update masterkey.json on any online replica".to_string());
    }

    Ok(ReplicaWriteReport { succeeded, failed })
}

struct ReplicaSnapshot {
    path: PathBuf,
    online: bool,
    state: MirrorState,
    masterkey_bytes: Option<Vec<u8>>,
    masterkey_sha256: Option<String>,
    disk_files: BTreeMap<String, DiskFileInfo>,
}

struct DiskFileInfo {
    mtime_ms: u64,
    sha256: String,
    valid: bool,
}

enum CanonicalDecision {
    Present {
        source_idx: usize,
        entry: MirrorEntry,
    },
    Deleted {
        entry: MirrorEntry,
    },
    Unrecoverable,
}

fn snapshot_replica(path: &Path, master_key: Option<&[u8; 32]>) -> ReplicaSnapshot {
    if !is_replica_online(path) {
        return ReplicaSnapshot {
            path: path.to_path_buf(),
            online: false,
            state: MirrorState::default(),
            masterkey_bytes: None,
            masterkey_sha256: None,
            disk_files: BTreeMap::new(),
        };
    }

    let state = load_mirror_state(path);
    let (masterkey_bytes, masterkey_sha256) = match read_valid_masterkey_bytes(path) {
        Some((b, h)) => (Some(b), Some(h)),
        None => (None, None),
    };

    let raw_files = scan_c9r_files(path);
    let mut disk_files = BTreeMap::new();
    for (phys_name, mtime_ms) in raw_files {
        let file_path = path.join("d").join(&phys_name);
        if let Ok(bytes) = fs::read(&file_path) {
            let sha256 = sha256_hex(&bytes);
            let valid = match master_key {
                Some(key) => validate_c9r_payload(key, &phys_name, &bytes).is_ok(),
                None => !bytes.is_empty(),
            };
            disk_files.insert(
                phys_name,
                DiskFileInfo {
                    mtime_ms,
                    sha256,
                    valid,
                },
            );
        }
    }

    ReplicaSnapshot {
        path: path.to_path_buf(),
        online: true,
        state,
        masterkey_bytes,
        masterkey_sha256,
        disk_files,
    }
}

fn decide_canonical_entry(snapshots: &[ReplicaSnapshot], phys_name: &str) -> CanonicalDecision {
    let mut best_present: Option<(usize, MirrorEntry)> = None;
    let mut best_deleted: Option<MirrorEntry> = None;
    let mut saw_corrupted = false;

    for (idx, snap) in snapshots.iter().enumerate() {
        if !snap.online {
            continue;
        }
        let manifest_entry = snap.state.entries.get(phys_name);
        let disk_info = snap.disk_files.get(phys_name);

        if let Some(disk) = disk_info {
            if !disk.valid {
                saw_corrupted = true;
            } else {
                let (rev, ts) = match manifest_entry {
                    Some(e) if e.state == EntryState::Present => (e.revision, e.updated_at_ms),
                    _ => (0, disk.mtime_ms),
                };
                let candidate = MirrorEntry {
                    state: EntryState::Present,
                    revision: rev,
                    updated_at_ms: ts,
                    sha256: Some(disk.sha256.clone()),
                };
                let replace = match &best_present {
                    None => true,
                    Some((_, cur)) => {
                        (candidate.revision, candidate.updated_at_ms)
                            > (cur.revision, cur.updated_at_ms)
                    }
                };
                if replace {
                    best_present = Some((idx, candidate));
                }
            }
        }

        if let Some(e) = manifest_entry
            && e.state == EntryState::Deleted
        {
            let replace = match &best_deleted {
                None => true,
                Some(cur) => (e.revision, e.updated_at_ms) > (cur.revision, cur.updated_at_ms),
            };
            if replace {
                best_deleted = Some(e.clone());
            }
        }
    }

    match (best_present, best_deleted) {
        (Some((src_idx, pres)), Some(del)) => {
            if (del.revision, del.updated_at_ms) > (pres.revision, pres.updated_at_ms) {
                CanonicalDecision::Deleted { entry: del }
            } else {
                CanonicalDecision::Present {
                    source_idx: src_idx,
                    entry: pres,
                }
            }
        }
        (Some((src_idx, pres)), None) => CanonicalDecision::Present {
            source_idx: src_idx,
            entry: pres,
        },
        (None, Some(del)) => CanonicalDecision::Deleted { entry: del },
        (None, None) => {
            if saw_corrupted {
                CanonicalDecision::Unrecoverable
            } else {
                CanonicalDecision::Deleted {
                    entry: MirrorEntry {
                        state: EntryState::Deleted,
                        revision: 0,
                        updated_at_ms: 0,
                        sha256: None,
                    },
                }
            }
        }
    }
}

fn find_canonical_masterkey(snapshots: &[ReplicaSnapshot]) -> Option<(usize, u64, u64, String)> {
    let mut best: Option<(usize, u64, u64, String)> = None;
    for (idx, snap) in snapshots.iter().enumerate() {
        if !snap.online {
            continue;
        }
        let Some(ref mk_hash) = snap.masterkey_sha256 else {
            continue;
        };
        let rev = snap.state.masterkey_revision;
        let ts = snap.state.masterkey_updated_at_ms;
        let replace = match &best {
            None => true,
            Some((_, cur_rev, cur_ts, _)) => (rev, ts) > (*cur_rev, *cur_ts),
        };
        if replace {
            best = Some((idx, rev, ts, mk_hash.clone()));
        }
    }
    best
}

fn collect_all_phys_names(snapshots: &[ReplicaSnapshot]) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for snap in snapshots {
        if !snap.online {
            continue;
        }
        for name in snap.disk_files.keys() {
            all.insert(name.clone());
        }
        for name in snap.state.entries.keys() {
            all.insert(name.clone());
        }
    }
    all
}

/// Computes health and sync status across all configured replicas.
pub fn mirror_status(
    replicas: &[PathBuf],
    master_key: Option<&[u8; 32]>,
) -> Result<MirrorStatusReport, String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let snapshots: Vec<ReplicaSnapshot> = replicas
        .iter()
        .map(|r| snapshot_replica(r, master_key))
        .collect();

    let online_replicas = snapshots.iter().filter(|s| s.online).count();
    let all_names = collect_all_phys_names(&snapshots);
    let canonical_mk = find_canonical_masterkey(&snapshots);

    let mut decisions: BTreeMap<String, CanonicalDecision> = BTreeMap::new();
    let mut total_logical_files = 0usize;
    let mut has_unrecoverable = false;

    for name in &all_names {
        let dec = decide_canonical_entry(&snapshots, name);
        match &dec {
            CanonicalDecision::Present { .. } => total_logical_files += 1,
            CanonicalDecision::Unrecoverable => has_unrecoverable = true,
            CanonicalDecision::Deleted { .. } => {}
        }
        decisions.insert(name.clone(), dec);
    }

    let mut replica_statuses = Vec::with_capacity(snapshots.len());
    let mut any_out_of_sync = false;

    for (idx, snap) in snapshots.iter().enumerate() {
        if !snap.online {
            any_out_of_sync = true;
            replica_statuses.push(ReplicaStatus {
                path: snap.path.to_string_lossy().to_string(),
                is_primary: idx == 0,
                online: false,
                masterkey_valid: false,
                masterkey_revision: 0,
                present_files: 0,
                missing_files: total_logical_files,
                stale_files: 0,
                corrupted_files: 0,
            });
            continue;
        }

        let mut present_files = 0usize;
        let mut missing_files = 0usize;
        let mut stale_files = 0usize;
        let mut corrupted_files = 0usize;

        for (name, dec) in &decisions {
            let disk = snap.disk_files.get(name);
            match dec {
                CanonicalDecision::Present { entry, .. } => match disk {
                    None => {
                        missing_files += 1;
                        any_out_of_sync = true;
                    }
                    Some(d) if !d.valid => {
                        corrupted_files += 1;
                        any_out_of_sync = true;
                    }
                    Some(d) => {
                        present_files += 1;
                        if entry.sha256.as_deref() != Some(d.sha256.as_str()) {
                            stale_files += 1;
                            any_out_of_sync = true;
                        }
                    }
                },
                CanonicalDecision::Deleted { .. } => {
                    if disk.is_some() {
                        stale_files += 1;
                        any_out_of_sync = true;
                    }
                }
                CanonicalDecision::Unrecoverable => {
                    if disk.is_some_and(|d| !d.valid) {
                        corrupted_files += 1;
                        any_out_of_sync = true;
                    }
                }
            }
        }

        let mk_valid = snap.masterkey_sha256.is_some();
        if let Some((_, best_rev, _, ref best_hash)) = canonical_mk
            && (snap.masterkey_sha256.as_deref() != Some(best_hash.as_str())
                || snap.state.masterkey_revision < best_rev)
        {
            any_out_of_sync = true;
        }
        if !mk_valid {
            any_out_of_sync = true;
        }

        replica_statuses.push(ReplicaStatus {
            path: snap.path.to_string_lossy().to_string(),
            is_primary: idx == 0,
            online: true,
            masterkey_valid: mk_valid,
            masterkey_revision: snap.state.masterkey_revision,
            present_files,
            missing_files,
            stale_files,
            corrupted_files,
        });
    }

    let health = if online_replicas == 0 || has_unrecoverable || canonical_mk.is_none() {
        MirrorHealth::Critical
    } else if online_replicas < snapshots.len() || any_out_of_sync {
        MirrorHealth::Degraded
    } else {
        MirrorHealth::Healthy
    };

    Ok(MirrorStatusReport {
        health,
        total_replicas: snapshots.len(),
        online_replicas,
        total_logical_files,
        replicas: replica_statuses,
    })
}

/// Synchronizes all online replicas: heals corrupted files from authenticated healthy copies,
/// copies missing/newer files, propagates tombstones, and aligns `masterkey.json`.
pub fn resilver_vault(
    replicas: &[PathBuf],
    master_key: Option<&[u8; 32]>,
    dry_run: bool,
) -> Result<ResilverReport, String> {
    if replicas.is_empty() {
        return Err("No vault replicas configured".to_string());
    }

    let mut snapshots: Vec<ReplicaSnapshot> = replicas
        .iter()
        .map(|r| snapshot_replica(r, master_key))
        .collect();

    let online_replicas = snapshots.iter().filter(|s| s.online).count();
    let offline_replicas: Vec<String> = snapshots
        .iter()
        .filter(|s| !s.online)
        .map(|s| s.path.to_string_lossy().to_string())
        .collect();

    if online_replicas == 0 {
        return Err("All vault replicas are offline; cannot resilver".to_string());
    }

    let mut files_copied = 0usize;
    let mut files_healed = 0usize;
    let mut files_deleted = 0usize;
    let mut masterkeys_synced = 0usize;
    let mut unrecoverable_corruptions = Vec::new();
    let mut dirty_states: Vec<bool> = vec![false; snapshots.len()];

    // 1. Align masterkey.json across online replicas
    if let Some((mk_src_idx, best_mk_rev, best_mk_ts, best_mk_hash)) =
        find_canonical_masterkey(&snapshots)
        && let Some(best_mk_bytes) = snapshots[mk_src_idx].masterkey_bytes.clone()
    {
        for (idx, snap) in snapshots.iter_mut().enumerate() {
            if !snap.online || idx == mk_src_idx {
                continue;
            }
            let needs_mk = snap.masterkey_sha256.as_deref() != Some(best_mk_hash.as_str())
                || snap.state.masterkey_revision < best_mk_rev;
            if needs_mk {
                masterkeys_synced += 1;
                if !dry_run {
                    let mk_path = snap.path.join("masterkey.json");
                    let bkup_path = snap.path.join("masterkey.json.bkup");
                    if mk_path.exists() {
                        let _ = fs::copy(&mk_path, &bkup_path);
                    }
                    atomic_write_bytes(&mk_path, &best_mk_bytes)?;
                    snap.state.masterkey_revision = best_mk_rev;
                    snap.state.masterkey_updated_at_ms = best_mk_ts;
                    dirty_states[idx] = true;
                }
            }
        }
    }

    // 2. Reconcile all .c9r entries & tombstones
    let all_names = collect_all_phys_names(&snapshots);

    for phys_name in all_names {
        let decision = decide_canonical_entry(&snapshots, &phys_name);
        match decision {
            CanonicalDecision::Present { source_idx, entry } => {
                let src_path = snapshots[source_idx].path.join("d").join(&phys_name);
                let mut cached_bytes: Option<Vec<u8>> = None;

                for (idx, snap) in snapshots.iter_mut().enumerate() {
                    if !snap.online {
                        continue;
                    }
                    let disk = snap.disk_files.get(&phys_name);
                    let needs_write = match disk {
                        None => {
                            files_copied += 1;
                            true
                        }
                        Some(d) if !d.valid => {
                            files_healed += 1;
                            true
                        }
                        Some(d) if entry.sha256.as_deref() != Some(d.sha256.as_str()) => {
                            files_copied += 1;
                            true
                        }
                        Some(_) => false,
                    };

                    if needs_write && !dry_run {
                        if cached_bytes.is_none() {
                            cached_bytes = Some(fs::read(&src_path).map_err(|e| {
                                format!("Failed reading source '{}': {e}", src_path.display())
                            })?);
                        }
                        if let Some(ref bytes) = cached_bytes {
                            atomic_write_bytes(&snap.path.join("d").join(&phys_name), bytes)?;
                        }
                    }

                    if !dry_run && snap.state.entries.get(&phys_name) != Some(&entry) {
                        snap.state.entries.insert(phys_name.clone(), entry.clone());
                        dirty_states[idx] = true;
                    }
                }
            }
            CanonicalDecision::Deleted { entry } => {
                for (idx, snap) in snapshots.iter_mut().enumerate() {
                    if !snap.online {
                        continue;
                    }
                    if snap.disk_files.contains_key(&phys_name) {
                        files_deleted += 1;
                        if !dry_run {
                            let target = snap.path.join("d").join(&phys_name);
                            if target.exists() {
                                fs::remove_file(&target).map_err(|e| {
                                    format!("Failed deleting '{}': {e}", target.display())
                                })?;
                            }
                        }
                    }
                    if !dry_run
                        && entry.revision > 0
                        && snap.state.entries.get(&phys_name) != Some(&entry)
                    {
                        snap.state.entries.insert(phys_name.clone(), entry.clone());
                        dirty_states[idx] = true;
                    }
                }
            }
            CanonicalDecision::Unrecoverable => {
                unrecoverable_corruptions.push(phys_name);
            }
        }
    }

    if !dry_run {
        for (idx, snap) in snapshots.iter().enumerate() {
            if snap.online && dirty_states[idx] {
                save_mirror_state(&snap.path, &snap.state)?;
            }
        }
    }

    Ok(ResilverReport {
        dry_run,
        online_replicas,
        offline_replicas,
        files_copied,
        files_healed,
        files_deleted,
        masterkeys_synced,
        unrecoverable_corruptions,
    })
}
