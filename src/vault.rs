use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::Rng;
use scrypt::{Params, scrypt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

static WRITE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, Debug)]
pub struct MasterKeyFile {
    pub salt: String,                 // Hex encoded salt
    pub encrypted_master_key: String, // Hex encoded (nonce + ciphertext)
    pub keyfile_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_check: Option<String>, // Domain-separated salted SHA-256 commitment of master_key
}

/// Computes a salted, domain-separated commitment to `master_key` for verifying recovery keys
/// without exposing key material or requiring non-empty vault contents.
pub fn compute_master_key_check(master_key: &[u8; 32], salt_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"krypthor-key-check-v1:");
    hasher.update(salt_bytes);
    hasher.update(master_key);
    hex::encode(hasher.finalize())
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// Derive a 32-byte key from password and salt using scrypt
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    // Standard parameters: N=16384 (log_n=14), r=8, p=1, len=32
    let params = Params::new(14, 8, 1).map_err(|e| e.to_string())?;
    let mut derived_key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut derived_key).map_err(|e| e.to_string())?;
    Ok(derived_key)
}

// Derive final key combining passphrase and optional keyfile
pub fn derive_final_key(
    password: &str,
    salt: &[u8],
    keyfile_path: Option<&Path>,
) -> Result<[u8; 32], String> {
    let mut base_key = derive_key(password, salt)?;
    if let Some(path) = keyfile_path {
        let mut keyfile_bytes = fs::read(path).map_err(|e| {
            base_key.zeroize();
            format!("Failed to read keyfile: {}", e)
        })?;
        let mut hasher = Sha256::new();
        hasher.update(&keyfile_bytes);
        keyfile_bytes.zeroize();
        let keyfile_hash = hasher.finalize();

        let mut final_hasher = Sha256::new();
        final_hasher.update(base_key);
        final_hasher.update(keyfile_hash);
        base_key.zeroize();
        let final_hash = final_hasher.finalize();

        let mut final_key = [0u8; 32];
        final_key.copy_from_slice(&final_hash);
        Ok(final_key)
    } else {
        Ok(base_key)
    }
}

// File payload format (v2, 36-byte header):
//   [0..4]   MAGIC "KRYP"
//   [4]      VERSION = 2
//   [5]      COMPRESSION (0 = None, 1 = Zstd)
//   [6..8]   RESERVED (0, 0)
//   [8..20]  PATH_NONCE (12-byte random CSPRNG nonce)
//   [20..32] CONTENT_NONCE (12-byte random CSPRNG nonce, guaranteed != PATH_NONCE)
//   [32..36] PATH_LEN (u32 big-endian)
//   [36..36+PATH_LEN] encrypted_path (AES-256-GCM with PATH_NONCE, AAD = header[0..8])
//   [36+PATH_LEN..]   encrypted_content (AES-256-GCM with CONTENT_NONCE, AAD = header[0..8] || PATH_NONCE || encrypted_path)
// Legacy v1 (24-byte header) and v0 (unversioned 16-byte header) remain readable for migration.

pub const PAYLOAD_MAGIC: &[u8; 4] = b"KRYP";
pub const PAYLOAD_VERSION_1: u8 = 1;
pub const PAYLOAD_VERSION_2: u8 = 2;
pub const PAYLOAD_V2_HEADER_LEN: usize = 36;

/// Returns the format version of an encrypted `.c9r` payload (2, 1, or 0 for unversioned legacy v0).
pub fn payload_format_version(payload: &[u8]) -> u8 {
    if payload.len() >= 24 && &payload[0..4] == PAYLOAD_MAGIC {
        payload[4]
    } else {
        0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionMode {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionAlgorithm {
    None = 0,
    Zstd = 1,
}

impl CompressionAlgorithm {
    pub fn from_u8(val: u8) -> Result<Self, String> {
        match val {
            0 => Ok(CompressionAlgorithm::None),
            1 => Ok(CompressionAlgorithm::Zstd),
            other => Err(format!("Unknown compression algorithm ID: {other}")),
        }
    }
}

pub fn is_already_compressed_extension(path: &str) -> bool {
    let p = Path::new(path);
    let ext = match p.extension().and_then(|e| e.to_str()) {
        Some(e) => e.to_ascii_lowercase(),
        None => return false,
    };

    let path_lower = path.to_ascii_lowercase();
    if path_lower.ends_with(".tar.gz")
        || path_lower.ends_with(".tar.bz2")
        || path_lower.ends_with(".tar.xz")
        || path_lower.ends_with(".tar.zst")
    {
        return true;
    }

    matches!(
        ext.as_str(),
        // Images
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "avif" | "heic" | "heif" | "ico" | "tiff" | "tif"
        // Archives / Compressed containers
        | "zip" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "zst" | "7z" | "rar" | "apk" | "jar" | "war" | "deb" | "rpm" | "iso"
        // Audio
        | "mp3" | "flac" | "aac" | "ogg" | "m4a" | "opus" | "wma"
        // Video
        | "mp4" | "mkv" | "avi" | "mov" | "webm" | "flv" | "wmv" | "m4v"
        // Packaged Documents
        | "pdf" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub"
    )
}

pub fn encrypt_file_payload(
    master_key: &[u8; 32],
    relative_path: &str,
    content: &[u8],
) -> Result<Vec<u8>, String> {
    encrypt_file_payload_with_compression(master_key, relative_path, content, CompressionMode::Auto)
}

pub fn encrypt_file_payload_with_compression(
    master_key: &[u8; 32],
    relative_path: &str,
    content: &[u8],
    compression_mode: CompressionMode,
) -> Result<Vec<u8>, String> {
    let (algorithm, data_to_encrypt) = match compression_mode {
        CompressionMode::Never => (
            CompressionAlgorithm::None,
            std::borrow::Cow::Borrowed(content),
        ),
        CompressionMode::Always => {
            let compressed = zstd::encode_all(content, 3)
                .map_err(|e| format!("Zstd compression failed: {e}"))?;
            (
                CompressionAlgorithm::Zstd,
                std::borrow::Cow::Owned(compressed),
            )
        }
        CompressionMode::Auto => {
            if is_already_compressed_extension(relative_path) {
                (
                    CompressionAlgorithm::None,
                    std::borrow::Cow::Borrowed(content),
                )
            } else {
                match zstd::encode_all(content, 3) {
                    Ok(compressed) if compressed.len() < content.len() => (
                        CompressionAlgorithm::Zstd,
                        std::borrow::Cow::Owned(compressed),
                    ),
                    _ => (
                        CompressionAlgorithm::None,
                        std::borrow::Cow::Borrowed(content),
                    ),
                }
            }
        }
    };

    let cipher = Aes256Gcm::new(master_key.into());

    // Generate two distinct random 12-byte nonces (eliminates AES-GCM nonce reuse)
    let mut path_nonce_bytes = [0u8; 12];
    let mut content_nonce_bytes = [0u8; 12];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut path_nonce_bytes);
    loop {
        rng.fill_bytes(&mut content_nonce_bytes);
        if content_nonce_bytes != path_nonce_bytes {
            break;
        }
    }
    let path_nonce = Nonce::from(path_nonce_bytes);
    let content_nonce = Nonce::from(content_nonce_bytes);

    let header: [u8; 8] = [
        PAYLOAD_MAGIC[0],
        PAYLOAD_MAGIC[1],
        PAYLOAD_MAGIC[2],
        PAYLOAD_MAGIC[3],
        PAYLOAD_VERSION_2,
        algorithm as u8,
        0u8,
        0u8,
    ];

    // Encrypt the path with header authenticated as AAD
    let encrypted_path = cipher
        .encrypt(
            &path_nonce,
            Payload {
                msg: relative_path.as_bytes(),
                aad: &header,
            },
        )
        .map_err(|e| format!("Path encryption failed: {e}"))?;

    // Bind content ciphertext cryptographically to header, path_nonce, and encrypted_path
    let mut content_aad = Vec::with_capacity(8 + 12 + encrypted_path.len());
    content_aad.extend_from_slice(&header);
    content_aad.extend_from_slice(&path_nonce_bytes);
    content_aad.extend_from_slice(&encrypted_path);

    let encrypted_content = cipher
        .encrypt(
            &content_nonce,
            Payload {
                msg: &data_to_encrypt,
                aad: &content_aad,
            },
        )
        .map_err(|e| format!("Content encryption failed: {e}"))?;

    let mut payload =
        Vec::with_capacity(PAYLOAD_V2_HEADER_LEN + encrypted_path.len() + encrypted_content.len());
    payload.extend_from_slice(&header);
    payload.extend_from_slice(&path_nonce_bytes);
    payload.extend_from_slice(&content_nonce_bytes);
    payload.extend_from_slice(&(encrypted_path.len() as u32).to_be_bytes());
    payload.extend_from_slice(&encrypted_path);
    payload.extend_from_slice(&encrypted_content);

    Ok(payload)
}

pub fn decrypt_file_payload(
    master_key: &[u8; 32],
    payload: &[u8],
) -> Result<(String, Vec<u8>), String> {
    if payload.len() < 16 {
        return Err("Payload too short".to_string());
    }

    let cipher = Aes256Gcm::new(master_key.into());

    if payload.len() >= 24 && &payload[0..4] == PAYLOAD_MAGIC {
        let version = payload[4];
        match version {
            PAYLOAD_VERSION_2 => {
                if payload.len() < PAYLOAD_V2_HEADER_LEN {
                    return Err("Payload v2 header too short".to_string());
                }
                let header = &payload[0..8];
                let algorithm = CompressionAlgorithm::from_u8(payload[5])?;
                let path_nonce_bytes = &payload[8..20];
                let content_nonce_bytes = &payload[20..32];
                if path_nonce_bytes == content_nonce_bytes {
                    return Err(
                        "Invalid v2 payload: path and content nonces must differ".to_string()
                    );
                }
                let path_nonce: &Nonce<_> = path_nonce_bytes
                    .try_into()
                    .map_err(|_| "Invalid path nonce length".to_string())?;
                let content_nonce: &Nonce<_> = content_nonce_bytes
                    .try_into()
                    .map_err(|_| "Invalid content nonce length".to_string())?;

                let path_len =
                    u32::from_be_bytes([payload[32], payload[33], payload[34], payload[35]])
                        as usize;
                let content_start = PAYLOAD_V2_HEADER_LEN
                    .checked_add(path_len)
                    .ok_or_else(|| "Invalid path length overflow".to_string())?;
                if payload.len() < content_start {
                    return Err("Invalid payload length".to_string());
                }

                let encrypted_path = &payload[PAYLOAD_V2_HEADER_LEN..content_start];
                let encrypted_content = &payload[content_start..];

                let decrypted_path_bytes = cipher
                    .decrypt(
                        path_nonce,
                        Payload {
                            msg: encrypted_path,
                            aad: header,
                        },
                    )
                    .map_err(|e| format!("Path decryption failed: {e}"))?;
                let relative_path = String::from_utf8(decrypted_path_bytes)
                    .map_err(|e| format!("Invalid UTF-8 in decrypted path: {e}"))?;

                let mut content_aad = Vec::with_capacity(8 + 12 + encrypted_path.len());
                content_aad.extend_from_slice(header);
                content_aad.extend_from_slice(path_nonce_bytes);
                content_aad.extend_from_slice(encrypted_path);

                let decrypted_content = cipher
                    .decrypt(
                        content_nonce,
                        Payload {
                            msg: encrypted_content,
                            aad: &content_aad,
                        },
                    )
                    .map_err(|e| format!("Content decryption failed: {e}"))?;

                let final_content = match algorithm {
                    CompressionAlgorithm::None => decrypted_content,
                    CompressionAlgorithm::Zstd => zstd::decode_all(&decrypted_content[..])
                        .map_err(|e| format!("Zstd decompression failed: {e}"))?,
                };

                Ok((relative_path, final_content))
            }
            PAYLOAD_VERSION_1 => {
                let algorithm = CompressionAlgorithm::from_u8(payload[5])?;
                let nonce_bytes = &payload[8..20];
                let nonce: &Nonce<_> = nonce_bytes
                    .try_into()
                    .map_err(|_| "Invalid nonce length".to_string())?;

                let path_len =
                    u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]])
                        as usize;
                if payload.len() < 24 + path_len {
                    return Err("Invalid payload length".to_string());
                }

                let encrypted_path = &payload[24..24 + path_len];
                let encrypted_content = &payload[24 + path_len..];

                let decrypted_path_bytes = cipher
                    .decrypt(nonce, encrypted_path)
                    .map_err(|e| format!("Path decryption failed: {e}"))?;
                let relative_path = String::from_utf8(decrypted_path_bytes)
                    .map_err(|e| format!("Invalid UTF-8 in decrypted path: {e}"))?;

                let decrypted_content = cipher
                    .decrypt(nonce, encrypted_content)
                    .map_err(|e| format!("Content decryption failed: {e}"))?;

                let final_content = match algorithm {
                    CompressionAlgorithm::None => decrypted_content,
                    CompressionAlgorithm::Zstd => zstd::decode_all(&decrypted_content[..])
                        .map_err(|e| format!("Zstd decompression failed: {e}"))?,
                };

                Ok((relative_path, final_content))
            }
            other => Err(format!("Unsupported payload version: {other}")),
        }
    } else {
        // Legacy v0 fallback (unversioned, uncompressed)
        let nonce_bytes = &payload[0..12];
        let nonce: &Nonce<_> = nonce_bytes
            .try_into()
            .map_err(|_| "Invalid nonce length".to_string())?;

        let path_len =
            u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]) as usize;
        if payload.len() < 16 + path_len {
            return Err("Invalid payload length".to_string());
        }

        let encrypted_path = &payload[16..16 + path_len];
        let encrypted_content = &payload[16 + path_len..];

        let decrypted_path_bytes = cipher
            .decrypt(nonce, encrypted_path)
            .map_err(|e| format!("Path decryption failed: {e}"))?;
        let relative_path = String::from_utf8(decrypted_path_bytes)
            .map_err(|e| format!("Invalid UTF-8 in decrypted path: {e}"))?;

        let decrypted_content = cipher
            .decrypt(nonce, encrypted_content)
            .map_err(|e| format!("Content decryption failed: {e}"))?;

        Ok((relative_path, decrypted_content))
    }
}

/// Validates that a vault-relative path is strictly relative and contains no path traversal
/// segments (`..`, `.`), root prefixes, drive letters, or NUL bytes.
pub fn validate_safe_relative_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("Invalid path: NUL byte not allowed".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!(
            "Invalid path '{raw}': absolute paths are not allowed"
        ));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
    {
        return Err(format!(
            "Invalid path '{raw}': drive prefixes are not allowed"
        ));
    }
    if normalized.is_empty() {
        return Err("Invalid path: path cannot be empty".to_string());
    }

    let mut clean_parts = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!(
                "Invalid path '{raw}': contains forbidden path segment '{part}'"
            ));
        }
        clean_parts.push(part);
    }

    let joined = clean_parts.join("/");
    for comp in Path::new(&joined).components() {
        if !matches!(comp, std::path::Component::Normal(_)) {
            return Err(format!(
                "Invalid path '{raw}': contains non-normal path component"
            ));
        }
    }
    Ok(joined)
}

// Generate the physical filename (obfuscated) deterministic from the relative path
pub fn get_physical_filename(master_key: &[u8; 32], relative_path: &str) -> String {
    // We can use Sha256(master_key || relative_path)
    let mut hasher = Sha256::new();
    hasher.update(master_key);
    hasher.update(relative_path.as_bytes());
    let result = hasher.finalize();
    format!("{}.c9r", hex::encode(result))
}

pub fn generate_secure_password(length: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*-_=+?";
    let mut rng = rand::rng();
    let mut bytes = vec![0u8; length];
    rng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| CHARSET[(*b as usize) % CHARSET.len()] as char)
        .collect()
}

pub fn password_strength_score(pw: &str) -> (u8, &'static str) {
    if pw.is_empty() {
        return (0, "");
    }
    let mut score = 0;
    if pw.len() >= 8 {
        score += 1;
    }
    if pw.len() >= 14 {
        score += 1;
    }
    if pw.len() >= 20 {
        score += 1;
    }
    if pw.chars().any(|c| c.is_lowercase()) && pw.chars().any(|c| c.is_uppercase()) {
        score += 1;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        score += 1;
    }
    if pw.chars().any(|c| !c.is_alphanumeric()) {
        score += 1;
    }

    match score {
        0..=2 => (1, "Weak"),
        3..=4 => (2, "Medium"),
        5 => (3, "Strong"),
        _ => (4, "Excellent"),
    }
}

pub fn create_vault(
    vault_dir: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<(), String> {
    println!("[DEBUG] create_vault: Starting for dir: {:?}", vault_dir);

    if !vault_dir.exists() {
        println!("[DEBUG] create_vault: Creating vault_dir...");
        fs::create_dir_all(vault_dir)
            .map_err(|e| format!("fs::create_dir_all(vault_dir) failed: {}", e))?;
    }

    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        println!("[DEBUG] create_vault: Creating d_dir: {:?}", d_dir);
        fs::create_dir_all(&d_dir)
            .map_err(|e| format!("fs::create_dir_all(d_dir) failed: {}", e))?;
    }

    // Generate salt
    println!("[DEBUG] create_vault: Generating salt...");
    let mut salt = [0u8; 32];
    rand::rng().fill_bytes(&mut salt);

    // Derive key combining password and keyfile
    println!("[DEBUG] create_vault: Deriving key...");
    let mut derived_key = derive_final_key(password, &salt, keyfile_path)?;

    // Generate master key
    println!("[DEBUG] create_vault: Generating master key...");
    let mut master_key = [0u8; 32];
    rand::rng().fill_bytes(&mut master_key);

    // Encrypt master key with derived key
    println!("[DEBUG] create_vault: Encrypting master key...");
    let cipher = Aes256Gcm::new((&derived_key).into());
    derived_key.zeroize();
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let encrypted = cipher.encrypt(&nonce, master_key.as_ref()).map_err(|e| {
        master_key.zeroize();
        format!("Master key encryption failed: {}", e)
    })?;

    let mut encrypted_payload = Vec::new();
    encrypted_payload.extend_from_slice(&nonce_bytes);
    encrypted_payload.extend_from_slice(&encrypted);

    let key_check = compute_master_key_check(&master_key, &salt);
    master_key.zeroize();

    let key_file = MasterKeyFile {
        salt: hex::encode(salt),
        encrypted_master_key: hex::encode(encrypted_payload),
        keyfile_required: Some(keyfile_path.is_some()),
        key_check: Some(key_check),
    };

    let key_file_path = vault_dir.join("masterkey.json");
    let key_file_tmp = vault_dir.join("masterkey.json.tmp");
    println!("[DEBUG] create_vault: Serializing masterkey.json content...");
    let key_file_content = serde_json::to_string_pretty(&key_file)
        .map_err(|e| format!("serde_json::to_string_pretty failed: {}", e))?;

    println!(
        "[DEBUG] create_vault: Writing masterkey.json at {:?}",
        key_file_path
    );
    fs::write(&key_file_tmp, key_file_content.as_bytes())
        .map_err(|e| format!("fs::write(masterkey.json.tmp) failed: {}", e))?;
    fs::rename(&key_file_tmp, &key_file_path)
        .map_err(|e| format!("fs::rename(masterkey.json) failed: {}", e))?;

    // Create initial backup
    let bkup_path = vault_dir.join("masterkey.json.bkup");
    let _ = fs::copy(&key_file_path, &bkup_path);

    // Create an empty vault config atomically
    let vault_config_path = vault_dir.join("vault.json");
    let vault_config_tmp = vault_dir.join("vault.json.tmp");
    println!(
        "[DEBUG] create_vault: Writing vault.json at {:?}",
        vault_config_path
    );
    fs::write(&vault_config_tmp, b"{\"version\": 8}")
        .map_err(|e| format!("fs::write(vault.json.tmp) failed: {}", e))?;
    fs::rename(&vault_config_tmp, &vault_config_path)
        .map_err(|e| format!("fs::rename(vault.json) failed: {}", e))?;

    println!("[DEBUG] create_vault: Finished successfully!");
    Ok(())
}

pub fn change_vault_password(
    vault_dir: &Path,
    old_password: &str,
    old_keyfile: Option<&Path>,
    new_password: &str,
    new_keyfile: Option<&Path>,
) -> Result<(), String> {
    // 1. Decrypt existing master key
    let mut master_key = unlock_vault(vault_dir, old_password, old_keyfile)?;

    // 2. Generate new salt
    let mut new_salt = [0u8; 32];
    rand::rng().fill_bytes(&mut new_salt);

    // 3. Derive new key combining new password and new keyfile
    let mut derived_key =
        derive_final_key(new_password, &new_salt, new_keyfile).inspect_err(|_| {
            master_key.zeroize();
        })?;

    // 4. Re-encrypt the existing master key
    let cipher = Aes256Gcm::new((&derived_key).into());
    derived_key.zeroize();
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let encrypted = cipher.encrypt(&nonce, master_key.as_ref()).map_err(|e| {
        master_key.zeroize();
        format!("Master key re-encryption failed: {}", e)
    })?;

    let mut encrypted_payload = Vec::new();
    encrypted_payload.extend_from_slice(&nonce_bytes);
    encrypted_payload.extend_from_slice(&encrypted);

    let key_check = compute_master_key_check(&master_key, &new_salt);
    master_key.zeroize();

    let key_file = MasterKeyFile {
        salt: hex::encode(new_salt),
        encrypted_master_key: hex::encode(encrypted_payload),
        keyfile_required: Some(new_keyfile.is_some()),
        key_check: Some(key_check),
    };

    let key_file_path = vault_dir.join("masterkey.json");
    let bkup_path = vault_dir.join("masterkey.json.bkup");
    if key_file_path.exists() {
        let _ = fs::copy(&key_file_path, &bkup_path);
    }

    let key_file_tmp = vault_dir.join("masterkey.json.tmp");
    let key_file_content = serde_json::to_string_pretty(&key_file)
        .map_err(|e| format!("serde_json::to_string_pretty failed: {}", e))?;

    fs::write(&key_file_tmp, key_file_content.as_bytes())
        .map_err(|e| format!("fs::write(masterkey.json.tmp) failed: {}", e))?;
    fs::rename(&key_file_tmp, &key_file_path)
        .map_err(|e| format!("fs::rename(masterkey.json) failed: {}", e))?;

    Ok(())
}

pub fn load_master_key_file(vault_dir: &Path) -> Result<MasterKeyFile, String> {
    let key_file_path = vault_dir.join("masterkey.json");
    let bkup_path = vault_dir.join("masterkey.json.bkup");

    let parse_file = |path: &Path| -> Result<MasterKeyFile, String> {
        let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse {}: {}", path.display(), e))
    };

    if key_file_path.exists() {
        match parse_file(&key_file_path) {
            Ok(kf) => Ok(kf),
            Err(primary_err) => {
                if bkup_path.exists() {
                    parse_file(&bkup_path).map_err(|bkup_err| {
                        format!("Failed to parse masterkey.json ({primary_err}) and masterkey.json.bkup ({bkup_err})")
                    })
                } else {
                    Err(primary_err)
                }
            }
        }
    } else if bkup_path.exists() {
        parse_file(&bkup_path)
    } else {
        Err("masterkey.json not found".to_string())
    }
}

pub fn create_masterkey_backup(
    vault_dir: &Path,
    custom_backup_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let primary_path = vault_dir.join("masterkey.json");
    if !primary_path.exists() {
        return Err("masterkey.json not found to backup".to_string());
    }

    let content = fs::read_to_string(&primary_path)
        .map_err(|e| format!("Failed to read masterkey.json: {e}"))?;

    // Verify validity before creating backup
    let _key_file: MasterKeyFile = serde_json::from_str(&content)
        .map_err(|e| format!("Cannot backup invalid masterkey: {e}"))?;

    let dest = match custom_backup_path {
        Some(p) => p.to_path_buf(),
        None => {
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            vault_dir.join(format!("masterkey.json.bkup.{timestamp}"))
        }
    };

    fs::write(&dest, content.as_bytes())
        .map_err(|e| format!("Failed to write backup to {}: {e}", dest.display()))?;

    // Also ensure default masterkey.json.bkup is up to date
    let default_bkup = vault_dir.join("masterkey.json.bkup");
    let _ = fs::copy(&primary_path, &default_bkup);

    Ok(dest)
}

pub fn restore_masterkey_backup(
    vault_dir: &Path,
    custom_backup_path: Option<&Path>,
) -> Result<(), String> {
    let bkup_path = match custom_backup_path {
        Some(p) => p.to_path_buf(),
        None => vault_dir.join("masterkey.json.bkup"),
    };

    if !bkup_path.exists() {
        return Err(format!("Backup file not found at {}", bkup_path.display()));
    }

    let content =
        fs::read_to_string(&bkup_path).map_err(|e| format!("Failed to read backup file: {e}"))?;

    // Verify it is a valid MasterKeyFile
    let _key_file: MasterKeyFile = serde_json::from_str(&content)
        .map_err(|e| format!("Backup file is not a valid masterkey: {e}"))?;

    let primary_path = vault_dir.join("masterkey.json");
    let tmp_path = vault_dir.join("masterkey.json.tmp");

    fs::write(&tmp_path, content.as_bytes())
        .map_err(|e| format!("Failed to write temporary masterkey: {e}"))?;
    fs::rename(&tmp_path, &primary_path)
        .map_err(|e| format!("Failed to atomically restore masterkey: {e}"))?;

    Ok(())
}

pub fn export_recovery_key(master_key: &[u8; 32]) -> String {
    let hex_key = hex::encode_upper(master_key);
    hex_key
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn unlock_vault_with_recovery_key(recovery_key: &str) -> Result<[u8; 32], String> {
    let mut clean = recovery_key.replace(['-', ' ', '\n', '\t'], "");
    let decode_res = hex::decode(&clean);
    clean.zeroize();
    let mut bytes = decode_res.map_err(|e| format!("Invalid recovery key format: {e}"))?;
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err("Recovery key must be 32 bytes (64 hex characters)".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(key)
}

/// Cryptographically verifies that a parsed 32-byte recovery key actually belongs to `vault_dir`.
/// Uses the salted `key_check` commitment in `masterkey.json` when available, and falls back to
/// authenticating existing `.c9r` payloads for legacy vaults without `key_check`.
pub fn verify_recovery_key_for_vault(
    vault_dir: &Path,
    master_key: &[u8; 32],
) -> Result<(), String> {
    let key_file = load_master_key_file(vault_dir)?;
    let salt = hex::decode(&key_file.salt).map_err(|e| format!("Invalid salt encoding: {e}"))?;

    if let Some(ref stored_check) = key_file.key_check {
        let expected = compute_master_key_check(master_key, &salt);
        if constant_time_str_eq(&expected, stored_check) {
            return Ok(());
        }
        return Err("Recovery key does not match this vault".to_string());
    }

    // Legacy vault without key_check: verify against existing .c9r files
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Err(
            "Legacy vault has no key_check metadata and no files to verify recovery key against"
                .to_string(),
        );
    }

    let mut c9r_count = 0usize;
    let mut valid_count = 0usize;
    for entry in fs::read_dir(&d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "c9r") {
            c9r_count += 1;
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if let Ok(payload) = fs::read(&path)
                && let Ok((rel_path, _)) = decrypt_file_payload(master_key, &payload)
                && get_physical_filename(master_key, &rel_path) == file_name
            {
                valid_count += 1;
                break;
            }
        }
    }

    if c9r_count == 0 {
        return Err(
            "Legacy vault has no key_check metadata and no files to verify recovery key against"
                .to_string(),
        );
    }
    if valid_count == 0 {
        return Err("Recovery key does not match this vault".to_string());
    }
    Ok(())
}

pub fn unlock_vault(
    vault_dir: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
) -> Result<[u8; 32], String> {
    let key_file = load_master_key_file(vault_dir)?;

    let keyfile_req = key_file.keyfile_required.unwrap_or(false);
    if keyfile_req && keyfile_path.is_none() {
        return Err("Keyfile is required for this vault.".to_string());
    }
    if !keyfile_req && keyfile_path.is_some() {
        return Err("This vault does not use a keyfile.".to_string());
    }

    let salt = hex::decode(&key_file.salt).map_err(|e| format!("Invalid salt encoding: {}", e))?;

    let mut derived_key = derive_final_key(password, &salt, keyfile_path)?;

    let encrypted_payload = hex::decode(&key_file.encrypted_master_key).map_err(|e| {
        derived_key.zeroize();
        format!("Invalid encrypted master key encoding: {}", e)
    })?;

    if encrypted_payload.len() < 12 {
        derived_key.zeroize();
        return Err("Invalid encrypted master key payload".to_string());
    }

    let nonce_bytes = &encrypted_payload[0..12];
    let ciphertext = &encrypted_payload[12..];

    let cipher = Aes256Gcm::new((&derived_key).into());
    derived_key.zeroize();
    let nonce: &Nonce<_> = nonce_bytes
        .try_into()
        .map_err(|_| "Invalid nonce length".to_string())?;

    let mut decrypted = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Incorrect password or keyfile".to_string())?;

    if decrypted.len() != 32 {
        decrypted.zeroize();
        return Err("Decrypted key size is incorrect".to_string());
    }

    let mut master_key = [0u8; 32];
    master_key.copy_from_slice(&decrypted);
    decrypted.zeroize();

    Ok(master_key)
}

pub fn write_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
    content: &[u8],
) -> Result<(), String> {
    write_file_with_compression(
        vault_dir,
        master_key,
        relative_path,
        content,
        CompressionMode::Auto,
    )
}

pub fn write_file_with_compression(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
    content: &[u8],
    compression_mode: CompressionMode,
) -> Result<(), String> {
    let safe_path = validate_safe_relative_path(relative_path)?;
    let phys_name = get_physical_filename(master_key, &safe_path);
    let phys_path = vault_dir.join("d").join(&phys_name);

    let payload =
        encrypt_file_payload_with_compression(master_key, &safe_path, content, compression_mode)?;

    let count = WRITE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = vault_dir
        .join("d")
        .join(format!("{phys_name}.tmp.{}.{count}", std::process::id()));

    fs::write(&tmp_path, &payload).map_err(|e| e.to_string())?;
    fs::rename(&tmp_path, &phys_path).map_err(|e| e.to_string())?;

    Ok(())
}

pub fn write_file_from_reader<R: Read>(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
    reader: R,
) -> Result<u64, String> {
    write_file_from_reader_with_compression(
        vault_dir,
        master_key,
        relative_path,
        reader,
        CompressionMode::Auto,
    )
}

pub fn write_file_from_reader_with_compression<R: Read>(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
    mut reader: R,
    compression_mode: CompressionMode,
) -> Result<u64, String> {
    let mut buffer = Vec::new();
    reader.read_to_end(&mut buffer).map_err(|e| e.to_string())?;
    let len = buffer.len() as u64;
    write_file_with_compression(
        vault_dir,
        master_key,
        relative_path,
        &buffer,
        compression_mode,
    )?;
    Ok(len)
}

pub fn read_file_to_writer<W: Write>(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
    mut writer: W,
) -> Result<u64, String> {
    let content = read_file(vault_dir, master_key, relative_path)?;
    let len = content.len() as u64;
    writer.write_all(&content).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    Ok(len)
}

pub fn read_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<Vec<u8>, String> {
    let phys_name = get_physical_filename(master_key, relative_path);
    let phys_path = vault_dir.join("d").join(phys_name);

    if !phys_path.exists() {
        return Err("File not found in vault".to_string());
    }

    let mut file = File::open(phys_path).map_err(|e| e.to_string())?;
    let mut payload = Vec::new();
    file.read_to_end(&mut payload).map_err(|e| e.to_string())?;

    let (decrypted_path, content) = decrypt_file_payload(master_key, &payload)?;
    if decrypted_path != relative_path {
        return Err(format!(
            "Path mismatch: file integrity compromised (expected '{relative_path}', found '{decrypted_path}')"
        ));
    }
    Ok(content)
}

pub fn delete_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<(), String> {
    let phys_name = get_physical_filename(master_key, relative_path);
    let phys_path = vault_dir.join("d").join(phys_name);

    if phys_path.exists() {
        fs::remove_file(phys_path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn rename_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    old_rel_path: &str,
    new_rel_path: &str,
) -> Result<(), String> {
    if old_rel_path == new_rel_path {
        return Ok(());
    }
    let content = read_file(vault_dir, master_key, old_rel_path)?;
    write_file(vault_dir, master_key, new_rel_path, &content)?;
    delete_file(vault_dir, master_key, old_rel_path)?;
    Ok(())
}

pub fn rename_dir(
    vault_dir: &Path,
    master_key: &[u8; 32],
    old_prefix: &str,
    new_prefix: &str,
) -> Result<(), String> {
    let old_p = old_prefix.trim().trim_matches('/');
    let new_p = new_prefix.trim().trim_matches('/');
    if old_p == new_p {
        return Ok(());
    }
    let files = list_files(vault_dir, master_key)?;
    let old_with_slash = format!("{old_p}/");

    for file in files {
        if let Some(suffix) = file.strip_prefix(&old_with_slash) {
            let new_path = format!("{new_p}/{suffix}");
            rename_file(vault_dir, master_key, &file, &new_path)?;
        } else if file == old_p {
            rename_file(vault_dir, master_key, &file, new_p)?;
        }
    }
    Ok(())
}

pub fn copy_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    src_rel_path: &str,
    dst_rel_path: &str,
) -> Result<(), String> {
    let src = src_rel_path.trim().trim_matches('/');
    let dst = dst_rel_path.trim().trim_matches('/');
    if src == dst {
        return Ok(());
    }
    let content = read_file(vault_dir, master_key, src)?;
    write_file(vault_dir, master_key, dst, &content)?;
    Ok(())
}

pub fn copy_dir(
    vault_dir: &Path,
    master_key: &[u8; 32],
    src_prefix: &str,
    dst_prefix: &str,
) -> Result<usize, String> {
    let src_p = src_prefix.trim().trim_matches('/');
    let dst_p = dst_prefix.trim().trim_matches('/');
    if src_p == dst_p {
        return Ok(0);
    }
    let files = list_files(vault_dir, master_key)?;
    let src_with_slash = format!("{src_p}/");
    let mut count = 0;

    for file in files {
        if let Some(suffix) = file.strip_prefix(&src_with_slash) {
            let new_path = format!("{dst_p}/{suffix}");
            let content = read_file(vault_dir, master_key, &file)?;
            write_file(vault_dir, master_key, &new_path, &content)?;
            if !file.ends_with("/.keep") && file != ".keep" {
                count += 1;
            }
        } else if file == src_p {
            let content = read_file(vault_dir, master_key, &file)?;
            write_file(vault_dir, master_key, dst_p, &content)?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn delete_dir(
    vault_dir: &Path,
    master_key: &[u8; 32],
    dir_prefix: &str,
) -> Result<usize, String> {
    let p = dir_prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Err("Cannot delete root directory".to_string());
    }
    let files = list_files(vault_dir, master_key)?;
    let p_with_slash = format!("{p}/");
    let mut deleted_count = 0;

    for file in files {
        if file.starts_with(&p_with_slash) || file == p {
            delete_file(vault_dir, master_key, &file)?;
            deleted_count += 1;
        }
    }
    Ok(deleted_count)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrashItem {
    pub trash_path: String,
    pub original_path: String,
    pub deleted_at: u64,
    pub size_bytes: u64,
}

pub fn move_to_trash(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let clean = relative_path.trim().trim_matches('/');
    if clean.is_empty() {
        return Err("Cannot move root directory to trash".to_string());
    }

    let trash_path = format!(".trash/{now}##{clean}");
    rename_file(vault_dir, master_key, clean, &trash_path)?;
    Ok(trash_path)
}

pub fn move_dir_to_trash(
    vault_dir: &Path,
    master_key: &[u8; 32],
    dir_prefix: &str,
) -> Result<(String, usize), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let p = dir_prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Err("Cannot move root directory to trash".to_string());
    }

    let trash_dir = format!(".trash/{now}##{p}");
    let files = list_files(vault_dir, master_key)?;
    let p_with_slash = format!("{p}/");
    let mut moved_count = 0;

    for file in files {
        if let Some(suffix) = file.strip_prefix(&p_with_slash) {
            let new_path = format!("{trash_dir}/{suffix}");
            rename_file(vault_dir, master_key, &file, &new_path)?;
            if !file.ends_with("/.keep") && file != ".keep" {
                moved_count += 1;
            }
        } else if file == p {
            rename_file(vault_dir, master_key, &file, &trash_dir)?;
            moved_count += 1;
        }
    }

    Ok((trash_dir, moved_count))
}

pub fn list_trash(vault_dir: &Path, master_key: &[u8; 32]) -> Result<Vec<TrashItem>, String> {
    let all = list_files_with_details(vault_dir, master_key)?;
    let mut items = Vec::new();

    for item in all {
        if let Some(rest) = item.path.strip_prefix(".trash/") {
            if item.path.ends_with("/.keep") {
                continue;
            }
            if let Some((ts_str, orig_path)) = rest.split_once("##") {
                let deleted_at = ts_str.parse::<u64>().unwrap_or(0);
                items.push(TrashItem {
                    trash_path: item.path.clone(),
                    original_path: orig_path.to_string(),
                    deleted_at,
                    size_bytes: item.size,
                });
            } else {
                items.push(TrashItem {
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

pub fn restore_trash_item(
    vault_dir: &Path,
    master_key: &[u8; 32],
    trash_path: &str,
) -> Result<String, String> {
    let rest = trash_path
        .strip_prefix(".trash/")
        .ok_or_else(|| "Invalid trash path: must start with .trash/".to_string())?;

    let original_path = if let Some((_, orig)) = rest.split_once("##") {
        orig
    } else {
        rest
    };

    let phys_name = get_physical_filename(master_key, original_path);
    let phys_path = vault_dir.join("d").join(phys_name);

    let final_dest = if phys_path.exists() {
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

    rename_file(vault_dir, master_key, trash_path, &final_dest)?;
    Ok(final_dest)
}

pub fn empty_trash(vault_dir: &Path, master_key: &[u8; 32]) -> Result<usize, String> {
    let all = list_files(vault_dir, master_key)?;
    let mut deleted_count = 0;

    for path in all {
        if path.starts_with(".trash/") {
            delete_file(vault_dir, master_key, &path)?;
            deleted_count += 1;
        }
    }

    Ok(deleted_count)
}

pub fn prune_trash(
    vault_dir: &Path,
    master_key: &[u8; 32],
    older_than_secs: u64,
) -> Result<usize, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let trash_items = list_trash(vault_dir, master_key)?;
    let mut deleted_count = 0;

    for item in trash_items {
        if item.deleted_at > 0 && now.saturating_sub(item.deleted_at) >= older_than_secs {
            delete_file(vault_dir, master_key, &item.trash_path)?;
            deleted_count += 1;
        }
    }

    Ok(deleted_count)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileItem {
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub modified: Option<u64>,
}

fn days_to_civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

pub fn format_timestamp(secs: u64) -> String {
    let days = secs / 86400;
    let rem_secs = secs % 86400;
    let hours = rem_secs / 3600;
    let minutes = (rem_secs % 3600) / 60;
    let (y, m, d) = days_to_civil(days);
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{minutes:02}")
}

pub fn list_files_with_details(
    vault_dir: &Path,
    master_key: &[u8; 32],
) -> Result<Vec<FileItem>, String> {
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Ok(Vec::new());
    }

    let mut files = Vec::new();
    for entry in fs::read_dir(d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "c9r") {
            let modified = entry.metadata().ok().and_then(|meta| {
                meta.modified().ok().and_then(|t| {
                    t.duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|d| d.as_secs())
                })
            });
            let mut file = File::open(&path).map_err(|e| e.to_string())?;
            let mut payload = Vec::new();
            if file.read_to_end(&mut payload).is_ok()
                && let Ok((rel_path, content)) = decrypt_file_payload(master_key, &payload)
            {
                files.push(FileItem {
                    path: rel_path,
                    size: content.len() as u64,
                    modified,
                });
            }
        }
    }

    // Sort files alphabetically by path
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

pub fn find_files(
    vault_dir: &Path,
    master_key: &[u8; 32],
    query: &str,
) -> Result<Vec<FileItem>, String> {
    let all = list_files_with_details(vault_dir, master_key)?;
    let q = query.to_lowercase();
    Ok(all
        .into_iter()
        .filter(|item| {
            !item.path.ends_with("/.keep")
                && !item.path.starts_with(".trash/")
                && item.path.to_lowercase().contains(&q)
        })
        .collect())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrepMatch {
    pub line_number: usize,
    pub line: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileGrepResult {
    pub path: String,
    pub matches: Vec<GrepMatch>,
}

pub fn grep_vault(
    vault_dir: &Path,
    master_key: &[u8; 32],
    pattern: &str,
    case_sensitive: bool,
    subfolder: Option<&str>,
    max_matches_per_file: Option<usize>,
) -> Result<Vec<FileGrepResult>, String> {
    if pattern.is_empty() {
        return Ok(Vec::new());
    }

    let files = list_files(vault_dir, master_key)?;
    let mut results = Vec::new();
    let pat_lower = if case_sensitive {
        String::new()
    } else {
        pattern.to_lowercase()
    };

    let norm_subfolder = subfolder.and_then(|s| {
        let trimmed = s.trim_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    });

    let max_matches = max_matches_per_file.unwrap_or(100);

    for rel_path in files {
        if rel_path.ends_with("/.keep") || rel_path == ".keep" || rel_path.starts_with(".trash/") {
            continue;
        }

        if let Some(ref sub) = norm_subfolder
            && !rel_path.starts_with(sub)
        {
            continue;
        }

        let content = match read_file(vault_dir, master_key, &rel_path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        // Binary check: skip files containing NUL bytes in the first 1024 bytes
        let check_len = content.len().min(1024);
        if content[..check_len].contains(&0) {
            continue;
        }

        // Must be valid UTF-8
        let text = match std::str::from_utf8(&content) {
            Ok(t) => t,
            Err(_) => continue,
        };

        let mut file_matches = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let matched = if case_sensitive {
                line.contains(pattern)
            } else {
                line.to_lowercase().contains(&pat_lower)
            };

            if matched {
                let trimmed_line = if line.chars().count() > 300 {
                    let mut s: String = line.chars().take(300).collect();
                    s.push_str("...");
                    s
                } else {
                    line.to_string()
                };

                file_matches.push(GrepMatch {
                    line_number: idx + 1,
                    line: trimmed_line,
                });

                if file_matches.len() >= max_matches {
                    break;
                }
            }
        }

        if !file_matches.is_empty() {
            results.push(FileGrepResult {
                path: rel_path,
                matches: file_matches,
            });
        }
    }

    Ok(results)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DiffChunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DiffResult {
    pub are_identical: bool,
    pub label_a: String,
    pub label_b: String,
    pub additions: usize,
    pub deletions: usize,
    pub chunks: Vec<DiffChunk>,
    pub unified_diff: String,
}

pub fn compute_unified_diff(
    text_a: &str,
    text_b: &str,
    label_a: &str,
    label_b: &str,
) -> DiffResult {
    if text_a == text_b {
        return DiffResult {
            are_identical: true,
            label_a: label_a.to_string(),
            label_b: label_b.to_string(),
            additions: 0,
            deletions: 0,
            chunks: Vec::new(),
            unified_diff: String::new(),
        };
    }

    let lines_a: Vec<&str> = text_a.lines().collect();
    let lines_b: Vec<&str> = text_b.lines().collect();

    let n = lines_a.len();
    let m = lines_b.len();

    let max_lines = 1000;
    let clamped_n = n.min(max_lines);
    let clamped_m = m.min(max_lines);

    let mut dp = vec![vec![0u32; clamped_m + 1]; clamped_n + 1];

    for i in 0..clamped_n {
        for j in 0..clamped_m {
            if lines_a[i] == lines_b[j] {
                dp[i + 1][j + 1] = dp[i][j] + 1;
            } else {
                dp[i + 1][j + 1] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut edits: Vec<(char, String)> = Vec::new();
    let mut i = clamped_n;
    let mut j = clamped_m;

    while i > 0 || j > 0 {
        if i > 0 && j > 0 && lines_a[i - 1] == lines_b[j - 1] {
            edits.push((' ', lines_a[i - 1].to_string()));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i][j - 1] >= dp[i - 1][j]) {
            edits.push(('+', lines_b[j - 1].to_string()));
            j -= 1;
        } else if i > 0 && (j == 0 || dp[i][j - 1] < dp[i - 1][j]) {
            edits.push(('-', lines_a[i - 1].to_string()));
            i -= 1;
        }
    }

    edits.reverse();

    let mut additions = 0;
    let mut deletions = 0;
    let mut diff_lines = Vec::new();

    diff_lines.push(format!("--- {}", label_a));
    diff_lines.push(format!("+++ {}", label_b));

    let mut chunk_lines = Vec::new();
    for (op, line) in edits {
        match op {
            '+' => {
                additions += 1;
                chunk_lines.push(format!("+{}", line));
            }
            '-' => {
                deletions += 1;
                chunk_lines.push(format!("-{}", line));
            }
            ' ' => {
                chunk_lines.push(format!(" {}", line));
            }
            _ => {}
        }
    }

    let header = format!(
        "@@ -1,{} +1,{} @@",
        lines_a.len().max(1),
        lines_b.len().max(1)
    );
    diff_lines.push(header);
    diff_lines.extend(chunk_lines.clone());

    let unified_diff = diff_lines.join("\n");

    let chunk = DiffChunk {
        old_start: 1,
        old_lines: lines_a.len(),
        new_start: 1,
        new_lines: lines_b.len(),
        lines: chunk_lines,
    };

    DiffResult {
        are_identical: false,
        label_a: label_a.to_string(),
        label_b: label_b.to_string(),
        additions,
        deletions,
        chunks: vec![chunk],
        unified_diff,
    }
}

pub fn diff_vault_files(
    vault_dir: &Path,
    master_key: &[u8; 32],
    file_a: &str,
    file_b: &str,
) -> Result<DiffResult, String> {
    let content_a = read_file(vault_dir, master_key, file_a)?;
    let content_b = read_file(vault_dir, master_key, file_b)?;

    let text_a = std::str::from_utf8(&content_a)
        .map_err(|_| format!("File '{file_a}' is a binary file; text diff not supported"))?;
    let text_b = std::str::from_utf8(&content_b)
        .map_err(|_| format!("File '{file_b}' is a binary file; text diff not supported"))?;

    Ok(compute_unified_diff(
        text_a,
        text_b,
        &format!("vault:{}", file_a),
        &format!("vault:{}", file_b),
    ))
}

pub fn diff_vault_with_local(
    vault_dir: &Path,
    master_key: &[u8; 32],
    vault_file: &str,
    local_path: &Path,
) -> Result<DiffResult, String> {
    let content_vault = read_file(vault_dir, master_key, vault_file)?;
    let content_local = fs::read(local_path)
        .map_err(|e| format!("Failed to read local file '{}': {e}", local_path.display()))?;

    let text_vault = std::str::from_utf8(&content_vault)
        .map_err(|_| format!("Vault file '{vault_file}' is binary; text diff not supported"))?;
    let text_local = std::str::from_utf8(&content_local).map_err(|_| {
        format!(
            "Local file '{}' is binary; text diff not supported",
            local_path.display()
        )
    })?;

    Ok(compute_unified_diff(
        text_vault,
        text_local,
        &format!("vault:{}", vault_file),
        &format!("local:{}", local_path.display()),
    ))
}

pub fn list_files(vault_dir: &Path, master_key: &[u8; 32]) -> Result<Vec<String>, String> {
    Ok(list_files_with_details(vault_dir, master_key)?
        .into_iter()
        .map(|item| item.path)
        .collect())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VaultStats {
    pub total_files: usize,
    pub total_size_bytes: u64,
}

pub fn get_vault_stats(vault_dir: &Path, master_key: &[u8; 32]) -> Result<VaultStats, String> {
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Ok(VaultStats {
            total_files: 0,
            total_size_bytes: 0,
        });
    }

    let mut total_files = 0;
    let mut total_size_bytes = 0;

    for entry in fs::read_dir(d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "c9r") {
            let mut file = File::open(&path).map_err(|e| e.to_string())?;
            let mut payload = Vec::new();
            if file.read_to_end(&mut payload).is_ok()
                && let Ok((_rel_path, content)) = decrypt_file_payload(master_key, &payload)
            {
                total_files += 1;
                total_size_bytes += content.len() as u64;
            }
        }
    }

    Ok(VaultStats {
        total_files,
        total_size_bytes,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IntegrityReport {
    pub total_checked: usize,
    pub valid_files: usize,
    #[serde(default)]
    pub trash_files: usize,
    pub corrupted_files: Vec<String>,
    pub orphaned_files: Vec<String>,
    pub is_healthy: bool,
}

pub fn verify_vault_integrity(
    vault_dir: &Path,
    master_key: &[u8; 32],
) -> Result<IntegrityReport, String> {
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Ok(IntegrityReport {
            total_checked: 0,
            valid_files: 0,
            trash_files: 0,
            corrupted_files: Vec::new(),
            orphaned_files: Vec::new(),
            is_healthy: true,
        });
    }

    let mut total_checked = 0;
    let mut valid_files = 0;
    let mut trash_files = 0;
    let mut corrupted_files = Vec::new();
    let mut orphaned_files = Vec::new();

    for entry in fs::read_dir(d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();

            if !file_name.ends_with(".c9r") {
                orphaned_files.push(file_name);
                continue;
            }

            total_checked += 1;
            let mut file = match File::open(&path) {
                Ok(f) => f,
                Err(e) => {
                    corrupted_files.push(format!("{file_name}: Failed to open ({e})"));
                    continue;
                }
            };

            let mut payload = Vec::new();
            if let Err(e) = file.read_to_end(&mut payload) {
                corrupted_files.push(format!("{file_name}: Read error ({e})"));
                continue;
            }

            match decrypt_file_payload(master_key, &payload) {
                Ok((rel_path, _)) => {
                    let expected_name = get_physical_filename(master_key, &rel_path);
                    if expected_name != file_name {
                        corrupted_files.push(format!(
                            "{file_name}: Name mismatch (expected {expected_name} for '{rel_path}')"
                        ));
                    } else if rel_path.starts_with(".trash/") {
                        trash_files += 1;
                    } else {
                        valid_files += 1;
                    }
                }
                Err(e) => {
                    corrupted_files.push(format!("{file_name}: Integrity/Decryption failed ({e})"));
                }
            }
        }
    }

    let is_healthy = corrupted_files.is_empty() && orphaned_files.is_empty();

    Ok(IntegrityReport {
        total_checked,
        valid_files,
        trash_files,
        corrupted_files,
        orphaned_files,
        is_healthy,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MigrationReport {
    pub migrated: usize,
    pub already_v2: usize,
    pub failed: Vec<String>,
    pub dry_run: bool,
}

/// Migrates all legacy v0/v1 `.c9r` files in `vault_dir` to the v2 payload format
/// (distinct path/content nonces with GCM-AAD binding). Atomic per file.
pub fn migrate_vault_to_v2(
    vault_dir: &Path,
    master_key: &[u8; 32],
    dry_run: bool,
) -> Result<MigrationReport, String> {
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Ok(MigrationReport {
            migrated: 0,
            already_v2: 0,
            failed: Vec::new(),
            dry_run,
        });
    }

    let mut migrated = 0usize;
    let mut already_v2 = 0usize;
    let mut failed = Vec::new();

    for entry in fs::read_dir(&d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if !path.is_file() || path.extension().is_none_or(|ext| ext != "c9r") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();

        let payload = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                failed.push(format!("{file_name}: read error: {e}"));
                continue;
            }
        };

        if payload_format_version(&payload) == PAYLOAD_VERSION_2 {
            already_v2 += 1;
            continue;
        }

        match decrypt_file_payload(master_key, &payload) {
            Ok((rel_path, content)) => {
                let expected_phys = get_physical_filename(master_key, &rel_path);
                if expected_phys != file_name {
                    failed.push(format!(
                        "{file_name}: physical filename mismatch for embedded path '{rel_path}'"
                    ));
                    continue;
                }
                if !dry_run && let Err(e) = write_file(vault_dir, master_key, &rel_path, &content) {
                    failed.push(format!("{file_name}: rewrite failed: {e}"));
                    continue;
                }
                migrated += 1;
            }
            Err(e) => {
                failed.push(format!("{file_name}: decrypt failed: {e}"));
            }
        }
    }

    Ok(MigrationReport {
        migrated,
        already_v2,
        failed,
        dry_run,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PruneReport {
    pub files_scanned: usize,
    pub pruned_files: Vec<String>,
    pub bytes_reclaimed: u64,
    pub dry_run: bool,
}

pub fn prune_vault(
    vault_dir: &Path,
    _master_key: &[u8; 32],
    dry_run: bool,
) -> Result<PruneReport, String> {
    let d_dir = vault_dir.join("d");
    if !d_dir.exists() {
        return Ok(PruneReport {
            files_scanned: 0,
            pruned_files: Vec::new(),
            bytes_reclaimed: 0,
            dry_run,
        });
    }

    let mut files_scanned = 0;
    let mut pruned_files = Vec::new();
    let mut bytes_reclaimed = 0;

    for entry in fs::read_dir(&d_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() {
            files_scanned += 1;
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();

            let is_tmp = file_name.ends_with(".tmp") || file_name.contains(".probe_");
            let is_non_c9r = !file_name.ends_with(".c9r");

            if is_tmp || is_non_c9r {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                bytes_reclaimed += size;
                pruned_files.push(file_name);

                if !dry_run {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }

    Ok(PruneReport {
        files_scanned,
        pruned_files,
        bytes_reclaimed,
        dry_run,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileHashResult {
    pub file: String,
    pub size_bytes: u64,
    pub sha256: String,
}

pub fn hash_file(
    vault_dir: &Path,
    master_key: &[u8; 32],
    relative_path: &str,
) -> Result<FileHashResult, String> {
    let clean = relative_path.trim().trim_matches('/');
    let hasher = Sha256::new();

    struct HashWriter<D: Digest>(D, u64);
    impl<D: Digest> std::io::Write for HashWriter<D> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            self.1 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut writer = HashWriter(hasher, 0);
    read_file_to_writer(vault_dir, master_key, clean, &mut writer)?;
    let digest = writer.0.finalize();
    let hash_hex = hex::encode(digest);

    Ok(FileHashResult {
        file: clean.to_string(),
        size_bytes: writer.1,
        sha256: hash_hex,
    })
}

pub fn create_dir(
    vault_dir: &Path,
    master_key: &[u8; 32],
    folder_path: &str,
) -> Result<(), String> {
    let trimmed = folder_path.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err("Folder name cannot be empty".to_string());
    }
    let keep_file = format!("{trimmed}/.keep");
    write_file(vault_dir, master_key, &keep_file, b"")
}

pub fn export_vault(
    vault_dir: &Path,
    master_key: &[u8; 32],
    dest_dir: &Path,
    subfolder: Option<&str>,
) -> Result<usize, String> {
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let files = list_files(vault_dir, master_key)?;
    let mut exported_count = 0;

    let sub_clean = subfolder
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty());
    let sub_prefix = sub_clean.map(|s| format!("{s}/"));

    for rel_path in files {
        let (should_export, target_rel_path) = match (&sub_clean, &sub_prefix) {
            (Some(sub), Some(prefix)) => {
                if let Some(stripped) = rel_path.strip_prefix(prefix) {
                    (true, stripped.to_string())
                } else if rel_path == *sub {
                    let filename = Path::new(&rel_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file");
                    (true, filename.to_string())
                } else {
                    (false, String::new())
                }
            }
            _ => (true, rel_path.clone()),
        };

        if sub_clean.is_none() && rel_path.starts_with(".trash/") {
            continue;
        }

        if !should_export {
            continue;
        }

        if target_rel_path.ends_with("/.keep") {
            let parent = target_rel_path.trim_end_matches("/.keep");
            let safe_parent = validate_safe_relative_path(parent)?;
            let target_folder = dest_dir.join(&safe_parent);
            fs::create_dir_all(&target_folder).map_err(|e| e.to_string())?;
        } else if target_rel_path == ".keep" {
            // Root directory marker for subfolder; already represents destination directory
        } else if !target_rel_path.is_empty() {
            let safe_rel = validate_safe_relative_path(&target_rel_path)?;
            let dest_file_path = dest_dir.join(&safe_rel);
            if let Some(parent) = dest_file_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut dest_file = File::create(&dest_file_path).map_err(|e| e.to_string())?;
            read_file_to_writer(vault_dir, master_key, &rel_path, &mut dest_file)?;
            exported_count += 1;
        }
    }

    Ok(exported_count)
}

pub fn import_dir(
    vault_dir: &Path,
    master_key: &[u8; 32],
    src_dir: &Path,
    dest_prefix: Option<&str>,
) -> Result<usize, String> {
    import_dir_with_compression(
        vault_dir,
        master_key,
        src_dir,
        dest_prefix,
        CompressionMode::Auto,
    )
}

pub fn import_dir_with_compression(
    vault_dir: &Path,
    master_key: &[u8; 32],
    src_dir: &Path,
    dest_prefix: Option<&str>,
    compression_mode: CompressionMode,
) -> Result<usize, String> {
    if !src_dir.is_dir() {
        return Err(format!("'{}' is not a directory", src_dir.display()));
    }

    fn walk_and_import(
        vault_dir: &Path,
        master_key: &[u8; 32],
        current_dir: &Path,
        base_dir: &Path,
        dest_prefix: Option<&str>,
        compression_mode: CompressionMode,
    ) -> Result<usize, String> {
        let mut count = 0;
        for entry in fs::read_dir(current_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.is_dir() {
                count += walk_and_import(
                    vault_dir,
                    master_key,
                    &path,
                    base_dir,
                    dest_prefix,
                    compression_mode,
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
                let src_file = File::open(&path).map_err(|e| e.to_string())?;
                write_file_from_reader_with_compression(
                    vault_dir,
                    master_key,
                    &target_path,
                    src_file,
                    compression_mode,
                )?;
                count += 1;
            }
        }
        Ok(count)
    }

    walk_and_import(
        vault_dir,
        master_key,
        src_dir,
        src_dir,
        dest_prefix,
        compression_mode,
    )
}

#[cfg(feature = "web")]
pub fn export_vault_zip(
    vault_dir: &Path,
    master_key: &[u8; 32],
    subfolder: Option<&str>,
) -> Result<Vec<u8>, String> {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip_writer = zip::ZipWriter::new(&mut cursor);
        let files = list_files(vault_dir, master_key)?;
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let sub_clean = subfolder
            .map(|s| s.trim().trim_matches('/'))
            .filter(|s| !s.is_empty());
        let sub_prefix = sub_clean.map(|s| format!("{s}/"));

        for rel_path in files {
            let (should_export, target_rel_path) = match (&sub_clean, &sub_prefix) {
                (Some(sub), Some(prefix)) => {
                    if let Some(stripped) = rel_path.strip_prefix(prefix) {
                        (true, stripped.to_string())
                    } else if rel_path == *sub {
                        let filename = Path::new(&rel_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file");
                        (true, filename.to_string())
                    } else {
                        (false, String::new())
                    }
                }
                _ => (true, rel_path.clone()),
            };

            if sub_clean.is_none() && rel_path.starts_with(".trash/") {
                continue;
            }

            if !should_export {
                continue;
            }

            if target_rel_path.ends_with("/.keep") {
                let parent = target_rel_path.trim_end_matches("/.keep");
                let safe_parent = validate_safe_relative_path(parent)?;
                let dir_entry = format!("{safe_parent}/");
                zip_writer
                    .add_directory(&dir_entry, SimpleFileOptions::default())
                    .map_err(|e| e.to_string())?;
            } else if target_rel_path == ".keep" {
                // Root directory marker for subfolder; implied by archive root
            } else if !target_rel_path.is_empty() {
                let safe_rel = validate_safe_relative_path(&target_rel_path)?;
                let content = read_file(vault_dir, master_key, &rel_path)?;
                zip_writer
                    .start_file(&safe_rel, options)
                    .map_err(|e| e.to_string())?;
                zip_writer.write_all(&content).map_err(|e| e.to_string())?;
            }
        }
        zip_writer.finish().map_err(|e| e.to_string())?;
    }
    Ok(cursor.into_inner())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub scrypt_derivations_per_sec: f64,
    pub scrypt_duration_ms: f64,
    pub aes_gcm_encrypt_mb_per_sec: f64,
    pub aes_gcm_decrypt_mb_per_sec: f64,
    pub sha256_hashes_per_sec: f64,
    pub total_duration_ms: f64,
}

pub fn run_benchmark() -> BenchmarkResult {
    use std::time::Instant;
    let start_total = Instant::now();

    // 1. Scrypt key derivation benchmark (3 iterations)
    let password = b"BenchmarkSuperSecretPassphrase123!";
    let salt = [42u8; 32];
    let mut derived = [0u8; 32];
    let scrypt_params = Params::new(14, 8, 1).unwrap_or(Params::RECOMMENDED);
    let scrypt_iters = 3;
    let start_scrypt = Instant::now();
    for _ in 0..scrypt_iters {
        let _ = scrypt(password, &salt, &scrypt_params, &mut derived);
    }
    let scrypt_dur = start_scrypt.elapsed();
    let scrypt_secs = scrypt_dur.as_secs_f64().max(0.000001);
    let scrypt_ms = scrypt_secs * 1000.0;
    let scrypt_per_sec = (scrypt_iters as f64) / scrypt_secs;

    // 2. AES-256-GCM benchmark (encrypt & decrypt 10 MB payload)
    let master_key = [7u8; 32];
    let cipher = Aes256Gcm::new((&master_key).into());
    let payload_size = 10 * 1024 * 1024; // 10 MB
    let test_data = vec![0xABu8; payload_size];
    let nonce_bytes = [1u8; 12];
    let nonce = Nonce::from(nonce_bytes);

    let start_enc = Instant::now();
    let encrypted = cipher
        .encrypt(&nonce, test_data.as_ref())
        .unwrap_or_default();
    let enc_dur = start_enc.elapsed();
    let enc_secs = enc_dur.as_secs_f64().max(0.000001);
    let enc_mb_per_sec = (payload_size as f64 / (1024.0 * 1024.0)) / enc_secs;

    let start_dec = Instant::now();
    let _decrypted = cipher
        .decrypt(&nonce, encrypted.as_ref())
        .unwrap_or_default();
    let dec_dur = start_dec.elapsed();
    let dec_secs = dec_dur.as_secs_f64().max(0.000001);
    let dec_mb_per_sec = (payload_size as f64 / (1024.0 * 1024.0)) / dec_secs;

    // 3. SHA-256 obfuscation hash benchmark (50,000 hashes)
    let sha_iters = 50_000;
    let start_sha = Instant::now();
    for i in 0..sha_iters {
        let mut hasher = Sha256::new();
        hasher.update(master_key);
        hasher.update(b"/documents/work/report_");
        hasher.update(i.to_string().as_bytes());
        let _ = hasher.finalize();
    }
    let sha_dur = start_sha.elapsed();
    let sha_secs = sha_dur.as_secs_f64().max(0.000001);
    let sha_per_sec = (sha_iters as f64) / sha_secs;

    let total_duration_ms = start_total.elapsed().as_secs_f64() * 1000.0;

    BenchmarkResult {
        scrypt_derivations_per_sec: (scrypt_per_sec * 10.0).round() / 10.0,
        scrypt_duration_ms: (scrypt_ms / (scrypt_iters as f64) * 10.0).round() / 10.0,
        aes_gcm_encrypt_mb_per_sec: (enc_mb_per_sec * 10.0).round() / 10.0,
        aes_gcm_decrypt_mb_per_sec: (dec_mb_per_sec * 10.0).round() / 10.0,
        sha256_hashes_per_sec: sha_per_sec.round(),
        total_duration_ms: (total_duration_ms * 10.0).round() / 10.0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub category: String,
    pub name: String,
    pub status: String, // "ok", "warning", "error"
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub is_healthy: bool,
    pub checks: Vec<DoctorCheck>,
    pub vaults_checked: usize,
}

pub fn run_doctor(vault_paths: &[String]) -> DoctorReport {
    let mut checks = Vec::new();
    let mut is_healthy = true;

    // 1. FUSE interface check
    #[cfg(unix)]
    {
        let fuse_dev = Path::new("/dev/fuse");
        if fuse_dev.exists() {
            match fs::OpenOptions::new().read(true).write(true).open(fuse_dev) {
                Ok(_) => {
                    checks.push(DoctorCheck {
                        category: "FUSE".into(),
                        name: "/dev/fuse Device".into(),
                        status: "ok".into(),
                        message: "FUSE kernel interface accessible with read/write permissions."
                            .into(),
                    });
                }
                Err(e) => {
                    checks.push(DoctorCheck {
                        category: "FUSE".into(),
                        name: "/dev/fuse Device".into(),
                        status: "warning".into(),
                        message: format!(
                            "Interface exists but cannot open read/write: {e}. Mounting requires appropriate user group/permissions."
                        ),
                    });
                }
            }
        } else {
            checks.push(DoctorCheck {
                category: "FUSE".into(),
                name: "/dev/fuse Device".into(),
                status: "warning".into(),
                message:
                    "Not found. Direct filesystem mount is disabled; Web, CLI and GUI remain active."
                        .into(),
            });
        }
    }
    #[cfg(not(unix))]
    {
        checks.push(DoctorCheck {
            category: "FUSE".into(),
            name: "Mount Interface".into(),
            status: "ok".into(),
            message: "FUSE is Unix-only; use WebDAV for network drive mounting on this platform."
                .into(),
        });
    }

    // 2. Temp Directory write test
    let temp_dir = std::env::temp_dir();
    let test_file = temp_dir.join(format!("krypthor_probe_{}.tmp", std::process::id()));
    match fs::write(&test_file, b"probe") {
        Ok(_) => {
            let _ = fs::remove_file(&test_file);
            checks.push(DoctorCheck {
                category: "System".into(),
                name: "Temporary Storage".into(),
                status: "ok".into(),
                message: format!("Temp directory '{}' is writable.", temp_dir.display()),
            });
        }
        Err(e) => {
            is_healthy = false;
            checks.push(DoctorCheck {
                category: "System".into(),
                name: "Temporary Storage".into(),
                status: "error".into(),
                message: format!(
                    "Temp directory '{}' is not writable: {e}",
                    temp_dir.display()
                ),
            });
        }
    }

    // 3. CSPRNG Entropy check
    let mut test_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut test_bytes);
    if test_bytes.iter().all(|&b| b == 0) {
        is_healthy = false;
        checks.push(DoctorCheck {
            category: "Crypto".into(),
            name: "Entropy Source (CSPRNG)".into(),
            status: "error".into(),
            message: "CSPRNG returned all zeros.".into(),
        });
    } else {
        checks.push(DoctorCheck {
            category: "Crypto".into(),
            name: "Entropy Source (CSPRNG)".into(),
            status: "ok".into(),
            message: "Cryptographic entropy generator operational.".into(),
        });
    }

    // 4. Registered vaults diagnostics
    for vp in vault_paths {
        let p = Path::new(vp);
        if !p.exists() {
            is_healthy = false;
            checks.push(DoctorCheck {
                category: "Vault".into(),
                name: format!("Vault: {}", p.display()),
                status: "error".into(),
                message: "Vault directory does not exist on disk.".into(),
            });
            continue;
        }

        let mk_path = p.join("masterkey.json");
        if !mk_path.exists() {
            is_healthy = false;
            checks.push(DoctorCheck {
                category: "Vault".into(),
                name: format!("Vault: {}", p.display()),
                status: "error".into(),
                message: "masterkey.json is missing!".into(),
            });
        } else {
            match fs::read_to_string(&mk_path) {
                Ok(content) => match serde_json::from_str::<MasterKeyFile>(&content) {
                    Ok(_) => {
                        let has_bkup = p.join("masterkey.json.bkup").exists();
                        let d_dir = p.join("d");
                        let has_d = d_dir.is_dir();

                        if !has_d {
                            is_healthy = false;
                            checks.push(DoctorCheck {
                                category: "Vault".into(),
                                name: format!("Vault: {}", p.display()),
                                status: "error".into(),
                                message: "Ciphertext folder 'd' is missing!".into(),
                            });
                        } else if !has_bkup {
                            checks.push(DoctorCheck {
                                category: "Vault".into(),
                                name: format!("Vault: {}", p.display()),
                                status: "warning".into(),
                                message:
                                    "Valid masterkey.json and 'd' folder, but masterkey.json.bkup is missing."
                                        .into(),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                category: "Vault".into(),
                                name: format!("Vault: {}", p.display()),
                                status: "ok".into(),
                                message:
                                    "Vault layout valid (masterkey.json, masterkey.json.bkup, and 'd' present)."
                                        .into(),
                            });
                        }
                    }
                    Err(e) => {
                        is_healthy = false;
                        checks.push(DoctorCheck {
                            category: "Vault".into(),
                            name: format!("Vault: {}", p.display()),
                            status: "error".into(),
                            message: format!("masterkey.json is malformed: {e}"),
                        });
                    }
                },
                Err(e) => {
                    is_healthy = false;
                    checks.push(DoctorCheck {
                        category: "Vault".into(),
                        name: format!("Vault: {}", p.display()),
                        status: "error".into(),
                        message: format!("Cannot read masterkey.json: {e}"),
                    });
                }
            }
        }
    }

    DoctorReport {
        is_healthy,
        checks,
        vaults_checked: vault_paths.len(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::fs;

    #[test]
    fn test_vault_lifecycle() {
        let test_dir = std::env::temp_dir().join("krypthor_test_vault");
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }

        // Test create
        create_vault(&test_dir, "my_super_secret_password", None).unwrap();

        // Test unlock success
        let key = unlock_vault(&test_dir, "my_super_secret_password", None).unwrap();
        assert_eq!(key.len(), 32);

        // Test unlock failure (wrong password)
        let err = unlock_vault(&test_dir, "wrong_password", None);
        assert!(err.is_err());
        assert_eq!(err.unwrap_err(), "Incorrect password or keyfile");

        // Test write and read file
        let content = b"Hello world, this is a secret file content!";
        write_file(&test_dir, &key, "secrets/hello.txt", content).unwrap();

        let read_content = read_file(&test_dir, &key, "secrets/hello.txt").unwrap();
        assert_eq!(read_content, content);

        // Test list files
        let files = list_files(&test_dir, &key).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0], "secrets/hello.txt");

        // Test delete
        delete_file(&test_dir, &key, "secrets/hello.txt").unwrap();
        let files_after = list_files(&test_dir, &key).unwrap();
        assert_eq!(files_after.len(), 0);

        // Cleanup
        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_change_vault_password() {
        let test_dir = std::env::temp_dir().join("krypthor_test_change_pw");
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }

        // 1. Create vault with initial password
        create_vault(&test_dir, "initial_password", None).unwrap();
        let key1 = unlock_vault(&test_dir, "initial_password", None).unwrap();
        write_file(&test_dir, &key1, "notes.txt", b"important notes").unwrap();

        // 2. Change password to new_password
        change_vault_password(
            &test_dir,
            "initial_password",
            None,
            "new_secure_password",
            None,
        )
        .unwrap();

        // 3. Old password now fails
        assert!(unlock_vault(&test_dir, "initial_password", None).is_err());

        // 4. New password unlocks same master key and reads existing files!
        let key2 = unlock_vault(&test_dir, "new_secure_password", None).unwrap();
        assert_eq!(key1, key2);
        assert_eq!(
            read_file(&test_dir, &key2, "notes.txt").unwrap(),
            b"important notes"
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_recovery_key() {
        let mut master_key = [0u8; 32];
        rand::rng().fill_bytes(&mut master_key);

        let exported = export_recovery_key(&master_key);
        assert!(exported.contains('-'));

        let recovered = unlock_vault_with_recovery_key(&exported).unwrap();
        assert_eq!(master_key, recovered);
    }

    #[test]
    fn test_rename_file_and_dir() {
        let test_dir = std::env::temp_dir().join("krypthor_test_rename");
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }

        create_vault(&test_dir, "testpass", None).unwrap();
        let key = unlock_vault(&test_dir, "testpass", None).unwrap();

        // 1. Write file
        write_file(&test_dir, &key, "docs/old_name.txt", b"secret text").unwrap();
        assert_eq!(
            list_files(&test_dir, &key).unwrap(),
            vec!["docs/old_name.txt"]
        );

        // 2. Rename file
        rename_file(&test_dir, &key, "docs/old_name.txt", "docs/new_name.txt").unwrap();
        assert_eq!(
            list_files(&test_dir, &key).unwrap(),
            vec!["docs/new_name.txt"]
        );
        assert_eq!(
            read_file(&test_dir, &key, "docs/new_name.txt").unwrap(),
            b"secret text"
        );

        // 3. Rename directory
        rename_dir(&test_dir, &key, "docs", "archive").unwrap();
        assert_eq!(
            list_files(&test_dir, &key).unwrap(),
            vec!["archive/new_name.txt"]
        );
        assert_eq!(
            read_file(&test_dir, &key, "archive/new_name.txt").unwrap(),
            b"secret text"
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_vault_with_keyfile() {
        let test_dir = std::env::temp_dir().join("krypthor_test_vault_keyfile");
        let keyfile_path = std::env::temp_dir().join("test_keyfile.key");
        let wrong_keyfile_path = std::env::temp_dir().join("wrong_keyfile.key");

        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }
        let _ = fs::write(&keyfile_path, b"some random keyfile content 12345");
        let _ = fs::write(&wrong_keyfile_path, b"some other wrong keyfile content");

        // 1. Create with keyfile
        create_vault(&test_dir, "mypassword", Some(&keyfile_path)).unwrap();

        // 2. Unlock with correct password and keyfile
        let key = unlock_vault(&test_dir, "mypassword", Some(&keyfile_path)).unwrap();
        assert_eq!(key.len(), 32);

        // 3. Unlock fails with wrong keyfile
        let err1 = unlock_vault(&test_dir, "mypassword", Some(&wrong_keyfile_path));
        assert!(err1.is_err());
        assert_eq!(err1.unwrap_err(), "Incorrect password or keyfile");

        // 4. Unlock fails with missing keyfile parameter
        let err2 = unlock_vault(&test_dir, "mypassword", None);
        assert!(err2.is_err());
        assert_eq!(err2.unwrap_err(), "Keyfile is required for this vault.");

        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::remove_file(&keyfile_path);
        let _ = fs::remove_file(&wrong_keyfile_path);
    }

    #[test]
    fn test_derive_key() {
        let salt = [0u8; 32];
        let key1 = derive_key("password123", &salt).unwrap();
        let key2 = derive_key("password123", &salt).unwrap();
        assert_eq!(key1, key2);

        let key3 = derive_key("different_pwd", &salt).unwrap();
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_derive_final_key() {
        let salt = [0u8; 32];
        let keyfile_path = std::env::temp_dir().join("unit_test_keyfile.key");
        fs::write(&keyfile_path, b"keyfile bytes 98765").unwrap();

        let base_key = derive_key("pwd", &salt).unwrap();
        let key_without_file = derive_final_key("pwd", &salt, None).unwrap();
        assert_eq!(base_key, key_without_file);

        let key_with_file = derive_final_key("pwd", &salt, Some(&keyfile_path)).unwrap();
        assert_ne!(key_without_file, key_with_file);

        let _ = fs::remove_file(&keyfile_path);
    }

    #[test]
    fn test_encrypt_decrypt_file_payload() {
        let master_key = [7u8; 32];
        let path = "folder/file.txt";
        let content = b"Super secret text content";

        let encrypted = encrypt_file_payload(&master_key, path, content).unwrap();
        assert!(encrypted.len() > PAYLOAD_V2_HEADER_LEN);
        assert_eq!(&encrypted[0..4], PAYLOAD_MAGIC);
        assert_eq!(encrypted[4], PAYLOAD_VERSION_2);
        assert_ne!(&encrypted[8..20], &encrypted[20..32]);

        let (decrypted_path, decrypted_content) =
            decrypt_file_payload(&master_key, &encrypted).unwrap();
        assert_eq!(decrypted_path, path);
        assert_eq!(decrypted_content, content);
    }

    #[test]
    fn test_c1_v2_aad_binds_header_and_path_to_content() {
        let master_key = [13u8; 32];
        let mut p1 = encrypt_file_payload_with_compression(
            &master_key,
            "docs/a.txt",
            b"secret A",
            CompressionMode::Never,
        )
        .unwrap();
        let p2 = encrypt_file_payload_with_compression(
            &master_key,
            "docs/b.txt",
            b"secret B",
            CompressionMode::Never,
        )
        .unwrap();

        // 1. Distinct nonces guaranteed
        assert_ne!(&p1[8..20], &p1[20..32]);

        // 2. Tampering with reserved header byte must fail AAD authentication
        let mut tampered_header = p1.clone();
        tampered_header[6] ^= 0x01;
        assert!(decrypt_file_payload(&master_key, &tampered_header).is_err());

        // 3. Swapping encrypted_content from p2 onto p1's header+path must fail AAD authentication
        let path_len_1 = u32::from_be_bytes([p1[32], p1[33], p1[34], p1[35]]) as usize;
        let path_len_2 = u32::from_be_bytes([p2[32], p2[33], p2[34], p2[35]]) as usize;
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&p1[0..20]); // header + p1 path_nonce
        swapped.extend_from_slice(&p2[20..32]); // p2 content_nonce
        swapped.extend_from_slice(&p1[32..PAYLOAD_V2_HEADER_LEN + path_len_1]); // p1 path
        swapped.extend_from_slice(&p2[PAYLOAD_V2_HEADER_LEN + path_len_2..]); // p2 content
        assert!(decrypt_file_payload(&master_key, &swapped).is_err());

        // 4. Forcing identical nonces in a crafted v2 payload must be rejected
        let path_nonce_copy = p1[8..20].to_vec();
        p1[20..32].copy_from_slice(&path_nonce_copy);
        assert!(decrypt_file_payload(&master_key, &p1).is_err());
    }

    #[test]
    fn test_is_already_compressed_extension() {
        // Images & archives & media
        assert!(is_already_compressed_extension("image.jpg"));
        assert!(is_already_compressed_extension("photo.JPEG"));
        assert!(is_already_compressed_extension("icon.png"));
        assert!(is_already_compressed_extension("archive.zip"));
        assert!(is_already_compressed_extension("bundle.tar.gz"));
        assert!(is_already_compressed_extension("backup.tar.xz"));
        assert!(is_already_compressed_extension("video.mp4"));
        assert!(is_already_compressed_extension("audio.mp3"));
        assert!(is_already_compressed_extension("document.pdf"));
        assert!(is_already_compressed_extension("sheet.xlsx"));

        // Text & code & data formats that should compress
        assert!(!is_already_compressed_extension("document.txt"));
        assert!(!is_already_compressed_extension("code.rs"));
        assert!(!is_already_compressed_extension("data.json"));
        assert!(!is_already_compressed_extension("table.csv"));
        assert!(!is_already_compressed_extension("notes.md"));
        assert!(!is_already_compressed_extension("database.sql"));
        assert!(!is_already_compressed_extension("no_extension"));
    }

    #[test]
    fn test_compression_modes_and_heuristics() {
        let master_key = [42u8; 32];
        // 5000 bytes of repetitive text that compresses extremely well
        let text_content = b"The quick brown fox jumps over the lazy dog. 1234567890. ".repeat(100);

        // 1. Auto mode on text -> should compress with Zstd
        let payload_auto_txt = encrypt_file_payload_with_compression(
            &master_key,
            "docs/notes.txt",
            &text_content,
            CompressionMode::Auto,
        )
        .unwrap();
        assert_eq!(&payload_auto_txt[0..4], PAYLOAD_MAGIC);
        assert_eq!(payload_auto_txt[4], PAYLOAD_VERSION_2);
        assert_eq!(payload_auto_txt[5], CompressionAlgorithm::Zstd as u8);
        assert!(payload_auto_txt.len() < text_content.len() / 5);

        let (p1, c1) = decrypt_file_payload(&master_key, &payload_auto_txt).unwrap();
        assert_eq!(p1, "docs/notes.txt");
        assert_eq!(c1, text_content);

        // 2. Auto mode on already-compressed extension -> should skip compression
        let payload_auto_jpg = encrypt_file_payload_with_compression(
            &master_key,
            "photos/holiday.jpg",
            &text_content,
            CompressionMode::Auto,
        )
        .unwrap();
        assert_eq!(&payload_auto_jpg[0..4], PAYLOAD_MAGIC);
        assert_eq!(payload_auto_jpg[4], PAYLOAD_VERSION_2);
        assert_eq!(payload_auto_jpg[5], CompressionAlgorithm::None as u8);

        let (p2, c2) = decrypt_file_payload(&master_key, &payload_auto_jpg).unwrap();
        assert_eq!(p2, "photos/holiday.jpg");
        assert_eq!(c2, text_content);

        // 3. Always mode on .jpg -> forces Zstd compression
        let payload_always = encrypt_file_payload_with_compression(
            &master_key,
            "photos/holiday.jpg",
            &text_content,
            CompressionMode::Always,
        )
        .unwrap();
        assert_eq!(payload_always[5], CompressionAlgorithm::Zstd as u8);
        let (p3, c3) = decrypt_file_payload(&master_key, &payload_always).unwrap();
        assert_eq!(p3, "photos/holiday.jpg");
        assert_eq!(c3, text_content);

        // 4. Never mode on .txt -> forces None
        let payload_never = encrypt_file_payload_with_compression(
            &master_key,
            "docs/notes.txt",
            &text_content,
            CompressionMode::Never,
        )
        .unwrap();
        assert_eq!(payload_never[5], CompressionAlgorithm::None as u8);
        let (p4, c4) = decrypt_file_payload(&master_key, &payload_never).unwrap();
        assert_eq!(p4, "docs/notes.txt");
        assert_eq!(c4, text_content);
    }

    #[test]
    fn test_legacy_v0_payload_fallback() {
        let master_key = [99u8; 32];
        let path = "legacy/file.txt";
        let content = b"Legacy uncompressed content from v0 format";

        // Manually construct unversioned v0 payload:
        // [12 bytes nonce] [4 bytes path_len] [encrypted_path] [encrypted_content]
        let cipher = Aes256Gcm::new((&master_key).into());
        let nonce_bytes = [1u8; 12];
        let nonce = Nonce::from(nonce_bytes);

        let enc_path = cipher.encrypt(&nonce, path.as_bytes()).unwrap();
        let enc_content = cipher.encrypt(&nonce, content.as_slice()).unwrap();

        let mut v0_payload = Vec::new();
        v0_payload.extend_from_slice(&nonce_bytes);
        v0_payload.extend_from_slice(&(enc_path.len() as u32).to_be_bytes());
        v0_payload.extend_from_slice(&enc_path);
        v0_payload.extend_from_slice(&enc_content);

        // Ensure it does NOT start with KRYP
        assert_ne!(&v0_payload[0..4], PAYLOAD_MAGIC);

        // Decrypt must succeed transparently
        let (decrypted_path, decrypted_content) =
            decrypt_file_payload(&master_key, &v0_payload).unwrap();
        assert_eq!(decrypted_path, path);
        assert_eq!(decrypted_content, content);
    }

    #[test]
    fn test_c1_legacy_v1_and_v0_migration_to_v2() {
        let test_dir =
            std::env::temp_dir().join(format!("krypthor_test_migrate_v2_{}", std::process::id()));
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }
        create_vault(&test_dir, "migrate_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "migrate_pw", None).unwrap();

        // 1. Write a fresh v2 file via normal API
        write_file(&test_dir, &key, "modern.txt", b"Already v2").unwrap();

        // 2. Write a hand-crafted legacy v1 file directly to d/
        let cipher = Aes256Gcm::new((&key).into());
        let nonce_v1 = [5u8; 12];
        let enc_p1 = cipher
            .encrypt(&Nonce::from(nonce_v1), b"legacy/v1.txt".as_slice())
            .unwrap();
        let enc_c1 = cipher
            .encrypt(&Nonce::from(nonce_v1), b"Legacy v1 data".as_slice())
            .unwrap();
        let mut v1_payload = Vec::new();
        v1_payload.extend_from_slice(PAYLOAD_MAGIC);
        v1_payload.push(PAYLOAD_VERSION_1);
        v1_payload.push(CompressionAlgorithm::None as u8);
        v1_payload.extend_from_slice(&[0u8, 0u8]);
        v1_payload.extend_from_slice(&nonce_v1);
        v1_payload.extend_from_slice(&(enc_p1.len() as u32).to_be_bytes());
        v1_payload.extend_from_slice(&enc_p1);
        v1_payload.extend_from_slice(&enc_c1);
        let phys_v1 = get_physical_filename(&key, "legacy/v1.txt");
        fs::write(test_dir.join("d").join(&phys_v1), &v1_payload).unwrap();

        // 3. Write a hand-crafted legacy v0 file directly to d/
        let nonce_v0 = [9u8; 12];
        let enc_p0 = cipher
            .encrypt(&Nonce::from(nonce_v0), b"legacy/v0.txt".as_slice())
            .unwrap();
        let enc_c0 = cipher
            .encrypt(&Nonce::from(nonce_v0), b"Legacy v0 data".as_slice())
            .unwrap();
        let mut v0_payload = Vec::new();
        v0_payload.extend_from_slice(&nonce_v0);
        v0_payload.extend_from_slice(&(enc_p0.len() as u32).to_be_bytes());
        v0_payload.extend_from_slice(&enc_p0);
        v0_payload.extend_from_slice(&enc_c0);
        let phys_v0 = get_physical_filename(&key, "legacy/v0.txt");
        fs::write(test_dir.join("d").join(&phys_v0), &v0_payload).unwrap();

        // Dry run detects 2 legacy files without modifying them
        let dry = migrate_vault_to_v2(&test_dir, &key, true).unwrap();
        assert_eq!(dry.migrated, 2);
        assert_eq!(dry.already_v2, 1);
        assert!(dry.failed.is_empty());
        assert_eq!(
            payload_format_version(&fs::read(test_dir.join("d").join(&phys_v1)).unwrap()),
            PAYLOAD_VERSION_1
        );

        // Actual migration upgrades both files to v2
        let rep = migrate_vault_to_v2(&test_dir, &key, false).unwrap();
        assert_eq!(rep.migrated, 2);
        assert_eq!(rep.already_v2, 1);
        assert!(rep.failed.is_empty());

        // Verify all files are now v2 and decrypt cleanly
        for phys in [&phys_v1, &phys_v0] {
            let raw = fs::read(test_dir.join("d").join(phys)).unwrap();
            assert_eq!(payload_format_version(&raw), PAYLOAD_VERSION_2);
            assert_ne!(&raw[8..20], &raw[20..32]);
        }
        assert_eq!(
            read_file(&test_dir, &key, "legacy/v1.txt").unwrap(),
            b"Legacy v1 data"
        );
        assert_eq!(
            read_file(&test_dir, &key, "legacy/v0.txt").unwrap(),
            b"Legacy v0 data"
        );
        assert_eq!(
            read_file(&test_dir, &key, "modern.txt").unwrap(),
            b"Already v2"
        );

        // Second run is idempotent
        let second = migrate_vault_to_v2(&test_dir, &key, false).unwrap();
        assert_eq!(second.migrated, 0);
        assert_eq!(second.already_v2, 3);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_h2_path_traversal_blocked_and_read_path_binding_enforced() {
        // 1. Direct path validator checks
        assert!(validate_safe_relative_path("docs/report.pdf").is_ok());
        assert!(validate_safe_relative_path(".trash/12345##docs/report.pdf").is_ok());
        assert!(validate_safe_relative_path("dir/.keep").is_ok());
        assert!(validate_safe_relative_path("../escape.txt").is_err());
        assert!(validate_safe_relative_path("a/../../escape.txt").is_err());
        assert!(validate_safe_relative_path("/etc/passwd").is_err());
        assert!(validate_safe_relative_path("C:\\Windows\\win.ini").is_err());
        assert!(validate_safe_relative_path("foo\0bar").is_err());
        assert!(validate_safe_relative_path(".").is_err());
        assert!(validate_safe_relative_path("").is_err());

        let test_dir =
            std::env::temp_dir().join(format!("krypthor_test_h2_{}", std::process::id()));
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }
        let vault_dir = test_dir.join("vault");
        let export_dir = test_dir.join("export_target");
        create_vault(&vault_dir, "h2_secret_pw", None).unwrap();
        let key = unlock_vault(&vault_dir, "h2_secret_pw", None).unwrap();

        // 2. write_file must reject traversal paths
        assert!(write_file(&vault_dir, &key, "../escape.txt", b"bad").is_err());

        // 3. Path-swap attack on disk: copy a.txt's encrypted file over b.txt's physical file
        write_file(&vault_dir, &key, "a.txt", b"File A").unwrap();
        write_file(&vault_dir, &key, "b.txt", b"File B").unwrap();
        let phys_a = get_physical_filename(&key, "a.txt");
        let phys_b = get_physical_filename(&key, "b.txt");
        fs::copy(
            vault_dir.join("d").join(&phys_a),
            vault_dir.join("d").join(&phys_b),
        )
        .unwrap();
        let err = read_file(&vault_dir, &key, "b.txt").unwrap_err();
        assert!(err.contains("Path mismatch"), "Unexpected error: {err}");

        // Restore b.txt so vault is clean before testing export traversal
        write_file(&vault_dir, &key, "b.txt", b"File B").unwrap();

        // 4. Plant a crafted .c9r file with an embedded traversal path directly in d/
        let evil_path = "../escaped_outside.txt";
        let evil_payload = encrypt_file_payload(&key, evil_path, b"evil").unwrap();
        let evil_phys = get_physical_filename(&key, evil_path);
        fs::write(vault_dir.join("d").join(&evil_phys), &evil_payload).unwrap();

        assert!(export_vault(&vault_dir, &key, &export_dir, None).is_err());
        assert!(
            !test_dir.join("escaped_outside.txt").exists(),
            "Traversal file must never be created outside export_dir"
        );
        #[cfg(feature = "web")]
        assert!(export_vault_zip(&vault_dir, &key, None).is_err());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_h3_recovery_key_verification_rejects_wrong_key() {
        let test_dir =
            std::env::temp_dir().join(format!("krypthor_test_h3_{}", std::process::id()));
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }
        create_vault(&test_dir, "h3_secret_pw", None).unwrap();
        let real_key = unlock_vault(&test_dir, "h3_secret_pw", None).unwrap();
        let wrong_key = [0xABu8; 32];

        // 1. Even on an empty vault, real key passes and wrong key is rejected via key_check
        assert!(verify_recovery_key_for_vault(&test_dir, &real_key).is_ok());
        assert!(verify_recovery_key_for_vault(&test_dir, &wrong_key).is_err());

        // 2. After password change, key_check is updated with new salt and still validates real_key
        change_vault_password(&test_dir, "h3_secret_pw", None, "h3_new_pw", None).unwrap();
        assert!(verify_recovery_key_for_vault(&test_dir, &real_key).is_ok());
        assert!(verify_recovery_key_for_vault(&test_dir, &wrong_key).is_err());

        // 3. Legacy vault (no key_check in masterkey.json) with a file: rejects wrong key, accepts real key
        write_file(&test_dir, &real_key, "hello.txt", b"world").unwrap();
        let mut kf = load_master_key_file(&test_dir).unwrap();
        kf.key_check = None;
        fs::write(
            test_dir.join("masterkey.json"),
            serde_json::to_string_pretty(&kf).unwrap(),
        )
        .unwrap();
        assert!(verify_recovery_key_for_vault(&test_dir, &real_key).is_ok());
        assert!(verify_recovery_key_for_vault(&test_dir, &wrong_key).is_err());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_get_physical_filename() {
        let master_key = [1u8; 32];
        let path1 = "documents/tax.pdf";
        let name1 = get_physical_filename(&master_key, path1);
        let name2 = get_physical_filename(&master_key, path1);
        assert_eq!(name1, name2);
        assert!(name1.ends_with(".c9r"));

        let path2 = "documents/other.pdf";
        let name3 = get_physical_filename(&master_key, path2);
        assert_ne!(name1, name3);
    }

    #[test]
    fn test_vault_stats() {
        let test_dir = std::env::temp_dir().join("krypthor_test_stats");
        if test_dir.exists() {
            let _ = fs::remove_dir_all(&test_dir);
        }

        create_vault(&test_dir, "test_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "test_pw", None).unwrap();

        let empty_stats = get_vault_stats(&test_dir, &key).unwrap();
        assert_eq!(empty_stats.total_files, 0);
        assert_eq!(empty_stats.total_size_bytes, 0);

        write_file(&test_dir, &key, "file1.txt", b"hello").unwrap();
        write_file(&test_dir, &key, "sub/file2.txt", b"world 123").unwrap();

        let stats = get_vault_stats(&test_dir, &key).unwrap();
        assert_eq!(stats.total_files, 2);
        assert_eq!(stats.total_size_bytes, 5 + 9);

        let details = list_files_with_details(&test_dir, &key).unwrap();
        assert_eq!(details.len(), 2);
        assert_eq!(details[0].path, "file1.txt");
        assert_eq!(details[0].size, 5);
        assert_eq!(details[1].path, "sub/file2.txt");
        assert_eq!(details[1].size, 9);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_create_dir_import_export() {
        let test_dir = std::env::temp_dir().join("krypthor_import_export_test");
        let src_dir = std::env::temp_dir().join("krypthor_test_src_tree");
        let dest_dir = std::env::temp_dir().join("krypthor_test_dest_tree");

        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dest_dir);

        create_vault(&test_dir, "export_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "export_pw", None).unwrap();

        // 1. Test create_dir
        create_dir(&test_dir, &key, "empty_folder").unwrap();
        let files = list_files(&test_dir, &key).unwrap();
        assert!(files.contains(&"empty_folder/.keep".to_string()));

        // 2. Prepare local files for import
        fs::create_dir_all(src_dir.join("nested/folder")).unwrap();
        fs::write(src_dir.join("doc1.txt"), b"Document 1 Content").unwrap();
        fs::write(
            src_dir.join("nested/folder/doc2.txt"),
            b"Document 2 Content",
        )
        .unwrap();

        // 3. Import directory into vault
        let imported = import_dir(&test_dir, &key, &src_dir, Some("backup")).unwrap();
        assert_eq!(imported, 2);

        let files = list_files(&test_dir, &key).unwrap();
        assert!(files.contains(&"backup/doc1.txt".to_string()));
        assert!(files.contains(&"backup/nested/folder/doc2.txt".to_string()));

        // 4. Export entire vault to dest_dir
        let exported = export_vault(&test_dir, &key, &dest_dir, None).unwrap();
        assert_eq!(exported, 2);

        assert_eq!(
            fs::read(dest_dir.join("backup/doc1.txt")).unwrap(),
            b"Document 1 Content"
        );
        assert_eq!(
            fs::read(dest_dir.join("backup/nested/folder/doc2.txt")).unwrap(),
            b"Document 2 Content"
        );
        assert!(dest_dir.join("empty_folder").is_dir());

        // 5. Selective subfolder export
        let sub_dest = std::env::temp_dir().join("krypthor_lifecycle_sub_dest");
        let _ = fs::remove_dir_all(&sub_dest);
        let sub_exported = export_vault(&test_dir, &key, &sub_dest, Some("backup/nested")).unwrap();
        assert_eq!(sub_exported, 1);
        assert_eq!(
            fs::read(sub_dest.join("folder/doc2.txt")).unwrap(),
            b"Document 2 Content"
        );
        assert!(!sub_dest.join("backup/doc1.txt").exists());

        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dest_dir);
        let _ = fs::remove_dir_all(&sub_dest);
    }

    #[cfg(feature = "web")]
    #[test]
    fn test_export_vault_zip() {
        let test_dir = std::env::temp_dir().join("krypthor_zip_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "zip_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "zip_pw", None).unwrap();

        write_file(&test_dir, &key, "readme.txt", b"Hello ZIP").unwrap();
        create_dir(&test_dir, &key, "docs").unwrap();
        write_file(&test_dir, &key, "docs/manual.md", b"# Manual").unwrap();

        let zip_bytes = export_vault_zip(&test_dir, &key, None).unwrap();
        assert!(!zip_bytes.is_empty());

        // Read back with ZipArchive
        use std::io::Read;
        let cursor = std::io::Cursor::new(zip_bytes);
        let mut archive = zip::ZipArchive::new(cursor).unwrap();
        assert!(archive.len() >= 2);

        let mut content = Vec::new();
        {
            let mut f1 = archive.by_name("readme.txt").unwrap();
            f1.read_to_end(&mut content).unwrap();
        }
        assert_eq!(content, b"Hello ZIP");

        let mut content2 = Vec::new();
        {
            let mut f2 = archive.by_name("docs/manual.md").unwrap();
            f2.read_to_end(&mut content2).unwrap();
        }
        assert_eq!(content2, b"# Manual");

        // Selective subfolder zip export
        let sub_zip_bytes = export_vault_zip(&test_dir, &key, Some("docs")).unwrap();
        assert!(!sub_zip_bytes.is_empty());
        let sub_cursor = std::io::Cursor::new(sub_zip_bytes);
        let mut sub_archive = zip::ZipArchive::new(sub_cursor).unwrap();
        assert_eq!(sub_archive.len(), 1);

        let mut sub_content = Vec::new();
        {
            let mut sf = sub_archive.by_name("manual.md").unwrap();
            sf.read_to_end(&mut sub_content).unwrap();
        }
        assert_eq!(sub_content, b"# Manual");

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_verify_vault_integrity() {
        let test_dir = std::env::temp_dir().join("krypthor_integrity_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "verify_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "verify_pw", None).unwrap();

        write_file(&test_dir, &key, "valid1.txt", b"Healthy Content 1").unwrap();
        write_file(&test_dir, &key, "valid2.txt", b"Healthy Content 2").unwrap();

        // 1. Clean vault check
        let report = verify_vault_integrity(&test_dir, &key).unwrap();
        assert_eq!(report.total_checked, 2);
        assert_eq!(report.valid_files, 2);
        assert!(report.corrupted_files.is_empty());
        assert!(report.orphaned_files.is_empty());
        assert!(report.is_healthy);

        // 2. Corrupt one file's content
        let d_dir = test_dir.join("d");
        let phys_name = get_physical_filename(&key, "valid1.txt");
        let file_path = d_dir.join(&phys_name);
        let mut corrupted_bytes = fs::read(&file_path).unwrap();
        // Flip a byte in ciphertext/tag
        if let Some(b) = corrupted_bytes.last_mut() {
            *b ^= 0xFF;
        }
        fs::write(&file_path, &corrupted_bytes).unwrap();

        // 3. Add an orphaned non-c9r file
        fs::write(d_dir.join("random_file.tmp"), b"junk").unwrap();

        // 4. Verify again - should detect corruption and orphaned file
        let report2 = verify_vault_integrity(&test_dir, &key).unwrap();
        assert_eq!(report2.total_checked, 2);
        assert_eq!(report2.valid_files, 1);
        assert_eq!(report2.corrupted_files.len(), 1);
        assert_eq!(report2.orphaned_files.len(), 1);
        assert!(!report2.is_healthy);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_masterkey_backup_and_recovery() {
        let test_dir = std::env::temp_dir().join("krypthor_masterkey_backup_test");
        let _ = fs::remove_dir_all(&test_dir);

        // 1. Create vault
        create_vault(&test_dir, "bkup_secret", None).unwrap();
        let primary = test_dir.join("masterkey.json");
        let backup = test_dir.join("masterkey.json.bkup");

        assert!(primary.exists(), "masterkey.json must exist");
        assert!(backup.exists(), "masterkey.json.bkup must exist");

        // 2. Write file
        let key = unlock_vault(&test_dir, "bkup_secret", None).unwrap();
        write_file(&test_dir, &key, "secrets/doc.txt", b"Safe data").unwrap();

        // 3. Delete primary masterkey.json
        fs::remove_file(&primary).unwrap();
        assert!(!primary.exists());

        // 4. Unlock must succeed via backup
        let key_from_bkup = unlock_vault(&test_dir, "bkup_secret", None).unwrap();
        assert_eq!(key, key_from_bkup);
        let content = read_file(&test_dir, &key_from_bkup, "secrets/doc.txt").unwrap();
        assert_eq!(content, b"Safe data");

        // 5. Corrupt primary masterkey.json with invalid JSON
        fs::write(&primary, b"{ this is corrupt json").unwrap();

        // 6. Unlock must still succeed by falling back to valid backup
        let key_recovered = unlock_vault(&test_dir, "bkup_secret", None).unwrap();
        assert_eq!(key, key_recovered);

        // 7. Change password
        change_vault_password(&test_dir, "bkup_secret", None, "new_secret_pwd", None).unwrap();
        let key_new = unlock_vault(&test_dir, "new_secret_pwd", None).unwrap();
        assert_eq!(key, key_new);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_format_timestamp() {
        assert_eq!(format_timestamp(0), "1970-01-01 00:00");
        assert_eq!(format_timestamp(86400), "1970-01-02 00:00");
        assert_eq!(format_timestamp(1774353600), "2026-03-24 12:00");
    }

    #[test]
    fn test_file_metadata_and_find() {
        let test_dir = std::env::temp_dir().join("krypthor_metadata_find_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "find_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "find_pw", None).unwrap();

        write_file(&test_dir, &key, "notes/finance_2026.pdf", b"Budget 2026").unwrap();
        write_file(&test_dir, &key, "notes/shopping.txt", b"Milk, Bread").unwrap();
        write_file(&test_dir, &key, "images/holiday.png", b"PNG_DATA").unwrap();

        let details = list_files_with_details(&test_dir, &key).unwrap();
        assert_eq!(details.len(), 3);
        for item in &details {
            assert!(
                item.modified.is_some(),
                "modified timestamp should be populated"
            );
            assert!(item.modified.unwrap() > 0);
        }

        // Test search
        let finance_matches = find_files(&test_dir, &key, "finance").unwrap();
        assert_eq!(finance_matches.len(), 1);
        assert_eq!(finance_matches[0].path, "notes/finance_2026.pdf");
        assert_eq!(finance_matches[0].size, 11);

        let note_matches = find_files(&test_dir, &key, "notes/").unwrap();
        assert_eq!(note_matches.len(), 2);

        let no_matches = find_files(&test_dir, &key, "nonexistent").unwrap();
        assert_eq!(no_matches.len(), 0);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_streaming_read_and_write() {
        let test_dir = std::env::temp_dir().join("krypthor_stream_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "streampw", None).unwrap();
        let key = unlock_vault(&test_dir, "streampw", None).unwrap();

        // 1. Write via reader
        let data = b"Large payload simulated stream content 1234567890";
        let cursor = std::io::Cursor::new(data);
        let written = write_file_from_reader(&test_dir, &key, "streamed/data.bin", cursor).unwrap();
        assert_eq!(written, data.len() as u64);

        // 2. Read via writer
        let mut out_buffer = Vec::new();
        let read =
            read_file_to_writer(&test_dir, &key, "streamed/data.bin", &mut out_buffer).unwrap();
        assert_eq!(read, data.len() as u64);
        assert_eq!(&out_buffer, data);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_password_generator_and_strength() {
        let pw20 = generate_secure_password(20);
        assert_eq!(pw20.len(), 20);

        let pw32 = generate_secure_password(32);
        assert_eq!(pw32.len(), 32);

        assert_eq!(password_strength_score("").0, 0);
        assert_eq!(password_strength_score("12345").1, "Weak");
        assert_eq!(password_strength_score("secretpassword").1, "Weak");
        assert_eq!(password_strength_score("secretpassword123").1, "Medium");
        assert_eq!(password_strength_score("SecretPass123!").1, "Strong");
        assert_eq!(
            password_strength_score("SecretPass123!AndExtraLongSuperSecure").1,
            "Excellent"
        );
        assert!(password_strength_score(&pw32).0 >= 3);
    }

    #[test]
    fn test_delete_dir() {
        let test_dir = std::env::temp_dir().join("krypthor_delete_dir_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "deldir_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "deldir_pw", None).unwrap();

        write_file(&test_dir, &key, "proj/a.txt", b"A").unwrap();
        write_file(&test_dir, &key, "proj/sub/b.txt", b"B").unwrap();
        write_file(&test_dir, &key, "other.txt", b"Other").unwrap();

        let files = list_files(&test_dir, &key).unwrap();
        assert_eq!(files.len(), 3);

        let count = delete_dir(&test_dir, &key, "proj").unwrap();
        assert_eq!(count, 2);

        let files_after = list_files(&test_dir, &key).unwrap();
        assert_eq!(files_after.len(), 1);
        assert_eq!(files_after[0], "other.txt");

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_benchmark_and_doctor() {
        let bench = run_benchmark();
        assert!(bench.scrypt_derivations_per_sec > 0.0);
        assert!(bench.aes_gcm_encrypt_mb_per_sec > 0.0);
        assert!(bench.aes_gcm_decrypt_mb_per_sec > 0.0);
        assert!(bench.sha256_hashes_per_sec > 0.0);

        let test_dir = std::env::temp_dir().join("krypthor_doctor_test");
        let _ = fs::remove_dir_all(&test_dir);
        create_vault(&test_dir, "doc_pw", None).unwrap();

        let paths = vec![
            test_dir.to_string_lossy().to_string(),
            "/non/existent/vault_path".to_string(),
        ];
        let report = run_doctor(&paths);
        assert_eq!(report.vaults_checked, 2);
        assert!(!report.is_healthy); // One non-existent vault causes false
        assert!(report.checks.iter().any(|c| c.category == "FUSE"));
        assert!(report.checks.iter().any(|c| c.category == "System"));
        assert!(report.checks.iter().any(|c| c.category == "Crypto"));

        // With only healthy vault:
        let report_good = run_doctor(&[test_dir.to_string_lossy().to_string()]);
        assert!(report_good.is_healthy);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_copy_file_and_dir() {
        let test_dir = std::env::temp_dir().join("krypthor_copy_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "copy_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "copy_pw", None).unwrap();

        write_file(&test_dir, &key, "docs/a.txt", b"Document A").unwrap();
        write_file(&test_dir, &key, "docs/sub/b.txt", b"Document B").unwrap();

        // 1. Copy single file
        copy_file(&test_dir, &key, "docs/a.txt", "docs/a_copy.txt").unwrap();
        assert_eq!(
            read_file(&test_dir, &key, "docs/a_copy.txt").unwrap(),
            b"Document A"
        );
        assert_eq!(
            read_file(&test_dir, &key, "docs/a.txt").unwrap(),
            b"Document A"
        );

        // 2. Copy directory recursively
        let copied = copy_dir(&test_dir, &key, "docs", "backup_docs").unwrap();
        assert_eq!(copied, 3); // a.txt, a_copy.txt, sub/b.txt
        assert_eq!(
            read_file(&test_dir, &key, "backup_docs/a.txt").unwrap(),
            b"Document A"
        );
        assert_eq!(
            read_file(&test_dir, &key, "backup_docs/sub/b.txt").unwrap(),
            b"Document B"
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_hash_file_and_prune() {
        let test_dir = std::env::temp_dir().join("krypthor_hash_prune_test");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "hash_pw", None).unwrap();
        let key = unlock_vault(&test_dir, "hash_pw", None).unwrap();

        let data = b"The quick brown fox jumps over the lazy dog";
        write_file(&test_dir, &key, "fox.txt", data).unwrap();

        // 1. Verify hash_file matches known sha256 of the fox string
        let hash_res = hash_file(&test_dir, &key, "fox.txt").unwrap();
        assert_eq!(hash_res.file, "fox.txt");
        assert_eq!(hash_res.size_bytes, data.len() as u64);
        assert_eq!(
            hash_res.sha256,
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );

        // 2. Prune vault: add a .tmp file and a non-c9r file to d/
        let d_dir = test_dir.join("d");
        fs::write(d_dir.join("orphaned_upload.tmp"), b"junk1").unwrap();
        fs::write(d_dir.join("some_junk.log"), b"junk2").unwrap();

        // Dry run first
        let prune_dry = prune_vault(&test_dir, &key, true).unwrap();
        assert_eq!(prune_dry.pruned_files.len(), 2);
        assert!(d_dir.join("orphaned_upload.tmp").exists());

        // Actual prune
        let prune_real = prune_vault(&test_dir, &key, false).unwrap();
        assert_eq!(prune_real.pruned_files.len(), 2);
        assert!(!d_dir.join("orphaned_upload.tmp").exists());
        assert!(!d_dir.join("some_junk.log").exists());

        // The actual file is still completely intact
        assert_eq!(read_file(&test_dir, &key, "fox.txt").unwrap(), data);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_grep_vault() {
        let test_dir = std::env::temp_dir().join("krypthor_test_grep");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "grep_pass", None).unwrap();
        let key = unlock_vault(&test_dir, "grep_pass", None).unwrap();

        write_file(
            &test_dir,
            &key,
            "notes.txt",
            b"First line\nRust programming is fast\nThird line",
        )
        .unwrap();
        write_file(
            &test_dir,
            &key,
            "sub/code.rs",
            b"// Rust code\nfn main() {\n    println!(\"rust\");\n}",
        )
        .unwrap();
        write_file(
            &test_dir,
            &key,
            "binary.dat",
            &[0x00, 0x52, 0x75, 0x73, 0x74, 0x01],
        )
        .unwrap(); // Contains NUL byte
        create_dir(&test_dir, &key, "empty_dir").unwrap(); // creates empty_dir/.keep

        // 1. Case-insensitive search across all files
        let matches = grep_vault(&test_dir, &key, "rust", false, None, None).unwrap();
        assert_eq!(matches.len(), 2); // notes.txt and sub/code.rs (binary.dat skipped, empty_dir/.keep skipped)

        let notes_res = matches.iter().find(|m| m.path == "notes.txt").unwrap();
        assert_eq!(notes_res.matches.len(), 1);
        assert_eq!(notes_res.matches[0].line_number, 2);
        assert_eq!(notes_res.matches[0].line, "Rust programming is fast");

        let code_res = matches.iter().find(|m| m.path == "sub/code.rs").unwrap();
        assert_eq!(code_res.matches.len(), 2); // Line 1 and Line 3

        // 2. Case-sensitive search
        let matches_case = grep_vault(&test_dir, &key, "Rust", true, None, None).unwrap();
        assert_eq!(matches_case.len(), 2);
        let code_case = matches_case
            .iter()
            .find(|m| m.path == "sub/code.rs")
            .unwrap();
        assert_eq!(code_case.matches.len(), 1); // Only line 1 has capital "Rust"
        assert_eq!(code_case.matches[0].line_number, 1);

        // 3. Subfolder restriction
        let matches_sub = grep_vault(&test_dir, &key, "rust", false, Some("sub"), None).unwrap();
        assert_eq!(matches_sub.len(), 1);
        assert_eq!(matches_sub[0].path, "sub/code.rs");

        // 4. Max matches per file limit
        let matches_limit =
            grep_vault(&test_dir, &key, "rust", false, Some("sub"), Some(1)).unwrap();
        assert_eq!(matches_limit[0].matches.len(), 1);

        // 5. Empty pattern returns empty
        assert!(
            grep_vault(&test_dir, &key, "", false, None, None)
                .unwrap()
                .is_empty()
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_diff_vault_files_and_local() {
        let test_dir = std::env::temp_dir().join("krypthor_test_diff");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "diff_pass", None).unwrap();
        let key = unlock_vault(&test_dir, "diff_pass", None).unwrap();

        let v1 = "Line 1: Alpha\nLine 2: Beta\nLine 3: Gamma";
        let v2 = "Line 1: Alpha\nLine 2: Beta modified\nLine 3: Gamma\nLine 4: Delta";
        write_file(&test_dir, &key, "doc_v1.txt", v1.as_bytes()).unwrap();
        write_file(&test_dir, &key, "doc_v2.txt", v2.as_bytes()).unwrap();

        // 1. Identical files
        let diff_same = diff_vault_files(&test_dir, &key, "doc_v1.txt", "doc_v1.txt").unwrap();
        assert!(diff_same.are_identical);
        assert_eq!(diff_same.additions, 0);
        assert_eq!(diff_same.deletions, 0);

        // 2. Diff between two vault files
        let diff_v1_v2 = diff_vault_files(&test_dir, &key, "doc_v1.txt", "doc_v2.txt").unwrap();
        assert!(!diff_v1_v2.are_identical);
        assert!(diff_v1_v2.additions >= 2); // modified line + delta
        assert!(diff_v1_v2.deletions >= 1);
        assert!(diff_v1_v2.unified_diff.contains("--- vault:doc_v1.txt"));
        assert!(diff_v1_v2.unified_diff.contains("+++ vault:doc_v2.txt"));
        assert!(diff_v1_v2.unified_diff.contains("-Line 2: Beta"));
        assert!(diff_v1_v2.unified_diff.contains("+Line 2: Beta modified"));

        // 3. Diff vault file with local file
        let local_file = test_dir.join("local_doc.txt");
        fs::write(&local_file, b"Line 1: Alpha\nLine 2: Beta local").unwrap();
        let diff_local = diff_vault_with_local(&test_dir, &key, "doc_v1.txt", &local_file).unwrap();
        assert!(!diff_local.are_identical);
        assert!(diff_local.unified_diff.contains("--- vault:doc_v1.txt"));
        assert!(diff_local.unified_diff.contains("+++ local:"));

        // 4. Binary file check
        write_file(&test_dir, &key, "binary.dat", &[0x00, 0x99, 0xFF]).unwrap();
        let bin_err = diff_vault_files(&test_dir, &key, "doc_v1.txt", "binary.dat").unwrap_err();
        assert!(bin_err.contains("binary file"));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_trash_lifecycle() {
        let test_dir = std::env::temp_dir().join("krypthor_test_trash");
        let _ = fs::remove_dir_all(&test_dir);

        create_vault(&test_dir, "trash_pass", None).unwrap();
        let key = unlock_vault(&test_dir, "trash_pass", None).unwrap();

        write_file(
            &test_dir,
            &key,
            "documents/important.pdf",
            b"Secret PDF content",
        )
        .unwrap();
        write_file(&test_dir, &key, "notes.txt", b"Daily notes").unwrap();

        // 1. Move to trash
        let trash_path = move_to_trash(&test_dir, &key, "documents/important.pdf").unwrap();
        assert!(trash_path.starts_with(".trash/"));
        assert!(trash_path.contains("##documents/important.pdf"));

        // 2. Original file is gone from regular list/find
        let files = find_files(&test_dir, &key, "important").unwrap();
        assert!(files.is_empty());

        // 3. List trash
        let trash_items = list_trash(&test_dir, &key).unwrap();
        assert_eq!(trash_items.len(), 1);
        assert_eq!(trash_items[0].original_path, "documents/important.pdf");
        assert_eq!(
            trash_items[0].size_bytes,
            b"Secret PDF content".len() as u64
        );

        // 4. Restore trash
        let restored_path = restore_trash_item(&test_dir, &key, &trash_path).unwrap();
        assert_eq!(restored_path, "documents/important.pdf");
        let content = read_file(&test_dir, &key, "documents/important.pdf").unwrap();
        assert_eq!(content, b"Secret PDF content");
        assert!(list_trash(&test_dir, &key).unwrap().is_empty());

        // 5. Restore with name collision
        let trash_path2 = move_to_trash(&test_dir, &key, "documents/important.pdf").unwrap();
        // Create new file at original location
        write_file(&test_dir, &key, "documents/important.pdf", b"New content").unwrap();
        let restored_path2 = restore_trash_item(&test_dir, &key, &trash_path2).unwrap();
        assert_eq!(restored_path2, "documents/important (restored).pdf");

        // 6. Test prune_trash
        let _ = move_to_trash(&test_dir, &key, "notes.txt").unwrap();
        assert_eq!(list_trash(&test_dir, &key).unwrap().len(), 1);
        // Prune older than 1 hour (should prune 0)
        let pruned_none = prune_trash(&test_dir, &key, 3600).unwrap();
        assert_eq!(pruned_none, 0);
        assert_eq!(list_trash(&test_dir, &key).unwrap().len(), 1);
        // Prune older than 0 secs (should prune 1)
        let pruned_all = prune_trash(&test_dir, &key, 0).unwrap();
        assert_eq!(pruned_all, 1);
        assert!(list_trash(&test_dir, &key).unwrap().is_empty());

        // 7. Empty trash
        write_file(&test_dir, &key, "notes2.txt", b"Notes 2").unwrap();
        let _ = move_to_trash(&test_dir, &key, "notes2.txt").unwrap();
        assert_eq!(list_trash(&test_dir, &key).unwrap().len(), 1);
        let emptied = empty_trash(&test_dir, &key).unwrap();
        assert_eq!(emptied, 1);
        assert!(list_trash(&test_dir, &key).unwrap().is_empty());

        let _ = fs::remove_dir_all(&test_dir);
    }
}
