use axum::{
    Json, Router,
    body::Body,
    extract::{Multipart, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use zeroize::Zeroize;

use crate::mirror;
use crate::vault;
use crate::{SavedVault, load_saved_vaults, save_saved_vaults, vault_replicas_for_path};

const SESSION_COOKIE_NAME: &str = "krypthor_session";
const AUTH_TOKEN_HEADER: &str = "x-krypthor-token";

fn generate_daemon_token() -> String {
    if let Ok(env_token) = std::env::var("KRYPTHOR_API_TOKEN") {
        let trimmed = env_token.trim();
        if trimmed.len() >= 16 {
            return trimmed.to_string();
        }
    }
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_host_without_port(authority: &str) -> Option<&str> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '\\', '@', ' ', '\t']) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let ipv6 = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() || after.starts_with(':') {
            return Some(ipv6);
        }
        return None;
    }
    match trimmed.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(host)
        }
        _ => Some(trimmed),
    }
}

fn is_allowed_host(host: &str, configured_host: Option<&str>) -> bool {
    let normalized = host.trim_matches(['[', ']']);
    if normalized.eq_ignore_ascii_case("localhost")
        || normalized == "127.0.0.1"
        || normalized == "::1"
    {
        return true;
    }
    if let Some(cfg) = configured_host {
        let cfg_norm = cfg.trim().trim_matches(['[', ']']);
        if !cfg_norm.is_empty()
            && cfg_norm != "0.0.0.0"
            && cfg_norm != "::"
            && normalized.eq_ignore_ascii_case(cfg_norm)
        {
            return true;
        }
    }
    false
}

fn extract_origin_authority(origin: &str) -> Option<&str> {
    let trimmed = origin.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return None;
    }
    Some(authority)
}

fn extract_header_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(val) = headers.get(AUTH_TOKEN_HEADER).and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = auth.trim().strip_prefix("Bearer ")
    {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn extract_cookie_value<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(cookie_str) = val.to_str() {
            for part in cookie_str.split(';') {
                if let Some((k, v)) = part.trim().split_once('=')
                    && k.trim() == cookie_name
                {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed);
                    }
                }
            }
        }
    }
    None
}

fn forbidden_json(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: message.to_string(),
        }),
    )
        .into_response()
}

fn unauthorized_json(message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: message.to_string(),
        }),
    )
        .into_response()
}

async fn security_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let method = req.method();
    let headers = req.headers();

    // 1. Strict Host header validation to prevent DNS rebinding attacks
    let host_header = headers.get(header::HOST);
    let host_authority = if let Some(raw_host) = host_header {
        let Ok(host_str) = raw_host.to_str() else {
            return forbidden_json("Forbidden: invalid Host header");
        };
        let Some(host_only) = extract_host_without_port(host_str) else {
            return forbidden_json("Forbidden: malformed Host header");
        };
        if !is_allowed_host(host_only, state.allowed_host.as_deref()) {
            return forbidden_json("Forbidden: non-local Host header rejected");
        }
        Some(host_str.trim())
    } else {
        None
    };

    // 2. Reject cross-site browser requests via Fetch Metadata
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && sfs.trim().eq_ignore_ascii_case("cross-site")
    {
        let is_top_level_root_nav = path == "/"
            && *method == Method::GET
            && headers
                .get("sec-fetch-mode")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("navigate"));
        if !is_top_level_root_nav {
            return forbidden_json("Forbidden: cross-site request rejected");
        }
    }

    // 3. Strict Origin validation (rejects foreign origins, null origin, and cross-port localhost origins)
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin_str) = raw_origin.to_str() else {
            return forbidden_json("Forbidden: invalid Origin header");
        };
        let Some(origin_authority) = extract_origin_authority(origin_str) else {
            return forbidden_json("Forbidden: rejected Origin header");
        };
        let Some(origin_host) = extract_host_without_port(origin_authority) else {
            return forbidden_json("Forbidden: malformed Origin host");
        };
        if !is_allowed_host(origin_host, state.allowed_host.as_deref()) {
            return forbidden_json("Forbidden: cross-origin request rejected");
        }
        if let Some(host_auth) = host_authority
            && !origin_authority.eq_ignore_ascii_case(host_auth)
        {
            return forbidden_json("Forbidden: Origin does not match Host");
        }
    }

    // 4. Token & Session-Cookie authentication for all /api/* endpoints (except /api/status)
    if path.starts_with("/api/") && path != "/api/status" {
        let expected = state.auth_token().as_bytes();
        let header_ok = extract_header_token(headers)
            .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected));

        if !header_ok {
            let is_safe_read = *method == Method::GET || *method == Method::HEAD;
            let cookie_ok = is_safe_read
                && extract_cookie_value(headers, SESSION_COOKIE_NAME)
                    .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected));
            if !cookie_ok {
                return unauthorized_json(
                    "Unauthorized: valid daemon authentication token required",
                );
            }
        }
    }

    next.run(req).await
}

pub struct UnlockedVaultInfo {
    pub master_key: [u8; 32],
    pub last_activity: std::time::Instant,
    pub timeout_seconds: u64,
}

impl Drop for UnlockedVaultInfo {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

pub struct AppState {
    pub unlocked_vaults: RwLock<HashMap<String, UnlockedVaultInfo>>,
    pub config_path: Option<PathBuf>,
    auth_token: String,
    allowed_host: Option<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            unlocked_vaults: RwLock::default(),
            config_path: None,
            auth_token: generate_daemon_token(),
            allowed_host: None,
        }
    }
}

impl AppState {
    /// Creates an AppState backed by a custom vault configuration file path.
    pub fn with_config_path(config_path: PathBuf) -> Self {
        Self {
            unlocked_vaults: RwLock::default(),
            config_path: Some(config_path),
            auth_token: generate_daemon_token(),
            allowed_host: None,
        }
    }

    /// Configures an explicitly allowed bind host for Host/Origin validation.
    pub fn with_allowed_host(mut self, host: &str) -> Self {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            self.allowed_host = Some(trimmed.to_string());
        }
        self
    }

    /// Loads registered vaults from the configured path or default config file.
    pub fn load_vaults(&self) -> Vec<SavedVault> {
        match &self.config_path {
            Some(p) => crate::load_saved_vaults_from(p),
            None => load_saved_vaults(),
        }
    }

    /// Saves registered vaults to the configured path or default config file.
    pub fn save_vaults(&self, vaults: &[SavedVault]) {
        match &self.config_path {
            Some(p) => crate::save_saved_vaults_to(p, vaults),
            None => save_saved_vaults(vaults),
        }
    }

    /// Returns the active daemon authentication token.
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Resolves all replicas (primary + configured mirrors) for a vault path using this state's config.
    pub fn resolve_replicas(&self, vault_path: &str) -> Vec<PathBuf> {
        let saved = self.load_vaults();
        vault_replicas_for_path(Path::new(vault_path), &saved)
    }

    pub async fn get_master_key(&self, vault_path: &str) -> Option<[u8; 32]> {
        let mut unlocked = self.unlocked_vaults.write().await;
        if let Some(info) = unlocked.get_mut(vault_path) {
            if info.timeout_seconds > 0
                && info.last_activity.elapsed().as_secs() > info.timeout_seconds
            {
                unlocked.remove(vault_path);
                None
            } else {
                info.last_activity = std::time::Instant::now();
                Some(info.master_key)
            }
        } else {
            None
        }
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    pub version: &'static str,
}

#[derive(Serialize)]
pub struct VaultInfo {
    pub name: String,
    pub path: String,
    pub is_unlocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_lock_remaining_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_lock_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
    pub mirror_online_count: usize,
    pub mirror_total_count: usize,
}

#[derive(Serialize, Deserialize)]
pub struct AddVaultRequest {
    pub name: String,
    pub path: String,
    pub password: Option<String>,
    pub create_new: bool,
    #[serde(default)]
    pub keyfile: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct UnlockVaultRequest {
    pub path: String,
    pub password: String,
    #[serde(default)]
    pub keyfile: Option<String>,
    #[serde(default)]
    pub timeout_minutes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct LockVaultRequest {
    pub path: String,
}

#[derive(Deserialize)]
pub struct FilesQuery {
    pub path: String,
}

#[derive(Deserialize)]
pub struct ExportZipQuery {
    pub path: String,
    pub subfolder: Option<String>,
}

#[derive(Deserialize)]
pub struct FindQuery {
    pub path: String,
    pub q: String,
}

#[derive(Deserialize)]
pub struct GrepQuery {
    pub path: String,
    pub q: String,
    pub case_sensitive: Option<bool>,
    pub subfolder: Option<String>,
    pub max_matches: Option<usize>,
}

#[derive(Deserialize)]
pub struct HashQuery {
    pub path: String,
    pub file: String,
}

#[derive(Deserialize)]
pub struct DiffQuery {
    pub path: String,
    pub file_a: String,
    pub file_b: String,
}

#[derive(Serialize, Deserialize)]
pub struct PruneRequest {
    pub vault_path: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Serialize)]
pub struct FilesResponse {
    pub files: Vec<String>,
    pub items: Vec<vault::FileItem>,
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    pub vault_path: String,
    pub file_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct DeleteFileRequest {
    pub vault_path: String,
    pub file_path: String,
    #[serde(default)]
    pub permanent: bool,
}

#[derive(Serialize, Deserialize)]
pub struct RestoreTrashRequest {
    pub vault_path: String,
    pub trash_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct EmptyTrashRequest {
    pub vault_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct PruneTrashRequest {
    pub vault_path: String,
    #[serde(default = "default_trash_prune_days")]
    pub days: u64,
}

fn default_trash_prune_days() -> u64 {
    30
}

#[derive(Serialize, Deserialize)]
pub struct RemoveVaultRequest {
    pub path: String,
}

#[derive(Serialize, Deserialize)]
pub struct RenameVaultRequest {
    pub path: String,
    pub new_name: String,
}

#[derive(Serialize, Deserialize)]
pub struct MkdirRequest {
    pub vault_path: String,
    pub folder_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct RenameFileRequest {
    pub vault_path: String,
    pub old_path: String,
    pub new_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct CopyFileRequest {
    pub vault_path: String,
    pub src_path: String,
    pub dst_path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Serialize, Deserialize)]
pub struct CopyFileResponse {
    pub success: bool,
    pub copied_count: usize,
}

#[derive(Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub vault_path: String,
    pub old_password: String,
    pub new_password: String,
    #[serde(default)]
    pub old_keyfile: Option<String>,
    #[serde(default)]
    pub new_keyfile: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct RecoveryKeyRequest {
    pub vault_path: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub keyfile: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct BackupKeyRequest {
    pub vault_path: String,
    #[serde(default)]
    pub out: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct RestoreKeyRequest {
    pub vault_path: String,
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct RecoverVaultRequest {
    pub path: String,
    pub recovery_key: String,
    #[serde(default)]
    pub timeout_minutes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct RecoveryKeyResponse {
    pub recovery_key: String,
}

#[derive(Serialize)]
pub struct GenericSuccessResponse {
    pub success: bool,
    pub message: String,
}

#[derive(Serialize, Deserialize)]
pub struct MirrorAddRequest {
    pub vault_path: String,
    pub mirror_path: String,
    #[serde(default)]
    pub no_sync: bool,
}

#[derive(Serialize, Deserialize)]
pub struct MirrorRemoveRequest {
    pub vault_path: String,
    pub mirror_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct MirrorResilverRequest {
    pub vault_path: String,
    #[serde(default)]
    pub dry_run: bool,
}

async fn index_handler(State(state): State<Arc<AppState>>) -> Response {
    const HTML: &str = include_str!("web/index.html");
    let rendered = HTML.replace("__KRYPTHOR_AUTH_TOKEN__", state.auth_token());
    let mut response = Response::new(Body::from(rendered));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/",
        state.auth_token()
    );
    if let Ok(cookie_val) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, cookie_val);
    }
    response
}

async fn icon_svg_handler() -> impl IntoResponse {
    const SVG: &str = include_str!("../resources/images/krypthor.svg");
    (
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        SVG,
    )
}

async fn icon_png_handler() -> impl IntoResponse {
    const PNG: &[u8] = include_bytes!("../resources/images/krypthor.png");
    ([(header::CONTENT_TYPE, "image/png")], PNG)
}

async fn status_handler() -> Json<StatusResponse> {
    Json(StatusResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn list_vaults_handler(State(state): State<Arc<AppState>>) -> Json<Vec<VaultInfo>> {
    let saved = state.load_vaults();
    let mut unlocked = state.unlocked_vaults.write().await;
    // Evict expired vaults
    unlocked.retain(|_, info| {
        if info.timeout_seconds > 0 {
            info.last_activity.elapsed().as_secs() <= info.timeout_seconds
        } else {
            true
        }
    });

    let list = saved
        .iter()
        .map(|v| {
            let replicas = vault_replicas_for_path(Path::new(&v.path), &saved);
            let mirror_total_count = replicas.len();
            let mirror_online_count = replicas
                .iter()
                .filter(|r| mirror::is_replica_online(r))
                .count();
            if let Some(info) = unlocked.get(&v.path) {
                let remaining = if info.timeout_seconds > 0 {
                    let elapsed = info.last_activity.elapsed().as_secs();
                    Some(info.timeout_seconds.saturating_sub(elapsed))
                } else {
                    None
                };
                VaultInfo {
                    name: v.name.clone(),
                    path: v.path.clone(),
                    is_unlocked: true,
                    auto_lock_remaining_seconds: remaining,
                    auto_lock_timeout_seconds: Some(info.timeout_seconds),
                    mirrors: v.mirrors.clone(),
                    mirror_online_count,
                    mirror_total_count,
                }
            } else {
                VaultInfo {
                    name: v.name.clone(),
                    path: v.path.clone(),
                    is_unlocked: false,
                    auto_lock_remaining_seconds: None,
                    auto_lock_timeout_seconds: None,
                    mirrors: v.mirrors.clone(),
                    mirror_online_count,
                    mirror_total_count,
                }
            }
        })
        .collect();
    Json(list)
}

async fn create_or_register_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AddVaultRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let vault_path = PathBuf::from(&payload.path);
    if payload.create_new {
        let password = payload.password.as_deref().unwrap_or("");
        if password.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Password required for new vault".into(),
                }),
            ));
        }
        let keyfile_path = payload.keyfile.as_deref().map(Path::new);
        vault::create_vault(&vault_path, password, keyfile_path).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
        })?;
    } else if !vault_path.join("masterkey.json").exists() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "No masterkey.json found at specified path".into(),
            }),
        ));
    }

    let mut saved = state.load_vaults();
    if !saved.iter().any(|v| v.path == payload.path) {
        saved.push(SavedVault {
            name: payload.name,
            path: payload.path,
            mirrors: Vec::new(),
        });
        state.save_vaults(&saved);
    }

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Vault added successfully".into(),
    }))
}

async fn unlock_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<UnlockVaultRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let replicas = state.resolve_replicas(&payload.path);
    let keyfile_path = payload.keyfile.as_deref().map(Path::new);

    let (master_key, _) = mirror::unlock_vault_mirrored(&replicas, &payload.password, keyfile_path)
        .map_err(|e| (StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: e })))?;

    let timeout_seconds = payload.timeout_minutes.unwrap_or(30) * 60;
    let mut unlocked = state.unlocked_vaults.write().await;
    unlocked.insert(
        payload.path,
        UnlockedVaultInfo {
            master_key,
            last_activity: std::time::Instant::now(),
            timeout_seconds,
        },
    );

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Vault unlocked successfully".into(),
    }))
}

async fn lock_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LockVaultRequest>,
) -> Json<GenericSuccessResponse> {
    let mut unlocked = state.unlocked_vaults.write().await;
    unlocked.remove(&payload.path);
    Json(GenericSuccessResponse {
        success: true,
        message: "Vault locked successfully".into(),
    })
}

async fn list_files_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FilesQuery>,
) -> Result<Json<FilesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let items = mirror::list_files_with_details_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    let items: Vec<vault::FileItem> = items
        .into_iter()
        .filter(|item| !item.path.starts_with(".trash/"))
        .collect();

    let files = items.iter().map(|item| item.path.clone()).collect();
    Ok(Json(FilesResponse { files, items }))
}

async fn find_files_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FindQuery>,
) -> Result<Json<FilesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let items = mirror::find_files_mirrored(&replicas, &master_key, &query.q).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    let files = items.iter().map(|item| item.path.clone()).collect();
    Ok(Json(FilesResponse { files, items }))
}

async fn grep_files_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<GrepQuery>,
) -> Result<Json<Vec<vault::FileGrepResult>>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let vault_path = mirror::first_online_replica(&replicas).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "No online vault replica available".into(),
            }),
        )
    })?;
    let results = vault::grep_vault(
        vault_path,
        &master_key,
        &query.q,
        query.case_sensitive.unwrap_or(false),
        query.subfolder.as_deref(),
        query.max_matches,
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(results))
}

async fn diff_files_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DiffQuery>,
) -> Result<Json<vault::DiffResult>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let vault_path = mirror::first_online_replica(&replicas).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "No online vault replica available".into(),
            }),
        )
    })?;
    let diff = vault::diff_vault_files(vault_path, &master_key, &query.file_a, &query.file_b)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
        })?;

    Ok(Json(diff))
}

async fn vault_stats_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FilesQuery>,
) -> Result<Json<vault::VaultStats>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let stats = mirror::get_vault_stats_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(stats))
}

async fn verify_vault_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FilesQuery>,
) -> Result<Json<vault::IntegrityReport>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let vault_path = mirror::first_online_replica(&replicas).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "No online vault replica available".into(),
            }),
        )
    })?;
    let report = vault::verify_vault_integrity(vault_path, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(report))
}

async fn download_file_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&query.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&query.vault_path);
    let read_res = mirror::read_file_mirrored(&replicas, &master_key, &query.file_path)
        .map_err(|e| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: e })))?;
    let content = read_res.content;

    let filename = Path::new(&query.file_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");

    let mime_type = mime_guess::from_path(&query.file_path)
        .first_or_octet_stream()
        .to_string();

    let disposition = format!("attachment; filename=\"{filename}\"");

    let mut response = Response::new(Body::from(content));
    let headers = response.headers_mut();
    if let Ok(mime_val) = HeaderValue::from_str(&mime_type) {
        headers.insert(header::CONTENT_TYPE, mime_val);
    }
    if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, disp_val);
    }

    Ok(response)
}

async fn export_zip_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ExportZipQuery>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let vault_path = mirror::first_online_replica(&replicas).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "No online vault replica available".into(),
            }),
        )
    })?;
    let subfolder_ref = query.subfolder.as_deref().filter(|s| !s.trim().is_empty());
    let zip_bytes =
        vault::export_vault_zip(vault_path, &master_key, subfolder_ref).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
        })?;

    let vault_name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let sub_suffix = match subfolder_ref {
        Some(s) => {
            let clean = s.trim_matches('/').replace('/', "_");
            format!("_{clean}")
        }
        None => String::new(),
    };
    let disposition = format!("attachment; filename=\"{vault_name}{sub_suffix}_export.zip\"");

    let mut response = Response::new(Body::from(zip_bytes));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, disp_val);
    }

    Ok(response)
}

async fn upload_file_handler(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mut vault_path = String::new();
    let mut folder = String::new();
    let mut filename = String::new();
    let mut file_bytes = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "vault_path" {
            if let Ok(text) = field.text().await {
                vault_path = text;
            }
        } else if name == "folder" {
            if let Ok(text) = field.text().await {
                folder = text;
            }
        } else if name == "file" {
            if let Some(fname) = field.file_name() {
                filename = fname.to_string();
            }
            if let Ok(bytes) = field.bytes().await {
                file_bytes = bytes.to_vec();
            }
        }
    }

    if vault_path.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Missing vault_path".into(),
            }),
        ));
    }
    if filename.is_empty() {
        filename = "uploaded_file".to_string();
    }

    let master_key = state.get_master_key(&vault_path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let relative_path = if folder.trim().is_empty() {
        filename
    } else {
        format!("{}/{}", folder.trim_matches('/'), filename)
    };

    let replicas = state.resolve_replicas(&vault_path);
    let report = mirror::write_file_mirrored(
        &replicas,
        &master_key,
        &relative_path,
        &file_bytes,
        vault::CompressionMode::Auto,
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    let message = if report.is_degraded() {
        format!(
            "File '{relative_path}' uploaded (degraded RAID: {}/{} replicas updated — run resilver when offline mirror returns)",
            report.succeeded.len(),
            report.succeeded.len() + report.failed.len()
        )
    } else {
        format!("File '{relative_path}' uploaded successfully")
    };

    Ok(Json(GenericSuccessResponse {
        success: true,
        message,
    }))
}

async fn delete_file_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<DeleteFileRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let trimmed = payload.file_path.trim().trim_matches('/');

    if payload.permanent {
        let file_res = mirror::delete_file_mirrored(&replicas, &master_key, trimmed);
        if file_res.is_err() {
            mirror::delete_dir_mirrored(&replicas, &master_key, trimmed).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            })?;
        } else {
            let _ = mirror::delete_dir_mirrored(&replicas, &master_key, trimmed);
        }

        Ok(Json(GenericSuccessResponse {
            success: true,
            message: "File or directory permanently deleted".into(),
        }))
    } else {
        let file_res = mirror::move_to_trash_mirrored(&replicas, &master_key, trimmed);
        if file_res.is_err() {
            mirror::move_dir_to_trash_mirrored(&replicas, &master_key, trimmed).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            })?;
        }

        Ok(Json(GenericSuccessResponse {
            success: true,
            message: "Moved to trash successfully".into(),
        }))
    }
}

async fn list_trash_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FilesQuery>,
) -> Result<Json<Vec<vault::TrashItem>>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let items = mirror::list_trash_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(items))
}

async fn restore_trash_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RestoreTrashRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let (restored, _) =
        mirror::restore_trash_item_mirrored(&replicas, &master_key, &payload.trash_path).map_err(
            |e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            },
        )?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!("Restored to '{restored}'"),
    }))
}

async fn empty_trash_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<EmptyTrashRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let (count, _) = mirror::empty_trash_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!("Emptied {count} item(s) from trash"),
    }))
}

async fn prune_trash_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PruneTrashRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let older_than_secs = payload.days.saturating_mul(86400);
    let (count, _) = mirror::prune_trash_mirrored(&replicas, &master_key, older_than_secs)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
        })?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!(
            "Pruned {count} item(s) from trash older than {} day(s)",
            payload.days
        ),
    }))
}

async fn preview_file_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&query.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&query.vault_path);
    let read_res = mirror::read_file_mirrored(&replicas, &master_key, &query.file_path)
        .map_err(|e| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: e })))?;
    let content = read_res.content;

    let filename = Path::new(&query.file_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("preview");

    let guessed_mime = mime_guess::from_path(&query.file_path)
        .first_or_octet_stream()
        .to_string();
    let lower_path = query.file_path.to_ascii_lowercase();
    let is_active_web_content = guessed_mime.starts_with("text/html")
        || guessed_mime.starts_with("application/xhtml")
        || guessed_mime.starts_with("text/javascript")
        || guessed_mime.starts_with("application/javascript")
        || guessed_mime.starts_with("text/xml")
        || guessed_mime.starts_with("application/xml")
        || lower_path.ends_with(".html")
        || lower_path.ends_with(".htm")
        || lower_path.ends_with(".xhtml")
        || lower_path.ends_with(".js")
        || lower_path.ends_with(".mjs");
    let mime_type = if is_active_web_content {
        "text/plain; charset=utf-8".to_string()
    } else {
        guessed_mime
    };

    let disposition = format!("inline; filename=\"{filename}\"");

    let mut response = Response::new(Body::from(content));
    let headers = response.headers_mut();
    if let Ok(mime_val) = HeaderValue::from_str(&mime_type) {
        headers.insert(header::CONTENT_TYPE, mime_val);
    }
    if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, disp_val);
    }
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));

    Ok(response)
}

async fn remove_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RemoveVaultRequest>,
) -> Json<GenericSuccessResponse> {
    let mut unlocked = state.unlocked_vaults.write().await;
    unlocked.remove(&payload.path);

    let mut saved = state.load_vaults();
    saved.retain(|v| v.path != payload.path);
    state.save_vaults(&saved);

    Json(GenericSuccessResponse {
        success: true,
        message: "Vault removed from list".into(),
    })
}

async fn rename_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RenameVaultRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let trimmed = payload.new_name.trim();
    if trimmed.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Vault name cannot be empty".into(),
            }),
        ));
    }

    let mut saved = state.load_vaults();
    let mut found = false;
    for v in &mut saved {
        if v.path == payload.path {
            v.name = trimmed.to_string();
            found = true;
            break;
        }
    }

    if !found {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Vault not found in registered list".into(),
            }),
        ));
    }

    state.save_vaults(&saved);

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!("Vault renamed to '{trimmed}'"),
    }))
}

async fn mkdir_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MkdirRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let trimmed = payload.folder_path.trim().trim_matches('/');
    let replicas = state.resolve_replicas(&payload.vault_path);
    mirror::create_dir_mirrored(&replicas, &master_key, trimmed).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!("Folder '{trimmed}' created"),
    }))
}

async fn rename_file_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RenameFileRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let files = mirror::list_files_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    let is_dir = files
        .iter()
        .any(|f| f.starts_with(&format!("{}/", payload.old_path.trim_matches('/'))));

    if is_dir {
        mirror::rename_dir_mirrored(&replicas, &master_key, &payload.old_path, &payload.new_path)
            .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse { error: e }),
            )
        })?;
    } else {
        mirror::rename_file_mirrored(&replicas, &master_key, &payload.old_path, &payload.new_path)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            })?;
    }

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Renamed successfully".into(),
    }))
}

async fn copy_file_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CopyFileRequest>,
) -> Result<Json<CopyFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let replicas = state.resolve_replicas(&payload.vault_path);
    let files = mirror::list_files_mirrored(&replicas, &master_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    let clean_src = payload.src_path.trim().trim_matches('/');
    let is_dir = files
        .iter()
        .any(|f| f.starts_with(&format!("{clean_src}/")));

    let copied_count = if is_dir {
        if !payload.recursive {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Source is a directory; recursive copy required".into(),
                }),
            ));
        }
        let (count, _) =
            mirror::copy_dir_mirrored(&replicas, &master_key, &payload.src_path, &payload.dst_path)
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse { error: e }),
                    )
                })?;
        count
    } else {
        mirror::copy_file_mirrored(&replicas, &master_key, &payload.src_path, &payload.dst_path)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            })?;
        1
    };

    Ok(Json(CopyFileResponse {
        success: true,
        copied_count,
    }))
}

async fn change_password_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<ChangePasswordRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let replicas = state.resolve_replicas(&payload.vault_path);
    let old_keyfile_path = payload.old_keyfile.as_deref().map(Path::new);
    let new_keyfile_path = payload.new_keyfile.as_deref().map(Path::new);
    mirror::change_vault_password_mirrored(
        &replicas,
        &payload.old_password,
        old_keyfile_path,
        &payload.new_password,
        new_keyfile_path,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;

    // Relock after password change for security
    let mut unlocked = state.unlocked_vaults.write().await;
    unlocked.remove(&payload.vault_path);

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Password changed successfully. Please unlock again with the new password.".into(),
    }))
}

async fn recovery_key_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RecoveryKeyRequest>,
) -> Result<Json<RecoveryKeyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let _unlocked_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    if payload.password.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Password confirmation is required to export the recovery key".into(),
            }),
        ));
    }

    let replicas = state.resolve_replicas(&payload.vault_path);
    let keyfile_path = payload
        .keyfile
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(Path::new);
    let (verified_key, _) =
        mirror::unlock_vault_mirrored(&replicas, &payload.password, keyfile_path)
            .map_err(|e| (StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: e })))?;

    let recovery_key = vault::export_recovery_key(&verified_key);
    Ok(Json(RecoveryKeyResponse { recovery_key }))
}

async fn recover_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<RecoverVaultRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = vault::unlock_vault_with_recovery_key(&payload.recovery_key)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;

    let replicas = state.resolve_replicas(&payload.path);
    if let Err(e) = mirror::verify_recovery_key_mirrored(&replicas, &master_key) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: format!("Recovery key failed to decrypt vault: {e}"),
            }),
        ));
    }

    let timeout_seconds = payload.timeout_minutes.unwrap_or(30) * 60;
    let mut unlocked = state.unlocked_vaults.write().await;
    unlocked.insert(
        payload.path,
        UnlockedVaultInfo {
            master_key,
            last_activity: std::time::Instant::now(),
            timeout_seconds,
        },
    );

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Vault recovered and unlocked successfully".into(),
    }))
}

async fn backup_key_handler(
    Json(payload): Json<BackupKeyRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let vault_dir = Path::new(&payload.vault_path);
    let out_path = payload.out.as_deref().map(Path::new);
    let dest = vault::create_masterkey_backup(vault_dir, out_path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!("Masterkey backup created at '{}'", dest.display()),
    }))
}

async fn restore_key_handler(
    Json(payload): Json<RestoreKeyRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let vault_dir = Path::new(&payload.vault_path);
    let from_path = payload.from.as_deref().map(Path::new);
    vault::restore_masterkey_backup(vault_dir, from_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: "Masterkey successfully restored from backup".into(),
    }))
}

async fn system_benchmark_handler() -> Json<vault::BenchmarkResult> {
    tokio::task::spawn_blocking(vault::run_benchmark)
        .await
        .map(Json)
        .unwrap_or_else(|_| Json(vault::run_benchmark()))
}

async fn system_doctor_handler(State(state): State<Arc<AppState>>) -> Json<vault::DoctorReport> {
    let saved = state.load_vaults();
    let paths: Vec<String> = saved.into_iter().map(|v| v.path).collect();
    tokio::task::spawn_blocking(move || vault::run_doctor(&paths))
        .await
        .map(Json)
        .unwrap_or_else(|_| Json(vault::run_doctor(&[])))
}

async fn hash_file_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashQuery>,
) -> Result<Json<vault::FileHashResult>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state.get_master_key(&query.path).await.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Vault is locked or session expired".into(),
            }),
        )
    })?;

    let replicas = state.resolve_replicas(&query.path);
    let vault_path = mirror::first_online_replica(&replicas).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "No online vault replica available".into(),
            }),
        )
    })?;
    let result = vault::hash_file(vault_path, &master_key, &query.file).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(result))
}

async fn prune_vault_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PruneRequest>,
) -> Result<Json<vault::PruneReport>, (StatusCode, Json<ErrorResponse>)> {
    let master_key = state
        .get_master_key(&payload.vault_path)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vault is locked or session expired".into(),
                }),
            )
        })?;

    let vault_path = Path::new(&payload.vault_path);
    let report = vault::prune_vault(vault_path, &master_key, payload.dry_run).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(report))
}

async fn mirror_status_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FilesQuery>,
) -> Result<Json<mirror::MirrorStatusReport>, (StatusCode, Json<ErrorResponse>)> {
    let replicas = state.resolve_replicas(&query.path);
    let master_key = state.get_master_key(&query.path).await;
    let report =
        tokio::task::spawn_blocking(move || mirror::mirror_status(&replicas, master_key.as_ref()))
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: format!("Mirror status task failed: {e}"),
                    }),
                )
            })?
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: e }),
                )
            })?;
    Ok(Json(report))
}

async fn add_mirror_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MirrorAddRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let primary_trimmed = payload.vault_path.trim();
    let mirror_trimmed = payload.mirror_path.trim();
    if primary_trimmed.is_empty() || mirror_trimmed.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Both vault_path and mirror_path are required".into(),
            }),
        ));
    }
    if primary_trimmed == mirror_trimmed {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Mirror path cannot be identical to primary vault path".into(),
            }),
        ));
    }

    if !payload.no_sync {
        let p_buf = PathBuf::from(primary_trimmed);
        let m_buf = PathBuf::from(mirror_trimmed);
        tokio::task::spawn_blocking(move || mirror::initialize_mirror(&p_buf, &m_buf))
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: format!("Mirror init task failed: {e}"),
                    }),
                )
            })?
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e })))?;
    }

    let mut vaults = state.load_vaults();
    let mut found = false;
    for v in &mut vaults {
        if v.path == primary_trimmed {
            if !v.mirrors.iter().any(|m| m == mirror_trimmed) {
                v.mirrors.push(mirror_trimmed.to_string());
            }
            found = true;
            break;
        }
    }
    if !found {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Vault '{primary_trimmed}' is not registered"),
            }),
        ));
    }
    state.save_vaults(&vaults);

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: if payload.no_sync {
            format!("Mirror '{mirror_trimmed}' registered (initial sync skipped)")
        } else {
            format!("Mirror '{mirror_trimmed}' initialized and registered")
        },
    }))
}

async fn remove_mirror_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MirrorRemoveRequest>,
) -> Result<Json<GenericSuccessResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mut vaults = state.load_vaults();
    let mut removed = false;
    for v in &mut vaults {
        if v.path == payload.vault_path {
            let before = v.mirrors.len();
            v.mirrors.retain(|m| m != &payload.mirror_path);
            removed = v.mirrors.len() < before;
            break;
        }
    }
    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Mirror not found for this vault".into(),
            }),
        ));
    }
    state.save_vaults(&vaults);

    Ok(Json(GenericSuccessResponse {
        success: true,
        message: format!(
            "Mirror '{}' unregistered (files on disk kept)",
            payload.mirror_path
        ),
    }))
}

async fn resilver_mirror_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MirrorResilverRequest>,
) -> Result<Json<mirror::ResilverReport>, (StatusCode, Json<ErrorResponse>)> {
    let replicas = state.resolve_replicas(&payload.vault_path);
    let master_key = state.get_master_key(&payload.vault_path).await;
    let dry_run = payload.dry_run;
    let report = tokio::task::spawn_blocking(move || {
        mirror::resilver_vault(&replicas, master_key.as_ref(), dry_run)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Resilver task failed: {e}"),
            }),
        )
    })?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )
    })?;

    Ok(Json(report))
}

pub async fn handle_daemon_webdav_request(
    state: &AppState,
    req: axum::extract::Request,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let sub = match path.strip_prefix("/webdav") {
        Some(s) => s.trim_start_matches('/'),
        None => return (StatusCode::NOT_FOUND, "Not Found").into_response(),
    };

    let mut parts = sub.splitn(2, '/');
    let vault_identifier = match parts.next() {
        Some(v) if !v.is_empty() => v,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "Missing vault identifier in WebDAV URL. Use /webdav/{vault_name}/",
            )
                .into_response();
        }
    };

    let saved_vaults = state.load_vaults();
    let matching_vault = saved_vaults.iter().find(|v| {
        v.name.eq_ignore_ascii_case(vault_identifier)
            || Path::new(&v.path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case(vault_identifier))
                .unwrap_or(false)
            || v.path == vault_identifier
    });

    let vault_path = match matching_vault {
        Some(v) => v.path.clone(),
        None => {
            if Path::new(vault_identifier).exists() {
                vault_identifier.to_string()
            } else {
                return (
                    StatusCode::NOT_FOUND,
                    format!("Vault '{vault_identifier}' not found in registered vaults."),
                )
                    .into_response();
            }
        }
    };

    let master_key = match state.get_master_key(&vault_path).await {
        Some(k) => k,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                [("WWW-Authenticate", "Basic realm=\"Krypthor WebDAV\"")],
                "Vault is locked. Please unlock the vault via the Web-Dashboard or REST API first.",
            )
                .into_response();
        }
    };

    let replicas = state.resolve_replicas(&vault_path);
    let prefix = format!("/webdav/{vault_identifier}");
    let handler =
        crate::webdav_fs::create_webdav_handler_with_replicas(replicas, master_key, Some(&prefix));

    let (parts, body) = handler.handle(req).await.into_parts();
    axum::response::Response::from_parts(parts, axum::body::Body::new(body))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let fallback_state = Arc::clone(&state);
    Router::new()
        .route("/", get(index_handler))
        .route("/icon.svg", get(icon_svg_handler))
        .route("/favicon.svg", get(icon_svg_handler))
        .route("/icon.png", get(icon_png_handler))
        .route("/favicon.png", get(icon_png_handler))
        .route("/api/status", get(status_handler))
        .route("/api/system/benchmark", get(system_benchmark_handler))
        .route("/api/system/doctor", get(system_doctor_handler))
        .route(
            "/api/vaults",
            get(list_vaults_handler).post(create_or_register_vault_handler),
        )
        .route("/api/vaults/unlock", post(unlock_vault_handler))
        .route("/api/vaults/recover", post(recover_vault_handler))
        .route("/api/vaults/lock", post(lock_vault_handler))
        .route("/api/vaults/remove", post(remove_vault_handler))
        .route("/api/vaults/rename_vault", post(rename_vault_handler))
        .route("/api/vaults/files", get(list_files_handler))
        .route("/api/vaults/find", get(find_files_handler))
        .route("/api/vaults/grep", get(grep_files_handler))
        .route("/api/vaults/diff", get(diff_files_handler))
        .route("/api/vaults/stats", get(vault_stats_handler))
        .route("/api/vaults/verify", get(verify_vault_handler))
        .route("/api/vaults/prune", post(prune_vault_handler))
        .route("/api/vaults/hash", get(hash_file_handler))
        .route("/api/vaults/download", get(download_file_handler))
        .route("/api/vaults/export_zip", get(export_zip_handler))
        .route("/api/vaults/preview", get(preview_file_handler))
        .route("/api/vaults/upload", post(upload_file_handler))
        .route("/api/vaults/mkdir", post(mkdir_handler))
        .route("/api/vaults/rename", post(rename_file_handler))
        .route("/api/vaults/copy", post(copy_file_handler))
        .route("/api/vaults/delete", post(delete_file_handler))
        .route("/api/vaults/trash", get(list_trash_handler))
        .route("/api/vaults/trash/restore", post(restore_trash_handler))
        .route("/api/vaults/trash/empty", post(empty_trash_handler))
        .route("/api/vaults/trash/prune", post(prune_trash_handler))
        .route("/api/vaults/change_password", post(change_password_handler))
        .route("/api/vaults/recovery_key", post(recovery_key_handler))
        .route("/api/vaults/backup_key", post(backup_key_handler))
        .route("/api/vaults/restore_key", post(restore_key_handler))
        .route("/api/vaults/mirrors/status", get(mirror_status_handler))
        .route("/api/vaults/mirrors/add", post(add_mirror_handler))
        .route("/api/vaults/mirrors/remove", post(remove_mirror_handler))
        .route(
            "/api/vaults/mirrors/resilver",
            post(resilver_mirror_handler),
        )
        .fallback(move |req: axum::extract::Request| {
            let state = Arc::clone(&fallback_state);
            async move {
                if req.uri().path().starts_with("/webdav") {
                    handle_daemon_webdav_request(&state, req).await
                } else {
                    (StatusCode::NOT_FOUND, "Not Found").into_response()
                }
            }
        })
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_middleware,
        ))
        .with_state(state)
}

pub async fn run_server(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
    });
    run_server_with_shutdown(host, port, rx).await
}

pub async fn run_server_with_shutdown(
    host: &str,
    port: u16,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = Arc::new(AppState::default().with_allowed_host(host));

    // Periodic background cleanup of expired vault sessions
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            interval.tick().await;
            let mut unlocked = bg_state.unlocked_vaults.write().await;
            unlocked.retain(|_path, info| {
                if info.timeout_seconds > 0 {
                    info.last_activity.elapsed().as_secs() <= info.timeout_seconds
                } else {
                    true
                }
            });
        }
    });

    let app = build_router(state);

    let addr_str = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr_str).await?;
    println!("╔═══════════════════════════════════════════════════════════════╗");
    println!("║             Krypthor Vault - Web Control Server               ║");
    println!("╠═══════════════════════════════════════════════════════════════╣");
    println!("║ Web-Dashboard: http://{:<39}  ║", addr_str);
    println!("║ Status:        Online (Syncthing-style headless daemon)       ║");
    println!("╚═══════════════════════════════════════════════════════════════╝");
    println!("Press Ctrl+C to stop the daemon.");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn authed_req(state: &AppState) -> axum::http::request::Builder {
        Request::builder().header(AUTH_TOKEN_HEADER, state.auth_token())
    }

    fn url_encode_simple(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    #[tokio::test]
    async fn test_web_status_endpoint() {
        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_web_index_html() {
        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        let response = router
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_web_icons_endpoints() {
        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        let svg_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/icon.svg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(svg_res.status(), StatusCode::OK);
        assert_eq!(
            svg_res.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/svg+xml; charset=utf-8"
        );

        let png_res = router
            .oneshot(
                Request::builder()
                    .uri("/icon.png")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(png_res.status(), StatusCode::OK);
        assert_eq!(
            png_res.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/png"
        );
    }

    #[tokio::test]
    async fn test_web_api_full_vault_lifecycle() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_vault");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        let original_saved = load_saved_vaults();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create vault via API
        let create_req = AddVaultRequest {
            name: "TestWebVault".to_string(),
            path: temp_dir.to_string_lossy().to_string(),
            password: Some("webpassword123".to_string()),
            create_new: true,
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Unlock vault via API
        let unlock_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "webpassword123".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 3. Create folder via API
        let mkdir_req = MkdirRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            folder_path: "subfolder".to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/mkdir")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&mkdir_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. List files (should contain subfolder/.keep)
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .uri(format!(
                        "/api/vaults/files?path={}",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Lock vault via API
        let lock_req = LockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/lock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&lock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 6. List files after lock (should return 401 Unauthorized)
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .uri(format!(
                        "/api/vaults/files?path={}",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 7. Remove vault from list via API
        let remove_req = RemoveVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/remove")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&remove_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        save_saved_vaults(&original_saved);
    }

    #[tokio::test]
    async fn test_web_api_change_password_and_recovery() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_pw_change");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        let original_saved = load_saved_vaults();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create vault
        let create_req = AddVaultRequest {
            name: "PwTestVault".to_string(),
            path: temp_dir.to_string_lossy().to_string(),
            password: Some("first_password".to_string()),
            create_new: true,
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Unlock vault
        let unlock_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "first_password".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 3. Export recovery key
        let rec_req = RecoveryKeyRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            password: "first_password".to_string(),
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/recovery_key")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rec_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let rec_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let rec_data: RecoveryKeyResponse = serde_json::from_slice(&rec_body).unwrap();
        let recovery_key = rec_data.recovery_key;
        assert!(recovery_key.contains('-'));

        // 4. Change password
        let chg_req = ChangePasswordRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            old_password: "first_password".to_string(),
            new_password: "second_password".to_string(),
            old_keyfile: None,
            new_keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/change_password")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&chg_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Old password now fails unlock
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 6. Recover vault using recovery key
        let recover_req = RecoverVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            recovery_key,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/recover")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&recover_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 7. Lock vault again
        let lock_req = LockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
        };
        let _ = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/lock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&lock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        // 8. New password unlocks successfully
        let unlock_new_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "second_password".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_new_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 9. Rename vault via API
        let rename_v_req = RenameVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            new_name: "RenamedVault".to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/rename_vault")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rename_v_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 9b. Mkdir & Copy file via API
        let mkdir_req = MkdirRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            folder_path: "folder".to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/mkdir")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&mkdir_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let copy_req = CopyFileRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            src_path: "folder/.keep".to_string(),
            dst_path: "folder/copied_keep.txt".to_string(),
            recursive: false,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/copy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&copy_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let copy_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let copy_resp: CopyFileResponse = serde_json::from_slice(&copy_body).unwrap();
        assert!(copy_resp.success);
        assert_eq!(copy_resp.copied_count, 1);

        // 10. Export ZIP via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/export_zip?path={}",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "application/zip"
        );
        let zip_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(!zip_bytes.is_empty());

        // 10b. Export subfolder ZIP via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/export_zip?path={}&subfolder=folder",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let sub_zip_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(!sub_zip_bytes.is_empty());

        // 11. Verify vault integrity via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/verify?path={}",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let verify_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: vault::IntegrityReport = serde_json::from_slice(&verify_body).unwrap();
        assert!(report.is_healthy);
        assert_eq!(report.corrupted_files.len(), 0);

        // 11b. Hash file via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/hash?path={}&file=folder/.keep",
                        temp_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let hash_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let hash_data: vault::FileHashResult = serde_json::from_slice(&hash_body).unwrap();
        assert_eq!(hash_data.file, "folder/.keep");
        assert!(!hash_data.sha256.is_empty());

        // 11c. Prune vault via API
        let prune_req = PruneRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            dry_run: true,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/prune")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&prune_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let prune_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let prune_report: vault::PruneReport = serde_json::from_slice(&prune_body).unwrap();
        assert!(prune_report.dry_run);

        // 12. System benchmark via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri("/api/system/benchmark")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bench_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let bench_res: vault::BenchmarkResult = serde_json::from_slice(&bench_body).unwrap();
        assert!(bench_res.scrypt_derivations_per_sec > 0.0);
        assert!(bench_res.aes_gcm_encrypt_mb_per_sec > 0.0);

        // 13. System doctor via API
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri("/api/system/doctor")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let doc_body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc_res: vault::DoctorReport = serde_json::from_slice(&doc_body).unwrap();
        assert!(doc_res.checks.len() >= 3);

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        save_saved_vaults(&original_saved);
    }

    #[tokio::test]
    async fn test_web_api_keyfile_lifecycle() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_kf_lifecycle");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        std::fs::create_dir_all(&temp_dir).unwrap();
        let original_saved = load_saved_vaults();

        let vault_dir = temp_dir.join("vault");
        let kf1 = temp_dir.join("kf1.key");
        let kf2 = temp_dir.join("kf2.key");
        std::fs::write(&kf1, b"keyfile-secret-web-one-32-bytes!").unwrap();
        std::fs::write(&kf2, b"keyfile-secret-web-two-32-bytes!").unwrap();

        let kf1_str = kf1.to_string_lossy().to_string();
        let kf2_str = kf2.to_string_lossy().to_string();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create vault with keyfile via API
        let create_req = AddVaultRequest {
            name: "KfWebVault".to_string(),
            path: vault_dir.to_string_lossy().to_string(),
            password: Some("webkeypass1".to_string()),
            create_new: true,
            keyfile: Some(kf1_str.clone()),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Unlock with password only (no keyfile) must fail
        let unlock_fail_req = UnlockVaultRequest {
            path: vault_dir.to_string_lossy().to_string(),
            password: "webkeypass1".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_fail_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 3. Unlock with password and keyfile succeeds
        let unlock_ok_req = UnlockVaultRequest {
            path: vault_dir.to_string_lossy().to_string(),
            password: "webkeypass1".to_string(),
            keyfile: Some(kf1_str.clone()),
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_ok_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Change password and keyfile via API
        let chg_req = ChangePasswordRequest {
            vault_path: vault_dir.to_string_lossy().to_string(),
            old_password: "webkeypass1".to_string(),
            new_password: "webkeypass2".to_string(),
            old_keyfile: Some(kf1_str.clone()),
            new_keyfile: Some(kf2_str.clone()),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/change_password")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&chg_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Unlock with new credentials succeeds
        let unlock_new_req = UnlockVaultRequest {
            path: vault_dir.to_string_lossy().to_string(),
            password: "webkeypass2".to_string(),
            keyfile: Some(kf2_str.clone()),
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_new_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        save_saved_vaults(&original_saved);
    }

    #[tokio::test]
    async fn test_web_api_find_and_metadata() {
        let _guard = TEST_LOCK.lock().await;
        let original_saved = load_saved_vaults();
        let temp_dir = std::env::temp_dir().join("krypthor_web_find_test");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let vault_dir = temp_dir.join("find_vault");
        crate::vault::create_vault(&vault_dir, "findpass123", None).unwrap();
        let key = crate::vault::unlock_vault(&vault_dir, "findpass123", None).unwrap();
        crate::vault::write_file(&vault_dir, &key, "docs/budget.pdf", b"PDF").unwrap();
        crate::vault::write_file(&vault_dir, &key, "images/photo.jpg", b"JPG").unwrap();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        let unlock_req = UnlockVaultRequest {
            path: vault_dir.to_string_lossy().to_string(),
            password: "findpass123".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 1. GET /api/vaults/files -> verify items and modification date
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/files?path={}",
                        vault_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let files_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let items = files_resp.get("items").unwrap().as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].get("modified").is_some());

        // 2. GET /api/vaults/find?path=...&q=budget
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(format!(
                        "/api/vaults/find?path={}&q=budget",
                        vault_dir.to_string_lossy()
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let find_resp: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let find_items = find_resp.get("items").unwrap().as_array().unwrap();
        assert_eq!(find_items.len(), 1);
        assert_eq!(find_items[0]["path"], "docs/budget.pdf");

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        save_saved_vaults(&original_saved);
    }

    #[tokio::test]
    async fn test_auto_lock_expiration() {
        let state = AppState::default();
        let key = [42u8; 32];
        let path = "/tmp/test_auto_lock_vault".to_string();

        // 1. Insert with 10s timeout, but last_activity was 15s ago
        state.unlocked_vaults.write().await.insert(
            path.clone(),
            UnlockedVaultInfo {
                master_key: key,
                last_activity: std::time::Instant::now() - std::time::Duration::from_secs(15),
                timeout_seconds: 10,
            },
        );

        // get_master_key must return None and remove the expired vault
        assert_eq!(state.get_master_key(&path).await, None);
        assert!(!state.unlocked_vaults.read().await.contains_key(&path));

        // 2. Insert with 0 (disabled auto-lock), last_activity 100s ago
        state.unlocked_vaults.write().await.insert(
            path.clone(),
            UnlockedVaultInfo {
                master_key: key,
                last_activity: std::time::Instant::now() - std::time::Duration::from_secs(100),
                timeout_seconds: 0,
            },
        );

        // get_master_key must return Some(key)
        assert_eq!(state.get_master_key(&path).await, Some(key));
    }

    #[tokio::test]
    async fn test_web_api_grep() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_grep");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        let original_saved = load_saved_vaults();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create and unlock vault
        let create_req = AddVaultRequest {
            name: "GrepTestVault".to_string(),
            path: temp_dir.to_string_lossy().to_string(),
            password: Some("greppass".to_string()),
            create_new: true,
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let unlock_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "greppass".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Write file inside the vault
        let key = state
            .get_master_key(&temp_dir.to_string_lossy())
            .await
            .unwrap();
        crate::vault::write_file(
            &temp_dir,
            &key,
            "security.txt",
            b"Header line\nRust cryptography is fast\nFooter line",
        )
        .unwrap();

        // 3. Call grep endpoint with matching query
        let uri = format!(
            "/api/vaults/grep?path={}&q=cryptography",
            temp_dir.to_string_lossy()
        );
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let grep_res: Vec<crate::vault::FileGrepResult> = serde_json::from_slice(&body).unwrap();
        assert_eq!(grep_res.len(), 1);
        assert_eq!(grep_res[0].path, "security.txt");
        assert_eq!(grep_res[0].matches.len(), 1);
        assert_eq!(grep_res[0].matches[0].line_number, 2);
        assert_eq!(grep_res[0].matches[0].line, "Rust cryptography is fast");

        // 4. Call grep endpoint with non-matching query
        let uri = format!(
            "/api/vaults/grep?path={}&q=nonexistentword",
            temp_dir.to_string_lossy()
        );
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let grep_res: Vec<crate::vault::FileGrepResult> = serde_json::from_slice(&body).unwrap();
        assert!(grep_res.is_empty());

        // Cleanup
        save_saved_vaults(&original_saved);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_web_api_diff() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_diff");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        let original_saved = load_saved_vaults();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create and unlock vault
        let create_req = AddVaultRequest {
            name: "DiffTestVault".to_string(),
            path: temp_dir.to_string_lossy().to_string(),
            password: Some("diffpass".to_string()),
            create_new: true,
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let unlock_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "diffpass".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Write two files
        let key = state
            .get_master_key(&temp_dir.to_string_lossy())
            .await
            .unwrap();
        crate::vault::write_file(
            &temp_dir,
            &key,
            "version1.txt",
            b"Line 1: A\nLine 2: B\nLine 3: C",
        )
        .unwrap();
        crate::vault::write_file(
            &temp_dir,
            &key,
            "version2.txt",
            b"Line 1: A\nLine 2: B modified\nLine 3: C",
        )
        .unwrap();

        // 3. Call diff endpoint
        let uri = format!(
            "/api/vaults/diff?path={}&file_a=version1.txt&file_b=version2.txt",
            temp_dir.to_string_lossy()
        );
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let diff_res: crate::vault::DiffResult = serde_json::from_slice(&body).unwrap();
        assert!(!diff_res.are_identical);
        assert_eq!(diff_res.additions, 1);
        assert_eq!(diff_res.deletions, 1);
        assert!(diff_res.unified_diff.contains("-Line 2: B"));
        assert!(diff_res.unified_diff.contains("+Line 2: B modified"));

        // Cleanup
        save_saved_vaults(&original_saved);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_web_api_trash() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_test_trash");
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        let original_saved = load_saved_vaults();

        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Create and unlock vault
        let create_req = AddVaultRequest {
            name: "TrashTestVault".to_string(),
            path: temp_dir.to_string_lossy().to_string(),
            password: Some("trashpass".to_string()),
            create_new: true,
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let unlock_req = UnlockVaultRequest {
            path: temp_dir.to_string_lossy().to_string(),
            password: "trashpass".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Write file
        let key = state
            .get_master_key(&temp_dir.to_string_lossy())
            .await
            .unwrap();
        crate::vault::write_file(&temp_dir, &key, "temp_trash_note.txt", b"Recoverable text")
            .unwrap();

        // 3. Move to trash via DELETE endpoint (permanent: false)
        let del_req = DeleteFileRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            file_path: "temp_trash_note.txt".to_string(),
            permanent: false,
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/delete")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&del_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Query trash endpoint
        let uri = format!("/api/vaults/trash?path={}", temp_dir.to_string_lossy());
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let trash_items: Vec<crate::vault::TrashItem> = serde_json::from_slice(&body).unwrap();
        assert_eq!(trash_items.len(), 1);
        assert_eq!(trash_items[0].original_path, "temp_trash_note.txt");
        let trash_path = trash_items[0].trash_path.clone();

        // 5. Restore file
        let restore_req = RestoreTrashRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
            trash_path: trash_path.clone(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/trash/restore")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&restore_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let restored_content =
            crate::vault::read_file(&temp_dir, &key, "temp_trash_note.txt").unwrap();
        assert_eq!(restored_content, b"Recoverable text");

        // 6. Move to trash again and empty
        let _ = crate::vault::move_to_trash(&temp_dir, &key, "temp_trash_note.txt").unwrap();
        let empty_req = EmptyTrashRequest {
            vault_path: temp_dir.to_string_lossy().to_string(),
        };
        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("POST")
                    .uri("/api/vaults/trash/empty")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&empty_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = router
            .clone()
            .oneshot(
                authed_req(&state)
                    .method("GET")
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let trash_items: Vec<crate::vault::TrashItem> = serde_json::from_slice(&body).unwrap();
        assert!(trash_items.is_empty());

        // Cleanup
        save_saved_vaults(&original_saved);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_c2_no_permissive_cors_and_origin_host_protection() {
        let state = Arc::new(AppState::default());
        let router = build_router(state.clone());

        // 1. Cross-origin request must be rejected with 403 and have NO permissive CORS header
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults")
                    .header("origin", "https://evil.example")
                    .header("x-krypthor-token", state.auth_token())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(
            res.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );

        // 2. Null origin must be rejected
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/lock")
                    .header("origin", "null")
                    .header("content-type", "application/json")
                    .header("x-krypthor-token", state.auth_token())
                    .body(Body::from("{\"path\":\"/tmp/x\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. Sec-Fetch-Site: cross-site must be rejected on /api/* and /webdav/*
        for uri in ["/api/status", "/api/vaults", "/webdav/MyVault/file.txt"] {
            let res = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .header("sec-fetch-site", "cross-site")
                        .header("x-krypthor-token", state.auth_token())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "Expected 403 for cross-site request to {uri}"
            );
        }

        // 4. DNS rebinding via non-loopback Host header must be rejected across all routes
        for uri in ["/", "/api/status", "/api/vaults", "/webdav/MyVault/"] {
            let res = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .header("host", "evil.rebind.example:8080")
                        .header("x-krypthor-token", state.auth_token())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "Expected 403 for DNS rebinding Host on {uri}"
            );
        }

        // 5. Legitimate loopback Host + Origin succeeds
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/status")
                    .header("host", "127.0.0.1:8080")
                    .header("origin", "http://127.0.0.1:8080")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_c2_api_token_and_session_cookie_authentication() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_c2_auth_test");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let state = Arc::new(AppState::with_config_path(temp_dir.join("vaults.json")));
        assert!(
            state.auth_token().len() >= 64,
            "Auth token must be at least 256-bit hex"
        );
        let router = build_router(state.clone());

        // 1. Unauthenticated /api/vaults request must return 401
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong token must return 401
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults")
                    .header("x-krypthor-token", "0000000000000000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 3. GET / sets HttpOnly SameSite=Strict session cookie and embeds meta token
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let set_cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(set_cookie.contains(&format!("krypthor_session={}", state.auth_token())));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert_eq!(
            res.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        let html_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let html_str = String::from_utf8_lossy(&html_bytes);
        assert!(html_str.contains(&format!(
            "<meta name=\"krypthor-token\" content=\"{}\">",
            state.auth_token()
        )));

        // 4. GET /api/vaults succeeds with session cookie (for browser navigations / downloads)
        let cookie_hdr = format!("krypthor_session={}", state.auth_token());
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Mutating POST with ONLY session cookie (no X-Krypthor-Token / Bearer) must fail (CSRF protection)
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/lock")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/json")
                    .body(Body::from("{\"path\":\"/tmp/x\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 6. Mutating POST with Authorization: Bearer <token> succeeds
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/lock")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", state.auth_token()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from("{\"path\":\"/tmp/x\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_c2_preview_csp_sandbox_and_recovery_key_reauth() {
        let _guard = TEST_LOCK.lock().await;
        let temp_dir = std::env::temp_dir().join("krypthor_web_c2_preview_reauth_test");
        let _ = std::fs::remove_dir_all(&temp_dir);
        let vault_dir = temp_dir.join("vault");
        crate::vault::create_vault(&vault_dir, "correct_horse_battery", None).unwrap();
        let key = crate::vault::unlock_vault(&vault_dir, "correct_horse_battery", None).unwrap();
        crate::vault::write_file(
            &vault_dir,
            &key,
            "evil.html",
            b"<script>fetch('/api/vaults')</script>",
        )
        .unwrap();
        crate::vault::write_file(
            &vault_dir,
            &key,
            "icon.svg",
            b"<svg onload='alert(1)'></svg>",
        )
        .unwrap();

        let state = Arc::new(AppState::with_config_path(temp_dir.join("vaults.json")));
        let router = build_router(state.clone());
        let vault_str = vault_dir.to_string_lossy().to_string();

        // Unlock vault
        let unlock_req = UnlockVaultRequest {
            path: vault_str.clone(),
            password: "correct_horse_battery".to_string(),
            keyfile: None,
            timeout_minutes: None,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("x-krypthor-token", state.auth_token())
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 1. HTML preview must enforce CSP sandbox, nosniff, and text/plain Content-Type
        let preview_html_uri = format!(
            "/api/vaults/preview?vault_path={}&file_path=evil.html",
            url_encode_simple(&vault_str)
        );
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(&preview_html_uri)
                    .header("x-krypthor-token", state.auth_token())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("sandbox"), "Missing CSP sandbox: {csp}");
        assert_eq!(
            res.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.starts_with("text/plain"),
            "HTML preview must not be served as text/html, got: {ct}"
        );

        // 2. SVG preview must also enforce CSP sandbox + nosniff
        let preview_svg_uri = format!(
            "/api/vaults/preview?vault_path={}&file_path=icon.svg",
            url_encode_simple(&vault_str)
        );
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(&preview_svg_uri)
                    .header("x-krypthor-token", state.auth_token())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("sandbox"));

        // 3. Recovery key export WITHOUT password must fail with 401 even when vault is unlocked!
        let rec_no_pw = serde_json::json!({ "vault_path": vault_str });
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/recovery_key")
                    .header("x-krypthor-token", state.auth_token())
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rec_no_pw).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 4. Recovery key export WITH WRONG password must fail with 401
        let rec_bad_pw = RecoveryKeyRequest {
            vault_path: vault_str.clone(),
            password: "wrong_password".to_string(),
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/recovery_key")
                    .header("x-krypthor-token", state.auth_token())
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rec_bad_pw).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 5. Recovery key export WITH CORRECT password succeeds
        let rec_ok = RecoveryKeyRequest {
            vault_path: vault_str.clone(),
            password: "correct_horse_battery".to_string(),
            keyfile: None,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/recovery_key")
                    .header("x-krypthor-token", state.auth_token())
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rec_ok).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: RecoveryKeyResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.recovery_key, crate::vault::export_recovery_key(&key));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_web_api_mirror_lifecycle_self_healing_and_resilver() {
        let temp_dir =
            std::env::temp_dir().join(format!("krypthor_web_mirror_api_{}", std::process::id()));
        if temp_dir.exists() {
            let _ = std::fs::remove_dir_all(&temp_dir);
        }
        std::fs::create_dir_all(&temp_dir).unwrap();
        let primary = temp_dir.join("primary");
        let mirror_b = temp_dir.join("mirror_b");
        let offline_stash = temp_dir.join("mirror_b_offline");
        let cfg_path = temp_dir.join("vaults.json");

        crate::vault::create_vault(&primary, "web_raid_pw", None).unwrap();
        let key = crate::vault::unlock_vault(&primary, "web_raid_pw", None).unwrap();

        let state = Arc::new(AppState::with_config_path(cfg_path));
        let primary_str = primary.to_string_lossy().to_string();
        let mirror_str = mirror_b.to_string_lossy().to_string();
        state.save_vaults(&[SavedVault {
            name: "WebRaidVault".to_string(),
            path: primary_str.clone(),
            mirrors: Vec::new(),
        }]);
        let router = build_router(Arc::clone(&state));
        let tok = state.auth_token().to_string();

        // 1. Add mirror via POST /api/vaults/mirrors/add
        let add_req = MirrorAddRequest {
            vault_path: primary_str.clone(),
            mirror_path: mirror_str.clone(),
            no_sync: false,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/mirrors/add")
                    .header("x-krypthor-token", &tok)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&add_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(mirror_b.join("masterkey.json").exists());

        // 2. Verify GET /api/vaults reports mirror_total_count=2 and mirror_online_count=2
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults")
                    .header("x-krypthor-token", &tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let vaults_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(vaults_json[0]["mirror_total_count"], 2);
        assert_eq!(vaults_json[0]["mirror_online_count"], 2);

        // 3. Unlock vault via API
        let unlock_req = UnlockVaultRequest {
            path: primary_str.clone(),
            password: "web_raid_pw".to_string(),
            keyfile: None,
            timeout_minutes: Some(30),
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/unlock")
                    .header("x-krypthor-token", &tok)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&unlock_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Write mirrored file via multipart upload
        let boundary = "----KrypthorRaidTestBoundary";
        let multipart_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"vault_path\"\r\n\r\n{primary_str}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"folder\"\r\n\r\nreports\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"q4.txt\"\r\nContent-Type: text/plain\r\n\r\nQ4 RAID-1 Data\r\n--{boundary}--\r\n"
        );
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/upload")
                    .header("x-krypthor-token", &tok)
                    .header(
                        "content-type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(multipart_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            crate::vault::read_file(&mirror_b, &key, "reports/q4.txt").unwrap(),
            b"Q4 RAID-1 Data"
        );

        // 5. Simulate bit-rot on primary -> GET /api/vaults/download must self-heal!
        let phys = crate::vault::get_physical_filename(&key, "reports/q4.txt");
        let primary_c9r = primary.join("d").join(phys);
        let mut raw = std::fs::read(&primary_c9r).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xAA;
        std::fs::write(&primary_c9r, &raw).unwrap();

        let dl_uri = format!(
            "/api/vaults/download?vault_path={}&file_path=reports/q4.txt",
            url_encode_simple(&primary_str)
        );
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(&dl_uri)
                    .header("x-krypthor-token", &tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&dl_bytes[..], b"Q4 RAID-1 Data");
        assert_eq!(
            crate::vault::read_file(&primary, &key, "reports/q4.txt").unwrap(),
            b"Q4 RAID-1 Data"
        );

        // 6. Take mirror_b offline, permanently delete file via API, then bring back & resilver
        std::fs::rename(&mirror_b, &offline_stash).unwrap();
        let del_req = DeleteFileRequest {
            vault_path: primary_str.clone(),
            file_path: "reports/q4.txt".to_string(),
            permanent: true,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/delete")
                    .header("x-krypthor-token", &tok)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&del_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        std::fs::rename(&offline_stash, &mirror_b).unwrap();

        let status_uri = format!(
            "/api/vaults/mirrors/status?path={}",
            url_encode_simple(&primary_str)
        );
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(&status_uri)
                    .header("x-krypthor-token", &tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let status_rep: mirror::MirrorStatusReport = serde_json::from_slice(&body).unwrap();
        assert_eq!(status_rep.health, mirror::MirrorHealth::Degraded);
        assert_eq!(status_rep.replicas[1].stale_files, 1);

        let resilver_req = MirrorResilverRequest {
            vault_path: primary_str.clone(),
            dry_run: false,
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/mirrors/resilver")
                    .header("x-krypthor-token", &tok)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&resilver_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let resilver_rep: mirror::ResilverReport = serde_json::from_slice(&body).unwrap();
        assert_eq!(resilver_rep.files_deleted, 1);
        assert!(crate::vault::read_file(&mirror_b, &key, "reports/q4.txt").is_err());

        // 7. Remove mirror via API
        let rm_req = MirrorRemoveRequest {
            vault_path: primary_str.clone(),
            mirror_path: mirror_str.clone(),
        };
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/mirrors/remove")
                    .header("x-krypthor-token", &tok)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rm_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
