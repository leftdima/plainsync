use std::io::{self, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Extensions, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::io::ReaderStream;
use tower_http::compression::CompressionLayer;

use crate::auth::{AuthContext, AuthRateLimiter, authenticate_header};
use crate::config::{Config, VaultConfig};
use crate::db::{ConflictKind, Database, DeviceToken, DeviceTokensSnapshot, Entry, WriteTx};
use crate::paths::{PathError, ValidatedPath, validate_and_normalize};
use crate::scanner::block_unconfirmed_deletes;
use crate::storage::{
    DiskInspect, DiskNodeSig, FileStatSig, FsError, OpenedFile, PathLocks, commit_temp_file_create,
    commit_temp_file_replace, create_temp_file, delete_to_trash_checked, file_stat_sig,
    hash_open_file_checked, inspect_file_state, now_unix_secs, open_file_for_read,
    stat_rel_path_sig_no_follow,
};
use crate::token::{decode_sha256_hex, hex_encode};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_CHANGES_LIMIT: usize = 1000;
pub const MAX_CHANGES_LIMIT: usize = 1000;
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 25;
pub const MIN_WAIT_TIMEOUT_SECS: u64 = 1;
pub const MAX_WAIT_TIMEOUT_SECS: u64 = 30;
pub const MAX_CONCURRENT_WAITS: usize = 32;
const READ_STREAM_BUFFER_BYTES: usize = 64 * 1024;
const GET_RECONCILE_RETRIES: usize = 3;

struct DeviceCache {
    check_seq: u64,
    version: (i64, u64),
    devices: Arc<Vec<DeviceToken>>,
}

pub struct AppState {
    config: Config,
    devices: RwLock<DeviceCache>,
    db: Arc<Database>,
    path_locks: Arc<PathLocks>,
    io_semaphore: Arc<Semaphore>,
    wait_semaphore: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    auth_limiter: Arc<AuthRateLimiter>,
}

impl AppState {
    pub fn new(config: Config, db: Arc<Database>) -> Result<Self, String> {
        Self::with_rate_limiter(config, db, AuthRateLimiter::default())
    }

    pub fn with_rate_limiter(
        config: Config,
        db: Arc<Database>,
        auth_limiter: AuthRateLimiter,
    ) -> Result<Self, String> {
        let io_semaphore = Arc::new(Semaphore::new(config.max_concurrent_io));
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let state = Self {
            devices: RwLock::new(DeviceCache {
                check_seq: 0,
                version: (0, 0),
                devices: Arc::new(Vec::new()),
            }),
            config,
            db,
            path_locks: Arc::new(PathLocks::default()),
            io_semaphore,
            wait_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_WAITS)),
            shutdown_tx,
            auth_limiter: Arc::new(auth_limiter),
        };
        state.reload_devices()?;
        Ok(state)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn reload_devices(&self) -> Result<usize, String> {
        let DeviceTokensSnapshot {
            check_seq,
            version,
            mut tokens,
        } = self.db.device_tokens_versioned()?;
        tokens.retain(|device| self.config.vaults.contains_key(&device.vault_id));
        let count = tokens.len();
        let mut cache = self
            .devices
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if check_seq >= cache.check_seq {
            cache.check_seq = check_seq;
            cache.version = version;
            cache.devices = Arc::new(tokens);
        }
        Ok(count)
    }

    /// Checks SQLite `PRAGMA data_version` (and local token epoch) and refreshes cached device
    /// tokens only when another connection or local call modified SQLite.
    fn sync_devices(&self) -> Result<Arc<Vec<DeviceToken>>, String> {
        let (last_version, cached) = {
            let cache = self
                .devices
                .read()
                .unwrap_or_else(|error| error.into_inner());
            (cache.version, cache.devices.clone())
        };

        let Some(DeviceTokensSnapshot {
            check_seq,
            version: new_version,
            mut tokens,
        }) = self.db.device_tokens_if_changed(last_version)?
        else {
            return Ok(cached);
        };

        tokens.retain(|device| self.config.vaults.contains_key(&device.vault_id));
        let updated = Arc::new(tokens);
        let mut cache = self
            .devices
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if check_seq > cache.check_seq {
            cache.check_seq = check_seq;
            cache.version = new_version;
            cache.devices = updated;
        }
        Ok(cache.devices.clone())
    }

    pub fn db(&self) -> &Arc<Database> {
        &self.db
    }

    pub fn path_locks(&self) -> &Arc<PathLocks> {
        &self.path_locks
    }

    pub fn io_semaphore(&self) -> &Arc<Semaphore> {
        &self.io_semaphore
    }

    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    fn vault(&self, vault_id: &str) -> Result<&VaultConfig, ApiError> {
        self.config
            .vaults
            .get(vault_id)
            .ok_or_else(|| ApiError::internal("authenticated vault not found in server config"))
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    let compressed_routes = Router::new()
        .route("/api/v1/changes", get(get_changes))
        .route("/api/v1/wait", get(wait_changes))
        .layer(CompressionLayer::new().gzip(true));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/info", get(get_info))
        .merge(compressed_routes)
        .route(
            "/api/v1/file",
            get(get_file).put(put_file).delete(delete_file),
        )
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn(no_store_middleware))
        .with_state(state)
}

async fn no_store_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<Option<Entry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict_path: Option<String>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    body: Box<ErrorBody>,
    retry_after: Option<u64>,
}

impl ApiError {
    fn simple(status: StatusCode, code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status,
            body: Box::new(ErrorBody {
                error: msg.into(),
                code,
                current: None,
                conflict_path: None,
            }),
            retry_after: None,
        }
    }

    fn bad_request(code: &'static str, msg: impl Into<String>) -> Self {
        Self::simple(StatusCode::BAD_REQUEST, code, msg)
    }

    fn unauthorized(msg: impl Into<String>) -> Self {
        Self::simple(StatusCode::UNAUTHORIZED, "unauthorized", msg)
    }

    fn too_many_requests(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            body: Box::new(ErrorBody {
                error: "too many failed authentication attempts".into(),
                code: "rate_limited",
                current: None,
                conflict_path: None,
            }),
            retry_after: Some(retry_after),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self::simple(StatusCode::NOT_FOUND, "not_found", msg)
    }

    fn unsupported_media_type(msg: impl Into<String>) -> Self {
        Self::simple(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            msg,
        )
    }

    fn etag_mismatch(current: Option<Entry>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            body: Box::new(ErrorBody {
                error: "If-Match does not match current file state".into(),
                code: "etag_mismatch",
                current: Some(current),
                conflict_path: None,
            }),
            retry_after: None,
        }
    }

    fn mass_delete_blocked(current: Entry) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            body: Box::new(ErrorBody {
                error: "file deletion is currently blocked by mass-delete fuse; confirm with `plainsync rescan --allow-mass-delete`".into(),
                code: "mass_delete_blocked",
                current: Some(Some(current)),
                conflict_path: None,
            }),
            retry_after: None,
        }
    }

    fn conflict_path(
        code: &'static str,
        msg: impl Into<String>,
        conflict_path: Option<String>,
    ) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            body: Box::new(ErrorBody {
                error: msg.into(),
                code,
                current: None,
                conflict_path,
            }),
            retry_after: None,
        }
    }

    fn payload_too_large(max_bytes: u64) -> Self {
        Self::simple(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("file exceeds max_file_size_bytes ({max_bytes})"),
        )
    }

    fn service_unavailable(msg: impl Into<String>) -> Self {
        Self::simple(StatusCode::SERVICE_UNAVAILABLE, "service_unavailable", msg)
    }

    fn internal(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        tracing::error!(error = %msg, "internal server error");
        Self::simple(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal server error",
        )
    }

    fn from_path_err(err: PathError) -> Self {
        match err {
            PathError::Invalid(msg) => Self::bad_request("invalid_path", msg),
            PathError::Ignored(msg) => Self::bad_request("ignored_path", msg),
        }
    }

    fn from_fs_err(err: FsError) -> Self {
        match err {
            FsError::Symlink(msg) => Self::bad_request("symlink_not_allowed", msg),
            FsError::Conflict(msg) => Self::conflict_path("path_conflict", msg, None),
            FsError::ConcurrentExternalChange => Self::simple(
                StatusCode::CONFLICT,
                "file_busy",
                "file was modified concurrently on disk; retry request",
            ),
            FsError::NotFound => Self::not_found("file not found"),
            FsError::Io(e) => Self::internal(format!("filesystem I/O error: {e}")),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(self.body)).into_response();
        if let Some(secs) = self.retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

fn client_ip(extensions: &Extensions) -> IpAddr {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn has_bearer_token(header_value: &str) -> bool {
    let mut parts = header_value.splitn(2, ' ');
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next().map(str::trim) else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()
}

async fn authenticate_request(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    peer_ip: IpAddr,
) -> Result<AuthContext, ApiError> {
    if let Some(retry_after) = state.auth_limiter.check_limited(peer_ip) {
        return Err(ApiError::too_many_requests(retry_after));
    }

    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let Some(auth_value) = raw.filter(|v| has_bearer_token(v)) else {
        state.auth_limiter.record_failure(peer_ip);
        return Err(ApiError::unauthorized("missing or invalid bearer token"));
    };

    let state_for_sync = state.clone();
    let devices = tokio::task::spawn_blocking(move || state_for_sync.sync_devices())
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(ApiError::internal)?;

    match authenticate_header(auth_value, &devices) {
        Some(ctx) => {
            state.auth_limiter.record_success(peer_ip);
            Ok(ctx)
        }
        None => {
            state.auth_limiter.record_failure(peer_ip);
            Err(ApiError::unauthorized("missing or invalid bearer token"))
        }
    }
}

fn verify_octet_stream(headers: &HeaderMap) -> Result<(), ApiError> {
    let raw = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::unsupported_media_type("Content-Type must be application/octet-stream")
        })?;
    let essence = raw.split(';').next().unwrap_or("").trim();
    if !essence.eq_ignore_ascii_case("application/octet-stream") {
        return Err(ApiError::unsupported_media_type(
            "Content-Type must be application/octet-stream",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IfMatch {
    None,
    Hash(String),
}

fn parse_if_match(headers: &HeaderMap) -> Result<IfMatch, ApiError> {
    let raw = headers
        .get(header::IF_MATCH)
        .ok_or_else(|| {
            ApiError::bad_request(
                "missing_if_match",
                "If-Match header is required (sha256 hex or 'none')",
            )
        })?
        .to_str()
        .map_err(|_| ApiError::bad_request("invalid_if_match", "If-Match must be valid ASCII"))?
        .trim();

    let unquoted = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
        .trim();

    if unquoted.eq_ignore_ascii_case("none") {
        return Ok(IfMatch::None);
    }

    let bytes = decode_sha256_hex(unquoted).map_err(|_| {
        ApiError::bad_request(
            "invalid_if_match",
            "If-Match must be a 64-char sha256 hex digest or 'none'",
        )
    })?;
    Ok(IfMatch::Hash(hex_encode(&bytes)))
}

fn parse_content_sha256(headers: &HeaderMap) -> Result<String, ApiError> {
    let raw = headers
        .get("x-content-sha256")
        .ok_or_else(|| {
            ApiError::bad_request("missing_checksum", "X-Content-SHA256 header is required")
        })?
        .to_str()
        .map_err(|_| {
            ApiError::bad_request(
                "invalid_checksum",
                "X-Content-SHA256 header must be valid ASCII",
            )
        })?
        .trim();

    let bytes = decode_sha256_hex(raw).map_err(|_| {
        ApiError::bad_request(
            "invalid_checksum",
            "X-Content-SHA256 must be a 64-char hex SHA-256 digest",
        )
    })?;
    Ok(hex_encode(&bytes))
}

fn etag_header(hash: &str) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!("\"{hash}\""))
        .map_err(|e| ApiError::internal(format!("failed to format ETag: {e}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangePlan {
    Full,
    Partial { start: u64, end: u64, len: u64 },
    Unsatisfiable,
}

/// Evaluates HTTP `Range` and `If-Range` per RFC 9110 for single `bytes=<start>-<end?>` ranges.
/// Mismatched `If-Range` or malformed/unsupported range syntax falls back to `RangePlan::Full` (200 OK).
fn resolve_range_request(headers: &HeaderMap, entry_hash: &str, total_len: u64) -> RangePlan {
    let Some(range_val) = headers.get(header::RANGE) else {
        return RangePlan::Full;
    };

    if let Some(if_range_val) = headers.get(header::IF_RANGE) {
        let strong_etag = format!("\"{entry_hash}\"");
        let matches = if_range_val
            .to_str()
            .ok()
            .map(str::trim)
            .is_some_and(|v| v == strong_etag);
        if !matches {
            return RangePlan::Full;
        }
    }

    let Ok(raw) = range_val.to_str() else {
        return RangePlan::Full;
    };
    parse_single_byte_range(raw, total_len)
}

fn parse_single_byte_range(raw: &str, total_len: u64) -> RangePlan {
    let Some((unit, spec)) = raw.trim().split_once('=') else {
        return RangePlan::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return RangePlan::Full;
    }
    let spec = spec.trim();
    if spec.contains(',') {
        return RangePlan::Full;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangePlan::Full;
    };
    if start_s.is_empty() || !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return RangePlan::Full;
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return RangePlan::Full;
    };

    let end_opt = if end_s.is_empty() {
        None
    } else {
        if !end_s.bytes().all(|b| b.is_ascii_digit()) {
            return RangePlan::Full;
        }
        let Ok(end) = end_s.parse::<u64>() else {
            return RangePlan::Full;
        };
        if end < start {
            return RangePlan::Full;
        }
        Some(end)
    };

    if total_len == 0 || start >= total_len {
        return RangePlan::Unsatisfiable;
    }
    let end = end_opt.map_or(total_len - 1, |e| e.min(total_len - 1));
    let len = end - start + 1;
    RangePlan::Partial { start, end, len }
}

/// Checks for active case/prefix conflicts in SQLite, verifying each conflicting record against
/// actual disk state first. Stale unblocked records whose regular file disappeared or changed type
/// on disk are tombstoned in `tx` unless doing so is blocked by the mass-delete fuse.
fn resolve_conflicts_in_tx(
    tx: &WriteTx<'_>,
    vault: &VaultConfig,
    vp: &ValidatedPath,
    config: &Config,
) -> Result<Option<ApiError>, ApiError> {
    let vault_id = vault.id.as_str();
    let vault_root = vault.root.as_path();
    let conflicts = tx
        .list_conflicts(vault_id, vp)
        .map_err(ApiError::internal)?;
    if conflicts.is_empty() {
        return Ok(None);
    }

    let mut stale_paths = Vec::new();
    let mut first_stale: Option<ConflictKind> = None;

    for conflict in conflicts {
        let existing_path = conflict.path().to_string();
        if vault.ignore.is_ignored(&existing_path) {
            return Ok(Some(conflict_to_api_err(conflict)));
        }
        match inspect_file_state(vault_root, &existing_path).map_err(ApiError::from_fs_err)? {
            DiskInspect::Present { .. } => {
                return Ok(Some(conflict_to_api_err(conflict)));
            }
            DiskInspect::Missing | DiskInspect::ReplacedByOtherType(_) => {
                if tx
                    .is_delete_blocked(vault_id, &existing_path)
                    .map_err(ApiError::internal)?
                {
                    return Ok(Some(conflict_to_api_err(conflict)));
                }
                if first_stale.is_none() {
                    first_stale = Some(conflict);
                }
                stale_paths.push(existing_path);
            }
        }
    }

    if !stale_paths.is_empty() {
        if block_unconfirmed_deletes(tx, vault, config).map_err(ApiError::internal)? {
            return Ok(Some(conflict_to_api_err(
                first_stale.expect("stale_paths is non-empty"),
            )));
        }

        let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
        for stale_path in stale_paths {
            let stale_vp = ValidatedPath {
                path_lower: stale_path.to_lowercase(),
                path: stale_path,
            };
            tx.write_delete(vault_id, &stale_vp, "external", now)
                .map_err(ApiError::internal)?;
        }
    }

    Ok(None)
}

fn conflict_to_api_err(conflict: ConflictKind) -> ApiError {
    match conflict {
        ConflictKind::CaseCollision(existing_path) => ApiError::conflict_path(
            "case_conflict",
            format!("path collides in case with active file {existing_path:?}"),
            Some(existing_path),
        ),
        ConflictKind::DirCaseCollision {
            conflict_dir,
            canonical_dir,
            ..
        } => ApiError::conflict_path(
            "dir_case_conflict",
            format!(
                "parent directory {conflict_dir:?} collides in case with active directory {canonical_dir:?}"
            ),
            Some(canonical_dir),
        ),
        ConflictKind::PrefixConflict(existing_path) => ApiError::conflict_path(
            "path_conflict",
            format!("path conflicts with active file or folder {existing_path:?}"),
            Some(existing_path),
        ),
    }
}

enum ReconciledDisk {
    Present {
        entry: Entry,
        sig: FileStatSig,
        sha256: String,
    },
    Missing(Option<Entry>),
    ReplacedByOtherType {
        entry: Option<Entry>,
        reason: String,
    },
    /// File is absent/replaced on disk, but auto-tombstoning is blocked by mass-delete fuse.
    BlockedMissing {
        entry: Entry,
        replaced_reason: Option<String>,
    },
}

/// Inspects actual disk state at `vp.path` inside an open `BEGIN IMMEDIATE` transaction and
/// reconciles SQLite with any external creation, modification, deletion, or type replacement.
fn reconcile_disk_in_tx(
    tx: &WriteTx<'_>,
    vault: &VaultConfig,
    vp: &ValidatedPath,
    config: &Config,
) -> Result<ReconciledDisk, ApiError> {
    let disk = inspect_file_state(&vault.root, &vp.path).map_err(ApiError::from_fs_err)?;
    reconcile_inspected_in_tx(tx, vault, vp, disk, config)
}

fn reconcile_inspected_in_tx(
    tx: &WriteTx<'_>,
    vault: &VaultConfig,
    vp: &ValidatedPath,
    disk: DiskInspect,
    config: &Config,
) -> Result<ReconciledDisk, ApiError> {
    let vault_id = vault.id.as_str();
    let db_entry = tx
        .get_entry(vault_id, &vp.path)
        .map_err(ApiError::internal)?;

    if let Some(entry) = db_entry.as_ref().filter(|entry| !entry.deleted)
        && !matches!(disk, DiskInspect::Present { .. })
        && (tx
            .is_delete_blocked(vault_id, &vp.path)
            .map_err(ApiError::internal)?
            || block_unconfirmed_deletes(tx, vault, config).map_err(ApiError::internal)?)
    {
        let replaced_reason = match disk {
            DiskInspect::ReplacedByOtherType(reason) => Some(reason),
            _ => None,
        };
        return Ok(ReconciledDisk::BlockedMissing {
            entry: entry.clone(),
            replaced_reason,
        });
    }

    match disk {
        DiskInspect::Present { sig, sha256 } => {
            if let Some(cur) = db_entry
                && !cur.deleted
                && cur.hash.as_deref() == Some(sha256.as_str())
            {
                return Ok(ReconciledDisk::Present {
                    entry: cur,
                    sig,
                    sha256,
                });
            }

            let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
            let entry = tx
                .write_put(
                    vault_id,
                    vp,
                    &sha256,
                    sig.size,
                    sig.mtime_ns,
                    "external",
                    now,
                )
                .map_err(ApiError::internal)?;
            Ok(ReconciledDisk::Present { entry, sig, sha256 })
        }
        DiskInspect::Missing => {
            if let Some(ref cur) = db_entry
                && !cur.deleted
            {
                let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                let tombstone = tx
                    .write_delete(vault_id, vp, "external", now)
                    .map_err(ApiError::internal)?;
                return Ok(ReconciledDisk::Missing(Some(tombstone)));
            }
            Ok(ReconciledDisk::Missing(db_entry))
        }
        DiskInspect::ReplacedByOtherType(reason) => {
            if let Some(ref cur) = db_entry
                && !cur.deleted
            {
                let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                let tombstone = tx
                    .write_delete(vault_id, vp, "external", now)
                    .map_err(ApiError::internal)?;
                return Ok(ReconciledDisk::ReplacedByOtherType {
                    entry: Some(tombstone),
                    reason,
                });
            }
            Ok(ReconciledDisk::ReplacedByOtherType {
                entry: db_entry,
                reason,
            })
        }
    }
}

/// Re-inspects disk after a concurrent external change during `PUT`/`DELETE`, commits the
/// reconciled state into `tx`, and returns `409 Conflict` with fresh metadata.
fn finish_concurrent_external_change(
    tx: WriteTx<'_>,
    vault: &VaultConfig,
    vp: &ValidatedPath,
    config: &Config,
) -> ApiError {
    match reconcile_disk_in_tx(&tx, vault, vp, config) {
        Ok(ReconciledDisk::Present { entry, .. }) => {
            if let Err(e) = tx.commit() {
                return ApiError::internal(e);
            }
            ApiError::etag_mismatch(Some(entry))
        }
        Ok(ReconciledDisk::Missing(entry)) => {
            if let Err(e) = tx.commit() {
                return ApiError::internal(e);
            }
            ApiError::etag_mismatch(entry)
        }
        Ok(ReconciledDisk::ReplacedByOtherType { reason, .. }) => {
            if let Err(e) = tx.commit() {
                return ApiError::internal(e);
            }
            ApiError::conflict_path("path_conflict", reason, None)
        }
        Ok(ReconciledDisk::BlockedMissing {
            entry,
            replaced_reason: None,
        }) => tx.commit().map_or_else(ApiError::internal, |()| {
            ApiError::mass_delete_blocked(entry)
        }),
        Ok(ReconciledDisk::BlockedMissing {
            replaced_reason: Some(reason),
            ..
        }) => tx.commit().map_or_else(ApiError::internal, |()| {
            ApiError::conflict_path("path_conflict", reason, None)
        }),
        Err(err) => err,
    }
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

#[derive(Serialize)]
struct InfoResponse {
    protocol_version: u32,
    server_version: &'static str,
    vault_id: String,
    vault_uuid: String,
    device: String,
    seq: i64,
    max_file_size_bytes: u64,
}

async fn get_info(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Result<Json<InfoResponse>, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let max_file_size_bytes = state.vault(&auth.vault_id)?.max_file_size_bytes;
    let db = state.db.clone();
    let vault_id = auth.vault_id.clone();

    let info = tokio::task::spawn_blocking(move || db.vault_info(&vault_id))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(ApiError::internal)?;

    Ok(Json(InfoResponse {
        protocol_version: PROTOCOL_VERSION,
        server_version: env!("CARGO_PKG_VERSION"),
        vault_id: info.vault_id,
        vault_uuid: info.vault_uuid,
        device: auth.device_name,
        seq: info.seq,
        max_file_size_bytes,
    }))
}

#[derive(Deserialize)]
struct ChangesQuery {
    #[serde(default)]
    since: i64,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct WaitQuery {
    #[serde(default)]
    since: i64,
    timeout: Option<u64>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct ChangesResponse {
    entries: Vec<Entry>,
    next_seq: i64,
    has_more: bool,
}

fn validate_changes_params(since: i64, limit: Option<usize>) -> Result<usize, ApiError> {
    if since < 0 {
        return Err(ApiError::bad_request("invalid_since", "since must be >= 0"));
    }
    match limit {
        Some(0) => Err(ApiError::bad_request("invalid_limit", "limit must be >= 1")),
        Some(n) => Ok(n.min(MAX_CHANGES_LIMIT)),
        None => Ok(DEFAULT_CHANGES_LIMIT),
    }
}

async fn fetch_changes_page(
    db: Arc<Database>,
    vault_id: String,
    since: i64,
    limit: usize,
) -> Result<ChangesResponse, ApiError> {
    let page = tokio::task::spawn_blocking(move || db.list_changes(&vault_id, since, limit))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(ApiError::internal)?;

    Ok(ChangesResponse {
        entries: page.entries,
        next_seq: page.next_seq,
        has_more: page.has_more,
    })
}

async fn get_changes(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<ChangesQuery>,
) -> Result<Json<ChangesResponse>, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let limit = validate_changes_params(query.since, query.limit)?;
    let resp = fetch_changes_page(state.db.clone(), auth.vault_id, query.since, limit).await?;
    Ok(Json(resp))
}

async fn wait_changes(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<WaitQuery>,
) -> Result<Response, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let limit = validate_changes_params(query.since, query.limit)?;
    let timeout_secs = query
        .timeout
        .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS)
        .clamp(MIN_WAIT_TIMEOUT_SECS, MAX_WAIT_TIMEOUT_SECS);
    let since = query.since;
    let vault_id = auth.vault_id;

    let mut shutdown_rx = state.subscribe_shutdown();
    if *shutdown_rx.borrow() {
        return Err(ApiError::service_unavailable("server is shutting down"));
    }

    // Subscribe before reading SQLite so concurrent commits cannot be missed.
    let db_for_sub = state.db.clone();
    let vid_for_sub = vault_id.clone();
    let mut seq_rx = tokio::task::spawn_blocking(move || db_for_sub.subscribe_seq(&vid_for_sub))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(ApiError::internal)?;

    let initial = fetch_changes_page(state.db.clone(), vault_id.clone(), since, limit).await?;
    if !initial.entries.is_empty() {
        return Ok(Json(initial).into_response());
    }

    let _wait_permit = state
        .wait_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable("too many concurrent wait requests"))?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        if *shutdown_rx.borrow() {
            return Err(ApiError::service_unavailable("server is shutting down"));
        }

        if *seq_rx.borrow_and_update() > since {
            let page = fetch_changes_page(state.db.clone(), vault_id.clone(), since, limit).await?;
            if !page.entries.is_empty() {
                return Ok(Json(page).into_response());
            }
        }

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return Err(ApiError::service_unavailable("server is shutting down"));
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                let page = fetch_changes_page(state.db.clone(), vault_id, since, limit).await?;
                return Ok(if page.entries.is_empty() {
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    Json(page).into_response()
                });
            }
            res = seq_rx.changed() => {
                if res.is_err() {
                    return Ok(StatusCode::NO_CONTENT.into_response());
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

/// Keeps the global I/O semaphore permit alive while streaming a file directly from disk,
/// aborting before the final chunk if the open file was truncated or modified in-place.
struct PermitBody {
    inner: Body,
    stat_file: std::fs::File,
    expected_sig: FileStatSig,
    expected_len: u64,
    bytes_sent: u64,
    failed: bool,
    _permit: OwnedSemaphorePermit,
}

impl HttpBody for PermitBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.failed {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let new_sent = self.bytes_sent.saturating_add(data.len() as u64);
                    if new_sent >= self.expected_len {
                        match file_stat_sig(&self.stat_file) {
                            // Ignore `ctime_ns`: atomic rename unlinking the open inode updates
                            // `nlink`/`ctime` without modifying the file's bytes.
                            Ok(sig)
                                if sig.dev == self.expected_sig.dev
                                    && sig.ino == self.expected_sig.ino
                                    && sig.size == self.expected_sig.size
                                    && sig.mtime_ns == self.expected_sig.mtime_ns => {}
                            _ => {
                                self.failed = true;
                                return Poll::Ready(Some(Err(axum::Error::new(io::Error::other(
                                    "file modified in-place during read",
                                )))));
                            }
                        }
                    }
                    self.bytes_sent = new_sent;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.failed = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                if self.bytes_sent < self.expected_len {
                    self.failed = true;
                    return Poll::Ready(Some(Err(axum::Error::new(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "file truncated during read",
                    )))));
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.expected_len.saturating_sub(self.bytes_sent))
    }
}

async fn get_file(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Result<Response, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let vault_cfg = state.vault(&auth.vault_id)?.clone();
    let vp =
        validate_and_normalize(&query.path, &vault_cfg.ignore).map_err(ApiError::from_path_err)?;

    let permit = state
        .io_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("I/O semaphore closed"))?;
    let lock = state.path_locks.lock(&auth.vault_id, &vp).await;

    let state_clone = state.clone();
    let vault_id = auth.vault_id;

    let (entry_hash, std_file, file_sig, permit) = tokio::task::spawn_blocking(
        move || -> Result<(String, std::fs::File, FileStatSig, OwnedSemaphorePermit), ApiError> {
            let _lock = lock;
            let db = &state_clone.db;

            for _ in 0..GET_RECONCILE_RETRIES {
                let opened =
                    open_file_for_read(&vault_cfg.root, &vp.path).map_err(ApiError::from_fs_err)?;
                let db_entry = db
                    .get_entry(&vault_id, &vp.path)
                    .map_err(ApiError::internal)?;

                match opened {
                    OpenedFile::Present { mut file, sig } => {
                        // Fast path: (mtime_ns, size) match live SQLite entry -> stream directly with zero hashing.
                        if let Some(cur) = db_entry.as_ref()
                            && !cur.deleted
                            && cur.size == sig.size
                            && cur.mtime_ns == sig.mtime_ns
                            && let Some(hash) = cur.hash.as_deref()
                        {
                            return Ok((hash.to_string(), file, sig, permit));
                        }

                        // Slow path: hash the opened handle and reconcile SQLite inside BEGIN IMMEDIATE.
                        let (sig_hashed, sha256) =
                            hash_open_file_checked(&mut file).map_err(ApiError::from_fs_err)?;

                        enum GetTxStep {
                            Done,
                            Retry,
                        }

                        let step = db
                            .with_immediate_tx(|tx| -> Result<GetTxStep, ApiError> {
                                // Confirm path still points to the exact file we hashed before writing SQLite.
                                match stat_rel_path_sig_no_follow(&vault_cfg.root, &vp.path)
                                    .map_err(ApiError::from_fs_err)?
                                {
                                    Some(DiskNodeSig::File(cur_sig)) if cur_sig == sig_hashed => {}
                                    _ => return Ok(GetTxStep::Retry),
                                }

                                let existing = tx
                                    .get_entry(&vault_id, &vp.path)
                                    .map_err(ApiError::internal)?;
                                if let Some(cur) = existing.as_ref()
                                    && !cur.deleted
                                    && cur.hash.as_deref() == Some(sha256.as_str())
                                {
                                    let mut dirty = false;
                                    if cur.mtime_ns != sig_hashed.mtime_ns {
                                        tx.update_mtime_without_seq(
                                            &vault_id,
                                            &vp.path,
                                            sig_hashed.mtime_ns,
                                        )
                                        .map_err(ApiError::internal)?;
                                        dirty = true;
                                    }
                                    if tx
                                        .clear_blocked_delete(&vault_id, &vp.path)
                                        .map_err(ApiError::internal)?
                                    {
                                        dirty = true;
                                    }
                                    if dirty {
                                        tx.commit().map_err(ApiError::internal)?;
                                    }
                                    return Ok(GetTxStep::Done);
                                }

                                if let Some(conflict_err) = resolve_conflicts_in_tx(
                                    &tx,
                                    &vault_cfg,
                                    &vp,
                                    &state_clone.config,
                                )? {
                                    tx.commit().map_err(ApiError::internal)?;
                                    return Err(conflict_err);
                                }
                                let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                                tx.write_put(
                                    &vault_id,
                                    &vp,
                                    &sha256,
                                    sig_hashed.size,
                                    sig_hashed.mtime_ns,
                                    "external",
                                    now,
                                )
                                .map_err(ApiError::internal)?;
                                tx.commit().map_err(ApiError::internal)?;
                                Ok(GetTxStep::Done)
                            })
                            .map_err(ApiError::internal)??;

                        match step {
                            GetTxStep::Done => return Ok((sha256, file, sig_hashed, permit)),
                            GetTxStep::Retry => continue,
                        }
                    }
                    OpenedFile::Missing | OpenedFile::ReplacedByOtherType(_) => {
                        if matches!(db_entry.as_ref(), Some(cur) if !cur.deleted) {
                            db.with_immediate_tx(|tx| -> Result<(), ApiError> {
                                if matches!(
                                    tx.get_entry(&vault_id, &vp.path).map_err(ApiError::internal)?,
                                    Some(cur) if !cur.deleted
                                ) {
                                    reconcile_disk_in_tx(
                                        &tx,
                                        &vault_cfg,
                                        &vp,
                                        &state_clone.config,
                                    )?;
                                    tx.commit().map_err(ApiError::internal)?;
                                }
                                Ok(())
                            })
                            .map_err(ApiError::internal)??;
                        }
                        return Err(ApiError::not_found("file not found"));
                    }
                }
            }

            Err(ApiError::from_fs_err(FsError::ConcurrentExternalChange))
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    let file_len = file_sig.size;
    let etag = etag_header(&entry_hash)?;

    let (status, start, send_len, content_range) =
        match resolve_range_request(&headers, &entry_hash, file_len) {
            RangePlan::Full => (StatusCode::OK, 0, file_len, None),
            RangePlan::Partial { start, end, len } => (
                StatusCode::PARTIAL_CONTENT,
                start,
                len,
                Some(format!("bytes {start}-{end}/{file_len}")),
            ),
            RangePlan::Unsatisfiable => {
                drop(permit);
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                let h = resp.headers_mut();
                h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                h.insert(header::ETAG, etag);
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{file_len}")) {
                    h.insert(header::CONTENT_RANGE, cr);
                }
                return Ok(resp);
            }
        };

    let body = if send_len == 0 {
        drop(permit);
        Body::empty()
    } else {
        let stat_file = std_file
            .try_clone()
            .map_err(|e| ApiError::internal(format!("failed to clone file handle: {e}")))?;
        let mut async_file = tokio::fs::File::from_std(std_file);
        if start > 0 {
            async_file
                .seek(SeekFrom::Start(start))
                .await
                .map_err(|e| ApiError::internal(format!("failed to seek file: {e}")))?;
        }
        let stream =
            ReaderStream::with_capacity(async_file.take(send_len), READ_STREAM_BUFFER_BYTES);
        Body::new(PermitBody {
            inner: Body::from_stream(stream),
            stat_file,
            expected_sig: file_sig,
            expected_len: send_len,
            bytes_sent: 0,
            failed: false,
            _permit: permit,
        })
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::ETAG, etag);
    if let Some(cr) = content_range
        && let Ok(cr_val) = HeaderValue::from_str(&cr)
    {
        h.insert(header::CONTENT_RANGE, cr_val);
    }
    if let Ok(len_val) = HeaderValue::from_str(&send_len.to_string()) {
        h.insert(header::CONTENT_LENGTH, len_val);
    }
    Ok(resp)
}

async fn verify_and_sync_upload<F, Fut>(
    actual_sha256: &str,
    expected_sha256: &str,
    sync_fn: F,
) -> Result<(), ApiError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), ApiError>>,
{
    if actual_sha256 != expected_sha256 {
        return Err(ApiError::bad_request(
            "checksum_mismatch",
            "X-Content-SHA256 does not match uploaded body",
        ));
    }
    sync_fn().await
}

fn entry_ok_response(entry: Entry) -> Result<Response, ApiError> {
    let etag = entry.hash.as_deref().map(etag_header).transpose()?;
    let mut resp = (StatusCode::OK, Json(entry)).into_response();
    if let Some(val) = etag {
        resp.headers_mut().insert(header::ETAG, val);
    }
    Ok(resp)
}

async fn put_file(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
    mut body: Body,
) -> Result<Response, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let vault_cfg = state.vault(&auth.vault_id)?.clone();
    let vp =
        validate_and_normalize(&query.path, &vault_cfg.ignore).map_err(ApiError::from_path_err)?;
    verify_octet_stream(&headers)?;
    let expected_sha256 = parse_content_sha256(&headers)?;
    let if_match = parse_if_match(&headers)?;
    let max_bytes = vault_cfg.max_file_size_bytes;

    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && cl > max_bytes
    {
        return Err(ApiError::payload_too_large(max_bytes));
    }

    let permit = state
        .io_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("I/O semaphore closed"))?;

    // Fast SQLite hint check BEFORE creating a `.tmp` file on disk.
    let db_for_hint = state.db.clone();
    let vid_for_hint = auth.vault_id.clone();
    let path_for_hint = vp.path.clone();
    let hint =
        tokio::task::spawn_blocking(move || db_for_hint.get_entry(&vid_for_hint, &path_for_hint))
            .await
            .map_err(|e| ApiError::internal(format!("join error: {e}")))?
            .map_err(ApiError::internal)?;

    let hint_live = hint.as_ref().filter(|e| !e.deleted);
    let hint_idempotent =
        hint_live.is_some_and(|cur| cur.hash.as_deref() == Some(expected_sha256.as_str()));
    let hint_if_match_conflict = !hint_idempotent
        && !match (&if_match, hint_live) {
            (IfMatch::None, None) => true,
            (IfMatch::Hash(expected), Some(cur)) => cur.hash.as_deref() == Some(expected.as_str()),
            _ => false,
        };

    // Hint A: probable idempotent retry -> confirm against disk under path lock, then hash body without writing `.tmp`.
    if hint_idempotent {
        let lock = state.path_locks.lock(&auth.vault_id, &vp).await;
        let db_check = state.db.clone();
        let vid_check = auth.vault_id.clone();
        let root_check = vault_cfg.root.clone();
        let path_check = vp.path.clone();
        let expected_check = expected_sha256.clone();

        let confirmed_retry = tokio::task::spawn_blocking(move || -> Result<bool, ApiError> {
            let _lock = lock;
            let cur = db_check
                .get_entry(&vid_check, &path_check)
                .map_err(ApiError::internal)?;
            let Some(cur) = cur.filter(|e| !e.deleted) else {
                return Ok(false);
            };
            if cur.hash.as_deref() != Some(expected_check.as_str()) {
                return Ok(false);
            }
            match stat_rel_path_sig_no_follow(&root_check, &path_check)
                .map_err(ApiError::from_fs_err)?
            {
                Some(DiskNodeSig::File(sig))
                    if sig.size == cur.size && sig.mtime_ns == cur.mtime_ns =>
                {
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

        if confirmed_retry {
            let mut hasher = Sha256::new();
            let mut total_size: u64 = 0;
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|e| {
                    ApiError::bad_request(
                        "body_read_error",
                        format!("failed to read request body: {e}"),
                    )
                })?;
                if let Ok(chunk) = frame.into_data() {
                    total_size = total_size.saturating_add(chunk.len() as u64);
                    if total_size > max_bytes {
                        return Err(ApiError::payload_too_large(max_bytes));
                    }
                    hasher.update(&chunk);
                }
            }
            let actual_sha256 = hex_encode(&hasher.finalize());
            if actual_sha256 != expected_sha256 {
                return Err(ApiError::bad_request(
                    "checksum_mismatch",
                    "X-Content-SHA256 does not match uploaded body",
                ));
            }

            let lock = state.path_locks.lock(&auth.vault_id, &vp).await;
            let state_clone = state.clone();
            let entry = tokio::task::spawn_blocking(move || -> Result<Entry, ApiError> {
                let _permit = permit;
                let _lock = lock;
                state_clone
                    .db
                    .with_immediate_tx(|tx| -> Result<Entry, ApiError> {
                        match reconcile_disk_in_tx(&tx, &vault_cfg, &vp, &state_clone.config)? {
                            ReconciledDisk::Present { entry, .. }
                                if entry.hash.as_deref() == Some(actual_sha256.as_str()) =>
                            {
                                tx.commit().map_err(ApiError::internal)?;
                                Ok(entry)
                            }
                            ReconciledDisk::Present { entry, .. } => {
                                tx.commit().map_err(ApiError::internal)?;
                                Err(ApiError::etag_mismatch(Some(entry)))
                            }
                            ReconciledDisk::Missing(entry) => {
                                tx.commit().map_err(ApiError::internal)?;
                                Err(ApiError::etag_mismatch(entry))
                            }
                            ReconciledDisk::ReplacedByOtherType { reason, .. }
                            | ReconciledDisk::BlockedMissing {
                                replaced_reason: Some(reason),
                                ..
                            } => {
                                tx.commit().map_err(ApiError::internal)?;
                                Err(ApiError::conflict_path("path_conflict", reason, None))
                            }
                            ReconciledDisk::BlockedMissing {
                                entry,
                                replaced_reason: None,
                            } => {
                                tx.commit().map_err(ApiError::internal)?;
                                Err(ApiError::etag_mismatch(Some(entry)))
                            }
                        }
                    })
                    .map_err(ApiError::internal)?
            })
            .await
            .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

            return entry_ok_response(entry);
        }
    } else if hint_if_match_conflict {
        // Hint B: probable If-Match conflict -> verify against real disk state under lock before creating `.tmp`.
        let lock = state.path_locks.lock(&auth.vault_id, &vp).await;
        let state_clone = state.clone();
        let vault_check = vault_cfg.clone();
        let vp_check = vp.clone();
        let if_match_check = if_match.clone();
        let expected_check = expected_sha256.clone();

        tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
            let _lock = lock;
            state_clone
                .db
                .with_immediate_tx(|tx| -> Result<(), ApiError> {
                    if let Some(conflict_err) =
                        resolve_conflicts_in_tx(&tx, &vault_check, &vp_check, &state_clone.config)?
                    {
                        tx.commit().map_err(ApiError::internal)?;
                        return Err(conflict_err);
                    }
                    let reconciled =
                        reconcile_disk_in_tx(&tx, &vault_check, &vp_check, &state_clone.config)?;
                    let (existing, live_disk) = match reconciled {
                        ReconciledDisk::Present { entry, .. } => (Some(entry), true),
                        ReconciledDisk::Missing(entry) => (entry, false),
                        ReconciledDisk::ReplacedByOtherType { reason, .. }
                        | ReconciledDisk::BlockedMissing {
                            replaced_reason: Some(reason),
                            ..
                        } => {
                            tx.commit().map_err(ApiError::internal)?;
                            return Err(ApiError::conflict_path("path_conflict", reason, None));
                        }
                        ReconciledDisk::BlockedMissing {
                            entry,
                            replaced_reason: None,
                        } => (Some(entry), false),
                    };

                    let existing_live = existing.as_ref().filter(|e| !e.deleted);
                    if live_disk
                        && existing_live
                            .is_some_and(|cur| cur.hash.as_deref() == Some(expected_check.as_str()))
                    {
                        // External disk change now matches client payload -> proceed normally to verify body.
                        tx.commit().map_err(ApiError::internal)?;
                        return Ok(());
                    }

                    let if_match_ok = match (&if_match_check, existing_live) {
                        (IfMatch::None, None) => true,
                        (IfMatch::Hash(expected), Some(cur)) => {
                            cur.hash.as_deref() == Some(expected.as_str())
                        }
                        _ => false,
                    };
                    tx.commit().map_err(ApiError::internal)?;
                    if !if_match_ok {
                        return Err(ApiError::etag_mismatch(existing));
                    }
                    Ok(())
                })
                .map_err(ApiError::internal)?
        })
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))??;
    }

    // Stream incoming request body to a temp file on the vault filesystem while computing SHA-256.
    // Rebind `tmp_file` after `temp_guard` so `tmp_file` always closes before `temp_guard` unlinks on drop.
    let (tmp_file_init, mut temp_guard) =
        create_temp_file(&vault_cfg.root).map_err(ApiError::from_fs_err)?;
    let mut tmp_file = tmp_file_init;

    let mut hasher = Sha256::new();
    let mut total_size: u64 = 0;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            ApiError::bad_request(
                "body_read_error",
                format!("failed to read request body: {e}"),
            )
        })?;
        if let Ok(chunk) = frame.into_data() {
            total_size = total_size.saturating_add(chunk.len() as u64);
            if total_size > max_bytes {
                drop(tmp_file);
                return Err(ApiError::payload_too_large(max_bytes));
            }
            hasher.update(&chunk);
            tmp_file
                .write_all(&chunk)
                .await
                .map_err(|e| ApiError::internal(format!("failed to write temp file: {e}")))?;
        }
    }

    let actual_sha256 = hex_encode(&hasher.finalize());
    verify_and_sync_upload(&actual_sha256, &expected_sha256, || async {
        tmp_file
            .flush()
            .await
            .map_err(|e| ApiError::internal(format!("failed to flush temp file: {e}")))?;
        tmp_file
            .sync_data()
            .await
            .map_err(|e| ApiError::internal(format!("failed to sync temp file: {e}")))?;
        Ok(())
    })
    .await?;
    drop(tmp_file);

    // Transfer ownership of `permit`, `lock`, and `temp_guard` into `spawn_blocking` so HTTP
    // cancellation cannot release serialization while disk/SQLite writes execute.
    let lock = state.path_locks.lock(&auth.vault_id, &vp).await;
    let state_clone = state.clone();
    let use_trash = vault_cfg.trash_ttl_days > 0;

    let entry = tokio::task::spawn_blocking(move || -> Result<Entry, ApiError> {
        let _permit = permit;
        let _lock = lock;
        let db = &state_clone.db;

        // Run conflict resolution, disk inspection, If-Match check, and atomic FS swap inside one
        // BEGIN IMMEDIATE transaction so no SQLite lock wait occurs between verification and swap.
        let committed = db
            .with_immediate_tx(|tx| -> Result<Entry, ApiError> {
                if let Some(conflict_err) =
                    resolve_conflicts_in_tx(&tx, &vault_cfg, &vp, &state_clone.config)?
                {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(conflict_err);
                }

                let reconciled =
                    reconcile_disk_in_tx(&tx, &vault_cfg, &vp, &state_clone.config)?;
                let (existing, live_disk) = match reconciled {
                    ReconciledDisk::Present { entry, sig, sha256 } => {
                        (Some(entry), Some((sig, sha256)))
                    }
                    ReconciledDisk::Missing(entry) => (entry, None),
                    ReconciledDisk::ReplacedByOtherType { reason, .. } => {
                        tx.commit().map_err(ApiError::internal)?;
                        return Err(ApiError::conflict_path("path_conflict", reason, None));
                    }
                    ReconciledDisk::BlockedMissing {
                        replaced_reason: Some(reason),
                        ..
                    } => {
                        tx.commit().map_err(ApiError::internal)?;
                        return Err(ApiError::conflict_path("path_conflict", reason, None));
                    }
                    ReconciledDisk::BlockedMissing {
                        entry,
                        replaced_reason: None,
                    } => (Some(entry), None),
                };

                let existing_live = existing.as_ref().filter(|e| !e.deleted);

                // Valid body matching the live server hash is an idempotent 200 OK only when
                // the file is actually present on disk.
                if live_disk.is_some()
                    && let Some(cur) = existing_live
                    && cur.hash.as_deref() == Some(actual_sha256.as_str())
                {
                    tx.commit().map_err(ApiError::internal)?;
                    return Ok(cur.clone());
                }

                let if_match_ok = match (&if_match, existing_live) {
                    (IfMatch::None, None) => true,
                    (IfMatch::Hash(expected), Some(cur)) => {
                        cur.hash.as_deref() == Some(expected.as_str())
                    }
                    _ => false,
                };
                if !if_match_ok {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(ApiError::etag_mismatch(existing));
                }

                let fs_result = match live_disk {
                    None => commit_temp_file_create(
                        &vault_cfg.root,
                        &vault_cfg.trash_dir,
                        &vp.path,
                        &mut temp_guard,
                        &actual_sha256,
                        use_trash,
                    ),
                    Some((expected_sig, expected_disk_sha)) => commit_temp_file_replace(
                        &vault_cfg.root,
                        &vault_cfg.trash_dir,
                        &vp.path,
                        &mut temp_guard,
                        &actual_sha256,
                        &expected_sig,
                        &expected_disk_sha,
                        use_trash,
                    ),
                };

                let (mtime_ns, undo) = match fs_result {
                    Ok(pair) => pair,
                    Err(FsError::ConcurrentExternalChange) => {
                        return Err(finish_concurrent_external_change(
                            tx,
                            &vault_cfg,
                            &vp,
                            &state_clone.config,
                        ));
                    }
                    Err(err) => return Err(ApiError::from_fs_err(err)),
                };

                let updated_at = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                let db_res = tx
                    .write_put(
                        &auth.vault_id,
                        &vp,
                        &actual_sha256,
                        total_size,
                        mtime_ns,
                        &auth.device_name,
                        updated_at,
                    )
                    .and_then(|entry| tx.commit().map(|()| entry));

                match db_res {
                    Ok(entry) => {
                        undo.commit();
                        Ok(entry)
                    }
                    Err(err) => {
                        if let Err(rb) = undo.rollback() {
                            tracing::error!(error = ?rb, path = %vp.path, "failed to roll back PUT on disk");
                        }
                        Err(ApiError::internal(err))
                    }
                }
            })
            .map_err(ApiError::internal)??;

        Ok(committed)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    entry_ok_response(entry)
}

async fn delete_file(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Result<Json<Entry>, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions)).await?;
    let vault_cfg = state.vault(&auth.vault_id)?.clone();
    let vp =
        validate_and_normalize(&query.path, &vault_cfg.ignore).map_err(ApiError::from_path_err)?;
    let if_match = parse_if_match(&headers)?;
    let use_trash = vault_cfg.trash_ttl_days > 0;

    let permit = state
        .io_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("I/O semaphore closed"))?;
    let lock = state.path_locks.lock(&auth.vault_id, &vp).await;

    let state_clone = state.clone();

    let entry = tokio::task::spawn_blocking(move || -> Result<Entry, ApiError> {
        let _permit = permit;
        let _lock = lock;
        let db = &state_clone.db;

        let tombstone = db
            .with_immediate_tx(|tx| -> Result<Entry, ApiError> {
                let disk =
                    inspect_file_state(&vault_cfg.root, &vp.path).map_err(ApiError::from_fs_err)?;
                if matches!(disk, DiskInspect::Present { .. })
                    && let Some(conflict_err) =
                        resolve_conflicts_in_tx(&tx, &vault_cfg, &vp, &state_clone.config)?
                {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(conflict_err);
                }

                let reconciled =
                    reconcile_inspected_in_tx(&tx, &vault_cfg, &vp, disk, &state_clone.config)?;
                let (cur, expected_sig, expected_disk_sha) = match reconciled {
                    ReconciledDisk::Present { entry, sig, sha256 } => (entry, sig, sha256),
                    ReconciledDisk::Missing(Some(tomb))
                    | ReconciledDisk::ReplacedByOtherType {
                        entry: Some(tomb), ..
                    } => {
                        tx.commit().map_err(ApiError::internal)?;
                        return Ok(tomb);
                    }
                    ReconciledDisk::Missing(None)
                    | ReconciledDisk::ReplacedByOtherType { entry: None, .. } => {
                        tx.commit().map_err(ApiError::internal)?;
                        return Err(ApiError::not_found("file not found"));
                    }
                    ReconciledDisk::BlockedMissing { entry, .. } => {
                        tx.commit().map_err(ApiError::internal)?;
                        return Err(ApiError::mass_delete_blocked(entry));
                    }
                };

                let matches = match &if_match {
                    IfMatch::Hash(expected) => cur.hash.as_deref() == Some(expected.as_str()),
                    IfMatch::None => false,
                };
                if !matches {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(ApiError::etag_mismatch(Some(cur)));
                }

                let undo = match delete_to_trash_checked(
                    &vault_cfg.root,
                    &vault_cfg.trash_dir,
                    &vp.path,
                    &expected_sig,
                    &expected_disk_sha,
                    use_trash,
                ) {
                    Ok(u) => u,
                    Err(FsError::ConcurrentExternalChange) => {
                        return Err(finish_concurrent_external_change(
                            tx,
                            &vault_cfg,
                            &vp,
                            &state_clone.config,
                        ));
                    }
                    Err(err) => return Err(ApiError::from_fs_err(err)),
                };

                let updated_at = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                let db_res = tx
                    .write_delete(&auth.vault_id, &vp, &auth.device_name, updated_at)
                    .and_then(|entry| tx.commit().map(|()| entry));

                match db_res {
                    Ok(entry) => {
                        undo.commit();
                        Ok(entry)
                    }
                    Err(err) => {
                        if let Err(rb) = undo.rollback() {
                            tracing::error!(error = ?rb, path = %vp.path, "failed to roll back DELETE on disk");
                        }
                        Err(ApiError::internal(err))
                    }
                }
            })
            .map_err(ApiError::internal)??;

        Ok(tombstone)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    Ok(Json(entry))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn parses_single_byte_range_edge_cases() {
        assert_eq!(
            parse_single_byte_range("bytes=0-9", 100),
            RangePlan::Partial {
                start: 0,
                end: 9,
                len: 10
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=90-500", 100),
            RangePlan::Partial {
                start: 90,
                end: 99,
                len: 10
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=50-", 100),
            RangePlan::Partial {
                start: 50,
                end: 99,
                len: 50
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=100-110", 100),
            RangePlan::Unsatisfiable
        );
        assert_eq!(
            parse_single_byte_range("bytes=0-0", 0),
            RangePlan::Unsatisfiable
        );
        assert_eq!(parse_single_byte_range("bytes=-10", 100), RangePlan::Full);
        assert_eq!(
            parse_single_byte_range("bytes=0-1, 2-3", 100),
            RangePlan::Full
        );
        assert_eq!(parse_single_byte_range("bytes=5-2", 100), RangePlan::Full);
        assert_eq!(parse_single_byte_range("items=0-5", 100), RangePlan::Full);
    }

    #[tokio::test]
    async fn verify_and_sync_skips_sync_on_checksum_mismatch() {
        let synced = AtomicBool::new(false);
        let err = verify_and_sync_upload("aaaa", "bbbb", || async {
            synced.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.body.code, "checksum_mismatch");
        assert!(!synced.load(Ordering::SeqCst));

        verify_and_sync_upload("aaaa", "aaaa", || async {
            synced.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
        assert!(synced.load(Ordering::SeqCst));
    }
}
