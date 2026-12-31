use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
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
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::io::ReaderStream;
use tower_http::compression::CompressionLayer;

use crate::auth::{AuthContext, AuthRateLimiter, authenticate_header};
use crate::config::{Config, VaultConfig};
use crate::db::{ConflictKind, Database, DeviceToken, Entry, WriteTx};
use crate::paths::{PathError, ValidatedPath, validate_and_normalize};
use crate::scanner::block_unconfirmed_deletes;
use crate::storage::{
    DiskInspect, DiskReadSnapshot, FileStatSig, FsError, PathLocks, SnapshotPayload,
    commit_temp_file_create, commit_temp_file_replace, create_temp_file, delete_to_trash_checked,
    inspect_file_state, now_unix_secs, snapshot_file_for_read,
};
use crate::token::{decode_sha256_hex, hex_encode};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_CHANGES_LIMIT: usize = 1000;
pub const MAX_CHANGES_LIMIT: usize = 1000;
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 25;
pub const MIN_WAIT_TIMEOUT_SECS: u64 = 1;
pub const MAX_WAIT_TIMEOUT_SECS: u64 = 30;
pub const MAX_CONCURRENT_WAITS: usize = 32;

pub struct AppState {
    config: Config,
    devices: RwLock<Vec<DeviceToken>>,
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
            devices: RwLock::new(Vec::new()),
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
        let mut devices = self.db.device_tokens()?;
        devices.retain(|device| self.config.vaults.contains_key(&device.vault_id));
        let count = devices.len();
        *self
            .devices
            .write()
            .unwrap_or_else(|error| error.into_inner()) = devices;
        Ok(count)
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

fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: IpAddr,
) -> Result<AuthContext, ApiError> {
    if let Some(retry_after) = state.auth_limiter.check_limited(peer_ip) {
        return Err(ApiError::too_many_requests(retry_after));
    }

    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let authenticated = raw.and_then(|value| {
        let devices = state
            .devices
            .read()
            .unwrap_or_else(|error| error.into_inner());
        authenticate_header(value, &devices)
    });

    match authenticated {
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

/// Checks for active case/prefix conflicts in SQLite, verifying each conflicting record against
/// actual disk state first. Stale unblocked records whose regular file disappeared or changed type
/// on disk are tombstoned in `tx` unless doing so is blocked by the mass-delete fuse.
fn resolve_conflicts_in_tx(
    tx: &WriteTx<'_>,
    vault_id: &str,
    vault_root: &Path,
    vp: &ValidatedPath,
    config: &Config,
) -> Result<Option<ApiError>, ApiError> {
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
        if config.ignore.is_ignored(&existing_path) {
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
        if block_unconfirmed_deletes(tx, vault_id, vault_root, config)
            .map_err(ApiError::internal)?
        {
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
    vault_id: &str,
    vault_root: &Path,
    vp: &ValidatedPath,
    config: &Config,
) -> Result<ReconciledDisk, ApiError> {
    let disk = inspect_file_state(vault_root, &vp.path).map_err(ApiError::from_fs_err)?;
    reconcile_inspected_in_tx(tx, vault_id, vault_root, vp, disk, config)
}

fn reconcile_inspected_in_tx(
    tx: &WriteTx<'_>,
    vault_id: &str,
    vault_root: &Path,
    vp: &ValidatedPath,
    disk: DiskInspect,
    config: &Config,
) -> Result<ReconciledDisk, ApiError> {
    let db_entry = tx
        .get_entry(vault_id, &vp.path)
        .map_err(ApiError::internal)?;

    if let Some(entry) = db_entry.as_ref().filter(|entry| !entry.deleted)
        && !matches!(disk, DiskInspect::Present { .. })
        && (tx
            .is_delete_blocked(vault_id, &vp.path)
            .map_err(ApiError::internal)?
            || block_unconfirmed_deletes(tx, vault_id, vault_root, config)
                .map_err(ApiError::internal)?)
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
    vault_id: &str,
    vault_root: &Path,
    vp: &ValidatedPath,
    config: &Config,
) -> ApiError {
    match reconcile_disk_in_tx(&tx, vault_id, vault_root, vp, config) {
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
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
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
        max_file_size_bytes: state.config.max_file_size_bytes,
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
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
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
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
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

/// Keeps the global I/O semaphore permit alive while a file download streams to the client.
struct PermitBody {
    inner: Body,
    _permit: OwnedSemaphorePermit,
}

impl HttpBody for PermitBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn get_file(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Result<Response, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
    let vp = validate_and_normalize(&query.path, &state.config.ignore)
        .map_err(ApiError::from_path_err)?;
    let vault_root = state.vault(&auth.vault_id)?.root.clone();

    let permit = state
        .io_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("I/O semaphore closed"))?;
    let lock = state.path_locks.lock(&auth.vault_id, &vp).await;

    let state_clone = state.clone();
    let vault_id = auth.vault_id;

    let (entry_hash, payload, file_len, permit) = tokio::task::spawn_blocking(
        move || -> Result<(String, SnapshotPayload, u64, OwnedSemaphorePermit), ApiError> {
            let _lock = lock;
            let db = &state_clone.db;
            let snap =
                snapshot_file_for_read(&vault_root, &vp.path).map_err(ApiError::from_fs_err)?;
            let db_entry = db
                .get_entry(&vault_id, &vp.path)
                .map_err(ApiError::internal)?;

            match snap {
                DiskReadSnapshot::Present {
                    payload,
                    size,
                    mtime_ns,
                    sha256,
                } => {
                    let matches_db = matches!(
                        db_entry.as_ref(),
                        Some(cur) if !cur.deleted && cur.hash.as_deref() == Some(sha256.as_str())
                    );
                    if !matches_db {
                        db.with_immediate_tx(|tx| -> Result<(), ApiError> {
                            if let Some(conflict_err) = resolve_conflicts_in_tx(
                                &tx,
                                &vault_id,
                                &vault_root,
                                &vp,
                                &state_clone.config,
                            )? {
                                tx.commit().map_err(ApiError::internal)?;
                                return Err(conflict_err);
                            }
                            let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                            tx.write_put(&vault_id, &vp, &sha256, size, mtime_ns, "external", now)
                                .map_err(ApiError::internal)?;
                            tx.commit().map_err(ApiError::internal)?;
                            Ok(())
                        })
                        .map_err(ApiError::internal)??;
                    }
                    Ok((sha256, payload, size, permit))
                }
                DiskReadSnapshot::Missing | DiskReadSnapshot::ReplacedByOtherType(_) => {
                    if matches!(db_entry.as_ref(), Some(cur) if !cur.deleted) {
                        db.with_immediate_tx(|tx| -> Result<(), ApiError> {
                            if matches!(
                                tx.get_entry(&vault_id, &vp.path).map_err(ApiError::internal)?,
                                Some(cur) if !cur.deleted
                            ) {
                                reconcile_disk_in_tx(
                                    &tx,
                                    &vault_id,
                                    &vault_root,
                                    &vp,
                                    &state_clone.config,
                                )?;
                                tx.commit().map_err(ApiError::internal)?;
                            }
                            Ok(())
                        })
                        .map_err(ApiError::internal)??;
                    }
                    Err(ApiError::not_found("file not found"))
                }
            }
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    let body = match payload {
        SnapshotPayload::InMemory(bytes) => {
            drop(permit);
            Body::from(bytes)
        }
        SnapshotPayload::UnlinkedFile(std_file) => {
            let async_file = tokio::fs::File::from_std(std_file);
            let stream = ReaderStream::new(async_file);
            Body::new(PermitBody {
                inner: Body::from_stream(stream),
                _permit: permit,
            })
        }
    };

    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::ETAG, etag_header(&entry_hash)?);
    if let Ok(len_val) = HeaderValue::from_str(&file_len.to_string()) {
        h.insert(header::CONTENT_LENGTH, len_val);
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
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
    let vp = validate_and_normalize(&query.path, &state.config.ignore)
        .map_err(ApiError::from_path_err)?;
    verify_octet_stream(&headers)?;
    let expected_sha256 = parse_content_sha256(&headers)?;
    let if_match = parse_if_match(&headers)?;
    let max_bytes = state.config.max_file_size_bytes;

    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && cl > max_bytes
    {
        return Err(ApiError::payload_too_large(max_bytes));
    }

    let vault_cfg = state.vault(&auth.vault_id)?.clone();
    let permit = state
        .io_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("I/O semaphore closed"))?;

    // Stream incoming request body to a temp file on the vault filesystem while computing SHA-256.
    let (mut tmp_file, mut temp_guard) =
        create_temp_file(&vault_cfg.root).map_err(ApiError::from_fs_err)?;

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

    tmp_file
        .flush()
        .await
        .map_err(|e| ApiError::internal(format!("failed to flush temp file: {e}")))?;
    tmp_file
        .sync_data()
        .await
        .map_err(|e| ApiError::internal(format!("failed to sync temp file: {e}")))?;
    drop(tmp_file);

    let actual_sha256 = hex_encode(&hasher.finalize());
    if actual_sha256 != expected_sha256 {
        return Err(ApiError::bad_request(
            "checksum_mismatch",
            "X-Content-SHA256 does not match uploaded body",
        ));
    }

    // Transfer ownership of `permit`, `lock`, and `temp_guard` into `spawn_blocking` so HTTP
    // cancellation cannot release serialization while disk/SQLite writes execute.
    let lock = state.path_locks.lock(&auth.vault_id, &vp).await;
    let state_clone = state.clone();

    let entry = tokio::task::spawn_blocking(move || -> Result<Entry, ApiError> {
        let _permit = permit;
        let _lock = lock;
        let db = &state_clone.db;

        // Run conflict resolution, disk inspection, If-Match check, and atomic FS swap inside one
        // BEGIN IMMEDIATE transaction so no SQLite lock wait occurs between verification and swap.
        let committed = db
            .with_immediate_tx(|tx| -> Result<Entry, ApiError> {
                if let Some(conflict_err) = resolve_conflicts_in_tx(
                    &tx,
                    &auth.vault_id,
                    &vault_cfg.root,
                    &vp,
                    &state_clone.config,
                )? {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(conflict_err);
                }

                let reconciled = reconcile_disk_in_tx(&tx, &auth.vault_id, &vault_cfg.root, &vp, &state_clone.config)?;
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
                    ),
                    Some((expected_sig, expected_disk_sha)) => commit_temp_file_replace(
                        &vault_cfg.root,
                        &vault_cfg.trash_dir,
                        &vp.path,
                        &mut temp_guard,
                        &actual_sha256,
                        &expected_sig,
                        &expected_disk_sha,
                    ),
                };

                let (mtime_ns, undo) = match fs_result {
                    Ok(pair) => pair,
                    Err(FsError::ConcurrentExternalChange) => {
                        return Err(finish_concurrent_external_change(
                            tx,
                            &auth.vault_id,
                            &vault_cfg.root,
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
                    Ok(entry) => Ok(entry),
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

    let etag = entry.hash.as_deref().map(etag_header).transpose()?;
    let mut resp = (StatusCode::OK, Json(entry)).into_response();
    if let Some(val) = etag {
        resp.headers_mut().insert(header::ETAG, val);
    }
    Ok(resp)
}

async fn delete_file(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Result<Json<Entry>, ApiError> {
    let auth = authenticate_request(&state, &headers, client_ip(&extensions))?;
    let vp = validate_and_normalize(&query.path, &state.config.ignore)
        .map_err(ApiError::from_path_err)?;
    let if_match = parse_if_match(&headers)?;
    let vault_cfg = state.vault(&auth.vault_id)?.clone();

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
                    && let Some(conflict_err) = resolve_conflicts_in_tx(
                        &tx,
                        &auth.vault_id,
                        &vault_cfg.root,
                        &vp,
                        &state_clone.config,
                    )?
                {
                    tx.commit().map_err(ApiError::internal)?;
                    return Err(conflict_err);
                }

                let reconciled =
                    reconcile_inspected_in_tx(&tx, &auth.vault_id, &vault_cfg.root, &vp, disk, &state_clone.config)?;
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
                ) {
                    Ok(u) => u,
                    Err(FsError::ConcurrentExternalChange) => {
                        return Err(finish_concurrent_external_change(
                            tx,
                            &auth.vault_id,
                            &vault_cfg.root,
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
                    Ok(entry) => Ok(entry),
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
