use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::api::AppState;
use crate::autostart;
use crate::config::Config;
use crate::config_edit::{VaultSettings, VaultSpec, add_vault, change_vault, vault_settings};
use crate::token::{generate_device_token, import_qr, lan_url};

#[derive(Clone)]
struct WebState {
    server: Arc<AppState>,
    config_path: Arc<PathBuf>,
    local_url: Option<String>,
    vault_directory: Option<PathBuf>,
    started_at: Arc<str>,
    can_detach: bool,
    restart: watch::Sender<Option<Restart>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Reload,
    Background,
}

pub fn router(
    server: Arc<AppState>,
    config_path: PathBuf,
    vault_directory: Option<PathBuf>,
    can_detach: bool,
    restart: watch::Sender<Option<Restart>>,
) -> Router {
    let local_url = lan_url(server.config().listen_addr).ok();
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string()
        .into();
    Router::new()
        .route("/", get(|| async { Html(include_str!("web_ui.html")) }))
        .route("/api/status", get(status))
        .route("/api/autostart", get(autostart_status).post(set_autostart))
        .route("/api/devices", post(new_device))
        .route("/api/devices/revoke", post(revoke_device))
        .route("/api/vaults", post(new_vault))
        .route("/api/vaults/settings", post(read_vault_settings))
        .route("/api/vaults/edit", post(edit_vault))
        .route("/api/vaults/remove", post(remove_vault))
        .route("/api/reload", post(reload))
        .route("/api/background", post(background))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(local_only))
        .with_state(WebState {
            server,
            config_path: Arc::new(config_path),
            local_url,
            vault_directory,
            started_at,
            can_detach,
            restart,
        })
}

fn display_path(path: &str) -> std::borrow::Cow<'_, str> {
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}").into();
    }
    path.strip_prefix(r"\\?\").unwrap_or(path).into()
}

fn loopback_host(authority: &Authority) -> bool {
    let host = authority.host();
    !authority.as_str().contains('@')
        && (host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
}

fn allowed(req: &Request) -> bool {
    let headers = req.headers();
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host) = hosts
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Authority>().ok())
        .filter(loopback_host)
    else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    req.method() != Method::POST
        || [header::ORIGIN, header::REFERER].into_iter().all(|name| {
            headers.get_all(name).iter().all(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<Uri>().ok())
                    .is_some_and(|uri| {
                        uri.scheme_str() == Some("http") && uri.authority() == Some(&host)
                    })
            })
        })
}

async fn local_only(req: Request, next: Next) -> Response {
    let mut response = if allowed(&req) {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            "Local web UI requires a loopback Host and same-origin requests",
        )
            .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ));
    response
}

async fn status(State(state): State<WebState>) -> Response {
    work(StatusCode::INTERNAL_SERVER_ERROR, move || {
        let config = state.server.config();
        let db = state.server.db();
        let devices = db.device_tokens()?;
        let mut vaults: Vec<_> = config.vaults.values().collect();
        vaults.sort_by(|a, b| a.id.cmp(&b.id));
        let vaults = vaults
            .into_iter()
            .map(|vault| {
                let path = vault.root.to_string_lossy();
                let mut names: Vec<_> = devices
                    .iter()
                    .filter(|d| d.vault_id == vault.id)
                    .map(|d| &d.name)
                    .collect();
                names.sort();
                Ok(json!({
                    "id": vault.id,
                    "path": display_path(&path),
                    "live_files": db.count_live_entries(&vault.id)?,
                    "seq": db.vault_info(&vault.id)?.seq,
                    "devices": names,
                }))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "listen_addr": config.listen_addr.to_string(),
            "listen_loopback": config.listen_addr.ip().is_loopback(),
            "local_url": state.local_url,
            "vault_directory": state.vault_directory.as_ref()
                .map(|path| display_path(&path.to_string_lossy()).into_owned()),
            "windows_autostart": cfg!(windows),
            "can_detach": state.can_detach,
            "started_at": state.started_at.as_ref(),
            "vaults": vaults,
        }))
    })
    .await
}

#[derive(Deserialize)]
struct NewDevice {
    vault: String,
    device: String,
    server_url: Option<String>,
    local_url: Option<String>,
}

async fn new_device(State(state): State<WebState>, Json(device): Json<NewDevice>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        if !state.server.config().vaults.contains_key(&device.vault) {
            return Err(format!("unknown vault {:?}", device.vault));
        }
        let generated = generate_device_token(
            &device.vault,
            &device.device,
            device.server_url,
            device.local_url,
        )?;
        let svg = import_qr(&generated.import_uri)?
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(256, 256)
            .build();
        state.server.db().add_device_token(
            &device.vault,
            &device.device,
            &generated.token_sha256,
        )?;
        Ok(json!({ "import_uri": generated.import_uri, "qr_svg": svg }))
    })
    .await
}

#[derive(Deserialize)]
struct RevokeDevice {
    vault: String,
    device: String,
}

async fn revoke_device(
    State(state): State<WebState>,
    Json(device): Json<RevokeDevice>,
) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        if !state.server.config().vaults.contains_key(&device.vault) {
            return Err(format!("unknown vault {:?}", device.vault));
        }
        if !state
            .server
            .db()
            .remove_device_token(&device.vault, &device.device, None)?
        {
            return Err(format!("no token for device {:?}", device.device));
        }
        Ok(json!({}))
    })
    .await
}

async fn new_vault(State(state): State<WebState>, Json(vault): Json<VaultSpec>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        add_vault(&state.config_path, vault)?;
        Ok(request_restart(
            &state,
            Restart::Reload,
            "Vault saved. Restarting PlainSync…",
        ))
    })
    .await
}

#[derive(Deserialize)]
struct VaultId {
    id: String,
}

async fn read_vault_settings(
    State(state): State<WebState>,
    Json(vault): Json<VaultId>,
) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        Ok(json!(vault_settings(&state.config_path, &vault.id)?))
    })
    .await
}

#[derive(Deserialize)]
struct EditVault {
    id: String,
    settings: VaultSettings,
}

async fn edit_vault(State(state): State<WebState>, Json(vault): Json<EditVault>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        change_vault(&state.config_path, &vault.id, Some(vault.settings))?;
        Ok(request_restart(
            &state,
            Restart::Reload,
            "Vault saved. Restarting PlainSync…",
        ))
    })
    .await
}

async fn remove_vault(State(state): State<WebState>, Json(vault): Json<VaultId>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        change_vault(&state.config_path, &vault.id, None)?;
        Ok(request_restart(
            &state,
            Restart::Reload,
            "Vault removed. Restarting PlainSync…",
        ))
    })
    .await
}

async fn reload(State(state): State<WebState>, Json(_): Json<Value>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        Config::load(&state.config_path)?;
        Ok(request_restart(
            &state,
            Restart::Reload,
            "Reloading configuration…",
        ))
    })
    .await
}

async fn background(State(state): State<WebState>, Json(_): Json<Value>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        if !state.can_detach {
            return Err(
                "Background handoff is available for a foreground server on Windows only".into(),
            );
        }
        Config::load(&state.config_path)?;
        autostart::open_background_log(&state.config_path)?;
        Ok(request_restart(
            &state,
            Restart::Background,
            "Switching PlainSync to the background…",
        ))
    })
    .await
}

fn request_restart(state: &WebState, restart: Restart, message: &str) -> Value {
    // A config edit already in flight must not cancel a requested background handoff.
    state.restart.send_if_modified(|pending| {
        if *pending == Some(Restart::Background) || *pending == Some(restart) {
            return false;
        }
        *pending = Some(restart);
        true
    });
    json!({ "message": message, "started_at": state.started_at.as_ref() })
}

#[derive(Deserialize)]
struct SetAutostart {
    enabled: bool,
}

async fn autostart_status(State(state): State<WebState>) -> Response {
    update_autostart(state, None).await
}

async fn set_autostart(
    State(state): State<WebState>,
    Json(setting): Json<SetAutostart>,
) -> Response {
    update_autostart(state, Some(setting.enabled)).await
}

async fn update_autostart(state: WebState, enabled: Option<bool>) -> Response {
    work(StatusCode::BAD_REQUEST, move || {
        let enabled = autostart::configure(enabled, &state.config_path)?;
        Ok(json!({ "enabled": enabled }))
    })
    .await
}

async fn work(
    error_status: StatusCode,
    action: impl FnOnce() -> Result<Value, String> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(action).await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => (error_status, Json(json!({ "error": error }))).into_response(),
        Err(error) => {
            tracing::error!(%error, "web UI operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Local administration operation failed",
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_windows_paths_without_verbatim_prefixes() {
        assert_eq!(display_path(r"\\?\C:\Мои заметки"), r"C:\Мои заметки");
        assert_eq!(display_path(r"\\?\UNC\server\share"), r"\\server\share");
        assert_eq!(display_path("/home/me/notes"), "/home/me/notes");
    }
}
