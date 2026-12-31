use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use plainsync::api::{AppState, router};
use plainsync::config::{Config, DEFAULT_LISTEN_ADDR, read_listen_addr};
use plainsync::db::Database;
use plainsync::scanner::scan_vault;
use plainsync::storage::cleanup_expired_trash;
use plainsync::token::{GeneratedToken, generate_device_token};
use plainsync::watcher::BackgroundHandle;

#[derive(Parser)]
#[command(
    name = "plainsync",
    version,
    about = "Self-hosted Obsidian vault sync server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP sync server and live filesystem watcher.
    Serve {
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG env var).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run a manual vault rescan against disk (e.g. to confirm a mass deletion).
    Rescan {
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG env var).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Vault ID to rescan (omit to rescan all configured vaults).
        #[arg(long)]
        vault: Option<String>,
        /// Confirm and apply deletions even when exceeding mass-delete thresholds.
        #[arg(long)]
        allow_mass_delete: bool,
    },
    /// Probe /healthz over HTTP (intended for container HEALTHCHECK without curl).
    Healthcheck {
        /// Full HTTP URL to probe (defaults to listen_addr from config or http://127.0.0.1:8787/healthz).
        #[arg(long)]
        url: Option<String>,
        /// Optional TOML config file (or PLAINSYNC_CONFIG env var) to derive port when --url is omitted.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Connect and read timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Token management commands.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Register a device and print its Obsidian import URI.
    New {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        device: String,
        #[arg(long)]
        server_url: Option<String>,
        #[arg(long)]
        local_url: Option<String>,
        /// Path to the running server's TOML config (or PLAINSYNC_CONFIG).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Revoke a device token.
    Revoke {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        device: String,
        /// Path to the running server's TOML config (or PLAINSYNC_CONFIG).
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

const DEFAULT_WORKER_THREADS: usize = 2;
const MAX_BLOCKING_THREADS: usize = 4;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Token {
            action:
                TokenAction::New {
                    vault,
                    device,
                    server_url,
                    local_url,
                    config,
                },
        } => match generate_device_token(&vault, &device, server_url, local_url).and_then(
            |generated| {
                activate_device(config, &vault, &device, &generated)?;
                Ok(generated.import_uri)
            },
        ) {
            Ok(import_uri) => {
                println!("{import_uri}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Token {
            action:
                TokenAction::Revoke {
                    vault,
                    device,
                    config,
                },
        } => match revoke_device(config, &vault, &device) {
            Ok(()) => {
                println!("Revoked device {device:?} in vault {vault:?}.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        },
        Commands::Healthcheck {
            url,
            config,
            timeout_secs,
        } => match run_healthcheck(url, config, Duration::from_secs(timeout_secs.max(1))) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("healthcheck failed: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Rescan {
            config,
            vault,
            allow_mass_delete,
        } => {
            init_tracing();
            let config_path = match resolve_config_path(config) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rt = match build_runtime() {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = rt.block_on(run_rescan(
                &config_path,
                vault.as_deref(),
                allow_mass_delete,
            )) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::Serve { config } => {
            init_tracing();
            let config_path = match resolve_config_path(config) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rt = match build_runtime() {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = rt.block_on(run_server(&config_path)) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn parse_worker_threads(raw: Option<&str>) -> Result<usize, String> {
    match raw {
        None => Ok(DEFAULT_WORKER_THREADS),
        Some(value) => {
            let n: usize = value.trim().parse().map_err(|_| {
                format!("invalid TOKIO_WORKER_THREADS {value:?}: expected an integer >= 1")
            })?;
            if n < 1 {
                return Err(format!("TOKIO_WORKER_THREADS must be >= 1, got {n}"));
            }
            Ok(n)
        }
    }
}

fn resolve_worker_threads() -> Result<usize, String> {
    match std::env::var("TOKIO_WORKER_THREADS") {
        Ok(val) => parse_worker_threads(Some(&val)),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_WORKER_THREADS),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("TOKIO_WORKER_THREADS must be valid UTF-8".to_string())
        }
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    let worker_threads = resolve_worker_threads()?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))
}

fn resolve_config_path(cli_path: Option<PathBuf>) -> Result<PathBuf, String> {
    cli_path
        .or_else(|| {
            std::env::var_os("PLAINSYNC_CONFIG")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| "pass --config <path> or set PLAINSYNC_CONFIG".to_string())
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("plainsync=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

async fn run_rescan(
    config_path: &Path,
    target_vault: Option<&str>,
    allow_mass_delete: bool,
) -> Result<(), String> {
    let config = Config::load(config_path)?;
    let db = Arc::new(Database::open(&config.db_path)?);

    let vault_ids: Vec<String> = match target_vault {
        Some(id) => {
            if !config.vaults.contains_key(id) {
                return Err(format!("vault {id:?} not found in config"));
            }
            vec![id.to_string()]
        }
        None => {
            let mut ids: Vec<String> = config.vaults.keys().cloned().collect();
            ids.sort();
            ids
        }
    };

    for id in &vault_ids {
        db.ensure_vault(id)?;
    }

    let state = Arc::new(AppState::new(config, db.clone())?);
    let mut blocked = Vec::new();

    for id in &vault_ids {
        let stats = scan_vault(&state, id, allow_mass_delete, None).await?;
        println!(
            "vault={id} indexed={} updated={} deleted={} skipped_unchanged={} skipped_invalid={} empty_root_blocked={} mass_delete_blocked={}",
            stats.indexed,
            stats.updated,
            stats.deleted,
            stats.skipped_unchanged,
            stats.skipped_invalid,
            stats.empty_root_blocked,
            stats.mass_delete_blocked,
        );
        if stats.empty_root_blocked {
            blocked.push(format!(
                "vault {id:?}: empty-root fuse blocked scan (re-run with --allow-mass-delete if intentional)"
            ));
        } else if stats.mass_delete_blocked {
            blocked.push(format!(
                "vault {id:?}: mass-delete fuse blocked {} deletions (re-run with --allow-mass-delete to confirm)",
                stats.mass_delete_candidates
            ));
        }
    }

    if let Err(e) = db.checkpoint_truncate() {
        tracing::warn!(error = %e, "WAL checkpoint after rescan failed");
    }

    if !blocked.is_empty() {
        return Err(blocked.join("; "));
    }
    Ok(())
}

async fn run_server(config_path: &Path) -> Result<(), String> {
    let config = Config::load(config_path)?;
    let db = Arc::new(Database::open(&config.db_path)?);

    let mut vault_ids: Vec<String> = config.vaults.keys().cloned().collect();
    vault_ids.sort();

    for id in &vault_ids {
        let vault = &config.vaults[id];
        let info = db.ensure_vault(&vault.id)?;
        tracing::info!(
            vault = %info.vault_id,
            uuid = %info.vault_uuid,
            seq = info.seq,
            root = %vault.root.display(),
            "vault initialized"
        );
        match cleanup_expired_trash(&vault.root, &vault.trash_dir, config.trash_ttl_days) {
            Ok(removed) if removed > 0 => {
                tracing::info!(vault = %vault.id, removed, "cleaned expired trash entries");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(vault = %vault.id, error = ?e, "trash cleanup failed");
            }
        }
    }

    let listen_addr = config.listen_addr;
    let state = Arc::new(AppState::new(config, db.clone())?);

    // Initial full scan before serving HTTP traffic; empty-root fuse is fatal on startup.
    for id in &vault_ids {
        let stats = scan_vault(&state, id, false, None).await?;
        if stats.empty_root_blocked {
            return Err(format!(
                "startup aborted: empty-root fuse triggered for vault {id:?} ({} live entries in SQLite, 0 indexable files on disk)",
                stats.live_before
            ));
        }
        tracing::info!(
            vault = %id,
            indexed = stats.indexed,
            updated = stats.updated,
            deleted = stats.deleted,
            skipped_unchanged = stats.skipped_unchanged,
            skipped_invalid = stats.skipped_invalid,
            mass_delete_blocked = stats.mass_delete_blocked,
            "initial vault scan complete"
        );
    }

    let app = router(state.clone());
    #[cfg(unix)]
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("failed to register SIGHUP handler: {e}"))?;
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    tracing::info!(%listen_addr, "plainsync listening");

    let bg = BackgroundHandle::start(state.clone());
    let shutdown_tx = bg.shutdown_sender();

    let serve_res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        #[cfg(unix)]
        {
            let shutdown = shutdown_signal();
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    () = &mut shutdown => break,
                    Some(()) = hangup.recv() => match state.reload_devices() {
                        Ok(devices) => tracing::info!(devices, "reloaded device tokens"),
                        Err(error) => tracing::warn!(%error, "failed to reload device tokens"),
                    },
                }
            }
        }
        #[cfg(not(unix))]
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    })
    .await
    .map_err(|e| format!("server error: {e}"));

    // Stop watcher, rescan timer, and trash cleaner cleanly BEFORE WAL checkpoint.
    bg.shutdown().await;

    tracing::info!("running SQLite WAL checkpoint(TRUNCATE) before exit");
    match db.checkpoint_truncate() {
        Ok((busy, log_frames, checkpointed)) => {
            tracing::info!(busy, log_frames, checkpointed, "WAL checkpoint complete");
        }
        Err(e) => {
            tracing::error!(error = %e, "WAL checkpoint failed");
        }
    }

    serve_res
}

#[cfg(target_os = "linux")]
fn running_server_config(path: Option<PathBuf>) -> Result<Config, String> {
    use std::os::unix::fs::MetadataExt;

    let server = std::fs::metadata("/proc/1/exe").ok();
    let service_running = server.is_some_and(|server| {
        std::fs::metadata("/proc/self/exe")
            .is_ok_and(|cli| cli.dev() == server.dev() && cli.ino() == server.ino())
    });
    if std::process::id() == 1 || !service_running {
        return Err("run this command with docker exec in the running PlainSync container".into());
    }

    let config = Config::load(&resolve_config_path(path)?)?;
    probe_http(
        &local_http_url(config.listen_addr, "/healthz"),
        None,
        Duration::from_secs(2),
    )?;
    if !config.db_path.is_file() {
        return Err("the running server's SQLite database was not found".into());
    }
    Ok(config)
}

#[cfg(not(target_os = "linux"))]
fn running_server_config(_path: Option<PathBuf>) -> Result<Config, String> {
    Err("live device management requires the Linux PlainSync container".into())
}

fn signal_device_reload() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        // The CLI verified that PID 1 runs the same PlainSync executable.
        if unsafe { libc::kill(1, libc::SIGHUP) } == 0 {
            return Ok(());
        }
        Err(format!(
            "failed to signal PlainSync: {}",
            std::io::Error::last_os_error()
        ))
    }
    #[cfg(not(target_os = "linux"))]
    Err("live device management requires the Linux PlainSync container".into())
}

fn activate_device(
    config: Option<PathBuf>,
    vault: &str,
    name: &str,
    generated: &GeneratedToken,
) -> Result<(), String> {
    let config = running_server_config(config)?;
    if !config.vaults.contains_key(vault) {
        return Err(format!("unknown vault {vault:?}"));
    }
    let db = Database::open(&config.db_path)?;
    db.add_device_token(vault, name, &generated.token_sha256)?;
    let confirm = signal_device_reload().and_then(|()| {
        let url = local_http_url(config.listen_addr, "/api/v1/info");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match probe_http(&url, Some(&generated.token), Duration::from_millis(300)) {
                Ok(()) => break Ok(()),
                Err(error) if Instant::now() >= deadline => break Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    });

    if let Err(error) = confirm {
        db.remove_device_token(vault, name, Some(&generated.token_sha256))
            .map_err(|cleanup| {
                format!("activation failed: {error}; token cleanup failed: {cleanup}")
            })?;
        signal_device_reload().map_err(|reload| {
            format!("activation failed: {error}; reload after cleanup failed: {reload}")
        })?;
        return Err(format!("activation failed, token removed: {error}"));
    }
    Ok(())
}

fn revoke_device(config: Option<PathBuf>, vault: &str, name: &str) -> Result<(), String> {
    let config = running_server_config(config)?;
    let db = Database::open(&config.db_path)?;
    if !db.remove_device_token(vault, name, None)? {
        return Err(format!("no token for device {name:?} in vault {vault:?}"));
    }
    signal_device_reload().map_err(|e| format!("token removed from SQLite but reload failed: {e}"))
}

fn local_http_url(addr: SocketAddr, path: &str) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    format!("http://{}{path}", SocketAddr::new(ip, addr.port()))
}

fn run_healthcheck(
    url: Option<String>,
    config: Option<PathBuf>,
    timeout: Duration,
) -> Result<(), String> {
    let target_url = match url {
        Some(u) => u,
        None => {
            let addr: SocketAddr = match resolve_config_path(config) {
                Ok(cfg_path) => read_listen_addr(&cfg_path)?,
                Err(_) => DEFAULT_LISTEN_ADDR
                    .parse()
                    .expect("DEFAULT_LISTEN_ADDR is valid"),
            };
            local_http_url(addr, "/healthz")
        }
    };
    probe_http(&target_url, None, timeout)
}

fn probe_http(target_url: &str, token: Option<&str>, timeout: Duration) -> Result<(), String> {
    let (host_port, host_header, path) = parse_http_url(target_url)?;
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host_port:?}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {host_port:?}"));
    }

    let mut last_err = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        format!(
            "failed to connect to {target_url}: {}",
            last_err.map_or_else(|| "unknown error".into(), |e| e.to_string())
        )
    })?;

    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;

    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    )
    .and_then(|()| match token {
        Some(token) => write!(stream, "Authorization: Bearer {token}\r\n\r\n"),
        None => stream.write_all(b"\r\n"),
    })
    .map_err(|e| format!("failed to send request: {e}"))?;

    let mut status_line = String::new();
    BufReader::new(stream)
        .take(512)
        .read_line(&mut status_line)
        .map_err(|e| format!("failed to read response: {e}"))?;
    let mut parts = status_line.split_whitespace();
    if matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) && parts.next() == Some("200") {
        Ok(())
    } else {
        Err(format!(
            "unexpected HTTP response from {target_url}: {:?}",
            status_line.trim_end()
        ))
    }
}

fn parse_http_url(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// URLs are supported: {url:?}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("missing host in URL: {url:?}"));
    }

    let host_port = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else if authority.ends_with(']') {
            format!("{authority}:80")
        } else {
            return Err(format!("invalid IPv6 host in URL: {url:?}"));
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };

    Ok((host_port, authority.to_string(), path.to_string()))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_healthcheck_urls() {
        assert_eq!(
            parse_http_url("http://127.0.0.1:8787/healthz").unwrap(),
            (
                "127.0.0.1:8787".into(),
                "127.0.0.1:8787".into(),
                "/healthz".into()
            )
        );
        assert_eq!(
            parse_http_url("http://[::1]:9000/healthz").unwrap(),
            ("[::1]:9000".into(), "[::1]:9000".into(), "/healthz".into())
        );
        assert_eq!(
            parse_http_url("http://localhost").unwrap(),
            ("localhost:80".into(), "localhost".into(), "/".into())
        );
        assert!(parse_http_url("https://127.0.0.1:8787/healthz").is_err());
        assert!(parse_http_url("http:///healthz").is_err());
    }

    #[test]
    fn parses_tokio_worker_threads() {
        assert_eq!(parse_worker_threads(None).unwrap(), DEFAULT_WORKER_THREADS);
        assert_eq!(parse_worker_threads(Some("1")).unwrap(), 1);
        assert_eq!(parse_worker_threads(Some(" 4 ")).unwrap(), 4);
        assert!(parse_worker_threads(Some("0")).is_err());
        assert!(parse_worker_threads(Some("-1")).is_err());
        assert!(parse_worker_threads(Some("abc")).is_err());
        assert!(parse_worker_threads(Some("")).is_err());
    }
}
