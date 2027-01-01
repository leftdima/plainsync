use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use plainsync::api::{AppState, router};
use plainsync::config::{Config, DEFAULT_LISTEN_ADDR, read_listen_addr};
use plainsync::config_edit::{self, INIT_DB_PATH, INIT_LISTEN_ADDR, VaultSpec};
use plainsync::db::Database;
use plainsync::scanner::scan_vault;
use plainsync::storage::cleanup_expired_trash;
use plainsync::token::{generate_device_token, import_qr, lan_url};
use plainsync::watcher::BackgroundHandle;
use plainsync::{self_update, web_ui};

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
    /// Create a minimal config.toml.
    Init {
        #[arg(long, default_value = "./config.toml")]
        config: PathBuf,
        #[arg(long, default_value = INIT_LISTEN_ADDR)]
        listen_addr: String,
        /// Enable the local administration page, e.g. 127.0.0.1:8788.
        #[arg(long)]
        web_ui_addr: Option<String>,
        #[arg(long, default_value = INIT_DB_PATH)]
        db_path: PathBuf,
        /// Replace an existing configuration.
        #[arg(long)]
        force: bool,
    },
    /// Manage vault definitions in config.toml.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Update this native executable from GitHub Releases.
    SelfUpdate {
        #[arg(long, default_value = "leftdima/plainsync")]
        repo: String,
        /// Report the latest version without replacing the executable.
        #[arg(long)]
        check: bool,
    },
    /// Start the HTTP sync server and live filesystem watcher.
    Serve {
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG, ./config.toml, <exe_dir>/config.toml).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run a manual vault rescan against disk (e.g. to confirm a mass deletion).
    Rescan {
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG, ./config.toml, <exe_dir>/config.toml).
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
        /// Optional TOML config file (or PLAINSYNC_CONFIG / auto-discovered config.toml) to derive port.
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
enum VaultAction {
    /// Add an existing directory as a vault.
    Add {
        id: String,
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Maximum file size in MiB.
        #[arg(long)]
        max_mb: Option<u64>,
        #[arg(long)]
        trash_days: Option<u64>,
        /// Additional ignore patterns. Can be repeated.
        #[arg(long, num_args = 1..)]
        ignore: Vec<String>,
    },
    /// List configured vaults and their active device counts.
    List {
        #[arg(long)]
        config: Option<PathBuf>,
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
        /// LAN URL, or "auto" to detect the LAN IPv4 address.
        #[arg(long)]
        local_url: Option<String>,
        /// Print an import QR code to stderr.
        #[arg(long)]
        qr: bool,
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG, ./config.toml, <exe_dir>/config.toml).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Revoke a device token.
    Revoke {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        device: String,
        /// Path to TOML config file (falls back to PLAINSYNC_CONFIG, ./config.toml, <exe_dir>/config.toml).
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

const DEFAULT_WORKER_THREADS: usize = 2;

fn main() -> ExitCode {
    #[cfg(windows)]
    self_update::cleanup_old_executable();

    match Cli::parse().command {
        Commands::Init {
            config,
            listen_addr,
            web_ui_addr,
            db_path,
            force,
        } => report(
            config_edit::init(
                &config,
                &listen_addr,
                web_ui_addr.as_deref(),
                &db_path,
                force,
            )
            .map(|()| println!("Created {}", config.display())),
        ),
        Commands::Vault { action } => report(manage_vaults(action)),
        Commands::SelfUpdate { repo, check } => report(self_update::run(&repo, check)),
        Commands::Token {
            action:
                TokenAction::New {
                    vault,
                    device,
                    server_url,
                    local_url,
                    qr,
                    config,
                },
        } => report((|| {
            let config = Config::load(&resolve_config_path(config)?)?;
            if !config.vaults.contains_key(&vault) {
                return Err(format!("unknown vault {vault:?}"));
            }
            let local_url = if local_url.as_deref() == Some("auto") {
                if config.listen_addr.ip().is_loopback() {
                    eprintln!(
                        "warning: listen_addr is loopback; phones on the LAN cannot reach this server"
                    );
                }
                Some(lan_url(config.listen_addr)?)
            } else {
                local_url
            };
            let generated = generate_device_token(&vault, &device, server_url, local_url)?;
            let qr = qr.then(|| import_qr(&generated.import_uri)).transpose()?;
            let db = Database::open(&config.db_path)?;
            db.ensure_vault(&vault)?;
            db.add_device_token(&vault, &device, &generated.token_sha256)?;
            println!("{}", generated.import_uri);
            if let Some(qr) = qr {
                eprintln!(
                    "{}",
                    qr.render::<qrcode::render::unicode::Dense1x2>().build()
                );
            }
            Ok(())
        })()),
        Commands::Token {
            action:
                TokenAction::Revoke {
                    vault,
                    device,
                    config,
                },
        } => report(revoke_device(config, &vault, &device).map(|()| {
            println!("Revoked device {device:?} in vault {vault:?}.");
        })),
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
            let (cfg, max_blocking_threads, _) = match load_runtime_config(config) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rt = match build_runtime(max_blocking_threads) {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = rt.block_on(run_rescan(cfg, vault.as_deref(), allow_mass_delete)) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::Serve { config } => {
            init_tracing();
            let (cfg, max_blocking_threads, config_path) = match load_runtime_config(config) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rt = match build_runtime(max_blocking_threads) {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = rt.block_on(run_server(cfg, config_path)) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn load_runtime_config(cli_path: Option<PathBuf>) -> Result<(Config, usize, PathBuf), String> {
    let config_path = resolve_config_path(cli_path)?;
    let config = Config::load(&config_path)?;
    let max_blocking = resolve_max_blocking_threads(config.max_blocking_threads)?;
    Ok((config, max_blocking, config_path))
}

fn parse_positive_threads(
    var_name: &str,
    raw: Option<&str>,
    default: usize,
) -> Result<usize, String> {
    match raw {
        None => {
            if default < 1 {
                return Err(format!("{var_name} must be >= 1, got {default}"));
            }
            Ok(default)
        }
        Some(value) => {
            let n: usize = value
                .trim()
                .parse()
                .map_err(|_| format!("invalid {var_name} {value:?}: expected an integer >= 1"))?;
            if n < 1 {
                return Err(format!("{var_name} must be >= 1, got {n}"));
            }
            Ok(n)
        }
    }
}

fn resolve_worker_threads() -> Result<usize, String> {
    match std::env::var("TOKIO_WORKER_THREADS") {
        Ok(val) => {
            parse_positive_threads("TOKIO_WORKER_THREADS", Some(&val), DEFAULT_WORKER_THREADS)
        }
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_WORKER_THREADS),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("TOKIO_WORKER_THREADS must be valid UTF-8".to_string())
        }
    }
}

fn resolve_max_blocking_threads(config_value: usize) -> Result<usize, String> {
    match std::env::var("PLAINSYNC_MAX_BLOCKING_THREADS") {
        Ok(val) if !val.trim().is_empty() => {
            parse_positive_threads("PLAINSYNC_MAX_BLOCKING_THREADS", Some(&val), config_value)
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {
            parse_positive_threads("max_blocking_threads", None, config_value)
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("PLAINSYNC_MAX_BLOCKING_THREADS must be valid UTF-8".to_string())
        }
    }
}

fn build_runtime(max_blocking_threads: usize) -> Result<tokio::runtime::Runtime, String> {
    let worker_threads = resolve_worker_threads()?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(max_blocking_threads)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))
}

fn resolve_config_path(cli_path: Option<PathBuf>) -> Result<PathBuf, String> {
    let env_path = std::env::var_os("PLAINSYNC_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    resolve_config_path_with(cli_path, env_path, &cwd, exe_dir.as_deref())
}

fn resolve_config_path_with(
    cli_path: Option<PathBuf>,
    env_path: Option<PathBuf>,
    cwd: &Path,
    exe_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = cli_path {
        return Ok(path);
    }
    if let Some(path) = env_path {
        return Ok(path);
    }
    let cwd_candidate = cwd.join("config.toml");
    if cwd_candidate.exists() {
        return Ok(cwd_candidate);
    }
    if let Some(dir) = exe_dir {
        let exe_candidate = dir.join("config.toml");
        if exe_candidate.exists() {
            return Ok(exe_candidate);
        }
    }
    Err(
        "config file not found; pass --config <path>, set PLAINSYNC_CONFIG, or place config.toml in the current directory or next to the binary"
            .to_string(),
    )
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
    config: Config,
    target_vault: Option<&str>,
    allow_mass_delete: bool,
) -> Result<(), String> {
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

async fn run_server(config: Config, config_path: PathBuf) -> Result<(), String> {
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
        if vault.trash_ttl_days > 0 {
            match cleanup_expired_trash(&vault.root, &vault.trash_dir, vault.trash_ttl_days) {
                Ok(removed) if removed > 0 => {
                    tracing::info!(vault = %vault.id, removed, "cleaned expired trash entries");
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(vault = %vault.id, error = ?e, "trash cleanup failed");
                }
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
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    tracing::info!(%listen_addr, "plainsync listening");

    let web_ui = if let Some(addr) = state.config().web_ui_addr {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind web UI at {addr}: {e}"))?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("web UI address: {e}"))?;
        tracing::info!(url = %format_args!("http://{bound}"), "local web UI listening");
        Some((
            listener,
            web_ui::router(state.clone(), config_path),
            state.subscribe_shutdown(),
        ))
    } else {
        None
    };

    let bg = BackgroundHandle::start(state);
    let shutdown_tx = bg.shutdown_sender();

    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    let serve_res = if let Some((listener, app, mut shutdown)) = web_ui {
        let admin = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stopping| *stopping).await;
        });
        let (api, admin) = tokio::join!(serve, admin);
        api.and(admin)
    } else {
        serve.await
    }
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

fn report(result: Result<(), String>) -> ExitCode {
    if let Err(error) = result {
        eprintln!("error: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn manage_vaults(action: VaultAction) -> Result<(), String> {
    match action {
        VaultAction::Add {
            id,
            path,
            config,
            max_mb,
            trash_days,
            ignore,
        } => {
            let config =
                resolve_config_path(config).unwrap_or_else(|_| PathBuf::from("config.toml"));
            let max_file_size_bytes = max_mb
                .map(|mb| mb.checked_mul(1024 * 1024).ok_or("--max-mb is too large"))
                .transpose()?;
            config_edit::add_vault(
                &config,
                VaultSpec {
                    id,
                    path,
                    max_file_size_bytes,
                    trash_ttl_days: trash_days,
                    ignore,
                },
            )?;
            println!(
                "Updated {}. Restart a running server to watch the new vault.",
                config.display()
            );
        }
        VaultAction::List { config } => {
            let config = Config::load(&resolve_config_path(config)?)?;
            let counts = if config.db_path.try_exists().map_err(|e| {
                format!("failed to check database {}: {e}", config.db_path.display())
            })? {
                Database::device_counts(&config.db_path)?
            } else {
                Default::default()
            };
            let mut vaults: Vec<_> = config.vaults.values().collect();
            vaults.sort_by(|a, b| a.id.cmp(&b.id));
            for vault in vaults {
                println!(
                    "{:?} path={:?} max_file_size_bytes={} trash_ttl_days={} devices={}",
                    vault.id,
                    vault.root,
                    vault.max_file_size_bytes,
                    vault.trash_ttl_days,
                    counts.get(&vault.id).copied().unwrap_or(0),
                );
            }
        }
    }
    Ok(())
}

fn revoke_device(config: Option<PathBuf>, vault: &str, name: &str) -> Result<(), String> {
    let config = Config::load(&resolve_config_path(config)?)?;
    let db = Database::open(&config.db_path)?;
    if !db.remove_device_token(vault, name, None)? {
        return Err(format!("no token for device {name:?} in vault {vault:?}"));
    }
    Ok(())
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
    probe_http(&target_url, timeout)
}

fn probe_http(target_url: &str, timeout: Duration) -> Result<(), String> {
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
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    )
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
    use plainsync::token::{hex_encode, random_bytes};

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
    fn parses_thread_counts() {
        assert_eq!(
            parse_positive_threads("TOKIO_WORKER_THREADS", None, DEFAULT_WORKER_THREADS).unwrap(),
            DEFAULT_WORKER_THREADS
        );
        assert_eq!(
            parse_positive_threads("TOKIO_WORKER_THREADS", Some("1"), DEFAULT_WORKER_THREADS)
                .unwrap(),
            1
        );
        assert_eq!(
            parse_positive_threads("PLAINSYNC_MAX_BLOCKING_THREADS", Some(" 16 "), 4).unwrap(),
            16
        );
        assert!(parse_positive_threads("TOKIO_WORKER_THREADS", Some("0"), 2).is_err());
        assert!(parse_positive_threads("PLAINSYNC_MAX_BLOCKING_THREADS", Some("0"), 4).is_err());
        assert!(parse_positive_threads("PLAINSYNC_MAX_BLOCKING_THREADS", None, 0).is_err());
        assert!(parse_positive_threads("TOKIO_WORKER_THREADS", Some("-1"), 2).is_err());
        assert!(parse_positive_threads("TOKIO_WORKER_THREADS", Some("abc"), 2).is_err());
        assert!(parse_positive_threads("TOKIO_WORKER_THREADS", Some(""), 2).is_err());
    }

    #[test]
    fn resolves_config_path_priority_cli_env_cwd_exe() {
        let base = std::env::temp_dir().join(format!(
            "plainsync-cfg-resolve-{}",
            hex_encode(&random_bytes::<6>().unwrap())
        ));
        let cwd = base.join("cwd");
        let exe_dir = base.join("bin");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&exe_dir).unwrap();

        // 1. None found -> error.
        assert!(resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).is_err());

        // 2. Exe dir fallback works when cwd has no config.toml.
        let exe_cfg = exe_dir.join("config.toml");
        std::fs::write(&exe_cfg, "").unwrap();
        assert_eq!(
            resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).unwrap(),
            exe_cfg
        );

        // 3. CWD config.toml takes precedence over exe_dir.
        let cwd_cfg = cwd.join("config.toml");
        std::fs::write(&cwd_cfg, "").unwrap();
        assert_eq!(
            resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).unwrap(),
            cwd_cfg
        );

        // 4. Env overrides cwd and exe_dir.
        let env_cfg = base.join("env.toml");
        assert_eq!(
            resolve_config_path_with(None, Some(env_cfg.clone()), &cwd, Some(&exe_dir)).unwrap(),
            env_cfg
        );

        // 5. CLI --config overrides everything.
        let cli_cfg = base.join("cli.toml");
        assert_eq!(
            resolve_config_path_with(Some(cli_cfg.clone()), Some(env_cfg), &cwd, Some(&exe_dir))
                .unwrap(),
            cli_cfg
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
