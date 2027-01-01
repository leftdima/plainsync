use std::fs::{self, File, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use plainsync::api::{AppState, router};
use plainsync::config::{Config, DEFAULT_LISTEN_ADDR, read_listen_addr};
use plainsync::config_edit::{self, INIT_DB_PATH, INIT_LISTEN_ADDR, VaultSpec};
use plainsync::db::Database;
use plainsync::scanner::scan_vault;
use plainsync::storage::cleanup_expired_trash;
use plainsync::token::{generate_device_token, import_qr, lan_url};
use plainsync::watcher::BackgroundHandle;
use plainsync::web_ui::{self, Restart};
use plainsync::{autostart, self_update};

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
        /// Run without a console and append to plainsync.log (Windows only).
        #[arg(long)]
        background: bool,
    },
    /// Manage startup at Windows sign-in for the current user.
    Autostart {
        action: AutostartAction,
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

#[derive(Clone, ValueEnum)]
enum AutostartAction {
    On,
    Off,
    Status,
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
const DEFAULT_WEB_UI_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8788);
const RESTART_ENV: &str = "PLAINSYNC_RESTARTED";
const BACKGROUND_ENV: &str = "PLAINSYNC_DETACHED";

fn main() -> ExitCode {
    #[cfg(windows)]
    self_update::cleanup_old_executable();

    if std::env::args_os().len() == 1 {
        return report(run_serve(None, false, true));
    }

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
        Commands::Serve { config, background } => report(run_serve(config, background, false)),
        Commands::Autostart { action, config } => report((|| {
            if !cfg!(windows) {
                return Err("autostart is supported on Windows only".into());
            }
            let (enabled, config_path) = match action {
                AutostartAction::On => (Some(true), resolve_config_path(config)?),
                AutostartAction::Off => (Some(false), PathBuf::new()),
                AutostartAction::Status => (None, PathBuf::new()),
            };
            let enabled = autostart::configure(enabled, &config_path)?;
            println!("Start with Windows: {}", if enabled { "on" } else { "off" });
            Ok(())
        })()),
    }
}

fn run_serve(config: Option<PathBuf>, background: bool, quick_start: bool) -> Result<(), String> {
    if background && !cfg!(windows) {
        return Err("--background is supported on Windows only".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("executable path: {e}"))?;
    let exe_dir = exe.parent().ok_or("executable has no parent directory")?;
    let config_path = find_config_path(config)?.map_or_else(
        || {
            if quick_start {
                init_quick_start(exe_dir)
            } else {
                Err(CONFIG_NOT_FOUND.into())
            }
        },
        Ok,
    )?;
    #[cfg(windows)]
    if background && std::env::var_os(BACKGROUND_ENV).is_none() {
        return start_in_background(&exe, &config_path);
    }

    init_tracing();
    let mut config = Config::load(&config_path)?;
    if quick_start && config.web_ui_addr.is_none() {
        if config.listen_addr.port() == DEFAULT_WEB_UI_ADDR.port() {
            return Err("set web_ui_addr to a different port from listen_addr".into());
        }
        config.web_ui_addr = Some(DEFAULT_WEB_UI_ADDR);
    }
    let restarting = std::env::var_os(RESTART_ENV).is_some();
    let Some(_lock) = lock_server(&config.db_path, restarting)? else {
        println!(
            "PlainSync is already running for {}.",
            config.db_path.display()
        );
        if let Some(addr) = config.web_ui_addr.filter(|addr| addr.port() != 0) {
            open_browser(addr);
        }
        return Ok(());
    };
    let rt = build_runtime(resolve_max_blocking_threads(config.max_blocking_threads)?)?;
    let open_ui = quick_start && !restarting;
    let vault_directory = quick_start.then(|| exe_dir.to_path_buf());
    let can_detach = cfg!(windows) && std::env::var_os(BACKGROUND_ENV).is_none();
    let restart = rt.block_on(run_server(
        config,
        &config_path,
        vault_directory,
        open_ui,
        can_detach,
    ))?;
    drop(rt);
    if let Some(restart) = restart {
        restart_server(&exe, &config_path, restart)?;
    }
    Ok(())
}

fn init_quick_start(exe_dir: &Path) -> Result<PathBuf, String> {
    let config = exe_dir.join("config.toml");
    let db = exe_dir.join("plainsync.db");
    let result = config_edit::init(
        &config,
        INIT_LISTEN_ADDR,
        Some(&DEFAULT_WEB_UI_ADDR.to_string()),
        &db,
        false,
    );
    // Another first launch may have created the config while we waited for its edit lock.
    if let Err(error) = result
        && !config.is_file()
    {
        return Err(error);
    }
    Ok(config)
}

fn lock_server(db_path: &Path, restarting: bool) -> Result<Option<File>, String> {
    let mut lock_path = db_path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock_path = PathBuf::from(lock_path);
    let error = |e: io::Error| format!("server lock {}: {e}", lock_path.display());
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(error)?;
    }
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(error)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(Some(lock)),
            Err(TryLockError::WouldBlock) if restarting && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(error(e)),
        }
    }
}

#[cfg(windows)]
fn start_in_background(exe: &Path, config: &Path) -> Result<(), String> {
    let config = std::path::absolute(config).map_err(|e| format!("config path: {e}"))?;
    let directory = config.parent().ok_or("config has no parent directory")?;
    let mut command = Command::new(exe);
    command
        .args(["serve", "--background", "--config"])
        .arg(&config)
        .current_dir(directory);
    spawn_background(&mut command, &config)
}

#[cfg(windows)]
fn spawn_background(command: &mut Command, config: &Path) -> Result<(), String> {
    let log = autostart::open_background_log(config)?;
    let stderr = log
        .try_clone()
        .map_err(|e| format!("failed to open log for stderr: {e}"))?;
    detach(command);
    command
        .env(BACKGROUND_ENV, "1")
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(stderr)
        .spawn()
        .map_err(|e| format!("failed to start PlainSync in the background: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn detach(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    command.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
}

fn restart_server(exe: &Path, config_path: &Path, restart: Restart) -> Result<(), String> {
    let mut command = Command::new(exe);
    command
        .args(std::env::args_os().skip(1))
        .env(RESTART_ENV, "1");
    #[cfg(windows)]
    if restart == Restart::Background {
        return spawn_background(&mut command, config_path);
    }
    #[cfg(not(windows))]
    let _ = (config_path, restart);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Preserve the PID for systemd and containers. The lock closes on exec.
        Err(format!("failed to restart PlainSync: {}", command.exec()))
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        if std::env::var_os(BACKGROUND_ENV).is_some() {
            detach(&mut command);
        }
        command
            .spawn()
            .map_err(|e| format!("failed to restart PlainSync: {e}"))?;
        Ok(())
    }
}

fn open_browser(addr: SocketAddr) {
    let url = format!("http://{addr}");
    #[cfg(windows)]
    let mut command = {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "start", "", &url]);
        cmd
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut cmd = Command::new(if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        });
        cmd.arg(&url);
        cmd
    };
    // Reap the launcher without delaying server startup or a duplicate launch.
    if let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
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

const CONFIG_NOT_FOUND: &str = "config file not found; pass --config <path>, set PLAINSYNC_CONFIG, or place config.toml in the current directory or next to the binary";

fn resolve_config_path(cli_path: Option<PathBuf>) -> Result<PathBuf, String> {
    find_config_path(cli_path)?.ok_or_else(|| CONFIG_NOT_FOUND.into())
}

fn find_config_path(cli_path: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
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
) -> Result<Option<PathBuf>, String> {
    if let Some(path) = cli_path {
        return Ok(Some(path));
    }
    if let Some(path) = env_path {
        return Ok(Some(path));
    }
    for dir in [Some(cwd), exe_dir].into_iter().flatten() {
        let candidate = dir.join("config.toml");
        if candidate
            .try_exists()
            .map_err(|e| format!("failed to check {}: {e}", candidate.display()))?
        {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("plainsync=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(
            std::env::var_os("NO_COLOR").is_none()
                && (!cfg!(windows) || std::env::var_os("WT_SESSION").is_some()),
        )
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

async fn run_server(
    config: Config,
    config_path: &Path,
    vault_directory: Option<PathBuf>,
    open_ui: bool,
    can_detach: bool,
) -> Result<Option<Restart>, String> {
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

    let (restart_tx, restart_rx) = watch::channel(None);
    let web_ui = if let Some(addr) = state.config().web_ui_addr {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind web UI at {addr}: {e}"))?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("web UI address: {e}"))?;
        tracing::info!(url = %format_args!("http://{bound}"), "local web UI listening");
        if open_ui {
            open_browser(bound);
        }
        Some((
            listener,
            web_ui::router(
                state.clone(),
                config_path.to_path_buf(),
                vault_directory,
                can_detach,
                restart_tx.clone(),
            ),
            state.subscribe_shutdown(),
        ))
    } else {
        None
    };

    let bg = BackgroundHandle::start(state);
    let shutdown_tx = bg.shutdown_sender();

    let mut restart_signal = restart_rx.clone();
    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        tokio::select! {
            () = shutdown_signal() => {}
            _ = restart_signal.wait_for(Option::is_some) => {}
        }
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

    serve_res?;
    Ok(*restart_rx.borrow())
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
    fn generates_quick_start_config_next_to_executable() {
        let dir = tempfile::tempdir().unwrap();
        let path = init_quick_start(dir.path()).unwrap();
        assert_eq!(path, dir.path().join("config.toml"));
        let config = Config::load(&path).unwrap();
        assert_eq!(config.listen_addr.to_string(), "0.0.0.0:8787");
        assert_eq!(config.web_ui_addr, Some(DEFAULT_WEB_UI_ADDR));
        assert_eq!(
            config.db_path,
            fs::canonicalize(dir.path()).unwrap().join("plainsync.db")
        );
        assert!(config.vaults.is_empty());
        let with_comment = format!("# keep\n{}", fs::read_to_string(&path).unwrap());
        fs::write(&path, &with_comment).unwrap();
        init_quick_start(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), with_comment);
    }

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
        assert_eq!(
            resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).unwrap(),
            None
        );

        // 2. Exe dir fallback works when cwd has no config.toml.
        let exe_cfg = exe_dir.join("config.toml");
        std::fs::write(&exe_cfg, "").unwrap();
        assert_eq!(
            resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).unwrap(),
            Some(exe_cfg)
        );

        // 3. CWD config.toml takes precedence over exe_dir.
        let cwd_cfg = cwd.join("config.toml");
        std::fs::write(&cwd_cfg, "").unwrap();
        assert_eq!(
            resolve_config_path_with(None, None, &cwd, Some(&exe_dir)).unwrap(),
            Some(cwd_cfg)
        );

        // 4. Env overrides cwd and exe_dir.
        let env_cfg = base.join("env.toml");
        assert_eq!(
            resolve_config_path_with(None, Some(env_cfg.clone()), &cwd, Some(&exe_dir)).unwrap(),
            Some(env_cfg.clone())
        );

        // 5. CLI --config overrides everything.
        let cli_cfg = base.join("cli.toml");
        assert_eq!(
            resolve_config_path_with(Some(cli_cfg.clone()), Some(env_cfg), &cwd, Some(&exe_dir))
                .unwrap(),
            Some(cli_cfg)
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
