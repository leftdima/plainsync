use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::paths::IgnoreRules;

pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8787";
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 90 * 1024 * 1024; // 90 MiB
pub const DEFAULT_TRASH_TTL_DAYS: u64 = 30;
pub const DEFAULT_MAX_CONCURRENT_IO: usize = 16;
pub const DEFAULT_RESCAN_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_WATCHER_DEBOUNCE_MS: u64 = 400;
pub const DEFAULT_MASS_DELETE_THRESHOLD_PERCENT: u8 = 30;
pub const DEFAULT_MASS_DELETE_MIN_FILES: usize = 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen_addr")]
    listen_addr: String,
    db_path: PathBuf,
    #[serde(default = "default_max_file_size_bytes")]
    max_file_size_bytes: u64,
    #[serde(default = "default_trash_ttl_days")]
    trash_ttl_days: u64,
    #[serde(default = "default_max_concurrent_io")]
    max_concurrent_io: usize,
    #[serde(default = "default_rescan_interval_secs")]
    rescan_interval_secs: u64,
    #[serde(default = "default_watcher_debounce_ms")]
    watcher_debounce_ms: u64,
    #[serde(default = "default_mass_delete_threshold_percent")]
    mass_delete_threshold_percent: u8,
    #[serde(default = "default_mass_delete_min_files")]
    mass_delete_min_files: usize,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    vaults: Vec<RawVault>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVault {
    id: String,
    path: PathBuf,
    trash_dir: Option<PathBuf>,
}

fn default_listen_addr() -> String {
    DEFAULT_LISTEN_ADDR.to_string()
}

fn default_max_file_size_bytes() -> u64 {
    DEFAULT_MAX_FILE_SIZE_BYTES
}

fn default_trash_ttl_days() -> u64 {
    DEFAULT_TRASH_TTL_DAYS
}

fn default_max_concurrent_io() -> usize {
    DEFAULT_MAX_CONCURRENT_IO
}

fn default_rescan_interval_secs() -> u64 {
    DEFAULT_RESCAN_INTERVAL_SECS
}

fn default_watcher_debounce_ms() -> u64 {
    DEFAULT_WATCHER_DEBOUNCE_MS
}

fn default_mass_delete_threshold_percent() -> u8 {
    DEFAULT_MASS_DELETE_THRESHOLD_PERCENT
}

fn default_mass_delete_min_files() -> usize {
    DEFAULT_MASS_DELETE_MIN_FILES
}

/// Minimal parser used by `plainsync healthcheck` to read `listen_addr` without validating vaults.
pub fn read_listen_addr(path: &Path) -> Result<SocketAddr, String> {
    #[derive(Deserialize)]
    struct ListenOnly {
        #[serde(default = "default_listen_addr")]
        listen_addr: String,
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    let raw: ListenOnly = toml::from_str(&content).map_err(|e| {
        format!(
            "invalid TOML config at byte {}",
            e.span().map_or(0, |span| span.start)
        )
    })?;
    raw.listen_addr
        .parse()
        .map_err(|e| format!("invalid listen_addr {:?}: {e}", raw.listen_addr))
}

#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub id: String,
    pub root: PathBuf,
    pub trash_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub db_path: PathBuf,
    pub max_file_size_bytes: u64,
    pub trash_ttl_days: u64,
    pub max_concurrent_io: usize,
    pub rescan_interval_secs: u64,
    pub watcher_debounce_ms: u64,
    pub mass_delete_threshold_percent: u8,
    pub mass_delete_min_files: usize,
    pub ignore: IgnoreRules,
    pub vaults: HashMap<String, VaultConfig>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        Self::parse(&content)
    }

    pub fn parse(toml_str: &str) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(toml_str).map_err(|e| {
            format!(
                "invalid TOML config at byte {}",
                e.span().map_or(0, |span| span.start)
            )
        })?;

        let listen_addr: SocketAddr = raw
            .listen_addr
            .parse()
            .map_err(|e| format!("invalid listen_addr {:?}: {e}", raw.listen_addr))?;

        if raw.max_file_size_bytes == 0 {
            return Err("max_file_size_bytes must be > 0".into());
        }
        if raw.max_concurrent_io == 0 {
            return Err("max_concurrent_io must be > 0".into());
        }
        if raw.rescan_interval_secs == 0 {
            return Err("rescan_interval_secs must be > 0".into());
        }
        if raw.mass_delete_threshold_percent == 0 || raw.mass_delete_threshold_percent > 100 {
            return Err("mass_delete_threshold_percent must be in 1..=100".into());
        }
        if raw.mass_delete_min_files == 0 {
            return Err("mass_delete_min_files must be > 0".into());
        }
        if raw.vaults.is_empty() {
            return Err("at least one [[vaults]] entry is required".into());
        }

        let mut vaults = HashMap::with_capacity(raw.vaults.len());
        let mut vault_order: Vec<(String, PathBuf, PathBuf)> = Vec::with_capacity(raw.vaults.len());

        for v in raw.vaults {
            if v.id.trim().is_empty() || v.id.chars().any(|c| c.is_control()) {
                return Err(format!("invalid vault id {:?}", v.id));
            }
            if vaults.contains_key(&v.id) {
                return Err(format!("duplicate vault id {:?}", v.id));
            }
            let meta = fs::metadata(&v.path).map_err(|e| {
                format!(
                    "vault {:?} path {} is not accessible: {e}",
                    v.id,
                    v.path.display()
                )
            })?;
            if !meta.is_dir() {
                return Err(format!(
                    "vault {:?} path {} is not a directory",
                    v.id,
                    v.path.display()
                ));
            }
            let root = fs::canonicalize(&v.path).map_err(|e| {
                format!(
                    "failed to canonicalize vault {:?} path {}: {e}",
                    v.id,
                    v.path.display()
                )
            })?;

            // Reject identical or nested canonical vault roots to guarantee strict vault isolation.
            for (other_id, other_root, _) in &vault_order {
                if root.starts_with(other_root) || other_root.starts_with(&root) {
                    return Err(format!(
                        "vault {:?} ({}) overlaps vault {:?} ({})",
                        v.id,
                        root.display(),
                        other_id,
                        other_root.display()
                    ));
                }
            }

            let trash_dir = match v.trash_dir {
                Some(custom) => resolve_trash_dir_no_symlinks(&v.id, &custom)?,
                None => {
                    let default_trash = root.join(".sync-trash");
                    reject_symlink_path(&v.id, &default_trash)?;
                    default_trash
                }
            };

            vault_order.push((v.id.clone(), root.clone(), trash_dir.clone()));
            vaults.insert(
                v.id.clone(),
                VaultConfig {
                    id: v.id,
                    root,
                    trash_dir,
                },
            );
        }

        // Validate trash directories against all vault roots and against each other.
        for i in 0..vault_order.len() {
            let (id, root, trash) = &vault_order[i];
            let allowed_in_vault = root.join(".sync-trash");

            if root.starts_with(trash) {
                return Err(format!(
                    "vault {:?} trash_dir {} must not equal or contain vault root {}",
                    id,
                    trash.display(),
                    root.display()
                ));
            }
            if trash.starts_with(root) && !trash.starts_with(&allowed_in_vault) {
                return Err(format!(
                    "vault {:?} trash_dir {} inside vault root must be within {}",
                    id,
                    trash.display(),
                    allowed_in_vault.display()
                ));
            }

            for (j, (other_id, other_root, other_trash)) in vault_order.iter().enumerate() {
                if i == j {
                    continue;
                }
                if trash.starts_with(other_root) || other_root.starts_with(trash) {
                    return Err(format!(
                        "vault {:?} trash_dir {} overlaps vault {:?} ({})",
                        id,
                        trash.display(),
                        other_id,
                        other_root.display()
                    ));
                }
                if trash.starts_with(other_trash) || other_trash.starts_with(trash) {
                    return Err(format!(
                        "vault {:?} trash_dir {} overlaps vault {:?} trash_dir {}",
                        id,
                        trash.display(),
                        other_id,
                        other_trash.display()
                    ));
                }
            }
        }

        // Prevent exposing or corrupting the shared SQLite DB (and its -wal/-shm files) inside any vault or trash_dir.
        let verified_db_path = resolve_verified_db_path(&raw.db_path)?;
        for (id, root, trash) in &vault_order {
            if verified_db_path.starts_with(root) || root.starts_with(&verified_db_path) {
                return Err(format!(
                    "db_path {} resolves to {} which overlaps vault {:?} ({})",
                    raw.db_path.display(),
                    verified_db_path.display(),
                    id,
                    root.display()
                ));
            }
            if verified_db_path.starts_with(trash) || trash.starts_with(&verified_db_path) {
                return Err(format!(
                    "db_path {} resolves to {} which overlaps vault {:?} trash_dir ({})",
                    raw.db_path.display(),
                    verified_db_path.display(),
                    id,
                    trash.display()
                ));
            }
        }

        let ignore = IgnoreRules::new(&raw.ignore)?;

        Ok(Config {
            listen_addr,
            db_path: verified_db_path,
            max_file_size_bytes: raw.max_file_size_bytes,
            trash_ttl_days: raw.trash_ttl_days,
            max_concurrent_io: raw.max_concurrent_io,
            rescan_interval_secs: raw.rescan_interval_secs,
            watcher_debounce_ms: raw.watcher_debounce_ms,
            mass_delete_threshold_percent: raw.mass_delete_threshold_percent,
            mass_delete_min_files: raw.mass_delete_min_files,
            ignore,
            vaults,
        })
    }
}

fn reject_symlink_path(vault_id: &str, path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "vault {:?} trash_dir {} must not be a symlink",
                    vault_id,
                    path.display()
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "vault {:?} trash_dir {} exists and is not a directory",
                    vault_id,
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "vault {:?} trash_dir {} is not accessible: {e}",
            vault_id,
            path.display()
        )),
    }
}

/// Validates a custom `trash_dir`: forbids `.`/`..` and symlinks on every existing path component.
fn resolve_trash_dir_no_symlinks(vault_id: &str, raw: &Path) -> Result<PathBuf, String> {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to read current_dir: {e}"))?
            .join(raw)
    };

    let mut cur = PathBuf::new();
    let mut hit_missing = false;

    for comp in abs.components() {
        match comp {
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) => {
                cur.push(seg);
                if !hit_missing {
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(format!(
                                    "vault {:?} trash_dir {} contains symlink component {}",
                                    vault_id,
                                    raw.display(),
                                    cur.display()
                                ));
                            }
                            if !meta.file_type().is_dir() {
                                return Err(format!(
                                    "vault {:?} trash_dir {} component {} is not a directory",
                                    vault_id,
                                    raw.display(),
                                    cur.display()
                                ));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            hit_missing = true;
                        }
                        Err(e) => {
                            return Err(format!(
                                "vault {:?} trash_dir {} is not accessible: {e}",
                                vault_id,
                                cur.display()
                            ));
                        }
                    }
                }
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(format!(
                    "vault {:?} trash_dir {} must not contain '.' or '..' segments",
                    vault_id,
                    raw.display()
                ));
            }
        }
    }

    if cur == Path::new("/") {
        return Err(format!("vault {:?} trash_dir must not be '/'", vault_id));
    }

    Ok(cur)
}

/// Resolves `db_path` component-by-component following OS symlink semantics (resolving symlinks
/// BEFORE applying `..`), rejects symlinked DB files and directories, and returns the exact
/// verified path that SQLite must open.
fn resolve_verified_db_path(raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() {
        return Err("db_path must not be empty".into());
    }

    let components: Vec<Component<'_>> = raw.components().collect();
    if components.is_empty() {
        return Err("db_path must not be empty".into());
    }
    if !matches!(components.last(), Some(Component::Normal(_))) {
        return Err(format!(
            "db_path {} must end with a regular file name",
            raw.display()
        ));
    }

    let mut cur = if raw.is_absolute() {
        PathBuf::from("/")
    } else {
        let cwd =
            std::env::current_dir().map_err(|e| format!("failed to read current_dir: {e}"))?;
        fs::canonicalize(&cwd)
            .map_err(|e| format!("failed to canonicalize current_dir {}: {e}", cwd.display()))?
    };

    let last_idx = components.len() - 1;
    let mut in_missing_suffix = false;

    for (idx, comp) in components.into_iter().enumerate() {
        let is_last = idx == last_idx;
        match comp {
            Component::RootDir => {
                cur = PathBuf::from("/");
                in_missing_suffix = false;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if in_missing_suffix {
                    return Err(format!(
                        "db_path {} must not traverse '..' through non-existent directory {}",
                        raw.display(),
                        cur.display()
                    ));
                }
                // Resolve symlinks on `cur` BEFORE stepping up to parent (matches POSIX kernel semantics).
                cur = fs::canonicalize(&cur).map_err(|e| {
                    format!(
                        "db_path {} component {} is not resolvable: {e}",
                        raw.display(),
                        cur.display()
                    )
                })?;
                if !cur.pop() {
                    return Err(format!("invalid db_path: {}", raw.display()));
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if is_last {
                    if !in_missing_suffix {
                        match fs::symlink_metadata(&cur) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() {
                                    return Err(format!(
                                        "db_path {} must not be a symlink",
                                        raw.display()
                                    ));
                                }
                                if meta.is_dir() {
                                    return Err(format!(
                                        "db_path {} must not be a directory",
                                        raw.display()
                                    ));
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(format!(
                                    "db_path {} is not accessible: {e}",
                                    cur.display()
                                ));
                            }
                        }
                    }
                } else if !in_missing_suffix {
                    match fs::symlink_metadata(&cur) {
                        Ok(_) => {
                            cur = fs::canonicalize(&cur).map_err(|e| {
                                format!(
                                    "db_path {} directory {} is not resolvable: {e}",
                                    raw.display(),
                                    cur.display()
                                )
                            })?;
                            let meta = fs::metadata(&cur).map_err(|e| {
                                format!(
                                    "db_path {} directory {}: {e}",
                                    raw.display(),
                                    cur.display()
                                )
                            })?;
                            if !meta.is_dir() {
                                return Err(format!(
                                    "db_path {} parent {} is not a directory",
                                    raw.display(),
                                    cur.display()
                                ));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            in_missing_suffix = true;
                        }
                        Err(e) => {
                            return Err(format!(
                                "db_path {} parent {} is not accessible: {e}",
                                raw.display(),
                                cur.display()
                            ));
                        }
                    }
                }
            }
            Component::Prefix(_) => {
                return Err(format!(
                    "unsupported path prefix in db_path: {}",
                    raw.display()
                ));
            }
        }
    }

    if cur == Path::new("/") {
        return Err(format!("invalid db_path: {}", raw.display()));
    }

    Ok(cur)
}
