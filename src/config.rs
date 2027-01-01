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
pub const DEFAULT_MAX_BLOCKING_THREADS: usize = 4;
pub const DEFAULT_RESCAN_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_WATCHER_DEBOUNCE_MS: u64 = 400;
pub const DEFAULT_MASS_DELETE_THRESHOLD_PERCENT: u8 = 30;
pub const DEFAULT_MASS_DELETE_MIN_FILES: usize = 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen_addr")]
    listen_addr: String,
    #[serde(default)]
    web_ui_addr: Option<String>,
    db_path: PathBuf,
    #[serde(default = "default_max_file_size_bytes")]
    max_file_size_bytes: u64,
    #[serde(default = "default_trash_ttl_days")]
    trash_ttl_days: u64,
    #[serde(default = "default_max_concurrent_io")]
    max_concurrent_io: usize,
    #[serde(default = "default_max_blocking_threads")]
    max_blocking_threads: usize,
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
    #[serde(default)]
    trash_dir: Option<PathBuf>,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    max_file_size_bytes: Option<u64>,
    #[serde(default)]
    trash_ttl_days: Option<u64>,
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

fn default_max_blocking_threads() -> usize {
    DEFAULT_MAX_BLOCKING_THREADS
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
    pub ignore: IgnoreRules,
    pub max_file_size_bytes: u64,
    pub trash_ttl_days: u64,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub web_ui_addr: Option<SocketAddr>,
    pub db_path: PathBuf,
    pub max_file_size_bytes: u64,
    pub trash_ttl_days: u64,
    pub max_concurrent_io: usize,
    pub max_blocking_threads: usize,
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
        let web_ui_addr = raw
            .web_ui_addr
            .map(|value| {
                let addr: SocketAddr = value
                    .parse()
                    .map_err(|e| format!("invalid web_ui_addr {value:?}: {e}"))?;
                if !addr.ip().is_loopback() {
                    return Err("web_ui_addr must be a loopback address".into());
                }
                if addr.port() == listen_addr.port() {
                    return Err("web_ui_addr must use a different port from listen_addr".into());
                }
                Ok::<_, String>(addr)
            })
            .transpose()?;

        if raw.max_file_size_bytes == 0 {
            return Err("max_file_size_bytes must be > 0".into());
        }
        if raw.max_concurrent_io == 0 {
            return Err("max_concurrent_io must be > 0".into());
        }
        if raw.max_blocking_threads == 0 {
            return Err("max_blocking_threads must be >= 1".into());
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
        let ignore = IgnoreRules::new(&raw.ignore)?;

        let mut vaults = HashMap::with_capacity(raw.vaults.len());
        let mut vault_order: Vec<(String, PathBuf, PathBuf)> = Vec::with_capacity(raw.vaults.len());

        for v in raw.vaults {
            if v.id.trim().is_empty() || v.id.chars().any(|c| c.is_control()) {
                return Err(format!("invalid vault id {:?}", v.id));
            }
            if vaults.contains_key(&v.id) {
                return Err(format!("duplicate vault id {:?}", v.id));
            }
            let max_file_size_bytes = v.max_file_size_bytes.unwrap_or(raw.max_file_size_bytes);
            if max_file_size_bytes == 0 {
                return Err(format!("vault {:?} max_file_size_bytes must be > 0", v.id));
            }
            let trash_ttl_days = v.trash_ttl_days.unwrap_or(raw.trash_ttl_days);
            let vault_ignore = if v.ignore.is_empty() {
                ignore.clone()
            } else {
                let mut combined = Vec::with_capacity(raw.ignore.len() + v.ignore.len());
                combined.extend(raw.ignore.iter().cloned());
                combined.extend(v.ignore);
                IgnoreRules::new(&combined)?
            };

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
                if paths_overlap(&root, other_root) {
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
                    ignore: vault_ignore,
                    max_file_size_bytes,
                    trash_ttl_days,
                },
            );
        }

        // Validate trash directories against all vault roots and against each other.
        for i in 0..vault_order.len() {
            let (id, root, trash) = &vault_order[i];
            let allowed_in_vault = root.join(".sync-trash");

            if path_starts_with(root, trash) {
                return Err(format!(
                    "vault {:?} trash_dir {} must not equal or contain vault root {}",
                    id,
                    trash.display(),
                    root.display()
                ));
            }
            if path_starts_with(trash, root) && !path_starts_with(trash, &allowed_in_vault) {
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
                if paths_overlap(trash, other_root) {
                    return Err(format!(
                        "vault {:?} trash_dir {} overlaps vault {:?} ({})",
                        id,
                        trash.display(),
                        other_id,
                        other_root.display()
                    ));
                }
                if paths_overlap(trash, other_trash) {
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
            if paths_overlap(&verified_db_path, root) {
                return Err(format!(
                    "db_path {} resolves to {} which overlaps vault {:?} ({})",
                    raw.db_path.display(),
                    verified_db_path.display(),
                    id,
                    root.display()
                ));
            }
            if paths_overlap(&verified_db_path, trash) {
                return Err(format!(
                    "db_path {} resolves to {} which overlaps vault {:?} trash_dir ({})",
                    raw.db_path.display(),
                    verified_db_path.display(),
                    id,
                    trash.display()
                ));
            }
        }

        Ok(Config {
            listen_addr,
            web_ui_addr,
            db_path: verified_db_path,
            max_file_size_bytes: raw.max_file_size_bytes,
            trash_ttl_days: raw.trash_ttl_days,
            max_concurrent_io: raw.max_concurrent_io,
            max_blocking_threads: raw.max_blocking_threads,
            rescan_interval_secs: raw.rescan_interval_secs,
            watcher_debounce_ms: raw.watcher_debounce_ms,
            mass_delete_threshold_percent: raw.mass_delete_threshold_percent,
            mass_delete_min_files: raw.mass_delete_min_files,
            ignore,
            vaults,
        })
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_root_only(path: &Path) -> bool {
    let mut has_normal = false;
    for comp in path.components() {
        if matches!(comp, Component::Normal(_)) {
            has_normal = true;
            break;
        }
    }
    !has_normal
}

/// Normalizes a path for prefix/overlap comparisons across canonical (`\\?\`) and normal Windows paths.
fn normalize_for_compare(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(stripped.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn path_starts_with(child: &Path, parent: &Path) -> bool {
    normalize_for_compare(child).starts_with(normalize_for_compare(parent))
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let a = normalize_for_compare(a);
    let b = normalize_for_compare(b);
    a.starts_with(&b) || b.starts_with(&a)
}

fn reject_symlink_path(vault_id: &str, path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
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

/// Validates a custom `trash_dir`: forbids `.`/`..` and symlinks/reparse points on every existing component.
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
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) => {
                cur.push(seg);
                if !hit_missing {
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if is_symlink_or_reparse(&meta) {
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
            Component::CurDir | Component::ParentDir => {
                return Err(format!(
                    "vault {:?} trash_dir {} must not contain '.' or '..' segments",
                    vault_id,
                    raw.display()
                ));
            }
        }
    }

    if is_root_only(&cur) {
        return Err(format!(
            "vault {:?} trash_dir must not be filesystem root",
            vault_id
        ));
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

    let has_prefix = matches!(components.first(), Some(Component::Prefix(_)));
    let mut cur = if raw.is_absolute() || has_prefix {
        PathBuf::new()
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
            Component::Prefix(prefix) => {
                cur = PathBuf::from(prefix.as_os_str());
                in_missing_suffix = false;
            }
            Component::RootDir => {
                // Keep any Windows drive/UNC prefix while resetting to root directory.
                if let Some(Component::Prefix(prefix)) = cur.components().next() {
                    let mut root = PathBuf::from(prefix.as_os_str());
                    root.push(Component::RootDir.as_os_str());
                    cur = root;
                } else {
                    cur = PathBuf::from(Component::RootDir.as_os_str());
                }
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
                                if is_symlink_or_reparse(&meta) {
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
        }
    }

    if is_root_only(&cur) {
        return Err(format!("invalid db_path: {}", raw.display()));
    }

    Ok(cur)
}
