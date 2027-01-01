use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, TableLike, Value};

use crate::config::Config;

pub const INIT_LISTEN_ADDR: &str = "0.0.0.0:8787";
pub const INIT_DB_PATH: &str = "./plainsync.db";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSpec {
    pub id: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_file_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trash_ttl_days: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSettings {
    pub max_file_size_bytes: Option<u64>,
    pub trash_ttl_days: Option<u64>,
    #[serde(default)]
    pub ignore: Vec<String>,
}

fn minimal_config(listen_addr: &str, web_ui_addr: Option<&str>, db_path: &Path) -> String {
    let mut doc = DocumentMut::new();
    doc["listen_addr"] = toml_edit::value(listen_addr);
    doc["db_path"] = toml_edit::value(db_path.to_string_lossy().as_ref());
    if let Some(addr) = web_ui_addr {
        doc["web_ui_addr"] = toml_edit::value(addr);
    }
    doc.to_string()
}

pub fn init(
    path: &Path,
    listen_addr: &str,
    web_ui_addr: Option<&str>,
    db_path: &Path,
    force: bool,
) -> Result<(), String> {
    let content = minimal_config(listen_addr, web_ui_addr, db_path);
    Config::parse(&content)?;
    let (path, _lock) = lock_config(path)?;
    save(&path, &content, force)
}

pub fn add_vault(path: &Path, mut vault: VaultSpec) -> Result<(), String> {
    let (path, _lock) = lock_config(path)?;
    let (content, exists) = match fs::read_to_string(&path) {
        Ok(content) => (content, true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            minimal_config(INIT_LISTEN_ADDR, None, Path::new(INIT_DB_PATH)),
            false,
        ),
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    let mut doc = parse_document(&content)?;

    vault.path = std::path::absolute(&vault.path)
        .map_err(|e| format!("invalid vault path {}: {e}", vault.path.display()))?;
    let entry = toml::to_string(&vault)
        .map_err(|e| format!("failed to serialize vault: {e}"))?
        .parse::<DocumentMut>()
        .map_err(|e| format!("failed to prepare vault entry: {e}"))?
        .into_table();
    let vaults = doc
        .entry("vaults")
        .or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
    if let Some(tables) = vaults.as_array_of_tables_mut() {
        tables.push(entry);
    } else if let Some(array) = vaults.as_array_mut() {
        array.push(entry.into_inline_table());
    } else {
        return Err("vaults must be an array of tables".into());
    }
    let content = doc.to_string();
    Config::parse(&content)?;
    save(&path, &content, exists)
}

pub fn vault_settings(path: &Path, id: &str) -> Result<VaultSettings, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    let doc = parse_document(&content)?;
    let (vaults, index) = find_vault(&doc, id)?;
    let table = vaults
        .get(index)
        .and_then(Item::as_table_like)
        .ok_or("invalid vault entry")?;
    let integer = |name| {
        table
            .get(name)
            .and_then(Item::as_integer)
            .map(|n| u64::try_from(n).map_err(|_| format!("{name} must be nonnegative")))
            .transpose()
    };
    let ignore = table
        .get("ignore")
        .and_then(Item::as_array)
        .into_iter()
        .flatten()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or("invalid ignore pattern")
        })
        .collect::<Result<_, _>>()?;
    Ok(VaultSettings {
        max_file_size_bytes: integer("max_file_size_bytes")?,
        trash_ttl_days: integer("trash_ttl_days")?,
        ignore,
    })
}

pub fn change_vault(path: &Path, id: &str, settings: Option<VaultSettings>) -> Result<(), String> {
    let (path, _lock) = lock_config(path)?;
    let content = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    let mut doc = parse_document(&content)?;
    let (_, index) = find_vault(&doc, id)?;
    let vaults = &mut doc["vaults"];

    if let Some(settings) = settings {
        let table = vaults
            .get_mut(index)
            .and_then(Item::as_table_like_mut)
            .ok_or("invalid vault entry")?;
        for (name, size) in [
            ("max_file_size_bytes", settings.max_file_size_bytes),
            ("trash_ttl_days", settings.trash_ttl_days),
        ] {
            let value = size
                .map(i64::try_from)
                .transpose()
                .map_err(|_| format!("{name} is too large"))?;
            set_setting(table, name, value.map(Value::from));
        }
        let ignore = (!settings.ignore.is_empty())
            .then(|| Value::Array(settings.ignore.into_iter().collect::<Array>()));
        set_setting(table, "ignore", ignore);
    } else if let Some(tables) = vaults.as_array_of_tables_mut() {
        tables.remove(index);
        if tables.is_empty() {
            doc.remove("vaults");
        }
    } else if let Some(array) = vaults.as_array_mut() {
        array.remove(index);
    }

    let content = doc.to_string();
    Config::parse(&content)?;
    save(&path, &content, true)
}

fn set_setting(table: &mut dyn TableLike, name: &str, value: Option<Value>) {
    if let Some(mut value) = value {
        if let Some(previous) = table.get(name).and_then(Item::as_value) {
            *value.decor_mut() = previous.decor().clone();
        }
        table.insert(name, Item::Value(value));
    } else {
        table.remove(name);
    }
}

fn find_vault<'a>(doc: &'a DocumentMut, id: &str) -> Result<(&'a Item, usize), String> {
    let found = doc.get("vaults").and_then(|vaults| {
        (0..)
            .map_while(|index| vaults.get(index).map(|vault| (index, vault)))
            .find(|(_, vault)| vault.get("id").and_then(Item::as_str) == Some(id))
            .map(|(index, _)| (vaults, index))
    });
    found.ok_or_else(|| format!("unknown vault {id:?}"))
}

fn parse_document(content: &str) -> Result<DocumentMut, String> {
    content.parse().map_err(|e: toml_edit::TomlError| {
        format!(
            "invalid TOML config at byte {}",
            e.span().map_or(0, |s| s.start)
        )
    })
}

fn lock_config(path: &Path) -> Result<(PathBuf, File), String> {
    let path = match fs::canonicalize(path) {
        Ok(path) => path,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or("config path must name a file")?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::canonicalize(parent)
                .map_err(|e| {
                    format!(
                        "failed to resolve config directory {}: {e}",
                        parent.display()
                    )
                })?
                .join(name)
        }
        Err(e) => return Err(format!("failed to resolve {}: {e}", path.display())),
    };
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    // Keep the lock next to the config so it survives replacement of the TOML inode.
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .and_then(|file| {
            file.lock()?;
            Ok(file)
        })
        .map_err(|e| format!("failed to lock config {}: {e}", path.display()))?;
    Ok((path, lock))
}

fn save(path: &Path, content: &str, replace: bool) -> Result<(), String> {
    let write = || -> io::Result<()> {
        let mut temp = NamedTempFile::new_in(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if replace {
            match fs::metadata(path) {
                Ok(meta) => temp.as_file().set_permissions(meta.permissions())?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        temp.write_all(content.as_bytes())?;
        temp.as_file().sync_all()?;
        if replace {
            temp.persist(path)?;
        } else {
            temp.persist_noclobber(path)?;
        }
        Ok(())
    };
    write().map_err(|e| format!("failed to save config {}: {e}", path.display()))
}
