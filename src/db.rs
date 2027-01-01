use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::paths::ValidatedPath;
use crate::token::new_uuid_v4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub seq: i64,
    pub hash: Option<String>,
    pub size: u64,
    pub mtime_ns: i64,
    pub deleted: bool,
}

#[derive(Debug, Clone)]
pub struct LiveEntry {
    pub path: String,
    pub size: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone)]
pub struct VaultInfo {
    pub vault_id: String,
    pub vault_uuid: String,
    pub seq: i64,
}

pub struct DeviceToken {
    pub vault_id: String,
    pub name: String,
    pub token_sha256: [u8; 32],
}

pub struct DeviceTokensSnapshot {
    pub check_seq: u64,
    pub version: (i64, u64),
    pub tokens: Vec<DeviceToken>,
}

#[derive(Debug, Clone)]
pub struct ChangesPage {
    pub entries: Vec<Entry>,
    pub next_seq: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictKind {
    CaseCollision(String),
    DirCaseCollision {
        existing_path: String,
        conflict_dir: String,
        canonical_dir: String,
    },
    PrefixConflict(String),
}

impl ConflictKind {
    pub fn path(&self) -> &str {
        match self {
            ConflictKind::CaseCollision(p)
            | ConflictKind::DirCaseCollision {
                existing_path: p, ..
            }
            | ConflictKind::PrefixConflict(p) => p,
        }
    }
}

pub struct WriteTx<'a> {
    tx: Transaction<'a>,
    seq_watchers: &'a Mutex<HashMap<String, watch::Sender<i64>>>,
    pending_seqs: RefCell<HashMap<String, i64>>,
}

impl WriteTx<'_> {
    fn record_seq(&self, vault_id: &str, seq: i64) {
        let mut pending = self.pending_seqs.borrow_mut();
        pending
            .entry(vault_id.to_string())
            .and_modify(|cur| {
                if seq > *cur {
                    *cur = seq;
                }
            })
            .or_insert(seq);
    }
    pub fn get_entry(&self, vault_id: &str, path: &str) -> Result<Option<Entry>, String> {
        query_entry(&self.tx, vault_id, path)
    }

    pub fn list_conflicts(
        &self,
        vault_id: &str,
        vp: &ValidatedPath,
    ) -> Result<Vec<ConflictKind>, String> {
        list_conflicts_on_conn(&self.tx, vault_id, vp)
    }

    pub fn list_live_paths(&self, vault_id: &str) -> Result<Vec<String>, String> {
        list_live_paths_on_conn(&self.tx, vault_id)
    }

    pub fn is_delete_blocked(&self, vault_id: &str, path: &str) -> Result<bool, String> {
        let hit: Option<i64> = self
            .tx
            .query_row(
                "SELECT 1 FROM blocked_deletes WHERE vault_id = ?1 AND path = ?2",
                params![vault_id, path],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query blocked_deletes failed: {e}"))?;
        Ok(hit.is_some())
    }

    pub fn insert_blocked_deletes(&self, vault_id: &str, paths: &[String]) -> Result<(), String> {
        insert_blocked_deletes_on_conn(&self.tx, vault_id, paths)
    }

    pub fn clear_blocked_delete(&self, vault_id: &str, path: &str) -> Result<bool, String> {
        let n = self
            .tx
            .execute(
                "DELETE FROM blocked_deletes WHERE vault_id = ?1 AND path = ?2",
                params![vault_id, path],
            )
            .map_err(|e| format!("delete blocked_deletes failed: {e}"))?;
        Ok(n > 0)
    }

    pub fn clear_blocked_deletes(&self, vault_id: &str, paths: &[String]) -> Result<(), String> {
        clear_blocked_deletes_on_conn(&self.tx, vault_id, paths)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_put(
        &self,
        vault_id: &str,
        vp: &ValidatedPath,
        hash: &str,
        size: u64,
        mtime_ns: i64,
        updated_by: &str,
        updated_at: i64,
    ) -> Result<Entry, String> {
        let entry = write_put_in_tx(
            &self.tx, vault_id, vp, hash, size, mtime_ns, updated_by, updated_at,
        )?;
        self.record_seq(vault_id, entry.seq);
        Ok(entry)
    }

    pub fn write_delete(
        &self,
        vault_id: &str,
        vp: &ValidatedPath,
        updated_by: &str,
        updated_at: i64,
    ) -> Result<Entry, String> {
        let entry = write_delete_in_tx(&self.tx, vault_id, vp, updated_by, updated_at)?;
        self.record_seq(vault_id, entry.seq);
        Ok(entry)
    }

    /// Updates cached `mtime_ns` for an unchanged live entry without incrementing `seq`.
    pub fn update_mtime_without_seq(
        &self,
        vault_id: &str,
        path: &str,
        mtime_ns: i64,
    ) -> Result<(), String> {
        self.tx
            .execute(
                "UPDATE entries
                 SET mtime_ns = ?3
                 WHERE vault_id = ?1 AND path = ?2 AND deleted = 0",
                params![vault_id, path, mtime_ns],
            )
            .map_err(|e| format!("update mtime_ns failed: {e}"))?;
        Ok(())
    }

    pub fn commit(self) -> Result<(), String> {
        self.tx
            .commit()
            .map_err(|e| format!("commit tx failed: {e}"))?;
        let updates = self.pending_seqs.into_inner();
        if !updates.is_empty() {
            let mut watchers = self.seq_watchers.lock().unwrap_or_else(|e| e.into_inner());
            for (vault_id, seq) in updates {
                publish_seq(&mut watchers, &vault_id, seq);
            }
        }
        Ok(())
    }
}

fn publish_seq(watchers: &mut HashMap<String, watch::Sender<i64>>, vault_id: &str, seq: i64) {
    if let Some(tx) = watchers.get(vault_id) {
        tx.send_if_modified(|cur| {
            if seq > *cur {
                *cur = seq;
                true
            } else {
                false
            }
        });
    } else {
        let (tx, _rx) = watch::channel(seq);
        watchers.insert(vault_id.to_string(), tx);
    }
}

pub struct Database {
    conn: Mutex<Connection>,
    seq_watchers: Mutex<HashMap<String, watch::Sender<i64>>>,
    local_token_epoch: AtomicU64,
    token_check_seq: AtomicU64,
}

impl Database {
    pub fn device_counts(path: &Path) -> Result<HashMap<String, i64>, String> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("failed to open SQLite database {}: {e}", path.display()))?;
        let query = || -> rusqlite::Result<_> {
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            let mut stmt =
                conn.prepare("SELECT vault_id, COUNT(*) FROM device_tokens GROUP BY vault_id")?;
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        };
        query().map_err(|e| format!("failed to count devices: {e}"))
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(format!("db_path {} must not be a symlink", path.display()));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create database directory {}: {e}",
                    parent.display()
                )
            })?;
        }

        let conn = Connection::open(path)
            .map_err(|e| format!("failed to open SQLite database {}: {e}", path.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS vault_meta (
                 vault_id TEXT PRIMARY KEY,
                 vault_uuid TEXT NOT NULL,
                 next_seq INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS device_tokens (
                 vault_id TEXT NOT NULL REFERENCES vault_meta(vault_id),
                 name TEXT NOT NULL,
                 token_sha256 BLOB NOT NULL UNIQUE CHECK(length(token_sha256) = 32),
                 PRIMARY KEY (vault_id, name)
             );

             CREATE TABLE IF NOT EXISTS entries (
                 vault_id TEXT NOT NULL,
                 path TEXT NOT NULL,
                 path_lower TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 hash TEXT,
                 size INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 deleted INTEGER NOT NULL,
                 updated_by TEXT,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (vault_id, path)
             );

             CREATE INDEX IF NOT EXISTS idx_entries_seq
                 ON entries (vault_id, seq);

             CREATE UNIQUE INDEX IF NOT EXISTS idx_entries_live_lower
                 ON entries (vault_id, path_lower)
                 WHERE deleted = 0;

             CREATE TABLE IF NOT EXISTS blocked_deletes (
                 vault_id TEXT NOT NULL,
                 path TEXT NOT NULL,
                 PRIMARY KEY (vault_id, path)
             );",
        )
        .map_err(|e| format!("failed to initialize SQLite schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
            seq_watchers: Mutex::new(HashMap::new()),
            local_token_epoch: AtomicU64::new(0),
            token_check_seq: AtomicU64::new(0),
        })
    }

    pub fn device_tokens(&self) -> Result<Vec<DeviceToken>, String> {
        let conn = self.lock_conn();
        query_device_tokens(&conn)
    }

    /// Reads current SQLite `PRAGMA data_version` + local token epoch and all device tokens.
    pub fn device_tokens_versioned(&self) -> Result<DeviceTokensSnapshot, String> {
        let conn = self.lock_conn();
        let data_version: i64 = conn
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(|e| format!("failed to query PRAGMA data_version: {e}"))?;
        let local_epoch = self.local_token_epoch.load(Ordering::Acquire);
        let tokens = query_device_tokens(&conn)?;
        let check_seq = self.token_check_seq.fetch_add(1, Ordering::AcqRel) + 1;
        Ok(DeviceTokensSnapshot {
            check_seq,
            version: (data_version, local_epoch),
            tokens,
        })
    }

    /// Checks `PRAGMA data_version` (cross-connection changes) and local token epoch (same-connection
    /// changes) on one locked SQLite connection; reloads device tokens only when the version changed.
    pub fn device_tokens_if_changed(
        &self,
        last_version: (i64, u64),
    ) -> Result<Option<DeviceTokensSnapshot>, String> {
        let conn = self.lock_conn();
        let data_version: i64 = conn
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(|e| format!("failed to query PRAGMA data_version: {e}"))?;
        let local_epoch = self.local_token_epoch.load(Ordering::Acquire);
        let version = (data_version, local_epoch);
        if version == last_version {
            return Ok(None);
        }
        let tokens = query_device_tokens(&conn)?;
        let check_seq = self.token_check_seq.fetch_add(1, Ordering::AcqRel) + 1;
        Ok(Some(DeviceTokensSnapshot {
            check_seq,
            version,
            tokens,
        }))
    }

    pub fn add_device_token(&self, vault: &str, name: &str, hash: &[u8; 32]) -> Result<(), String> {
        let inserted = self
            .lock_conn()
            .execute(
                "INSERT INTO device_tokens (vault_id, name, token_sha256) VALUES (?1, ?2, ?3)
             ON CONFLICT(vault_id, name) DO NOTHING",
                params![vault, name, hash.as_slice()],
            )
            .map_err(|e| format!("failed to register device token: {e}"))?;
        if inserted == 0 {
            return Err(format!(
                "device {name:?} in vault {vault:?} already has a token; revoke it first"
            ));
        }
        self.local_token_epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub fn remove_device_token(
        &self,
        vault: &str,
        name: &str,
        hash: Option<&[u8; 32]>,
    ) -> Result<bool, String> {
        let removed = self
            .lock_conn()
            .execute(
                "DELETE FROM device_tokens WHERE vault_id = ?1 AND name = ?2
                 AND (?3 IS NULL OR token_sha256 = ?3)",
                params![vault, name, hash.map(|value| value.as_slice())],
            )
            .map(|count| count != 0)
            .map_err(|e| format!("failed to revoke device token: {e}"))?;
        if removed {
            self.local_token_epoch.fetch_add(1, Ordering::Release);
        }
        Ok(removed)
    }

    pub fn subscribe_seq(&self, vault_id: &str) -> Result<watch::Receiver<i64>, String> {
        {
            let watchers = self.seq_watchers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = watchers.get(vault_id) {
                return Ok(tx.subscribe());
            }
        }
        let seq = self.vault_info(vault_id)?.seq;
        let mut watchers = self.seq_watchers.lock().unwrap_or_else(|e| e.into_inner());
        let tx = watchers
            .entry(vault_id.to_string())
            .or_insert_with(|| watch::channel(seq).0);
        Ok(tx.subscribe())
    }

    pub fn ensure_vault(&self, vault_id: &str) -> Result<VaultInfo, String> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin tx failed: {e}"))?;

        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT vault_uuid, next_seq FROM vault_meta WHERE vault_id = ?1",
                params![vault_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("query vault_meta failed: {e}"))?;

        let (vault_uuid, next_seq) = match existing {
            Some(v) => v,
            None => {
                let uuid = new_uuid_v4()?;
                // next_seq holds the next sequence number to allocate (starts at 1 -> current seq 0).
                tx.execute(
                    "INSERT INTO vault_meta (vault_id, vault_uuid, next_seq) VALUES (?1, ?2, 1)",
                    params![vault_id, uuid],
                )
                .map_err(|e| format!("insert vault_meta failed: {e}"))?;
                (uuid, 1)
            }
        };

        tx.commit().map_err(|e| format!("commit tx failed: {e}"))?;
        let seq = (next_seq - 1).max(0);
        {
            let mut watchers = self.seq_watchers.lock().unwrap_or_else(|e| e.into_inner());
            publish_seq(&mut watchers, vault_id, seq);
        }
        Ok(VaultInfo {
            vault_id: vault_id.to_string(),
            vault_uuid,
            seq,
        })
    }

    pub fn vault_info(&self, vault_id: &str) -> Result<VaultInfo, String> {
        let conn = self.lock_conn();
        let (vault_uuid, next_seq): (String, i64) = conn
            .query_row(
                "SELECT vault_uuid, next_seq FROM vault_meta WHERE vault_id = ?1",
                params![vault_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| format!("failed to read vault_meta for {vault_id:?}: {e}"))?;
        Ok(VaultInfo {
            vault_id: vault_id.to_string(),
            vault_uuid,
            seq: (next_seq - 1).max(0),
        })
    }

    pub fn get_entry(&self, vault_id: &str, path: &str) -> Result<Option<Entry>, String> {
        let conn = self.lock_conn();
        query_entry(&conn, vault_id, path)
    }

    pub fn list_live_entries(&self, vault_id: &str) -> Result<Vec<LiveEntry>, String> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT path, size, mtime_ns
                 FROM entries
                 WHERE vault_id = ?1 AND deleted = 0
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare live entries query failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id], |row| {
                let size_i64: i64 = row.get(1)?;
                Ok(LiveEntry {
                    path: row.get(0)?,
                    size: size_i64.max(0) as u64,
                    mtime_ns: row.get(2)?,
                })
            })
            .map_err(|e| format!("execute live entries query failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("read live entry row failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn count_live_entries(&self, vault_id: &str) -> Result<usize, String> {
        let conn = self.lock_conn();
        count_live_entries_on_conn(&conn, vault_id)
    }

    pub fn list_blocked_deletes(&self, vault_id: &str) -> Result<Vec<String>, String> {
        let conn = self.lock_conn();
        list_blocked_deletes_on_conn(&conn, vault_id)
    }

    pub fn insert_blocked_deletes(&self, vault_id: &str, paths: &[String]) -> Result<(), String> {
        if paths.is_empty() {
            return Ok(());
        }
        self.with_immediate_tx(|tx| {
            tx.insert_blocked_deletes(vault_id, paths)?;
            tx.commit()
        })?
    }

    pub fn clear_blocked_deletes(&self, vault_id: &str, paths: &[String]) -> Result<(), String> {
        if paths.is_empty() {
            return Ok(());
        }
        self.with_immediate_tx(|tx| {
            tx.clear_blocked_deletes(vault_id, paths)?;
            tx.commit()
        })?
    }

    /// Returns all live entry paths matching `prefix_lower` exactly or residing under `prefix_lower/`.
    pub fn list_live_paths_under_prefix(
        &self,
        vault_id: &str,
        prefix_lower: &str,
    ) -> Result<Vec<String>, String> {
        let conn = self.lock_conn();
        let lower_bound = format!("{prefix_lower}/");
        let upper_bound = format!("{prefix_lower}0");
        let mut stmt = conn
            .prepare(
                "SELECT path FROM entries
                 WHERE vault_id = ?1 AND deleted = 0
                   AND (path_lower = ?2 OR (path_lower >= ?3 AND path_lower < ?4))
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare prefix query failed: {e}"))?;
        let rows = stmt
            .query_map(
                params![vault_id, prefix_lower, lower_bound, upper_bound],
                |row| row.get::<_, String>(0),
            )
            .map_err(|e| format!("execute prefix query failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("read prefix row failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_changes(
        &self,
        vault_id: &str,
        since: i64,
        limit: usize,
    ) -> Result<ChangesPage, String> {
        let conn = self.lock_conn();
        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let mut stmt = conn
            .prepare(
                "SELECT path, seq, hash, size, mtime_ns, deleted
                 FROM entries
                 WHERE vault_id = ?1 AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )
            .map_err(|e| format!("prepare changes query failed: {e}"))?;

        let rows = stmt
            .query_map(params![vault_id, since, fetch_limit], row_to_entry)
            .map_err(|e| format!("execute changes query failed: {e}"))?;

        let mut entries = Vec::with_capacity(limit.min(1024));
        for row in rows {
            entries.push(row.map_err(|e| format!("read changes row failed: {e}"))?);
        }

        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_seq = entries.last().map(|e| e.seq).unwrap_or(since);

        Ok(ChangesPage {
            entries,
            next_seq,
            has_more,
        })
    }

    /// Runs `f` inside a SQLite `BEGIN IMMEDIATE` write transaction.
    /// The caller explicitly calls `tx.commit()`; dropping `tx` rolls back automatically.
    pub fn with_immediate_tx<T>(&self, f: impl FnOnce(WriteTx<'_>) -> T) -> Result<T, String> {
        let mut conn = self.lock_conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin immediate tx failed: {e}"))?;
        Ok(f(WriteTx {
            tx,
            seq_watchers: &self.seq_watchers,
            pending_seqs: RefCell::new(HashMap::new()),
        }))
    }

    pub fn checkpoint_truncate(&self) -> Result<(i64, i64, i64), String> {
        let conn = self.lock_conn();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .map_err(|e| format!("wal_checkpoint(TRUNCATE) failed: {e}"))
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn query_device_tokens(conn: &Connection) -> Result<Vec<DeviceToken>, String> {
    let mut statement = conn
        .prepare("SELECT vault_id, name, token_sha256 FROM device_tokens")
        .map_err(|e| format!("failed to query device tokens: {e}"))?;
    statement
        .query_map([], |row| {
            Ok(DeviceToken {
                vault_id: row.get(0)?,
                name: row.get(1)?,
                token_sha256: row.get(2)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(|e| format!("failed to read device tokens: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn write_put_in_tx(
    tx: &Transaction<'_>,
    vault_id: &str,
    vp: &ValidatedPath,
    hash: &str,
    size: u64,
    mtime_ns: i64,
    updated_by: &str,
    updated_at: i64,
) -> Result<Entry, String> {
    let seq = allocate_seq(tx, vault_id)?;
    let size_i64 = i64::try_from(size).map_err(|_| "file size exceeds i64".to_string())?;

    tx.execute(
        "INSERT INTO entries (
             vault_id, path, path_lower, seq, hash, size, mtime_ns, deleted, updated_by, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
         ON CONFLICT(vault_id, path) DO UPDATE SET
             path_lower = excluded.path_lower,
             seq = excluded.seq,
             hash = excluded.hash,
             size = excluded.size,
             mtime_ns = excluded.mtime_ns,
             deleted = 0,
             updated_by = excluded.updated_by,
             updated_at = excluded.updated_at",
        params![
            vault_id,
            vp.path,
            vp.path_lower,
            seq,
            hash,
            size_i64,
            mtime_ns,
            updated_by,
            updated_at,
        ],
    )
    .map_err(|e| format!("upsert entry failed: {e}"))?;

    tx.execute(
        "DELETE FROM blocked_deletes WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, vp.path],
    )
    .map_err(|e| format!("clear blocked_deletes on put failed: {e}"))?;

    Ok(Entry {
        path: vp.path.clone(),
        seq,
        hash: Some(hash.to_string()),
        size,
        mtime_ns,
        deleted: false,
    })
}

fn write_delete_in_tx(
    tx: &Transaction<'_>,
    vault_id: &str,
    vp: &ValidatedPath,
    updated_by: &str,
    updated_at: i64,
) -> Result<Entry, String> {
    let seq = allocate_seq(tx, vault_id)?;
    tx.execute(
        "UPDATE entries
         SET seq = ?3, hash = NULL, size = 0, mtime_ns = 0, deleted = 1, updated_by = ?4, updated_at = ?5
         WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, vp.path, seq, updated_by, updated_at],
    )
    .map_err(|e| format!("update tombstone failed: {e}"))?;

    tx.execute(
        "DELETE FROM blocked_deletes WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, vp.path],
    )
    .map_err(|e| format!("clear blocked_deletes on delete failed: {e}"))?;

    Ok(Entry {
        path: vp.path.clone(),
        seq,
        hash: None,
        size: 0,
        mtime_ns: 0,
        deleted: true,
    })
}

fn allocate_seq(tx: &Transaction<'_>, vault_id: &str) -> Result<i64, String> {
    let seq: i64 = tx
        .query_row(
            "SELECT next_seq FROM vault_meta WHERE vault_id = ?1",
            params![vault_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("read next_seq failed: {e}"))?;
    tx.execute(
        "UPDATE vault_meta SET next_seq = ?2 WHERE vault_id = ?1",
        params![vault_id, seq + 1],
    )
    .map_err(|e| format!("increment next_seq failed: {e}"))?;
    Ok(seq)
}

fn query_entry(conn: &Connection, vault_id: &str, path: &str) -> Result<Option<Entry>, String> {
    conn.query_row(
        "SELECT path, seq, hash, size, mtime_ns, deleted
         FROM entries
         WHERE vault_id = ?1 AND path = ?2",
        params![vault_id, path],
        row_to_entry,
    )
    .optional()
    .map_err(|e| format!("query entry failed: {e}"))
}

fn list_live_paths_on_conn(conn: &Connection, vault_id: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare("SELECT path FROM entries WHERE vault_id = ?1 AND deleted = 0 ORDER BY path ASC")
        .map_err(|e| format!("prepare live paths query failed: {e}"))?;
    let rows = stmt
        .query_map(params![vault_id], |row| row.get::<_, String>(0))
        .map_err(|e| format!("execute live paths query failed: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("read live path row failed: {e}"))?);
    }
    Ok(out)
}

fn count_live_entries_on_conn(conn: &Connection, vault_id: &str) -> Result<usize, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM entries WHERE vault_id = ?1 AND deleted = 0",
            params![vault_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("count live entries failed: {e}"))?;
    Ok(usize::try_from(count.max(0)).unwrap_or(0))
}

fn list_blocked_deletes_on_conn(conn: &Connection, vault_id: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT b.path
             FROM blocked_deletes b
             JOIN entries e ON e.vault_id = b.vault_id AND e.path = b.path AND e.deleted = 0
             WHERE b.vault_id = ?1
             ORDER BY b.path ASC",
        )
        .map_err(|e| format!("prepare blocked_deletes query failed: {e}"))?;
    let rows = stmt
        .query_map(params![vault_id], |row| row.get::<_, String>(0))
        .map_err(|e| format!("execute blocked_deletes query failed: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("read blocked_deletes row failed: {e}"))?);
    }
    Ok(out)
}

fn insert_blocked_deletes_on_conn(
    conn: &Connection,
    vault_id: &str,
    paths: &[String],
) -> Result<(), String> {
    let mut stmt = conn
        .prepare("INSERT OR IGNORE INTO blocked_deletes (vault_id, path) VALUES (?1, ?2)")
        .map_err(|e| format!("prepare insert blocked_deletes failed: {e}"))?;
    for path in paths {
        stmt.execute(params![vault_id, path])
            .map_err(|e| format!("insert blocked_deletes failed: {e}"))?;
    }
    Ok(())
}

fn clear_blocked_deletes_on_conn(
    conn: &Connection,
    vault_id: &str,
    paths: &[String],
) -> Result<(), String> {
    let mut stmt = conn
        .prepare("DELETE FROM blocked_deletes WHERE vault_id = ?1 AND path = ?2")
        .map_err(|e| format!("prepare clear blocked_deletes failed: {e}"))?;
    for path in paths {
        stmt.execute(params![vault_id, path])
            .map_err(|e| format!("clear blocked_deletes failed: {e}"))?;
    }
    Ok(())
}

fn dir_prefix_n(path: &str, depth: usize) -> Option<&str> {
    let mut seen = 0;
    for (idx, ch) in path.char_indices() {
        if ch == '/' {
            seen += 1;
            if seen == depth {
                return Some(&path[..idx]);
            }
        }
    }
    None
}

fn list_conflicts_on_conn(
    conn: &Connection,
    vault_id: &str,
    vp: &ValidatedPath,
) -> Result<Vec<ConflictKind>, String> {
    let mut out = Vec::new();
    let mut seen_paths = HashSet::new();

    // 1. Active case collisions: same path_lower, different exact path.
    {
        let mut stmt = conn
            .prepare(
                "SELECT path FROM entries
                 WHERE vault_id = ?1 AND path_lower = ?2 AND deleted = 0 AND path != ?3
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare case conflicts query failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id, vp.path_lower, vp.path], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| format!("execute case conflicts query failed: {e}"))?;
        for row in rows {
            let p = row.map_err(|e| format!("read case conflict row failed: {e}"))?;
            if seen_paths.insert(p.clone()) {
                out.push(ConflictKind::CaseCollision(p));
            }
        }
    }

    // 2. Ancestors that are active files (e.g. "notes" exists, target is "notes/a.md").
    let ancestors = vp.ancestor_prefixes();
    for &(_, ancestor_lower) in &ancestors {
        let mut stmt = conn
            .prepare(
                "SELECT path FROM entries
                 WHERE vault_id = ?1 AND path_lower = ?2 AND deleted = 0
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare ancestor conflicts query failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id, ancestor_lower], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| format!("execute ancestor conflicts query failed: {e}"))?;
        for row in rows {
            let p = row.map_err(|e| format!("read ancestor conflict row failed: {e}"))?;
            if seen_paths.insert(p.clone()) {
                out.push(ConflictKind::PrefixConflict(p));
            }
        }
    }

    // 3. Descendants under target prefix (e.g. "notes/a.md" exists, target is "notes").
    {
        let lower_bound = format!("{}/", vp.path_lower);
        let upper_bound = format!("{}0", vp.path_lower);
        let mut stmt = conn
            .prepare(
                "SELECT path FROM entries
                 WHERE vault_id = ?1 AND deleted = 0 AND path_lower >= ?2 AND path_lower < ?3
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare descendant conflicts query failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id, lower_bound, upper_bound], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| format!("execute descendant conflicts query failed: {e}"))?;
        for row in rows {
            let p = row.map_err(|e| format!("read descendant conflict row failed: {e}"))?;
            if seen_paths.insert(p.clone()) {
                out.push(ConflictKind::PrefixConflict(p));
            }
        }
    }

    // 4. Parent directory case collisions (e.g. "Документы/a.md" exists, target is "документы/b.md").
    for (idx, &(dir_exact, dir_lower)) in ancestors.iter().enumerate() {
        let depth = idx + 1;
        let lower_min = format!("{dir_lower}/");
        let lower_max = format!("{dir_lower}0");
        let exact_min = format!("{dir_exact}/");
        let exact_max = format!("{dir_exact}0");

        let mut stmt = conn
            .prepare(
                "SELECT path FROM entries
                 WHERE vault_id = ?1 AND deleted = 0
                   AND path_lower >= ?2 AND path_lower < ?3
                   AND NOT (path >= ?4 AND path < ?5)
                 ORDER BY path ASC",
            )
            .map_err(|e| format!("prepare dir case conflicts query failed: {e}"))?;
        let rows = stmt
            .query_map(
                params![vault_id, lower_min, lower_max, exact_min, exact_max],
                |row| row.get::<_, String>(0),
            )
            .map_err(|e| format!("execute dir case conflicts query failed: {e}"))?;
        for row in rows {
            let p = row.map_err(|e| format!("read dir case conflict row failed: {e}"))?;
            if seen_paths.insert(p.clone()) {
                let canonical_dir = dir_prefix_n(&p, depth).unwrap_or(&p).to_string();
                out.push(ConflictKind::DirCaseCollision {
                    existing_path: p,
                    conflict_dir: dir_exact.to_string(),
                    canonical_dir,
                });
            }
        }
    }

    Ok(out)
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    let size_i64: i64 = row.get(3)?;
    let deleted_int: i64 = row.get(5)?;
    Ok(Entry {
        path: row.get(0)?,
        seq: row.get(1)?,
        hash: row.get(2)?,
        size: size_i64.max(0) as u64,
        mtime_ns: row.get(4)?,
        deleted: deleted_int != 0,
    })
}
