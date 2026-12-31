use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::paths::{IgnoreRules, ValidatedPath};
use crate::token::hex_encode;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

pub(crate) const SNAPSHOT_PREFIX: &str = "ps-";
pub(crate) const SNAPSHOT_HEX_LEN: usize = 16;
pub(crate) const READ_RETRY_ATTEMPTS: usize = 3;

pub use imp::{DeleteUndo, PutUndo, TempFileGuard};

type LockMap = HashMap<(String, String), Weak<AsyncMutex<()>>>;

/// Serializes concurrent operations on the same `(vault_id, path_lower)` as well as
/// ancestor/descendant prefix pairs (`notes` vs `notes/a.md`) in strict top-down order.
#[derive(Default)]
pub struct PathLocks {
    inner: Mutex<LockMap>,
}

pub struct PathLockGuard {
    _guards: Vec<OwnedMutexGuard<()>>,
}

impl PathLocks {
    pub async fn lock(&self, vault_id: &str, vp: &ValidatedPath) -> PathLockGuard {
        let mutexes: Vec<Arc<AsyncMutex<()>>> = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 4096 {
                map.retain(|_, v| v.strong_count() > 0);
            }
            vp.lock_keys()
                .into_iter()
                .map(|k| {
                    let key = (vault_id.to_string(), k);
                    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                        existing
                    } else {
                        let m = Arc::new(AsyncMutex::new(()));
                        map.insert(key, Arc::downgrade(&m));
                        m
                    }
                })
                .collect()
        };

        let mut guards = Vec::with_capacity(mutexes.len());
        for m in mutexes {
            guards.push(m.lock_owned().await);
        }
        PathLockGuard { _guards: guards }
    }
}

#[derive(Debug)]
pub enum FsError {
    Symlink(String),
    Conflict(String),
    ConcurrentExternalChange,
    NotFound,
    Io(io::Error),
}

impl From<io::Error> for FsError {
    fn from(err: io::Error) -> Self {
        imp::io_error_to_fs_error(err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStatSig {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Verified disk state for mutation and conflict-reconciliation checks.
#[derive(Debug, Clone)]
pub enum DiskInspect {
    Present {
        sig: FileStatSig,
        sha256: String,
    },
    Missing,
    /// Target is a directory on disk, or an ancestor is a regular file on disk.
    ReplacedByOtherType(String),
}

/// Result of safely opening a regular file without following symlinks or reparse points.
pub enum OpenedFile {
    Present { file: fs::File, sig: FileStatSig },
    Missing,
    ReplacedByOtherType(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskEntryMeta {
    pub size: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskNodeKind {
    File(DiskEntryMeta),
    Dir,
    /// Symlink, FIFO, socket, or device node (never indexed or followed).
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskNodeSig {
    File(FileStatSig),
    Dir,
    Other,
}

#[derive(Debug, Clone)]
pub struct WalkedFile {
    pub rel_path: String,
    pub size: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Default)]
pub struct WalkResult {
    pub files: Vec<WalkedFile>,
    pub skipped_invalid: usize,
}

/// Creates a unique `.tmp` file inside `vault_root` without following symlinks.
pub fn create_temp_file(vault_root: &Path) -> Result<(tokio::fs::File, TempFileGuard), FsError> {
    imp::create_temp_file(vault_root)
}

/// Opens `rel_path` safely without following symlinks/reparse points and returns the handle and stat signature.
pub fn open_file_for_read(vault_root: &Path, rel_path: &str) -> Result<OpenedFile, FsError> {
    imp::open_file_for_read(vault_root, rel_path)
}

/// Reads the current `FileStatSig` of an already-opened file handle.
pub fn file_stat_sig(file: &fs::File) -> Result<FileStatSig, FsError> {
    imp::file_stat_sig(file)
}

/// Computes SHA-256 of an open file while verifying its stat signature stays unchanged, then rewinds to 0.
pub fn hash_open_file_checked(file: &mut fs::File) -> Result<(FileStatSig, String), FsError> {
    for _ in 0..READ_RETRY_ATTEMPTS {
        let sig_before = file_stat_sig(file)?;
        file.seek(SeekFrom::Start(0))?;
        let (sha256, read_bytes) = hash_reader(file)?;
        let sig_after = file_stat_sig(file)?;
        if sig_before == sig_after && read_bytes == sig_after.size {
            file.seek(SeekFrom::Start(0))?;
            return Ok((sig_after, sha256));
        }
    }
    Err(FsError::ConcurrentExternalChange)
}

/// Inspects `rel_path` via symlink-safe traversal and computes verified SHA-256 + stat signature.
pub fn inspect_file_state(vault_root: &Path, rel_path: &str) -> Result<DiskInspect, FsError> {
    match open_file_for_read(vault_root, rel_path)? {
        OpenedFile::Present { mut file, .. } => {
            let (sig, sha256) = hash_open_file_checked(&mut file)?;
            Ok(DiskInspect::Present { sig, sha256 })
        }
        OpenedFile::Missing => Ok(DiskInspect::Missing),
        OpenedFile::ReplacedByOtherType(reason) => Ok(DiskInspect::ReplacedByOtherType(reason)),
    }
}

/// Checks `vault_root` is an accessible directory (without following symlinks) and returns the
/// full `FileStatSig` node kind at `rel_path`, or `Ok(None)` if it does not exist.
pub fn stat_rel_path_sig_no_follow(
    vault_root: &Path,
    rel_path: &str,
) -> Result<Option<DiskNodeSig>, FsError> {
    imp::stat_rel_path_sig_no_follow(vault_root, rel_path)
}

/// Checks `vault_root` is an accessible directory (without following symlinks) and returns the
/// node kind at `rel_path`, or `Ok(None)` if it does not exist.
pub fn stat_rel_path_no_follow(
    vault_root: &Path,
    rel_path: &str,
) -> Result<Option<DiskNodeKind>, FsError> {
    Ok(
        stat_rel_path_sig_no_follow(vault_root, rel_path)?.map(|node| match node {
            DiskNodeSig::File(sig) => DiskNodeKind::File(DiskEntryMeta {
                size: sig.size,
                mtime_ns: sig.mtime_ns,
            }),
            DiskNodeSig::Dir => DiskNodeKind::Dir,
            DiskNodeSig::Other => DiskNodeKind::Other,
        }),
    )
}

/// Recursively walks `vault_root` (or `vault_root/start_rel`) without following symlinks,
/// skipping symlinks, non-regular files, empty folders, and ignored directories/files.
pub fn walk_dir_no_follow(
    vault_root: &Path,
    start_rel: Option<&str>,
    ignore: &IgnoreRules,
) -> Result<WalkResult, FsError> {
    imp::walk_dir_no_follow(vault_root, start_rel, ignore)
}

/// Atomically publishes a new file (`If-Match: none`), failing with `ConcurrentExternalChange`
/// if an external process created the target first.
pub fn commit_temp_file_create(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    use_trash: bool,
) -> Result<(i64, PutUndo), FsError> {
    imp::commit_temp_file_create(
        vault_root,
        trash_dir,
        rel_path,
        temp_guard,
        uploaded_sha256,
        use_trash,
    )
}

/// Atomically replaces `vault_root/rel_path` with the uploaded `.tmp` file, verifies the displaced
/// file against `(expected_sig, expected_sha256)`, and either archives it to `trash_dir` (`use_trash`)
/// or stages it temporarily on the same FS until `PutUndo::commit()` / `PutUndo::rollback()`.
#[allow(clippy::too_many_arguments)]
pub fn commit_temp_file_replace(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    use_trash: bool,
) -> Result<(i64, PutUndo), FsError> {
    imp::commit_temp_file_replace(
        vault_root,
        trash_dir,
        rel_path,
        temp_guard,
        uploaded_sha256,
        expected_sig,
        expected_sha256,
        use_trash,
    )
}

/// Atomically stages `vault_root/rel_path`, verifies SHA-256 against `expected_sha256`,
/// and either archives it to `trash_dir` (`use_trash`) or holds it in a temp name until
/// `DeleteUndo::commit()` / `DeleteUndo::rollback()`.
pub fn delete_to_trash_checked(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    use_trash: bool,
) -> Result<DeleteUndo, FsError> {
    imp::delete_to_trash_checked(
        vault_root,
        trash_dir,
        rel_path,
        expected_sig,
        expected_sha256,
        use_trash,
    )
}

/// Removes expired snapshot directories (`ps-<unix_ts>-<16hex>`) inside `trash_dir`
/// and prunes empty subdirectories inside active `ps-*` snapshots without ever following
/// symlinks or touching non-snapshot files/folders.
pub fn cleanup_expired_trash(
    vault_root: &Path,
    trash_dir: &Path,
    ttl_days: u64,
) -> Result<usize, FsError> {
    imp::cleanup_expired_trash(vault_root, trash_dir, ttl_days)
}

/// Strict snapshot directory format: `ps-<10+ digit unix_ts>-<16 lowercase hex chars>`.
pub fn parse_snapshot_timestamp(name: &str) -> Option<u64> {
    let rest = name.strip_prefix(SNAPSHOT_PREFIX)?;
    let (ts_part, hex_part) = rest.split_once('-')?;
    if ts_part.len() < 10 || !ts_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if hex_part.len() != SNAPSHOT_HEX_LEN
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let ts = ts_part.parse::<u64>().ok()?;
    if ts < 1_000_000_000 {
        return None;
    }
    Some(ts)
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn hash_reader(reader: &mut impl Read) -> Result<(String, u64), FsError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex_encode(&hasher.finalize()), total))
}
