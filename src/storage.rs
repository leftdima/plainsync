use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use unicode_normalization::UnicodeNormalization;

use crate::paths::{IgnoreRules, MAX_PATH_BYTES, ValidatedPath};
use crate::token::{hex_encode, random_bytes};

const SNAPSHOT_PREFIX: &str = "ps-";
const SNAPSHOT_HEX_LEN: usize = 16;
const READ_RETRY_ATTEMPTS: usize = 3;

/// Files up to this size are snapshotted directly into memory on GET; larger files spill
/// into a private immediately-unlinked file so concurrent in-place edits cannot mismatch ETag.
pub const INLINE_SNAPSHOT_MAX_BYTES: usize = 256 * 1024;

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

/// Removes the temporary file automatically via dirfd unless disarmed after atomic commit.
pub struct TempFileGuard {
    vault_fd: OwnedFd,
    tmp_name: Option<String>,
}

impl TempFileGuard {
    pub fn tmp_name(&self) -> &str {
        self.tmp_name
            .as_deref()
            .expect("temp file already disarmed")
    }

    pub fn disarm(&mut self) {
        self.tmp_name = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(name) = self.tmp_name.take()
            && let Ok(c_name) = to_cstr(&name)
        {
            let _ = unlinkat_raw(self.vault_fd.as_raw_fd(), &c_name, 0);
        }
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
        match err.raw_os_error() {
            Some(libc::ELOOP) => FsError::Symlink("symlink is not allowed".into()),
            Some(libc::ENOTDIR) | Some(libc::EISDIR) => {
                FsError::Conflict(format!("path conflicts with file or directory: {err}"))
            }
            Some(libc::ENOENT) => FsError::NotFound,
            _ if err.kind() == io::ErrorKind::NotFound => FsError::NotFound,
            _ => FsError::Io(err),
        }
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

/// Immutable response payload isolated from concurrent in-place edits to the vault file.
pub enum SnapshotPayload {
    InMemory(Vec<u8>),
    UnlinkedFile(fs::File),
}

pub enum DiskReadSnapshot {
    Present {
        payload: SnapshotPayload,
        size: u64,
        mtime_ns: i64,
        sha256: String,
    },
    Missing,
    ReplacedByOtherType(String),
}

#[derive(Debug, Clone)]
pub struct TrashBackup {
    snapshot_name: String,
    rel_path: String,
}

/// Reverts a filesystem PUT swap if the subsequent SQLite write or commit fails,
/// never deleting or overwriting a file concurrently modified or replaced by an external editor.
pub struct PutUndo {
    vault_root: PathBuf,
    trash_dir: PathBuf,
    rel_path: String,
    created_sig: FileStatSig,
    created_sha256: String,
    backup: Option<TrashBackup>,
}

impl PutUndo {
    pub fn rollback(self) -> Result<(), FsError> {
        let vault_fd = open_dir_no_follow(&self.vault_root)?;
        match self.backup {
            Some(backup) => rollback_put_overwrite(
                &vault_fd,
                &self.vault_root,
                &self.trash_dir,
                &self.rel_path,
                &self.created_sig,
                &self.created_sha256,
                &backup,
            ),
            None => rollback_put_create(
                &vault_fd,
                &self.vault_root,
                &self.trash_dir,
                &self.rel_path,
                &self.created_sig,
                &self.created_sha256,
            ),
        }
    }
}

/// Reverts a filesystem DELETE move to trash if the subsequent SQLite write or commit fails,
/// never overwriting a newly created external file at the original path.
pub struct DeleteUndo {
    vault_root: PathBuf,
    trash_dir: PathBuf,
    backup: Option<TrashBackup>,
}

impl DeleteUndo {
    pub fn rollback(self) -> Result<(), FsError> {
        if let Some(backup) = self.backup {
            let vault_fd = open_dir_no_follow(&self.vault_root)?;
            restore_from_trash_noreplace(&vault_fd, &self.vault_root, &self.trash_dir, &backup)?;
        }
        Ok(())
    }
}

/// Creates a unique `.tmp` file inside `vault_root` using `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW)`.
pub fn create_temp_file(vault_root: &Path) -> Result<(tokio::fs::File, TempFileGuard), FsError> {
    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let tmp_name = format!(".plainsync-{suffix}.tmp");
    let c_name = to_cstr(&tmp_name)?;
    let vault_fd = open_dir_no_follow(vault_root)?;

    let fd = openat_raw(
        vault_fd.as_raw_fd(),
        &c_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o644,
    )?;

    // Ensure consistent 0644 permissions regardless of process umask.
    let rc = unsafe { libc::fchmod(fd.as_raw_fd(), 0o644) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        let _ = unlinkat_raw(vault_fd.as_raw_fd(), &c_name, 0);
        return Err(FsError::from(err));
    }

    let std_file = fs::File::from(fd);
    let guard = TempFileGuard {
        vault_fd,
        tmp_name: Some(tmp_name),
    };
    Ok((tokio::fs::File::from_std(std_file), guard))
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

/// Checks `vault_root` is an accessible directory (without following symlinks) and returns the
/// full `FileStatSig` node kind at `rel_path`, or `Ok(None)` if it does not exist.
pub fn stat_rel_path_sig_no_follow(
    vault_root: &Path,
    rel_path: &str,
) -> Result<Option<DiskNodeSig>, FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) | Err(FsError::Conflict(_)) => return Ok(None),
        Err(FsError::Symlink(_)) => return Ok(Some(DiskNodeSig::Other)),
        Err(e) => return Err(e),
    };

    let st = match fstatat_no_follow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };

    Ok(Some(match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => DiskNodeSig::File(stat_sig(&st)),
        libc::S_IFDIR => DiskNodeSig::Dir,
        _ => DiskNodeSig::Other,
    }))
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

/// Recursively walks `vault_root` (or `vault_root/start_rel`) using dirfd + `O_NOFOLLOW`,
/// skipping symlinks, non-regular files, empty folders, and ignored directories/files.
pub fn walk_dir_no_follow(
    vault_root: &Path,
    start_rel: Option<&str>,
    ignore: &IgnoreRules,
) -> Result<WalkResult, FsError> {
    let mut dir_fd = open_dir_no_follow(vault_root)?;
    let start_prefix = match start_rel {
        Some(rel) if !rel.is_empty() => {
            for seg in rel.split('/') {
                let c_seg = to_cstr(seg)?;
                dir_fd = openat_dir_no_follow(dir_fd.as_raw_fd(), &c_seg)?;
            }
            rel
        }
        _ => "",
    };

    let mut result = WalkResult::default();
    walk_recursive(dir_fd.as_raw_fd(), start_prefix, ignore, &mut result);
    Ok(result)
}

fn walk_recursive(dir_fd: libc::c_int, prefix: &str, ignore: &IgnoreRules, out: &mut WalkResult) {
    let mut names = match read_dir_names_at(dir_fd) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(dir = prefix, error = ?e, "failed to read directory during scan; skipping");
            return;
        }
    };
    names.sort();

    for name in names {
        let Ok(name_str) = name.to_str() else {
            tracing::warn!(parent = prefix, name = ?name, "skipping non-UTF-8 entry on disk");
            out.skipped_invalid += 1;
            continue;
        };

        let rel_path = if prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{prefix}/{name_str}")
        };

        let st = match fstatat_no_follow(dir_fd, &name) {
            Ok(st) => st,
            Err(FsError::NotFound) => continue,
            Err(e) => {
                tracing::warn!(path = %rel_path, error = ?e, "failed to stat entry during scan; skipping");
                continue;
            }
        };

        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => continue,
            libc::S_IFDIR => {
                let nfc: String = rel_path.nfc().collect();
                if ignore.is_dir_ignored(&nfc) {
                    continue;
                }
                if rel_path.len() > MAX_PATH_BYTES {
                    tracing::warn!(path = %rel_path, "skipping overly deep directory on disk");
                    out.skipped_invalid += 1;
                    continue;
                }
                match openat_dir_no_follow(dir_fd, &name) {
                    Ok(sub_fd) => walk_recursive(sub_fd.as_raw_fd(), &rel_path, ignore, out),
                    Err(FsError::NotFound) | Err(FsError::Symlink(_)) => continue,
                    Err(e) => {
                        tracing::warn!(path = %rel_path, error = ?e, "skipping unreadable directory during scan");
                    }
                }
            }
            libc::S_IFREG => {
                let nfc: String = rel_path.nfc().collect();
                if ignore.is_ignored(&nfc) {
                    continue;
                }
                out.files.push(WalkedFile {
                    rel_path,
                    size: st.st_size.max(0) as u64,
                    mtime_ns: stat_mtime_ns(&st),
                });
            }
            _ => continue,
        }
    }
}

/// Inspects `rel_path` via symlink-safe non-blocking dirfd traversal and computes verified SHA-256 + stat signature.
pub fn inspect_file_state(vault_root: &Path, rel_path: &str) -> Result<DiskInspect, FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Ok(DiskInspect::Missing),
        Err(FsError::Conflict(msg)) => return Ok(DiskInspect::ReplacedByOtherType(msg)),
        Err(e) => return Err(e),
    };

    // O_NONBLOCK prevents blocking indefinitely if an external process placed a FIFO at `rel_path`.
    let fd = match openat_raw(
        parent_fd.as_raw_fd(),
        &leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(FsError::NotFound) => return Ok(DiskInspect::Missing),
        Err(FsError::Conflict(msg)) => return Ok(DiskInspect::ReplacedByOtherType(msg)),
        Err(e) => return Err(e),
    };

    let st = fstat_raw(fd.as_raw_fd())?;
    let file_type = st.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFDIR {
        return Ok(DiskInspect::ReplacedByOtherType(format!(
            "target path is a directory on disk: {rel_path}"
        )));
    }
    if file_type != libc::S_IFREG {
        return Err(FsError::Conflict(format!(
            "target is not a regular file: {rel_path}"
        )));
    }

    let mut file = fs::File::from(fd);
    for _ in 0..READ_RETRY_ATTEMPTS {
        let sig_before = stat_sig(&fstat_raw(file.as_raw_fd())?);
        file.seek(SeekFrom::Start(0))?;
        let (sha256, read_bytes) = hash_reader(&mut file)?;
        let sig_after = stat_sig(&fstat_raw(file.as_raw_fd())?);
        if sig_before == sig_after && read_bytes == sig_after.size {
            return Ok(DiskInspect::Present {
                sig: sig_after,
                sha256,
            });
        }
    }

    Err(FsError::ConcurrentExternalChange)
}

/// Captures an immutable snapshot of `rel_path` (in-memory for `<= 256 KiB`, private unlinked file
/// for larger files) so `GET` streams exact bytes matching `ETag` even if an editor modifies the file in place.
pub fn snapshot_file_for_read(
    vault_root: &Path,
    rel_path: &str,
) -> Result<DiskReadSnapshot, FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Ok(DiskReadSnapshot::Missing),
        Err(FsError::Conflict(msg)) => return Ok(DiskReadSnapshot::ReplacedByOtherType(msg)),
        Err(e) => return Err(e),
    };

    let fd = match openat_raw(
        parent_fd.as_raw_fd(),
        &leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(FsError::NotFound) => return Ok(DiskReadSnapshot::Missing),
        Err(FsError::Conflict(msg)) => return Ok(DiskReadSnapshot::ReplacedByOtherType(msg)),
        Err(e) => return Err(e),
    };

    let st = fstat_raw(fd.as_raw_fd())?;
    let file_type = st.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFDIR {
        return Ok(DiskReadSnapshot::ReplacedByOtherType(format!(
            "target path is a directory on disk: {rel_path}"
        )));
    }
    if file_type != libc::S_IFREG {
        return Err(FsError::Conflict(format!(
            "target is not a regular file: {rel_path}"
        )));
    }

    let mut src = fs::File::from(fd);
    for _ in 0..READ_RETRY_ATTEMPTS {
        let sig_before = stat_sig(&fstat_raw(src.as_raw_fd())?);
        src.seek(SeekFrom::Start(0))?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_size: u64 = 0;
        let mut inline_buf = Vec::new();
        let mut spilled: Option<fs::File> = None;

        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            hasher.update(chunk);
            total_size = total_size.saturating_add(n as u64);

            if let Some(ref mut tmp) = spilled {
                tmp.write_all(chunk)?;
            } else if inline_buf.len() + n <= INLINE_SNAPSHOT_MAX_BYTES {
                inline_buf.extend_from_slice(chunk);
            } else {
                let mut tmp = create_unlinked_snapshot_file(vault_fd.as_raw_fd())?;
                tmp.write_all(&inline_buf)?;
                inline_buf.clear();
                inline_buf.shrink_to_fit();
                tmp.write_all(chunk)?;
                spilled = Some(tmp);
            }
        }

        let sig_after = stat_sig(&fstat_raw(src.as_raw_fd())?);
        if sig_before == sig_after && total_size == sig_after.size {
            let sha256 = hex_encode(&hasher.finalize());
            let payload = match spilled {
                Some(mut tmp) => {
                    tmp.seek(SeekFrom::Start(0))?;
                    SnapshotPayload::UnlinkedFile(tmp)
                }
                None => SnapshotPayload::InMemory(inline_buf),
            };
            return Ok(DiskReadSnapshot::Present {
                payload,
                size: total_size,
                mtime_ns: sig_after.mtime_ns,
                sha256,
            });
        }
    }

    Err(FsError::ConcurrentExternalChange)
}

/// Atomically publishes a new file (`If-Match: none`) via `linkat`, failing before touching
/// the working path if `F_SETLEASE` is unavailable, or with `ConcurrentExternalChange` (`EEXIST`)
/// if an external process created the target first.
pub fn commit_temp_file_create(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
) -> Result<(i64, PutUndo), FsError> {
    commit_temp_file_create_with_policy(
        vault_root,
        trash_dir,
        rel_path,
        temp_guard,
        uploaded_sha256,
        LeasePolicy::Mandatory,
    )
}

fn commit_temp_file_create_with_policy(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    policy: LeasePolicy,
) -> Result<(i64, PutUndo), FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let tmp_cstr = to_cstr(temp_guard.tmp_name())?;
    let uploaded_sig = stat_sig(&fstatat_no_follow(vault_fd.as_raw_fd(), &tmp_cstr)?);

    // Refuse BEFORE creating the working file if filesystem lease guarantees are unavailable.
    probe_read_lease(vault_fd.as_raw_fd(), &tmp_cstr, policy)?;

    let (parent_fd, leaf) = open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, true)?;

    if let Err(err) = linkat_no_follow(
        vault_fd.as_raw_fd(),
        &tmp_cstr,
        parent_fd.as_raw_fd(),
        &leaf,
    ) {
        if matches!(err, FsError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists) {
            return Err(FsError::ConcurrentExternalChange);
        }
        return Err(err);
    }

    let _ = unlinkat_raw(vault_fd.as_raw_fd(), &tmp_cstr, 0);
    temp_guard.disarm();

    let st = fstatat_no_follow(parent_fd.as_raw_fd(), &leaf)?;
    let undo = PutUndo {
        vault_root: vault_root.to_path_buf(),
        trash_dir: trash_dir.to_path_buf(),
        rel_path: rel_path.to_string(),
        created_sig: uploaded_sig,
        created_sha256: uploaded_sha256.to_string(),
        backup: None,
    };
    Ok((stat_mtime_ns(&st), undo))
}

/// Atomically exchanges the uploaded `.tmp` file with `vault_root/rel_path` using Linux
/// `renameat2(RENAME_EXCHANGE)`, after confirming lease availability on both files BEFORE modifying
/// the working file. Verifies the exact displaced file and archives it to `trash_dir`.
pub fn commit_temp_file_replace(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
) -> Result<(i64, PutUndo), FsError> {
    commit_temp_file_replace_with_policy(
        vault_root,
        trash_dir,
        rel_path,
        temp_guard,
        uploaded_sha256,
        expected_sig,
        expected_sha256,
        LeasePolicy::Mandatory,
    )
}

#[allow(clippy::too_many_arguments)]
fn commit_temp_file_replace_with_policy(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    policy: LeasePolicy,
) -> Result<(i64, PutUndo), FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    };

    // Fast pre-check before touching the live directory entry.
    match fstatat_no_follow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st)
            if (st.st_mode & libc::S_IFMT) == libc::S_IFREG && stat_sig(&st) == *expected_sig => {}
        Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK => {
            return Err(FsError::Symlink(format!(
                "symlink is not allowed at {rel_path}"
            )));
        }
        Ok(_) | Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    }

    // Refuse BEFORE `RENAME_EXCHANGE` if leases are unavailable or target has an active writer.
    let tmp_cstr = to_cstr(temp_guard.tmp_name())?;
    probe_read_lease(vault_fd.as_raw_fd(), &tmp_cstr, policy)?;
    probe_read_lease(parent_fd.as_raw_fd(), &leaf, policy)?;

    exchange_and_archive_replace(
        vault_fd.as_raw_fd(),
        vault_root,
        trash_dir,
        parent_fd.as_raw_fd(),
        &leaf,
        rel_path,
        temp_guard,
        uploaded_sha256,
        expected_sha256,
        policy,
    )
}

#[allow(clippy::too_many_arguments)]
fn exchange_and_archive_replace(
    vault_fd: libc::c_int,
    vault_root: &Path,
    trash_dir: &Path,
    parent_fd: libc::c_int,
    leaf: &CStr,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    expected_sha256: &str,
    policy: LeasePolicy,
) -> Result<(i64, PutUndo), FsError> {
    let tmp_cstr = to_cstr(temp_guard.tmp_name())?;
    let uploaded_sig = stat_sig(&fstatat_no_follow(vault_fd, &tmp_cstr)?);

    // Atomic VFS swap: `parent_fd/leaf` gets our upload, `vault_fd/tmp_cstr` gets the EXACT displaced entry.
    match renameat2_raw(vault_fd, &tmp_cstr, parent_fd, leaf, libc::RENAME_EXCHANGE) {
        Ok(()) => {}
        Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    }

    let mut swap_back = |primary: FsError| -> FsError {
        rollback_exchanged_replace(
            vault_fd,
            vault_root,
            trash_dir,
            parent_fd,
            leaf,
            rel_path,
            &tmp_cstr,
            &uploaded_sig,
            uploaded_sha256,
            temp_guard,
            policy,
            primary,
        )
    };

    // Inspect and hash the EXACT displaced entry privately held at `vault_fd/tmp_cstr`.
    let displaced_sha = match hash_regular_file_at_with_policy(vault_fd, &tmp_cstr, policy) {
        Ok(sha) => sha,
        Err(FsError::Conflict(_)) | Err(FsError::Symlink(_)) | Err(FsError::NotFound) => {
            return Err(swap_back(FsError::ConcurrentExternalChange));
        }
        Err(err) => return Err(swap_back(err)),
    };

    if displaced_sha != expected_sha256 {
        return Err(swap_back(FsError::ConcurrentExternalChange));
    }

    let backup = match archive_staged_to_trash(vault_root, trash_dir, vault_fd, &tmp_cstr, rel_path)
    {
        Ok(b) => b,
        Err(err) => return Err(swap_back(err)),
    };

    // `tmp_cstr` has been moved into `trash_dir`; disarm guard so Drop does not touch it.
    temp_guard.disarm();

    let undo = PutUndo {
        vault_root: vault_root.to_path_buf(),
        trash_dir: trash_dir.to_path_buf(),
        rel_path: rel_path.to_string(),
        created_sig: uploaded_sig,
        created_sha256: uploaded_sha256.to_string(),
        backup: Some(backup),
    };

    let st = match fstatat_no_follow(parent_fd, leaf) {
        Ok(st) => st,
        Err(err) => {
            if let Err(rb_err) = undo.rollback() {
                tracing::error!(error = ?rb_err, path = rel_path, "failed to roll back PUT after stat error");
                return Err(FsError::Io(io::Error::other(format!(
                    "stat failed ({err:?}) and rollback failed ({rb_err:?})"
                ))));
            }
            return Err(err);
        }
    };

    Ok((stat_mtime_ns(&st), undo))
}

/// Atomically stages `vault_root/rel_path` onto a private temp name on the SAME filesystem after
/// confirming lease availability, verifies SHA-256 against `expected_sha256`, and archives to `trash_dir`.
pub fn delete_to_trash_checked(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
) -> Result<DeleteUndo, FsError> {
    delete_to_trash_checked_with_policy(
        vault_root,
        trash_dir,
        rel_path,
        expected_sig,
        expected_sha256,
        LeasePolicy::Mandatory,
    )
}

fn delete_to_trash_checked_with_policy(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    policy: LeasePolicy,
) -> Result<DeleteUndo, FsError> {
    let vault_fd = open_dir_no_follow(vault_root)?;
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    };

    match fstatat_no_follow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st)
            if (st.st_mode & libc::S_IFMT) == libc::S_IFREG && stat_sig(&st) == *expected_sig => {}
        Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK => {
            return Err(FsError::Symlink(format!(
                "symlink is not allowed at {rel_path}"
            )));
        }
        Ok(_) | Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    }

    // Refuse BEFORE detaching the working file if leases are unavailable or target has an active writer.
    probe_read_lease(parent_fd.as_raw_fd(), &leaf, policy)?;

    stage_verify_and_delete(
        vault_fd.as_raw_fd(),
        vault_root,
        trash_dir,
        parent_fd.as_raw_fd(),
        &leaf,
        rel_path,
        expected_sha256,
        policy,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_verify_and_delete(
    vault_fd: libc::c_int,
    vault_root: &Path,
    trash_dir: &Path,
    parent_fd: libc::c_int,
    leaf: &CStr,
    rel_path: &str,
    expected_sha256: &str,
    policy: LeasePolicy,
) -> Result<DeleteUndo, FsError> {
    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let stage_cstr = to_cstr(&format!(".plainsync-del-{suffix}.tmp"))?;

    // Same-FS atomic rename detaches the exact current entry privately before any hash or cross-FS copy.
    match renameat_raw(parent_fd, leaf, vault_fd, &stage_cstr) {
        Ok(()) => {}
        Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    }

    let restore_staged = |primary: FsError| -> FsError {
        if let Err(rb_err) = renameat2_raw(
            vault_fd,
            &stage_cstr,
            parent_fd,
            leaf,
            libc::RENAME_NOREPLACE,
        ) {
            tracing::error!(
                error = ?rb_err,
                primary = ?primary,
                path = rel_path,
                "failed to restore staged file after DELETE check/archive error"
            );
            return FsError::Io(io::Error::other(format!(
                "failed to restore staged file after error ({primary:?}): {rb_err:?}"
            )));
        }
        primary
    };

    let actual_sha = match hash_regular_file_at_with_policy(vault_fd, &stage_cstr, policy) {
        Ok(sha) => sha,
        Err(FsError::Conflict(_)) | Err(FsError::Symlink(_)) | Err(FsError::NotFound) => {
            return Err(restore_staged(FsError::ConcurrentExternalChange));
        }
        Err(err) => return Err(restore_staged(err)),
    };

    if actual_sha != expected_sha256 {
        return Err(restore_staged(FsError::ConcurrentExternalChange));
    }

    let backup =
        match archive_staged_to_trash(vault_root, trash_dir, vault_fd, &stage_cstr, rel_path) {
            Ok(b) => b,
            Err(err) => return Err(restore_staged(err)),
        };

    cleanup_empty_parents_at(vault_fd, rel_path);

    Ok(DeleteUndo {
        vault_root: vault_root.to_path_buf(),
        trash_dir: trash_dir.to_path_buf(),
        backup: Some(backup),
    })
}

/// Removes expired snapshot directories (`ps-<unix_ts>-<16hex>`) inside `trash_dir`
/// and prunes empty subdirectories inside active `ps-*` snapshots without ever following
/// symlinks or touching non-snapshot files/folders.
pub fn cleanup_expired_trash(
    vault_root: &Path,
    trash_dir: &Path,
    ttl_days: u64,
) -> Result<usize, FsError> {
    if ttl_days == 0 {
        return Ok(0);
    }
    let trash_fd = match open_trash_root(vault_root, trash_dir, false) {
        Ok(fd) => fd,
        Err(FsError::NotFound) => return Ok(0),
        Err(e) => return Err(e),
    };

    let cutoff = now_unix_secs().saturating_sub(ttl_days.saturating_mul(86_400));
    let names = read_dir_names_at(trash_fd.as_raw_fd())?;
    let mut removed = 0usize;

    for name in names {
        let Ok(name_str) = name.to_str() else {
            continue;
        };
        let Some(ts) = parse_snapshot_timestamp(name_str) else {
            continue;
        };
        let Ok(st) = fstatat_no_follow(trash_fd.as_raw_fd(), &name) else {
            continue;
        };
        // Only remove real directories matching the exact snapshot format (never symlinks or files).
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            continue;
        }
        let result = if ts < cutoff {
            remove_dir_tree_no_follow(trash_fd.as_raw_fd(), &name).map(|()| true)
        } else {
            prune_empty_dir_tree_no_follow(trash_fd.as_raw_fd(), &name)
        };
        match result {
            Ok(true) => removed += 1,
            Ok(false) | Err(FsError::NotFound) => {}
            Err(error) => {
                tracing::warn!(snapshot = name_str, error = ?error, "could not clean trash snapshot")
            }
        }
    }

    Ok(removed)
}

/// Recursively removes empty subdirectories under `parent_fd/name` without following symlinks.
/// Returns `Ok(true)` if `parent_fd/name` itself became empty and was removed.
fn prune_empty_dir_tree_no_follow(parent_fd: libc::c_int, name: &CStr) -> Result<bool, FsError> {
    let dir_fd = openat_dir_no_follow(parent_fd, name)?;
    let children = read_dir_names_at(dir_fd.as_raw_fd())?;
    let mut has_remaining = false;

    for child in children {
        let st = match fstatat_no_follow(dir_fd.as_raw_fd(), &child) {
            Ok(s) => s,
            Err(FsError::NotFound) => continue,
            Err(e) => return Err(e),
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            if !prune_empty_dir_tree_no_follow(dir_fd.as_raw_fd(), &child)? {
                has_remaining = true;
            }
        } else {
            has_remaining = true;
        }
    }
    drop(dir_fd);

    Ok(!has_remaining && unlinkat_raw(parent_fd, name, libc::AT_REMOVEDIR).is_ok())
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

fn create_unlinked_snapshot_file(vault_fd: libc::c_int) -> Result<fs::File, FsError> {
    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let name = format!(".plainsync-get-{suffix}.tmp");
    let c_name = to_cstr(&name)?;
    let fd = openat_raw(
        vault_fd,
        &c_name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    // Unlink immediately while holding the open fd so the kernel auto-reclaims it on close or crash.
    let _ = unlinkat_raw(vault_fd, &c_name, 0);
    Ok(fs::File::from(fd))
}

/// Opens `dir_fd/name` with `O_NOFOLLOW | O_NONBLOCK`, acquires an `F_RDLCK` lease,
/// verifies `fstat` stability and unbroken lease across hashing, and returns SHA-256.
fn hash_regular_file_at(dir_fd: libc::c_int, name: &CStr) -> Result<String, FsError> {
    hash_regular_file_at_with_policy(dir_fd, name, LeasePolicy::Mandatory)
}

fn hash_regular_file_at_with_policy(
    dir_fd: libc::c_int,
    name: &CStr,
    policy: LeasePolicy,
) -> Result<String, FsError> {
    let fd = openat_raw(
        dir_fd,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    let st_before = fstat_raw(fd.as_raw_fd())?;
    if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FsError::Conflict("entry is not a regular file".into()));
    }

    let mut file = fs::File::from(fd);
    let lease = ReadLease::acquire_with_policy(file.as_raw_fd(), policy)?;
    let sig_before = stat_sig(&st_before);
    let (sha, read_bytes) = hash_reader(&mut file)?;
    let sig_after = stat_sig(&fstat_raw(file.as_raw_fd())?);
    let intact = lease.is_intact();
    lease.release();

    if !intact || sig_after != sig_before || read_bytes != sig_after.size {
        return Err(FsError::ConcurrentExternalChange);
    }
    Ok(sha)
}

static SIGIO_INIT: OnceLock<Result<(), i32>> = OnceLock::new();

extern "C" fn sigio_lease_break_handler(_sig: libc::c_int) {
    // Overrides default SIGIO process termination; lease breaks are checked per-fd via F_GETLEASE.
}

fn ensure_sigio_handler_installed() -> Result<(), FsError> {
    SIGIO_INIT
        .get_or_init(|| unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sigio_lease_break_handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = libc::SA_RESTART;
            if libc::sigaction(libc::SIGIO, &sa, std::ptr::null_mut()) != 0 {
                return Err(*libc::__errno_location());
            }
            Ok(())
        })
        .map_err(|errno| FsError::Io(io::Error::from_raw_os_error(errno)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeasePolicy {
    /// Production policy: `F_SETLEASE(F_RDLCK)` MUST succeed; any error fails closed.
    Mandatory,
    /// Test-only simulation of `F_SETLEASE` returning non-`EAGAIN` (e.g. `EACCES` on foreign UID).
    #[cfg(test)]
    SimulateUnavailable,
}

/// RAII Linux `F_RDLCK` file lease guard. Must always be declared AFTER its owning `fs::File`
/// so reverse drop order unlocks the lease before the fd is closed.
struct ReadLease {
    fd: libc::c_int,
    active: bool,
}

impl ReadLease {
    fn acquire_with_policy(fd: libc::c_int, policy: LeasePolicy) -> Result<Self, FsError> {
        ensure_sigio_handler_installed()?;
        #[cfg(test)]
        if policy == LeasePolicy::SimulateUnavailable {
            return Err(FsError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "F_SETLEASE unavailable (simulated)",
            )));
        }
        let _ = policy;
        let rc = unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                // Another process currently holds an open writable fd to this inode.
                return Err(FsError::ConcurrentExternalChange);
            }
            // Any other error (EACCES on foreign UID, EINVAL/EOPNOTSUPP on unsupported FS):
            // refuse before mutating or unlinking files.
            return Err(FsError::Io(io::Error::new(
                err.kind(),
                format!("F_SETLEASE unavailable: {err}"),
            )));
        }
        Ok(Self { fd, active: true })
    }

    /// Returns true ONLY if the kernel still reports an unbroken `F_RDLCK` lease on `self.fd`.
    fn is_intact(&self) -> bool {
        if !self.active {
            return false;
        }
        unsafe { libc::fcntl(self.fd, libc::F_GETLEASE) == libc::F_RDLCK }
    }

    fn release(mut self) {
        self.unlock_now();
    }

    fn unlock_now(&mut self) {
        if self.active {
            self.active = false;
            let _ = unsafe { libc::fcntl(self.fd, libc::F_SETLEASE, libc::F_UNLCK) };
        }
    }
}

impl Drop for ReadLease {
    fn drop(&mut self) {
        self.unlock_now();
    }
}

/// Checks BEFORE touching the working file that `F_SETLEASE(F_RDLCK)` succeeds on `dir_fd/name`.
fn probe_read_lease(dir_fd: libc::c_int, name: &CStr, policy: LeasePolicy) -> Result<(), FsError> {
    let fd = openat_raw(
        dir_fd,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    let st = fstat_raw(fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FsError::Conflict("entry is not a regular file".into()));
    }
    let file = fs::File::from(fd);
    let lease = ReadLease::acquire_with_policy(file.as_raw_fd(), policy)?;
    lease.release();
    Ok(())
}

fn hash_reader(reader: &mut impl Read) -> Result<(String, u64), FsError> {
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

/// Moves a private verified staged file (`stage_dir_fd/stage_name`) into `trash_dir/ps-<ts>-<16hex>/<rel_path>`.
/// Uses atomic `renameat` on the same filesystem, or safe copy+sync+unlink from the private file on `EXDEV`.
fn archive_staged_to_trash(
    vault_root: &Path,
    trash_dir: &Path,
    stage_dir_fd: libc::c_int,
    stage_name: &CStr,
    rel_path: &str,
) -> Result<TrashBackup, FsError> {
    let trash_root_fd = open_trash_root(vault_root, trash_dir, true)?;
    let ts = now_unix_secs().max(1_000_000_000);
    let rand = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
    let snapshot_name = format!("{SNAPSHOT_PREFIX}{ts}-{rand}");
    let c_snap = to_cstr(&snapshot_name)?;

    mkdirat_raw(trash_root_fd.as_raw_fd(), &c_snap, 0o755)?;
    let snap_fd = match openat_dir_no_follow(trash_root_fd.as_raw_fd(), &c_snap) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = remove_dir_tree_no_follow(trash_root_fd.as_raw_fd(), &c_snap);
            return Err(err);
        }
    };
    let (dst_parent_fd, dst_leaf) =
        match open_parent_dir_no_follow(snap_fd.as_raw_fd(), rel_path, true) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = remove_dir_tree_no_follow(trash_root_fd.as_raw_fd(), &c_snap);
                return Err(err);
            }
        };

    let move_res = match renameat_raw(
        stage_dir_fd,
        stage_name,
        dst_parent_fd.as_raw_fd(),
        &dst_leaf,
    ) {
        Ok(()) => Ok(()),
        Err(FsError::Io(ref e)) if is_cross_device(e) => move_across_fs_checked(
            stage_dir_fd,
            stage_name,
            dst_parent_fd.as_raw_fd(),
            &dst_leaf,
        ),
        Err(e) => Err(e),
    };

    if let Err(err) = move_res {
        let _ = remove_dir_tree_no_follow(trash_root_fd.as_raw_fd(), &c_snap);
        return Err(err);
    }

    Ok(TrashBackup {
        snapshot_name,
        rel_path: rel_path.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn rollback_exchanged_replace(
    vault_fd: libc::c_int,
    vault_root: &Path,
    trash_dir: &Path,
    parent_fd: libc::c_int,
    leaf: &CStr,
    rel_path: &str,
    tmp_cstr: &CStr,
    uploaded_sig: &FileStatSig,
    uploaded_sha256: &str,
    temp_guard: &mut TempFileGuard,
    policy: LeasePolicy,
    primary: FsError,
) -> FsError {
    // Fast check: if an external editor already replaced/modified `parent_fd/leaf`, do NOT
    // overwrite the editor's newer version; preserve the displaced old file without deleting it.
    let live_still_ours = matches!(
        fstatat_no_follow(parent_fd, leaf),
        Ok(st) if stat_matches_upload(&st, uploaded_sig)
    );
    if !live_still_ours {
        preserve_non_upload_temp(
            vault_root, trash_dir, vault_fd, tmp_cstr, rel_path, temp_guard,
        );
        return primary;
    }

    if let Err(rb_err) = renameat2_raw(vault_fd, tmp_cstr, parent_fd, leaf, libc::RENAME_EXCHANGE) {
        tracing::error!(
            error = ?rb_err,
            primary = ?primary,
            path = rel_path,
            "failed to swap displaced file back after PUT verification failure"
        );
        // Disarm guard so the displaced file at `tmp_cstr` is NOT deleted on drop.
        temp_guard.disarm();
        return FsError::Io(io::Error::other(format!(
            "failed to restore displaced file after error ({primary:?}): {rb_err:?}"
        )));
    }

    match verify_and_unlink_upload(vault_fd, tmp_cstr, uploaded_sig, uploaded_sha256, policy) {
        UnlinkCheck::Unlinked => {
            temp_guard.disarm();
            return primary;
        }
        UnlinkCheck::LeaseUnavailable => {
            // The previous file is already restored at `parent_fd/leaf`. Never swap our rejected
            // upload back onto the working path when leases are unavailable.
            temp_guard.disarm();
            return primary;
        }
        UnlinkCheck::ModifiedExternally => {}
    }

    if let Err(re_err) = renameat2_raw(vault_fd, tmp_cstr, parent_fd, leaf, libc::RENAME_EXCHANGE) {
        tracing::error!(
            error = ?re_err,
            path = rel_path,
            "failed to restore concurrent external save back to vault path; keeping temp file"
        );
        temp_guard.disarm();
        return FsError::Io(io::Error::other(format!(
            "failed to restore concurrent external save: {re_err:?}"
        )));
    }
    preserve_non_upload_temp(
        vault_root, trash_dir, vault_fd, tmp_cstr, rel_path, temp_guard,
    );

    primary
}

fn stat_matches_upload(st: &libc::stat, uploaded_sig: &FileStatSig) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && st.st_dev == uploaded_sig.dev
        && st.st_ino == uploaded_sig.ino
        && st.st_size.max(0) as u64 == uploaded_sig.size
        && stat_mtime_ns(st) == uploaded_sig.mtime_ns
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlinkCheck {
    /// Confirmed our exact unmodified file under an unbroken lease and unlinked it.
    Unlinked,
    /// File matches our cancelled upload, but `F_SETLEASE` is unavailable (do not re-publish).
    LeaseUnavailable,
    /// External editor modified/replaced the file or holds an active write fd (`EAGAIN`).
    ModifiedExternally,
}

/// Verifies that `dir_fd/name` matches `(expected_sig, expected_sha256)` under a mandatory unbroken
/// `F_RDLCK` lease and stable `fstat` before/after hashing, and ONLY THEN unlinks `dir_fd/name`
/// while still holding the read lease.
fn verify_and_unlink_upload(
    dir_fd: libc::c_int,
    name: &CStr,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    policy: LeasePolicy,
) -> UnlinkCheck {
    let Ok(fd) = openat_raw(
        dir_fd,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) else {
        return UnlinkCheck::ModifiedExternally;
    };

    let mut file = fs::File::from(fd);
    let Ok(st_before) = fstat_raw(file.as_raw_fd()) else {
        return UnlinkCheck::ModifiedExternally;
    };
    if !stat_matches_upload(&st_before, expected_sig) {
        return UnlinkCheck::ModifiedExternally;
    }

    let lease = match ReadLease::acquire_with_policy(file.as_raw_fd(), policy) {
        Ok(l) => l,
        Err(FsError::ConcurrentExternalChange) => return UnlinkCheck::ModifiedExternally,
        Err(_) => {
            // Lease subsystem unavailable (e.g. foreign UID / unsupported FS): check content only
            // so callers distinguish our own rejected upload from an external editor's replacement.
            return if file_matches_hash(&mut file, &stat_sig(&st_before), expected_sha256) {
                UnlinkCheck::LeaseUnavailable
            } else {
                UnlinkCheck::ModifiedExternally
            };
        }
    };

    let sig_before = stat_sig(&st_before);
    let verified = file_matches_hash(&mut file, &sig_before, expected_sha256)
        && matches!(
            fstatat_no_follow(dir_fd, name),
            Ok(st) if st.st_dev == expected_sig.dev && st.st_ino == expected_sig.ino
        )
        && lease.is_intact();

    if !verified {
        lease.release();
        return UnlinkCheck::ModifiedExternally;
    }

    let outcome = if unlinkat_raw(dir_fd, name, 0).is_ok() {
        UnlinkCheck::Unlinked
    } else {
        UnlinkCheck::LeaseUnavailable
    };
    lease.release();
    outcome
}

fn file_matches_hash(file: &mut fs::File, sig_before: &FileStatSig, expected_sha256: &str) -> bool {
    if file.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let Ok((sha, read_bytes)) = hash_reader(file) else {
        return false;
    };
    let Ok(st_after) = fstat_raw(file.as_raw_fd()) else {
        return false;
    };
    let sig_after = stat_sig(&st_after);
    sig_after == *sig_before && read_bytes == sig_after.size && sha == expected_sha256
}

/// Never deletes a non-upload file sitting at `tmp_cstr`: archives it to `trash_dir` if possible,
/// otherwise disarms `temp_guard` so `Drop` leaves it intact on disk rather than destroying data.
fn preserve_non_upload_temp(
    vault_root: &Path,
    trash_dir: &Path,
    vault_fd: libc::c_int,
    tmp_cstr: &CStr,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
) {
    if let Err(err) = archive_staged_to_trash(vault_root, trash_dir, vault_fd, tmp_cstr, rel_path) {
        tracing::error!(
            error = ?err,
            path = rel_path,
            tmp = ?tmp_cstr,
            "failed to archive displaced non-upload file during rollback; keeping temp file"
        );
    }
    temp_guard.disarm();
}

/// Rolls back a newly created PUT file ONLY after detaching it and verifying it is still our exact
/// unmodified upload; any concurrent external modification or replacement is preserved.
fn rollback_put_create(
    vault_fd: &OwnedFd,
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    created_sig: &FileStatSig,
    created_sha256: &str,
) -> Result<(), FsError> {
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => return Ok(()),
        Err(e) => return Err(e),
    };

    match fstatat_no_follow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st) if stat_matches_upload(&st, created_sig) => {}
        Ok(_) | Err(FsError::NotFound) => return Ok(()),
        Err(e) => return Err(e),
    }

    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let rb_cstr = to_cstr(&format!(".plainsync-rb-{suffix}.tmp"))?;
    match renameat_raw(parent_fd.as_raw_fd(), &leaf, vault_fd.as_raw_fd(), &rb_cstr) {
        Ok(()) => {}
        Err(FsError::NotFound) => return Ok(()),
        Err(e) => return Err(e),
    }

    match verify_and_unlink_upload(
        vault_fd.as_raw_fd(),
        &rb_cstr,
        created_sig,
        created_sha256,
        LeasePolicy::Mandatory,
    ) {
        UnlinkCheck::Unlinked => {
            cleanup_empty_parents_at(vault_fd.as_raw_fd(), rel_path);
            Ok(())
        }
        UnlinkCheck::LeaseUnavailable => {
            // File was detached from the working path (not published); leave `.tmp` un-deleted.
            cleanup_empty_parents_at(vault_fd.as_raw_fd(), rel_path);
            Ok(())
        }
        UnlinkCheck::ModifiedExternally => {
            match renameat2_raw(
                vault_fd.as_raw_fd(),
                &rb_cstr,
                parent_fd.as_raw_fd(),
                &leaf,
                libc::RENAME_NOREPLACE,
            ) {
                Ok(()) => Ok(()),
                Err(FsError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists => {
                    archive_staged_to_trash(
                        vault_root,
                        trash_dir,
                        vault_fd.as_raw_fd(),
                        &rb_cstr,
                        rel_path,
                    )?;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Rolls back an overwrite PUT by restoring `backup` via `RENAME_EXCHANGE` and removing the
/// displaced target ONLY if verified to be our exact unmodified upload.
fn rollback_put_overwrite(
    vault_fd: &OwnedFd,
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    created_sig: &FileStatSig,
    created_sha256: &str,
    backup: &TrashBackup,
) -> Result<(), FsError> {
    let (parent_fd, leaf) = match open_parent_dir_no_follow(vault_fd.as_raw_fd(), rel_path, false) {
        Ok(pair) => pair,
        Err(FsError::NotFound) => {
            return restore_from_trash_noreplace(vault_fd, vault_root, trash_dir, backup);
        }
        Err(e) => return Err(e),
    };

    match fstatat_no_follow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st) if stat_matches_upload(&st, created_sig) => {}
        // External edit/replacement already visible: keep editor's file and keep backup in trash.
        Ok(_) => return Ok(()),
        Err(FsError::NotFound) => {
            return restore_from_trash_noreplace(vault_fd, vault_root, trash_dir, backup);
        }
        Err(e) => return Err(e),
    }

    let trash_root_fd = open_trash_root(vault_root, trash_dir, false)?;
    let c_snap = to_cstr(&backup.snapshot_name)?;
    let snap_fd = openat_dir_no_follow(trash_root_fd.as_raw_fd(), &c_snap)?;
    let (src_parent_fd, src_leaf) =
        open_parent_dir_no_follow(snap_fd.as_raw_fd(), &backup.rel_path, false)?;

    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let rb_cstr = to_cstr(&format!(".plainsync-rb-{suffix}.tmp"))?;
    let mut moved_out_of_trash = false;

    match renameat_raw(
        src_parent_fd.as_raw_fd(),
        &src_leaf,
        vault_fd.as_raw_fd(),
        &rb_cstr,
    ) {
        Ok(()) => moved_out_of_trash = true,
        Err(FsError::Io(ref e)) if is_cross_device(e) => {
            copy_leaf_at_no_follow(
                src_parent_fd.as_raw_fd(),
                &src_leaf,
                vault_fd.as_raw_fd(),
                &rb_cstr,
            )?;
        }
        Err(e) => return Err(e),
    }

    let staged_copy = if moved_out_of_trash {
        None
    } else {
        let info = fstatat_no_follow(vault_fd.as_raw_fd(), &rb_cstr)
            .map(|st| stat_sig(&st))
            .and_then(|sig| {
                hash_regular_file_at(vault_fd.as_raw_fd(), &rb_cstr).map(|sha| (sig, sha))
            });
        match info {
            Ok(pair) => Some(pair),
            Err(err) => {
                let _ = unlinkat_raw(vault_fd.as_raw_fd(), &rb_cstr, 0);
                return Err(err);
            }
        }
    };

    if let Err(err) = renameat2_raw(
        vault_fd.as_raw_fd(),
        &rb_cstr,
        parent_fd.as_raw_fd(),
        &leaf,
        libc::RENAME_EXCHANGE,
    ) {
        if moved_out_of_trash {
            let _ = renameat_raw(
                vault_fd.as_raw_fd(),
                &rb_cstr,
                src_parent_fd.as_raw_fd(),
                &src_leaf,
            );
        } else {
            let _ = unlinkat_raw(vault_fd.as_raw_fd(), &rb_cstr, 0);
        }
        return Err(err);
    }

    match verify_and_unlink_upload(
        vault_fd.as_raw_fd(),
        &rb_cstr,
        created_sig,
        created_sha256,
        LeasePolicy::Mandatory,
    ) {
        UnlinkCheck::Unlinked => {
            let _ = remove_dir_tree_no_follow(trash_root_fd.as_raw_fd(), &c_snap);
            Ok(())
        }
        UnlinkCheck::LeaseUnavailable => {
            // Backup is already restored at `parent_fd/leaf`; never swap rejected upload back.
            Ok(())
        }
        UnlinkCheck::ModifiedExternally => {
            // Displaced entry was modified/replaced externally right before RENAME_EXCHANGE: swap it back.
            renameat2_raw(
                vault_fd.as_raw_fd(),
                &rb_cstr,
                parent_fd.as_raw_fd(),
                &leaf,
                libc::RENAME_EXCHANGE,
            )?;
            if let Some((staged_sig, staged_sha)) = staged_copy {
                if verify_and_unlink_upload(
                    vault_fd.as_raw_fd(),
                    &rb_cstr,
                    &staged_sig,
                    &staged_sha,
                    LeasePolicy::Mandatory,
                ) == UnlinkCheck::ModifiedExternally
                {
                    // A second concurrent save displaced into `rb_cstr`: put it back live and archive the prior one.
                    let _ = renameat2_raw(
                        vault_fd.as_raw_fd(),
                        &rb_cstr,
                        parent_fd.as_raw_fd(),
                        &leaf,
                        libc::RENAME_EXCHANGE,
                    );
                    let _ = archive_staged_to_trash(
                        vault_root,
                        trash_dir,
                        vault_fd.as_raw_fd(),
                        &rb_cstr,
                        rel_path,
                    );
                }
            } else {
                let _ = renameat2_raw(
                    vault_fd.as_raw_fd(),
                    &rb_cstr,
                    src_parent_fd.as_raw_fd(),
                    &src_leaf,
                    libc::RENAME_NOREPLACE,
                );
            }
            Ok(())
        }
    }
}

/// Restores a deleted file from `trash_dir` using `RENAME_NOREPLACE`. If an external process
/// already created a new file at the target path (`EEXIST`), leaves the new external file
/// untouched and preserves the backup inside `trash_dir`.
fn restore_from_trash_noreplace(
    vault_fd: &OwnedFd,
    vault_root: &Path,
    trash_dir: &Path,
    backup: &TrashBackup,
) -> Result<(), FsError> {
    let trash_root_fd = open_trash_root(vault_root, trash_dir, false)?;
    let c_snap = to_cstr(&backup.snapshot_name)?;
    let snap_fd = openat_dir_no_follow(trash_root_fd.as_raw_fd(), &c_snap)?;
    let (src_parent_fd, src_leaf) =
        open_parent_dir_no_follow(snap_fd.as_raw_fd(), &backup.rel_path, false)?;
    let (dst_parent_fd, dst_leaf) =
        open_parent_dir_no_follow(vault_fd.as_raw_fd(), &backup.rel_path, true)?;

    match renameat2_raw(
        src_parent_fd.as_raw_fd(),
        &src_leaf,
        dst_parent_fd.as_raw_fd(),
        &dst_leaf,
        libc::RENAME_NOREPLACE,
    ) {
        Ok(()) => {}
        Err(FsError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists => {
            tracing::warn!(
                path = %backup.rel_path,
                snapshot = %backup.snapshot_name,
                "target path was recreated externally during DELETE rollback; keeping both"
            );
            return Ok(());
        }
        Err(FsError::Io(ref e)) if is_cross_device(e) => {
            let suffix = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
            let tmp_cstr = to_cstr(&format!(".plainsync-restore-{suffix}.tmp"))?;
            copy_leaf_at_no_follow(
                src_parent_fd.as_raw_fd(),
                &src_leaf,
                vault_fd.as_raw_fd(),
                &tmp_cstr,
            )?;
            match renameat2_raw(
                vault_fd.as_raw_fd(),
                &tmp_cstr,
                dst_parent_fd.as_raw_fd(),
                &dst_leaf,
                libc::RENAME_NOREPLACE,
            ) {
                Ok(()) => {}
                Err(FsError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = unlinkat_raw(vault_fd.as_raw_fd(), &tmp_cstr, 0);
                    return Ok(());
                }
                Err(err) => {
                    let _ = unlinkat_raw(vault_fd.as_raw_fd(), &tmp_cstr, 0);
                    return Err(err);
                }
            }
        }
        Err(e) => return Err(e),
    }

    let _ = remove_dir_tree_no_follow(trash_root_fd.as_raw_fd(), &c_snap);
    Ok(())
}

/// Copies `src_dir_fd/src_name` to `dst_dir_fd/dst_name` across filesystems and unlinks the source
/// ONLY while holding an unbroken `F_RDLCK` lease with stable `fstat` through `sync_data`.
fn move_across_fs_checked(
    src_dir_fd: libc::c_int,
    src_name: &CStr,
    dst_dir_fd: libc::c_int,
    dst_name: &CStr,
) -> Result<(), FsError> {
    move_across_fs_checked_with_hook(
        src_dir_fd,
        src_name,
        dst_dir_fd,
        dst_name,
        LeasePolicy::Mandatory,
        || {},
    )
}

fn move_across_fs_checked_with_hook(
    src_dir_fd: libc::c_int,
    src_name: &CStr,
    dst_dir_fd: libc::c_int,
    dst_name: &CStr,
    policy: LeasePolicy,
    on_after_sync: impl FnOnce(),
) -> Result<(), FsError> {
    let src_fd = openat_raw(
        src_dir_fd,
        src_name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    let st_before = fstat_raw(src_fd.as_raw_fd())?;
    if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FsError::Conflict("source is not a regular file".into()));
    }

    let mut reader = fs::File::from(src_fd);
    let lease = ReadLease::acquire_with_policy(reader.as_raw_fd(), policy)?;
    let sig_before = stat_sig(&st_before);

    let dst_fd = openat_raw(
        dst_dir_fd,
        dst_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o644,
    )?;
    let _ = unsafe { libc::fchmod(dst_fd.as_raw_fd(), 0o644) };

    let mut writer = fs::File::from(dst_fd);
    let copy_res = io::copy(&mut reader, &mut writer).and_then(|n| {
        writer.sync_data()?;
        Ok(n)
    });
    drop(writer);

    let copied_bytes = match copy_res {
        Ok(n) => n,
        Err(err) => {
            let _ = unlinkat_raw(dst_dir_fd, dst_name, 0);
            lease.release();
            return Err(FsError::from(err));
        }
    };

    on_after_sync();

    let stable = lease.is_intact()
        && matches!(
            (fstat_raw(reader.as_raw_fd()), fstatat_no_follow(src_dir_fd, src_name)),
            (Ok(st_after), Ok(st_entry))
                if stat_sig(&st_after) == sig_before
                    && copied_bytes == sig_before.size
                    && st_entry.st_dev == sig_before.dev
                    && st_entry.st_ino == sig_before.ino
        );

    if !stable {
        let _ = unlinkat_raw(dst_dir_fd, dst_name, 0);
        lease.release();
        return Err(FsError::ConcurrentExternalChange);
    }

    let unlink_res = unlinkat_raw(src_dir_fd, src_name, 0);
    lease.release();
    unlink_res
}

fn copy_leaf_at_no_follow(
    src_parent_fd: libc::c_int,
    src_leaf: &CStr,
    dst_parent_fd: libc::c_int,
    dst_leaf: &CStr,
) -> Result<(), FsError> {
    let src_fd = openat_raw(
        src_parent_fd,
        src_leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    let src_st = fstat_raw(src_fd.as_raw_fd())?;
    if (src_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FsError::Conflict("source is not a regular file".into()));
    }
    let dst_fd = openat_raw(
        dst_parent_fd,
        dst_leaf,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o644,
    )?;
    let _ = unsafe { libc::fchmod(dst_fd.as_raw_fd(), 0o644) };

    let mut reader = fs::File::from(src_fd);
    let mut writer = fs::File::from(dst_fd);
    if let Err(e) = io::copy(&mut reader, &mut writer) {
        let _ = unlinkat_raw(dst_parent_fd, dst_leaf, 0);
        return Err(FsError::from(e));
    }
    writer.sync_data()?;
    Ok(())
}

fn open_trash_root(
    vault_root: &Path,
    trash_dir: &Path,
    create_missing: bool,
) -> Result<OwnedFd, FsError> {
    if let Ok(rel) = trash_dir.strip_prefix(vault_root) {
        let mut cur_fd = open_dir_no_follow(vault_root)?;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(FsError::Symlink("invalid trash_dir component".into()));
            };
            let c_seg = os_to_cstr(seg)?;
            cur_fd = step_dir_no_follow(cur_fd.as_raw_fd(), &c_seg, create_missing)?;
        }
        return Ok(cur_fd);
    }

    // External trash_dir: walk every component from '/' with O_DIRECTORY | O_NOFOLLOW.
    let c_root = CString::new("/").expect("static '/' has no NUL");
    let mut cur_fd = openat_raw(
        libc::AT_FDCWD,
        &c_root,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    for comp in trash_dir.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c_seg = os_to_cstr(seg)?;
                cur_fd = step_dir_no_follow(cur_fd.as_raw_fd(), &c_seg, create_missing)?;
            }
            _ => return Err(FsError::Symlink("invalid trash_dir component".into())),
        }
    }
    Ok(cur_fd)
}

fn open_dir_no_follow(path: &Path) -> Result<OwnedFd, FsError> {
    let c_root = CString::new("/").expect("static '/' has no NUL");
    let mut cur_fd = openat_raw(
        libc::AT_FDCWD,
        &c_root,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c_seg = os_to_cstr(seg)?;
                cur_fd = openat_dir_no_follow(cur_fd.as_raw_fd(), &c_seg)?;
            }
            _ => return Err(FsError::Symlink("invalid directory path component".into())),
        }
    }
    Ok(cur_fd)
}

fn openat_dir_no_follow(dir_fd: libc::c_int, name: &CStr) -> Result<OwnedFd, FsError> {
    match openat_raw(
        dir_fd,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => Ok(fd),
        Err(FsError::Conflict(msg)) => {
            // Linux may return ENOTDIR instead of ELOOP for O_DIRECTORY | O_NOFOLLOW on a symlink.
            if let Ok(st) = fstatat_no_follow(dir_fd, name)
                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
            {
                return Err(FsError::Symlink("symlink is not allowed".into()));
            }
            Err(FsError::Conflict(msg))
        }
        Err(e) => Err(e),
    }
}

fn step_dir_no_follow(
    dir_fd: libc::c_int,
    name: &CStr,
    create_missing: bool,
) -> Result<OwnedFd, FsError> {
    match openat_dir_no_follow(dir_fd, name) {
        Ok(fd) => Ok(fd),
        Err(FsError::NotFound) if create_missing => {
            match mkdirat_raw(dir_fd, name, 0o755) {
                Ok(()) => {}
                Err(FsError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            openat_dir_no_follow(dir_fd, name)
        }
        Err(e) => Err(e),
    }
}

fn open_parent_dir_no_follow(
    root_fd: libc::c_int,
    rel_path: &str,
    create_missing: bool,
) -> Result<(OwnedFd, CString), FsError> {
    let segments: Vec<&str> = rel_path.split('/').collect();
    let (leaf, parents) = segments
        .split_last()
        .ok_or_else(|| FsError::Conflict("empty path".into()))?;

    let mut cur_fd = dup_cloexec(root_fd)?;
    for &seg in parents {
        let c_seg = to_cstr(seg)?;
        cur_fd = step_dir_no_follow(cur_fd.as_raw_fd(), &c_seg, create_missing)?;
    }
    Ok((cur_fd, to_cstr(leaf)?))
}

fn cleanup_empty_parents_at(vault_fd: libc::c_int, rel_path: &str) {
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.len() <= 1 {
        return;
    }
    let parents = &segments[..segments.len() - 1];
    for depth in (0..parents.len()).rev() {
        let Ok(mut cur_fd) = dup_cloexec(vault_fd) else {
            break;
        };
        let mut ok = true;
        for &seg in &parents[..depth] {
            let Ok(c_seg) = to_cstr(seg) else {
                ok = false;
                break;
            };
            match openat_dir_no_follow(cur_fd.as_raw_fd(), &c_seg) {
                Ok(next) => cur_fd = next,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            break;
        }
        let Ok(c_target) = to_cstr(parents[depth]) else {
            break;
        };
        if unlinkat_raw(cur_fd.as_raw_fd(), &c_target, libc::AT_REMOVEDIR).is_err() {
            break;
        }
    }
}

fn remove_dir_tree_no_follow(parent_fd: libc::c_int, name: &CStr) -> Result<(), FsError> {
    let dir_fd = openat_dir_no_follow(parent_fd, name)?;
    let children = read_dir_names_at(dir_fd.as_raw_fd())?;
    for child in children {
        let st = match fstatat_no_follow(dir_fd.as_raw_fd(), &child) {
            Ok(s) => s,
            Err(FsError::NotFound) => continue,
            Err(e) => return Err(e),
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            remove_dir_tree_no_follow(dir_fd.as_raw_fd(), &child)?;
        } else {
            // Unlinks regular files and symlinks directly without following symlinks.
            unlinkat_raw(dir_fd.as_raw_fd(), &child, 0)?;
        }
    }
    drop(dir_fd);
    unlinkat_raw(parent_fd, name, libc::AT_REMOVEDIR)
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn read_dir_names_at(dir_fd: libc::c_int) -> Result<Vec<CString>, FsError> {
    let dup = dup_cloexec(dir_fd)?;
    let raw_dup = dup.as_raw_fd();
    let ptr = unsafe { libc::fdopendir(raw_dup) };
    if ptr.is_null() {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    // Ownership of `raw_dup` transferred to `DIR*`; prevent double-close on `dup`.
    std::mem::forget(dup);
    let stream = DirStream(ptr);

    let mut out = Vec::new();
    loop {
        let ent = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(stream.0)
        };
        if ent.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(FsError::from(error));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

fn dup_cloexec(fd: libc::c_int) -> Result<OwnedFd, FsError> {
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

fn openat_raw(
    dir_fd: libc::c_int,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> Result<OwnedFd, FsError> {
    let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn mkdirat_raw(dir_fd: libc::c_int, name: &CStr, mode: libc::mode_t) -> Result<(), FsError> {
    let rc = unsafe { libc::mkdirat(dir_fd, name.as_ptr(), mode) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn fstat_raw(fd: libc::c_int) -> Result<libc::stat, FsError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(st)
}

fn fstatat_no_follow(dir_fd: libc::c_int, name: &CStr) -> Result<libc::stat, FsError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(st)
}

fn renameat_raw(
    old_dir: libc::c_int,
    old_name: &CStr,
    new_dir: libc::c_int,
    new_name: &CStr,
) -> Result<(), FsError> {
    let rc = unsafe { libc::renameat(old_dir, old_name.as_ptr(), new_dir, new_name.as_ptr()) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn renameat2_raw(
    old_dir: libc::c_int,
    old_name: &CStr,
    new_dir: libc::c_int,
    new_name: &CStr,
    flags: libc::c_uint,
) -> Result<(), FsError> {
    let rc = unsafe {
        libc::renameat2(
            old_dir,
            old_name.as_ptr(),
            new_dir,
            new_name.as_ptr(),
            flags,
        )
    };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn linkat_no_follow(
    old_dir: libc::c_int,
    old_name: &CStr,
    new_dir: libc::c_int,
    new_name: &CStr,
) -> Result<(), FsError> {
    let rc = unsafe { libc::linkat(old_dir, old_name.as_ptr(), new_dir, new_name.as_ptr(), 0) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn unlinkat_raw(dir_fd: libc::c_int, name: &CStr, flags: libc::c_int) -> Result<(), FsError> {
    let rc = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) };
    if rc != 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn to_cstr(s: &str) -> Result<CString, FsError> {
    CString::new(s).map_err(|_| FsError::Conflict("path contains NUL byte".into()))
}

fn os_to_cstr(s: &std::ffi::OsStr) -> Result<CString, FsError> {
    CString::new(s.as_bytes()).map_err(|_| FsError::Conflict("path contains NUL byte".into()))
}

fn is_cross_device(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices || err.raw_os_error() == Some(libc::EXDEV)
}

fn stat_sig(st: &libc::stat) -> FileStatSig {
    FileStatSig {
        dev: st.st_dev,
        ino: st.st_ino,
        size: st.st_size.max(0) as u64,
        mtime_ns: stat_mtime_ns(st),
        ctime_ns: stat_ctime_ns(st),
    }
}

fn stat_mtime_ns(st: &libc::stat) -> i64 {
    if st.st_mtime < 0 {
        return 0;
    }
    st.st_mtime
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_mtime_nsec)
}

fn stat_ctime_ns(st: &libc::stat) -> i64 {
    if st.st_ctime < 0 {
        return 0;
    }
    st.st_ctime
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_ctime_nsec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::sha256_bytes;

    struct LocalTmp(PathBuf);
    impl LocalTmp {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "plainsync-storage-{name}-{}",
                hex_encode(&random_bytes::<6>().unwrap())
            ));
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(&p).unwrap())
        }
    }
    impl Drop for LocalTmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rename_exchange_restores_displaced_file_on_hash_mismatch() {
        let dir = LocalTmp::new("exchange");
        let vault = dir.0.join("vault");
        let trash = vault.join(".sync-trash");
        fs::create_dir_all(&vault).unwrap();
        let editor_version = b"editor-atomic-replacement";
        fs::write(vault.join("doc.md"), editor_version).unwrap();

        let (tmp_file, mut guard) = create_temp_file(&vault).unwrap();
        let upload_bytes = b"stale-put";
        let upload_sha = hex_encode(&sha256_bytes(upload_bytes));
        std::fs::File::write_all(&mut tmp_file.try_into_std().unwrap(), upload_bytes).unwrap();

        let vault_fd = open_dir_no_follow(&vault).unwrap();
        let leaf = to_cstr("doc.md").unwrap();
        let stale_sha = hex_encode(&sha256_bytes(b"old-version-before-editor"));

        // Directly invokes post-exchange verification with a mismatched hash, proving that
        // RENAME_EXCHANGE captures the actual displaced file and swaps it back untouched.
        let res = exchange_and_archive_replace(
            vault_fd.as_raw_fd(),
            &vault,
            &trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "doc.md",
            &mut guard,
            &upload_sha,
            &stale_sha,
            LeasePolicy::Mandatory,
        );
        assert!(matches!(res, Err(FsError::ConcurrentExternalChange)));
        drop(guard);

        assert_eq!(fs::read(vault.join("doc.md")).unwrap(), editor_version);
        assert!(!trash.exists());
        let leftover_tmp: Vec<_> = fs::read_dir(&vault)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp"))
            .collect();
        assert!(leftover_tmp.is_empty());
    }

    #[test]
    fn swap_back_preserves_concurrent_editor_save_on_atomic_and_inplace_edits() {
        // Case 1: Editor atomically saves a new file after RENAME_EXCHANGE, then trash fails.
        let dir = LocalTmp::new("swap-back-atomic");
        let vault = dir.0.join("vault");
        let bad_trash = dir.0.join("trash_is_file");
        fs::create_dir_all(&vault).unwrap();
        fs::write(&bad_trash, b"not-a-dir").unwrap();

        let orig = b"original-v1";
        let upload = b"server-put-v2";
        let upload_sha = hex_encode(&sha256_bytes(upload));
        let editor_new = b"editor-concurrent-save-v3";
        fs::write(vault.join("doc.md"), orig).unwrap();

        let (tmp_file, mut guard) = create_temp_file(&vault).unwrap();
        std::fs::File::write_all(&mut tmp_file.try_into_std().unwrap(), upload).unwrap();
        let vault_fd = open_dir_no_follow(&vault).unwrap();
        let leaf = to_cstr("doc.md").unwrap();
        let tmp_cstr = to_cstr(guard.tmp_name()).unwrap();
        let uploaded_sig = stat_sig(&fstatat_no_follow(vault_fd.as_raw_fd(), &tmp_cstr).unwrap());

        // Step 1: RENAME_EXCHANGE puts `upload` at `doc.md`, `orig` at `tmp_cstr`.
        renameat2_raw(
            vault_fd.as_raw_fd(),
            &tmp_cstr,
            vault_fd.as_raw_fd(),
            &leaf,
            libc::RENAME_EXCHANGE,
        )
        .unwrap();

        // Step 2: External editor atomically replaces `doc.md` with `editor_new`.
        fs::write(vault.join("editor.swap"), editor_new).unwrap();
        fs::rename(vault.join("editor.swap"), vault.join("doc.md")).unwrap();

        // Step 3: Archiving fails -> rollback_exchanged_replace runs.
        let err = rollback_exchanged_replace(
            vault_fd.as_raw_fd(),
            &vault,
            &bad_trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "doc.md",
            &tmp_cstr,
            &uploaded_sig,
            &upload_sha,
            &mut guard,
            LeasePolicy::Mandatory,
            FsError::Conflict("simulated trash error".into()),
        );
        assert!(matches!(err, FsError::Conflict(_)));
        drop(guard);

        // Editor's concurrent save MUST survive at `doc.md`, AND `orig` was NOT deleted!
        assert_eq!(fs::read(vault.join("doc.md")).unwrap(), editor_new);
        assert_eq!(
            fs::read(vault.join(tmp_cstr.to_str().unwrap())).unwrap(),
            orig
        );

        // Case 2: Editor modifies `doc.md` IN PLACE with same length and same mtime (bypasses stat
        // pre-check, hitting post-RENAME_EXCHANGE hash check + re-exchange restore!).
        let dir2 = LocalTmp::new("swap-back-inplace");
        let vault2 = dir2.0.join("vault");
        let trash2 = vault2.join(".sync-trash");
        fs::create_dir_all(&vault2).unwrap();

        let orig2 = b"original-22";
        let upload2 = b"AAAA-111111"; // 11 bytes
        let edited2 = b"BBBB-222222"; // exact same 11 bytes!
        let upload2_sha = hex_encode(&sha256_bytes(upload2));
        fs::write(vault2.join("doc.md"), orig2).unwrap();

        let (tmp_file2, mut guard2) = create_temp_file(&vault2).unwrap();
        std::fs::File::write_all(&mut tmp_file2.try_into_std().unwrap(), upload2).unwrap();
        let vault2_fd = open_dir_no_follow(&vault2).unwrap();
        let tmp2_cstr = to_cstr(guard2.tmp_name()).unwrap();
        let uploaded2_sig =
            stat_sig(&fstatat_no_follow(vault2_fd.as_raw_fd(), &tmp2_cstr).unwrap());

        renameat2_raw(
            vault2_fd.as_raw_fd(),
            &tmp2_cstr,
            vault2_fd.as_raw_fd(),
            &leaf,
            libc::RENAME_EXCHANGE,
        )
        .unwrap();

        // Overwrite `doc.md` in-place with identical size and force matching mtime to exercise the
        // definitive post-exchange SHA-256 verification path.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(vault2.join("doc.md"))
            .unwrap();
        f.write_all(edited2).unwrap();
        let ts = [
            libc::timespec {
                tv_sec: uploaded2_sig.mtime_ns / 1_000_000_000,
                tv_nsec: uploaded2_sig.mtime_ns % 1_000_000_000,
            },
            libc::timespec {
                tv_sec: uploaded2_sig.mtime_ns / 1_000_000_000,
                tv_nsec: uploaded2_sig.mtime_ns % 1_000_000_000,
            },
        ];
        assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) }, 0);
        drop(f);

        let _ = rollback_exchanged_replace(
            vault2_fd.as_raw_fd(),
            &vault2,
            &trash2,
            vault2_fd.as_raw_fd(),
            &leaf,
            "doc.md",
            &tmp2_cstr,
            &uploaded2_sig,
            &upload2_sha,
            &mut guard2,
            LeasePolicy::Mandatory,
            FsError::Conflict("simulated error".into()),
        );
        drop(guard2);

        // Editor's in-place edit MUST be swapped back to `doc.md`, and `orig2` archived in trash!
        assert_eq!(fs::read(vault2.join("doc.md")).unwrap(), edited2);
        let trashed: Vec<_> = fs::read_dir(&trash2)
            .unwrap()
            .flatten()
            .map(|e| fs::read(e.path().join("doc.md")).unwrap())
            .collect();
        assert_eq!(trashed, vec![orig2.to_vec()]);
    }

    #[test]
    fn put_and_delete_undo_rollbacks_preserve_concurrent_external_saves() {
        let dir = LocalTmp::new("undo-concurrent");
        let vault = dir.0.join("vault");
        let trash = vault.join(".sync-trash");
        fs::create_dir_all(&vault).unwrap();

        // 1. PUT create undo: editor modifies newly created file in-place (same size + mtime) -> NOT deleted!
        let (tmp_c, mut guard_c) = create_temp_file(&vault).unwrap();
        let created_bytes = b"created-111";
        let edited_bytes = b"edited!-222"; // same 11 bytes
        let created_sha = hex_encode(&sha256_bytes(created_bytes));
        std::fs::File::write_all(&mut tmp_c.try_into_std().unwrap(), created_bytes).unwrap();
        let (_, undo_c) =
            commit_temp_file_create(&vault, &trash, "new.md", &mut guard_c, &created_sha).unwrap();

        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(vault.join("new.md"))
            .unwrap();
        let orig_st = fstat_raw(f.as_raw_fd()).unwrap();
        f.write_all(edited_bytes).unwrap();
        let ts = [
            libc::timespec {
                tv_sec: orig_st.st_mtime,
                tv_nsec: orig_st.st_mtime_nsec,
            },
            libc::timespec {
                tv_sec: orig_st.st_mtime,
                tv_nsec: orig_st.st_mtime_nsec,
            },
        ];
        assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) }, 0);
        drop(f);

        undo_c.rollback().unwrap();
        assert_eq!(fs::read(vault.join("new.md")).unwrap(), edited_bytes);

        // 2. PUT overwrite undo: editor atomically saves new version -> NOT overwritten, old backup kept!
        let v1 = b"overwrite-v1";
        let v1_sha = hex_encode(&sha256_bytes(v1));
        fs::write(vault.join("ov.md"), v1).unwrap();
        let DiskInspect::Present { sig: v1_sig, .. } = inspect_file_state(&vault, "ov.md").unwrap()
        else {
            panic!("expected Present");
        };
        let (tmp_o, mut guard_o) = create_temp_file(&vault).unwrap();
        let v2 = b"server-v2";
        let v2_sha = hex_encode(&sha256_bytes(v2));
        std::fs::File::write_all(&mut tmp_o.try_into_std().unwrap(), v2).unwrap();
        let (_, undo_o) = commit_temp_file_replace(
            &vault,
            &trash,
            "ov.md",
            &mut guard_o,
            &v2_sha,
            &v1_sig,
            &v1_sha,
        )
        .unwrap();

        let editor_v3 = b"editor-saved-v3-during-tx";
        fs::write(vault.join("ov.tmp.ed"), editor_v3).unwrap();
        fs::rename(vault.join("ov.tmp.ed"), vault.join("ov.md")).unwrap();

        undo_o.rollback().unwrap();
        assert_eq!(fs::read(vault.join("ov.md")).unwrap(), editor_v3);
        let trash_has_v1 = fs::read_dir(&trash).unwrap().flatten().any(|e| {
            let p = e.path().join("ov.md");
            p.exists() && fs::read(p).unwrap() == v1
        });
        assert!(trash_has_v1, "v1 backup must stay preserved in trash");

        // 2b. PUT overwrite undo with in-place edit of same size + mtime (hits post-RENAME_EXCHANGE check).
        let iv1 = b"inplace-orig";
        let iv1_sha = hex_encode(&sha256_bytes(iv1));
        fs::write(vault.join("ovi.md"), iv1).unwrap();
        let DiskInspect::Present { sig: iv1_sig, .. } =
            inspect_file_state(&vault, "ovi.md").unwrap()
        else {
            panic!("expected Present");
        };
        let (tmp_oi, mut guard_oi) = create_temp_file(&vault).unwrap();
        let iv2 = b"upload-1111"; // 11 bytes
        let iv3 = b"editor-2222"; // exact same 11 bytes
        let iv2_sha = hex_encode(&sha256_bytes(iv2));
        std::fs::File::write_all(&mut tmp_oi.try_into_std().unwrap(), iv2).unwrap();
        let (_, undo_oi) = commit_temp_file_replace(
            &vault,
            &trash,
            "ovi.md",
            &mut guard_oi,
            &iv2_sha,
            &iv1_sig,
            &iv1_sha,
        )
        .unwrap();

        let mut fi = fs::OpenOptions::new()
            .write(true)
            .open(vault.join("ovi.md"))
            .unwrap();
        let oi_st = fstat_raw(fi.as_raw_fd()).unwrap();
        fi.write_all(iv3).unwrap();
        let ts_i = [
            libc::timespec {
                tv_sec: oi_st.st_mtime,
                tv_nsec: oi_st.st_mtime_nsec,
            },
            libc::timespec {
                tv_sec: oi_st.st_mtime,
                tv_nsec: oi_st.st_mtime_nsec,
            },
        ];
        assert_eq!(unsafe { libc::futimens(fi.as_raw_fd(), ts_i.as_ptr()) }, 0);
        drop(fi);

        undo_oi.rollback().unwrap();
        assert_eq!(fs::read(vault.join("ovi.md")).unwrap(), iv3);
        let trash_has_iv1 = fs::read_dir(&trash).unwrap().flatten().any(|e| {
            let p = e.path().join("ovi.md");
            p.exists() && fs::read(p).unwrap() == iv1
        });
        assert!(trash_has_iv1, "iv1 backup must stay preserved in trash");

        // 3. DELETE undo: editor recreates deleted file -> NOT overwritten, deleted backup kept in trash!
        let del_orig = b"deleted-original";
        let del_sha = hex_encode(&sha256_bytes(del_orig));
        fs::write(vault.join("del.md"), del_orig).unwrap();
        let DiskInspect::Present { sig: del_sig, .. } =
            inspect_file_state(&vault, "del.md").unwrap()
        else {
            panic!("expected Present");
        };
        let undo_d = delete_to_trash_checked(&vault, &trash, "del.md", &del_sig, &del_sha).unwrap();
        assert!(!vault.join("del.md").exists());

        let editor_recreated = b"brand-new-file-from-editor";
        fs::write(vault.join("del.md"), editor_recreated).unwrap();

        undo_d.rollback().unwrap();
        assert_eq!(fs::read(vault.join("del.md")).unwrap(), editor_recreated);
        let trash_has_del = fs::read_dir(&trash).unwrap().flatten().any(|e| {
            let p = e.path().join("del.md");
            p.exists() && fs::read(p).unwrap() == del_orig
        });
        assert!(
            trash_has_del,
            "deleted original must stay preserved in trash"
        );
    }

    #[test]
    fn delete_restores_staged_file_on_hash_mismatch_and_trash_error() {
        let dir = LocalTmp::new("del-restore");
        let vault = dir.0.join("vault");
        let trash = vault.join(".sync-trash");
        fs::create_dir_all(&vault).unwrap();
        let content = b"editor-latest-content";
        let sha = hex_encode(&sha256_bytes(content));
        fs::write(vault.join("note.md"), content).unwrap();

        let vault_fd = open_dir_no_follow(&vault).unwrap();
        let leaf = to_cstr("note.md").unwrap();

        // 1. Hash mismatch after staging restores the file back to `vault/note.md`.
        let stale_sha = hex_encode(&sha256_bytes(b"stale-hash"));
        let res = stage_verify_and_delete(
            vault_fd.as_raw_fd(),
            &vault,
            &trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "note.md",
            &stale_sha,
            LeasePolicy::Mandatory,
        );
        assert!(matches!(res, Err(FsError::ConcurrentExternalChange)));
        assert_eq!(fs::read(vault.join("note.md")).unwrap(), content);

        // 2. Archiving error after staging (trash is a regular file, not a directory) restores `vault/note.md`.
        let bad_trash = dir.0.join("trash_is_file");
        fs::write(&bad_trash, b"not-a-dir").unwrap();
        let res = stage_verify_and_delete(
            vault_fd.as_raw_fd(),
            &vault,
            &bad_trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "note.md",
            &sha,
            LeasePolicy::Mandatory,
        );
        assert!(res.is_err());
        assert_eq!(fs::read(vault.join("note.md")).unwrap(), content);

        // No leftover staged `.tmp` files remain.
        let leftover_tmp: Vec<_> = fs::read_dir(&vault)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp"))
            .collect();
        assert!(leftover_tmp.is_empty());
    }

    #[test]
    fn rollback_preserves_file_when_editor_holds_open_writable_fd() {
        let dir = LocalTmp::new("open-fd-write");
        let vault = dir.0.join("vault");
        let trash = vault.join(".sync-trash");
        fs::create_dir_all(&vault).unwrap();

        // Editor holds an open writable fd to newly created file during PUT create rollback.
        let (tmp_c, mut guard_c) = create_temp_file(&vault).unwrap();
        let initial = b"initial-uploaded-bytes";
        let initial_sha = hex_encode(&sha256_bytes(initial));
        std::fs::File::write_all(&mut tmp_c.try_into_std().unwrap(), initial).unwrap();
        let (_, undo_c) =
            commit_temp_file_create(&vault, &trash, "open.md", &mut guard_c, &initial_sha).unwrap();

        let mut editor_fd = fs::OpenOptions::new()
            .write(true)
            .open(vault.join("open.md"))
            .unwrap();

        // Rollback detects the active writable fd via F_SETLEASE and refuses to unlink the file.
        undo_c.rollback().unwrap();

        let late_write = b"editor-wrote-through-open-fd";
        editor_fd.set_len(0).unwrap();
        editor_fd.seek(SeekFrom::Start(0)).unwrap();
        editor_fd.write_all(late_write).unwrap();
        editor_fd.sync_data().unwrap();
        drop(editor_fd);

        assert_eq!(fs::read(vault.join("open.md")).unwrap(), late_write);
    }

    #[test]
    fn unavailable_lease_refuses_mutations_without_publishing_upload() {
        let dir = LocalTmp::new("lease-unavail");
        let vault = dir.0.join("vault");
        let trash = vault.join(".sync-trash");
        fs::create_dir_all(&vault).unwrap();

        // 1. PUT create refuses before creating the working file when F_SETLEASE is unavailable.
        let (tmp_c, mut guard_c) = create_temp_file(&vault).unwrap();
        let create_bytes = b"must-not-be-created";
        let create_sha = hex_encode(&sha256_bytes(create_bytes));
        std::fs::File::write_all(&mut tmp_c.try_into_std().unwrap(), create_bytes).unwrap();
        let res = commit_temp_file_create_with_policy(
            &vault,
            &trash,
            "fresh.md",
            &mut guard_c,
            &create_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        drop(guard_c);
        assert!(!vault.join("fresh.md").exists());

        // 2. PUT replace refuses BEFORE RENAME_EXCHANGE; rejected upload is never published.
        let orig = b"existing-original-v1";
        let orig_sha = hex_encode(&sha256_bytes(orig));
        fs::write(vault.join("doc.md"), orig).unwrap();
        let DiskInspect::Present { sig: orig_sig, .. } =
            inspect_file_state(&vault, "doc.md").unwrap()
        else {
            panic!("expected Present");
        };

        let (tmp_r, mut guard_r) = create_temp_file(&vault).unwrap();
        let rejected_upload = b"rejected-put-v2";
        let rejected_sha = hex_encode(&sha256_bytes(rejected_upload));
        std::fs::File::write_all(&mut tmp_r.try_into_std().unwrap(), rejected_upload).unwrap();
        let res = commit_temp_file_replace_with_policy(
            &vault,
            &trash,
            "doc.md",
            &mut guard_r,
            &rejected_sha,
            &orig_sig,
            &orig_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        drop(guard_r);
        assert_eq!(fs::read(vault.join("doc.md")).unwrap(), orig);
        assert!(!trash.exists());

        // 3. DELETE refuses BEFORE detaching the working file when F_SETLEASE is unavailable.
        let res = delete_to_trash_checked_with_policy(
            &vault,
            &trash,
            "doc.md",
            &orig_sig,
            &orig_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        assert_eq!(fs::read(vault.join("doc.md")).unwrap(), orig);
        assert!(!trash.exists());

        // Zero leftover `.tmp` files after all three pre-mutation refusals.
        let leftover_tmp: Vec<_> = fs::read_dir(&vault)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp"))
            .collect();
        assert!(leftover_tmp.is_empty());

        // 4. Defense-in-depth: even if F_SETLEASE fails AFTER RENAME_EXCHANGE, rollback keeps
        // the original file at `doc.md` and NEVER swaps the rejected upload back onto `doc.md`.
        let vault_fd = open_dir_no_follow(&vault).unwrap();
        let leaf = to_cstr("doc.md").unwrap();
        let (tmp_d, mut guard_d) = create_temp_file(&vault).unwrap();
        std::fs::File::write_all(&mut tmp_d.try_into_std().unwrap(), rejected_upload).unwrap();
        let res = exchange_and_archive_replace(
            vault_fd.as_raw_fd(),
            &vault,
            &trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "doc.md",
            &mut guard_d,
            &rejected_sha,
            &orig_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        drop(guard_d);
        assert_eq!(
            fs::read(vault.join("doc.md")).unwrap(),
            orig,
            "rejected upload must never remain published at working path"
        );

        // 5. Defense-in-depth: DELETE failure after staging restores `doc.md` cleanly.
        let res = stage_verify_and_delete(
            vault_fd.as_raw_fd(),
            &vault,
            &trash,
            vault_fd.as_raw_fd(),
            &leaf,
            "doc.md",
            &orig_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        assert_eq!(fs::read(vault.join("doc.md")).unwrap(), orig);
    }

    #[test]
    fn cross_fs_move_preserves_source_on_open_fd_and_post_copy_writes() {
        let dir = LocalTmp::new("cross-fs-move");
        let src_dir = dir.0.join("src");
        let dst_dir = dir.0.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_fd = open_dir_no_follow(&src_dir).unwrap();
        let dst_fd = open_dir_no_follow(&dst_dir).unwrap();

        // 1. External writer holds an open writable fd -> F_SETLEASE rejects move and preserves source.
        fs::write(src_dir.join("held.md"), b"before-write").unwrap();
        let mut editor_fd = fs::OpenOptions::new()
            .write(true)
            .open(src_dir.join("held.md"))
            .unwrap();
        let c_held = to_cstr("held.md").unwrap();
        let res = move_across_fs_checked(src_fd.as_raw_fd(), &c_held, dst_fd.as_raw_fd(), &c_held);
        assert!(matches!(res, Err(FsError::ConcurrentExternalChange)));
        assert!(!dst_dir.join("held.md").exists());

        editor_fd.set_len(0).unwrap();
        editor_fd.seek(SeekFrom::Start(0)).unwrap();
        editor_fd.write_all(b"written-after-refused-move").unwrap();
        drop(editor_fd);
        assert_eq!(
            fs::read(src_dir.join("held.md")).unwrap(),
            b"written-after-refused-move"
        );

        // 2. When F_SETLEASE is unavailable (e.g. foreign UID / EACCES), both rollback unlink
        // and cross-FS move MUST fail closed and preserve the file.
        let unavail_bytes = b"foreign-uid-file";
        let unavail_sha = hex_encode(&sha256_bytes(unavail_bytes));
        fs::write(src_dir.join("unavail.md"), unavail_bytes).unwrap();
        let unavail_sig = stat_sig(
            &fstatat_no_follow(src_fd.as_raw_fd(), &to_cstr("unavail.md").unwrap()).unwrap(),
        );
        let c_unavail = to_cstr("unavail.md").unwrap();

        let outcome = verify_and_unlink_upload(
            src_fd.as_raw_fd(),
            &c_unavail,
            &unavail_sig,
            &unavail_sha,
            LeasePolicy::SimulateUnavailable,
        );
        assert_eq!(outcome, UnlinkCheck::LeaseUnavailable);
        assert_eq!(fs::read(src_dir.join("unavail.md")).unwrap(), unavail_bytes);

        let res = move_across_fs_checked_with_hook(
            src_fd.as_raw_fd(),
            &c_unavail,
            dst_fd.as_raw_fd(),
            &c_unavail,
            LeasePolicy::SimulateUnavailable,
            || {},
        );
        assert!(matches!(res, Err(FsError::Io(_))));
        assert!(!dst_dir.join("unavail.md").exists());
        assert_eq!(fs::read(src_dir.join("unavail.md")).unwrap(), unavail_bytes);

        // 3. Lease break via hardlink during transfer triggers SIGIO: server MUST stay alive,
        // detect `!lease.is_intact()`, abort unlink, and release lease so the writer completes.
        let linked_path = src_dir.join("linked.md");
        let hardlink_path = src_dir.join("linked_alias.md");
        fs::write(&linked_path, b"before-lease-break").unwrap();
        fs::hard_link(&linked_path, &hardlink_path).unwrap();

        let c_linked = to_cstr("linked.md").unwrap();
        let hl_for_thread = hardlink_path.clone();
        let mut writer_handle: Option<std::thread::JoinHandle<()>> = None;

        let res = move_across_fs_checked_with_hook(
            src_fd.as_raw_fd(),
            &c_linked,
            dst_fd.as_raw_fd(),
            &c_linked,
            LeasePolicy::Mandatory,
            || {
                // Opening a hardlink for write while F_RDLCK is held triggers SIGIO + lease break.
                let handle = std::thread::spawn(move || {
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .open(&hl_for_thread)
                        .unwrap();
                    f.set_len(0).unwrap();
                    f.seek(SeekFrom::Start(0)).unwrap();
                    f.write_all(b"written-after-sigio-lease-break").unwrap();
                    f.sync_data().unwrap();
                });
                // Give the kernel time to send SIGIO and mark our lease broken.
                std::thread::sleep(std::time::Duration::from_millis(50));
                writer_handle = Some(handle);
            },
        );

        assert!(matches!(res, Err(FsError::ConcurrentExternalChange)));
        writer_handle.unwrap().join().unwrap();
        assert!(!dst_dir.join("linked.md").exists());
        assert_eq!(
            fs::read(&linked_path).unwrap(),
            b"written-after-sigio-lease-break"
        );

        // 4. Stable file with no active writer copies cleanly and unlinks source.
        fs::write(src_dir.join("clean.md"), b"clean-stable").unwrap();
        let c_clean = to_cstr("clean.md").unwrap();
        move_across_fs_checked(src_fd.as_raw_fd(), &c_clean, dst_fd.as_raw_fd(), &c_clean).unwrap();
        assert!(!src_dir.join("clean.md").exists());
        assert_eq!(fs::read(dst_dir.join("clean.md")).unwrap(), b"clean-stable");
    }

    #[test]
    fn real_exdev_archive_preserves_open_fd_writer_across_mounts() {
        // Exercise genuine kernel EXDEV when `/tmp` and `/dev/shm` reside on distinct filesystems.
        let Ok(tmp_meta) = fs::metadata("/tmp") else {
            return;
        };
        let Ok(shm_meta) = fs::metadata("/dev/shm") else {
            return;
        };
        use std::os::unix::fs::MetadataExt;
        if tmp_meta.dev() == shm_meta.dev() {
            return;
        }

        let suffix = hex_encode(&random_bytes::<6>().unwrap());
        let vault_root = PathBuf::from(format!("/tmp/plainsync-exdev-v-{suffix}"));
        let trash_root = PathBuf::from(format!("/dev/shm/plainsync-exdev-t-{suffix}"));
        fs::create_dir_all(&vault_root).unwrap();
        fs::create_dir_all(&trash_root).unwrap();

        struct CleanupPair(PathBuf, PathBuf);
        impl Drop for CleanupPair {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _cleanup = CleanupPair(vault_root.clone(), trash_root.clone());
        let vault = fs::canonicalize(&vault_root).unwrap();
        let trash = fs::canonicalize(&trash_root).unwrap();
        let vault_fd = open_dir_no_follow(&vault).unwrap();

        // 1. Real EXDEV archive succeeds on a stable file.
        fs::write(vault.join("ok.tmp"), b"cross-fs-archived").unwrap();
        let c_ok = to_cstr("ok.tmp").unwrap();
        let backup =
            archive_staged_to_trash(&vault, &trash, vault_fd.as_raw_fd(), &c_ok, "notes/ok.md")
                .unwrap();
        assert!(!vault.join("ok.tmp").exists());
        assert_eq!(
            fs::read(trash.join(&backup.snapshot_name).join("notes/ok.md")).unwrap(),
            b"cross-fs-archived"
        );

        // 2. Real EXDEV archive refuses to unlink a file with an open writable fd and cleans snapshot.
        fs::write(vault.join("busy.tmp"), b"initial").unwrap();
        let mut open_writer = fs::OpenOptions::new()
            .write(true)
            .open(vault.join("busy.tmp"))
            .unwrap();
        let c_busy = to_cstr("busy.tmp").unwrap();
        let res = archive_staged_to_trash(
            &vault,
            &trash,
            vault_fd.as_raw_fd(),
            &c_busy,
            "notes/busy.md",
        );
        assert!(matches!(res, Err(FsError::ConcurrentExternalChange)));
        assert!(vault.join("busy.tmp").exists());
        open_writer.set_len(0).unwrap();
        open_writer.seek(SeekFrom::Start(0)).unwrap();
        open_writer.write_all(b"saved-via-open-fd-exdev").unwrap();
        drop(open_writer);
        assert_eq!(
            fs::read(vault.join("busy.tmp")).unwrap(),
            b"saved-via-open-fd-exdev"
        );

        // Only the 1st snapshot should exist in `trash`; the failed 2nd snapshot was cleaned up.
        assert_eq!(fs::read_dir(&trash).unwrap().count(), 1);
    }
}
