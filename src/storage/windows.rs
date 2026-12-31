use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use unicode_normalization::UnicodeNormalization;

use super::{
    DiskNodeSig, FileStatSig, FsError, OpenedFile, SNAPSHOT_PREFIX, WalkResult, WalkedFile,
    hash_open_file_checked, now_unix_secs, parse_snapshot_timestamp,
};
use crate::paths::{IgnoreRules, MAX_PATH_BYTES};
use crate::token::{hex_encode, random_bytes};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const GENERIC_READ: u32 = 0x8000_0000;
const OPEN_EXISTING: u32 = 3;
const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 0x0000_0002;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;
const ERROR_NOT_SAME_DEVICE: i32 = 17;
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;
const ERROR_FILE_EXISTS: i32 = 80;
const ERROR_ALREADY_EXISTS: i32 = 183;
const ERROR_DIRECTORY: i32 = 267;
const ERROR_UNABLE_TO_REMOVE_REPLACED: i32 = 1175;
const ERROR_UNABLE_TO_MOVE_REPLACEMENT: i32 = 1176;
const ERROR_UNABLE_TO_MOVE_REPLACEMENT_2: i32 = 1177;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FILETIME {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BY_HANDLE_FILE_INFORMATION {
    dw_file_attributes: u32,
    ft_creation_time: FILETIME,
    ft_last_access_time: FILETIME,
    ft_last_write_time: FILETIME,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;

    fn GetFileInformationByHandle(
        h_file: *mut c_void,
        lp_file_information: *mut BY_HANDLE_FILE_INFORMATION,
    ) -> i32;

    fn GetFinalPathNameByHandleW(
        h_file: *mut c_void,
        lpsz_file_path: *mut u16,
        cch_file_path: u32,
        dw_flags: u32,
    ) -> u32;

    fn ReplaceFileW(
        lp_replaced_file_name: *const u16,
        lp_replacement_file_name: *const u16,
        lp_backup_file_name: *const u16,
        dw_replace_flags: u32,
        lp_exclude: *mut c_void,
        lp_reserved: *mut c_void,
    ) -> i32;

    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

pub(crate) fn io_error_to_fs_error(err: io::Error) -> FsError {
    match err.raw_os_error() {
        Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND) => FsError::NotFound,
        Some(ERROR_DIRECTORY) => {
            FsError::Conflict(format!("path conflicts with file or directory: {err}"))
        }
        Some(ERROR_SHARING_VIOLATION) | Some(ERROR_LOCK_VIOLATION) => {
            FsError::ConcurrentExternalChange
        }
        _ if err.kind() == io::ErrorKind::NotFound => FsError::NotFound,
        _ => FsError::Io(err),
    }
}

/// Removes the temporary file automatically unless disarmed after commit.
pub struct TempFileGuard {
    vault_root: PathBuf,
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
        if let Some(name) = self.tmp_name.take() {
            let _ = fs::remove_file(self.vault_root.join(name));
        }
    }
}

#[derive(Debug, Clone)]
struct TrashBackup {
    snapshot_name: String,
    rel_path: String,
}

#[derive(Debug, Clone)]
enum DisplacedBackup {
    Trash(TrashBackup),
    StagedTemp { tmp_name: String, rel_path: String },
}

pub struct PutUndo {
    vault_root: PathBuf,
    trash_dir: PathBuf,
    rel_path: String,
    created_sig: FileStatSig,
    created_sha256: String,
    backup: Option<DisplacedBackup>,
}

impl PutUndo {
    pub fn commit(self) {
        if let Some(DisplacedBackup::StagedTemp { tmp_name, .. }) = self.backup {
            let _ = fs::remove_file(self.vault_root.join(tmp_name));
        }
    }

    pub fn rollback(self) -> Result<(), FsError> {
        match self.backup {
            None => rollback_put_create(
                &self.vault_root,
                &self.rel_path,
                &self.created_sig,
                &self.created_sha256,
            ),
            Some(DisplacedBackup::StagedTemp { tmp_name, rel_path }) => {
                rollback_put_overwrite_staged(
                    &self.vault_root,
                    &rel_path,
                    &self.created_sig,
                    &self.created_sha256,
                    &tmp_name,
                )
            }
            Some(DisplacedBackup::Trash(backup)) => rollback_put_overwrite_trash(
                &self.vault_root,
                &self.trash_dir,
                &self.rel_path,
                &self.created_sig,
                &self.created_sha256,
                &backup,
            ),
        }
    }
}

pub struct DeleteUndo {
    vault_root: PathBuf,
    trash_dir: PathBuf,
    backup: Option<DisplacedBackup>,
}

impl DeleteUndo {
    pub fn commit(self) {
        if let Some(DisplacedBackup::StagedTemp { tmp_name, .. }) = self.backup {
            let _ = fs::remove_file(self.vault_root.join(tmp_name));
        }
    }

    pub fn rollback(self) -> Result<(), FsError> {
        match self.backup {
            Some(DisplacedBackup::StagedTemp { tmp_name, rel_path }) => {
                restore_staged_noreplace(&self.vault_root, &tmp_name, &rel_path)
            }
            Some(DisplacedBackup::Trash(backup)) => {
                restore_from_trash_noreplace(&self.vault_root, &self.trash_dir, &backup)
            }
            None => Ok(()),
        }
    }
}

pub fn create_temp_file(vault_root: &Path) -> Result<(tokio::fs::File, TempFileGuard), FsError> {
    let (_root_handle, root_final) = open_dir_handle_no_reparse(vault_root)?;
    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let tmp_name = format!(".plainsync-{suffix}.tmp");
    let tmp_path = root_final.join(&tmp_name);
    let std_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    let guard = TempFileGuard {
        vault_root: root_final,
        tmp_name: Some(tmp_name),
    };
    Ok((tokio::fs::File::from_std(std_file), guard))
}

pub fn file_stat_sig(file: &fs::File) -> Result<FileStatSig, FsError> {
    let info = handle_file_info(file.as_raw_handle())?;
    Ok(info_to_sig(&info))
}

pub fn open_file_for_read(vault_root: &Path, rel_path: &str) -> Result<OpenedFile, FsError> {
    let (_parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => return Ok(OpenedFile::Missing),
            Err(FsError::Conflict(msg)) => return Ok(OpenedFile::ReplacedByOtherType(msg)),
            Err(e) => return Err(e),
        };

    let target_path = parent_final.join(&leaf);
    let handle = match open_handle_no_reparse(
        &target_path,
        GENERIC_READ,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => h,
        Err(FsError::NotFound) => return Ok(OpenedFile::Missing),
        Err(FsError::Conflict(msg)) => return Ok(OpenedFile::ReplacedByOtherType(msg)),
        Err(e) => return Err(e),
    };

    let info = handle_file_info(handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(FsError::Symlink(format!(
            "reparse point / symlink is not allowed at {rel_path}"
        )));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Ok(OpenedFile::ReplacedByOtherType(format!(
            "target path is a directory on disk: {rel_path}"
        )));
    }

    let final_path = handle_final_path(handle.as_raw_handle())?;
    if !path_inside_parent(&final_path, &parent_final) {
        return Err(FsError::Symlink(format!(
            "file resolved outside verified directory: {rel_path}"
        )));
    }

    let sig = info_to_sig(&info);
    let file = fs::File::from(handle);
    Ok(OpenedFile::Present { file, sig })
}

pub fn stat_rel_path_sig_no_follow(
    vault_root: &Path,
    rel_path: &str,
) -> Result<Option<DiskNodeSig>, FsError> {
    let (_parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) | Err(FsError::Conflict(_)) => return Ok(None),
            Err(FsError::Symlink(_)) => return Ok(Some(DiskNodeSig::Other)),
            Err(e) => return Err(e),
        };

    let target_path = parent_final.join(&leaf);
    let handle = match open_handle_no_reparse(
        &target_path,
        0,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => h,
        Err(FsError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };

    let info = handle_file_info(handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(Some(DiskNodeSig::Other));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Ok(Some(DiskNodeSig::Dir));
    }
    Ok(Some(DiskNodeSig::File(info_to_sig(&info))))
}

pub fn walk_dir_no_follow(
    vault_root: &Path,
    start_rel: Option<&str>,
    ignore: &IgnoreRules,
) -> Result<WalkResult, FsError> {
    let (_root_handle, mut cur_dir) = open_dir_handle_no_reparse(vault_root)?;
    let start_prefix = match start_rel {
        Some(rel) if !rel.is_empty() => {
            for seg in rel.split('/') {
                let next = cur_dir.join(seg);
                let (_h, next_final) = open_single_dir_child_no_reparse(&cur_dir, &next)?;
                cur_dir = next_final;
            }
            rel
        }
        _ => "",
    };

    let mut result = WalkResult::default();
    walk_recursive(&cur_dir, start_prefix, ignore, &mut result);
    Ok(result)
}

fn walk_recursive(dir_path: &Path, prefix: &str, ignore: &IgnoreRules, out: &mut WalkResult) {
    let rd = match fs::read_dir(dir_path) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(dir = prefix, error = ?e, "failed to read directory during scan; skipping");
            return;
        }
    };

    let mut entries: Vec<OsString> = Vec::new();
    for entry in rd {
        match entry {
            Ok(e) => entries.push(e.file_name()),
            Err(e) => {
                tracing::warn!(dir = prefix, error = ?e, "failed to read directory entry during scan");
            }
        }
    }
    entries.sort();

    for name in entries {
        let Some(name_str) = name.to_str() else {
            out.skipped_invalid += 1;
            continue;
        };
        let rel_path = if prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full_path = dir_path.join(&name);

        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(path = %rel_path, error = ?e, "failed to stat entry during scan; skipping");
                continue;
            }
        };

        let attrs = meta.file_attributes();
        if meta.file_type().is_symlink() || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }

        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            let nfc: String = rel_path.nfc().collect();
            if ignore.is_dir_ignored(&nfc) {
                continue;
            }
            if rel_path.len() > MAX_PATH_BYTES {
                tracing::warn!(path = %rel_path, "skipping overly deep directory on disk");
                out.skipped_invalid += 1;
                continue;
            }
            match open_single_dir_child_no_reparse(dir_path, &full_path) {
                Ok((_dir_handle, sub_final)) => {
                    walk_recursive(&sub_final, &rel_path, ignore, out);
                }
                Err(FsError::NotFound) | Err(FsError::Symlink(_)) => continue,
                Err(e) => {
                    tracing::warn!(path = %rel_path, error = ?e, "skipping unreadable directory during scan");
                }
            }
        } else if meta.file_type().is_file() {
            let nfc: String = rel_path.nfc().collect();
            if ignore.is_ignored(&nfc) {
                continue;
            }
            let handle = match open_handle_no_reparse(
                &full_path,
                0,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ) {
                Ok(h) => h,
                Err(_) => continue,
            };
            let Ok(info) = handle_file_info(handle.as_raw_handle()) else {
                continue;
            };
            if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            {
                continue;
            }
            let sig = info_to_sig(&info);
            out.files.push(WalkedFile {
                rel_path,
                size: sig.size,
                mtime_ns: sig.mtime_ns,
            });
        }
    }
}

pub fn commit_temp_file_create(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    temp_guard: &mut TempFileGuard,
    uploaded_sha256: &str,
    _use_trash: bool,
) -> Result<(i64, PutUndo), FsError> {
    let (_root_handle, root_final) = open_dir_handle_no_reparse(vault_root)?;
    let tmp_path = root_final.join(temp_guard.tmp_name());
    let uploaded_sig = stat_path_no_reparse(&tmp_path)?;

    let (_parent_handle, parent_final, leaf) =
        open_parent_dir_no_reparse(vault_root, rel_path, true)?;
    let target_path = parent_final.join(&leaf);

    // MoveFileExW without MOVEFILE_REPLACE_EXISTING fails if target already exists.
    match move_file_noreplace(&tmp_path, &target_path) {
        Ok(()) => {}
        Err(FsError::Io(ref e)) if is_already_exists(e) => {
            return Err(FsError::ConcurrentExternalChange);
        }
        Err(e) => return Err(e),
    }

    temp_guard.disarm();
    let final_sig = stat_path_no_reparse(&target_path)?;
    let undo = PutUndo {
        vault_root: root_final,
        trash_dir: trash_dir.to_path_buf(),
        rel_path: rel_path.to_string(),
        created_sig: uploaded_sig,
        created_sha256: uploaded_sha256.to_string(),
        backup: None,
    };
    Ok((final_sig.mtime_ns, undo))
}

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
    let (_root_handle, root_final) = open_dir_handle_no_reparse(vault_root)?;
    let (_parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
            Err(e) => return Err(e),
        };
    let target_path = parent_final.join(&leaf);

    // Verify target is a regular non-reparse file matching expected_sig before ReplaceFileW.
    match stat_path_sig_kind(&target_path)? {
        Some(DiskNodeSig::File(sig)) if sig == *expected_sig => {}
        Some(DiskNodeSig::Other) => {
            return Err(FsError::Symlink(format!(
                "reparse point / symlink is not allowed at {rel_path}"
            )));
        }
        _ => return Err(FsError::ConcurrentExternalChange),
    }

    let tmp_path = root_final.join(temp_guard.tmp_name());
    let uploaded_sig = stat_path_no_reparse(&tmp_path)?;

    let bak_suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let bak_name = format!(".plainsync-bak-{bak_suffix}.tmp");
    let bak_path = root_final.join(&bak_name);

    // Atomic replacement on same volume: target gets tmp, displaced target moves to bak_path.
    if let Err(err) = replace_file_with_backup(&target_path, &tmp_path, &bak_path) {
        if err.raw_os_error() == Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT_2) {
            // Partial failure: attempt to restore backup back to target and preserve both files.
            let _ = move_file_noreplace(&bak_path, &target_path);
            temp_guard.disarm();
            return Err(FsError::Io(err));
        }
        let _ = fs::remove_file(&bak_path);
        return Err(match err.raw_os_error() {
            Some(ERROR_FILE_NOT_FOUND)
            | Some(ERROR_PATH_NOT_FOUND)
            | Some(ERROR_SHARING_VIOLATION)
            | Some(ERROR_LOCK_VIOLATION)
            | Some(ERROR_UNABLE_TO_REMOVE_REPLACED) => FsError::ConcurrentExternalChange,
            Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT) => FsError::Io(err),
            _ => FsError::from(err),
        });
    }

    // tmp_path has now been moved to target_path; displaced file is at bak_path.
    let displaced_sha = match hash_path_no_reparse(&bak_path) {
        Ok((_, sha)) => sha,
        Err(_) => {
            let _ = restore_after_replace_mismatch(
                &root_final,
                &target_path,
                &bak_path,
                &uploaded_sig,
                uploaded_sha256,
            );
            temp_guard.disarm();
            return Err(FsError::ConcurrentExternalChange);
        }
    };

    if displaced_sha != expected_sha256 {
        let _ = restore_after_replace_mismatch(
            &root_final,
            &target_path,
            &bak_path,
            &uploaded_sig,
            uploaded_sha256,
        );
        temp_guard.disarm();
        return Err(FsError::ConcurrentExternalChange);
    }

    temp_guard.disarm();

    let backup = if use_trash {
        match archive_staged_to_trash(&root_final, trash_dir, &bak_path, rel_path) {
            Ok(b) => DisplacedBackup::Trash(b),
            Err(err) => {
                let _ = restore_after_replace_mismatch(
                    &root_final,
                    &target_path,
                    &bak_path,
                    &uploaded_sig,
                    uploaded_sha256,
                );
                return Err(err);
            }
        }
    } else {
        DisplacedBackup::StagedTemp {
            tmp_name: bak_name,
            rel_path: rel_path.to_string(),
        }
    };

    let final_sig = stat_path_no_reparse(&target_path)?;
    let undo = PutUndo {
        vault_root: root_final,
        trash_dir: trash_dir.to_path_buf(),
        rel_path: rel_path.to_string(),
        created_sig: final_sig.clone(),
        created_sha256: uploaded_sha256.to_string(),
        backup: Some(backup),
    };
    Ok((final_sig.mtime_ns, undo))
}

pub fn delete_to_trash_checked(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    expected_sig: &FileStatSig,
    expected_sha256: &str,
    use_trash: bool,
) -> Result<DeleteUndo, FsError> {
    let (_root_handle, root_final) = open_dir_handle_no_reparse(vault_root)?;
    let (parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
            Err(e) => return Err(e),
        };
    let target_path = parent_final.join(&leaf);

    match stat_path_sig_kind(&target_path)? {
        Some(DiskNodeSig::File(sig)) if sig == *expected_sig => {}
        Some(DiskNodeSig::Other) => {
            return Err(FsError::Symlink(format!(
                "reparse point / symlink is not allowed at {rel_path}"
            )));
        }
        _ => return Err(FsError::ConcurrentExternalChange),
    }

    let suffix = hex_encode(&random_bytes::<12>().map_err(io::Error::other)?);
    let stage_name = format!(".plainsync-del-{suffix}.tmp");
    let stage_path = root_final.join(&stage_name);

    match move_file_noreplace(&target_path, &stage_path) {
        Ok(()) => {}
        Err(FsError::NotFound) => return Err(FsError::ConcurrentExternalChange),
        Err(e) => return Err(e),
    }

    let actual_sha = match hash_path_no_reparse(&stage_path) {
        Ok((_, sha)) => sha,
        Err(_) => {
            let _ = move_file_noreplace(&stage_path, &target_path);
            return Err(FsError::ConcurrentExternalChange);
        }
    };

    if actual_sha != expected_sha256 {
        let _ = move_file_noreplace(&stage_path, &target_path);
        return Err(FsError::ConcurrentExternalChange);
    }

    let backup = if use_trash {
        match archive_staged_to_trash(&root_final, trash_dir, &stage_path, rel_path) {
            Ok(b) => DisplacedBackup::Trash(b),
            Err(err) => {
                let _ = move_file_noreplace(&stage_path, &target_path);
                return Err(err);
            }
        }
    } else {
        DisplacedBackup::StagedTemp {
            tmp_name: stage_name,
            rel_path: rel_path.to_string(),
        }
    };

    drop(parent_handle);
    cleanup_empty_parents(&root_final, rel_path);

    Ok(DeleteUndo {
        vault_root: root_final,
        trash_dir: trash_dir.to_path_buf(),
        backup: Some(backup),
    })
}

pub fn cleanup_expired_trash(
    vault_root: &Path,
    trash_dir: &Path,
    ttl_days: u64,
) -> Result<usize, FsError> {
    if ttl_days == 0 {
        return Ok(0);
    }
    let (_handle, trash_final) = match open_trash_root(vault_root, trash_dir, false) {
        Ok(v) => v,
        Err(FsError::NotFound) => return Ok(0),
        Err(e) => return Err(e),
    };

    let cutoff = now_unix_secs().saturating_sub(ttl_days.saturating_mul(86_400));
    let rd = fs::read_dir(&trash_final)?;
    let mut removed = 0usize;

    for entry in rd {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(ts) = parse_snapshot_timestamp(name_str) else {
            continue;
        };
        let snap_path = trash_final.join(&name);
        let Ok(meta) = fs::symlink_metadata(&snap_path) else {
            continue;
        };
        let attrs = meta.file_attributes();
        if meta.file_type().is_symlink()
            || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            continue;
        }
        let result = if ts < cutoff {
            remove_dir_tree_no_reparse(&snap_path).map(|()| true)
        } else {
            prune_empty_dir_tree_no_reparse(&snap_path)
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

fn restore_after_replace_mismatch(
    root_final: &Path,
    target_path: &Path,
    bak_path: &Path,
    uploaded_sig: &FileStatSig,
    uploaded_sha256: &str,
) -> Result<(), FsError> {
    if !matches!(
        stat_path_sig_kind(target_path),
        Ok(Some(DiskNodeSig::File(sig))) if sig.size == uploaded_sig.size && sig.mtime_ns == uploaded_sig.mtime_ns
    ) {
        // Concurrent external edit already replaced target; do not clobber it.
        return Ok(());
    }
    let discard_suffix = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
    let discard_path = root_final.join(format!(".plainsync-rb-{discard_suffix}.tmp"));
    replace_file_with_backup(target_path, bak_path, &discard_path).map_err(FsError::from)?;
    if matches!(hash_path_no_reparse(&discard_path), Ok((_, sha)) if sha == uploaded_sha256) {
        let _ = fs::remove_file(&discard_path);
    } else {
        // External edit happened right before rollback swap; swap it back live.
        let restore_tmp = root_final.join(format!(".plainsync-rb2-{discard_suffix}.tmp"));
        if replace_file_with_backup(target_path, &discard_path, &restore_tmp).is_ok() {
            let _ = fs::remove_file(&restore_tmp);
        }
    }
    Ok(())
}

fn rollback_put_create(
    vault_root: &Path,
    rel_path: &str,
    created_sig: &FileStatSig,
    created_sha256: &str,
) -> Result<(), FsError> {
    let (parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        };
    let target_path = parent_final.join(&leaf);
    match stat_path_sig_kind(&target_path)? {
        Some(DiskNodeSig::File(sig))
            if sig.dev == created_sig.dev
                && sig.ino == created_sig.ino
                && sig.size == created_sig.size
                && sig.mtime_ns == created_sig.mtime_ns => {}
        _ => return Ok(()),
    }

    let suffix = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
    let stage_path = vault_root.join(format!(".plainsync-rb-{suffix}.tmp"));
    if move_file_noreplace(&target_path, &stage_path).is_err() {
        return Ok(());
    }
    if matches!(hash_path_no_reparse(&stage_path), Ok((_, sha)) if sha == created_sha256) {
        let _ = fs::remove_file(&stage_path);
        drop(parent_handle);
        cleanup_empty_parents(vault_root, rel_path);
    } else {
        let _ = move_file_noreplace(&stage_path, &target_path);
    }
    Ok(())
}

fn rollback_put_overwrite_staged(
    vault_root: &Path,
    rel_path: &str,
    created_sig: &FileStatSig,
    created_sha256: &str,
    tmp_name: &str,
) -> Result<(), FsError> {
    let bak_path = vault_root.join(tmp_name);
    let (_parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => {
                return restore_staged_noreplace(vault_root, tmp_name, rel_path);
            }
            Err(e) => return Err(e),
        };
    let target_path = parent_final.join(&leaf);
    match stat_path_sig_kind(&target_path)? {
        Some(DiskNodeSig::File(sig))
            if sig.dev == created_sig.dev
                && sig.ino == created_sig.ino
                && sig.size == created_sig.size
                && sig.mtime_ns == created_sig.mtime_ns =>
        {
            restore_after_replace_mismatch(
                vault_root,
                &target_path,
                &bak_path,
                created_sig,
                created_sha256,
            )
        }
        None => restore_staged_noreplace(vault_root, tmp_name, rel_path),
        _ => {
            let _ = fs::remove_file(&bak_path);
            Ok(())
        }
    }
}

fn rollback_put_overwrite_trash(
    vault_root: &Path,
    trash_dir: &Path,
    rel_path: &str,
    created_sig: &FileStatSig,
    created_sha256: &str,
    backup: &TrashBackup,
) -> Result<(), FsError> {
    let (_parent_handle, parent_final, leaf) =
        match open_parent_dir_no_reparse(vault_root, rel_path, false) {
            Ok(v) => v,
            Err(FsError::NotFound) => {
                return restore_from_trash_noreplace(vault_root, trash_dir, backup);
            }
            Err(e) => return Err(e),
        };
    let target_path = parent_final.join(&leaf);
    match stat_path_sig_kind(&target_path)? {
        Some(DiskNodeSig::File(sig))
            if sig.dev == created_sig.dev
                && sig.ino == created_sig.ino
                && sig.size == created_sig.size
                && sig.mtime_ns == created_sig.mtime_ns => {}
        None => return restore_from_trash_noreplace(vault_root, trash_dir, backup),
        _ => return Ok(()),
    }

    let (_trash_handle, trash_final) = open_trash_root(vault_root, trash_dir, false)?;
    let snap_dir = trash_final.join(&backup.snapshot_name);
    let (_src_parent_handle, src_parent_final, src_leaf) =
        open_parent_dir_no_reparse(&snap_dir, &backup.rel_path, false)?;
    let src_path = src_parent_final.join(&src_leaf);

    let suffix = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
    let stage_path = vault_root.join(format!(".plainsync-rb-{suffix}.tmp"));
    let moved_from_trash = match move_file_noreplace(&src_path, &stage_path) {
        Ok(()) => true,
        Err(FsError::Io(ref e)) if is_cross_device(e) => {
            copy_file_checked(&src_path, &stage_path)?;
            false
        }
        Err(e) => return Err(e),
    };

    let res = restore_after_replace_mismatch(
        vault_root,
        &target_path,
        &stage_path,
        created_sig,
        created_sha256,
    );
    if res.is_ok() {
        let _ = remove_dir_tree_no_reparse(&snap_dir);
    } else if moved_from_trash {
        let _ = move_file_noreplace(&stage_path, &src_path);
    } else {
        let _ = fs::remove_file(&stage_path);
    }
    res
}

fn restore_staged_noreplace(
    vault_root: &Path,
    tmp_name: &str,
    rel_path: &str,
) -> Result<(), FsError> {
    let stage_path = vault_root.join(tmp_name);
    let (_dst_parent_handle, dst_parent_final, dst_leaf) =
        open_parent_dir_no_reparse(vault_root, rel_path, true)?;
    let target_path = dst_parent_final.join(&dst_leaf);
    match move_file_noreplace(&stage_path, &target_path) {
        Ok(()) => Ok(()),
        Err(FsError::Io(ref e)) if is_already_exists(e) => {
            let _ = fs::remove_file(&stage_path);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn restore_from_trash_noreplace(
    vault_root: &Path,
    trash_dir: &Path,
    backup: &TrashBackup,
) -> Result<(), FsError> {
    let (_trash_handle, trash_final) = open_trash_root(vault_root, trash_dir, false)?;
    let snap_dir = trash_final.join(&backup.snapshot_name);
    let (_src_parent_handle, src_parent_final, src_leaf) =
        open_parent_dir_no_reparse(&snap_dir, &backup.rel_path, false)?;
    let src_path = src_parent_final.join(&src_leaf);
    let (_dst_parent_handle, dst_parent_final, dst_leaf) =
        open_parent_dir_no_reparse(vault_root, &backup.rel_path, true)?;
    let target_path = dst_parent_final.join(&dst_leaf);

    match move_file_noreplace(&src_path, &target_path) {
        Ok(()) => {}
        Err(FsError::Io(ref e)) if is_already_exists(e) => return Ok(()),
        Err(FsError::Io(ref e)) if is_cross_device(e) => {
            let suffix = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
            let tmp_path = vault_root.join(format!(".plainsync-restore-{suffix}.tmp"));
            copy_file_checked(&src_path, &tmp_path)?;
            match move_file_noreplace(&tmp_path, &target_path) {
                Ok(()) => {}
                Err(FsError::Io(ref e)) if is_already_exists(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(());
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            }
        }
        Err(e) => return Err(e),
    }

    let _ = remove_dir_tree_no_reparse(&snap_dir);
    Ok(())
}

fn archive_staged_to_trash(
    vault_root: &Path,
    trash_dir: &Path,
    staged_path: &Path,
    rel_path: &str,
) -> Result<TrashBackup, FsError> {
    let (_trash_handle, trash_final) = open_trash_root(vault_root, trash_dir, true)?;
    let ts = now_unix_secs().max(1_000_000_000);
    let rand = hex_encode(&random_bytes::<8>().map_err(io::Error::other)?);
    let snapshot_name = format!("{SNAPSHOT_PREFIX}{ts}-{rand}");
    let snap_path = trash_final.join(&snapshot_name);
    fs::create_dir(&snap_path)?;

    let (_dst_parent_handle, dst_parent_final, dst_leaf) =
        match open_parent_dir_no_reparse(&snap_path, rel_path, true) {
            Ok(v) => v,
            Err(err) => {
                let _ = remove_dir_tree_no_reparse(&snap_path);
                return Err(err);
            }
        };
    let dst_path = dst_parent_final.join(&dst_leaf);

    let move_res = match move_file_noreplace(staged_path, &dst_path) {
        Ok(()) => Ok(()),
        Err(FsError::Io(ref e)) if is_cross_device(e) => copy_file_checked(staged_path, &dst_path)
            .and_then(|()| fs::remove_file(staged_path).map_err(FsError::from)),
        Err(e) => Err(e),
    };

    if let Err(err) = move_res {
        let _ = remove_dir_tree_no_reparse(&snap_path);
        return Err(err);
    }

    Ok(TrashBackup {
        snapshot_name,
        rel_path: rel_path.to_string(),
    })
}

fn copy_file_checked(src: &Path, dst: &Path) -> Result<(), FsError> {
    let src_handle = open_handle_no_reparse(
        src,
        GENERIC_READ,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let info = handle_file_info(src_handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(FsError::Symlink("reparse point not allowed".into()));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(FsError::Conflict("source is not a regular file".into()));
    }
    let mut reader = fs::File::from(src_handle);
    let mut writer = OpenOptions::new().write(true).create_new(true).open(dst)?;
    if let Err(e) = io::copy(&mut reader, &mut writer) {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(FsError::from(e));
    }
    writer.sync_data()?;
    Ok(())
}

fn open_trash_root(
    vault_root: &Path,
    trash_dir: &Path,
    create_missing: bool,
) -> Result<(OwnedHandle, PathBuf), FsError> {
    if let Ok(rel) = trash_dir.strip_prefix(vault_root) {
        let (mut cur_handle, mut cur_final) = open_dir_handle_no_reparse(vault_root)?;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(FsError::Symlink("invalid trash_dir component".into()));
            };
            let next = cur_final.join(seg);
            let (h, f) = step_dir_no_reparse(&cur_final, &next, create_missing)?;
            cur_handle = h;
            cur_final = f;
        }
        return Ok((cur_handle, cur_final));
    }

    let mut cur = PathBuf::new();
    let mut last_handle: Option<OwnedHandle> = None;
    for comp in trash_dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) => {
                let parent = cur.clone();
                cur.push(seg);
                let (h, f) = step_dir_no_reparse(&parent, &cur, create_missing)?;
                last_handle = Some(h);
                cur = f;
            }
            _ => return Err(FsError::Symlink("invalid trash_dir component".into())),
        }
    }
    let handle = last_handle.ok_or_else(|| FsError::Symlink("invalid trash_dir".into()))?;
    Ok((handle, cur))
}

fn open_dir_handle_no_reparse(path: &Path) -> Result<(OwnedHandle, PathBuf), FsError> {
    let mut cur = PathBuf::new();
    let mut last_handle: Option<OwnedHandle> = None;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) => {
                let parent = cur.clone();
                cur.push(seg);
                let (h, f) = open_single_dir_child_no_reparse(&parent, &cur)?;
                last_handle = Some(h);
                cur = f;
            }
            _ => return Err(FsError::Symlink("invalid directory path component".into())),
        }
    }
    let handle = last_handle.ok_or_else(|| FsError::Conflict("empty directory path".into()))?;
    Ok((handle, cur))
}

fn open_single_dir_child_no_reparse(
    parent_final: &Path,
    child: &Path,
) -> Result<(OwnedHandle, PathBuf), FsError> {
    let handle = open_handle_no_reparse(
        child,
        0,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let info = handle_file_info(handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(FsError::Symlink(format!(
            "reparse point / symlink is not allowed: {}",
            child.display()
        )));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(FsError::Conflict(format!(
            "path component is not a directory: {}",
            child.display()
        )));
    }
    let final_path = handle_final_path(handle.as_raw_handle())?;
    if !parent_final.as_os_str().is_empty() && !path_inside_parent(&final_path, parent_final) {
        return Err(FsError::Symlink(format!(
            "directory escaped verified parent: {}",
            child.display()
        )));
    }
    Ok((handle, final_path))
}

fn step_dir_no_reparse(
    parent_final: &Path,
    child: &Path,
    create_missing: bool,
) -> Result<(OwnedHandle, PathBuf), FsError> {
    match open_single_dir_child_no_reparse(parent_final, child) {
        Ok(v) => Ok(v),
        Err(FsError::NotFound) if create_missing => {
            match fs::create_dir(child) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(FsError::from(e)),
            }
            open_single_dir_child_no_reparse(parent_final, child)
        }
        Err(e) => Err(e),
    }
}

fn open_parent_dir_no_reparse(
    root: &Path,
    rel_path: &str,
    create_missing: bool,
) -> Result<(OwnedHandle, PathBuf, String), FsError> {
    let segments: Vec<&str> = rel_path.split('/').collect();
    let (leaf, parents) = segments
        .split_last()
        .ok_or_else(|| FsError::Conflict("empty path".into()))?;

    let (mut cur_handle, mut cur_final) = open_dir_handle_no_reparse(root)?;
    for &seg in parents {
        let next = cur_final.join(seg);
        let (h, f) = step_dir_no_reparse(&cur_final, &next, create_missing)?;
        cur_handle = h;
        cur_final = f;
    }
    Ok((cur_handle, cur_final, (*leaf).to_string()))
}

fn cleanup_empty_parents(vault_root: &Path, rel_path: &str) {
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.len() <= 1 {
        return;
    }
    let parents = &segments[..segments.len() - 1];
    for depth in (0..parents.len()).rev() {
        let mut target = vault_root.to_path_buf();
        for &seg in &parents[..=depth] {
            target.push(seg);
        }
        if fs::remove_dir(&target).is_err() {
            break;
        }
    }
}

fn remove_dir_tree_no_reparse(dir_path: &Path) -> Result<(), FsError> {
    let (handle, verified) = open_dir_handle_no_reparse(dir_path)?;
    for entry in fs::read_dir(&verified)? {
        let entry = entry?;
        let child = verified.join(entry.file_name());
        let meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(FsError::from(e)),
        };
        let attrs = meta.file_attributes();
        if meta.file_type().is_symlink() || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                let _ = fs::remove_dir(&child);
            } else {
                let _ = fs::remove_file(&child);
            }
        } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            remove_dir_tree_no_reparse(&child)?;
        } else {
            fs::remove_file(&child)?;
        }
    }
    drop(handle);
    fs::remove_dir(&verified)?;
    Ok(())
}

fn prune_empty_dir_tree_no_reparse(dir_path: &Path) -> Result<bool, FsError> {
    let (handle, verified) = open_dir_handle_no_reparse(dir_path)?;
    let mut has_remaining = false;
    for entry in fs::read_dir(&verified)? {
        let entry = entry?;
        let child = verified.join(entry.file_name());
        let meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(FsError::from(e)),
        };
        let attrs = meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && !meta.file_type().is_symlink()
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            if !prune_empty_dir_tree_no_reparse(&child)? {
                has_remaining = true;
            }
        } else {
            has_remaining = true;
        }
    }
    drop(handle);
    Ok(!has_remaining && fs::remove_dir(&verified).is_ok())
}

fn hash_path_no_reparse(path: &Path) -> Result<(FileStatSig, String), FsError> {
    let handle = open_handle_no_reparse(
        path,
        GENERIC_READ,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let info = handle_file_info(handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(FsError::Symlink("reparse point not allowed".into()));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(FsError::Conflict("entry is not a regular file".into()));
    }
    let mut file = fs::File::from(handle);
    hash_open_file_checked(&mut file)
}

fn stat_path_no_reparse(path: &Path) -> Result<FileStatSig, FsError> {
    match stat_path_sig_kind(path)? {
        Some(DiskNodeSig::File(sig)) => Ok(sig),
        Some(DiskNodeSig::Other) => Err(FsError::Symlink("reparse point not allowed".into())),
        Some(DiskNodeSig::Dir) => Err(FsError::Conflict("entry is a directory".into())),
        None => Err(FsError::NotFound),
    }
}

fn stat_path_sig_kind(path: &Path) -> Result<Option<DiskNodeSig>, FsError> {
    let handle = match open_handle_no_reparse(
        path,
        0,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    ) {
        Ok(h) => h,
        Err(FsError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let info = handle_file_info(handle.as_raw_handle())?;
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(Some(DiskNodeSig::Other));
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Ok(Some(DiskNodeSig::Dir));
    }
    Ok(Some(DiskNodeSig::File(info_to_sig(&info))))
}

fn open_handle_no_reparse(path: &Path, access: u32, flags: u32) -> Result<OwnedHandle, FsError> {
    let wide = wide_null(path.as_os_str());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn handle_file_info(handle: *mut c_void) -> Result<BY_HANDLE_FILE_INFORMATION, FsError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(info)
}

fn handle_final_path(handle: *mut c_void) -> Result<PathBuf, FsError> {
    let mut buf = vec![0u16; 512];
    loop {
        let len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if len == 0 {
            return Err(FsError::from(io::Error::last_os_error()));
        }
        let len = len as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        buf.resize(len + 1, 0);
    }
}

fn replace_file_with_backup(target: &Path, replacement: &Path, backup: &Path) -> io::Result<()> {
    let w_target = wide_null(target.as_os_str());
    let w_replacement = wide_null(replacement.as_os_str());
    let w_backup = wide_null(backup.as_os_str());
    let ok = unsafe {
        ReplaceFileW(
            w_target.as_ptr(),
            w_replacement.as_ptr(),
            w_backup.as_ptr(),
            REPLACEFILE_IGNORE_MERGE_ERRORS,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn move_file_noreplace(src: &Path, dst: &Path) -> Result<(), FsError> {
    let w_src = wide_null(src.as_os_str());
    let w_dst = wide_null(dst.as_os_str());
    let ok = unsafe { MoveFileExW(w_src.as_ptr(), w_dst.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(FsError::from(io::Error::last_os_error()));
    }
    Ok(())
}

fn wide_null(s: &OsStr) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    out.push(0);
    out
}

fn path_inside_parent(child_final: &Path, parent_final: &Path) -> bool {
    let c = child_final.to_string_lossy().to_lowercase();
    let p = parent_final.to_string_lossy().to_lowercase();
    let c_norm = c.strip_prefix(r"\\?\").unwrap_or(&c);
    let p_norm = p.strip_prefix(r"\\?\").unwrap_or(&p).trim_end_matches('\\');
    c_norm.starts_with(p_norm)
        && c_norm
            .as_bytes()
            .get(p_norm.len())
            .is_some_and(|&b| b == b'\\')
}

fn is_already_exists(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
        || matches!(
            err.raw_os_error(),
            Some(ERROR_ALREADY_EXISTS) | Some(ERROR_FILE_EXISTS)
        )
}

fn is_cross_device(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices || err.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE)
}

fn info_to_sig(info: &BY_HANDLE_FILE_INFORMATION) -> FileStatSig {
    let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
    let ino = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
    FileStatSig {
        dev: info.dw_volume_serial_number as u64,
        ino,
        size,
        mtime_ns: filetime_to_unix_ns(info.ft_last_write_time),
        ctime_ns: filetime_to_unix_ns(info.ft_creation_time),
    }
}

fn filetime_to_unix_ns(ft: FILETIME) -> i64 {
    const WINDOWS_TO_UNIX_100NS: u64 = 116_444_736_000_000_000;
    let ticks = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
    let unix_100ns = ticks.saturating_sub(WINDOWS_TO_UNIX_100NS);
    i64::try_from(unix_100ns.saturating_mul(100)).unwrap_or(i64::MAX)
}
