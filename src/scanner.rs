use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use unicode_normalization::UnicodeNormalization;

use crate::api::AppState;
use crate::config::Config;
use crate::db::{ConflictKind, WriteTx};
use crate::paths::{IgnoreRules, PathError, ValidatedPath, validate_and_normalize};
use crate::storage::{
    DiskInspect, DiskNodeKind, DiskNodeSig, FsError, inspect_file_state, now_unix_secs,
    stat_rel_path_no_follow, stat_rel_path_sig_no_follow, walk_dir_no_follow,
};

const MAX_CONCURRENT_RETRY: usize = 3;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanStats {
    pub indexed: usize,
    pub updated: usize,
    pub hashed: usize,
    pub skipped_unchanged: usize,
    pub deleted: usize,
    pub skipped_invalid: usize,
    pub empty_root_blocked: bool,
    pub mass_delete_blocked: bool,
    pub mass_delete_candidates: usize,
    pub live_before: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSyncOutcome {
    SkippedUnchanged,
    HashedUnchanged,
    Indexed,
    Updated,
    SkippedInvalidOrConflict,
    Missing,
}

/// Exact integer check for mass-delete fuse:
/// triggered when `missing_count >= min_files` AND `missing_count / live_count >= threshold_percent%`.
pub fn is_mass_delete_triggered(
    live_count: usize,
    missing_count: usize,
    min_files: usize,
    threshold_percent: u8,
) -> bool {
    if live_count == 0 || missing_count < min_files {
        return false;
    }
    (missing_count as u128).saturating_mul(100)
        >= (live_count as u128).saturating_mul(threshold_percent as u128)
}

// HTTP and the watcher can observe missing files before the next full scan.
pub(crate) fn block_unconfirmed_deletes(
    tx: &WriteTx<'_>,
    vault_id: &str,
    root: &Path,
    config: &Config,
) -> Result<bool, String> {
    let live = tx.list_live_paths(vault_id)?;
    let mut live_count = 0;
    let mut missing = Vec::new();
    let mut has_indexable_file = false;
    for path in live.into_iter().filter(|p| !config.ignore.is_ignored(p)) {
        live_count += 1;
        match stat_rel_path_no_follow(root, &path) {
            Ok(Some(DiskNodeKind::File(meta))) => {
                has_indexable_file |= meta.size <= config.max_file_size_bytes;
            }
            Ok(_) => missing.push(path),
            Err(error) => {
                return Err(format!(
                    "failed to check {path:?} for mass deletion: {error:?}"
                ));
            }
        }
    }
    if missing.is_empty() {
        return Ok(false);
    }
    let mass_delete = is_mass_delete_triggered(
        live_count,
        missing.len(),
        config.mass_delete_min_files,
        config.mass_delete_threshold_percent,
    );
    let empty_root = !mass_delete
        && !has_indexable_file
        && !walk_dir_no_follow(root, None, &config.ignore)
            .map_err(|error| format!("failed to check vault root for mass deletion: {error:?}"))?
            .files
            .iter()
            .any(|file| {
                file.size <= config.max_file_size_bytes
                    && matches!(
                        validate_disk_path(&file.rel_path, &config.ignore),
                        Ok(Some(_))
                    )
            });
    if mass_delete || empty_root {
        tx.insert_blocked_deletes(vault_id, &missing)?;
        tracing::warn!(
            vault = vault_id,
            missing = missing.len(),
            empty_root,
            "mass-delete fuse blocked external deletions"
        );
        return Ok(true);
    }
    Ok(false)
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Validates a relative path found on disk: enforces NFC on disk as well as cross-platform rules.
/// Returns `Ok(None)` for ignored paths, `Err(reason)` for invalid/non-NFC paths.
fn validate_disk_path(
    rel_path: &str,
    ignore: &IgnoreRules,
) -> Result<Option<ValidatedPath>, String> {
    let nfc: String = rel_path.nfc().collect();
    if ignore.is_ignored(&nfc) {
        return Ok(None);
    }
    if nfc != rel_path {
        return Err("filename on disk is not Unicode NFC".into());
    }
    match validate_and_normalize(rel_path, ignore) {
        Ok(vp) => Ok(Some(vp)),
        Err(PathError::Ignored(_)) => Ok(None),
        Err(PathError::Invalid(reason)) => Err(reason),
    }
}

/// Runs a full vault scan against disk with persisted empty-root and mass-delete fuses,
/// mtime+size fast-path skipping, and cross-process SQLite `BEGIN IMMEDIATE` consistency checks.
pub async fn scan_vault(
    state: &Arc<AppState>,
    vault_id: &str,
    allow_mass_delete: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ScanStats, String> {
    let vault = state
        .config()
        .vaults
        .get(vault_id)
        .ok_or_else(|| format!("unknown vault {vault_id:?}"))?
        .clone();
    let max_bytes = state.config().max_file_size_bytes;
    let ignore = state.config().ignore.clone();
    let min_files = state.config().mass_delete_min_files;
    let threshold_percent = state.config().mass_delete_threshold_percent;

    let db = state.db().clone();
    let vid = vault_id.to_string();
    let (initial_live, initial_blocked) = tokio::task::spawn_blocking(move || {
        let live = db.list_live_entries(&vid)?;
        let blocked = db.list_blocked_deletes(&vid)?;
        Ok::<_, String>((live, blocked))
    })
    .await
    .map_err(|e| format!("join error: {e}"))??;

    // Exclude paths matched by current ignore rules from deletion candidates and fuse accounting.
    let live_map: HashMap<String, (u64, i64)> = initial_live
        .into_iter()
        .filter(|e| !ignore.is_ignored(&e.path))
        .map(|e| (e.path, (e.size, e.mtime_ns)))
        .collect();
    let mut stats = ScanStats {
        live_before: live_map.len(),
        ..Default::default()
    };
    let initial_blocked_set: HashSet<String> = initial_blocked.into_iter().collect();

    let root_for_walk = vault.root.clone();
    let ignore_for_walk = ignore.clone();
    let walk = tokio::task::spawn_blocking(move || {
        walk_dir_no_follow(&root_for_walk, None, &ignore_for_walk)
    })
    .await
    .map_err(|e| format!("join error: {e}"))?
    .map_err(|e| {
        format!(
            "vault {:?} root {} is not accessible as directory: {e:?}",
            vault_id,
            vault.root.display()
        )
    })?;

    stats.skipped_invalid += walk.skipped_invalid;

    let mut discovered: Vec<(ValidatedPath, u64, i64)> = Vec::with_capacity(walk.files.len());
    let mut seen_indexable: HashSet<String> = HashSet::with_capacity(walk.files.len());
    let mut oversized_existing: HashSet<String> = HashSet::new();

    for wf in walk.files {
        match validate_disk_path(&wf.rel_path, &ignore) {
            Ok(None) => continue,
            Err(reason) => {
                tracing::warn!(
                    vault = vault_id,
                    path = %wf.rel_path,
                    reason = %reason,
                    "skipping invalid filename on disk"
                );
                stats.skipped_invalid += 1;
                continue;
            }
            Ok(Some(vp)) => {
                if wf.size > max_bytes {
                    tracing::warn!(
                        vault = vault_id,
                        path = %vp.path,
                        size = wf.size,
                        max_file_size_bytes = max_bytes,
                        "skipping file on disk exceeding max_file_size_bytes"
                    );
                    stats.skipped_invalid += 1;
                    // Track existing oversized files separately so empty-root fuse still sees 0
                    // indexable files while their own DB entries are not falsely tombstoned.
                    if live_map.contains_key(&vp.path) {
                        oversized_existing.insert(vp.path);
                    }
                    continue;
                }
                seen_indexable.insert(vp.path.clone());
                discovered.push((vp, wf.size, wf.mtime_ns));
            }
        }
    }

    if is_cancelled(cancel) {
        return Ok(stats);
    }

    // Clear blocked state for files present on disk (including previously falsely blocked
    // existing ignored files), while preserving blocks for genuinely missing files.
    if !initial_blocked_set.is_empty() {
        let mut restored: Vec<String> = Vec::new();
        let mut ignored_blocked: Vec<String> = Vec::new();
        for p in &initial_blocked_set {
            if seen_indexable.contains(p) || oversized_existing.contains(p) {
                restored.push(p.clone());
            } else if ignore.is_ignored(p) {
                ignored_blocked.push(p.clone());
            }
        }
        let db = state.db().clone();
        let vid = vault_id.to_string();
        let root_for_check = vault.root.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            for p in ignored_blocked {
                if matches!(
                    stat_rel_path_no_follow(&root_for_check, &p),
                    Ok(Some(DiskNodeKind::File(_)))
                ) {
                    restored.push(p);
                }
            }
            db.clear_blocked_deletes(&vid, &restored)
        })
        .await
        .map_err(|e| format!("join error: {e}"))??;
    }

    // Empty-root fuse: SQLite has active (non-ignored) live entries, but disk has zero indexable files.
    if !live_map.is_empty() && discovered.is_empty() && !allow_mass_delete {
        let db = state.db().clone();
        let vid = vault_id.to_string();
        let ignore_for_count = ignore.clone();
        let missing_for_block: Vec<String> = live_map
            .keys()
            .filter(|p| !oversized_existing.contains(*p))
            .cloned()
            .collect();
        let current_live = tokio::task::spawn_blocking(move || {
            let live = db
                .list_live_entries(&vid)?
                .into_iter()
                .filter(|e| !ignore_for_count.is_ignored(&e.path))
                .count();
            if live > 0 && !missing_for_block.is_empty() {
                db.insert_blocked_deletes(&vid, &missing_for_block)?;
            }
            Ok::<_, String>(live)
        })
        .await
        .map_err(|e| format!("join error: {e}"))??;
        if current_live > 0 {
            tracing::error!(
                vault = vault_id,
                live_entries = current_live,
                root = %vault.root.display(),
                "CRITICAL: empty-root fuse triggered — SQLite has live entries but no indexable files found on disk; refusing to tombstone"
            );
            stats.empty_root_blocked = true;
            return Ok(stats);
        }
    }

    // Gather non-ignored live entries absent from disk and verify against persisted mass-delete fuse.
    let mut missing_candidates: Vec<String> = live_map
        .keys()
        .filter(|p| !seen_indexable.contains(*p) && !oversized_existing.contains(*p))
        .cloned()
        .collect();
    missing_candidates.sort();

    if !missing_candidates.is_empty() {
        let db = state.db().clone();
        let vid = vault_id.to_string();
        let (fresh_live, fresh_blocked) = tokio::task::spawn_blocking(move || {
            let live = db.list_live_entries(&vid)?;
            let blocked = db.list_blocked_deletes(&vid)?;
            Ok::<_, String>((live, blocked))
        })
        .await
        .map_err(|e| format!("join error: {e}"))??;

        let fresh_live_set: HashSet<String> = fresh_live
            .into_iter()
            .filter(|e| !ignore.is_ignored(&e.path))
            .map(|e| e.path)
            .collect();
        let fresh_live_count = fresh_live_set.len();
        let fresh_blocked_set: HashSet<String> = fresh_blocked
            .into_iter()
            .filter(|p| !ignore.is_ignored(p))
            .collect();
        missing_candidates.retain(|p| fresh_live_set.contains(p));

        if !missing_candidates.is_empty() {
            if allow_mass_delete {
                stats.mass_delete_candidates = missing_candidates.len();
                for path in missing_candidates {
                    if is_cancelled(cancel) {
                        return Ok(stats);
                    }
                    if tombstone_missing_path(state, vault_id, &vault.root, &path, true).await? {
                        stats.deleted += 1;
                    }
                }
            } else {
                let mut combined_missing: HashSet<String> = fresh_blocked_set.clone();
                for p in &missing_candidates {
                    combined_missing.insert(p.clone());
                }

                if is_mass_delete_triggered(
                    fresh_live_count,
                    combined_missing.len(),
                    min_files,
                    threshold_percent,
                ) {
                    let pct =
                        (combined_missing.len() as u128 * 100) / fresh_live_count.max(1) as u128;
                    let db = state.db().clone();
                    let vid = vault_id.to_string();
                    let to_block = missing_candidates;
                    tokio::task::spawn_blocking(move || db.insert_blocked_deletes(&vid, &to_block))
                        .await
                        .map_err(|e| format!("join error: {e}"))??;

                    tracing::warn!(
                        vault = vault_id,
                        missing = combined_missing.len(),
                        live = fresh_live_count,
                        percent = pct,
                        threshold_percent,
                        min_files,
                        "MASS-DELETE FUSE TRIGGERED: refusing to tombstone missing files. Run `plainsync rescan --config <path> --vault {vault_id} --allow-mass-delete` to confirm."
                    );
                    stats.mass_delete_blocked = true;
                    stats.mass_delete_candidates = combined_missing.len();
                } else {
                    let (already_blocked, unblocked): (Vec<String>, Vec<String>) =
                        missing_candidates
                            .into_iter()
                            .partition(|p| fresh_blocked_set.contains(p));

                    if !already_blocked.is_empty() {
                        tracing::warn!(
                            vault = vault_id,
                            blocked = already_blocked.len(),
                            "previously blocked mass-delete entries remain protected until restored or confirmed with `plainsync rescan --config <path> --vault {vault_id} --allow-mass-delete`"
                        );
                        stats.mass_delete_blocked = true;
                        stats.mass_delete_candidates = already_blocked.len();
                    }

                    for path in unblocked {
                        if is_cancelled(cancel) {
                            return Ok(stats);
                        }
                        if tombstone_missing_path(state, vault_id, &vault.root, &path, false)
                            .await?
                        {
                            stats.deleted += 1;
                        }
                    }
                }
            }
        }
    }

    // Sort deterministically by normalized path so canonical folder casing is stable across restarts.
    discovered.sort_by(|a, b| a.0.path.cmp(&b.0.path));

    // Reconcile present files (after deletions so case/prefix renames do not collide).
    let mut seen_live_dirs: HashMap<String, String> = HashMap::new();
    for (vp, disk_size, disk_mtime_ns) in discovered {
        if is_cancelled(cancel) {
            return Ok(stats);
        }
        if let Some(&(prev_size, prev_mtime_ns)) = live_map.get(&vp.path)
            && prev_size == disk_size
            && prev_mtime_ns == disk_mtime_ns
        {
            // Warn if a pre-existing DB already holds live entries in colliding folder casings.
            for (dir_exact, dir_lower) in vp.ancestor_prefixes() {
                if let Some(canonical_dir) = seen_live_dirs.get(dir_lower) {
                    if canonical_dir != dir_exact {
                        tracing::warn!(
                            vault = vault_id,
                            path = %vp.path,
                            conflict_dir = %dir_exact,
                            canonical_dir = %canonical_dir,
                            "existing indexed file resides in a directory colliding in case with another live directory; merge folders on disk"
                        );
                        break;
                    }
                } else {
                    seen_live_dirs.insert(dir_lower.to_string(), dir_exact.to_string());
                }
            }
            stats.skipped_unchanged += 1;
            continue;
        }

        let vp_for_dirs = vp.clone();
        let outcome = reconcile_disk_file(
            state,
            vault_id,
            &vault.root,
            vp,
            false,
            !stats.mass_delete_blocked,
        )
        .await?;
        if !matches!(
            outcome,
            FileSyncOutcome::SkippedInvalidOrConflict | FileSyncOutcome::Missing
        ) {
            for (dir_exact, dir_lower) in vp_for_dirs.ancestor_prefixes() {
                seen_live_dirs
                    .entry(dir_lower.to_string())
                    .or_insert_with(|| dir_exact.to_string());
            }
        }
        match outcome {
            FileSyncOutcome::SkippedUnchanged => stats.skipped_unchanged += 1,
            FileSyncOutcome::HashedUnchanged => stats.hashed += 1,
            FileSyncOutcome::Indexed => {
                stats.hashed += 1;
                stats.indexed += 1;
            }
            FileSyncOutcome::Updated => {
                stats.hashed += 1;
                stats.updated += 1;
            }
            FileSyncOutcome::SkippedInvalidOrConflict => stats.skipped_invalid += 1,
            FileSyncOutcome::Missing => {}
        }
    }

    Ok(stats)
}

/// Reconciles a debounced batch of filesystem watcher paths for one vault.
/// Always verifies SHA-256 against SQLite (preventing echo-loops) and handles whole-directory
/// creations, renames, replacements, and deletions without bypassing mass-delete fuse.
pub async fn reconcile_watcher_batch(
    state: &Arc<AppState>,
    vault_id: &str,
    mut raw_paths: Vec<String>,
) -> Result<(), String> {
    let vault = match state.config().vaults.get(vault_id) {
        Some(v) => v.clone(),
        None => return Ok(()),
    };
    let ignore = state.config().ignore.clone();
    raw_paths.sort();
    raw_paths.dedup();

    // Inspect current disk state of every changed path in one blocking pass.
    let root_for_stat = vault.root.clone();
    let ignore_for_walk = ignore.clone();
    let db_for_prefix = state.db().clone();
    let vid_for_prefix = vault_id.to_string();

    let (present_files, mut delete_candidates) = tokio::task::spawn_blocking(move || {
        let mut present_files: BTreeSet<String> = BTreeSet::new();
        let mut present_dirs: Vec<String> = Vec::new();
        let mut missing_paths: Vec<String> = Vec::new();

        for rel in raw_paths {
            match stat_rel_path_no_follow(&root_for_stat, &rel) {
                Ok(Some(DiskNodeKind::File(_))) => {
                    present_files.insert(rel);
                }
                Ok(Some(DiskNodeKind::Dir)) => {
                    let nfc: String = rel.nfc().collect();
                    if !ignore_for_walk.is_dir_ignored(&nfc) {
                        present_dirs.push(rel);
                    }
                }
                Ok(None) | Ok(Some(DiskNodeKind::Other)) => {
                    missing_paths.push(rel);
                }
                Err(e) => {
                    tracing::warn!(vault = %vid_for_prefix, path = %rel, error = ?e, "watcher stat failed; skipping");
                }
            }
        }

        // Skip walking child dirs already covered by an ancestor in `present_dirs`.
        present_dirs.sort();
        let mut top_dirs: Vec<String> = Vec::new();
        for dir in present_dirs {
            let covered = top_dirs.iter().any(|parent| {
                dir.starts_with(parent) && dir.as_bytes().get(parent.len()) == Some(&b'/')
            });
            if !covered {
                top_dirs.push(dir);
            }
        }

        let mut delete_candidates: BTreeSet<String> = BTreeSet::new();

        for dir_rel in top_dirs {
            let mut walked_in_dir: HashSet<String> = HashSet::new();
            match walk_dir_no_follow(&root_for_stat, Some(&dir_rel), &ignore_for_walk) {
                Ok(walk) => {
                    for wf in walk.files {
                        walked_in_dir.insert(wf.rel_path.clone());
                        present_files.insert(wf.rel_path);
                    }
                }
                Err(FsError::NotFound) | Err(FsError::Symlink(_)) => {
                    missing_paths.push(dir_rel);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(vault = %vid_for_prefix, dir = %dir_rel, error = ?e, "watcher directory walk failed");
                    continue;
                }
            }

            let prefix_lower = dir_rel.nfc().collect::<String>().to_lowercase();
            if let Ok(live_under) =
                db_for_prefix.list_live_paths_under_prefix(&vid_for_prefix, &prefix_lower)
            {
                for p in live_under {
                    if !walked_in_dir.contains(&p)
                        && !matches!(
                            stat_rel_path_no_follow(&root_for_stat, &p),
                            Ok(Some(DiskNodeKind::File(_)))
                        )
                    {
                        delete_candidates.insert(p);
                    }
                }
            }
        }

        // Include vanished descendants / case-variants of folders replaced by a regular file
        // BEFORE running the mass-delete fuse check.
        for file_rel in &present_files {
            let prefix_lower = file_rel.nfc().collect::<String>().to_lowercase();
            if let Ok(live_under) =
                db_for_prefix.list_live_paths_under_prefix(&vid_for_prefix, &prefix_lower)
            {
                for p in live_under {
                    if p != *file_rel
                        && !matches!(
                            stat_rel_path_no_follow(&root_for_stat, &p),
                            Ok(Some(DiskNodeKind::File(_)))
                        )
                    {
                        delete_candidates.insert(p);
                    }
                }
            }
        }

        for miss_rel in missing_paths {
            let prefix_lower = miss_rel.nfc().collect::<String>().to_lowercase();
            if let Ok(live_under) =
                db_for_prefix.list_live_paths_under_prefix(&vid_for_prefix, &prefix_lower)
            {
                for p in live_under {
                    if !matches!(
                        stat_rel_path_no_follow(&root_for_stat, &p),
                        Ok(Some(DiskNodeKind::File(_)))
                    ) {
                        delete_candidates.insert(p);
                    }
                }
            }
        }

        (present_files, delete_candidates)
    })
    .await
    .map_err(|e| format!("join error: {e}"))?;

    for p in &present_files {
        delete_candidates.remove(p);
    }
    delete_candidates.retain(|p| !ignore.is_ignored(p));

    // Apply deletions first (guarded by persisted mass-delete fuse), then upserts.
    let mut mass_delete_blocked = false;
    if !delete_candidates.is_empty() {
        let db = state.db().clone();
        let vid = vault_id.to_string();
        let root = vault.root.clone();
        let state_for_check = state.clone();
        mass_delete_blocked = tokio::task::spawn_blocking(move || {
            db.with_immediate_tx(|tx| -> Result<bool, String> {
                let blocked =
                    block_unconfirmed_deletes(&tx, &vid, &root, state_for_check.config())?;
                if blocked {
                    tx.commit()?;
                }
                Ok(blocked)
            })?
        })
        .await
        .map_err(|e| format!("join error: {e}"))??;
        if !mass_delete_blocked {
            for path in delete_candidates {
                let _ = tombstone_missing_path(state, vault_id, &vault.root, &path, false).await?;
            }
        }
    }

    for rel_path in present_files {
        match validate_disk_path(&rel_path, &ignore) {
            Ok(None) => continue,
            Err(reason) => {
                tracing::warn!(
                    vault = vault_id,
                    path = %rel_path,
                    reason = %reason,
                    "skipping invalid filename detected by watcher"
                );
                continue;
            }
            Ok(Some(vp)) => {
                // force_hash = true guarantees real SHA-256 comparison for echo-loop suppression
                // and catches same-size/same-mtime in-place edits.
                let _ = reconcile_disk_file(
                    state,
                    vault_id,
                    &vault.root,
                    vp,
                    true,
                    !mass_delete_blocked,
                )
                .await?;
            }
        }
    }

    Ok(())
}

/// Tombstones a live DB entry after confirming INSIDE SQLite `BEGIN IMMEDIATE` that it is no
/// longer a regular file on disk (safe against concurrent cross-process HTTP `PUT`).
async fn tombstone_missing_path(
    state: &Arc<AppState>,
    vault_id: &str,
    vault_root: &Path,
    path: &str,
    allow_blocked: bool,
) -> Result<bool, String> {
    if state.config().ignore.is_ignored(path) {
        return Ok(false);
    }
    let vp = ValidatedPath {
        path_lower: path.to_lowercase(),
        path: path.to_string(),
    };
    let permit = state
        .io_semaphore()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "I/O semaphore closed".to_string())?;
    let lock = state.path_locks().lock(vault_id, &vp).await;
    let db = state.db().clone();
    let root = vault_root.to_path_buf();
    let vid = vault_id.to_string();

    tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let _permit = permit;
        let _lock = lock;

        db.with_immediate_tx(|tx| -> Result<bool, String> {
            // Re-verify disk state inside BEGIN IMMEDIATE so concurrent cross-process HTTP PUT
            // creations (which also execute inside BEGIN IMMEDIATE) are never tombstoned.
            match stat_rel_path_no_follow(&root, &vp.path) {
                Ok(Some(DiskNodeKind::File(_))) => {
                    if tx.clear_blocked_delete(&vid, &vp.path)? {
                        tx.commit()?;
                    }
                    return Ok(false);
                }
                Ok(None) | Ok(Some(DiskNodeKind::Dir)) | Ok(Some(DiskNodeKind::Other)) => {}
                Err(e) => {
                    tracing::warn!(vault = %vid, path = %vp.path, error = ?e, "failed to verify missing file; skipping tombstone");
                    return Ok(false);
                }
            }

            let Some(cur) = tx.get_entry(&vid, &vp.path)? else {
                return Ok(false);
            };
            if cur.deleted {
                return Ok(false);
            }
            if !allow_blocked && tx.is_delete_blocked(&vid, &vp.path)? {
                return Ok(false);
            }

            let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
            tx.write_delete(&vid, &vp, "disk", now)?;
            tx.commit()?;
            Ok(true)
        })?
    })
    .await
    .map_err(|e| format!("join error: {e}"))?
}

/// Inspects a validated file on disk and reconciles SQLite with `updated_by = "disk"`,
/// re-verifying exact `FileStatSig` inside `BEGIN IMMEDIATE` to prevent stale overwrites
/// across concurrent server `PUT` and CLI `rescan` processes.
async fn reconcile_disk_file(
    state: &Arc<AppState>,
    vault_id: &str,
    vault_root: &Path,
    vp: ValidatedPath,
    force_hash: bool,
    allow_tombstone_stale_conflict: bool,
) -> Result<FileSyncOutcome, String> {
    let permit = state
        .io_semaphore()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "I/O semaphore closed".to_string())?;
    let lock = state.path_locks().lock(vault_id, &vp).await;

    let db = state.db().clone();
    let root = vault_root.to_path_buf();
    let vid = vault_id.to_string();
    let max_bytes = state.config().max_file_size_bytes;
    let ignore = state.config().ignore.clone();
    let state = state.clone();

    tokio::task::spawn_blocking(move || -> Result<FileSyncOutcome, String> {
        let _permit = permit;
        let _lock = lock;

        enum TxStep {
            Done(FileSyncOutcome),
            Retry,
        }

        for _ in 0..MAX_CONCURRENT_RETRY {
            match stat_rel_path_sig_no_follow(&root, &vp.path) {
                Ok(Some(DiskNodeSig::File(sig))) => {
                    if sig.size > max_bytes {
                        tracing::warn!(
                            vault = %vid,
                            path = %vp.path,
                            size = sig.size,
                            max_file_size_bytes = max_bytes,
                            "skipping file on disk exceeding max_file_size_bytes"
                        );
                        return Ok(FileSyncOutcome::SkippedInvalidOrConflict);
                    }
                    if !force_hash
                        && let Some(cur) = db.get_entry(&vid, &vp.path)?
                        && !cur.deleted
                        && cur.size == sig.size
                        && cur.mtime_ns == sig.mtime_ns
                    {
                        return Ok(FileSyncOutcome::SkippedUnchanged);
                    }
                }
                Ok(None) | Ok(Some(DiskNodeSig::Dir)) | Ok(Some(DiskNodeSig::Other)) => {
                    return Ok(FileSyncOutcome::Missing);
                }
                Err(e) => {
                    tracing::warn!(vault = %vid, path = %vp.path, error = ?e, "failed to stat file on disk; skipping");
                    return Ok(FileSyncOutcome::SkippedInvalidOrConflict);
                }
            }

            let (sig_hashed, sha256) = match inspect_file_state(&root, &vp.path) {
                Ok(DiskInspect::Present { sig, sha256 }) => (sig, sha256),
                Ok(DiskInspect::Missing) | Ok(DiskInspect::ReplacedByOtherType(_)) => {
                    return Ok(FileSyncOutcome::Missing);
                }
                Err(FsError::ConcurrentExternalChange) => {
                    tracing::debug!(
                        vault = %vid,
                        path = %vp.path,
                        "file modified concurrently while hashing; will retry on next event/rescan"
                    );
                    return Ok(FileSyncOutcome::Missing);
                }
                Err(e) => {
                    tracing::warn!(vault = %vid, path = %vp.path, error = ?e, "failed to hash file on disk; skipping");
                    return Ok(FileSyncOutcome::SkippedInvalidOrConflict);
                }
            };

            if sig_hashed.size > max_bytes {
                tracing::warn!(
                    vault = %vid,
                    path = %vp.path,
                    size = sig_hashed.size,
                    max_file_size_bytes = max_bytes,
                    "skipping file on disk exceeding max_file_size_bytes"
                );
                return Ok(FileSyncOutcome::SkippedInvalidOrConflict);
            }

            let step = db.with_immediate_tx(|tx| -> Result<TxStep, String> {
                // Cross-process consistency check: confirm exact (dev, ino, size, mtime_ns, ctime_ns)
                // still matches what we hashed before acquiring SQLite's write lock.
                match stat_rel_path_sig_no_follow(&root, &vp.path) {
                    Ok(Some(DiskNodeSig::File(cur_sig))) if cur_sig == sig_hashed => {}
                    Ok(Some(DiskNodeSig::File(_))) => return Ok(TxStep::Retry),
                    Ok(None) | Ok(Some(DiskNodeSig::Dir)) | Ok(Some(DiskNodeSig::Other)) => {
                        return Ok(TxStep::Done(FileSyncOutcome::Missing));
                    }
                    Err(e) => {
                        tracing::warn!(vault = %vid, path = %vp.path, error = ?e, "failed to re-stat file inside tx; skipping");
                        return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                    }
                }

                let existing = tx.get_entry(&vid, &vp.path)?;
                if let Some(ref cur) = existing
                    && !cur.deleted
                    && cur.hash.as_deref() == Some(sha256.as_str())
                {
                    let mut dirty = false;
                    if cur.mtime_ns != sig_hashed.mtime_ns {
                        tx.update_mtime_without_seq(&vid, &vp.path, sig_hashed.mtime_ns)?;
                        dirty = true;
                    }
                    if tx.clear_blocked_delete(&vid, &vp.path)? {
                        dirty = true;
                    }
                    if dirty {
                        tx.commit()?;
                    }
                    return Ok(TxStep::Done(FileSyncOutcome::HashedUnchanged));
                }

                // Collect all active conflicts first so stale conflict tombstones cannot bypass
                // ignore rules or persisted/threshold mass-delete fuses.
                let conflicts = tx.list_conflicts(&vid, &vp)?;
                let mut stale_conflicts = Vec::new();
                for conflict in conflicts {
                    let existing_path = conflict.path().to_string();
                    if ignore.is_ignored(&existing_path) {
                        tracing::warn!(
                            vault = %vid,
                            path = %vp.path,
                            conflict_path = %existing_path,
                            "skipping file on disk due to conflict with ignored entry"
                        );
                        return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                    }
                    match stat_rel_path_sig_no_follow(&root, &existing_path) {
                        Ok(Some(DiskNodeSig::File(_))) => {
                            match &conflict {
                                ConflictKind::DirCaseCollision {
                                    conflict_dir,
                                    canonical_dir,
                                    ..
                                } => {
                                    tracing::warn!(
                                        vault = %vid,
                                        path = %vp.path,
                                        conflict_dir = %conflict_dir,
                                        canonical_dir = %canonical_dir,
                                        conflict_path = %existing_path,
                                        "skipping file on disk due to parent directory case collision; merge folders on disk"
                                    );
                                }
                                _ => {
                                    tracing::warn!(
                                        vault = %vid,
                                        path = %vp.path,
                                        conflict_path = %existing_path,
                                        "skipping file on disk due to case/prefix conflict with existing file"
                                    );
                                }
                            }
                            return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                        }
                        Ok(None) | Ok(Some(DiskNodeSig::Dir)) | Ok(Some(DiskNodeSig::Other)) => {
                            if !allow_tombstone_stale_conflict
                                || tx.is_delete_blocked(&vid, &existing_path)?
                            {
                                tracing::warn!(
                                    vault = %vid,
                                    path = %vp.path,
                                    conflict_path = %existing_path,
                                    "skipping file on disk: conflicting entry is protected by mass-delete fuse"
                                );
                                return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                            }
                            stale_conflicts.push(existing_path);
                        }
                        Err(e) => {
                            tracing::warn!(
                                vault = %vid,
                                path = %vp.path,
                                conflict_path = %existing_path,
                                error = ?e,
                                "failed to verify conflicting file on disk; skipping"
                            );
                            return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                        }
                    }
                }

                if !stale_conflicts.is_empty() {
                    if block_unconfirmed_deletes(&tx, &vid, &root, state.config())? {
                        tx.commit()?;
                        return Ok(TxStep::Done(FileSyncOutcome::SkippedInvalidOrConflict));
                    }

                    let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                    for stale_path in stale_conflicts {
                        let stale_vp = ValidatedPath {
                            path_lower: stale_path.to_lowercase(),
                            path: stale_path,
                        };
                        tx.write_delete(&vid, &stale_vp, "disk", now)?;
                    }
                }

                let was_live = matches!(existing.as_ref(), Some(e) if !e.deleted);
                let now = i64::try_from(now_unix_secs()).unwrap_or(i64::MAX);
                tx.write_put(
                    &vid,
                    &vp,
                    &sha256,
                    sig_hashed.size,
                    sig_hashed.mtime_ns,
                    "disk",
                    now,
                )?;
                tx.commit()?;
                Ok(TxStep::Done(if was_live {
                    FileSyncOutcome::Updated
                } else {
                    FileSyncOutcome::Indexed
                }))
            })??;

            match step {
                TxStep::Done(outcome) => return Ok(outcome),
                TxStep::Retry => continue,
            }
        }

        tracing::debug!(
            vault = %vid,
            path = %vp.path,
            "file kept changing concurrently during reconciliation; will retry on next event/rescan"
        );
        Ok(FileSyncOutcome::Missing)
    })
    .await
    .map_err(|e| format!("join error: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mass_delete_fuse_math_exact_boundaries() {
        assert!(!is_mass_delete_triggered(0, 0, 20, 30));
        assert!(!is_mass_delete_triggered(100, 19, 20, 30));
        assert!(!is_mass_delete_triggered(100, 29, 20, 30));
        assert!(is_mass_delete_triggered(100, 30, 20, 30));
        assert!(is_mass_delete_triggered(50, 20, 20, 30));
        assert!(!is_mass_delete_triggered(50, 15, 20, 30));
        assert!(is_mass_delete_triggered(20, 20, 20, 30));
        assert!(!is_mass_delete_triggered(19, 19, 20, 30));
    }
}
