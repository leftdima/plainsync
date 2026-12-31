use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use notify::event::{AccessKind, AccessMode, ModifyKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use unicode_normalization::UnicodeNormalization;

use crate::api::AppState;
use crate::paths::IgnoreRules;
use crate::scanner::{reconcile_watcher_batch, scan_vault};
use crate::storage::cleanup_expired_trash;

const WATCH_CHANNEL_CAPACITY: usize = 4096;
const TRASH_CLEANUP_INTERVAL_SECS: u64 = 3600;

enum WatchSignal {
    Path { vault_id: String, rel_path: String },
    RescanAll,
    Error(notify::Error),
}

/// Owns the live filesystem watcher and periodic background tasks (rescan + trash cleanup)
/// and stops them cleanly before SQLite WAL checkpoint on shutdown.
pub struct BackgroundHandle {
    shutdown_tx: watch::Sender<bool>,
    cancel_flag: Arc<AtomicBool>,
    watcher: Option<RecommendedWatcher>,
    tasks: Vec<JoinHandle<()>>,
}

impl BackgroundHandle {
    pub fn start(state: Arc<AppState>) -> Self {
        let shutdown_tx = state.shutdown_sender();
        let shutdown_rx = state.subscribe_shutdown();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();

        let (watcher, watcher_task) =
            spawn_disk_watcher(state.clone(), shutdown_rx.clone(), cancel_flag.clone());
        if let Some(task) = watcher_task {
            tasks.push(task);
        }

        tasks.push(spawn_periodic_rescan(
            state.clone(),
            shutdown_rx.clone(),
            cancel_flag.clone(),
        ));

        if state.config().vaults.values().any(|v| v.trash_ttl_days > 0) {
            tasks.push(spawn_trash_cleaner(state, shutdown_rx));
        }

        Self {
            shutdown_tx,
            cancel_flag,
            watcher,
            tasks,
        }
    }

    /// Returns a sender that signals background tasks to stop (e.g. from SIGINT/SIGTERM).
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Signals all background tasks to stop, drops the OS watcher, and awaits clean exit.
    pub async fn shutdown(mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        let _ = self.shutdown_tx.send(true);
        drop(self.watcher.take());
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

pub fn is_inotify_limit_error(err: &notify::Error) -> bool {
    match &err.kind {
        notify::ErrorKind::MaxFilesWatch => true,
        #[cfg(unix)]
        notify::ErrorKind::Io(io_err) => matches!(
            io_err.raw_os_error(),
            Some(libc::ENOSPC) | Some(libc::EMFILE) | Some(libc::ENFILE)
        ),
        _ => false,
    }
}

fn is_relevant_event_kind(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_)
            | EventKind::Modify(ModifyKind::Data(_))
            | EventKind::Modify(ModifyKind::Name(_))
            | EventKind::Modify(ModifyKind::Any)
            | EventKind::Access(AccessKind::Close(AccessMode::Write))
            | EventKind::Remove(_)
    )
}

fn to_vault_rel_path(vault_root: &Path, abs_path: &Path) -> Option<String> {
    let rel = abs_path.strip_prefix(vault_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_str()?),
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn spawn_disk_watcher(
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
    cancel_flag: Arc<AtomicBool>,
) -> (Option<RecommendedWatcher>, Option<JoinHandle<()>>) {
    let (tx, mut rx) = mpsc::channel::<WatchSignal>(WATCH_CHANNEL_CAPACITY);
    let overflow_rescan = Arc::new(AtomicBool::new(false));
    let overflow_notify = Arc::new(Notify::new());

    let mut vault_roots: Vec<(String, PathBuf, IgnoreRules)> = state
        .config()
        .vaults
        .values()
        .map(|v| (v.id.clone(), v.root.clone(), v.ignore.clone()))
        .collect();
    vault_roots.sort_by(|a, b| a.0.cmp(&b.0));

    let roots_for_cb = vault_roots.clone();
    let overflow_for_cb = overflow_rescan.clone();
    let notify_for_cb = overflow_notify.clone();

    let notify_cfg = notify::Config::default().with_follow_symlinks(false);
    let watcher_res = RecommendedWatcher::new(
        move |res: notify::Result<Event>| match res {
            Ok(event) => {
                if event.need_rescan() {
                    if tx.try_send(WatchSignal::RescanAll).is_err() {
                        overflow_for_cb.store(true, Ordering::Release);
                        notify_for_cb.notify_one();
                    }
                    return;
                }
                if !is_relevant_event_kind(&event.kind) {
                    return;
                }
                for abs_path in event.paths {
                    let Some((vault_id, rel_path, ignore)) =
                        roots_for_cb.iter().find_map(|(id, root, ignore)| {
                            to_vault_rel_path(root, &abs_path).map(|rel| (id.clone(), rel, ignore))
                        })
                    else {
                        continue;
                    };
                    let nfc: String = rel_path.nfc().collect();
                    if ignore.is_ignored(&nfc) {
                        continue;
                    }
                    match tx.try_send(WatchSignal::Path { vault_id, rel_path }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            overflow_for_cb.store(true, Ordering::Release);
                            notify_for_cb.notify_one();
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
            }
            Err(err) => {
                let _ = tx.try_send(WatchSignal::Error(err));
            }
        },
        notify_cfg,
    );

    let mut watcher = match watcher_res {
        Ok(w) => w,
        Err(err) => {
            log_watch_error(None, &err);
            return (None, None);
        }
    };

    for (vault_id, root, _) in &vault_roots {
        match watcher.watch(root, RecursiveMode::Recursive) {
            Ok(()) => {
                tracing::info!(
                    vault = %vault_id,
                    root = %root.display(),
                    "live filesystem watcher subscribed"
                );
            }
            Err(err) => {
                log_watch_error(Some(vault_id), &err);
            }
        }
    }

    let debounce = Duration::from_millis(state.config().watcher_debounce_ms);
    // Coalesce closely-spaced deadlines (e.g. `rm -rf` or folder renames) in the same flush batch.
    let coalesce = (debounce / 4).clamp(Duration::from_millis(10), Duration::from_millis(50));

    let task = tokio::spawn(async move {
        let mut pending: HashMap<(String, String), Instant> = HashMap::new();
        let mut overflow_deadline: Option<Instant> = None;
        let mut limit_warned = false;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let next_deadline = pending.values().copied().chain(overflow_deadline).min();

            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = overflow_notify.notified() => {
                    if overflow_rescan.swap(false, Ordering::AcqRel) {
                        overflow_deadline.get_or_insert_with(|| Instant::now() + debounce);
                    }
                }
                sig = rx.recv() => {
                    match sig {
                        None => break,
                        Some(sig) => handle_signal(
                            sig,
                            debounce,
                            &mut pending,
                            &mut overflow_deadline,
                            &mut limit_warned,
                        ),
                    }
                }
                _ = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    while let Ok(sig) = rx.try_recv() {
                        handle_signal(
                            sig,
                            debounce,
                            &mut pending,
                            &mut overflow_deadline,
                            &mut limit_warned,
                        );
                    }
                    if overflow_rescan.swap(false, Ordering::AcqRel) {
                        overflow_deadline.get_or_insert_with(|| Instant::now() + debounce);
                    }

                    let now = Instant::now();
                    if let Some(od) = overflow_deadline && od <= now {
                        overflow_deadline = None;
                        pending.clear();
                        tracing::warn!("watcher event queue overflowed; running fallback rescan");
                        rescan_all_vaults(&state, &cancel_flag).await;
                        continue;
                    }

                    let due_vaults: std::collections::HashSet<String> = pending
                        .iter()
                        .filter(|&(_, &dl)| dl <= now)
                        .map(|((vid, _), _)| vid.clone())
                        .collect();
                    if due_vaults.is_empty() {
                        continue;
                    }

                    let cutoff = now + coalesce;
                    let mut batches: HashMap<String, Vec<String>> = HashMap::new();
                    pending.retain(|(vid, path), dl| {
                        if due_vaults.contains(vid) && *dl <= cutoff {
                            batches.entry(vid.clone()).or_default().push(path.clone());
                            false
                        } else {
                            true
                        }
                    });

                    for (vault_id, paths) in batches {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        if let Err(err) = reconcile_watcher_batch(&state, &vault_id, paths).await {
                            tracing::warn!(
                                vault = %vault_id,
                                error = %err,
                                "watcher batch reconciliation failed"
                            );
                        }
                    }
                }
            }
        }
        tracing::debug!("filesystem watcher task stopped");
    });

    (Some(watcher), Some(task))
}

fn handle_signal(
    sig: WatchSignal,
    debounce: Duration,
    pending: &mut HashMap<(String, String), Instant>,
    overflow_deadline: &mut Option<Instant>,
    limit_warned: &mut bool,
) {
    match sig {
        WatchSignal::Path { vault_id, rel_path } => {
            pending.insert((vault_id, rel_path), Instant::now() + debounce);
        }
        WatchSignal::RescanAll => {
            overflow_deadline.get_or_insert_with(|| Instant::now() + debounce);
        }
        WatchSignal::Error(err) => {
            if is_inotify_limit_error(&err) {
                if !*limit_warned {
                    *limit_warned = true;
                    log_watch_error(None, &err);
                }
            } else {
                tracing::warn!(error = %err, "filesystem watcher error");
            }
        }
    }
}

fn log_watch_error(vault_id: Option<&str>, err: &notify::Error) {
    if is_inotify_limit_error(err) {
        tracing::warn!(
            vault = vault_id.unwrap_or("*"),
            error = %err,
            "inotify watch limit reached (ENOSPC); increase fs.inotify.max_user_watches (e.g. `sudo sysctl -w fs.inotify.max_user_watches=524288`). Continuing with periodic rescan."
        );
    } else {
        tracing::warn!(
            vault = vault_id.unwrap_or("*"),
            error = %err,
            "failed to subscribe live watcher; continuing with periodic rescan"
        );
    }
}

fn spawn_periodic_rescan(
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
    cancel_flag: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let period = Duration::from_secs(state.config().rescan_interval_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    rescan_all_vaults(&state, &cancel_flag).await;
                }
            }
        }
        tracing::debug!("periodic rescan task stopped");
    })
}

async fn rescan_all_vaults(state: &Arc<AppState>, cancel_flag: &Arc<AtomicBool>) {
    let mut vault_ids: Vec<String> = state.config().vaults.keys().cloned().collect();
    vault_ids.sort();

    for vault_id in vault_ids {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        match scan_vault(state, &vault_id, false, Some(cancel_flag.as_ref())).await {
            Ok(stats) => {
                if stats.empty_root_blocked {
                    // Already logged at error level inside scan_vault.
                    continue;
                }
                if stats.indexed > 0 || stats.updated > 0 || stats.deleted > 0 {
                    tracing::info!(
                        vault = %vault_id,
                        indexed = stats.indexed,
                        updated = stats.updated,
                        deleted = stats.deleted,
                        skipped_unchanged = stats.skipped_unchanged,
                        skipped_invalid = stats.skipped_invalid,
                        "periodic rescan applied disk changes"
                    );
                } else {
                    tracing::debug!(
                        vault = %vault_id,
                        skipped_unchanged = stats.skipped_unchanged,
                        skipped_invalid = stats.skipped_invalid,
                        mass_delete_blocked = stats.mass_delete_blocked,
                        "periodic rescan complete"
                    );
                }
            }
            Err(err) => {
                tracing::error!(
                    vault = %vault_id,
                    error = %err,
                    "periodic rescan failed for vault; skipping"
                );
            }
        }
    }
}

fn spawn_trash_cleaner(
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let period = Duration::from_secs(TRASH_CLEANUP_INTERVAL_SECS);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let vaults: Vec<_> = state.config().vaults.values().cloned().collect();
                    for vault in vaults {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let ttl_days = vault.trash_ttl_days;
                        if ttl_days == 0 {
                            continue;
                        }
                        let vid = vault.id.clone();
                        let root = vault.root;
                        let trash_dir = vault.trash_dir;
                        let res = tokio::task::spawn_blocking(move || {
                            cleanup_expired_trash(&root, &trash_dir, ttl_days)
                        })
                        .await;
                        match res {
                            Ok(Ok(removed)) if removed > 0 => {
                                tracing::info!(vault = %vid, removed, "cleaned expired trash entries");
                            }
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                tracing::warn!(vault = %vid, error = ?e, "scheduled trash cleanup failed");
                            }
                            Err(e) => {
                                tracing::warn!(vault = %vid, error = %e, "trash cleanup task join error");
                            }
                        }
                    }
                }
            }
        }
        tracing::debug!("trash cleaner task stopped");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_inotify_limit_errors() {
        assert!(is_inotify_limit_error(&notify::Error::new(
            notify::ErrorKind::MaxFilesWatch
        )));
        #[cfg(unix)]
        {
            assert!(is_inotify_limit_error(&notify::Error::io(
                std::io::Error::from_raw_os_error(libc::ENOSPC)
            )));
            assert!(is_inotify_limit_error(&notify::Error::io(
                std::io::Error::from_raw_os_error(libc::EMFILE)
            )));
            assert!(!is_inotify_limit_error(&notify::Error::io(
                std::io::Error::from_raw_os_error(libc::ENOENT)
            )));
        }
    }
}
