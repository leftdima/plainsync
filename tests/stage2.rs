use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use plainsync::api::{AppState, router};
use plainsync::config::Config;
use plainsync::db::Database;
use plainsync::scanner::scan_vault;
use plainsync::storage::cleanup_expired_trash;
use plainsync::token::{hex_encode, random_bytes, sha256_bytes};
use plainsync::watcher::BackgroundHandle;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let rand = hex_encode(&random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("plainsync-s2-{prefix}-{rand}"));
        fs::create_dir_all(&path).unwrap();
        Self {
            path: fs::canonicalize(&path).unwrap(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Stage2Env {
    _dir: TempDir,
    cfg_path: PathBuf,
    vault_dir: PathBuf,
    token: String,
    db: Arc<Database>,
    state: Arc<AppState>,
    app: Router,
}

impl Stage2Env {
    fn new(
        max_file_size_bytes: u64,
        rescan_interval_secs: u64,
        watcher_debounce_ms: u64,
        mass_delete_threshold_percent: u8,
        mass_delete_min_files: usize,
    ) -> Self {
        let dir = TempDir::new("env");
        let vault_dir = dir.path().join("vault");
        let db_path = dir.path().join("plainsync.db");
        let cfg_path = dir.path().join("config.toml");
        fs::create_dir_all(&vault_dir).unwrap();

        let token = "stage2-test-token-secret".to_string();

        let toml_cfg = format!(
            r#"
listen_addr = "127.0.0.1:0"
db_path = {db_path:?}
max_file_size_bytes = {max_file_size_bytes}
trash_ttl_days = 30
max_concurrent_io = 8
rescan_interval_secs = {rescan_interval_secs}
watcher_debounce_ms = {watcher_debounce_ms}
mass_delete_threshold_percent = {mass_delete_threshold_percent}
mass_delete_min_files = {mass_delete_min_files}
ignore = ["*.bak", "local-only/"]

[[vaults]]
id = "main"
path = {vault_dir:?}

"#
        );
        fs::write(&cfg_path, &toml_cfg).unwrap();

        let config = Config::load(&cfg_path).unwrap();
        let db = Arc::new(Database::open(&config.db_path).unwrap());
        db.ensure_vault("main").unwrap();
        db.add_device_token("main", "test-device", &sha256_bytes(token.as_bytes()))
            .unwrap();
        let state = Arc::new(AppState::new(config, db.clone()).unwrap());
        let app = router(state.clone());

        Self {
            _dir: dir,
            cfg_path,
            vault_dir,
            token,
            db,
            state,
            app,
        }
    }

    async fn get_json(&self, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .body(Body::empty())
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, json)
    }

    async fn put(&self, rel_path: &str, if_match: &str, body: &[u8]) -> (StatusCode, Value) {
        let sha = hex_encode(&sha256_bytes(body));
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/v1/file?path={}", pct_encode(rel_path)))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-content-sha256", &sha)
            .header(header::IF_MATCH, if_match)
            .body(Body::from(body.to_vec()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, json)
    }

    async fn delete(&self, rel_path: &str, if_match: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/file?path={}", pct_encode(rel_path)))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::IF_MATCH, if_match)
            .body(Body::empty())
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, json)
    }

    async fn wait_for_change(
        &self,
        since: i64,
        timeout: Duration,
        pred: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let (st, changes) = self
                .get_json(&format!("/api/v1/changes?since={since}"))
                .await;
            assert_eq!(st, StatusCode::OK);
            if let Some(entries) = changes["entries"].as_array()
                && let Some(found) = entries.iter().find(|e| pred(e))
            {
                return found.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for change since {since}; last response: {changes}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn set_mtime_secs(path: &Path, secs: i64) {
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    let ts = [
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
    ];
    let rc = unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) };
    assert_eq!(rc, 0, "futimens failed for {}", path.display());
}

#[tokio::test]
async fn initial_scan_skips_unchanged_handles_clock_skew_and_touch() {
    let env = Stage2Env::new(1024 * 1024, 60, 100, 30, 20);
    fs::create_dir_all(env.vault_dir.join("notes/sub")).unwrap();
    fs::create_dir_all(env.vault_dir.join("empty-folder")).unwrap();
    fs::write(env.vault_dir.join("notes/a.md"), b"alpha").unwrap();
    fs::write(env.vault_dir.join("notes/sub/b.md"), b"bravo").unwrap();
    set_mtime_secs(&env.vault_dir.join("notes/a.md"), 1_700_000_100);
    set_mtime_secs(&env.vault_dir.join("notes/sub/b.md"), 1_700_000_100);

    // 1. Initial scan indexes existing files and ignores empty directories.
    let s1 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s1.indexed, 2);
    assert_eq!(s1.hashed, 2);
    assert_eq!(s1.skipped_unchanged, 0);
    assert_eq!(env.db.vault_info("main").unwrap().seq, 2);

    // 2. Second scan with identical mtime+size skips hashing completely.
    let s2 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s2.indexed, 0);
    assert_eq!(s2.updated, 0);
    assert_eq!(s2.hashed, 0, "unchanged files must not recompute SHA-256");
    assert_eq!(s2.skipped_unchanged, 2);
    assert_eq!(env.db.vault_info("main").unwrap().seq, 2);

    // 3. Touch-only mtime change recomputes SHA-256, sees identical hash, does NOT bump seq,
    //    and refreshes cached mtime so the following scan skips hashing again.
    set_mtime_secs(&env.vault_dir.join("notes/a.md"), 1_700_000_200);
    let s3 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s3.hashed, 1);
    assert_eq!(s3.updated, 0);
    assert_eq!(env.db.vault_info("main").unwrap().seq, 2);

    let s3b = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s3b.hashed, 0);
    assert_eq!(s3b.skipped_unchanged, 2);

    // 4. Backward clock skew: same file length ("ALPHA") + EARLIER mtime MUST still re-hash and bump seq!
    fs::write(env.vault_dir.join("notes/a.md"), b"ALPHA").unwrap();
    set_mtime_secs(&env.vault_dir.join("notes/a.md"), 1_700_000_050);
    let s4 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s4.hashed, 1);
    assert_eq!(s4.updated, 1);
    assert_eq!(env.db.vault_info("main").unwrap().seq, 3);
    let entry = env.db.get_entry("main", "notes/a.md").unwrap().unwrap();
    assert_eq!(
        entry.hash.as_deref(),
        Some(hex_encode(&sha256_bytes(b"ALPHA")).as_str())
    );
    let conn = rusqlite::Connection::open(env._dir.path().join("plainsync.db")).unwrap();
    let updated_by: String = conn
        .query_row(
            "SELECT updated_by FROM entries WHERE vault_id = 'main' AND path = 'notes/a.md'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(updated_by, "disk");
}

#[tokio::test]
async fn scan_filters_ignored_symlinks_invalid_conflicts_and_oversized_without_failing() {
    let env = Stage2Env::new(64, 60, 100, 30, 20);
    let outside = env._dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.md"), b"outside").unwrap();

    // Valid files.
    fs::create_dir_all(env.vault_dir.join("Notes")).unwrap();
    fs::write(env.vault_dir.join("Notes/Good.md"), b"good-1").unwrap();
    fs::write(env.vault_dir.join("good-2.md"), b"good-2").unwrap();

    // Ignored paths and editor temp files.
    fs::create_dir_all(env.vault_dir.join(".obsidian")).unwrap();
    fs::write(env.vault_dir.join(".obsidian/workspace.json"), b"{}").unwrap();
    fs::create_dir_all(
        env.vault_dir
            .join(".sync-trash/ps-1700000000-0123456789abcdef"),
    )
    .unwrap();
    fs::write(
        env.vault_dir
            .join(".sync-trash/ps-1700000000-0123456789abcdef/old.md"),
        b"old",
    )
    .unwrap();
    fs::create_dir_all(env.vault_dir.join("local-only")).unwrap();
    fs::write(env.vault_dir.join("local-only/private.md"), b"priv").unwrap();
    fs::write(env.vault_dir.join(".note.swp"), b"swap").unwrap();
    fs::write(env.vault_dir.join("temp.tmp"), b"tmp").unwrap();
    fs::write(env.vault_dir.join("backup~"), b"tilde").unwrap();
    fs::write(env.vault_dir.join(".#lock.md"), b"emacs").unwrap();
    fs::write(env.vault_dir.join("old.bak"), b"bak").unwrap();

    // File and directory symlinks.
    std::os::unix::fs::symlink(
        outside.join("secret.md"),
        env.vault_dir.join("file-link.md"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, env.vault_dir.join("dir-link")).unwrap();

    // Invalid names (Windows reserved, forbidden char, non-NFC), case collision, oversized.
    fs::write(env.vault_dir.join("CON.md"), b"win-reserved").unwrap();
    fs::write(env.vault_dir.join("bad:name.md"), b"colon").unwrap();
    fs::write(env.vault_dir.join("и\u{0306}.md"), b"nfd-on-disk").unwrap();
    fs::write(env.vault_dir.join("Notes/good.md"), b"case-clash").unwrap();
    fs::write(env.vault_dir.join("huge.bin"), vec![b'x'; 65]).unwrap();

    let stats = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(stats.indexed, 2);
    assert!(
        stats.skipped_invalid >= 5,
        "expected >= 5 skipped invalid/conflict/oversized files, got {stats:?}"
    );

    let live = env.db.list_live_entries("main").unwrap();
    let paths: Vec<String> = live.into_iter().map(|e| e.path).collect();
    assert_eq!(paths, vec!["Notes/Good.md", "good-2.md"]);
}

#[tokio::test]
async fn live_watcher_detects_create_modify_atomic_rename_delete_and_folder_ops() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);
    fs::write(env.vault_dir.join("keep.md"), b"unchanged").unwrap();
    let bg = BackgroundHandle::start(env.state.clone());

    // 1. Direct create on disk -> appears in /api/v1/changes within < 2s.
    let v1 = b"created directly on disk";
    let sha1 = hex_encode(&sha256_bytes(v1));
    fs::write(env.vault_dir.join("live.md"), v1).unwrap();
    let ch1 = env
        .wait_for_change(0, Duration::from_secs(2), |e| {
            e["path"] == "live.md" && e["deleted"] == false && e["hash"] == sha1
        })
        .await;
    let seq1 = ch1["seq"].as_i64().unwrap();

    // 2. Direct in-place modify on disk.
    let v2 = b"modified in place";
    let sha2 = hex_encode(&sha256_bytes(v2));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(env.vault_dir.join("live.md"))
            .unwrap();
        f.write_all(v2).unwrap();
        f.sync_data().unwrap();
    }
    let ch2 = env
        .wait_for_change(seq1, Duration::from_secs(2), |e| {
            e["path"] == "live.md" && e["deleted"] == false && e["hash"] == sha2
        })
        .await;
    let seq2 = ch2["seq"].as_i64().unwrap();

    // 3. Atomic rewrite via tmp + rename (MOVED_TO).
    let v3 = b"atomically rewritten via tmp and rename";
    let sha3 = hex_encode(&sha256_bytes(v3));
    let tmp_path = env.vault_dir.join(".live.md.tmp");
    fs::write(&tmp_path, v3).unwrap();
    fs::rename(&tmp_path, env.vault_dir.join("live.md")).unwrap();
    let ch3 = env
        .wait_for_change(seq2, Duration::from_secs(2), |e| {
            e["path"] == "live.md" && e["deleted"] == false && e["hash"] == sha3
        })
        .await;
    let seq3 = ch3["seq"].as_i64().unwrap();
    // Temp file itself must never be indexed.
    assert!(env.db.get_entry("main", ".live.md.tmp").unwrap().is_none());

    // 4. Direct delete on disk -> permanent tombstone appears in /api/v1/changes.
    fs::remove_file(env.vault_dir.join("live.md")).unwrap();
    let ch4 = env
        .wait_for_change(seq3, Duration::from_secs(2), |e| {
            e["path"] == "live.md" && e["deleted"] == true && e["hash"].is_null()
        })
        .await;
    let seq4 = ch4["seq"].as_i64().unwrap();

    // 5. Whole-folder creation, rename (`dir_a` -> `dir_b`), and deletion (`rm -rf dir_b`).
    fs::create_dir_all(env.vault_dir.join("dir_a/sub")).unwrap();
    fs::write(env.vault_dir.join("dir_a/one.md"), b"one").unwrap();
    fs::write(env.vault_dir.join("dir_a/sub/two.md"), b"two").unwrap();
    let _ = env
        .wait_for_change(seq4, Duration::from_secs(2), |e| {
            e["path"] == "dir_a/sub/two.md" && e["deleted"] == false
        })
        .await;
    let _ = env
        .wait_for_change(seq4, Duration::from_secs(2), |e| {
            e["path"] == "dir_a/one.md" && e["deleted"] == false
        })
        .await;
    let seq_before_rename = env.db.vault_info("main").unwrap().seq;

    fs::rename(env.vault_dir.join("dir_a"), env.vault_dir.join("dir_b")).unwrap();
    let _ = env
        .wait_for_change(seq_before_rename, Duration::from_secs(2), |e| {
            e["path"] == "dir_b/sub/two.md" && e["deleted"] == false
        })
        .await;
    let _ = env
        .wait_for_change(seq_before_rename, Duration::from_secs(2), |e| {
            e["path"] == "dir_a/sub/two.md" && e["deleted"] == true
        })
        .await;
    let _ = env
        .wait_for_change(seq_before_rename, Duration::from_secs(2), |e| {
            e["path"] == "dir_a/one.md" && e["deleted"] == true
        })
        .await;
    let seq_before_rm = env.db.vault_info("main").unwrap().seq;

    fs::remove_dir_all(env.vault_dir.join("dir_b")).unwrap();
    let _ = env
        .wait_for_change(seq_before_rm, Duration::from_secs(2), |e| {
            e["path"] == "dir_b/one.md" && e["deleted"] == true
        })
        .await;
    let _ = env
        .wait_for_change(seq_before_rm, Duration::from_secs(2), |e| {
            e["path"] == "dir_b/sub/two.md" && e["deleted"] == true
        })
        .await;
    assert_eq!(env.db.count_live_entries("main").unwrap(), 0);

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");
}

#[tokio::test]
async fn http_put_and_delete_do_not_trigger_watcher_echo_loop() {
    let env = Stage2Env::new(1024 * 1024, 3600, 100, 30, 20);
    let bg = BackgroundHandle::start(env.state.clone());

    let v1 = b"http-created-v1";
    let sha1 = hex_encode(&sha256_bytes(v1));
    let (st, created) = env.put("echo/note.md", "none", v1).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created["seq"], 1);

    // Wait well past watcher debounce window: seq must remain 1 (no echo-loop).
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(env.db.vault_info("main").unwrap().seq, 1);

    // Overwrite via HTTP PUT -> seq becomes 2 and stays 2.
    let v2 = b"http-updated-v2";
    let sha2 = hex_encode(&sha256_bytes(v2));
    let (st, updated) = env.put("echo/note.md", &sha1, v2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated["seq"], 2);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(env.db.vault_info("main").unwrap().seq, 2);

    // Delete via HTTP DELETE -> seq becomes 3 and stays 3.
    let (st, deleted) = env.delete("echo/note.md", &sha2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deleted["seq"], 3);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(env.db.vault_info("main").unwrap().seq, 3);

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");
}

#[tokio::test]
async fn empty_root_and_mass_delete_fuses_and_cli_rescan_confirmation() {
    let env = Stage2Env::new(1024 * 1024, 60, 100, 30, 20);
    let bin = env!("CARGO_BIN_EXE_plainsync");

    // Seed 25 files and index them.
    for i in 1..=25 {
        fs::write(
            env.vault_dir.join(format!("note-{i:02}.md")),
            format!("body-{i}"),
        )
        .unwrap();
    }
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 25);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 25);

    // Delete 20 of 25 files (80% >= 30% AND 20 >= 20) -> mass-delete fuse blocks tombstones!
    for i in 1..=20 {
        fs::remove_file(env.vault_dir.join(format!("note-{i:02}.md"))).unwrap();
    }
    let blocked = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(blocked.mass_delete_blocked);
    assert_eq!(blocked.deleted, 0);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 25);

    // CLI `rescan` without `--allow-mass-delete` exits non-zero and keeps all 25 entries live.
    let out_blocked = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
        ])
        .output()
        .unwrap();
    assert!(!out_blocked.status.success());
    assert_eq!(env.db.count_live_entries("main").unwrap(), 25);

    // CLI `rescan --allow-mass-delete` confirms deletions and tombstones the 20 missing files.
    let out_ok = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
            "--allow-mass-delete",
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(env.db.count_live_entries("main").unwrap(), 5);
    for i in 1..=20 {
        let e = env
            .db
            .get_entry("main", &format!("note-{i:02}.md"))
            .unwrap()
            .unwrap();
        assert!(e.deleted);
    }

    // Now delete the remaining 5 files and leave only `.obsidian/workspace.json` (0 indexable files).
    for i in 21..=25 {
        fs::remove_file(env.vault_dir.join(format!("note-{i:02}.md"))).unwrap();
    }
    fs::create_dir_all(env.vault_dir.join(".obsidian")).unwrap();
    fs::write(env.vault_dir.join(".obsidian/workspace.json"), b"{}").unwrap();

    // Periodic scan hits empty-root fuse and does NOT tombstone the 5 live entries.
    let empty_res = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(empty_res.empty_root_blocked);
    assert_eq!(empty_res.deleted, 0);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 5);

    // `plainsync serve` MUST refuse to start when empty-root fuse triggers at startup.
    let serve_out = Command::new(bin)
        .args(["serve", "--config", env.cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!serve_out.status.success());
    let stderr = String::from_utf8_lossy(&serve_out.stderr);
    assert!(
        stderr.contains("empty-root fuse"),
        "expected empty-root fuse message, got: {stderr}"
    );
    assert_eq!(env.db.count_live_entries("main").unwrap(), 5);

    // Explicit `--allow-mass-delete` clears the remaining 5 tombstones too.
    let out_clear = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
            "--allow-mass-delete",
        ])
        .output()
        .unwrap();
    assert!(out_clear.status.success());
    assert_eq!(env.db.count_live_entries("main").unwrap(), 0);
}

#[test]
fn trash_cleanup_removes_expired_files_and_empty_subdirs_without_touching_vault() {
    let dir = TempDir::new("trash-prune");
    let vault = dir.path().join("vault");
    let trash = vault.join(".sync-trash");
    fs::create_dir_all(vault.join("notes")).unwrap();
    fs::write(vault.join("notes/live.md"), b"live-vault-file").unwrap();

    // Expired nested snapshot.
    let expired = trash.join("ps-1000000000-0123456789abcdef/notes/deep");
    fs::create_dir_all(&expired).unwrap();
    fs::write(expired.join("old.md"), b"expired").unwrap();

    // Fresh snapshot with a live file AND an empty nested subdirectory.
    let fresh_root = trash.join("ps-4102444800-abcdef0123456789");
    fs::create_dir_all(fresh_root.join("kept")).unwrap();
    fs::create_dir_all(fresh_root.join("empty/sub")).unwrap();
    fs::write(fresh_root.join("kept/stay.md"), b"stay").unwrap();

    // Fresh snapshot whose files were already removed -> empty snapshot dir should be pruned.
    let empty_fresh = trash.join("ps-4102444800-1111222233334444/only/empty");
    fs::create_dir_all(&empty_fresh).unwrap();

    let removed = cleanup_expired_trash(&vault, &trash, 30).unwrap();
    assert_eq!(removed, 2); // expired snapshot + completely empty fresh snapshot
    assert!(!trash.join("ps-1000000000-0123456789abcdef").exists());
    assert!(!trash.join("ps-4102444800-1111222233334444").exists());
    assert!(fresh_root.join("kept/stay.md").exists());
    assert!(!fresh_root.join("empty").exists());
    // Vault itself untouched.
    assert_eq!(
        fs::read(vault.join("notes/live.md")).unwrap(),
        b"live-vault-file"
    );
}

#[test]
fn config_validates_stage2_parameters() {
    let dir = TempDir::new("cfg-s2");
    let vault = dir.path().join("v");
    let db = dir.path().join("db.sqlite");
    fs::create_dir_all(&vault).unwrap();

    for extra in [
        "rescan_interval_secs = 0",
        "mass_delete_threshold_percent = 0",
        "mass_delete_threshold_percent = 101",
        "mass_delete_min_files = 0",
    ] {
        let cfg =
            format!("db_path = {db:?}\n{extra}\n[[vaults]]\nid = \"main\"\npath = {vault:?}\n");
        assert!(
            Config::parse(&cfg).is_err(),
            "expected config error for {extra}"
        );
    }
}

#[test]
fn cli_serve_initial_index_healthcheck_and_graceful_shutdown() {
    let dir = TempDir::new("serve-s2");
    let vault = dir.path().join("vault");
    let db_path = dir.path().join("plainsync.db");
    let cfg_path = dir.path().join("config.toml");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("startup.md"), b"indexed-on-startup").unwrap();

    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let addr = format!("127.0.0.1:{port}");
    fs::write(
        &cfg_path,
        format!(
            "listen_addr = {addr:?}\ndb_path = {db_path:?}\nrescan_interval_secs = 2\nwatcher_debounce_ms = 100\n[[vaults]]\nid = \"main\"\npath = {vault:?}\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_plainsync");
    let mut child = Command::new(bin)
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .spawn()
        .expect("spawn plainsync serve");

    let url = format!("http://{addr}/healthz");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let hc = Command::new(bin)
            .args(["healthcheck", "--url", &url])
            .output()
            .unwrap();
        if hc.status.success() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!(
                "healthcheck never succeeded: {}",
                String::from_utf8_lossy(&hc.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    // Also verify `plainsync healthcheck` derives listen_addr automatically from PLAINSYNC_CONFIG.
    let hc_env = Command::new(bin)
        .arg("healthcheck")
        .env("PLAINSYNC_CONFIG", &cfg_path)
        .output()
        .unwrap();
    assert!(
        hc_env.status.success(),
        "env healthcheck failed: {}",
        String::from_utf8_lossy(&hc_env.stderr)
    );

    // Graceful shutdown via SIGTERM stops watcher + timers cleanly and runs WAL checkpoint.
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            panic!("plainsync serve hung on SIGTERM with active watcher/timers");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "exit status: {status}");

    // Healthcheck after shutdown must fail cleanly.
    let hc_after = Command::new(bin)
        .args(["healthcheck", "--url", &url, "--timeout-secs", "1"])
        .output()
        .unwrap();
    assert!(!hc_after.status.success());

    // Startup scan indexed `startup.md`, and WAL was truncated on exit.
    let db = Database::open(&db_path).unwrap();
    let entry = db.get_entry("main", "startup.md").unwrap().unwrap();
    assert!(!entry.deleted);
    assert_eq!(
        entry.hash.as_deref(),
        Some(hex_encode(&sha256_bytes(b"indexed-on-startup")).as_str())
    );
    let wal_path = dir.path().join("plainsync.db-wal");
    if wal_path.exists() {
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
    }
}

#[tokio::test]
async fn live_watcher_blocks_mass_folder_deletion_via_fuse() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);
    fs::create_dir_all(env.vault_dir.join("bulk")).unwrap();
    for i in 1..=25 {
        fs::write(
            env.vault_dir.join(format!("bulk/f{i:02}.md")),
            format!("bulk-{i}"),
        )
        .unwrap();
    }
    fs::write(env.vault_dir.join("keep.md"), b"stay").unwrap();
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 26);

    let bg = BackgroundHandle::start(env.state.clone());
    // Delete entire folder of 25/26 files (~96% >= 30% and 25 >= 20) while watcher is live.
    fs::remove_dir_all(env.vault_dir.join("bulk")).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Mass-delete fuse must keep all 26 entries live in SQLite.
    assert_eq!(env.db.count_live_entries("main").unwrap(), 26);

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");
}

#[tokio::test]
async fn blocker1_mass_delete_fuse_persists_across_new_files_rescans_and_http_access() {
    let env = Stage2Env::new(1024 * 1024, 60, 100, 30, 20);
    let bin = env!("CARGO_BIN_EXE_plainsync");

    // 1. Index 100 live files.
    for i in 1..=100 {
        fs::write(
            env.vault_dir.join(format!("f{i:03}.md")),
            format!("content-{i}"),
        )
        .unwrap();
    }
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 100);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 100);

    // 2. Delete 30 files (30/100 = 30% >= 30%, 30 >= 20) -> fuse blocks and persists state.
    for i in 1..=30 {
        fs::remove_file(env.vault_dir.join(format!("f{i:03}.md"))).unwrap();
    }
    // HTTP can be first to notice the deletion, before a watcher or rescan runs.
    let seq = env.db.vault_info("main").unwrap().seq;
    let (status, error) = env
        .delete("f001.md", &hex_encode(&sha256_bytes(b"content-1")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["code"], "mass_delete_blocked");
    assert_eq!(env.db.vault_info("main").unwrap().seq, seq);
    assert_eq!(env.db.list_blocked_deletes("main").unwrap().len(), 30);

    let s1 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(s1.mass_delete_blocked);
    assert_eq!(s1.deleted, 0);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 100);

    // 3. Add 1 new file (now 30/101 = 29.7% < 30%) -> next scan MUST still keep all 30 blocked!
    fs::write(env.vault_dir.join("new-101.md"), b"brand-new").unwrap();
    let s2 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s2.indexed, 1);
    assert!(s2.mass_delete_blocked);
    assert_eq!(s2.deleted, 0);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 101);

    // 4. HTTP GET / PUT / DELETE on a blocked missing file must NOT auto-tombstone it.
    let f1_entry = env.db.get_entry("main", "f001.md").unwrap().unwrap();
    let f1_hash = f1_entry.hash.clone().unwrap();
    let seq_before_http = env.db.vault_info("main").unwrap().seq;

    let req_get = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/file?path=f001.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token))
        .body(Body::empty())
        .unwrap();
    let resp_get = env.app.clone().oneshot(req_get).await.unwrap();
    assert_eq!(resp_get.status(), StatusCode::NOT_FOUND);
    assert!(
        !env.db
            .get_entry("main", "f001.md")
            .unwrap()
            .unwrap()
            .deleted
    );
    assert_eq!(env.db.vault_info("main").unwrap().seq, seq_before_http);

    let (st_put, put_err) = env.put("f001.md", "none", b"clobber").await;
    assert_eq!(st_put, StatusCode::CONFLICT);
    assert_eq!(put_err["code"], "etag_mismatch");
    assert!(
        !env.db
            .get_entry("main", "f001.md")
            .unwrap()
            .unwrap()
            .deleted
    );

    let (st_del, del_err) = env.delete("f001.md", &f1_hash).await;
    assert_eq!(st_del, StatusCode::CONFLICT);
    assert_eq!(del_err["code"], "mass_delete_blocked");
    assert!(
        !env.db
            .get_entry("main", "f001.md")
            .unwrap()
            .unwrap()
            .deleted
    );

    // 5. Restoring one blocked file back onto disk clears its block automatically.
    fs::write(env.vault_dir.join("f002.md"), b"content-2").unwrap();
    let s3 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(s3.mass_delete_blocked);
    assert_eq!(s3.deleted, 0);
    let blocked_now = env.db.list_blocked_deletes("main").unwrap();
    assert!(!blocked_now.contains(&"f002.md".to_string()));
    assert_eq!(blocked_now.len(), 29);

    // 6. Explicit CLI confirmation tombstones the remaining 29 blocked deletions.
    let out = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
            "--allow-mass-delete",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(env.db.count_live_entries("main").unwrap(), 72); // 70 + new-101 + restored f002
    assert!(env.db.list_blocked_deletes("main").unwrap().is_empty());
}

#[tokio::test]
async fn blocker2_empty_root_fuse_triggers_when_only_oversized_file_remains() {
    let env = Stage2Env::new(64, 60, 100, 30, 20);
    let bin = env!("CARGO_BIN_EXE_plainsync");

    for i in 1..=5 {
        fs::write(env.vault_dir.join(format!("f{i}.md")), format!("small-{i}")).unwrap();
    }
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 5);

    // Remove 4 files and grow the 5th past max_file_size_bytes -> 0 indexable files remain.
    for i in 1..=4 {
        fs::remove_file(env.vault_dir.join(format!("f{i}.md"))).unwrap();
    }
    fs::write(env.vault_dir.join("f5.md"), vec![b'X'; 128]).unwrap();

    let s = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(s.empty_root_blocked);
    assert_eq!(s.deleted, 0);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 5);

    // Startup `serve` must fail with empty-root fuse and publish zero tombstones.
    let serve_out = Command::new(bin)
        .args(["serve", "--config", env.cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!serve_out.status.success());
    assert!(
        String::from_utf8_lossy(&serve_out.stderr).contains("empty-root fuse"),
        "stderr: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );
    assert_eq!(env.db.count_live_entries("main").unwrap(), 5);

    // When an indexable file returns and deletions are confirmed, f5.md (present oversized)
    // is still NOT falsely tombstoned, while missing f2..f4 are tombstoned.
    fs::write(env.vault_dir.join("f1.md"), b"small-1").unwrap();
    let confirmed = scan_vault(&env.state, "main", true, None).await.unwrap();
    assert!(!confirmed.empty_root_blocked);
    assert_eq!(confirmed.deleted, 3);
    assert!(!env.db.get_entry("main", "f1.md").unwrap().unwrap().deleted);
    assert!(!env.db.get_entry("main", "f5.md").unwrap().unwrap().deleted);
    for i in 2..=4 {
        assert!(
            env.db
                .get_entry("main", &format!("f{i}.md"))
                .unwrap()
                .unwrap()
                .deleted
        );
    }
}

#[tokio::test]
async fn blocker3_replacing_folder_with_file_does_not_bypass_mass_delete_fuse() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);
    let bin = env!("CARGO_BIN_EXE_plainsync");

    fs::create_dir_all(env.vault_dir.join("notes")).unwrap();
    for i in 1..=25 {
        fs::write(
            env.vault_dir.join(format!("notes/f{i:02}.md")),
            format!("note-{i}"),
        )
        .unwrap();
    }
    fs::write(env.vault_dir.join("keep.md"), b"keep").unwrap();
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 26);

    let bg = BackgroundHandle::start(env.state.clone());

    // Move `notes/` out of the vault AND replace it with a regular file `notes` before debounce fires.
    let moved_out = env._dir.path().join("moved_notes");
    fs::rename(env.vault_dir.join("notes"), &moved_out).unwrap();
    fs::write(env.vault_dir.join("notes"), b"regular-file-replacing-dir").unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    // Mass-delete fuse MUST protect all 25 `notes/*` entries and refuse to index `notes`.
    assert_eq!(env.db.count_live_entries("main").unwrap(), 26);
    assert!(env.db.get_entry("main", "notes").unwrap().is_none());
    assert_eq!(env.db.list_blocked_deletes("main").unwrap().len(), 25);

    // HTTP GET/PUT on `notes` must also refuse to bypass the mass-delete fuse.
    let (st_put, put_err) = env.put("notes", "none", b"http-replace").await;
    assert_eq!(st_put, StatusCode::CONFLICT);
    assert_eq!(put_err["code"], "path_conflict");
    assert_eq!(env.db.count_live_entries("main").unwrap(), 26);

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");

    // Explicit `--allow-mass-delete` tombstones all 25 `notes/*` and indexes the regular file `notes`.
    let out = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
            "--allow-mass-delete",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(env.db.count_live_entries("main").unwrap(), 2); // keep.md + file `notes`
    assert!(!env.db.get_entry("main", "notes").unwrap().unwrap().deleted);
    assert!(
        env.db
            .get_entry("main", "notes/f01.md")
            .unwrap()
            .unwrap()
            .deleted
    );
}

#[tokio::test]
async fn blocker4_concurrent_rescan_does_not_clobber_parallel_http_put() {
    let env = Stage2Env::new(1024 * 1024, 3600, 100, 30, 20);
    let db_path = env._dir.path().join("plainsync.db");

    // Independent AppState with its own Database handle and separate PathLocks (models CLI `rescan`).
    let cli_cfg = Config::load(&env.cfg_path).unwrap();
    let cli_db = Arc::new(Database::open(&cli_cfg.db_path).unwrap());
    let cli_state = Arc::new(AppState::new(cli_cfg, cli_db).unwrap());

    // --- Subtest A: tombstone race vs parallel server PUT creating the file ---
    let v1 = b"original-v1";
    let (st, _) = env.put("race-del.md", "none", v1).await;
    assert_eq!(st, StatusCode::OK);
    // Keep a second live file so empty-root fuse does not trigger.
    let (st, _) = env.put("anchor.md", "none", b"anchor").await;
    assert_eq!(st, StatusCode::OK);
    fs::remove_file(env.vault_dir.join("race-del.md")).unwrap();

    // Hold SQLite BEGIN IMMEDIATE (simulating concurrent server PUT transaction).
    let mut lock_conn = rusqlite::Connection::open(&db_path).unwrap();
    let tx = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let cli_for_del = cli_state.clone();
    let scan_del_handle =
        tokio::spawn(async move { scan_vault(&cli_for_del, "main", true, None).await });

    // Give CLI rescan time to walk disk (seeing race-del.md missing) and block on BEGIN IMMEDIATE.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Simulate server PUT recreating `race-del.md` on disk and committing live v2 in SQLite.
    let v2 = b"recreated-by-server-put";
    let sha_v2 = hex_encode(&sha256_bytes(v2));
    fs::write(env.vault_dir.join("race-del.md"), v2).unwrap();
    tx.execute(
        "UPDATE entries
         SET seq = (SELECT next_seq FROM vault_meta WHERE vault_id = 'main'),
             hash = ?1, size = ?2, mtime_ns = 1700000999000000000, deleted = 0, updated_by = 'server'
         WHERE vault_id = 'main' AND path = 'race-del.md'",
        rusqlite::params![sha_v2, v2.len() as i64],
    )
    .unwrap();
    tx.execute(
        "UPDATE vault_meta SET next_seq = next_seq + 1 WHERE vault_id = 'main'",
        [],
    )
    .unwrap();
    tx.commit().unwrap();

    let res_del = scan_del_handle.await.unwrap().unwrap();
    assert_eq!(
        res_del.deleted, 0,
        "rescan must NOT tombstone recreated file"
    );
    let after_del = env.db.get_entry("main", "race-del.md").unwrap().unwrap();
    assert!(!after_del.deleted);
    assert_eq!(after_del.hash.as_deref(), Some(sha_v2.as_str()));

    // --- Subtest B: stale-hash race vs parallel server PUT replacing the file ---
    fs::write(env.vault_dir.join("race-hash.md"), b"stale-disk-v1").unwrap();

    let tx2 = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx2.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let cli_for_hash = cli_state.clone();
    let scan_hash_handle =
        tokio::spawn(async move { scan_vault(&cli_for_hash, "main", false, None).await });

    // Give CLI rescan time to hash `stale-disk-v1` and block on BEGIN IMMEDIATE.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Simulate server PUT atomically replacing `race-hash.md` with `server-put-v2` (new inode!).
    let server_v2 = b"server-put-v2-winner";
    let sha_server_v2 = hex_encode(&sha256_bytes(server_v2));
    let tmp = env.vault_dir.join(".race-hash-put.tmp");
    fs::write(&tmp, server_v2).unwrap();
    fs::rename(&tmp, env.vault_dir.join("race-hash.md")).unwrap();
    let seq_winner: i64 = tx2
        .query_row(
            "SELECT next_seq FROM vault_meta WHERE vault_id = 'main'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    tx2.execute(
        "INSERT INTO entries (vault_id, path, path_lower, seq, hash, size, mtime_ns, deleted, updated_by, updated_at)
         VALUES ('main', 'race-hash.md', 'race-hash.md', ?1, ?2, ?3, 1700001000000000000, 0, 'server', 1700001000)",
        rusqlite::params![seq_winner, sha_server_v2, server_v2.len() as i64],
    )
    .unwrap();
    tx2.execute(
        "UPDATE vault_meta SET next_seq = ?1 WHERE vault_id = 'main'",
        rusqlite::params![seq_winner + 1],
    )
    .unwrap();
    tx2.commit().unwrap();
    drop(lock_conn);

    let _ = scan_hash_handle.await.unwrap().unwrap();
    let after_hash = env.db.get_entry("main", "race-hash.md").unwrap().unwrap();
    assert!(!after_hash.deleted);
    assert_eq!(
        after_hash.hash.as_deref(),
        Some(sha_server_v2.as_str()),
        "rescan must NOT overwrite newer server PUT with stale hash"
    );
    assert_eq!(
        after_hash.seq, seq_winner,
        "rescan retry matching server PUT hash must NOT bump seq"
    );
}

#[tokio::test]
async fn blocker5_ignore_rule_change_does_not_trigger_fuse_or_block_deletions() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);

    // 1. Index 25 files: 20 inside `archive/` + 5 outside.
    fs::create_dir_all(env.vault_dir.join("archive")).unwrap();
    for i in 1..=20 {
        fs::write(
            env.vault_dir.join(format!("archive/a{i:02}.md")),
            format!("arch-{i}"),
        )
        .unwrap();
    }
    for i in 1..=5 {
        fs::write(
            env.vault_dir.join(format!("keep{i}.md")),
            format!("keep-{i}"),
        )
        .unwrap();
    }
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 25);

    // 2. Add `archive/` to ignore rules and reload config (all 25 files remain on disk).
    let raw_cfg = fs::read_to_string(&env.cfg_path).unwrap();
    let updated_cfg = raw_cfg.replace(
        r#"ignore = ["*.bak", "local-only/"]"#,
        r#"ignore = ["*.bak", "local-only/", "archive/"]"#,
    );
    assert_ne!(raw_cfg, updated_cfg);
    fs::write(&env.cfg_path, updated_cfg).unwrap();

    let cfg_ignored = Config::load(&env.cfg_path).unwrap();
    let state_ignored = Arc::new(AppState::new(cfg_ignored, env.db.clone()).unwrap());

    // Scan must NOT treat existing ignored `archive/*` files as missing or trigger mass-delete fuse.
    let s1 = scan_vault(&state_ignored, "main", false, None)
        .await
        .unwrap();
    assert!(!s1.mass_delete_blocked);
    assert!(!s1.empty_root_blocked);
    assert_eq!(s1.deleted, 0);
    assert!(env.db.list_blocked_deletes("main").unwrap().is_empty());

    // 3. Deleting a normal unignored file outside `archive/` works immediately via watcher.
    let seq_before_del = env.db.vault_info("main").unwrap().seq;
    let bg = BackgroundHandle::start(state_ignored.clone());
    fs::remove_file(env.vault_dir.join("keep1.md")).unwrap();
    let _ = env
        .wait_for_change(seq_before_del, Duration::from_secs(2), |e| {
            e["path"] == "keep1.md" && e["deleted"] == true
        })
        .await;

    // 4. Pre-existing false `blocked_deletes` rows for ignored files:
    //    `a01..a19` still exist on disk, while `a20` genuinely disappeared.
    let archive_paths: Vec<String> = (1..=20).map(|i| format!("archive/a{i:02}.md")).collect();
    env.db
        .insert_blocked_deletes("main", &archive_paths)
        .unwrap();
    fs::remove_file(env.vault_dir.join("archive/a20.md")).unwrap();

    // Even before next rescan, watcher must still allow deleting normal unignored `keep2.md`.
    let seq_before_del2 = env.db.vault_info("main").unwrap().seq;
    fs::remove_file(env.vault_dir.join("keep2.md")).unwrap();
    let _ = env
        .wait_for_change(seq_before_del2, Duration::from_secs(2), |e| {
            e["path"] == "keep2.md" && e["deleted"] == true
        })
        .await;

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");

    // Rescan with `archive/` ignored clears false blocks for existing `a01..a19`,
    // while preserving protection for genuinely vanished `a20`.
    let s2 = scan_vault(&state_ignored, "main", false, None)
        .await
        .unwrap();
    assert!(!s2.mass_delete_blocked);
    assert_eq!(
        env.db.list_blocked_deletes("main").unwrap(),
        vec!["archive/a20.md".to_string()]
    );

    // 5. Removing `archive/` from ignore rules: genuinely vanished `a20` remains protected
    //    (not tombstoned without explicit `--allow-mass-delete`).
    let s3 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert!(s3.mass_delete_blocked);
    assert_eq!(s3.deleted, 0);
    assert!(
        !env.db
            .get_entry("main", "archive/a20.md")
            .unwrap()
            .unwrap()
            .deleted
    );
}

#[tokio::test]
async fn blocker6_prefix_conflict_never_tombstones_ignored_entries() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);

    // 1. Index 20 files `archive/*.md` + 5 regular files outside `archive/`.
    fs::create_dir_all(env.vault_dir.join("archive")).unwrap();
    for i in 1..=20 {
        fs::write(
            env.vault_dir.join(format!("archive/a{i:02}.md")),
            format!("arch-{i}"),
        )
        .unwrap();
    }
    for i in 1..=5 {
        fs::write(
            env.vault_dir.join(format!("keep{i}.md")),
            format!("keep-{i}"),
        )
        .unwrap();
    }
    let init = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(init.indexed, 25);
    let seq_after_init = env.db.vault_info("main").unwrap().seq;

    // 2. Add `archive/*.md` (note: `archive` itself is NOT ignored) to ignore rules.
    let raw_cfg = fs::read_to_string(&env.cfg_path).unwrap();
    let updated_cfg = raw_cfg.replace(
        r#"ignore = ["*.bak", "local-only/"]"#,
        r#"ignore = ["*.bak", "local-only/", "archive/*.md"]"#,
    );
    fs::write(&env.cfg_path, updated_cfg).unwrap();

    let cfg_ignored = Config::load(&env.cfg_path).unwrap();
    let state_ignored = Arc::new(AppState::new(cfg_ignored, env.db.clone()).unwrap());
    let app_ignored = router(state_ignored.clone());

    // 3. Move `archive/` outside the vault and place a regular file `archive` at its path.
    let moved_out = env._dir.path().join("moved_archive");
    fs::rename(env.vault_dir.join("archive"), &moved_out).unwrap();
    fs::write(env.vault_dir.join("archive"), b"file-at-archive").unwrap();

    // 4. Normal rescan must skip conflicting file `archive` and NEVER tombstone ignored `archive/*.md`.
    let s = scan_vault(&state_ignored, "main", false, None)
        .await
        .unwrap();
    assert_eq!(s.deleted, 0);
    assert_eq!(s.indexed, 0);
    assert!(s.skipped_invalid >= 1);
    assert_eq!(env.db.vault_info("main").unwrap().seq, seq_after_init);
    assert!(env.db.get_entry("main", "archive").unwrap().is_none());
    for i in 1..=20 {
        let e = env
            .db
            .get_entry("main", &format!("archive/a{i:02}.md"))
            .unwrap()
            .unwrap();
        assert!(!e.deleted, "ignored entry {i} must NOT be tombstoned");
    }

    // 5. HTTP GET and PUT on `archive` must return 409 Conflict without tombstoning `archive/*.md`.
    let req_get = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/file?path=archive")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token))
        .body(Body::empty())
        .unwrap();
    let resp_get = app_ignored.clone().oneshot(req_get).await.unwrap();
    assert_eq!(resp_get.status(), StatusCode::CONFLICT);

    let put_body = b"http-file-at-archive";
    let put_sha = hex_encode(&sha256_bytes(put_body));
    let req_put = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=archive")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-content-sha256", &put_sha)
        .header(header::IF_MATCH, "none")
        .body(Body::from(put_body.to_vec()))
        .unwrap();
    let resp_put = app_ignored.clone().oneshot(req_put).await.unwrap();
    assert_eq!(resp_put.status(), StatusCode::CONFLICT);
    assert_eq!(env.db.vault_info("main").unwrap().seq, seq_after_init);
    assert_eq!(env.db.count_live_entries("main").unwrap(), 25);
}

#[tokio::test]
async fn scan_and_watcher_skip_directory_case_collisions_without_deleting_files() {
    let env = Stage2Env::new(1024 * 1024, 3600, 120, 30, 20);
    let bin = env!("CARGO_BIN_EXE_plainsync");

    // Seed colliding folders on Linux disk (top-level and nested Cyrillic).
    fs::create_dir_all(env.vault_dir.join("Документы")).unwrap();
    fs::create_dir_all(env.vault_dir.join("документы")).unwrap();
    fs::create_dir_all(env.vault_dir.join("a/Юля")).unwrap();
    fs::create_dir_all(env.vault_dir.join("a/юля")).unwrap();
    fs::write(env.vault_dir.join("Документы/a.md"), b"upper").unwrap();
    fs::write(env.vault_dir.join("документы/b.md"), b"lower").unwrap();
    fs::write(env.vault_dir.join("a/Юля/1.md"), b"nested-upper").unwrap();
    fs::write(env.vault_dir.join("a/юля/2.md"), b"nested-lower").unwrap();
    fs::write(env.vault_dir.join("keep.md"), b"keep").unwrap();

    // 1. CLI `rescan` succeeds, logs explicit WARN with conflict_dir and canonical_dir,
    //    indexes deterministic canonical folders, and leaves conflicting files intact on disk.
    let out = Command::new(bin)
        .args([
            "rescan",
            "--config",
            env.cfg_path.to_str().unwrap(),
            "--vault",
            "main",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rescan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined_logs = format!("{stdout}\n{stderr}");
    assert!(
        stdout.contains("indexed=3") && stdout.contains("skipped_invalid=2"),
        "unexpected rescan summary: {stdout}"
    );
    assert!(
        combined_logs.contains("WARN")
            && combined_logs.contains("conflict_dir")
            && combined_logs.contains("canonical_dir")
            && combined_logs.contains("документы")
            && combined_logs.contains("Документы"),
        "expected WARN log with conflict_dir/canonical_dir, got:\n{combined_logs}"
    );

    let live_paths: Vec<String> = env
        .db
        .list_live_entries("main")
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(live_paths, vec!["a/Юля/1.md", "keep.md", "Документы/a.md"]);

    // Conflicting files MUST remain untouched on disk.
    assert_eq!(
        fs::read(env.vault_dir.join("документы/b.md")).unwrap(),
        b"lower"
    );
    assert_eq!(
        fs::read(env.vault_dir.join("a/юля/2.md")).unwrap(),
        b"nested-lower"
    );

    // 2. Repeated scan is deterministic across restarts.
    let s2 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s2.indexed, 0);
    assert_eq!(s2.deleted, 0);
    assert_eq!(s2.skipped_unchanged, 3);
    assert_eq!(s2.skipped_invalid, 2);

    // 3. Live inotify watcher skips newly created files in colliding folders without deleting them,
    //    while continuing to index files in the canonical folder normally.
    let seq_before = env.db.vault_info("main").unwrap().seq;
    let bg = BackgroundHandle::start(env.state.clone());

    fs::write(env.vault_dir.join("документы/live-clash.md"), b"clash").unwrap();
    fs::write(env.vault_dir.join("a/юля/live-nested.md"), b"nested-clash").unwrap();
    fs::write(env.vault_dir.join("Документы/live-ok.md"), b"ok").unwrap();

    let _ = env
        .wait_for_change(seq_before, Duration::from_secs(2), |e| {
            e["path"] == "Документы/live-ok.md" && e["deleted"] == false
        })
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(
        env.db
            .get_entry("main", "документы/live-clash.md")
            .unwrap()
            .is_none()
    );
    assert!(
        env.db
            .get_entry("main", "a/юля/live-nested.md")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read(env.vault_dir.join("документы/live-clash.md")).unwrap(),
        b"clash"
    );
    assert_eq!(
        fs::read(env.vault_dir.join("a/юля/live-nested.md")).unwrap(),
        b"nested-clash"
    );

    tokio::time::timeout(Duration::from_secs(2), bg.shutdown())
        .await
        .expect("background tasks must shut down promptly");

    // 4. Once all live files in Документы/ are removed, a subsequent scan indexes документы/*.
    fs::remove_dir_all(env.vault_dir.join("Документы")).unwrap();
    let s3 = scan_vault(&env.state, "main", false, None).await.unwrap();
    assert_eq!(s3.deleted, 2);
    assert_eq!(s3.indexed, 2);
    assert!(
        !env.db
            .get_entry("main", "документы/b.md")
            .unwrap()
            .unwrap()
            .deleted
    );
    assert!(
        !env.db
            .get_entry("main", "документы/live-clash.md")
            .unwrap()
            .unwrap()
            .deleted
    );
}
