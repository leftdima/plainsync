use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use plainsync::api::{AppState, router};
use plainsync::config::{
    Config, DEFAULT_MAX_BLOCKING_THREADS, DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_TRASH_TTL_DAYS,
};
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
        let path = std::env::temp_dir().join(format!("plainsync-s6a-{prefix}-{rand}"));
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

fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(collect_files(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

fn build_multi_vault_env(
    toml_extra: &str,
    vault_a_extra: &str,
    vault_b_extra: &str,
) -> (
    TempDir,
    PathBuf,
    PathBuf,
    PathBuf,
    String,
    String,
    Arc<Database>,
    Arc<AppState>,
    Router,
) {
    let dir = TempDir::new("env");
    let vault_a = dir.path().join("vault_a");
    let vault_b = dir.path().join("vault_b");
    let db_path = dir.path().join("plainsync.db");
    fs::create_dir_all(&vault_a).unwrap();
    fs::create_dir_all(&vault_b).unwrap();

    let token_a = "stage6a-token-alpha".to_string();
    let token_b = "stage6a-token-beta".to_string();

    let toml_cfg = format!(
        r#"
listen_addr = "127.0.0.1:0"
db_path = {db_path:?}
{toml_extra}

[[vaults]]
id = "alpha"
path = {vault_a:?}
{vault_a_extra}

[[vaults]]
id = "beta"
path = {vault_b:?}
{vault_b_extra}
"#
    );

    let config = Config::parse(&toml_cfg).unwrap();
    let db = Arc::new(Database::open(&config.db_path).unwrap());
    for id in config.vaults.keys() {
        db.ensure_vault(id).unwrap();
    }
    db.add_device_token("alpha", "dev-a", &sha256_bytes(token_a.as_bytes()))
        .unwrap();
    db.add_device_token("beta", "dev-b", &sha256_bytes(token_b.as_bytes()))
        .unwrap();
    let state = Arc::new(AppState::new(config, db.clone()).unwrap());
    let app = router(state.clone());
    (
        dir, db_path, vault_a, vault_b, token_a, token_b, db, state, app,
    )
}

async fn put_file(
    app: &Router,
    token: &str,
    path: &str,
    if_match: &str,
    body: &[u8],
) -> (StatusCode, Value) {
    let sha = hex_encode(&sha256_bytes(body));
    put_file_with_sha(app, token, path, if_match, &sha, body).await
}

async fn put_file_with_sha(
    app: &Router,
    token: &str,
    path: &str,
    if_match: &str,
    sha: &str,
    body: &[u8],
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/file?path={path}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-content-sha256", sha)
        .header(header::IF_MATCH, if_match)
        .body(Body::from(body.to_vec()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn get_range_if_range_416_and_external_edit_before_watcher() {
    let (_dir, _db_path, vault_a, _vault_b, token_a, _token_b, db, _state, app) =
        build_multi_vault_env("max_file_size_bytes = 2097152", "", "");

    let data: Vec<u8> = (0u8..=99).collect();
    let sha = hex_encode(&sha256_bytes(&data));
    let etag = format!("\"{sha}\"");
    assert_eq!(
        put_file(&app, &token_a, "data.bin", "none", &data).await.0,
        StatusCode::OK
    );

    // 1. Full GET always advertises Accept-Ranges: bytes.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::ACCEPT_RANGES], "bytes");
    assert_eq!(resp.headers()[header::ETAG], etag.as_str());
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        data.as_slice()
    );

    // 2. Valid Range bytes=10-29 -> 206 Partial Content.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=10-29")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[header::ACCEPT_RANGES], "bytes");
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 10-29/100");
    assert_eq!(resp.headers()[header::CONTENT_LENGTH], "20");
    assert_eq!(resp.headers()[header::ETAG], etag.as_str());
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        &data[10..=29]
    );

    // 3. Open-ended range bytes=90- and end past EOF bytes=95-500.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=90-")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 90-99/100");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        &data[90..]
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=95-500")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 95-99/100");
    assert_eq!(resp.headers()[header::CONTENT_LENGTH], "5");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        &data[95..]
    );

    // 4. Matching If-Range -> 206; non-matching If-Range -> 200 full file.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=0-4")
                .header(header::IF_RANGE, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        &data[0..=4]
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=0-4")
                .header(
                    header::IF_RANGE,
                    "\"0000000000000000000000000000000000000000000000000000000000000000\"",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_LENGTH], "100");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        data.as_slice()
    );

    // 5. Out-of-bounds range -> 416 with Content-Range: bytes */100.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=100-120")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes */100");
    assert_eq!(resp.headers()[header::ACCEPT_RANGES], "bytes");
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");

    // 6. Range on 0-byte empty file -> 416 bytes */0.
    assert_eq!(
        put_file(&app, &token_a, "empty.bin", "none", b"").await.0,
        StatusCode::OK
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=empty.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .header(header::RANGE, "bytes=0-0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes */0");

    // 7. Touch-only mtime change on disk before watcher -> GET updates mtime_ns without bumping seq.
    let seq_before_touch = db.vault_info("alpha").unwrap().seq;
    let f = fs::OpenOptions::new()
        .write(true)
        .open(vault_a.join("data.bin"))
        .unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_555))
        .unwrap();
    drop(f);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(db.vault_info("alpha").unwrap().seq, seq_before_touch);
    assert_eq!(
        db.get_entry("alpha", "data.bin").unwrap().unwrap().mtime_ns,
        1_700_000_555_000_000_000
    );

    // 8. Real content edit on disk before watcher -> GET re-hashes, bumps seq, and serves fresh bytes + ETag.
    let edited = b"edited-before-watcher-ran";
    let edited_sha = hex_encode(&sha256_bytes(edited));
    fs::write(vault_a.join("data.bin"), edited).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=data.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[header::ETAG],
        format!("\"{edited_sha}\"").as_str()
    );
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        edited.as_slice()
    );
    assert_eq!(db.vault_info("alpha").unwrap().seq, seq_before_touch + 1);
}

#[cfg(unix)]
#[tokio::test]
async fn direct_get_over_256kib_creates_zero_temp_files_and_holds_io_permit() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, _db_path, vault_a, _vault_b, token_a, _token_b, _db, state, app) =
        build_multi_vault_env("max_concurrent_io = 1", "", "");

    let large_data: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 251) as u8).collect();
    let large_sha = hex_encode(&sha256_bytes(&large_data));
    assert_eq!(
        put_file(&app, &token_a, "big.bin", "none", &large_data)
            .await
            .0,
        StatusCode::OK
    );

    // Make vault root read-only (0555): ANY attempt to create even an immediately-unlinked
    // `.plainsync-get-*.tmp` file in `vault_a` will fail with EACCES at the kernel level!
    struct RestorePerms(PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    fs::set_permissions(&vault_a, fs::Permissions::from_mode(0o555)).unwrap();
    let _restore = RestorePerms(vault_a.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=big.bin")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[header::ETAG],
        format!("\"{large_sha}\"").as_str()
    );

    // While the streaming body is not yet drained, the single I/O permit must remain held!
    assert!(
        state.io_semaphore().clone().try_acquire_owned().is_err(),
        "I/O semaphore permit must stay held while GET body is streaming"
    );

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), large_data.as_slice());

    // After draining the body, the permit is released.
    assert!(
        state.io_semaphore().clone().try_acquire_owned().is_ok(),
        "I/O semaphore permit must be released once GET stream finishes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn put_precheck_skips_tmp_on_conflict_and_idempotent_retry() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, _db_path, vault_a, _vault_b, token_a, _token_b, db, _state, app) =
        build_multi_vault_env("", "", "");

    let v1 = b"first-version";
    let sha1 = hex_encode(&sha256_bytes(v1));
    let v2 = b"second-version";
    let sha2 = hex_encode(&sha256_bytes(v2));

    assert_eq!(
        put_file(&app, &token_a, "doc.md", "none", v1).await.0,
        StatusCode::OK
    );
    let (st, r2) = put_file(&app, &token_a, "doc.md", &sha1, v2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r2["seq"], 2);

    // Make vault root read-only (0555) so creating a `.tmp` file would immediately fail with 500!
    struct RestorePerms(PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    fs::set_permissions(&vault_a, fs::Permissions::from_mode(0o555)).unwrap();
    let _restore = RestorePerms(vault_a.clone());

    // 1. Stale If-Match conflict -> 409 WITHOUT creating `.tmp`.
    let (st, conflict) = put_file(&app, &token_a, "doc.md", &sha1, b"new-body").await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], sha2);

    // 2. Idempotent retry with stale If-Match -> 200 preserving seq WITHOUT creating `.tmp`.
    let (st, retry) = put_file(&app, &token_a, "doc.md", &sha1, v2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(retry["seq"], 2);
    assert_eq!(db.vault_info("alpha").unwrap().seq, 2);

    // 3. Tampered body claiming current server hash -> 400 checksum_mismatch WITHOUT creating `.tmp`.
    let (st, bad) = put_file_with_sha(&app, &token_a, "doc.md", &sha1, &sha2, b"corrupted").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad["code"], "checksum_mismatch");
}

#[tokio::test]
async fn per_vault_overrides_and_trash_ttl_zero_with_rollback() {
    let (_dir, db_path, vault_a, vault_b, token_a, token_b, db, state, app) = build_multi_vault_env(
        r#"
max_file_size_bytes = 1024
trash_ttl_days = 30
watcher_debounce_ms = 80
ignore = ["*.bak"]
"#,
        // alpha inherits global max_file_size_bytes=1024, trash_ttl_days=30, ignore=["*.bak"]
        "",
        // beta overrides all three
        r#"
max_file_size_bytes = 64
trash_ttl_days = 0
ignore = ["beta-only/"]
"#,
    );

    // 1. /api/v1/info reports per-vault max_file_size_bytes.
    for (token, expected_max) in [(&token_a, 1024u64), (&token_b, 64u64)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(json["max_file_size_bytes"], expected_max);
    }

    // 2. Per-vault max_file_size_bytes enforced on PUT (both Content-Length header and streaming body).
    let payload_100 = vec![b'x'; 100];
    assert_eq!(
        put_file(&app, &token_a, "ok100.bin", "none", &payload_100)
            .await
            .0,
        StatusCode::OK
    );
    // Header-based 413 on beta.
    let sha100 = hex_encode(&sha256_bytes(&payload_100));
    let req_cl = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=too-big-cl.bin")
        .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, "100")
        .header("x-content-sha256", &sha100)
        .header(header::IF_MATCH, "none")
        .body(Body::from(payload_100.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req_cl).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Streaming (no Content-Length) 413 on beta.
    let (st, _) = put_file(&app, &token_b, "too-big-stream.bin", "none", &payload_100).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Per-vault ignore rules on PUT, scanner, and live watcher.
    assert_eq!(
        put_file(&app, &token_a, "beta-only/allowed.md", "none", b"ok")
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token_b, "beta-only/blocked.md", "none", b"no")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_file(&app, &token_b, "global.bak", "none", b"no")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // Scanner respects per-vault ignore and max_file_size_bytes.
    fs::create_dir_all(vault_b.join("beta-only")).unwrap();
    fs::write(vault_b.join("beta-only/disk.md"), b"ignored").unwrap();
    fs::write(vault_b.join("oversized.bin"), vec![b'z'; 80]).unwrap();
    fs::write(vault_b.join("small.md"), b"fits").unwrap();
    let stats_b = scan_vault(&state, "beta", false, None).await.unwrap();
    assert_eq!(stats_b.indexed, 1);
    assert!(db.get_entry("beta", "small.md").unwrap().is_some());
    assert!(db.get_entry("beta", "beta-only/disk.md").unwrap().is_none());
    assert!(db.get_entry("beta", "oversized.bin").unwrap().is_none());

    // Live watcher respects per-vault ignore.
    let bg = BackgroundHandle::start(state.clone());
    fs::write(vault_b.join("beta-only/live-ignored.md"), b"nope").unwrap();
    fs::write(vault_b.join("live-ok.md"), b"yep").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while db.get_entry("beta", "live-ok.md").unwrap().is_none() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        db.get_entry("beta", "beta-only/live-ignored.md")
            .unwrap()
            .is_none()
    );
    bg.shutdown().await;

    // 4. trash_ttl_days = 0 on beta: overwrite & delete create ZERO `.sync-trash/` and leave ZERO `.tmp`.
    let orig_b = b"beta-v1";
    let sha_b1 = hex_encode(&sha256_bytes(orig_b));
    let v2_b = b"beta-v2";
    let sha_b2 = hex_encode(&sha256_bytes(v2_b));

    assert_eq!(
        put_file(&app, &token_b, "note.md", "none", orig_b).await.0,
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token_b, "note.md", &sha_b1, v2_b).await.0,
        StatusCode::OK
    );
    assert!(!vault_b.join(".sync-trash").exists());

    // Alpha (trash_ttl_days = 30) DOES populate `.sync-trash/` on overwrite.
    let a1_sha = hex_encode(&sha256_bytes(&payload_100));
    assert_eq!(
        put_file(&app, &token_a, "ok100.bin", &a1_sha, b"a-v2")
            .await
            .0,
        StatusCode::OK
    );
    assert!(vault_a.join(".sync-trash").exists());

    // 5. SQLite failure rollback with trash_ttl_days = 0 restores file cleanly without `.sync-trash/` or `.tmp`.
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker
        .execute_batch(
            "CREATE TRIGGER fail_upd BEFORE UPDATE ON entries
             BEGIN SELECT RAISE(ABORT, 'simulated failure'); END;",
        )
        .unwrap();

    // Overwrite rollback.
    assert_eq!(
        put_file(&app, &token_b, "note.md", &sha_b2, b"fail-v3")
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(fs::read(vault_b.join("note.md")).unwrap(), v2_b);
    assert!(!vault_b.join(".sync-trash").exists());
    assert!(
        collect_files(&vault_b)
            .iter()
            .all(|p| p.extension().and_then(|s| s.to_str()) != Some("tmp"))
    );

    // Delete rollback.
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/v1/file?path=note.md")
        .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
        .header(header::IF_MATCH, &sha_b2)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(del_req).await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(fs::read(vault_b.join("note.md")).unwrap(), v2_b);
    assert!(!vault_b.join(".sync-trash").exists());
    assert!(
        collect_files(&vault_b)
            .iter()
            .all(|p| p.extension().and_then(|s| s.to_str()) != Some("tmp"))
    );

    blocker.execute_batch("DROP TRIGGER fail_upd;").unwrap();

    // Successful delete on beta with trash_ttl_days = 0 leaves zero `.sync-trash/` and zero `.tmp`.
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/v1/file?path=note.md")
        .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
        .header(header::IF_MATCH, &sha_b2)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(del_req).await.unwrap().status(),
        StatusCode::OK
    );
    assert!(!vault_b.join("note.md").exists());
    assert!(!vault_b.join(".sync-trash").exists());
    assert!(
        collect_files(&vault_b)
            .iter()
            .all(|p| p.extension().and_then(|s| s.to_str()) != Some("tmp"))
    );

    // Pre-existing `.sync-trash/` is NOT cleaned when trash_ttl_days = 0.
    let old_snap = vault_b.join(".sync-trash/ps-1000000000-0123456789abcdef");
    fs::create_dir_all(&old_snap).unwrap();
    fs::write(old_snap.join("kept.md"), b"old").unwrap();
    assert_eq!(
        cleanup_expired_trash(&vault_b, &vault_b.join(".sync-trash"), 0).unwrap(),
        0
    );
    assert!(old_snap.join("kept.md").exists());
}

#[test]
fn minimal_legacy_config_max_blocking_threads_and_cwd_autodiscovery() {
    let dir = TempDir::new("legacy-cfg");
    let vault = dir.path().join("vault");
    let db_path = dir.path().join("plainsync.db");
    fs::create_dir_all(&vault).unwrap();

    // Minimal pre-Stage-6a config.toml without any new fields must parse with defaults.
    let minimal = format!("db_path = {db_path:?}\n[[vaults]]\nid = \"main\"\npath = {vault:?}\n");
    let parsed = Config::parse(&minimal).unwrap();
    assert_eq!(parsed.max_blocking_threads, DEFAULT_MAX_BLOCKING_THREADS);
    assert_eq!(parsed.max_file_size_bytes, DEFAULT_MAX_FILE_SIZE_BYTES);
    assert_eq!(parsed.trash_ttl_days, DEFAULT_TRASH_TTL_DAYS);
    let main_v = &parsed.vaults["main"];
    assert_eq!(main_v.max_file_size_bytes, DEFAULT_MAX_FILE_SIZE_BYTES);
    assert_eq!(main_v.trash_ttl_days, DEFAULT_TRASH_TTL_DAYS);

    // Invalid max_blocking_threads = 0 rejected; custom value accepted.
    assert!(Config::parse(&format!("max_blocking_threads = 0\n{minimal}")).is_err());
    let custom = Config::parse(&format!("max_blocking_threads = 16\n{minimal}")).unwrap();
    assert_eq!(custom.max_blocking_threads, 16);

    // Invalid per-vault max_file_size_bytes = 0 rejected.
    let bad_vault_max = format!("{minimal}max_file_size_bytes = 0\n");
    assert!(Config::parse(&bad_vault_max).is_err());

    // CLI auto-discovery of `./config.toml` when neither `--config` nor `PLAINSYNC_CONFIG` is set.
    let cfg_path = dir.path().join("config.toml");
    fs::write(&cfg_path, &minimal).unwrap();
    fs::write(vault.join("hello.md"), b"hi").unwrap();

    let bin = env!("CARGO_BIN_EXE_plainsync");
    let out = Command::new(bin)
        .args(["rescan"])
        .current_dir(dir.path())
        .env_remove("PLAINSYNC_CONFIG")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rescan with ./config.toml auto-discovery failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("indexed=1"));

    // PLAINSYNC_MAX_BLOCKING_THREADS env validation rejects 0 and accepts valid values.
    let bad_env = Command::new(bin)
        .args(["rescan"])
        .current_dir(dir.path())
        .env_remove("PLAINSYNC_CONFIG")
        .env("PLAINSYNC_MAX_BLOCKING_THREADS", "0")
        .output()
        .unwrap();
    assert!(!bad_env.status.success());

    let ok_env = Command::new(bin)
        .args(["rescan"])
        .current_dir(dir.path())
        .env_remove("PLAINSYNC_CONFIG")
        .env("PLAINSYNC_MAX_BLOCKING_THREADS", "8")
        .output()
        .unwrap();
    assert!(
        ok_env.status.success(),
        "rescan with PLAINSYNC_MAX_BLOCKING_THREADS=8 failed: {}",
        String::from_utf8_lossy(&ok_env.stderr)
    );
}
