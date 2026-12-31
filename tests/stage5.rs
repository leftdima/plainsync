use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use plainsync::api::{AppState, MAX_CONCURRENT_WAITS, router};
use plainsync::config::Config;
use plainsync::db::Database;
use plainsync::token::{hex_encode, random_bytes, sha256_bytes};
use plainsync::watcher::BackgroundHandle;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let rand = hex_encode(&random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("plainsync-s5-{prefix}-{rand}"));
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

struct Stage5Env {
    _dir: TempDir,
    vault_a: PathBuf,
    token_a: String,
    token_b: String,
    state: Arc<AppState>,
    app: Router,
}

impl Stage5Env {
    fn new(max_concurrent_io: usize) -> Self {
        let dir = TempDir::new("env");
        let vault_a = dir.path().join("vault_a");
        let vault_b = dir.path().join("vault_b");
        let db_path = dir.path().join("plainsync.db");
        fs::create_dir_all(&vault_a).unwrap();
        fs::create_dir_all(&vault_b).unwrap();

        let token_a = "stage5-token-alpha".to_string();
        let token_b = "stage5-token-beta".to_string();

        let toml_cfg = format!(
            r#"
listen_addr = "127.0.0.1:0"
db_path = {db_path:?}
max_file_size_bytes = 10485760
trash_ttl_days = 30
max_concurrent_io = {max_concurrent_io}
rescan_interval_secs = 600
watcher_debounce_ms = 80

[[vaults]]
id = "alpha"
path = {vault_a:?}

[[vaults]]
id = "beta"
path = {vault_b:?}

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
        let state = Arc::new(AppState::new(config, db).unwrap());
        let app = router(state.clone());

        Self {
            _dir: dir,
            vault_a,
            token_a,
            token_b,
            state,
            app,
        }
    }

    async fn put_file(
        &self,
        token: &str,
        path: &str,
        content: &[u8],
        if_match: &str,
    ) -> (StatusCode, Value) {
        let sha = hex_encode(&sha256_bytes(content));
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/v1/file?path={path}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("X-Content-SHA256", sha)
            .header(header::IF_MATCH, if_match)
            .body(Body::from(content.to_vec()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    async fn delete_file(&self, token: &str, path: &str, if_match: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/file?path={path}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::IF_MATCH, if_match)
            .body(Body::empty())
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    out
}

#[tokio::test]
async fn wait_returns_200_immediately_when_seq_ahead_with_limit_and_no_store() {
    let env = Stage5Env::new(4);
    let (s1, _) = env.put_file(&env.token_a, "a.md", b"one", "none").await;
    assert_eq!(s1, StatusCode::OK);
    let (s2, _) = env.put_file(&env.token_a, "b.md", b"two", "none").await;
    assert_eq!(s2, StatusCode::OK);

    let start = Instant::now();
    let req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=25&limit=1")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .body(Body::empty())
        .unwrap();
    let resp = env.app.clone().oneshot(req).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["entries"].as_array().unwrap().len(), 1);
    assert_eq!(json["entries"][0]["path"], "a.md");
    assert_eq!(json["next_seq"], 1);
    assert_eq!(json["has_more"], true);
}

#[tokio::test]
async fn wait_wakes_immediately_on_put_and_delete_and_isolates_vaults() {
    let env = Arc::new(Stage5Env::new(4));

    // 1. Start waiting on vault alpha while writing to vault beta, then vault alpha.
    let app_wait = env.app.clone();
    let token_a = env.token_a.clone();
    let wait_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/api/v1/wait?since=0&timeout=25")
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        app_wait.oneshot(req).await.unwrap()
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    // Write to beta must NOT wake alpha.
    let (sb, _) = env
        .put_file(&env.token_b, "beta.md", b"other vault", "none")
        .await;
    assert_eq!(sb, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !wait_task.is_finished(),
        "beta write must not wake alpha wait"
    );

    // Write to alpha wakes wait immediately.
    let wake_start = Instant::now();
    let (sa, put_json) = env
        .put_file(&env.token_a, "hello.md", b"alpha content", "none")
        .await;
    assert_eq!(sa, StatusCode::OK);
    let hash = put_json["hash"].as_str().unwrap().to_string();

    let resp = tokio::time::timeout(Duration::from_secs(2), wait_task)
        .await
        .expect("wait should wake promptly on PUT")
        .unwrap();
    assert!(wake_start.elapsed() < Duration::from_secs(1));
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["entries"][0]["path"], "hello.md");
    assert_eq!(json["entries"][0]["deleted"], false);
    let seq1 = json["next_seq"].as_i64().unwrap();

    // 2. Wake immediately on DELETE.
    let app_wait2 = env.app.clone();
    let token_a2 = env.token_a.clone();
    let wait_del = tokio::spawn(async move {
        let req = Request::builder()
            .uri(format!("/api/v1/wait?since={seq1}&timeout=25"))
            .header(header::AUTHORIZATION, format!("Bearer {token_a2}"))
            .body(Body::empty())
            .unwrap();
        app_wait2.oneshot(req).await.unwrap()
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    let del_start = Instant::now();
    let (sd, _) = env.delete_file(&env.token_a, "hello.md", &hash).await;
    assert_eq!(sd, StatusCode::OK);

    let resp_del = tokio::time::timeout(Duration::from_secs(2), wait_del)
        .await
        .expect("wait should wake promptly on DELETE")
        .unwrap();
    assert!(del_start.elapsed() < Duration::from_secs(1));
    assert_eq!(resp_del.status(), StatusCode::OK);
    let bytes_del = resp_del.into_body().collect().await.unwrap().to_bytes();
    let json_del: Value = serde_json::from_slice(&bytes_del).unwrap();
    assert_eq!(json_del["entries"][0]["path"], "hello.md");
    assert_eq!(json_del["entries"][0]["deleted"], true);
}

#[tokio::test]
async fn wait_wakes_immediately_on_disk_change_via_watcher() {
    let env = Stage5Env::new(4);
    let bg = BackgroundHandle::start(env.state.clone());

    let app_wait = env.app.clone();
    let token_a = env.token_a.clone();
    let wait_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/api/v1/wait?since=0&timeout=25")
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        app_wait.oneshot(req).await.unwrap()
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    fs::write(env.vault_a.join("from-disk.md"), b"edited on disk").unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(3), wait_task)
        .await
        .expect("wait should wake on disk watcher change")
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["entries"][0]["path"], "from-disk.md");

    bg.shutdown().await;
}

#[tokio::test]
async fn wait_returns_204_on_timeout_and_clamps_timeout_bounds() {
    let env = Stage5Env::new(4);
    let start = Instant::now();
    // timeout=0 must be clamped up to 1s.
    let req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=0")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .unwrap();
    let resp = env.app.clone().oneshot(req).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        elapsed >= Duration::from_millis(900),
        "timeout=0 should clamp to 1s, took {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(3));
    assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn wait_reads_commits_from_another_database_connection_before_timing_out() {
    let env = Stage5Env::new(2);
    let config = env.state.config().clone();
    let other_db = Arc::new(Database::open(&config.db_path).unwrap());
    let other = router(Arc::new(AppState::new(config, other_db).unwrap()));
    let req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=1")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .body(Body::empty())
        .unwrap();
    let waiting = tokio::spawn(env.app.clone().oneshot(req));
    tokio::time::sleep(Duration::from_millis(75)).await;

    let bytes = b"new note";
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=note.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::IF_MATCH, "none")
        .header("x-content-sha256", hex_encode(&sha256_bytes(bytes)))
        .body(Body::from(&bytes[..]))
        .unwrap();
    assert_eq!(other.oneshot(req).await.unwrap().status(), StatusCode::OK);
    let response = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(json["entries"][0]["path"], "note.md");
}

#[tokio::test]
async fn wait_aborts_immediately_on_shutdown() {
    let env = Stage5Env::new(4);
    let app_wait = env.app.clone();
    let token_a = env.token_a.clone();
    let wait_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/api/v1/wait?since=0&timeout=30")
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        app_wait.oneshot(req).await.unwrap()
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let shutdown_start = Instant::now();
    env.state.trigger_shutdown();

    let resp = tokio::time::timeout(Duration::from_secs(1), wait_task)
        .await
        .expect("wait must finish immediately on shutdown")
        .unwrap();
    assert!(shutdown_start.elapsed() < Duration::from_millis(500));
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn wait_is_independent_of_io_semaphore_and_caps_concurrent_waits() {
    let env = Stage5Env::new(1);

    // Exhaust the file I/O semaphore completely.
    let _held_io = env
        .state
        .io_semaphore()
        .clone()
        .acquire_owned()
        .await
        .unwrap();

    // /wait must still succeed immediately while io_semaphore has 0 permits left.
    let req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=1")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .body(Body::empty())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(3), env.app.clone().oneshot(req))
        .await
        .expect("/wait must not block on io_semaphore")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    drop(_held_io);

    // Fill all MAX_CONCURRENT_WAITS slots; the next /wait gets 503 while file PUT still works.
    let mut waiters = Vec::new();
    for _ in 0..MAX_CONCURRENT_WAITS {
        let app = env.app.clone();
        let tok = env.token_a.clone();
        waiters.push(tokio::spawn(async move {
            let req = Request::builder()
                .uri("/api/v1/wait?since=0&timeout=30")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap()
        }));
    }

    tokio::time::sleep(Duration::from_millis(120)).await;

    // 33rd /wait should fail fast with 503.
    let overflow_req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=30")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .body(Body::empty())
        .unwrap();
    let overflow_resp = env.app.clone().oneshot(overflow_req).await.unwrap();
    assert_eq!(overflow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // PUT /api/v1/file must NOT be blocked by MAX_CONCURRENT_WAITS active /wait calls,
    // and completing the PUT should wake all waiters cleanly.
    let (put_status, _) = env
        .put_file(&env.token_a, "unblocked.md", b"ok", "none")
        .await;
    assert_eq!(put_status, StatusCode::OK);

    for handle in waiters {
        let resp = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("waiter should wake after PUT")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn gzip_compresses_changes_and_wait_but_not_file() {
    let env = Stage5Env::new(4);
    let payload = "PlainSync compressible content ".repeat(100);
    let (status, _) = env
        .put_file(&env.token_a, "note.md", payload.as_bytes(), "none")
        .await;
    assert_eq!(status, StatusCode::OK);

    // 1. /api/v1/changes with Accept-Encoding: gzip -> Content-Encoding: gzip.
    let changes_req = Request::builder()
        .uri("/api/v1/changes?since=0")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .unwrap();
    let changes_resp = env.app.clone().oneshot(changes_req).await.unwrap();
    assert_eq!(changes_resp.status(), StatusCode::OK);
    assert_eq!(
        changes_resp
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let compressed = changes_resp.into_body().collect().await.unwrap().to_bytes();
    let decoded: Value = serde_json::from_slice(&gunzip(&compressed)).unwrap();
    assert_eq!(decoded["entries"][0]["path"], "note.md");

    // 2. /api/v1/wait with Accept-Encoding: gzip -> Content-Encoding: gzip.
    let wait_req = Request::builder()
        .uri("/api/v1/wait?since=0&timeout=5")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .unwrap();
    let wait_resp = env.app.clone().oneshot(wait_req).await.unwrap();
    assert_eq!(wait_resp.status(), StatusCode::OK);
    assert_eq!(
        wait_resp
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let wait_compressed = wait_resp.into_body().collect().await.unwrap().to_bytes();
    let wait_decoded: Value = serde_json::from_slice(&gunzip(&wait_compressed)).unwrap();
    assert_eq!(wait_decoded["entries"][0]["path"], "note.md");

    // 3. /api/v1/file with Accept-Encoding: gzip -> NOT compressed.
    let file_req = Request::builder()
        .uri("/api/v1/file?path=note.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .unwrap();
    let file_resp = env.app.clone().oneshot(file_req).await.unwrap();
    assert_eq!(file_resp.status(), StatusCode::OK);
    assert!(
        file_resp.headers().get(header::CONTENT_ENCODING).is_none(),
        "/api/v1/file must not set Content-Encoding"
    );
    let file_bytes = file_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(file_bytes.as_ref(), payload.as_bytes());
}
