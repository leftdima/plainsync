use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use plainsync::api::{AppState, router};
use plainsync::auth::AuthRateLimiter;
use plainsync::config::Config;
use plainsync::db::Database;
use plainsync::storage::cleanup_expired_trash;
use plainsync::token::{
    ImportPayload, generate_device_token, hex_encode, random_bytes, sha256_bytes,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let rand = hex_encode(&random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("plainsync-{prefix}-{rand}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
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

struct TestEnv {
    _dir: TempDir,
    db_path: PathBuf,
    vault_a: PathBuf,
    vault_b: PathBuf,
    token_a: String,
    token_b: String,
    db: Arc<Database>,
    app: Router,
}

impl TestEnv {
    fn new(max_file_size_bytes: u64, auth_limit: u32) -> Self {
        Self::with_io_limit(max_file_size_bytes, auth_limit, 16)
    }

    fn with_io_limit(max_file_size_bytes: u64, auth_limit: u32, max_concurrent_io: usize) -> Self {
        let dir = TempDir::new("it");
        let vault_a = dir.path().join("vault_a");
        let vault_b = dir.path().join("vault_b");
        let db_path = dir.path().join("plainsync.db");
        fs::create_dir_all(&vault_a).unwrap();
        fs::create_dir_all(&vault_b).unwrap();

        let token_a = "test-token-vault-a-secret".to_string();
        let token_b = "test-token-vault-b-secret".to_string();

        let toml_cfg = format!(
            r#"
listen_addr = "127.0.0.1:0"
db_path = {db_path:?}
max_file_size_bytes = {max_file_size_bytes}
trash_ttl_days = 30
max_concurrent_io = {max_concurrent_io}
ignore = ["**/*.bak", "local-only/", "docs/**/secret-*.md"]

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
        db.add_device_token("alpha", "laptop-a", &sha256_bytes(token_a.as_bytes()))
            .unwrap();
        db.add_device_token("beta", "phone-b", &sha256_bytes(token_b.as_bytes()))
            .unwrap();
        let limiter = AuthRateLimiter::new(auth_limit, Duration::from_secs(60));
        let state = Arc::new(AppState::with_rate_limiter(config, db.clone(), limiter).unwrap());
        let app = router(state);

        Self {
            _dir: dir,
            db_path,
            vault_a,
            vault_b,
            token_a,
            token_b,
            db,
            app,
        }
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "every response must carry Cache-Control: no-store"
        );
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    async fn put(
        &self,
        token: &str,
        rel_path: &str,
        if_match: &str,
        body: &[u8],
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let sha = hex_encode(&sha256_bytes(body));
        self.put_with_sha(token, rel_path, if_match, &sha, body)
            .await
    }

    async fn put_with_sha(
        &self,
        token: &str,
        rel_path: &str,
        if_match: &str,
        sha_header: &str,
        body: &[u8],
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let uri = format!("/api/v1/file?path={}", pct_encode(rel_path));
        let req = Request::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-content-sha256", sha_header)
            .header(header::IF_MATCH, if_match)
            .body(Body::from(body.to_vec()))
            .unwrap();
        let (status, headers, raw) = self.send(req).await;
        let json: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, headers, json)
    }

    async fn get_file(
        &self,
        token: &str,
        rel_path: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let uri = format!("/api/v1/file?path={}", pct_encode(rel_path));
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        self.send(req).await
    }

    async fn delete_file(
        &self,
        token: &str,
        rel_path: &str,
        if_match: &str,
    ) -> (StatusCode, Value) {
        let uri = format!("/api/v1/file?path={}", pct_encode(rel_path));
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::IF_MATCH, if_match)
            .body(Body::empty())
            .unwrap();
        let (status, _, raw) = self.send(req).await;
        let json: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, json)
    }

    async fn get_json(&self, token: &str, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, raw) = self.send(req).await;
        let json: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, json)
    }
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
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

#[tokio::test]
async fn full_lifecycle_put_get_changes_delete_tombstone() {
    let env = TestEnv::new(1024 * 1024, 20);

    // /healthz works without auth and exposes no internals.
    let (status, _, body) = env
        .send(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok\n");

    // /api/v1/info starts at seq 0.
    let (status, info) = env.get_json(&env.token_a, "/api/v1/info").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["protocol_version"], 1);
    assert_eq!(info["vault_id"], "alpha");
    assert_eq!(info["device"], "laptop-a");
    assert_eq!(info["seq"], 0);
    assert_eq!(info["max_file_size_bytes"], 1024 * 1024);
    assert!(!info["vault_uuid"].as_str().unwrap().is_empty());

    // PUT v1.
    let content_v1 = b"# Hello\nworld\n";
    let sha_v1 = hex_encode(&sha256_bytes(content_v1));
    let (status, headers, put1) = env
        .put(&env.token_a, "notes/hello.md", "none", content_v1)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(put1["path"], "notes/hello.md");
    assert_eq!(put1["seq"], 1);
    assert_eq!(put1["hash"], sha_v1);
    assert_eq!(put1["size"], content_v1.len());
    assert_eq!(put1["deleted"], false);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{sha_v1}\"")
    );

    // GET streams back exact content and ETag.
    let (status, headers, downloaded) = env.get_file(&env.token_a, "notes/hello.md").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded, content_v1);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{sha_v1}\"")
    );

    // Overwrite v1 -> v2 (quoted ETag also accepted) saves v1 into .sync-trash/.
    let content_v2 = b"# Hello v2\nupdated!\n";
    let sha_v2 = hex_encode(&sha256_bytes(content_v2));
    let (status, _, put2) = env
        .put(
            &env.token_a,
            "notes/hello.md",
            &format!("\"{sha_v1}\""),
            content_v2,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(put2["seq"], 2);
    assert_eq!(put2["hash"], sha_v2);

    let trash_files = collect_files(&env.vault_a.join(".sync-trash"));
    assert_eq!(trash_files.len(), 1);
    assert_eq!(fs::read(&trash_files[0]).unwrap(), content_v1);

    // Changes returns latest entry at seq 2.
    let (status, changes) = env.get_json(&env.token_a, "/api/v1/changes?since=0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changes["next_seq"], 2);
    assert_eq!(changes["has_more"], false);
    let entries = changes["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["path"], "notes/hello.md");
    assert_eq!(entries[0]["hash"], sha_v2);

    // DELETE with wrong If-Match -> 409 with current metadata.
    let (status, conflict) = env
        .delete_file(&env.token_a, "notes/hello.md", &sha_v1)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], sha_v2);

    // DELETE with matching If-Match -> tombstone + saved in .sync-trash/ + empty parent removed.
    let (status, del) = env
        .delete_file(&env.token_a, "notes/hello.md", &sha_v2)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del["seq"], 3);
    assert_eq!(del["deleted"], true);
    assert!(del["hash"].is_null());
    assert!(!env.vault_a.join("notes/hello.md").exists());
    assert!(!env.vault_a.join("notes").exists());

    let trash_files = collect_files(&env.vault_a.join(".sync-trash"));
    assert_eq!(trash_files.len(), 2);
    assert!(
        trash_files
            .iter()
            .any(|p| fs::read(p).unwrap() == content_v2)
    );

    // Repeated DELETE is idempotent without panic or seq increment.
    let (status, del2) = env
        .delete_file(&env.token_a, "notes/hello.md", &sha_v2)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del2["seq"], 3);
    assert_eq!(del2["deleted"], true);

    // GET after DELETE returns 404.
    let (status, _, _) = env.get_file(&env.token_a, "notes/hello.md").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Changes after seq 2 includes permanent tombstone.
    let (status, changes) = env.get_json(&env.token_a, "/api/v1/changes?since=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changes["next_seq"], 3);
    let entries = changes["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["deleted"], true);
    assert!(entries[0]["hash"].is_null());

    // PUT on a deleted file with stale hash -> 409 carrying tombstone; with If-Match: none -> resurrects.
    let (status, _, stale_resurrect) = env
        .put(&env.token_a, "notes/hello.md", &sha_v2, b"v3")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale_resurrect["current"]["deleted"], true);
    let (status, _, resurrected) = env.put(&env.token_a, "notes/hello.md", "none", b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resurrected["seq"], 4);
    assert_eq!(resurrected["size"], 0);
    assert_eq!(resurrected["deleted"], false);
    let (status, _, empty_body) = env.get_file(&env.token_a, "notes/hello.md").await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty_body.is_empty());

    // DELETE of a never-existing file -> 404.
    let (status, _) = env.delete_file(&env.token_a, "never.md", "none").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Invalid changes query params -> 400.
    let (status, _) = env.get_json(&env.token_a, "/api/v1/changes?since=-1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = env.get_json(&env.token_a, "/api/v1/changes?limit=0").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // WAL checkpoint succeeds cleanly.
    env.db.checkpoint_truncate().unwrap();
}

#[tokio::test]
async fn idempotent_put_with_stale_if_match_and_checksum_mismatch_cleans_tmp() {
    let env = TestEnv::new(1024 * 1024, 20);
    let v1 = b"version one";
    let v2 = b"version two";
    let sha1 = hex_encode(&sha256_bytes(v1));
    let sha2 = hex_encode(&sha256_bytes(v2));

    let (status, _, r1) = env.put(&env.token_a, "doc.md", "none", v1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r1["seq"], 1);

    let (status, _, r2) = env.put(&env.token_a, "doc.md", &sha1, v2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r2["seq"], 2);

    // Stale If-Match (sha1) + identical body v2 -> idempotent 200 OK without incrementing seq!
    let (status, _, r_idem) = env.put(&env.token_a, "doc.md", &sha1, v2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r_idem["seq"], 2);
    assert_eq!(r_idem["hash"], sha2);

    // Stale If-Match + tampered body claiming sha2 -> 400 Bad Request, NOT false idempotency!
    let (status, _, err) = env
        .put_with_sha(&env.token_a, "doc.md", &sha1, &sha2, b"corrupted body")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], "checksum_mismatch");

    // Verify zero `.tmp` files remain on disk anywhere in the vault.
    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(
        leftover_tmp.is_empty(),
        "found leftover tmp files: {leftover_tmp:?}"
    );

    // Stale If-Match with different valid body -> 409 Conflict with current metadata.
    let (status, _, conflict) = env
        .put(&env.token_a, "doc.md", &sha1, b"version three")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["seq"], 2);
    assert_eq!(conflict["current"]["hash"], sha2);
}

#[tokio::test]
async fn conflict_case_collision_and_file_vs_folder() {
    let env = TestEnv::new(1024 * 1024, 20);

    // Case collision (ASCII and Cyrillic).
    let (status, _, _) = env.put(&env.token_a, "Notes/Test.md", "none", b"a").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env.put(&env.token_a, "notes/test.md", "none", b"b").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "case_conflict");
    assert_eq!(body["conflict_path"], "Notes/Test.md");

    let (status, _, _) = env.put(&env.token_a, "Заметки/Тест.md", "none", b"a").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env.put(&env.token_a, "заметки/тест.md", "none", b"b").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "case_conflict");

    // File vs folder: existing file `box`, attempt `box/a.md` -> 409.
    let (status, _, _) = env.put(&env.token_a, "box", "none", b"file").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env.put(&env.token_a, "box/a.md", "none", b"child").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "path_conflict");

    // Folder vs file: existing `folder/sub/a.md`, attempt `folder` and `folder/sub` -> 409.
    let (status, _, _) = env
        .put(&env.token_a, "folder/sub/a.md", "none", b"leaf")
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env.put(&env.token_a, "folder", "none", b"clash").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "path_conflict");
    let (status, _, body) = env.put(&env.token_a, "FOLDER/SUB", "none", b"clash").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "path_conflict");
}

#[tokio::test]
async fn directory_level_case_collision_and_release_after_delete() {
    let env = TestEnv::new(1024 * 1024, 20);

    // Top-level Cyrillic directory collision: Документы/a.md vs документы/b.md -> 409.
    let (status, _, put_a) = env.put(&env.token_a, "Документы/a.md", "none", b"a").await;
    assert_eq!(status, StatusCode::OK);
    let hash_a = put_a["hash"].as_str().unwrap().to_string();

    let (status, _, body) = env.put(&env.token_a, "документы/b.md", "none", b"b").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "dir_case_conflict");
    assert_eq!(body["conflict_path"], "Документы");
    let err_msg = body["error"].as_str().unwrap();
    assert!(
        err_msg.contains("документы") && err_msg.contains("Документы"),
        "expected both folders in error message, got: {err_msg}"
    );
    assert!(!env.vault_a.join("документы/b.md").exists());

    // Same-case sibling succeeds.
    let (status, _, put_b) = env.put(&env.token_a, "Документы/b.md", "none", b"b").await;
    assert_eq!(status, StatusCode::OK);
    let hash_b = put_b["hash"].as_str().unwrap().to_string();

    // Nested directory case collision: a/Юля/1.md vs a/юля/2.md -> 409, while a/юля-2/ok.md -> 200.
    let (status, _, put_nested) = env.put(&env.token_a, "a/Юля/1.md", "none", b"1").await;
    assert_eq!(status, StatusCode::OK);
    let hash_nested = put_nested["hash"].as_str().unwrap().to_string();

    let (status, _, body) = env.put(&env.token_a, "a/юля/2.md", "none", b"2").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "dir_case_conflict");
    assert_eq!(body["conflict_path"], "a/Юля");

    let (status, _, _) = env.put(&env.token_a, "a/юля-2/ok.md", "none", b"ok").await;
    assert_eq!(status, StatusCode::OK);

    // Multi-level directory case collision: Юля/Анализы/1.md vs юля/анализы/2.md -> 409.
    let (status, _, _) = env
        .put(&env.token_a, "Юля/Анализы/1.md", "none", b"deep1")
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env
        .put(&env.token_a, "юля/анализы/2.md", "none", b"deep2")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "dir_case_conflict");
    assert_eq!(body["conflict_path"], "Юля");

    // Deleting only one of two live files in Документы/ keeps the directory casing locked.
    let (status, _) = env
        .delete_file(&env.token_a, "Документы/a.md", &hash_a)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = env.put(&env.token_a, "документы/c.md", "none", b"c").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "dir_case_conflict");

    // Deleting the last live file in Документы/ allows creating документы/b.md -> 200 OK.
    let (status, _) = env
        .delete_file(&env.token_a, "Документы/b.md", &hash_b)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, ok) = env.put(&env.token_a, "документы/b.md", "none", b"b2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ok["path"], "документы/b.md");

    // Same for nested folder after its last live file is tombstoned.
    let (status, _) = env
        .delete_file(&env.token_a, "a/Юля/1.md", &hash_nested)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, ok_nested) = env.put(&env.token_a, "a/юля/2.md", "none", b"2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ok_nested["path"], "a/юля/2.md");
}

#[tokio::test]
async fn pagination_changes_and_payload_limit() {
    let env = TestEnv::new(64, 20);

    for i in 1..=5 {
        let (status, _, _) = env
            .put(
                &env.token_a,
                &format!("f{i}.md"),
                "none",
                format!("body-{i}").as_bytes(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Page 1: limit=2 -> seq 1, 2, has_more=true.
    let (status, p1) = env
        .get_json(&env.token_a, "/api/v1/changes?since=0&limit=2")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(p1["has_more"], true);
    assert_eq!(p1["next_seq"], 2);
    assert_eq!(p1["entries"].as_array().unwrap().len(), 2);

    // Page 2: since=2&limit=2 -> seq 3, 4, has_more=true.
    let (status, p2) = env
        .get_json(&env.token_a, "/api/v1/changes?since=2&limit=2")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(p2["has_more"], true);
    assert_eq!(p2["next_seq"], 4);

    // Page 3: since=4&limit=2 -> seq 5, has_more=false.
    let (status, p3) = env
        .get_json(&env.token_a, "/api/v1/changes?since=4&limit=2")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(p3["has_more"], false);
    assert_eq!(p3["next_seq"], 5);
    assert_eq!(p3["entries"].as_array().unwrap().len(), 1);

    // Payload exceeding 64 bytes -> 413 Payload Too Large and no leftover `.tmp`.
    let oversized = vec![b'x'; 65];
    let (status, _, _) = env.put(&env.token_a, "big.bin", "none", &oversized).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());
}

#[tokio::test]
async fn special_chars_nfc_nfd_path_validation_and_symlinks() {
    let env = TestEnv::new(1024 * 1024, 20);

    // Special chars roundtrip.
    let tricky = "!Kava/C# 100% + тест & заметка.md";
    let body = b"special content";
    let (status, _, put) = env.put(&env.token_a, tricky, "none", body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(put["path"], tricky);

    let (status, _, got) = env.get_file(&env.token_a, tricky).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got, body);

    // NFD upload normalizes to NFC; readable via both NFC and NFD.
    let nfd_path = "тест/и\u{0306}.md";
    let nfc_path = "тест/й.md";
    let (status, _, put_nfc) = env.put(&env.token_a, nfd_path, "none", b"nfc body").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(put_nfc["path"], nfc_path);

    let (status, _, got_nfc) = env.get_file(&env.token_a, nfc_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got_nfc, b"nfc body");
    let (status, _, got_nfd) = env.get_file(&env.token_a, nfd_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got_nfd, b"nfc body");

    // Traversal, Windows-forbidden names, trailing dot/space, and ignored paths -> 400.
    for rejected in [
        "../escape.md",
        "a/../b.md",
        "CON",
        "dir/con.md",
        "a:b.md",
        "trailing.",
        "trailing ",
        ".obsidian/workspace.json",
        ".git/HEAD",
        ".sync-trash/foo.md",
        "temp.tmp",
        "notes/a.bak",
        "local-only/secret.md",
    ] {
        let (status, _, _) = env.put(&env.token_a, rejected, "none", b"x").await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {rejected:?}"
        );
    }

    // Symlink on disk must be rejected (never followed outside vault).
    let outside = env._dir.path().join("outside.txt");
    fs::write(&outside, b"top secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, env.vault_a.join("link.md")).unwrap();

    let (status, _, err) = env.put(&env.token_a, "link.md", "none", b"overwrite").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], "symlink_not_allowed");
    assert_eq!(fs::read(&outside).unwrap(), b"top secret");
}

#[tokio::test]
async fn vault_isolation_auth_rate_limit_and_concurrent_puts() {
    let env = TestEnv::new(1024 * 1024, 3);

    // Put same path into vault A and vault B with different contents.
    let (s_a, _, p_a) = env
        .put(&env.token_a, "shared.md", "none", b"from-alpha")
        .await;
    let (s_b, _, p_b) = env
        .put(&env.token_b, "shared.md", "none", b"from-beta")
        .await;
    assert_eq!(s_a, StatusCode::OK);
    assert_eq!(s_b, StatusCode::OK);
    assert_eq!(p_a["seq"], 1);
    assert_eq!(p_b["seq"], 1);

    let (s_a, _, b_a) = env.get_file(&env.token_a, "shared.md").await;
    let (s_b, _, b_b) = env.get_file(&env.token_b, "shared.md").await;
    assert_eq!(s_a, StatusCode::OK);
    assert_eq!(s_b, StatusCode::OK);
    assert_eq!(b_a, b"from-alpha");
    assert_eq!(b_b, b"from-beta");
    assert_eq!(
        fs::read(env.vault_a.join("shared.md")).unwrap(),
        b"from-alpha"
    );
    assert_eq!(
        fs::read(env.vault_b.join("shared.md")).unwrap(),
        b"from-beta"
    );

    // File in vault A is invisible from vault B.
    let (s, _, _) = env
        .put(&env.token_a, "only-a.md", "none", b"secret-a")
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = env.get_file(&env.token_b, "only-a.md").await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, info_a) = env.get_json(&env.token_a, "/api/v1/info").await;
    let (_, info_b) = env.get_json(&env.token_b, "/api/v1/info").await;
    assert_ne!(info_a["vault_uuid"], info_b["vault_uuid"]);
    assert_eq!(info_a["seq"], 2);
    assert_eq!(info_b["seq"], 1);

    // Concurrent PUTs creating the same path with If-Match: none -> exactly 1 succeeds, 1 gets 409.
    let f1 = env.put(&env.token_a, "race.md", "none", b"writer-1");
    let f2 = env.put(&env.token_a, "race.md", "none", b"writer-2");
    let ((st1, _, _), (st2, _, _)) = tokio::join!(f1, f2);
    let mut statuses = [st1, st2];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);

    // Rate limit after 3 failed 401 attempts -> 429 Too Many Requests.
    for _ in 0..3 {
        let (st, _) = env.get_json("wrong-token", "/api/v1/info").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, body) = env.get_json("wrong-token", "/api/v1/info").await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["code"], "rate_limited");
}

#[cfg(unix)]
#[test]
fn trash_ttl_cleanup_preserves_unrelated_files_and_rejects_symlink_trash() {
    let dir = TempDir::new("trash");
    let vault = dir.path().join("vault");
    let outside = dir.path().join("outside");
    let trash = vault.join(".sync-trash");
    let expired_snap = trash.join("ps-1000000000-0123456789abcdef");
    let fresh_snap = trash.join("ps-4102444800-abcdef0123456789"); // year 2100
    let unrelated_dir = trash.join("2024_notes");
    let unrelated_file = trash.join("1000000000_keep.md");
    let fake_snap_file = trash.join("ps-1000000000-fedcba9876543210");
    let fake_snap_symlink = trash.join("ps-1000000000-1111111111111111");

    fs::create_dir_all(&expired_snap).unwrap();
    fs::create_dir_all(&fresh_snap).unwrap();
    fs::create_dir_all(&unrelated_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(expired_snap.join("old.md"), b"old").unwrap();
    fs::write(fresh_snap.join("fresh.md"), b"fresh").unwrap();
    fs::write(unrelated_dir.join("keep.md"), b"keep-dir").unwrap();
    fs::write(&unrelated_file, b"keep-file").unwrap();
    fs::write(&fake_snap_file, b"not-a-dir").unwrap();
    fs::write(outside.join("precious.md"), b"precious").unwrap();
    std::os::unix::fs::symlink(&outside, &fake_snap_symlink).unwrap();

    let removed = cleanup_expired_trash(&vault, &trash, 30).unwrap();
    assert_eq!(removed, 1);
    assert!(!expired_snap.exists());
    assert!(fresh_snap.join("fresh.md").exists());
    assert!(unrelated_dir.join("keep.md").exists());
    assert!(unrelated_file.exists());
    assert!(fake_snap_file.exists());
    assert!(fake_snap_symlink.symlink_metadata().is_ok());
    assert_eq!(fs::read(outside.join("precious.md")).unwrap(), b"precious");

    // If `.sync-trash` itself is replaced by a symlink, cleanup must refuse and touch nothing outside.
    let vault2 = dir.path().join("vault2");
    let outside2 = dir.path().join("outside2");
    let outside_snap = outside2.join("ps-1000000000-0123456789abcdef");
    fs::create_dir_all(&vault2).unwrap();
    fs::create_dir_all(&outside_snap).unwrap();
    fs::write(outside_snap.join("safe.md"), b"safe").unwrap();
    let symlink_trash = vault2.join(".sync-trash");
    std::os::unix::fs::symlink(&outside2, &symlink_trash).unwrap();

    assert!(cleanup_expired_trash(&vault2, &symlink_trash, 30).is_err());
    assert_eq!(fs::read(outside_snap.join("safe.md")).unwrap(), b"safe");
}

#[cfg(unix)]
#[test]
fn config_rejects_nested_vaults_and_unsafe_trash_dirs() {
    let dir = TempDir::new("cfg-iso");
    let db = dir.path().join("db.sqlite");
    let main_v = dir.path().join("main");
    let nested_v = main_v.join("work");
    let sibling_v = dir.path().join("main2");
    let outside = dir.path().join("outside");
    let link_trash = dir.path().join("link_trash");
    fs::create_dir_all(&nested_v).unwrap();
    fs::create_dir_all(&sibling_v).unwrap();
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, &link_trash).unwrap();

    // Nested vaults in both orders must be rejected.
    let nested_cfg = format!(
        "db_path = {db:?}\n[[vaults]]\nid = \"main\"\npath = {main_v:?}\n[[vaults]]\nid = \"work\"\npath = {nested_v:?}\n"
    );
    assert!(Config::parse(&nested_cfg).is_err());

    let reverse_nested_cfg = format!(
        "db_path = {db:?}\n[[vaults]]\nid = \"work\"\npath = {nested_v:?}\n[[vaults]]\nid = \"main\"\npath = {main_v:?}\n"
    );
    assert!(Config::parse(&reverse_nested_cfg).is_err());

    // Sibling vaults with common prefix (`main` and `main2`) are distinct and allowed.
    let sibling_cfg = format!(
        "db_path = {db:?}\n[[vaults]]\nid = \"main\"\npath = {main_v:?}\n[[vaults]]\nid = \"main2\"\npath = {sibling_v:?}\n"
    );
    assert!(Config::parse(&sibling_cfg).is_ok());

    // Unsafe trash_dir locations must be rejected.
    for bad_trash in [
        main_v.clone(),                // equals vault root
        dir.path().to_path_buf(),      // ancestor of vault root
        main_v.join("notes"),          // inside vault root outside .sync-trash
        sibling_v.join("other-trash"), // inside another vault
        link_trash.clone(),            // symlink trash_dir
    ] {
        let cfg = format!(
            "db_path = {db:?}\n[[vaults]]\nid = \"main\"\npath = {main_v:?}\ntrash_dir = {bad_trash:?}\n[[vaults]]\nid = \"main2\"\npath = {sibling_v:?}\n"
        );
        assert!(
            Config::parse(&cfg).is_err(),
            "expected config rejection for trash_dir {bad_trash:?}"
        );
    }

    // Default `.sync-trash` replaced by a symlink must be rejected at config load.
    let symlink_vault = dir.path().join("sym_vault");
    fs::create_dir_all(&symlink_vault).unwrap();
    std::os::unix::fs::symlink(&outside, symlink_vault.join(".sync-trash")).unwrap();
    let sym_cfg = format!("db_path = {db:?}\n[[vaults]]\nid = \"sym\"\npath = {symlink_vault:?}\n");
    assert!(Config::parse(&sym_cfg).is_err());
}

#[tokio::test]
async fn external_create_modify_delete_reconciled_on_access() {
    let env = TestEnv::new(1024 * 1024, 20);

    // 1. External create on disk (unindexed in SQLite).
    let ext_content = b"created by external editor";
    let ext_sha = hex_encode(&sha256_bytes(ext_content));
    fs::write(env.vault_a.join("ext.md"), ext_content).unwrap();

    // PUT with If-Match: none must NOT overwrite existing unindexed disk file.
    let (status, _, conflict) = env
        .put(&env.token_a, "ext.md", "none", b"clobber attempt")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], ext_sha);
    assert_eq!(fs::read(env.vault_a.join("ext.md")).unwrap(), ext_content);

    // DELETE with If-Match: none must NOT delete external file.
    let (status, del_conflict) = env.delete_file(&env.token_a, "ext.md", "none").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(del_conflict["current"]["hash"], ext_sha);
    assert!(env.vault_a.join("ext.md").exists());

    // GET returns external content with accurate ETag.
    let (status, headers, body) = env.get_file(&env.token_a, "ext.md").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, ext_content);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{ext_sha}\"")
    );

    // 2. External modify on disk.
    let v1 = b"synced v1";
    let sha1 = hex_encode(&sha256_bytes(v1));
    let (status, _, _) = env.put(&env.token_a, "edited.md", "none", v1).await;
    assert_eq!(status, StatusCode::OK);

    let ext_v2 = b"edited externally v2";
    let sha_ext2 = hex_encode(&sha256_bytes(ext_v2));
    fs::write(env.vault_a.join("edited.md"), ext_v2).unwrap();

    // GET must return updated bytes AND updated ETag (never stale ETag).
    let (status, headers, body) = env.get_file(&env.token_a, "edited.md").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, ext_v2);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{sha_ext2}\"")
    );

    // Another external edit without calling GET first: stale PUT and stale DELETE must get 409.
    let ext_v3 = b"edited externally v3";
    let sha_ext3 = hex_encode(&sha256_bytes(ext_v3));
    fs::write(env.vault_a.join("edited.md"), ext_v3).unwrap();

    let (status, _, put_conflict) = env
        .put(&env.token_a, "edited.md", &sha_ext2, b"client stale write")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(put_conflict["current"]["hash"], sha_ext3);
    assert_eq!(fs::read(env.vault_a.join("edited.md")).unwrap(), ext_v3);

    let (status, del_conflict) = env.delete_file(&env.token_a, "edited.md", &sha_ext2).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(del_conflict["current"]["hash"], sha_ext3);
    assert_eq!(fs::read(env.vault_a.join("edited.md")).unwrap(), ext_v3);

    // PUT with the reconciled hash succeeds.
    let (status, _, _) = env
        .put(&env.token_a, "edited.md", &sha_ext3, b"client merged")
        .await;
    assert_eq!(status, StatusCode::OK);

    // 3. External delete on disk.
    let (status, _, _) = env.put(&env.token_a, "gone.md", "none", v1).await;
    assert_eq!(status, StatusCode::OK);
    fs::remove_file(env.vault_a.join("gone.md")).unwrap();

    // GET detects external deletion and returns 404.
    let (status, _, _) = env.get_file(&env.token_a, "gone.md").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // PUT with stale hash on externally deleted file returns 409 with tombstone.
    let (status, _, _) = env.put(&env.token_a, "gone2.md", "none", v1).await;
    assert_eq!(status, StatusCode::OK);
    fs::remove_file(env.vault_a.join("gone2.md")).unwrap();
    let (status, _, conflict) = env
        .put(&env.token_a, "gone2.md", &sha1, b"revive with stale")
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["current"]["deleted"], true);
    // PUT with If-Match: none succeeds after external delete.
    let (status, _, _) = env.put(&env.token_a, "gone2.md", "none", b"fresh").await;
    assert_eq!(status, StatusCode::OK);

    // DELETE on externally deleted file reconciles tombstone cleanly without panic.
    let (status, _, _) = env.put(&env.token_a, "gone3.md", "none", v1).await;
    assert_eq!(status, StatusCode::OK);
    fs::remove_file(env.vault_a.join("gone3.md")).unwrap();
    let (status, del) = env.delete_file(&env.token_a, "gone3.md", &sha1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del["deleted"], true);
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_parent_and_nested_directory_symlinks() {
    let env = TestEnv::new(1024 * 1024, 20);
    let outside = env._dir.path().join("outside_dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.md"), b"outside-secret").unwrap();

    // Direct parent symlink inside vault.
    std::os::unix::fs::symlink(&outside, env.vault_a.join("linked")).unwrap();
    let (status, _, err) = env
        .put(&env.token_a, "linked/pwn.md", "none", b"evil")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], "symlink_not_allowed");
    assert!(!outside.join("pwn.md").exists());

    let (status, _, _) = env.get_file(&env.token_a, "linked/secret.md").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, err) = env
        .delete_file(&env.token_a, "linked/secret.md", "none")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], "symlink_not_allowed");
    assert_eq!(
        fs::read(outside.join("secret.md")).unwrap(),
        b"outside-secret"
    );

    // Nested intermediate directory symlink.
    fs::create_dir_all(env.vault_a.join("a")).unwrap();
    std::os::unix::fs::symlink(&outside, env.vault_a.join("a/b")).unwrap();
    let (status, _, err) = env
        .put(&env.token_a, "a/b/sub/pwn.md", "none", b"evil")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], "symlink_not_allowed");
    assert!(!outside.join("sub").exists());
}

#[tokio::test]
async fn put_requires_octet_stream_and_nested_ignore_patterns_work() {
    let env = TestEnv::new(1024 * 1024, 20);
    let body = b"hello";
    let sha = hex_encode(&sha256_bytes(body));

    // Missing Content-Type -> 415 and no temp file created.
    let req_no_ct = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=no-ct.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header("x-content-sha256", &sha)
        .header(header::IF_MATCH, "none")
        .body(Body::from(body.to_vec()))
        .unwrap();
    let (status, _, raw) = env.send(req_no_ct).await;
    let json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(json["code"], "unsupported_media_type");
    assert!(!env.vault_a.join("no-ct.md").exists());

    // Wrong Content-Type (`text/plain`) -> 415 and no temp file created.
    let req_text = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=wrong-ct.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(header::CONTENT_TYPE, "text/plain")
        .header("x-content-sha256", &sha)
        .header(header::IF_MATCH, "none")
        .body(Body::from(body.to_vec()))
        .unwrap();
    let (status, _, raw) = env.send(req_text).await;
    let json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(json["code"], "unsupported_media_type");
    assert!(!env.vault_a.join("wrong-ct.md").exists());

    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());

    // `application/octet-stream` with parameters succeeds.
    let req_ok = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/file?path=ok-ct.md")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
        .header(
            header::CONTENT_TYPE,
            "application/octet-stream; charset=binary",
        )
        .header("x-content-sha256", &sha)
        .header(header::IF_MATCH, "none")
        .body(Body::from(body.to_vec()))
        .unwrap();
    let (status, _, _) = env.send(req_ok).await;
    assert_eq!(status, StatusCode::OK);

    // Recursive ignore patterns (`**/*.bak`, `docs/**/secret-*.md`) block at all nesting levels.
    for ignored in [
        "root.bak",
        "a/b.bak",
        "a/b/c.bak",
        "a/b/c/d.bak",
        "docs/secret-1.md",
        "docs/x/y/secret-2.md",
    ] {
        let (status, _, err) = env.put(&env.token_a, ignored, "none", b"x").await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {ignored}"
        );
        assert_eq!(err["code"], "ignored_path");
    }
}

#[tokio::test]
async fn sqlite_failure_after_fs_op_rolls_back_put_and_delete() {
    let env = TestEnv::new(1024 * 1024, 20);
    let orig = b"original-v1";
    let orig_sha = hex_encode(&sha256_bytes(orig));

    // Seed an existing nested file.
    let (status, _, _) = env
        .put(&env.token_a, "notes/existing.md", "none", orig)
        .await;
    assert_eq!(status, StatusCode::OK);

    // Inject SQLite failure triggers that fire AFTER the filesystem swap has executed inside the tx.
    let blocker_conn = rusqlite::Connection::open(&env.db_path).unwrap();
    blocker_conn
        .execute_batch(
            "CREATE TRIGGER fail_entries_ins BEFORE INSERT ON entries
             BEGIN SELECT RAISE(ABORT, 'simulated insert failure'); END;
             CREATE TRIGGER fail_entries_upd BEFORE UPDATE ON entries
             BEGIN SELECT RAISE(ABORT, 'simulated update failure'); END;",
        )
        .unwrap();

    // 1. PUT create fails in SQLite -> newly created file and empty dirs are rolled back on disk.
    let (status, _, _) = env
        .put(
            &env.token_a,
            "newdir/sub/created.md",
            "none",
            b"should-rollback",
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!env.vault_a.join("newdir/sub/created.md").exists());
    assert!(!env.vault_a.join("newdir").exists());
    assert!(
        env.db
            .get_entry("alpha", "newdir/sub/created.md")
            .unwrap()
            .is_none()
    );

    // 2. PUT overwrite fails in SQLite -> previous file is restored from trash and trash snapshot removed.
    let (status, _, _) = env
        .put(&env.token_a, "notes/existing.md", &orig_sha, b"new-v2-fail")
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        fs::read(env.vault_a.join("notes/existing.md")).unwrap(),
        orig
    );
    assert!(collect_files(&env.vault_a.join(".sync-trash")).is_empty());
    let entry = env
        .db
        .get_entry("alpha", "notes/existing.md")
        .unwrap()
        .unwrap();
    assert_eq!(entry.hash.as_deref(), Some(orig_sha.as_str()));
    assert_eq!(entry.seq, 1);

    // 3. DELETE fails in SQLite -> moved file is restored back to vault and trash snapshot removed.
    let (status, _) = env
        .delete_file(&env.token_a, "notes/existing.md", &orig_sha)
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        fs::read(env.vault_a.join("notes/existing.md")).unwrap(),
        orig
    );
    assert!(collect_files(&env.vault_a.join(".sync-trash")).is_empty());
    let entry = env
        .db
        .get_entry("alpha", "notes/existing.md")
        .unwrap()
        .unwrap();
    assert!(!entry.deleted);
    assert_eq!(entry.hash.as_deref(), Some(orig_sha.as_str()));
    assert_eq!(entry.seq, 1);

    // Remove failure triggers and confirm GET still serves intact original file.
    blocker_conn
        .execute_batch("DROP TRIGGER fail_entries_ins; DROP TRIGGER fail_entries_upd;")
        .unwrap();
    let (status, _, body) = env.get_file(&env.token_a, "notes/existing.md").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, orig);
}

#[tokio::test]
async fn cancelled_put_keeps_path_lock_until_blocking_work_finishes() {
    // max_concurrent_io = 1 proves neither the I/O permit nor the path lock is dropped on cancel.
    let env = Arc::new(TestEnv::with_io_limit(1024 * 1024, 20, 1));
    let first_body = b"from-cancelled-first-writer";
    let first_sha = hex_encode(&sha256_bytes(first_body));
    let second_body = b"from-concurrent-second-writer";

    // Hold a SQLite write lock so PUT #1 pauses inside `spawn_blocking` while holding permit & lock.
    let mut lock_conn = rusqlite::Connection::open(&env.db_path).unwrap();
    let tx = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let env1 = env.clone();
    let h1 = tokio::spawn(async move {
        env1.put(&env1.token_a, "notes/cancel.md", "none", first_body)
            .await
    });

    // Wait until PUT #1 has written its `.tmp` file and entered `spawn_blocking`.
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let tmp_count = collect_files(&env.vault_a)
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
            .count();
        if tmp_count == 1 {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "PUT #1 never created temp file"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Cancel PUT #1's HTTP handler future while `spawn_blocking` is still active.
    h1.abort();
    let _ = h1.await;

    // Launch concurrent PUT #2 for the same path.
    let env2 = env.clone();
    let mut h2 = tokio::spawn(async move {
        env2.put(&env2.token_a, "notes/cancel.md", "none", second_body)
            .await
    });

    // While PUT #1's blocking task is still active, PUT #2 must NOT acquire the permit or create a 2nd .tmp.
    tokio::select! {
        res = &mut h2 => panic!("PUT #2 raced past cancelled PUT #1: {res:?}"),
        _ = tokio::time::sleep(Duration::from_millis(120)) => {}
    }
    let tmp_count = collect_files(&env.vault_a)
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .count();
    assert_eq!(
        tmp_count, 1,
        "PUT #2 must wait for cancelled PUT #1's permit/lock before creating a second temp file"
    );

    // Release SQLite lock so PUT #1 completes and releases permit & lock cleanly.
    drop(tx);
    drop(lock_conn);

    let (status2, _, body2) = h2.await.unwrap();
    assert_eq!(status2, StatusCode::CONFLICT);
    assert_eq!(body2["code"], "etag_mismatch");
    assert_eq!(body2["current"]["hash"], first_sha);

    // Disk and DB both consistently hold PUT #1's committed content.
    assert_eq!(
        fs::read(env.vault_a.join("notes/cancel.md")).unwrap(),
        first_body
    );
    let (st, headers, got) = env.get_file(&env.token_a, "notes/cancel.md").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, first_body);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{first_sha}\"")
    );
}

#[cfg(unix)]
#[test]
fn config_rejects_db_path_inside_vault_or_trash() {
    let dir = TempDir::new("cfg-db");
    let vault = dir.path().join("main");
    let vault_sub = vault.join("sub");
    let trash = dir.path().join("custom_trash");
    let state_dir = dir.path().join("state");
    let external_sub = dir.path().join("external/sub");
    let link_to_vault = dir.path().join("vault_link");
    let link_to_vault_sub = state_dir.join("link_to_vault_sub");
    let link_to_external_sub = state_dir.join("link_to_external_sub");
    let dangling_db_link = dir.path().join("dangling_db_link");

    fs::create_dir_all(&vault_sub).unwrap();
    fs::create_dir_all(&trash).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&external_sub).unwrap();
    std::os::unix::fs::symlink(&vault, &link_to_vault).unwrap();
    std::os::unix::fs::symlink(&vault_sub, &link_to_vault_sub).unwrap();
    std::os::unix::fs::symlink(&external_sub, &link_to_external_sub).unwrap();
    std::os::unix::fs::symlink(vault.join("target.db"), &dangling_db_link).unwrap();

    for bad_db in [
        vault.join("plainsync.db"),                // directly inside vault
        vault.join("meta/plainsync.db"), // nested inside vault (parent does not exist yet)
        link_to_vault.join("plainsync.db"), // via symlink ancestor into vault
        link_to_vault_sub.join("../plainsync.db"), // symlink + `..` escaping into vault root
        state_dir.join("missing/../plainsync.db"), // `..` through non-existent directory
        dangling_db_link,                // symlink db_path itself
        trash.join("plainsync.db"),      // inside trash_dir
    ] {
        let cfg = format!(
            "db_path = {bad_db:?}\n[[vaults]]\nid = \"main\"\npath = {vault:?}\ntrash_dir = {trash:?}\n"
        );
        assert!(
            Config::parse(&cfg).is_err(),
            "expected config rejection for db_path {bad_db:?}"
        );
    }

    // Valid symlink + `..` resolving outside all vaults stores the exact verified canonical path.
    let via_ok_link = link_to_external_sub.join("../plainsync.db");
    let ok_cfg = format!(
        "db_path = {via_ok_link:?}\n[[vaults]]\nid = \"main\"\npath = {vault:?}\ntrash_dir = {trash:?}\n"
    );
    let parsed = Config::parse(&ok_cfg).unwrap();
    let expected_db = fs::canonicalize(dir.path().join("external"))
        .unwrap()
        .join("plainsync.db");
    assert_eq!(parsed.db_path, expected_db);
}

#[tokio::test]
async fn external_file_directory_replacement_both_directions() {
    let env = TestEnv::new(1024 * 1024, 20);

    // Direction A1: indexed file `notes` replaced externally by `notes/a.md`; direct access to `notes/a.md` recovers.
    let (st, _, _) = env.put(&env.token_a, "notes", "none", b"old-file").await;
    assert_eq!(st, StatusCode::OK);
    fs::remove_file(env.vault_a.join("notes")).unwrap();
    fs::create_dir_all(env.vault_a.join("notes")).unwrap();
    let child_a = b"child inside notes dir";
    let child_a_sha = hex_encode(&sha256_bytes(child_a));
    fs::write(env.vault_a.join("notes/a.md"), child_a).unwrap();

    let (st, headers, got) = env.get_file(&env.token_a, "notes/a.md").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, child_a);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{child_a_sha}\"")
    );
    let (st, _, _) = env.get_file(&env.token_a, "notes").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let notes_entry = env.db.get_entry("alpha", "notes").unwrap().unwrap();
    assert!(notes_entry.deleted);

    // Direction A2: accessing `box` first after external replacement by `box/x.md` tombstones `box` cleanly.
    let (st, _, _) = env.put(&env.token_a, "box", "none", b"box-file").await;
    assert_eq!(st, StatusCode::OK);
    fs::remove_file(env.vault_a.join("box")).unwrap();
    fs::create_dir_all(env.vault_a.join("box")).unwrap();
    fs::write(env.vault_a.join("box/x.md"), b"x").unwrap();

    let (st, _, _) = env.get_file(&env.token_a, "box").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(env.db.get_entry("alpha", "box").unwrap().unwrap().deleted);
    let (st, _, _) = env.put(&env.token_a, "box/y.md", "none", b"y").await;
    assert_eq!(st, StatusCode::OK);

    // Direction B1: indexed dir `dir/a.md` + `dir/b.md` replaced externally by file `dir`; direct GET `dir` recovers.
    let (st, _, _) = env.put(&env.token_a, "dir/a.md", "none", b"a").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = env.put(&env.token_a, "dir/b.md", "none", b"b").await;
    assert_eq!(st, StatusCode::OK);
    fs::remove_dir_all(env.vault_a.join("dir")).unwrap();
    let dir_file = b"dir is now a regular file";
    let dir_file_sha = hex_encode(&sha256_bytes(dir_file));
    fs::write(env.vault_a.join("dir"), dir_file).unwrap();

    let (st, headers, got) = env.get_file(&env.token_a, "dir").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, dir_file);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{dir_file_sha}\"")
    );
    assert!(
        env.db
            .get_entry("alpha", "dir/a.md")
            .unwrap()
            .unwrap()
            .deleted
    );
    assert!(
        env.db
            .get_entry("alpha", "dir/b.md")
            .unwrap()
            .unwrap()
            .deleted
    );
    let (st, _, _) = env.get_file(&env.token_a, "dir/a.md").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Direction B2: accessing `dir2/a.md` first after replacing `dir2/` with file `dir2` tombstones `dir2/a.md`.
    let (st, _, _) = env.put(&env.token_a, "dir2/a.md", "none", b"a2").await;
    assert_eq!(st, StatusCode::OK);
    fs::remove_dir_all(env.vault_a.join("dir2")).unwrap();
    let dir2_body = b"dir2-as-file";
    let dir2_sha = hex_encode(&sha256_bytes(dir2_body));
    fs::write(env.vault_a.join("dir2"), dir2_body).unwrap();

    let (st, _, _) = env.get_file(&env.token_a, "dir2/a.md").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(
        env.db
            .get_entry("alpha", "dir2/a.md")
            .unwrap()
            .unwrap()
            .deleted
    );
    let (st, _, _) = env
        .put(&env.token_a, "dir2", &dir2_sha, b"dir2-updated")
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn external_edit_during_sqlite_wait_rejected_by_put_and_delete() {
    let env = Arc::new(TestEnv::new(1024 * 1024, 20));
    let v1 = b"initial-v1";
    let sha1 = hex_encode(&sha256_bytes(v1));

    // Seed files for overwrite and delete tests.
    assert_eq!(
        env.put(&env.token_a, "doc.md", "none", v1).await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.put(&env.token_a, "del.md", "none", v1).await.0,
        StatusCode::OK
    );

    // 1. PUT overwrite waiting on SQLite lock sees external modification made during wait -> 409.
    let mut lock_conn = rusqlite::Connection::open(&env.db_path).unwrap();
    let tx = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let env1 = env.clone();
    let sha1_clone = sha1.clone();
    let h_put = tokio::spawn(async move {
        env1.put(&env1.token_a, "doc.md", &sha1_clone, b"client-v2")
            .await
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    while !collect_files(&env.vault_a)
        .iter()
        .any(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
    {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    let editor_v2 = b"editor-changed-while-waiting";
    let editor_v2_sha = hex_encode(&sha256_bytes(editor_v2));
    fs::write(env.vault_a.join("doc.md"), editor_v2).unwrap();

    drop(tx);
    let (st, _, conflict) = h_put.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], editor_v2_sha);
    assert_eq!(fs::read(env.vault_a.join("doc.md")).unwrap(), editor_v2);

    // 2. PUT create (`If-Match: none`) waiting on SQLite lock sees externally created file -> 409.
    let tx = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let env2 = env.clone();
    let h_create = tokio::spawn(async move {
        env2.put(&env2.token_a, "fresh.md", "none", b"client-fresh")
            .await
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    while !collect_files(&env.vault_a)
        .iter()
        .any(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
    {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    let editor_fresh = b"editor-created-while-waiting";
    let editor_fresh_sha = hex_encode(&sha256_bytes(editor_fresh));
    fs::write(env.vault_a.join("fresh.md"), editor_fresh).unwrap();

    drop(tx);
    let (st, _, conflict) = h_create.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], editor_fresh_sha);
    assert_eq!(
        fs::read(env.vault_a.join("fresh.md")).unwrap(),
        editor_fresh
    );

    // 3. DELETE waiting on SQLite lock sees external modification made during wait -> 409.
    let tx = lock_conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("UPDATE vault_meta SET next_seq = next_seq WHERE 0", [])
        .unwrap();

    let env3 = env.clone();
    let h_del = tokio::spawn(async move { env3.delete_file(&env3.token_a, "del.md", &sha1).await });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let editor_keep = b"editor-edited-before-delete";
    let editor_keep_sha = hex_encode(&sha256_bytes(editor_keep));
    fs::write(env.vault_a.join("del.md"), editor_keep).unwrap();

    drop(tx);
    drop(lock_conn);
    let (st, conflict) = h_del.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "etag_mismatch");
    assert_eq!(conflict["current"]["hash"], editor_keep_sha);
    assert_eq!(fs::read(env.vault_a.join("del.md")).unwrap(), editor_keep);
}

#[tokio::test]
async fn get_streams_direct_survives_atomic_replace_and_aborts_on_inplace_truncation() {
    let env = TestEnv::new(2 * 1024 * 1024, 20);
    let large_data: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 251) as u8).collect();
    let large_sha = hex_encode(&sha256_bytes(&large_data));
    let trunc_data: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();
    let trunc_sha = hex_encode(&sha256_bytes(&trunc_data));

    assert_eq!(
        env.put(&env.token_a, "atomic.bin", "none", &large_data)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        env.put(&env.token_a, "trunc.bin", "none", &trunc_data)
            .await
            .0,
        StatusCode::OK
    );

    // 1. Atomic replacement on disk after GET starts still delivers the exact original bytes.
    let resp_atomic = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=atomic.bin")
                .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_atomic.status(), StatusCode::OK);
    assert_eq!(
        resp_atomic
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap(),
        format!("\"{large_sha}\"")
    );
    assert_eq!(
        resp_atomic
            .headers()
            .get(header::ACCEPT_RANGES)
            .unwrap()
            .to_str()
            .unwrap(),
        "bytes"
    );

    let replacement = env.vault_a.join("atomic.new");
    fs::write(&replacement, b"replaced-atomically").unwrap();
    fs::rename(&replacement, env.vault_a.join("atomic.bin")).unwrap();

    let body_atomic = resp_atomic
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    assert_eq!(body_atomic, large_data);
    assert_eq!(hex_encode(&sha256_bytes(&body_atomic)), large_sha);

    // 2. In-place truncation on disk after GET starts must abort the body stream with an error.
    let resp_trunc = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/file?path=trunc.bin")
                .header(header::AUTHORIZATION, format!("Bearer {}", env.token_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_trunc.status(), StatusCode::OK);
    assert_eq!(
        resp_trunc
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap(),
        format!("\"{trunc_sha}\"")
    );

    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(env.vault_a.join("trunc.bin"))
            .unwrap();
        f.write_all(b"TRUNCATED").unwrap();
        f.sync_data().unwrap();
    }

    let trunc_res = resp_trunc.into_body().collect().await;
    assert!(
        trunc_res.is_err(),
        "in-place truncation during direct GET stream must fail the stream"
    );

    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn fifo_special_file_does_not_block_api_or_sqlite() {
    let env = TestEnv::new(1024 * 1024, 20);
    let fifo_path = env.vault_a.join("pipe.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) };
    assert_eq!(rc, 0, "mkfifo failed");

    // GET, PUT, and DELETE against an unopened FIFO must return promptly without blocking SQLite.
    let (st, _, _) = tokio::time::timeout(
        Duration::from_secs(2),
        env.get_file(&env.token_a, "pipe.fifo"),
    )
    .await
    .expect("GET on FIFO must not block");
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _, body) = tokio::time::timeout(
        Duration::from_secs(2),
        env.put(&env.token_a, "pipe.fifo", "none", b"data"),
    )
    .await
    .expect("PUT on FIFO must not block");
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["code"], "path_conflict");

    let (st, body) = tokio::time::timeout(
        Duration::from_secs(2),
        env.delete_file(&env.token_a, "pipe.fifo", "none"),
    )
    .await
    .expect("DELETE on FIFO must not block");
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["code"], "path_conflict");

    // Other vaults continue serving SQLite queries immediately.
    let (st, info_b) = tokio::time::timeout(
        Duration::from_secs(2),
        env.get_json(&env.token_b, "/api/v1/info"),
    )
    .await
    .expect("vault B info must not be blocked");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info_b["vault_id"], "beta");
}

#[tokio::test]
async fn delete_restores_file_when_trash_archiving_fails() {
    let env = TestEnv::new(1024 * 1024, 20);
    let content = b"must-not-disappear-on-trash-error";
    let sha = hex_encode(&sha256_bytes(content));
    assert_eq!(
        env.put(&env.token_a, "keep.md", "none", content).await.0,
        StatusCode::OK
    );

    // Corrupt `.sync-trash` by placing a regular file there so archiving fails after staging.
    fs::write(env.vault_a.join(".sync-trash"), b"not-a-dir").unwrap();

    let (st, _) = env.delete_file(&env.token_a, "keep.md", &sha).await;
    assert_ne!(st, StatusCode::OK);

    // File must be restored back to `vault_a/keep.md`, DB stays live, and no `.tmp` remains.
    assert_eq!(fs::read(env.vault_a.join("keep.md")).unwrap(), content);
    let entry = env.db.get_entry("alpha", "keep.md").unwrap().unwrap();
    assert!(!entry.deleted);
    assert_eq!(entry.hash.as_deref(), Some(sha.as_str()));
    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rejected_put_and_delete_on_active_writer_do_not_publish_or_increment_seq() {
    let env = TestEnv::new(1024 * 1024, 20);
    let v1 = b"original-v1-content";
    let sha1 = hex_encode(&sha256_bytes(v1));

    let (st, _, created) = env.put(&env.token_a, "doc.md", "none", v1).await;
    assert_eq!(st, StatusCode::OK);
    let seq1 = created["seq"].as_i64().unwrap();

    // Hold an open writable fd (causing F_SETLEASE(F_RDLCK) to fail with EAGAIN).
    let open_writer = fs::OpenOptions::new()
        .write(true)
        .open(env.vault_a.join("doc.md"))
        .unwrap();

    let (st, _, _) = env
        .put(&env.token_a, "doc.md", &sha1, b"rejected-upload-v2")
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Rejected PUT must NOT publish the uploaded bytes, touch trash, leave `.tmp`, or bump `seq`.
    assert_eq!(fs::read(env.vault_a.join("doc.md")).unwrap(), v1);
    assert!(!env.vault_a.join(".sync-trash").exists());
    let (st, info) = env.get_json(&env.token_a, "/api/v1/info").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["seq"].as_i64().unwrap(), seq1);
    let (st, headers, body) = env.get_file(&env.token_a, "doc.md").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, v1);
    assert_eq!(
        headers.get(header::ETAG).unwrap().to_str().unwrap(),
        format!("\"{sha1}\"")
    );

    // DELETE while writable fd is open is also refused before touching the working file.
    let (st, _) = env.delete_file(&env.token_a, "doc.md", &sha1).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(fs::read(env.vault_a.join("doc.md")).unwrap(), v1);
    let (_, info_after_del) = env.get_json(&env.token_a, "/api/v1/info").await;
    assert_eq!(info_after_del["seq"].as_i64().unwrap(), seq1);
    let leftover_tmp: Vec<_> = collect_files(&env.vault_a)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());

    // Once the external writer closes its fd, a subsequent PUT succeeds cleanly.
    drop(open_writer);
    let v2 = b"accepted-v2-content";
    let (st, _, updated) = env.put(&env.token_a, "doc.md", &sha1, v2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated["seq"].as_i64().unwrap(), seq1 + 1);
    assert_eq!(fs::read(env.vault_a.join("doc.md")).unwrap(), v2);
}

#[test]
fn generated_device_token_matches_import_uri() {
    let generated = generate_device_token(
        "main",
        "ipad-pro",
        Some("https://sync.example.com".into()),
        Some("http://192.168.1.10:8787".into()),
    )
    .unwrap();
    let b64 = generated
        .import_uri
        .strip_prefix("plainsync://import#")
        .unwrap();
    let decoded = URL_SAFE_NO_PAD.decode(b64).unwrap();
    let payload: ImportPayload = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(payload.v, 1);
    assert_eq!(payload.vault, "main");
    assert_eq!(payload.device, "ipad-pro");
    assert_eq!(
        payload.server_url.as_deref(),
        Some("https://sync.example.com")
    );
    assert_eq!(
        payload.local_url.as_deref(),
        Some("http://192.168.1.10:8787")
    );
    assert!(payload.token.len() >= 43);

    assert_eq!(payload.token, generated.token);
    assert_eq!(
        sha256_bytes(payload.token.as_bytes()),
        generated.token_sha256
    );
}

#[test]
fn config_example_toml_is_valid() {
    let example = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
        .expect("read config.example.toml");
    let dir = TempDir::new("example-cfg");
    let vault = dir.path().join("main");
    fs::create_dir_all(&vault).unwrap();
    let adapted = example
        .replace("/data/vaults/main", vault.to_str().unwrap())
        .replace(
            "/var/lib/plainsync/plainsync.db",
            dir.path().join("plainsync.db").to_str().unwrap(),
        );
    let cfg = Config::parse(&adapted).expect("config.example.toml must parse cleanly");
    assert_eq!(cfg.max_file_size_bytes, 94_371_840);
    assert_eq!(cfg.trash_ttl_days, 30);
    assert_eq!(cfg.max_blocking_threads, 4);
    assert_eq!(cfg.rescan_interval_secs, 60);
    assert_eq!(cfg.watcher_debounce_ms, 400);
    assert_eq!(cfg.mass_delete_threshold_percent, 30);
    assert_eq!(cfg.mass_delete_min_files, 20);
    assert!(cfg.vaults.contains_key("main"));

    let obsolete_config = format!(
        "{adapted}\n[[devices]]\nvault = \"main\"\nname = \"old\"\ntoken_sha256 = \"{}\"\n",
        "00".repeat(32)
    );
    assert!(Config::parse(&obsolete_config).is_err());
}

#[cfg(unix)]
#[test]
fn cli_serve_healthz_sqlite_token_hot_reload_and_sigterm_wal_checkpoint() {
    let dir = TempDir::new("serve");
    let vault = dir.path().join("vault");
    let db_path = dir.path().join("plainsync.db");
    let cfg_path = dir.path().join("config.toml");
    fs::create_dir_all(&vault).unwrap();

    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let addr = format!("127.0.0.1:{port}");
    let base = format!(
        "listen_addr = {addr:?}\ndb_path = {db_path:?}\n[[vaults]]\nid = \"main\"\npath = {vault:?}\n"
    );
    fs::write(&cfg_path, &base).unwrap();

    let bin = env!("CARGO_BIN_EXE_plainsync");

    // 1. CLI `token new` works while server is STOPPED on a fresh, uninitialized DB.
    let init_tok_out = Command::new(bin)
        .args([
            "token",
            "new",
            "--vault",
            "main",
            "--device",
            "old-device",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_tok_out.status.success(),
        "token new while stopped failed: {}",
        String::from_utf8_lossy(&init_tok_out.stderr)
    );
    let old_uri = String::from_utf8(init_tok_out.stdout).unwrap();
    let old_payload: ImportPayload = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(old_uri.trim().strip_prefix("plainsync://import#").unwrap())
            .unwrap(),
    )
    .unwrap();
    let old_token = old_payload.token;

    // 2. Start `plainsync serve`.
    let log_path = dir.path().join("server.log");
    let mut child = Command::new(bin)
        .arg("serve")
        .env("PLAINSYNC_CONFIG", &cfg_path)
        .env("RUST_LOG", "plainsync=info")
        .stdout(Stdio::from(fs::File::create(&log_path).unwrap()))
        .spawn()
        .expect("failed to spawn plainsync serve");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match TcpStream::connect(&addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                let _ = child.kill();
                panic!("server failed to accept connections at {addr}: {e}");
            }
        }
    };

    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let lower = response.to_ascii_lowercase();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(lower.contains("cache-control: no-store\r\n"), "{response}");
    assert!(response.ends_with("\r\n\r\nok\n"), "{response}");

    let auth_status = |token: &str| {
        let mut stream = TcpStream::connect(&addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET /api/v1/info HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response.split_whitespace().nth(1).unwrap().to_string()
    };

    assert_eq!(auth_status(&old_token), "200");
    assert_eq!(auth_status("nonexistent-token"), "401");

    // 3. Run real CLI `token new` while server is RUNNING (no PID 1, no SIGHUP):
    //    the VERY NEXT HTTP request must immediately accept the new token.
    let new_tok_out = Command::new(bin)
        .args([
            "token",
            "new",
            "--vault",
            "main",
            "--device",
            "new-device",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        new_tok_out.status.success(),
        "token new while running failed: {}",
        String::from_utf8_lossy(&new_tok_out.stderr)
    );
    let new_uri = String::from_utf8(new_tok_out.stdout).unwrap();
    let new_payload: ImportPayload = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(new_uri.trim().strip_prefix("plainsync://import#").unwrap())
            .unwrap(),
    )
    .unwrap();
    let new_token = new_payload.token;

    assert_eq!(auth_status(&new_token), "200");
    assert_eq!(auth_status(&old_token), "200");

    // 4. Run real CLI `token revoke` while server is RUNNING:
    //    the VERY NEXT HTTP request must immediately reject the revoked token.
    let revoke_out = Command::new(bin)
        .args([
            "token",
            "revoke",
            "--vault",
            "main",
            "--device",
            "old-device",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        revoke_out.status.success(),
        "token revoke while running failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    assert_eq!(auth_status(&old_token), "401");
    assert_eq!(auth_status(&new_token), "200");

    // 5. Graceful SIGTERM shutdown + WAL checkpoint(TRUNCATE).
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let exit_status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            panic!("plainsync serve did not exit promptly after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(exit_status.success(), "exit status: {exit_status}");
    assert!(db_path.exists());
    let wal_path = dir.path().join("plainsync.db-wal");
    if wal_path.exists() {
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
    }
}

#[test]
fn malformed_config_does_not_echo_input() {
    let secret = "malformed-input-must-stay-out-of-logs";
    let err = Config::parse(&format!("db_path = {secret}")).unwrap_err();
    assert!(err.contains("invalid TOML config"));
    assert!(!err.contains(secret));
}
