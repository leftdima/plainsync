use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use plainsync::api::AppState;
use plainsync::config::Config;
use plainsync::db::Database;
use plainsync::token::ImportPayload;
use serde_json::{Value, json};
use tower::ServiceExt;

fn cli(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_plainsync"));
    command
        .current_dir(dir)
        .env_remove("PLAINSYNC_CONFIG")
        .args(args);
    command
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn second_serve_exits_successfully_without_opening_the_database() {
    let dir = tempfile::tempdir().unwrap();
    success(cli(dir.path(), &["init"]).output().unwrap());
    let lock = fs::File::options()
        .write(true)
        .create_new(true)
        .open(dir.path().join("plainsync.db.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let output = success(cli(dir.path(), &["serve"]).output().unwrap());
    assert!(output.contains("PlainSync is already running"));
    assert!(!dir.path().join("plainsync.db").exists());
}

#[cfg(unix)]
#[test]
fn saving_a_vault_restarts_the_running_server_in_place() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::process::Child;
    use std::time::{Duration, Instant};

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn request(addr: SocketAddr, path: &str, body: &str) -> std::io::Result<String> {
        let mut conn = TcpStream::connect(addr)?;
        conn.set_read_timeout(Some(Duration::from_secs(2)))?;
        let method = if body.is_empty() { "GET" } else { "POST" };
        write!(
            conn,
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        )?;
        let mut response = String::new();
        conn.read_to_string(&mut response)?;
        Ok(response)
    }

    fn wait_for_vaults(addr: SocketAddr, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(response) = request(addr, "/api/status", "")
                && let Some((_, body)) = response.split_once("\r\n\r\n")
                && let Ok(status) = serde_json::from_str::<Value>(body)
                && status["vaults"]
                    .as_array()
                    .is_some_and(|vaults| vaults.len() == count)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "server did not show {count} vaults"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let admin = reserved.local_addr().unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        format!("listen_addr = '127.0.0.1:0'\nweb_ui_addr = '{admin}'\ndb_path = 'state/db'\n"),
    )
    .unwrap();
    let vault = dir.path().join("notes");
    fs::create_dir(&vault).unwrap();
    fs::write(vault.join("note.md"), "hello").unwrap();
    drop(reserved);

    let mut server = Server(cli(dir.path(), &["serve"]).spawn().unwrap());
    wait_for_vaults(admin, 0);
    let response = request(
        admin,
        "/api/vaults",
        &json!({"id": "notes", "path": vault}).to_string(),
    )
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    wait_for_vaults(admin, 1);
    assert!(server.0.try_wait().unwrap().is_none());
    assert!(dir.path().join("state/db.lock").is_file());

    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, "invalid toml").unwrap();
    let response = request(admin, "/api/reload", "{}").unwrap();
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    wait_for_vaults(admin, 1);
    fs::write(&config, original.split("[[vaults]]").next().unwrap()).unwrap();
    let response = request(admin, "/api/reload", "{}").unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    wait_for_vaults(admin, 0);
    assert!(vault.join("note.md").is_file());
}

fn parse_import(uri: &str) -> ImportPayload {
    let payload = URL_SAFE_NO_PAD
        .decode(uri.strip_prefix("plainsync://import#").unwrap())
        .unwrap();
    serde_json::from_slice(&payload).unwrap()
}

#[test]
fn edits_and_lists_config_from_cli() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir_all(dir.join("notes/nested")).unwrap();
    fs::create_dir(dir.join("work")).unwrap();
    let config = dir.join("config.toml");

    success(
        cli(
            dir,
            &[
                "init",
                "--listen-addr",
                "127.0.0.1:9765",
                "--web-ui-addr",
                "127.0.0.1:9766",
            ],
        )
        .output()
        .unwrap(),
    );
    assert!(!cli(dir, &["init"]).status().unwrap().success());
    assert_eq!(
        Config::load(&config).unwrap().web_ui_addr.unwrap().port(),
        9766
    );
    success(cli(dir, &["init", "--force"]).output().unwrap());
    assert!(Config::load(&config).unwrap().web_ui_addr.is_none());
    let original = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("# keep this comment\n{original}")).unwrap();

    success(
        cli(
            dir,
            &[
                "vault",
                "add",
                "main",
                "notes",
                "--max-mb",
                "5",
                "--trash-days",
                "0",
                "--ignore",
                "*.bak",
                "*.draft",
                "--ignore",
                "private/",
            ],
        )
        .output()
        .unwrap(),
    );
    let saved = fs::read_to_string(&config).unwrap();
    assert!(saved.starts_with("# keep this comment\n"));
    let raw: toml::Value = toml::from_str(&saved).unwrap();
    assert_eq!(raw["vaults"][0]["ignore"].as_array().unwrap().len(), 3);
    for (id, dir_name, message) in [
        ("main", "work", "duplicate"),
        ("nested", "notes/nested", "overlaps"),
        ("missing", "missing", "not accessible"),
    ] {
        let output = cli(dir, &["vault", "add", id, dir_name]).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8(output.stderr).unwrap().contains(message));
        assert_eq!(fs::read_to_string(&config).unwrap(), saved);
    }

    let list = success(cli(dir, &["vault", "list"]).output().unwrap());
    assert!(list.contains("\"main\" path="));
    assert!(list.contains("max_file_size_bytes=5242880 trash_ttl_days=0 devices=0"));
    assert!(!dir.join("plainsync.db").exists());
    success(
        cli(
            dir,
            &["token", "new", "--vault", "main", "--device", "phone"],
        )
        .output()
        .unwrap(),
    );
    assert!(success(cli(dir, &["vault", "list"]).output().unwrap()).contains("devices=1"));
}

#[test]
fn simultaneous_vault_adds_create_a_single_config_and_preserve_both_entries() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("notes")).unwrap();
    fs::create_dir(dir.join("work")).unwrap();
    let first = cli(dir, &["vault", "add", "main", "notes"])
        .spawn()
        .unwrap();
    let second = cli(dir, &["vault", "add", "work", "work"]).spawn().unwrap();
    success(first.wait_with_output().unwrap());
    success(second.wait_with_output().unwrap());
    let config = Config::load(&dir.join("config.toml")).unwrap();
    assert_eq!(config.vaults.len(), 2);
    assert!(config.web_ui_addr.is_none());
}

#[test]
fn token_qr_keeps_stdout_scriptable_and_detects_lan_url() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("notes")).unwrap();
    success(
        cli(dir, &["init", "--listen-addr", "127.0.0.1:9799"])
            .output()
            .unwrap(),
    );
    success(
        cli(dir, &["vault", "add", "main", "notes"])
            .output()
            .unwrap(),
    );

    let output = cli(
        dir,
        &[
            "token",
            "new",
            "--vault",
            "main",
            "--device",
            "phone",
            "--local-url",
            "auto",
            "--qr",
        ],
    )
    .output()
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = success(output);
    assert_eq!(stdout.lines().count(), 1);
    let payload = parse_import(stdout.trim_end());
    assert_eq!(payload.vault, "main");
    assert_eq!(payload.device, "phone");
    let lan = payload.local_url.unwrap();
    let addr: std::net::SocketAddr = lan.strip_prefix("http://").unwrap().parse().unwrap();
    assert!(addr.is_ipv4());
    assert_eq!(addr.port(), 9799);
    assert!(stderr.contains("loopback"));
    assert!(stderr.lines().count() > 10);
    assert!(stderr.contains(['▄', '▀', '█']));
}

#[test]
fn rejects_unsafe_web_ui_bindings() {
    for (api, ui) in [
        ("127.0.0.1:8787", "0.0.0.0:8788"),
        ("127.0.0.1:8787", "192.168.1.2:8788"),
        ("127.0.0.1:8787", "127.0.0.1:8787"),
        ("0.0.0.0:8787", "127.0.0.1:8787"),
    ] {
        let raw = format!("db_path='plainsync.db'\nlisten_addr='{api}'\nweb_ui_addr='{ui}'");
        assert!(Config::parse(&raw).unwrap_err().contains("web_ui_addr"));
    }
    assert!(Config::parse("db_path='plainsync.db'\nweb_ui_addr='[::1]:8788'").is_ok());
}

async fn web_request(
    app: &Router,
    uri: &str,
    host: &str,
    browser_header: Option<(&str, &str)>,
    body: Option<&Value>,
) -> (StatusCode, String) {
    let request = Request::builder().uri(uri).header(header::HOST, host);
    let mut request = if let Some((name, value)) = browser_header {
        request.header(name, value)
    } else {
        request
    };
    let body = match body {
        Some(value) => {
            request = request
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

async fn sync_info(app: &Router, token: &str) -> StatusCode {
    let request = Request::builder()
        .uri("/api/v1/info")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn web_ui_registers_and_revokes_devices_and_saves_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::create_dir(dir.join("notes")).unwrap();
    fs::create_dir(dir.join("work")).unwrap();
    success(
        cli(dir, &["vault", "add", "main", "notes"])
            .output()
            .unwrap(),
    );
    let path = dir.join("config.toml");
    let config = Config::load(&path).unwrap();
    let db = Arc::new(Database::open(&config.db_path).unwrap());
    db.ensure_vault("main").unwrap();
    let state = Arc::new(AppState::new(config, db).unwrap());
    let (restart_tx, restart_rx) = tokio::sync::watch::channel(None);
    let app = plainsync::web_ui::router(
        state.clone(),
        path.clone(),
        Some(dir.to_path_buf()),
        false,
        restart_tx,
    );
    let sync_api = plainsync::api::router(state);
    let local = "127.0.0.1:8788";
    let origin = Some(("origin", "http://127.0.0.1:8788"));
    let device = json!({"vault":"main", "device":"<phone>"});

    let (code, body) = web_request(&app, "/", local, None, None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("Register a device"));
    assert_eq!(
        web_request(&app, "/", "evil.example", None, None).await.0,
        StatusCode::FORBIDDEN
    );
    for browser_header in [
        ("origin", "http://evil.example"),
        ("origin", "null"),
        ("origin", "http://127.0.0.1:1234"),
        ("referer", "http://evil.example/path"),
    ] {
        assert_eq!(
            web_request(
                &app,
                "/api/devices",
                local,
                Some(browser_header),
                Some(&device)
            )
            .await
            .0,
            StatusCode::FORBIDDEN,
        );
    }
    assert_eq!(
        web_request(
            &app,
            "/api/autostart",
            local,
            Some(("origin", "http://evil.example")),
            Some(&json!({"enabled": true})),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (code, body) = web_request(&app, "/api/status", local, None, None).await;
    assert_eq!(code, StatusCode::OK);
    let info: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["vaults"][0]["live_files"], 0);
    assert_eq!(info["vaults"][0]["seq"], 0);
    assert_eq!(info["vaults"][0]["devices"], json!([]));
    assert_eq!(info["vault_directory"], json!(dir));

    let (code, body) = web_request(&app, "/api/devices", local, origin, Some(&device)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let response: Value = serde_json::from_str(&body).unwrap();
    assert!(response["qr_svg"].as_str().unwrap().contains("<svg"));
    let token = parse_import(response["import_uri"].as_str().unwrap());
    assert_eq!(token.device, "<phone>");
    assert_eq!(sync_info(&sync_api, &token.token).await, StatusCode::OK);

    let (_, body) = web_request(&app, "/api/status", local, None, None).await;
    let info: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["vaults"][0]["devices"], json!(["<phone>"]));
    assert!(!body.contains(&token.token));
    assert_eq!(
        web_request(
            &app,
            "/api/devices/revoke",
            local,
            Some(("referer", "http://127.0.0.1:8788/")),
            Some(&device)
        )
        .await
        .0,
        StatusCode::OK,
    );
    assert_eq!(
        sync_info(&sync_api, &token.token).await,
        StatusCode::UNAUTHORIZED
    );

    let vault =
        json!({ "id": "work", "path": dir.join("work"), "max_file_size_bytes": 5 * 1024 * 1024 });
    let (code, body) = web_request(&app, "/api/vaults", local, origin, Some(&vault)).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.contains("Restarting PlainSync"));
    assert_eq!(
        *restart_rx.borrow(),
        Some(plainsync::web_ui::Restart::Reload)
    );
    assert_eq!(
        Config::load(&path).unwrap().vaults["work"].max_file_size_bytes,
        5 * 1024 * 1024
    );
    let (_, body) = web_request(&app, "/api/status", local, None, None).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["vaults"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn web_ui_edits_and_removes_vault_settings_without_touching_files_or_history() {
    let dir = tempfile::tempdir().unwrap();
    let notes = dir.path().join("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("keep.md"), "keep").unwrap();
    let path = dir.path().join("config.toml");
    let table = format!(
        "id = 'notes'\npath = {}\nmax_file_size_bytes = 9000\n",
        toml::Value::String(notes.to_string_lossy().into_owned())
    );
    let escaped_notes = toml::Value::String(notes.to_string_lossy().into_owned());
    for vaults in [
        format!("[[vaults]]\n{table}"),
        format!(
            "vaults = [{{ id = 'notes', path = {escaped_notes}, max_file_size_bytes = 9000 }}]"
        ),
    ] {
        fs::write(
            &path,
            format!(
                "# keep this comment\ndb_path = '{}'\n{vaults}",
                dir.path().join("db").display()
            ),
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let db = Arc::new(Database::open(&config.db_path).unwrap());
        let before = db.ensure_vault("notes").unwrap();
        let state = Arc::new(AppState::new(config, db.clone()).unwrap());
        let (restart_tx, restart_rx) = tokio::sync::watch::channel(None);
        let app = plainsync::web_ui::router(state, path.clone(), None, false, restart_tx);
        let local = "127.0.0.1:8788";
        let origin = Some(("origin", "http://127.0.0.1:8788"));
        let id = json!({"id": "notes"});
        let (code, body) =
            web_request(&app, "/api/vaults/settings", local, origin, Some(&id)).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["max_file_size_bytes"],
            9000
        );

        let settings = json!({"id": "notes", "settings": {"max_file_size_bytes": null, "trash_ttl_days": 0, "ignore": ["*.bak"]}});
        let (code, body) =
            web_request(&app, "/api/vaults/edit", local, origin, Some(&settings)).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.vaults["notes"].max_file_size_bytes,
            config.max_file_size_bytes
        );
        assert_eq!(config.vaults["notes"].trash_ttl_days, 0);
        assert!(config.vaults["notes"].ignore.is_ignored("old.bak"));
        assert_eq!(
            config.vaults["notes"].root,
            fs::canonicalize(&notes).unwrap()
        );
        assert_eq!(
            *restart_rx.borrow(),
            Some(plainsync::web_ui::Restart::Reload)
        );
        assert_eq!(
            web_request(
                &app,
                "/api/vaults/remove",
                local,
                Some(("origin", "http://evil.example")),
                Some(&id)
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (code, body) = web_request(&app, "/api/vaults/remove", local, origin, Some(&id)).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert!(Config::load(&path).unwrap().vaults.is_empty());
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .starts_with("# keep this comment")
        );
        assert!(notes.join("keep.md").is_file());
        assert_eq!(
            db.vault_info("notes").unwrap().vault_uuid,
            before.vault_uuid
        );
    }
}

#[tokio::test]
async fn web_ui_checks_the_log_before_scheduling_a_background_handoff() {
    use plainsync::web_ui::Restart;

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    success(cli(dir.path(), &["init"]).output().unwrap());
    let config = Config::load(&config_path).unwrap();
    let db = Arc::new(Database::open(&dir.path().join("plainsync.db")).unwrap());
    let state = Arc::new(AppState::new(config, db).unwrap());
    let (restart_tx, restart_rx) = tokio::sync::watch::channel(None);
    let app = plainsync::web_ui::router(state, config_path, None, true, restart_tx);
    let local = "127.0.0.1:8788";
    let origin = Some(("origin", "http://127.0.0.1:8788"));
    let log = dir.path().join("plainsync.log");
    fs::create_dir(&log).unwrap();
    let body = json!({});
    let (code, _) = web_request(&app, "/api/background", local, origin, Some(&body)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(*restart_rx.borrow(), None);
    fs::remove_dir(&log).unwrap();
    let (code, response) = web_request(&app, "/api/background", local, origin, Some(&body)).await;
    assert_eq!(code, StatusCode::OK, "{response}");
    assert!(log.is_file());
    assert_eq!(*restart_rx.borrow(), Some(Restart::Background));
    let (code, response) = web_request(&app, "/api/reload", local, origin, Some(&body)).await;
    assert_eq!(code, StatusCode::OK, "{response}");
    assert_eq!(*restart_rx.borrow(), Some(Restart::Background));
}
