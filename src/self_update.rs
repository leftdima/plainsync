use std::fs;
use std::io::Write;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::time::Duration;

use semver::Version;
use serde::Deserialize;
use tempfile::NamedTempFile;

use crate::token::{decode_sha256_hex, sha256_bytes};

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

fn version(tag: &str) -> Result<Version, String> {
    let value = tag.strip_prefix("server/").unwrap_or(tag);
    Version::parse(value.strip_prefix('v').unwrap_or(value))
        .map_err(|e| format!("invalid server version {tag:?}: {e}"))
}

fn asset_name(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("plainsync-linux-amd64"),
        ("linux", "aarch64") => Ok("plainsync-linux-arm64"),
        ("macos", "aarch64") => Ok("plainsync-macos-arm64"),
        ("windows", "x86_64") => Ok("plainsync-windows-x86_64.exe"),
        _ => Err(format!("native updates are unavailable for {os}/{arch}")),
    }
}

fn verify_checksum(sums: &str, asset: &str, data: &[u8]) -> Result<(), String> {
    let mut expected = None;
    for line in sums.lines() {
        if let Some((hash, filename)) = line.split_once(char::is_whitespace) {
            let filename = filename.trim_start();
            if filename.strip_prefix('*').unwrap_or(filename) == asset {
                if expected.is_some() {
                    return Err(format!("duplicate SHA256SUMS entry for {asset}"));
                }
                expected = Some(decode_sha256_hex(hash)?);
            }
        }
    }
    let expected = expected.ok_or_else(|| format!("SHA256SUMS has no entry for {asset}"))?;
    if sha256_bytes(data) != expected {
        return Err(format!("SHA-256 mismatch for {asset}"));
    }
    Ok(())
}

fn require_native(os: &str, docker_marker: &Path) -> Result<(), String> {
    if os == "linux" && docker_marker.exists() {
        return Err(
            "update the Docker container with docker compose pull and docker compose up -d".into(),
        );
    }
    Ok(())
}

pub fn run(repo: &str, check: bool) -> Result<(), String> {
    require_native(std::env::consts::OS, Path::new("/.dockerenv"))?;
    let valid_component = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if !repo
        .split_once('/')
        .is_some_and(|(owner, name)| valid_component(owner) && valid_component(name))
    {
        return Err("--repo must be a GitHub owner/repository".into());
    }
    // Keep the updater portable with ring on the existing native and cross toolchains.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent(concat!("plainsync/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let release = latest_release(&agent, repo)?;
    let latest = version(&release.tag_name)?;
    let current = version(env!("CARGO_PKG_VERSION"))?;
    if latest.cmp_precedence(&current).is_le() {
        println!("PlainSync {current} is up to date (latest release: {latest}).");
        return Ok(());
    }
    if check {
        println!("PlainSync {latest} is available (installed: {current}).");
        return Ok(());
    }

    let name = asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let sums_url = asset_url(&release, "SHA256SUMS")?;
    let binary_url = asset_url(&release, name)?;
    let sums = download(&agent, sums_url, 64 * 1024)?;
    let sums = std::str::from_utf8(&sums).map_err(|e| format!("invalid SHA256SUMS: {e}"))?;
    let binary = download(&agent, binary_url, 64 * 1024 * 1024)?;
    verify_checksum(sums, name, &binary)?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this executable: {e}"))?;
    install(&exe, &binary).map_err(|e| format!("cannot update {}: {e}", exe.display()))?;
    println!("Updated PlainSync {current} to {latest}. Restart any running server to use it.");
    Ok(())
}

fn latest_release(agent: &ureq::Agent, repo: &str) -> Result<Release, String> {
    let releases_url = format!("https://api.github.com/repos/{repo}/releases");
    let mut page = 1;
    loop {
        let mut response = agent
            .get(format!("{releases_url}?per_page=100&page={page}"))
            .header("Accept", "application/vnd.github+json")
            .call()
            .map_err(|e| format!("cannot query GitHub Releases: {e}"))?;
        let next_page = response
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("rel=\"next\""));
        let releases: Vec<Release> = response
            .body_mut()
            .read_json()
            .map_err(|e| format!("invalid GitHub Releases response: {e}"))?;
        if let Some(release) = releases.into_iter().find(|r| {
            !r.draft
                && !r.prerelease
                && r.tag_name.starts_with("server/v")
                && version(&r.tag_name).is_ok()
        }) {
            return Ok(release);
        }
        if !next_page {
            break;
        }
        page += 1;
    }

    agent
        .get(format!("{releases_url}/latest"))
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("cannot query the latest GitHub release: {e}"))?
        .body_mut()
        .read_json()
        .map_err(|e| format!("invalid GitHub release response: {e}"))
}

fn asset_url<'a>(release: &'a Release, name: &str) -> Result<&'a str, String> {
    let url = release
        .assets
        .iter()
        .find(|asset| asset.name == name)
        .ok_or_else(|| format!("release {} has no {name} asset", release.tag_name))?
        .browser_download_url
        .as_str();
    if !url.starts_with("https://github.com/") {
        return Err(format!("invalid GitHub download URL for {name}"));
    }
    Ok(url)
}

fn download(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, String> {
    agent
        .get(url)
        .call()
        .map_err(|e| format!("cannot download {url}: {e}"))?
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| format!("cannot read download {url}: {e}"))
}

fn install(exe: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = exe.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    temp.as_file().sync_all()?;

    #[cfg(not(windows))]
    temp.persist(exe)?;

    #[cfg(windows)]
    {
        let old = old_executable(exe);
        if old.try_exists()? {
            return Err(std::io::Error::other(format!(
                "{} is still present; stop the previous PlainSync process before updating",
                old.display()
            )));
        }
        fs::rename(exe, &old)?;
        if let Err(error) = temp.persist_noclobber(exe) {
            if let Err(rollback) = fs::rename(&old, exe) {
                return Err(std::io::Error::other(format!(
                    "{error}; failed to restore {}: {rollback}",
                    old.display()
                )));
            }
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn old_executable(exe: &Path) -> PathBuf {
    let mut old = exe.as_os_str().to_os_string();
    old.push(".old");
    PathBuf::from(old)
}

#[cfg(windows)]
pub fn cleanup_old_executable() {
    if let Ok(exe) = std::env::current_exe()
        && exe
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        // Windows can still have the previous executable open.
        let _ = fs::remove_file(old_executable(&exe));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::hex_encode;

    #[test]
    fn compares_release_versions_as_semver() {
        assert!(version("server/v0.10.0").unwrap() > version("v0.9.9").unwrap());
        assert!(version("v1.0.0").unwrap() > version("1.0.0-rc.1").unwrap());
        assert_eq!(
            version("v1.2.3+build")
                .unwrap()
                .cmp_precedence(&version("1.2.3").unwrap()),
            std::cmp::Ordering::Equal,
        );
        assert!(version("server/v1.2").is_err());
    }

    #[test]
    fn maps_only_the_published_platforms() {
        assert_eq!(
            asset_name("linux", "x86_64").unwrap(),
            "plainsync-linux-amd64"
        );
        assert_eq!(
            asset_name("linux", "aarch64").unwrap(),
            "plainsync-linux-arm64"
        );
        assert_eq!(
            asset_name("macos", "aarch64").unwrap(),
            "plainsync-macos-arm64"
        );
        assert_eq!(
            asset_name("windows", "x86_64").unwrap(),
            "plainsync-windows-x86_64.exe"
        );
        assert!(asset_name("macos", "x86_64").is_err());
    }

    #[test]
    fn verifies_the_exact_asset_and_rejects_bad_checksums() {
        let hash = hex_encode(&sha256_bytes(b"binary"));
        let sums = format!("{hash}  other\r\n{hash} *asset\r\n");
        assert!(verify_checksum(&sums, "asset", b"binary").is_ok());
        assert!(
            verify_checksum(&sums, "asset", b"corrupt")
                .unwrap_err()
                .contains("mismatch")
        );
        assert!(verify_checksum(&sums, "missing", b"binary").is_err());
        assert!(verify_checksum("bad  asset", "asset", b"binary").is_err());
        assert!(verify_checksum(&(sums.clone() + &sums), "asset", b"binary").is_err());
    }

    #[test]
    fn docker_marker_rejects_updates_on_linux() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(".dockerenv");
        assert!(require_native("linux", &marker).is_ok());
        fs::write(&marker, "").unwrap();
        assert!(
            require_native("linux", &marker)
                .unwrap_err()
                .contains("docker compose")
        );
        assert!(require_native("windows", &marker).is_ok());
    }
}
