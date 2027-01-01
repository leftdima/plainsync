# PlainSync Server

Lightweight self-hosted sync server for Obsidian vaults and other folders stored directly as plain files on disk.

- **Direct folder truth:** notes and attachments stay ordinary files on disk so scripts, editors, and backups work directly on the vault folder.
- **Short REST API (`/api/v1/`):** built for mobile sleep/wake reliability and Cloudflare Tunnel's 100-second timeout.
- **Compact multi-arch Docker image:** `linux/amd64` and `linux/arm64` (4K and 16K memory page compatible, e.g. Raspberry Pi 4/5 and Asahi Linux), distroless runtime, bundled SQLite WAL.
- **Obsidian client plugin:** [PlainSync for Obsidian](https://github.com/leftdima/plainsync-obsidian) (desktop & mobile).
- Sync music, photos, documents, and other folders on Android with [PlainSync for Android](https://github.com/leftdima/plainsync-android).

> **Back up your vault first:** before pointing PlainSync at an existing Obsidian vault folder for the first time, make a complete backup copy of your vault.

## Quick start for native binaries

Download the binary for your platform and verify its SHA-256 against `SHA256SUMS` from the same release. Linux x86-64 and ARM64 builds use glibc (Debian 12 or a compatible distribution). Windows x86-64 and macOS ARM64 binaries are attached when the release runner has the corresponding toolchain. On Linux or macOS, make the downloaded file executable before running it. [GitHub Releases](https://github.com/leftdima/plainsync/releases)

### Windows double-click setup

1. Put the executable in a folder you can write to, outside the folder you want to sync. Double-click it. On Linux or macOS, run it without arguments for the same setup.
2. On first launch, PlainSync creates `config.toml` and `plainsync.db` next to the executable. The sync API listens on port `8787` on your network and the browser opens the local administration page at `http://127.0.0.1:8788`.
3. Under **Add a vault**, choose the existing folder you want to sync. The directory field starts with the executable’s folder as a starting point. Leave **Max file size (MB)** empty to inherit the server setting, or enter a limit in MiB. Click **Save and restart**, then register a device and scan its QR code.
4. On Windows, enable **Start with Windows** to run PlainSync in the background when you sign in. The setting applies to your Windows account and requires no administrator rights.

```powershell
.\plainsync.exe autostart on --config "C:\My PlainSync\config.toml"
.\plainsync.exe autostart status
.\plainsync.exe autostart off
```

Use `serve --background --config PATH` to start in the background immediately on Windows. Background processes resolve relative paths from the configuration folder and append to `plainsync.log` there. When starting in the background, use absolute paths in an existing configuration if you previously ran it from a different working directory.

Use **Keep running in the background** on the local administration page to switch an already running Windows server to background mode. It keeps the current configuration and working directory. After the page confirms the switch, you can close the console. **Start with Windows** controls startup at the next sign-in.

### Command-line setup

Run these commands from the directory where you want to keep `config.toml` and the SQLite database. Use the downloaded executable's filename or place it on your PATH as `plainsync` (`plainsync.exe` on Windows).

```sh
plainsync init --web-ui-addr 127.0.0.1:8788
plainsync vault add main "/path/to/your/vault"
plainsync vault list
plainsync serve
```

- `init` defaults to `./config.toml`, API address `0.0.0.0:8787`, and DB path `./plainsync.db`. Use `--force` to replace an existing config.
- `vault add` takes an existing directory. It can create the config on first use and accepts `--max-mb` (MiB), `--trash-days`, and repeatable `--ignore` overrides. Restart the server after adding a vault.
- You can omit `--web-ui-addr` to leave the administration page disabled when starting with `serve`. When enabled, open `http://127.0.0.1:8788` on the server host. Keep this port local and point reverse proxies or tunnels at the sync API port.
- The administration page issues and revokes device tokens and lets you add, edit, and remove vaults. Edit settings to set a vault’s file size limit, trash retention, or extra ignore patterns. A vault’s ID and folder path identify its existing sync history and are fixed in the editor. Removing a vault preserves its files and history. Use **Reload configuration** to apply manual TOML edits. PlainSync validates the file and restarts to apply changes.
- From another terminal, run `plainsync token new --vault main --device phone --local-url auto --qr`. The import URI is printed on stdout and the QR code on stderr. The detected LAN IPv4 address uses the API port. Phones need an API listener that is reachable over the LAN.
- Run `plainsync self-update --check` to check for a newer version and `plainsync self-update` to verify and install it. Restart a running server to use the new executable. Docker installations update through Docker Compose.

## Quick start with Docker Compose

1. Copy the example config and compose files:
   ```bash
   cp config.example.toml config.toml
   cp docker-compose.example.yml docker-compose.yml
   mkdir -p data
   ```

2. Edit `config.toml`:
   - Set `listen_addr = "0.0.0.0:8787"` and `db_path = "/data/plainsync.db"`.
   - Point `[[vaults]]` `path` to `/vaults/main`.

3. Edit `docker-compose.yml`:
   - Set `image:` to your GHCR image (or uncomment `build:` to build locally).
   - Set `user: "<uid>:<gid>"` to the owner of your vault folder (`id -u`:`id -g`) and make sure `./data` is writable by that UID:GID.
   - Update `/path/to/your/vault:/vaults/main`.

4. Start the server and wait for its healthcheck:
   ```bash
   docker compose up -d --wait
   ```

5. Register a device and copy the printed import URI into the Obsidian plugin:
   ```bash
   docker compose exec -T plainsync /usr/local/bin/plainsync token new \
     --vault main \
     --device my-laptop \
     --server-url https://sync.example.com \
     --local-url http://192.168.1.10:8787
   ```

## Security model

- **Encryption in transit:** PlainSync serves plain HTTP on localhost/LAN; expose it over **HTTPS** using a reverse proxy (Caddy, Nginx, Traefik) or Cloudflare Tunnel.
- **Plain files on disk (no E2EE):** vaults are intentionally stored unencrypted on disk without end-to-end encryption so local tools and agents can read and edit `.md` files directly. Run PlainSync only on a server, Raspberry Pi, or NAS that you control and trust.
- **Device authentication:** PlainSync stores only SHA-256 hashes of device tokens in SQLite. Tokens are verified in constant time with rate limiting on `401` responses, and each token is scoped to one `vault_id`.
- **Trash & safety fuses:** overwritten and deleted files are saved to `.sync-trash/` when `trash_ttl_days > 0` (setting `trash_ttl_days = 0` globally or per vault disables `.sync-trash/` copies while keeping atomic rollback). Empty-root and mass-delete fuses block accidental bulk tombstones; confirm intentional bulk deletions with:
  ```bash
  docker compose exec plainsync /usr/local/bin/plainsync rescan --vault main --allow-mass-delete
  ```

## Add or revoke device tokens

`token new` and `token revoke` update the SQLite database directly and work on any OS (Docker, Linux, macOS, Windows), whether `plainsync serve` is running or stopped. A running server detects token changes in SQLite automatically on the next authenticated request—no signals or restarts needed. Include `plainsync.db` in backups to retain registered devices.

To revoke a device token, run:
```bash
docker compose exec -T plainsync /usr/local/bin/plainsync token revoke --vault main --device my-laptop
```

To replace a token, revoke it first, then run `token new` again. Updating device tokens leaves active transfers running. Server settings in TOML take effect on restart.

## Storage warning: do NOT put SQLite on NFS/SMB

Mount `/data` (`db_path`) strictly on a **local filesystem** (ext4, xfs, apfs, btrfs, local Docker volume). Do **not** place the SQLite WAL database on NFS, SMB/CIFS, sshfs, or other network filesystems—network file locking breaks WAL consistency and can corrupt metadata.

One running server can manage multiple vaults. Its SQLite database stores their indexes, deletion history, and device registrations separately by vault ID. PlainSync holds an exclusive lock on `<db_path>.lock` while serving. A second launch with the same database exits successfully and opens the local administration page if configured. For independent servers, use separate databases, vault folders, and listening ports. On Windows, **Start with Windows** registers one server per user.

## Cloudflare Tunnel / WAF note

The default maximum file size is **90 MiB** (94,371,840 bytes), leaving room under Cloudflare’s **100 MB per request** upload limit on Free and Pro plans. Use `max_file_size_bytes` globally or per vault to set a different limit. [Cloudflare upload limits](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/#upload-limits)

If you route PlainSync through Cloudflare Tunnel or Cloudflare Proxy, Managed WAF / OWASP rules can falsely trigger `403 Forbidden` on Markdown notes containing code snippets, SQL, HTML, or special characters in `?path=`.

Add a **WAF Custom Rule** in Cloudflare:
- **When:** `Hostname equals sync.example.com` and `URI Path starts with /api/v1/`
- **Then:** **Skip** → *All managed rulesets* (and *Super Bot Fight Mode* if enabled).

## Runtime tuning

If `--config` and `PLAINSYNC_CONFIG` are omitted, PlainSync checks `./config.toml` and then `<exe_dir>/config.toml`.

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `PLAINSYNC_CONFIG` | auto-discovered | Path to TOML config file (overridden by `--config`). |
| `TOKIO_WORKER_THREADS` | `2` | Tokio async worker threads (must be `>= 1`). |
| `PLAINSYNC_MAX_BLOCKING_THREADS` | `4` (or `max_blocking_threads` in TOML) | Tokio blocking thread pool limit (`>= 1`; e.g. `4` on Pi, `16`–`32` on desktop/NVMe). |
| `MALLOC_ARENA_MAX` | `2` | Limits glibc malloc arenas to keep RSS low. |
| `RUST_LOG` | `plainsync=info` | Tracing log filter. |

## Plugin compatibility & other sync tools

- **Disable other sync engines on the same vault:** do not run Self-hosted LiveSync, Remotely Save, Obsidian Sync, Syncthing, iCloud Drive, OneDrive, Dropbox, Google Drive, or automatic `Obsidian Git` sync alongside PlainSync. Running two sync engines on the same folder causes duplicate conflict copies or unintended deletions. (Server-side Git backups are safe because `.git/` is ignored.)
- **Built-in ignores:** `.obsidian/`, `.git/`, `.trash/`, `.sync-trash/`, `.DS_Store`, `Thumbs.db`, `desktop.ini`, `.nomedia`, `.Spotlight-V100/`, `.Trashes/`, `.fseventsd/`, `.stfolder`, `.stversions/`, `._*`, `~$*`, `*.icloud`, `*.swp`, `*.tmp`, `*.crdownload`, `*.part`, `*~`, `.#*`.
- **Compatible Obsidian plugins:** Excalidraw, Canvas, Bases, Dataview, Templater, Kanban, Tasks, Omnisearch, Make.md, Copilot work out of the box. For plugins that store local vector/index caches in the vault root outside `.obsidian/` (such as **Smart Connections**), add their folder (e.g. `.smart-env/`) to `ignore` in `config.toml` and the plugin's Ignore patterns.

## Version compatibility

PlainSync clients check `protocol_version` on `/api/v1/info`. You can update the server and clients independently within the ranges below.

| Server (`plainsync`) | Client | Protocol | Notes |
| --- | --- | --- | --- |
| `0.1.x` – `0.6.x` | PlainSync for Obsidian `0.1.x` – `0.3.x` | `v1` (`/api/v1/`) | Plugin `0.3.2+` recommended. Server `0.6.x` adds double-click setup and Windows sign-in startup. |
| `0.3.x` – `0.6.x` | PlainSync for Android `0.1.x` | `v1` (`/api/v1/`) | Server `0.4.x+` recommended for resumable downloads via HTTP `Range` and QR setup. |

See [CHANGELOG.md](CHANGELOG.md) for what changed in each release.

## License

MIT — see [LICENSE](LICENSE).
