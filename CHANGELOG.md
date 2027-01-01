# Changelog

All notable changes to PlainSync Server are documented here in plain language.

## v0.6.1 — 2027-01-01

- Keep a running Windows server in the background from the local administration page. It logs to `plainsync.log` beside the configuration.
- Edit a vault’s file size limit, trash retention, and ignore patterns, or remove the vault while keeping its files.
- Reload a configuration edited by hand from the administration page. PlainSync checks it before restarting.

## v0.6.0 — 2027-01-01

- Double-click the Windows executable or run PlainSync without arguments to create a configuration and open the local administration page.
- Start PlainSync in the background at Windows sign-in. Enable or disable startup from the administration page or command line.
- Set a vault’s file size limit from the administration page and apply it with **Save and restart**.
- Opening PlainSync twice with the same database takes you to the running server when its administration page is enabled.
- Windows paths are easier to read in the administration page, and large files only generate one warning per path each time PlainSync runs.

## v0.4.2 — 2027-01-01

- Fixed a startup crash (`0xC0000005`) in the Windows x86_64 executable by building it with `llvm-mingw` (`x86_64-pc-windows-gnullvm` / UCRT) instead of legacy MinGW/GNU `ld`.

## v0.4.1 — 2027-01-01

- Added prebuilt Windows x86_64 executable (`plainsync-windows-x86_64.exe`) to GitHub Releases alongside Linux binaries and `SHA256SUMS`.

## v0.4.0 — 2026-12-31

- Create a server configuration and add or list vaults from the command line.
- Discover your LAN address automatically and share device setup with a QR code.
- Optionally manage vaults and devices from a local administration page.
- Check for updates and install them from GitHub Releases with SHA-256 verification. Native Linux binaries are included, with Windows and macOS builds included when the release runner supports them.

## v0.3.0 — 2026-12-31

- **Faster, lighter downloads:** files now stream straight from disk without creating temporary copies, and support HTTP `Range` requests for partial/resumable downloads.
- **Less disk churn on uploads:** duplicate retries and version conflicts are detected before creating temporary files on disk.
- **Cross-platform storage:** added Windows support alongside Linux and macOS.
- **Per-vault settings:** each `[[vaults]]` entry can now override `ignore`, `max_file_size_bytes`, and `trash_ttl_days` (setting `trash_ttl_days = 0` disables `.sync-trash/` copies while keeping atomic rollback).
- **Simpler token management & startup:** `token new` and `token revoke` take effect automatically on a running server via SQLite without signals or restarts, and `config.toml` is auto-discovered from the current folder or next to the binary if `--config` / `PLAINSYNC_CONFIG` is omitted.

## v0.2.0 — 2026-12-31

- **Expanded built-in ignores:** automatically skips common OS metadata (`desktop.ini`, `.Spotlight-V100/`, `.Trashes/`, `.fseventsd/`, `._*`), Office/browser temp files (`~$*`, `*.crdownload`, `*.part`), and Syncthing folders (`.stfolder`, `.stversions/`).
- **Documentation:** added plugin and third-party sync tool compatibility notes to the README.

## v0.1.1 — 2026-12-31

- **Android compatibility:** added `.nomedia` to built-in ignores so Android media markers are not synced across devices.

## v0.1.0 — 2026-12-31

- **Initial release:** lightweight self-hosted sync server for Obsidian vaults stored as ordinary plain files on disk, with multi-arch Docker images (`linux/amd64` and `linux/arm64`, 4K/16K page compatible).
- **Core features:** REST API `/api/v1/`, SQLite WAL index and device tokens, live disk watcher, long-poll `/api/v1/wait`, gzip-compressed change feeds, empty-root and mass-delete safeguards, and `.sync-trash/` recovery.
