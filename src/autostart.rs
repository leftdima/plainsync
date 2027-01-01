use std::fs::File;
use std::path::Path;

pub fn open_background_log(config: &Path) -> Result<File, String> {
    let directory = config.parent().ok_or("config has no parent directory")?;
    let path = directory.join("plainsync.log");
    File::options()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))
}

pub fn configure(enabled: Option<bool>, config_path: &Path) -> Result<bool, String> {
    #[cfg(windows)]
    {
        windows::configure(enabled, config_path)
    }
    #[cfg(not(windows))]
    {
        let _ = (enabled, config_path);
        Err("autostart is supported on Windows only".into())
    }
}

#[cfg(any(windows, test))]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(any(windows, test))]
const VALUE: &str = "PlainSync";

#[cfg(any(windows, test))]
fn enable_args(exe: &Path, config: &Path) -> [String; 9] {
    let data = format!(
        "\"{}\" serve --background --config \"{}\"",
        exe.display(),
        config.display()
    );
    [
        "add".into(),
        RUN_KEY.into(),
        "/v".into(),
        VALUE.into(),
        "/t".into(),
        "REG_SZ".into(),
        "/d".into(),
        data,
        "/f".into(),
    ]
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Output};

    pub(super) fn configure(enabled: Option<bool>, config: &Path) -> Result<bool, String> {
        match enabled {
            Some(true) => {
                let exe = std::env::current_exe().map_err(|e| format!("executable path: {e}"))?;
                let config =
                    std::path::absolute(config).map_err(|e| format!("config path: {e}"))?;
                let metadata = std::fs::metadata(&config)
                    .map_err(|e| format!("config file {}: {e}", config.display()))?;
                if !metadata.is_file() {
                    return Err(format!("config path is not a file: {}", config.display()));
                }
                check(reg(&enable_args(&exe, &config))?)?;
                Ok(true)
            }
            Some(false) => {
                if status()? {
                    check(reg(&["delete", RUN_KEY, "/v", VALUE, "/f"])?)?;
                }
                Ok(false)
            }
            None => status(),
        }
    }

    fn status() -> Result<bool, String> {
        if reg(&["query", RUN_KEY, "/v", VALUE])?.status.success() {
            return Ok(true);
        }
        let output = reg(&["query", RUN_KEY])?;
        if output.status.success() {
            return Ok(false);
        }
        // A fresh user profile can have no Run key. Keep access errors visible.
        let parent = RUN_KEY.rsplit_once('\\').unwrap().0;
        let output_parent = check(reg(&["query", parent])?)?;
        let full_key = RUN_KEY.replacen("HKCU", "HKEY_CURRENT_USER", 1);
        if String::from_utf8_lossy(&output_parent.stdout)
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case(&full_key))
        {
            check(output)?;
        }
        Ok(false)
    }

    fn reg(args: &[impl AsRef<std::ffi::OsStr>]) -> Result<Output, String> {
        Command::new("reg.exe")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .args(args)
            .output()
            .map_err(|e| format!("failed to run reg.exe: {e}"))
    }

    fn check(output: Output) -> Result<Output, String> {
        if output.status.success() {
            Ok(output)
        } else {
            Err(format!(
                "reg.exe {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_paths_in_a_single_registry_value() {
        let exe = Path::new(r"C:\Мои программы\plainsync.exe");
        let config = Path::new(r"D:\Мои настройки\config.toml");
        assert_eq!(
            enable_args(exe, config),
            [
                "add",
                RUN_KEY,
                "/v",
                VALUE,
                "/t",
                "REG_SZ",
                "/d",
                r#""C:\Мои программы\plainsync.exe" serve --background --config "D:\Мои настройки\config.toml""#,
                "/f",
            ]
        );
    }
}
