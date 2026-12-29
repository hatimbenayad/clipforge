use anyhow::{anyhow, Context, Result};
use global_hotkey::hotkey::{Code, HotKey, Modifiers};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Runtime directory and file locations under `%LOCALAPPDATA%\clipforge`.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub db_path: PathBuf,
    pub images_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(|p| PathBuf::from(p).join("AppData").join("Local"))
            })
            .ok_or_else(|| anyhow!("Unable to resolve LOCALAPPDATA directory"))?;
        Ok(Self::with_base_dir(base.join("clipforge")))
    }

    pub fn with_base_dir(data_dir: PathBuf) -> Self {
        let config_path = data_dir.join("config.toml");
        let db_path = data_dir.join("history.db");
        let images_dir = data_dir.join("images");
        Self {
            data_dir,
            config_path,
            db_path,
            images_dir,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("Failed to create data dir {}", self.data_dir.display()))?;
        fs::create_dir_all(&self.images_dir).with_context(|| {
            format!("Failed to create images dir {}", self.images_dir.display())
        })?;
        Ok(())
    }
}

/// User configuration persisted in `%LOCALAPPDATA%\clipforge\config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_hotkey")]
    pub hotkey: String,

    #[serde(default = "default_secret_ttl_minutes")]
    pub secret_ttl_minutes: u64,

    #[serde(default = "default_keep_redacted_after_expire")]
    pub keep_redacted_after_expire: bool,

    #[serde(default = "default_max_history_items")]
    pub max_history_items: usize,

    #[serde(default = "default_enable_ocr")]
    pub enable_ocr: bool,

    #[serde(default = "default_paste_delay_ms")]
    pub paste_delay_ms: u64,

    #[serde(default = "default_ignored_apps")]
    pub ignored_apps: Vec<String>,
}

fn default_hotkey() -> String {
    "Alt+V".to_string()
}

fn default_secret_ttl_minutes() -> u64 {
    15
}

fn default_keep_redacted_after_expire() -> bool {
    true
}

fn default_max_history_items() -> usize {
    1000
}

fn default_enable_ocr() -> bool {
    true
}

fn default_paste_delay_ms() -> u64 {
    45
}

fn default_ignored_apps() -> Vec<String> {
    vec![
        "1password.exe".to_string(),
        "keepass.exe".to_string(),
        "keepassxc.exe".to_string(),
        "bitwarden.exe".to_string(),
    ]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hotkey: default_hotkey(),
            secret_ttl_minutes: default_secret_ttl_minutes(),
            keep_redacted_after_expire: default_keep_redacted_after_expire(),
            max_history_items: default_max_history_items(),
            enable_ocr: default_enable_ocr(),
            paste_delay_ms: default_paste_delay_ms(),
            ignored_apps: default_ignored_apps(),
        }
    }
}

impl Config {
    pub fn load_or_create(paths: &AppPaths) -> Result<Self> {
        paths.ensure_dirs()?;
        if !paths.config_path.exists() {
            let cfg = Self::default();
            let serialized =
                toml::to_string_pretty(&cfg).context("Failed to serialize default config.toml")?;
            let header = "# clipforge configuration — 100% local, zero telemetry\n\n";
            fs::write(&paths.config_path, format!("{header}{serialized}")).with_context(|| {
                format!(
                    "Failed to write default config to {}",
                    paths.config_path.display()
                )
            })?;
            return Ok(cfg);
        }

        let raw = fs::read_to_string(&paths.config_path).with_context(|| {
            format!("Failed to read config file {}", paths.config_path.display())
        })?;
        let cfg: Self = toml::from_str(&raw).with_context(|| {
            format!(
                "Failed to parse TOML config at {}",
                paths.config_path.display()
            )
        })?;
        Ok(cfg)
    }

    pub fn is_app_ignored(&self, process_name: &str) -> bool {
        let base = Path::new(process_name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(process_name);
        self.ignored_apps
            .iter()
            .any(|ignored| ignored.eq_ignore_ascii_case(base))
    }

    pub fn parsed_hotkey(&self) -> Result<HotKey> {
        parse_hotkey(&self.hotkey)
    }
}

/// Parses a human-readable hotkey string such as `"Alt+V"` or `"Ctrl+Shift+V"`.
pub fn parse_hotkey(spec: &str) -> Result<HotKey> {
    let mut mods = Modifiers::empty();
    let mut key_code: Option<Code> = None;

    for raw_part in spec.split('+') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        match part.to_ascii_lowercase().as_str() {
            "alt" => mods |= Modifiers::ALT,
            "ctrl" | "control" => mods |= Modifiers::CONTROL,
            "shift" => mods |= Modifiers::SHIFT,
            "win" | "super" | "meta" => mods |= Modifiers::SUPER,
            other => {
                if key_code.is_some() {
                    return Err(anyhow!("Multiple primary keys in hotkey spec: '{spec}'"));
                }
                key_code = Some(parse_key_code(other)?);
            }
        }
    }

    let code = key_code.ok_or_else(|| anyhow!("Missing primary key in hotkey spec: '{spec}'"))?;
    let mods_opt = if mods.is_empty() { None } else { Some(mods) };
    Ok(HotKey::new(mods_opt, code))
}

fn parse_key_code(token: &str) -> Result<Code> {
    let code = match token {
        "a" => Code::KeyA,
        "b" => Code::KeyB,
        "c" => Code::KeyC,
        "d" => Code::KeyD,
        "e" => Code::KeyE,
        "f" => Code::KeyF,
        "g" => Code::KeyG,
        "h" => Code::KeyH,
        "i" => Code::KeyI,
        "j" => Code::KeyJ,
        "k" => Code::KeyK,
        "l" => Code::KeyL,
        "m" => Code::KeyM,
        "n" => Code::KeyN,
        "o" => Code::KeyO,
        "p" => Code::KeyP,
        "q" => Code::KeyQ,
        "r" => Code::KeyR,
        "s" => Code::KeyS,
        "t" => Code::KeyT,
        "u" => Code::KeyU,
        "v" => Code::KeyV,
        "w" => Code::KeyW,
        "x" => Code::KeyX,
        "y" => Code::KeyY,
        "z" => Code::KeyZ,
        "0" => Code::Digit0,
        "1" => Code::Digit1,
        "2" => Code::Digit2,
        "3" => Code::Digit3,
        "4" => Code::Digit4,
        "5" => Code::Digit5,
        "6" => Code::Digit6,
        "7" => Code::Digit7,
        "8" => Code::Digit8,
        "9" => Code::Digit9,
        "f1" => Code::F1,
        "f2" => Code::F2,
        "f3" => Code::F3,
        "f4" => Code::F4,
        "f5" => Code::F5,
        "f6" => Code::F6,
        "f7" => Code::F7,
        "f8" => Code::F8,
        "f9" => Code::F9,
        "f10" => Code::F10,
        "f11" => Code::F11,
        "f12" => Code::F12,
        "space" => Code::Space,
        "insert" | "ins" => Code::Insert,
        "home" => Code::Home,
        "end" => Code::End,
        "backquote" | "`" => Code::Backquote,
        _ => return Err(anyhow!("Unsupported hotkey key: '{token}'")),
    };
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_ignores_password_managers_case_insensitively() {
        let cfg = Config::default();
        assert!(cfg.is_app_ignored("1Password.exe"));
        assert!(cfg.is_app_ignored("C:\\Program Files\\KeePassXC\\KeePassXC.exe"));
        assert!(cfg.is_app_ignored("BITWARDEN.EXE"));
        assert!(!cfg.is_app_ignored("code.exe"));
    }

    #[test]
    fn parses_standard_hotkeys() {
        let hk = parse_hotkey("Alt+V").expect("Alt+V should parse");
        assert_eq!(hk, HotKey::new(Some(Modifiers::ALT), Code::KeyV));

        let hk2 = parse_hotkey("Ctrl+Shift+C").expect("Ctrl+Shift+C should parse");
        assert_eq!(
            hk2,
            HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::KeyC)
        );

        assert!(parse_hotkey("Alt+").is_err());
        assert!(parse_hotkey("Alt+UnknownKey").is_err());
    }

    #[test]
    fn loads_and_creates_config_file() {
        let unique = std::env::temp_dir().join(format!(
            "clipforge_cfg_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = AppPaths::with_base_dir(unique.clone());
        let cfg = Config::load_or_create(&paths).expect("create config");
        assert_eq!(cfg.hotkey, "Alt+V");
        assert!(paths.config_path.exists());

        let reloaded = Config::load_or_create(&paths).expect("reload config");
        assert_eq!(reloaded.secret_ttl_minutes, 15);
        let _ = fs::remove_dir_all(&unique);
    }
}
