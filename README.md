# clipforge

[![CI](https://github.com/hatimbenayad/clipforge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hatimbenayad/clipforge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-4E7FA8.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-13171D.svg)](#build--run)

> Sub-10MB native Rust Windows clipboard manager with offline screenshot OCR and automatic secret redaction.

`clipforge` replaces the sluggish `Win+V` menu for developers. It runs 100% locally with zero network calls and zero telemetry, listens to clipboard updates via native Win32 events (`WM_CLIPBOARDUPDATE` — zero CPU polling), extracts searchable text from copied screenshots via offline WinRT `Windows.Media.Ocr`, and **automatically detects and masks API keys, JWTs, `.env` secrets, connection strings, and private keys** before you accidentally paste them into a chat, LLM prompt, or screen share.

---

## Verified MVP Benchmarks (Windows x86_64 MSVC)

| Metric | Target | Measured |
|---|---|---|
| Release binary size (`--release`, LTO, stripped) | `< 10 MB` | **5.07 MB** |
| Idle resident RAM (minimized to tray) | `< 25 MB` | **8.66 MB** |
| Secret redactor latency | `< 1 ms` | **~7 µs** |
| Idle CPU polling | `0%` | **Event-driven Win32 (`HWND_MESSAGE`)** |

---

## Core Features

- **Zero-Polling Win32 Clipboard Listener (`src/clipboard.rs`):** Hidden message-only window (`HWND_MESSAGE`) using `AddClipboardFormatListener` for `CF_UNICODETEXT` and `CF_DIB` / `CF_DIBV5` screenshots, with SHA-256 consecutive deduplication and self-paste loop suppression.
- **Privacy Filter:** Automatically skips captures from password managers (`1password.exe`, `keepass.exe`, `keepassxc.exe`, `bitwarden.exe`) and honors Windows `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, and `Clipboard Viewer Ignore` clipboard formats.
- **Deterministic Secret Detector & Redactor (`src/redactor.rs`):** Sub-millisecond regex + Shannon entropy scanner detecting AWS, OpenAI, Anthropic, GitHub, Stripe, GCP, and Slack keys, JWTs, Bearer tokens, PEM private keys, database connection strings, `.env` assignments, and high-entropy secrets. Flagged clips default to **Paste Redacted** (`Enter`) with optional **Paste Raw** (`Shift+Enter`) and automatic raw-value TTL expiration (default 15 minutes).
- **Offline Native Screenshot OCR (`src/ocr.rs`):** Uses built-in WinRT `Windows.Media.Ocr` on a background worker thread to index copied screenshots for fuzzy search and flag screenshots containing visible secrets.
- **Local SQLite History + Fuzzy Search (`src/storage.rs`):** Bundled SQLite in WAL mode under `%LOCALAPPDATA%\clipforge\history.db`, paired with instant `nucleo-matcher` fuzzy ranking and SQL fallback for deep history.
- **Minimalist Native Palette & System Tray (`src/ui.rs`, `src/tray.rs`):** High-contrast dark `eframe`/`egui` borderless popup summoned globally via `Alt+V` (configurable) or system tray click.

---

## Build & Run

### Download Prebuilt Windows Binary (Fastest)

```powershell
irm https://github.com/hatimbenayad/clipforge/releases/latest/download/clipforge-v0.1.0-x86_64-pc-windows-msvc.zip -OutFile clipforge.zip
Expand-Archive clipforge.zip -DestinationPath "$env:LOCALAPPDATA\clipforge" -Force
```

### Build from Source

Requires Windows 10/11 and the Rust MSVC toolchain (`x86_64-pc-windows-msvc`).

```powershell
# Build stripped sub-10MB release executable
cargo build --release

# Run environment diagnostics (Windows OCR packs, hotkey, SQLite DB, redactor speed)
.\target\release\clipforge.exe doctor

# Start the background tray daemon + global hotkey listener (Alt+V)
.\target\release\clipforge.exe

# Or open the floating palette immediately on startup
.\target\release\clipforge.exe --open
```

### CLI Utilities

```powershell
# Redact secrets from stdin to stdout (ideal for piping .env files or logs)
Get-Content .env | .\target\release\clipforge.exe redact

# Emit structured JSON findings alongside redacted output
Get-Content .env | .\target\release\clipforge.exe redact --json

# Check local OCR, hotkey, DB health, and redaction latency
.\target\release\clipforge.exe doctor
```

---

## Keyboard Shortcuts (Palette Open)

| Key | Action |
|---|---|
| Type anywhere | Instant fuzzy search across text, OCR transcripts, source apps, and secret types |
| `Up` / `Down` | Navigate clips |
| `Enter` | Paste selected clip (**Redacted** by default for flagged secrets) |
| `Shift+Enter` | **Paste Raw** (explicit override; unavailable once secret TTL expires) |
| `Ctrl+P` | Pin / unpin selected clip |
| `Delete` | Delete selected clip (when search box is empty) |
| `Esc` | Dismiss palette without pasting |

---

## Configuration

Auto-created on first run at `%LOCALAPPDATA%\clipforge\config.toml`:

```toml
hotkey = "Alt+V"
secret_ttl_minutes = 15
keep_redacted_after_expire = true
max_history_items = 1000
enable_ocr = true
paste_delay_ms = 45
ignored_apps = [
    "1password.exe",
    "keepass.exe",
    "keepassxc.exe",
    "bitwarden.exe",
]
```

---

## Project Layout

```text
src/
├── main.rs         # Entry point, CLI dispatch, daemon startup
├── cli.rs          # clap subcommands (default daemon, redact, doctor)
├── config.rs       # TOML config in %LOCALAPPDATA%\clipforge\config.toml
├── clipboard.rs    # Win32 AddClipboardFormatListener, privacy filter, SendInput paste
├── redactor.rs     # Regex + Shannon entropy secret scanner & masker
├── ocr.rs          # WinRT Windows.Media.Ocr async background worker
├── storage.rs      # Bundled SQLite history, TTL secret expiration, nucleo fuzzy search
├── tray.rs         # Windows system tray icon & menu
└── ui.rs           # Minimalist eframe/egui borderless floating palette
```

See [SPEC.md](SPEC.md) for the full architecture and design specification.

## License

MIT — see [LICENSE](LICENSE).
