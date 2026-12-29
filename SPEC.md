# `clipforge` — Architecture & MVP Specification

> Sub-10MB, instant-startup, 100% local native Windows clipboard manager with offline screenshot OCR and automatic secret redaction.

---

## 1. Non-Negotiable Constraints

| Constraint | Target / Rule |
|---|---|
| **Binary Size** | `< 10 MB` stripped Windows x86_64 release executable (`opt-level = "z"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`). No Electron, WebView2, or Node runtime. |
| **Idle Memory & CPU** | `< 25 MB` idle RSS; `0%` idle CPU via event-driven Win32 `WM_CLIPBOARDUPDATE` (zero polling). |
| **Offline & Local-First** | Zero network calls, zero telemetry, zero cloud OCR. All state lives under `%LOCALAPPDATA%\clipforge\`. |
| **Secret Safety by Default** | Flagged clips default to **Paste Redacted** (`Enter`); raw value requires explicit **Paste Raw** (`Shift+Enter`). Raw values auto-expire after a configurable TTL (default: 15 minutes). |
| **Visual & UX Design** | Minimalist high-contrast dark palette (black `#0B0D10`, charcoal `#13171D` / `#1B212A`, crisp white `#F2F4F8`, muted slate `#8A94A6`, steel-blue `#4E7FA8` accents — no neon). Keyboard-first navigation (`Up`/`Down`, `Enter`, `Shift+Enter`, `Ctrl+P`, `Delete`, `Esc`). |
| **Platform** | Windows 10/11 (`x86_64-pc-windows-msvc`). |

---

## 2. System Architecture & Threading Model

```text
+-----------------------------------------------------------------------------+
|                               clipforge.exe                                 |
|                                                                             |
|  [CLI Dispatch: main.rs / cli.rs]                                           |
|    ├── (no subcommand) ──> Daemon + UI Runtime                              |
|    ├── redact          ──> Stdin -> redactor::redact() -> Stdout            |
|    └── doctor          ──> Check WinRT OCR packs, Hotkey, Local SQLite DB   |
|                                                                             |
|  Daemon Runtime Threads:                                                    |
|                                                                             |
|  1. Win32 Clipboard Listener Thread (src/clipboard.rs)                      |
|     - Hidden HWND_MESSAGE window + AddClipboardFormatListener               |
|     - Handles WM_CLIPBOARDUPDATE (zero polling)                             |
|     - Checks self-paste suppression guard, exclusion formats, ignored apps  |
|     - Reads CF_UNICODETEXT or CF_DIB / CF_DIBV5                             |
|     - Text: SHA-256 dedup -> redactor::redact() -> SQLite insert            |
|     - Image: PNG save in %LOCALAPPDATA%\clipforge\images\ -> SHA-256 dedup  |
|       -> SQLite insert -> dispatch to OCR worker channel                    |
|                                                                             |
|  2. Offline OCR Worker Thread (src/ocr.rs)                                  |
|     - Consumes image jobs from bounded channel                              |
|     - Calls WinRT Windows.Media.Ocr (OcrEngine::TryCreateFromUserProfile)   |
|     - Runs redactor::redact() on extracted text                             |
|     - Updates SQLite clip row (ocr_text, has_secrets, secret_types)         |
|     - Requests UI refresh                                                   |
|                                                                             |
|  3. Main Thread: Native Popup UI + Tray + Hotkey (src/ui.rs, src/tray.rs)   |
|     - eframe/egui borderless floating window (hidden on startup)            |
|     - global-hotkey (default Alt+V) captures previous foreground HWND,      |
|       shows & focuses floating search palette                               |
|     - tray-icon provides Windows system tray icon & context menu            |
|     - Periodic secret TTL sweep expires stale raw_text entries              |
|     - On Enter / Shift+Enter: arms self-paste suppression, writes text or   |
|       bitmap to clipboard, hides window, restores previous HWND, sends      |
|       Ctrl+V via Win32 SendInput                                            |
+-----------------------------------------------------------------------------+
```

---

## 3. Module Breakdown

```text
src/
├── main.rs         # Entry point, CLI dispatch, daemon startup, logging
├── cli.rs          # clap subcommands: default daemon, `redact`, `doctor`
├── config.rs       # TOML config (%LOCALAPPDATA%\clipforge\config.toml) + data paths
├── clipboard.rs    # Win32 HWND_MESSAGE listener, privacy filter, clipboard R/W, SendInput paste
├── redactor.rs     # Deterministic <1ms regex + Shannon entropy secret scanner & masker
├── ocr.rs          # WinRT Windows.Media.Ocr engine & background worker thread
├── storage.rs      # Bundled SQLite store, dedup, TTL expiration, fuzzy search (nucleo-matcher)
├── tray.rs         # Windows system tray icon (embedded RGBA icon) & menu events
└── ui.rs           # Minimalist eframe/egui borderless floating palette + thumbnails
```

---

## 4. Data Model & Local Storage (`src/storage.rs`)

Database path: `%LOCALAPPDATA%\clipforge\history.db` (WAL mode, foreign keys enabled).
Screenshot store: `%LOCALAPPDATA%\clipforge\images\<sha256_prefix>.png`.

### `clips` Table Schema

```sql
CREATE TABLE IF NOT EXISTS clips (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    hash          TEXT    NOT NULL,
    kind          TEXT    NOT NULL CHECK (kind IN ('text', 'image')),
    raw_text      TEXT,
    redacted_text TEXT,
    image_path    TEXT,
    ocr_text      TEXT,
    source_app    TEXT    NOT NULL DEFAULT 'unknown',
    has_secrets   INTEGER NOT NULL DEFAULT 0,
    secret_types  TEXT    NOT NULL DEFAULT '[]', -- JSON array of SecretKind strings
    pinned        INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,              -- Unix epoch seconds (UTC)
    expires_at    INTEGER                        -- Nullable Unix epoch seconds for secret raw TTL
);

CREATE INDEX IF NOT EXISTS idx_clips_created_at ON clips (pinned DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_clips_hash       ON clips (hash);
CREATE INDEX IF NOT EXISTS idx_clips_expires_at ON clips (expires_at) WHERE expires_at IS NOT NULL;
```

### Key Storage Behaviors
- **Consecutive Deduplication:** Before inserting, check the most recent clip's `hash`. If identical, skip duplicate insertion (and optionally bump `created_at` only if desired; MVP skips consecutive duplicates strictly).
- **Auto-Expire Secrets:** For any clip with `has_secrets = 1` and `config.secret_ttl_minutes > 0`, set `expires_at = created_at + secret_ttl_minutes * 60`. A background sweep sets `raw_text = NULL` and clears `expires_at` (or deletes unpinned image if configured) once `now >= expires_at`, preserving `redacted_text` so the user retains safe history context without retaining raw credentials.
- **Instant Fuzzy Search:** Keep the recent window (`max_in_memory_clips`, e.g., 500 items) in memory and score with `nucleo-matcher` across `redacted_text`, `ocr_text`, `source_app`, and `secret_types`. If the query returns fewer results than needed and history exceeds the in-memory window, fall back to a SQLite `LIKE` search across older rows.
- **History Retention:** Cap non-pinned rows at `config.max_history_items` (default `1000`), cleaning up associated PNG files on prune.

---

## 5. Secret Detector & Redactor (`src/redactor.rs`)

Must execute in `< 1 ms` per typical clipboard item using precompiled static `Regex` sets (`std::sync::OnceLock`).

### Supported Detectors
1. **Cloud & AI Keys**
   - AWS Access Key ID: `(?:AKIA|ASIA)[0-9A-Z]{16}`
   - OpenAI API Key: `sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`
   - Anthropic API Key: `sk-ant-[A-Za-z0-9_-]{20,}`
   - GitHub Tokens: `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}` and `github_pat_[A-Za-z0-9_]{22,}`
   - Stripe Keys: `(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`
   - Google / GCP API Key: `AIza[0-9A-Za-z_-]{35}`
   - Slack Tokens: `xox[baprs]-[0-9A-Za-z-]{10,}`
2. **Auth & Cryptography**
   - JWT: `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`
   - Bearer Tokens: `(?i)Bearer\s+[A-Za-z0-9._~+/=-]{20,}`
   - PEM Private Key Blocks: `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`
3. **`.env` / Config Assignments & Connection URLs**
   - Connection strings with embedded credentials: `(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|mysql|amqp|amqps)://[^:\s/@]+:[^@\s/]+@[^\s"'`]+`
   - Assignments: `(?i)\b[A-Z0-9_]*(?:API_KEY|SECRET|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CLIENT_SECRET|DATABASE_URL|DB_PASSWORD)\b\s*[:=]\s*["']?([^\s"';#]{6,})["']?`
4. **High-Entropy Fallback**
   - Scans token-like strings (`len >= 20`, alphanumeric + `_-+/=`) appearing within 40 characters after a secret-associated keyword (`key`, `secret`, `token`, `pass`, `auth`, `cred`, `pwd`, `signing`, `webhook`).
   - Triggers when Shannon entropy `H >= 3.8` bits/char and character-class diversity >= 3 (upper/lower/digit/symbol).

### Span Merging & Masking Policy
- Overlapping findings are merged / prioritized by specificity (e.g., PEM > Cloud/AI provider keys > JWT > Connection URL > `.env` assignment > High-Entropy).
- Redacted output preserves non-sensitive structure (variable names, key prefix where helpful, protocol/host for connection strings) while masking secret material:
  - Provider key: `sk-****REDACTED****` (or `AKIA****REDACTED****`)
  - `.env` assignment: `OPENAI_API_KEY=sk-****REDACTED****` or `DB_PASSWORD=****REDACTED****`
  - Connection string: `postgres://user:****REDACTED****@host:5432/db`
  - PEM block: `-----BEGIN PRIVATE KEY-----\n****REDACTED****\n-----END PRIVATE KEY-----`
  - JWT: `eyJ****REDACTED_JWT****`
- Output struct:
  ```rust
  pub struct SecretFinding {
      pub kind: SecretKind,
      pub start: usize,
      pub end: usize,
  }

  pub struct RedactionResult {
      pub has_secrets: bool,
      pub findings: Vec<SecretFinding>,
      pub redacted_text: String,
  }
  ```

---

## 6. Clipboard Privacy, Capture & Paste (`src/clipboard.rs`)

### Zero-Polling Listener
- Creates an invisible Win32 window class with parent `HWND_MESSAGE`.
- Registers via `AddClipboardFormatListener(hwnd)`.
- Runs standard `GetMessageW` / `DispatchMessageW` loop until `WM_QUIT`.

### Privacy Controls
1. **Windows Clipboard History Exclusion Formats:** Before reading data, inspect registered format names on the clipboard:
   - `ExcludeClipboardContentFromMonitorProcessing` — if present, skip immediately.
   - `CanIncludeInClipboardHistory` — if present and its `DWORD` value is `0`, skip immediately.
   - `Clipboard Viewer Ignore` — if present, skip immediately.
2. **Ignored Foreground Apps:** Query `GetForegroundWindow()` -> `GetWindowThreadProcessId()` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` -> `QueryFullProcessImageNameW()`. Compare lowercase executable filename against `config.ignored_apps` (default: `1password.exe`, `keepass.exe`, `keepassxc.exe`, `bitwarden.exe`).

### Paste Loop Prevention
- Before writing a selected clip back to the clipboard, set an atomic suppression counter / expected SHA-256 hash (`AtomicBool` + short expiry window) so the resulting `WM_CLIPBOARDUPDATE` fired by our own `SetClipboardData` is ignored cleanly without creating duplicates.
- After writing clipboard data and hiding the popup window, restore focus to the previously captured foreground `HWND` (`SetForegroundWindow`), sleep briefly (~40ms for focus transition), and inject `Ctrl+V` using Win32 `SendInput`.

---

## 7. Offline Screenshot OCR (`src/ocr.rs`)

- Uses WinRT `windows::Media::Ocr::OcrEngine` + `windows::Graphics::Imaging::BitmapDecoder` / `SoftwareBitmap`.
- Initializes COM/WinRT (`RoInitialize` / MTA) on the dedicated OCR worker thread.
- Creates engine via `OcrEngine::TryCreateFromUserProfileLanguages()` (falling back to English `en-US` if available).
- Decodes saved PNG (or raw BGRA8 bitmap) into `SoftwareBitmap`, runs `RecognizeAsync().get()`, extracts joined line text.
- Runs `redactor::redact()` over the OCR output: if secrets are detected inside a screenshot, marks the image clip `has_secrets = true`, records `secret_types`, and sets `expires_at` so users are warned before sharing screenshots containing visible keys.

---

## 8. Configuration (`src/config.rs`)

Stored at `%LOCALAPPDATA%\clipforge\config.toml` (auto-created with defaults on first run):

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

## 9. UI & Tray UX (`src/ui.rs`, `src/tray.rs`)

- **Floating Palette:** Borderless, always-on-top, centered (or cursor-screen centered), `680 × 480` logical px, dark surface `#0B0D10`, card surface `#13171D`, active row `#1C2430` with `1px` `#4E7FA8` border, muted slate metadata `#8A94A6`, amber/slate secret badge `[REDACTED: AWS, JWT]`.
- **Keyboard Shortcuts (while palette is open):**
  - Typing anywhere filters immediately via focused search input.
  - `Up` / `Down`: navigate clips.
  - `Enter`: paste **Redacted** (for flagged secrets) or normal text/image.
  - `Shift+Enter`: paste **Raw** (explicit override; disabled if raw secret has expired).
  - `Ctrl+P`: toggle pin on selected clip.
  - `Delete`: delete selected clip.
  - `Esc`: hide palette without pasting.
- **System Tray:** Minimalist monochrome geometric icon with menu items: `Open clipforge (Alt+V)`, `Pause Capture`, `Clear Unpinned History`, `Open Data Folder`, `Quit`.

---

## 10. CLI Surface (`src/cli.rs`)

- `clipforge` — Launch background listener, system tray, global hotkey, and floating UI.
- `clipforge redact [--json]` — Read UTF-8 text from `stdin`, redact detected secrets, print redacted text (or JSON report with `--json`) to `stdout`. Exit code `0` on success.
- `clipforge doctor` — Run local environment checks:
  1. Windows OCR availability & installed OCR languages.
  2. Global hotkey registration dry-run (`config.hotkey`).
  3. Local data directory, `config.toml`, and SQLite DB read/write integrity.
  4. Secret redactor self-test & sub-millisecond latency benchmark.
