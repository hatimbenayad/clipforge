# clipforge

> Sub-10MB native Rust Windows clipboard manager with offline screenshot OCR and automatic secret redaction.

`clipforge` is a lightweight, 100% local, zero-telemetry Windows clipboard manager built for developers. It replaces the sluggish `Win+V` menu with an instant keyboard-first floating palette, listens to clipboard updates via native Win32 events (zero CPU polling), extracts text from copied screenshots using offline `Windows.Media.Ocr`, and automatically detects and masks API keys, JWTs, `.env` secrets, and private keys before you accidentally paste them into a chat, LLM prompt, or screen share.

## Key Features

- **Native Anti-Bloat Performance:** Pure Rust Win32 + `eframe`/`egui` binary targeting `<10MB` release size and `<25MB` idle RAM.
- **Zero-Polling Win32 Listener:** Message-only window (`HWND_MESSAGE`) listening for `WM_CLIPBOARDUPDATE`.
- **Automatic Secret Redaction:** Sub-millisecond detection & masking for AWS, OpenAI, Anthropic, GitHub, Stripe, GCP, Slack keys, JWTs, Bearer tokens, PEM private keys, `.env` credentials, and high-entropy tokens.
- **Offline Screenshot OCR:** Native WinRT `Windows.Media.Ocr` indexes copied screenshots in the background and flags visible secrets.
- **Privacy Filter & Secret TTL:** Skips password managers (`1password.exe`, `keepass.exe`, `keepassxc.exe`, `bitwarden.exe`) and Windows clipboard-exclusion formats; supports automatic expiration of raw secret values.
- **CLI Utilities:** `clipforge redact` for stdin/stdout piping and `clipforge doctor` for environment diagnostics.

## License

MIT — see [LICENSE](LICENSE).
