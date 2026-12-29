# Changelog

All notable changes to `clipforge` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Event-driven Win32 clipboard listener (`HWND_MESSAGE` + `AddClipboardFormatListener`) with zero CPU polling, SHA-256 consecutive deduplication, and self-paste loop suppression.
- Privacy filtering for foreground password managers (`1password.exe`, `keepass.exe`, `keepassxc.exe`, `bitwarden.exe`) and Windows clipboard-exclusion formats.
- Deterministic sub-millisecond secret detector and redactor covering AWS, OpenAI, Anthropic, GitHub, Stripe, GCP, Slack keys, JWTs, Bearer tokens, PEM private keys, database connection strings, `.env` assignments, and keyword-adjacent high-entropy tokens.
- Offline WinRT `Windows.Media.Ocr` background screenshot indexing with automatic secret scanning on OCR output.
- Local SQLite WAL storage in `%LOCALAPPDATA%\clipforge\history.db`, raw secret TTL auto-expiration, pinning, orphan PNG cleanup, and `nucleo-matcher` fuzzy search with SQL fallback.
- Minimalist high-contrast dark `eframe`/`egui` borderless floating palette (`Alt+V`) and native Windows system tray icon/menu with working-set trimming on hide.
- CLI utilities: `clipforge redact [--json]` and `clipforge doctor`.
- Windows GitHub Actions CI enforcing `rustfmt`, `clippy -D warnings`, unit tests, `< 10 MB` release binary size, and CLI smoke tests.
