# Security Policy

## Security & Privacy Guarantees

`clipforge` is designed from the ground up as a local-first security utility:

- **100% Offline:** No outbound HTTP requests, telemetry, analytics, or cloud OCR.
- **Password Manager Exclusion:** Ignores captures from configured password managers (`1password.exe`, `keepass.exe`, `keepassxc.exe`, `bitwarden.exe`) and honors Windows clipboard-exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, `Clipboard Viewer Ignore`).
- **Safe Defaults & Secret TTL:** Flagged secrets default to **Paste Redacted** (`Enter`) and automatically expire their stored raw value after `secret_ttl_minutes` (default: 15 minutes).

## Reporting a Vulnerability

If you discover a secret detection bypass, privacy filter bug, memory safety issue, or other security vulnerability:

1. **Do not** open a public GitHub issue with sensitive details or exploit payloads.
2. Report it privately using GitHub's **Security Advisories** tab ("Report a vulnerability") on `hatimbenayad/clipforge`.
3. Include reproduction steps, Windows version, and expected vs. actual behavior. We will acknowledge reports promptly and coordinate a fix before public disclosure.
