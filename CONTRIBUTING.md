# Contributing to clipforge

Thank you for your interest in contributing to `clipforge`!

## Branching Model (GitFlow)

- **`main`** is reserved strictly for tagged releases (`vX.Y.Z`). Do not open PRs directly against `main`.
- **`develop`** is the default integration branch.
- Create feature or bugfix branches off `develop` using prefixes such as `feat/<name>`, `fix/<name>`, or `docs/<name>`, and target PRs to `develop`.

## Commit Style

Follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — new user-facing capability
- `fix:` — bug fix
- `docs:` — documentation-only changes
- `test:` — test additions or refactors
- `chore:` — maintenance, CI, or dependency updates

## Local Verification

Before opening a pull request, run:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Non-Negotiable Constraints

Please review [SPEC.md](SPEC.md) before proposing architectural changes:

1. **Zero network calls & zero telemetry** — `clipforge` is strictly offline and local-first.
2. **Sub-10MB stripped release binary** — avoid heavy GUI/runtime dependencies (no Electron, WebView2, or WGPU unless binary budgets are preserved).
3. **Zero-polling idle architecture** — clipboard monitoring must stay event-driven via Win32 `WM_CLIPBOARDUPDATE`.
4. **Never commit real credentials** — construct synthetic secret fixtures dynamically in tests (e.g., via `.concat()` or `format!`).
