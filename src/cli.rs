use crate::config::{AppPaths, Config};
use crate::ocr;
use crate::redactor;
use crate::storage::Storage;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use global_hotkey::GlobalHotKeyManager;
use serde::Serialize;
use std::io::{self, Read, Write};
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "clipforge",
    version,
    about = "Sub-10MB native Rust Windows clipboard manager with offline OCR and automatic secret redaction"
)]
pub struct Cli {
    /// Open the floating palette immediately on startup instead of starting hidden in the tray
    #[arg(long)]
    pub open: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Read UTF-8 text from stdin and write secret-redacted output to stdout
    Redact {
        /// Output structured JSON findings alongside redacted text
        #[arg(long)]
        json: bool,
    },
    /// Verify Windows OCR packs, global hotkey registration, SQLite DB health, and redactor speed
    Doctor,
}

#[derive(Serialize)]
struct JsonRedactOutput<'a> {
    has_secrets: bool,
    labels: Vec<String>,
    findings: &'a [redactor::SecretFinding],
    redacted_text: &'a str,
}

/// Executes `clipforge redact` reading stdin and writing redacted output to stdout.
pub fn run_redact(as_json: bool) -> Result<()> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("Failed to read from stdin")?;

    let result = redactor::redact(&input);
    let mut stdout = io::stdout().lock();

    if as_json {
        let payload = JsonRedactOutput {
            has_secrets: result.has_secrets,
            labels: result.unique_labels(),
            findings: &result.findings,
            redacted_text: &result.redacted_text,
        };
        let serialized = serde_json::to_string_pretty(&payload)?;
        writeln!(stdout, "{serialized}")?;
    } else {
        stdout.write_all(result.redacted_text.as_bytes())?;
        stdout.flush()?;
    }
    Ok(())
}

/// Executes `clipforge doctor` environment diagnostics.
pub fn run_doctor() -> Result<()> {
    println!("clipforge doctor — local environment diagnostics\n");
    let mut hard_failures = 0usize;

    // 1. Paths & config.toml
    let paths = match AppPaths::resolve() {
        Ok(p) => {
            println!("[OK]   Data dir: {}", p.data_dir.display());
            Some(p)
        }
        Err(err) => {
            println!("[FAIL] Data dir: {err}");
            hard_failures += 1;
            None
        }
    };

    let config = match &paths {
        Some(p) => match Config::load_or_create(p) {
            Ok(c) => {
                println!(
                    "[OK]   Config: {} (hotkey={}, ttl={}m, ocr={})",
                    p.config_path.display(),
                    c.hotkey,
                    c.secret_ttl_minutes,
                    c.enable_ocr
                );
                Some(c)
            }
            Err(err) => {
                println!("[FAIL] Config: {err:#}");
                hard_failures += 1;
                None
            }
        },
        None => None,
    };

    // 2. SQLite database integrity
    if let Some(p) = &paths {
        match Storage::open(&p.db_path).and_then(|s| s.health_check()) {
            Ok(count) => {
                println!(
                    "[OK]   SQLite DB: {} (WAL healthy, {} clips stored)",
                    p.db_path.display(),
                    count
                );
            }
            Err(err) => {
                println!("[FAIL] SQLite DB: {err:#}");
                hard_failures += 1;
            }
        }
    }

    // 3. Offline Windows.Media.Ocr availability
    let ocr_diag = ocr::diagnose_ocr();
    if ocr_diag.engine_ready {
        let lang = ocr_diag.active_language.as_deref().unwrap_or("default");
        println!(
            "[OK]   Windows OCR: ready (active={}, max_dim={}px, installed=[{}])",
            lang,
            ocr_diag.max_dimension,
            ocr_diag.available_languages.join(", ")
        );
    } else {
        println!(
            "[WARN] Windows OCR: unavailable ({})",
            ocr_diag
                .error
                .as_deref()
                .unwrap_or("no OCR language pack found")
        );
    }

    // 4. Global hotkey registration dry-run
    if let Some(cfg) = &config {
        match cfg.parsed_hotkey() {
            Ok(hk) => match GlobalHotKeyManager::new() {
                Ok(mgr) => match mgr.register(hk) {
                    Ok(()) => {
                        let _ = mgr.unregister(hk);
                        println!(
                            "[OK]   Hotkey: '{}' registered & released cleanly",
                            cfg.hotkey
                        );
                    }
                    Err(err) => {
                        println!(
                            "[WARN] Hotkey: '{}' currently in use or blocked ({err})",
                            cfg.hotkey
                        );
                    }
                },
                Err(err) => {
                    println!("[WARN] Hotkey manager init failed: {err}");
                }
            },
            Err(err) => {
                println!("[FAIL] Hotkey config invalid: {err}");
                hard_failures += 1;
            }
        }
    }

    // 5. Redactor self-test & latency check
    let sample = format!(
        "AWS={} OPENAI={}",
        ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
        ["sk-proj-", "1234567890abcdefghijklmnopQRSTUV"].concat()
    );
    let _ = redactor::redact(&sample); // warm OnceLock
    let started = Instant::now();
    let res = redactor::redact(&sample);
    let elapsed_us = started.elapsed().as_micros();
    if res.has_secrets && res.findings.len() >= 2 {
        println!(
            "[OK]   Secret redactor: {} findings in {} us ({})",
            res.findings.len(),
            elapsed_us,
            res.unique_labels().join(", ")
        );
    } else {
        println!("[FAIL] Secret redactor self-test failed");
        hard_failures += 1;
    }

    println!();
    if hard_failures == 0 {
        println!("All core checks passed.");
        Ok(())
    } else {
        anyhow::bail!("{hard_failures} critical check(s) failed");
    }
}
