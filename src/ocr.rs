use crate::redactor;
use crate::storage::Storage;
use anyhow::{anyhow, Context, Result};
use image::imageops::FilterType;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use windows::core::HSTRING;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::DataWriter;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

/// Diagnostics returned by `clipforge doctor` for offline WinRT OCR.
#[derive(Debug, Clone)]
pub struct OcrDiagnostics {
    pub engine_ready: bool,
    pub active_language: Option<String>,
    pub available_languages: Vec<String>,
    pub max_dimension: u32,
    pub error: Option<String>,
}

/// An asynchronous screenshot OCR request.
#[derive(Debug, Clone)]
pub struct OcrJob {
    pub clip_id: i64,
    pub image_path: PathBuf,
}

/// Callback invoked whenever OCR finishes updating a clip so the UI refreshes.
pub type RepaintCallback = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

/// Background worker thread running native offline `Windows.Media.Ocr`.
pub struct OcrWorker {
    tx: Option<mpsc::Sender<OcrJob>>,
    handle: Option<JoinHandle<()>>,
}

impl OcrWorker {
    pub fn spawn(
        db_path: PathBuf,
        secret_ttl_minutes: u64,
        revision: Arc<AtomicU64>,
        repaint_cb: RepaintCallback,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<OcrJob>();
        let handle = thread::Builder::new()
            .name("clipforge-ocr".to_string())
            .spawn(move || {
                init_winrt_mta();
                let engine = match create_ocr_engine() {
                    Ok(e) => e,
                    Err(err) => {
                        eprintln!("[clipforge::ocr] OCR engine unavailable: {err:#}");
                        return;
                    }
                };
                let max_dim = OcrEngine::MaxImageDimension().unwrap_or(2600).max(512);
                let storage = match Storage::open(&db_path) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("[clipforge::ocr] Failed to open SQLite DB: {err:#}");
                        return;
                    }
                };

                while let Ok(job) = rx.recv() {
                    match recognize_image_file(&engine, &job.image_path, max_dim) {
                        Ok(text) => {
                            let trimmed = text.trim();
                            let red = redactor::redact(trimmed);
                            if let Err(err) = storage.update_image_ocr(
                                job.clip_id,
                                trimmed,
                                &red,
                                secret_ttl_minutes,
                            ) {
                                eprintln!(
                                    "[clipforge::ocr] Failed to store OCR for clip {}: {err:#}",
                                    job.clip_id
                                );
                            } else {
                                revision.fetch_add(1, Ordering::Release);
                                if let Ok(guard) = repaint_cb.lock() {
                                    if let Some(cb) = guard.as_ref() {
                                        cb();
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "[clipforge::ocr] OCR failed for {}: {err:#}",
                                job.image_path.display()
                            );
                        }
                    }
                }
            })
            .ok();

        Self {
            tx: Some(tx),
            handle,
        }
    }

    pub fn enqueue(&self, job: OcrJob) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(job);
        }
    }
}

impl Drop for OcrWorker {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn init_winrt_mta() {
    unsafe {
        // Ignore RPC_E_CHANGED_MODE / S_FALSE if COM/WinRT was already initialized on this thread.
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }
}

fn create_ocr_engine() -> Result<OcrEngine> {
    if let Ok(engine) = OcrEngine::TryCreateFromUserProfileLanguages() {
        return Ok(engine);
    }

    if let Ok(en_us) = Language::CreateLanguage(&HSTRING::from("en-US")) {
        if let Ok(engine) = OcrEngine::TryCreateFromLanguage(&en_us) {
            return Ok(engine);
        }
    }

    if let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() {
        let count = langs.Size().unwrap_or(0);
        for i in 0..count {
            if let Ok(lang) = langs.GetAt(i) {
                if let Ok(engine) = OcrEngine::TryCreateFromLanguage(&lang) {
                    return Ok(engine);
                }
            }
        }
    }

    Err(anyhow!(
        "No Windows OCR language packs available. Install a language pack in Windows Settings > Time & language."
    ))
}

/// Checks Windows OCR language availability for `clipforge doctor`.
pub fn diagnose_ocr() -> OcrDiagnostics {
    init_winrt_mta();

    let max_dimension = OcrEngine::MaxImageDimension().unwrap_or(0);
    let mut available_languages = Vec::new();
    if let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() {
        let count = langs.Size().unwrap_or(0);
        for i in 0..count {
            if let Ok(lang) = langs.GetAt(i) {
                if let Ok(tag) = lang.LanguageTag() {
                    available_languages.push(tag.to_string());
                }
            }
        }
    }

    match create_ocr_engine() {
        Ok(engine) => {
            let active_language = engine
                .RecognizerLanguage()
                .ok()
                .and_then(|l| l.LanguageTag().ok())
                .map(|s| s.to_string());
            OcrDiagnostics {
                engine_ready: true,
                active_language,
                available_languages,
                max_dimension,
                error: None,
            }
        }
        Err(err) => OcrDiagnostics {
            engine_ready: false,
            active_language: None,
            available_languages,
            max_dimension,
            error: Some(err.to_string()),
        },
    }
}

/// Runs native offline `Windows.Media.Ocr` on a local PNG image file.
pub fn recognize_image_file(engine: &OcrEngine, path: &Path, max_dim: u32) -> Result<String> {
    let img = image::open(path)
        .with_context(|| format!("Failed to open image {}", path.display()))?
        .to_rgba8();

    let (mut width, mut height) = img.dimensions();
    if width == 0 || height == 0 {
        return Ok(String::new());
    }

    let resized = if width > max_dim || height > max_dim {
        let scale = (max_dim as f64 / width as f64).min(max_dim as f64 / height as f64);
        let nw = ((width as f64 * scale).round() as u32).max(1);
        let nh = ((height as f64 * scale).round() as u32).max(1);
        width = nw;
        height = nh;
        image::imageops::resize(&img, nw, nh, FilterType::Triangle)
    } else {
        img
    };

    // Convert RGBA8 -> BGRA8 premultiplied for WinRT SoftwareBitmap.
    let raw_rgba = resized.as_raw();
    let mut bgra = Vec::with_capacity(raw_rgba.len());
    for px in raw_rgba.as_chunks::<4>().0 {
        let a = px[3] as u16;
        let r = ((px[0] as u16 * a) / 255) as u8;
        let g = ((px[1] as u16 * a) / 255) as u8;
        let b = ((px[2] as u16 * a) / 255) as u8;
        bgra.push(b);
        bgra.push(g);
        bgra.push(r);
        bgra.push(px[3]);
    }

    let writer = DataWriter::new().context("DataWriter::new failed")?;
    writer
        .WriteBytes(&bgra)
        .context("DataWriter::WriteBytes failed")?;
    let buffer = writer
        .DetachBuffer()
        .context("DataWriter::DetachBuffer failed")?;

    let bitmap = SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
        &buffer,
        BitmapPixelFormat::Bgra8,
        width as i32,
        height as i32,
        BitmapAlphaMode::Premultiplied,
    )
    .context("SoftwareBitmap::CreateCopyWithAlphaFromBuffer failed")?;

    let ocr_result = engine
        .RecognizeAsync(&bitmap)
        .context("OcrEngine::RecognizeAsync failed")?
        .get()
        .context("OcrEngine::RecognizeAsync.get failed")?;

    let lines = ocr_result.Lines().context("OcrResult::Lines failed")?;
    let count = lines.Size().unwrap_or(0);
    let mut out_lines = Vec::with_capacity(count as usize);
    for i in 0..count {
        if let Ok(line) = lines.GetAt(i) {
            if let Ok(t) = line.Text() {
                out_lines.push(t.to_string());
            }
        }
    }
    Ok(out_lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Draws a simple crisp 5x7 block-pixel glyph scaled up so WinRT OCR can read it reliably.
    fn draw_char(img: &mut RgbaImage, ch: char, ox: u32, oy: u32, scale: u32) {
        let rows: [&str; 7] = match ch {
            'C' => [
                ".###.", "#...#", "#....", "#....", "#....", "#...#", ".###.",
            ],
            'L' => [
                "#....", "#....", "#....", "#....", "#....", "#....", "#####",
            ],
            'I' => [
                ".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###.",
            ],
            'P' => [
                "####.", "#...#", "#...#", "####.", "#....", "#....", "#....",
            ],
            'T' => [
                "#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#..",
            ],
            'E' => [
                "#####", "#....", "#....", "####.", "#....", "#....", "#####",
            ],
            'S' => [
                ".####", "#....", "#....", ".###.", "....#", "....#", "####.",
            ],
            _ => [
                ".....", ".....", ".....", ".....", ".....", ".....", ".....",
            ],
        };
        for (ry, row) in rows.iter().enumerate() {
            for (rx, b) in row.bytes().enumerate() {
                if b == b'#' {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel(
                                ox + rx as u32 * scale + dx,
                                oy + ry as u32 * scale + dy,
                                Rgba([15, 15, 15, 255]),
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn winrt_ocr_diagnostics_and_png_pipeline_succeed() {
        let diag = diagnose_ocr();
        if !diag.engine_ready {
            // Gracefully skip image recognition if host lacks Windows OCR language packs.
            return;
        }

        let mut img = RgbaImage::from_pixel(420, 140, Rgba([255, 255, 255, 255]));
        for (i, ch) in "CLIP TEST".chars().enumerate() {
            draw_char(&mut img, ch, 24 + (i as u32) * 40, 42, 6);
        }

        let tmp_png = std::env::temp_dir().join(format!(
            "clipforge_ocr_test_{}.png",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        img.save(&tmp_png).expect("save synthetic ocr png");

        let engine = create_ocr_engine().expect("create ocr engine");
        let text = recognize_image_file(&engine, &tmp_png, diag.max_dimension.max(1024))
            .expect("recognize png");
        let _ = fs::remove_file(&tmp_png);

        let upper = text.to_ascii_uppercase();
        assert!(
            upper.contains("CLIP") || upper.contains("TEST"),
            "expected OCR output to contain CLIP or TEST, got: {text:?}"
        );
    }
}
