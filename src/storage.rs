use crate::redactor::RedactionResult;
use anyhow::{Context, Result};
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as MatcherConfig, Matcher, Utf32Str};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipKind {
    Text,
    Image,
}

impl ClipKind {
    fn from_db(s: &str) -> Self {
        match s {
            "image" => Self::Image,
            _ => Self::Text,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClipEntry {
    pub id: i64,
    #[allow(dead_code)]
    pub hash: String,
    pub kind: ClipKind,
    pub raw_text: Option<String>,
    pub redacted_text: Option<String>,
    pub image_path: Option<String>,
    pub ocr_text: Option<String>,
    pub source_app: String,
    pub has_secrets: bool,
    pub secret_types: Vec<String>,
    pub pinned: bool,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

impl ClipEntry {
    /// Returns the text to show in the floating palette (always redacted for flagged items).
    pub fn display_text(&self) -> String {
        match self.kind {
            ClipKind::Text => self
                .redacted_text
                .as_deref()
                .or(self.raw_text.as_deref())
                .unwrap_or("")
                .to_string(),
            ClipKind::Image => {
                if let Some(ocr) = self.redacted_text.as_deref().or(self.ocr_text.as_deref()) {
                    let trimmed = ocr.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
                "[Screenshot — indexing OCR...]".to_string()
            }
        }
    }

    /// Returns the text to place on the clipboard when pasting (`raw = false` pastes redacted).
    pub fn text_for_paste(&self, raw: bool) -> Option<&str> {
        if raw {
            self.raw_text
                .as_deref()
                .or(self.redacted_text.as_deref())
                .or(self.ocr_text.as_deref())
        } else if self.has_secrets {
            self.redacted_text.as_deref().or(self.ocr_text.as_deref())
        } else {
            self.raw_text
                .as_deref()
                .or(self.redacted_text.as_deref())
                .or(self.ocr_text.as_deref())
        }
    }

    /// True if this clip originally held secrets whose raw value has already expired.
    pub fn is_raw_expired(&self) -> bool {
        self.has_secrets && self.kind == ClipKind::Text && self.raw_text.is_none()
    }

    /// Formats remaining TTL for active secret raw values, e.g. `"Raw expires in 14m"`.
    pub fn ttl_remaining_label(&self) -> Option<String> {
        let exp = self.expires_at?;
        self.raw_text.as_ref()?;
        let rem = exp - now_unix_secs();
        if rem <= 0 {
            Some("Raw expiring now".to_string())
        } else if rem < 60 {
            Some(format!("Raw expires in {rem}s"))
        } else {
            Some(format!("Raw expires in {}m", (rem + 59) / 60))
        }
    }

    /// Formats the compact secret shield badge, e.g. `[REDACTED: AWS, JWT]`.
    pub fn secret_badge(&self) -> Option<String> {
        if !self.has_secrets {
            return None;
        }
        if self.secret_types.is_empty() {
            Some("[REDACTED]".to_string())
        } else {
            Some(format!("[REDACTED: {}]", self.secret_types.join(", ")))
        }
    }
}

/// Local SQLite storage engine for clipboard history and secret expiration.
pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create DB directory {}", parent.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("Failed to open SQLite DB at {}", db_path.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .context("Failed to configure SQLite PRAGMAs")?;

        let storage = Self { conn };
        storage.init_schema()?;
        Ok(storage)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS clips (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash          TEXT    NOT NULL,
                    kind          TEXT    NOT NULL CHECK (kind IN ('text', 'image')),
                    raw_text      TEXT,
                    redacted_text TEXT,
                    image_path    TEXT,
                    ocr_text      TEXT,
                    source_app    TEXT    NOT NULL DEFAULT 'unknown',
                    has_secrets   INTEGER NOT NULL DEFAULT 0,
                    secret_types  TEXT    NOT NULL DEFAULT '[]',
                    pinned        INTEGER NOT NULL DEFAULT 0,
                    created_at    INTEGER NOT NULL,
                    expires_at    INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_clips_order
                    ON clips (pinned DESC, created_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_clips_hash
                    ON clips (hash);
                CREATE INDEX IF NOT EXISTS idx_clips_expires_at
                    ON clips (expires_at) WHERE expires_at IS NOT NULL;",
            )
            .context("Failed to initialize SQLite schema")?;
        Ok(())
    }

    /// Returns the SHA-256 hash of the most recently created clip (ignoring pin order).
    fn latest_clip_hash(&self) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT hash FROM clips ORDER BY created_at DESC, id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("Failed to query latest clip hash")
    }

    /// Inserts a captured text clip unless it duplicates the immediately preceding entry.
    pub fn insert_text_clip(
        &self,
        raw_text: &str,
        source_app: &str,
        redaction: &RedactionResult,
        secret_ttl_minutes: u64,
        max_history: usize,
    ) -> Result<Option<i64>> {
        let hash = sha256_hex(raw_text.as_bytes());
        if self.latest_clip_hash()?.as_deref() == Some(hash.as_str()) {
            return Ok(None);
        }

        let now = now_unix_secs();
        let expires_at = if redaction.has_secrets && secret_ttl_minutes > 0 {
            Some(now + (secret_ttl_minutes as i64) * 60)
        } else {
            None
        };
        let secret_types_json =
            serde_json::to_string(&redaction.unique_labels()).unwrap_or_else(|_| "[]".to_string());

        self.conn
            .execute(
                "INSERT INTO clips (
                    hash, kind, raw_text, redacted_text, image_path, ocr_text,
                    source_app, has_secrets, secret_types, pinned, created_at, expires_at
                ) VALUES (?1, 'text', ?2, ?3, NULL, NULL, ?4, ?5, ?6, 0, ?7, ?8)",
                params![
                    hash,
                    raw_text,
                    redaction.redacted_text,
                    source_app,
                    i32::from(redaction.has_secrets),
                    secret_types_json,
                    now,
                    expires_at,
                ],
            )
            .context("Failed to insert text clip")?;

        let id = self.conn.last_insert_rowid();
        let _ = self.prune_excess(max_history);
        Ok(Some(id))
    }

    /// Inserts a captured screenshot/bitmap clip unless it duplicates the immediately preceding entry.
    pub fn insert_image_clip(
        &self,
        hash: &str,
        image_path: &Path,
        source_app: &str,
        max_history: usize,
    ) -> Result<Option<i64>> {
        if self.latest_clip_hash()?.as_deref() == Some(hash) {
            return Ok(None);
        }

        let now = now_unix_secs();
        let path_str = image_path.to_string_lossy().to_string();

        self.conn
            .execute(
                "INSERT INTO clips (
                    hash, kind, raw_text, redacted_text, image_path, ocr_text,
                    source_app, has_secrets, secret_types, pinned, created_at, expires_at
                ) VALUES (?1, 'image', NULL, NULL, ?2, '', ?3, 0, '[]', 0, ?4, NULL)",
                params![hash, path_str, source_app, now],
            )
            .context("Failed to insert image clip")?;

        let id = self.conn.last_insert_rowid();
        let _ = self.prune_excess(max_history);
        Ok(Some(id))
    }

    /// Stores OCR results and any detected secrets for an existing screenshot clip.
    pub fn update_image_ocr(
        &self,
        clip_id: i64,
        ocr_text: &str,
        redaction: &RedactionResult,
        secret_ttl_minutes: u64,
    ) -> Result<()> {
        let now = now_unix_secs();
        let expires_at = if redaction.has_secrets && secret_ttl_minutes > 0 {
            Some(now + (secret_ttl_minutes as i64) * 60)
        } else {
            None
        };
        let secret_types_json =
            serde_json::to_string(&redaction.unique_labels()).unwrap_or_else(|_| "[]".to_string());
        let safe_ocr = if redaction.has_secrets {
            redaction.redacted_text.as_str()
        } else {
            ocr_text
        };

        self.conn
            .execute(
                "UPDATE clips
                 SET raw_text = ?1,
                     redacted_text = ?2,
                     ocr_text = ?3,
                     has_secrets = ?4,
                     secret_types = ?5,
                     expires_at = ?6
                 WHERE id = ?7",
                params![
                    ocr_text,
                    redaction.redacted_text,
                    safe_ocr,
                    i32::from(redaction.has_secrets),
                    secret_types_json,
                    expires_at,
                    clip_id,
                ],
            )
            .context("Failed to update OCR text for image clip")?;
        Ok(())
    }

    /// Expires raw secret values whose TTL has elapsed.
    pub fn expire_stale_secrets(&self, now_epoch: i64, keep_redacted: bool) -> Result<usize> {
        if keep_redacted {
            let changed = self
                .conn
                .execute(
                    "UPDATE clips
                     SET raw_text = NULL, expires_at = NULL
                     WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                    params![now_epoch],
                )
                .context("Failed to expire raw secret values")?;
            Ok(changed)
        } else {
            let expired_images = self.collect_image_paths(
                "SELECT image_path FROM clips
                 WHERE pinned = 0 AND expires_at IS NOT NULL AND expires_at <= ?1 AND image_path IS NOT NULL",
                params![now_epoch],
            )?;
            let deleted = self
                .conn
                .execute(
                    "DELETE FROM clips
                     WHERE pinned = 0 AND expires_at IS NOT NULL AND expires_at <= ?1",
                    params![now_epoch],
                )
                .context("Failed to purge expired secret clips")?;
            let cleared_pinned = self
                .conn
                .execute(
                    "UPDATE clips
                     SET raw_text = NULL, expires_at = NULL
                     WHERE pinned = 1 AND expires_at IS NOT NULL AND expires_at <= ?1",
                    params![now_epoch],
                )
                .context("Failed to clear raw text on expired pinned clips")?;
            self.cleanup_unreferenced_images(expired_images);
            Ok(deleted + cleared_pinned)
        }
    }

    /// Fetches the most recent clips ordered with pinned clips first.
    pub fn list_recent(&self, limit: usize) -> Result<Vec<ClipEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, hash, kind, raw_text, redacted_text, image_path, ocr_text,
                    source_app, has_secrets, secret_types, pinned, created_at, expires_at
             FROM clips
             ORDER BY pinned DESC, created_at DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_clip)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to read recent clips")?;
        Ok(rows)
    }

    /// SQLite fallback search across full history when the query misses recent in-memory entries.
    pub fn search_fallback_sql(&self, query: &str, limit: usize) -> Result<Vec<ClipEntry>> {
        let pattern = format!("%{}%", query.replace('%', "\\%").replace('_', "\\_"));
        let mut stmt = self.conn.prepare(
            "SELECT id, hash, kind, raw_text, redacted_text, image_path, ocr_text,
                    source_app, has_secrets, secret_types, pinned, created_at, expires_at
             FROM clips
             WHERE redacted_text LIKE ?1 ESCAPE '\\'
                OR ocr_text LIKE ?1 ESCAPE '\\'
                OR source_app LIKE ?1 ESCAPE '\\'
                OR secret_types LIKE ?1 ESCAPE '\\'
             ORDER BY pinned DESC, created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![pattern, limit as i64], row_to_clip)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to execute fallback SQL search")?;
        Ok(rows)
    }

    pub fn toggle_pin(&self, clip_id: i64) -> Result<bool> {
        let current: i32 = self
            .conn
            .query_row(
                "SELECT pinned FROM clips WHERE id = ?1",
                params![clip_id],
                |row| row.get(0),
            )
            .context("Clip not found for pin toggle")?;
        let next = if current == 0 { 1 } else { 0 };
        self.conn.execute(
            "UPDATE clips SET pinned = ?1 WHERE id = ?2",
            params![next, clip_id],
        )?;
        Ok(next != 0)
    }

    pub fn delete_clip(&self, clip_id: i64) -> Result<()> {
        let img: Option<String> = self
            .conn
            .query_row(
                "SELECT image_path FROM clips WHERE id = ?1",
                params![clip_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();

        self.conn
            .execute("DELETE FROM clips WHERE id = ?1", params![clip_id])
            .context("Failed to delete clip")?;

        if let Some(path) = img {
            self.cleanup_unreferenced_images(vec![path]);
        }
        Ok(())
    }

    pub fn clear_unpinned(&self) -> Result<usize> {
        let imgs = self.collect_image_paths(
            "SELECT image_path FROM clips WHERE pinned = 0 AND image_path IS NOT NULL",
            [],
        )?;
        let deleted = self
            .conn
            .execute("DELETE FROM clips WHERE pinned = 0", [])
            .context("Failed to clear unpinned history")?;
        self.cleanup_unreferenced_images(imgs);
        Ok(deleted)
    }

    pub fn count_clips(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM clips", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }

    pub fn health_check(&self) -> Result<usize> {
        let integrity: String = self
            .conn
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if integrity != "ok" {
            anyhow::bail!("SQLite quick_check failed: {integrity}");
        }
        self.count_clips()
    }

    fn prune_excess(&self, max_history: usize) -> Result<()> {
        if max_history == 0 {
            return Ok(());
        }
        let imgs = self.collect_image_paths(
            "SELECT image_path FROM clips
             WHERE pinned = 0
               AND image_path IS NOT NULL
               AND id NOT IN (
                   SELECT id FROM clips WHERE pinned = 0 ORDER BY created_at DESC, id DESC LIMIT ?1
               )",
            params![max_history as i64],
        )?;
        self.conn.execute(
            "DELETE FROM clips
             WHERE pinned = 0
               AND id NOT IN (
                   SELECT id FROM clips WHERE pinned = 0 ORDER BY created_at DESC, id DESC LIMIT ?1
               )",
            params![max_history as i64],
        )?;
        self.cleanup_unreferenced_images(imgs);
        Ok(())
    }

    fn collect_image_paths<P: rusqlite::Params>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt
            .query_map(params, |row| row.get::<_, String>(0))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    fn cleanup_unreferenced_images(&self, paths: Vec<String>) {
        for path in paths {
            let refs: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM clips WHERE image_path = ?1",
                    params![&path],
                    |row| row.get(0),
                )
                .unwrap_or(1);
            if refs == 0 {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn row_to_clip(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClipEntry> {
    let kind_str: String = row.get(2)?;
    let secret_types_raw: String = row.get(9)?;
    let secret_types: Vec<String> = serde_json::from_str(&secret_types_raw).unwrap_or_default();

    Ok(ClipEntry {
        id: row.get(0)?,
        hash: row.get(1)?,
        kind: ClipKind::from_db(&kind_str),
        raw_text: row.get(3)?,
        redacted_text: row.get(4)?,
        image_path: row.get(5)?,
        ocr_text: row.get(6)?,
        source_app: row.get(7)?,
        has_secrets: row.get::<_, i32>(8)? != 0,
        secret_types,
        pinned: row.get::<_, i32>(10)? != 0,
        created_at: row.get(11)?,
        expires_at: row.get(12)?,
    })
}

/// Fast in-memory fuzzy filtering over clips using `nucleo-matcher`.
/// Returns indices into `clips` ranked by relevance.
pub fn fuzzy_filter_clips(clips: &[ClipEntry], query: &str) -> Vec<usize> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (0..clips.len()).collect();
    }

    let mut matcher = Matcher::new(MatcherConfig::DEFAULT);
    let pattern = Pattern::parse(trimmed, CaseMatching::Ignore, Normalization::Smart);
    let mut buf = Vec::new();
    let mut scored: Vec<(u32, bool, i64, usize)> = Vec::new();

    for (idx, clip) in clips.iter().enumerate() {
        let mut haystack = String::new();
        if let Some(t) = clip.redacted_text.as_deref() {
            haystack.push_str(t);
            haystack.push(' ');
        }
        if let Some(ocr) = clip.ocr_text.as_deref() {
            if clip.redacted_text.as_deref() != Some(ocr) {
                haystack.push_str(ocr);
                haystack.push(' ');
            }
        }
        haystack.push_str(&clip.source_app);
        for st in &clip.secret_types {
            haystack.push(' ');
            haystack.push_str(st);
        }

        buf.clear();
        let utf32 = Utf32Str::new(&haystack, &mut buf);
        if let Some(score) = pattern.score(utf32, &mut matcher) {
            scored.push((score, clip.pinned, clip.created_at, idx));
        }
    }

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    scored.into_iter().map(|(_, _, _, idx)| idx).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn format_relative_time(created_at: i64) -> String {
    let delta = (now_unix_secs() - created_at).max(0);
    if delta < 10 {
        "now".to_string()
    } else if delta < 60 {
        format!("{delta}s")
    } else if delta < 3600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h", delta / 3600)
    } else {
        format!("{}d", delta / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redactor::redact;

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "clipforge_{tag}_{}.db",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn deduplicates_consecutive_and_expires_secrets() {
        let db_path = temp_db_path("dedup_ttl");
        let store = Storage::open(&db_path).expect("open db");

        let raw = format!(
            "OPENAI_API_KEY={}",
            ["sk-proj-", "1234567890abcdefghijklmnopQRSTUV"].concat()
        );
        let red = redact(&raw);
        let id1 = store
            .insert_text_clip(&raw, "code.exe", &red, 15, 100)
            .expect("insert 1");
        assert!(id1.is_some());

        // Consecutive duplicate should be ignored.
        let id2 = store
            .insert_text_clip(&raw, "code.exe", &red, 15, 100)
            .expect("insert 2");
        assert!(id2.is_none());

        // Different clip is stored.
        let clean = "cargo test --release";
        let clean_red = redact(clean);
        let id3 = store
            .insert_text_clip(clean, "WindowsTerminal.exe", &clean_red, 15, 100)
            .expect("insert 3");
        assert!(id3.is_some());

        // Expire raw secret into the future.
        let expired = store
            .expire_stale_secrets(now_unix_secs() + 3600, true)
            .expect("expire");
        assert_eq!(expired, 1);

        let clips = store.list_recent(10).expect("list");
        let secret_clip = clips.iter().find(|c| c.has_secrets).expect("secret clip");
        assert!(secret_clip.is_raw_expired());
        assert!(secret_clip
            .redacted_text
            .as_deref()
            .unwrap()
            .contains("sk-****REDACTED****"));

        drop(store);
        let _ = fs::remove_file(&db_path);
    }

    #[test]
    fn fuzzy_search_ranks_matching_clips() {
        let db_path = temp_db_path("fuzzy");
        let store = Storage::open(&db_path).expect("open db");

        let r1 = redact("SELECT * FROM users WHERE active = 1");
        store
            .insert_text_clip(
                "SELECT * FROM users WHERE active = 1",
                "dbeaver.exe",
                &r1,
                15,
                100,
            )
            .unwrap();
        let r2 = redact("AKIAIOSFODNN7EXAMPLE");
        store
            .insert_text_clip("AKIAIOSFODNN7EXAMPLE", "code.exe", &r2, 15, 100)
            .unwrap();

        let clips = store.list_recent(50).unwrap();
        let matches = fuzzy_filter_clips(&clips, "aws");
        assert_eq!(matches.len(), 1);
        assert!(clips[matches[0]].has_secrets);

        let sql_matches = fuzzy_filter_clips(&clips, "selusr");
        assert_eq!(sql_matches.len(), 1);
        assert_eq!(clips[sql_matches[0]].source_app, "dbeaver.exe");

        drop(store);
        let _ = fs::remove_file(&db_path);
    }

    #[test]
    fn pin_clear_unpinned_and_image_ocr_secret_detection() {
        let db_path = temp_db_path("pin_ocr");
        let img_path = std::env::temp_dir().join(format!(
            "clipforge_dummy_{}.png",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&img_path, b"not-a-real-png-but-file-exists").unwrap();

        let store = Storage::open(&db_path).expect("open db");

        let r1 = redact("pinned note");
        let pinned_id = store
            .insert_text_clip("pinned note", "notepad.exe", &r1, 15, 100)
            .unwrap()
            .unwrap();
        assert!(store.toggle_pin(pinned_id).unwrap());

        let img_id = store
            .insert_image_clip("abc123", &img_path, "SnippingTool.exe", 100)
            .unwrap()
            .unwrap();
        let synthetic_stripe = ["sk_", "live_", "51N9xAbCdEfGhIjKlMnOpQrStUvWx"].concat();
        let ocr_raw = format!("Terminal screenshot\nSTRIPE_KEY={synthetic_stripe}");
        let ocr_red = redact(&ocr_raw);
        store
            .update_image_ocr(img_id, &ocr_raw, &ocr_red, 15)
            .unwrap();

        let clips = store.list_recent(10).unwrap();
        // Pinned clip appears first even though image clip was inserted later.
        assert_eq!(clips[0].id, pinned_id);
        assert!(clips[0].pinned);
        assert_eq!(clips[1].id, img_id);
        assert!(clips[1].has_secrets);
        assert_eq!(clips[1].secret_types, vec!["Stripe".to_string()]);
        assert!(clips[1]
            .ocr_text
            .as_deref()
            .unwrap()
            .contains("sk_live_****REDACTED****"));

        // SQL fallback search finds screenshot by OCR text.
        let sql_hits = store
            .search_fallback_sql("Terminal screenshot", 10)
            .unwrap();
        assert_eq!(sql_hits.len(), 1);
        assert_eq!(sql_hits[0].id, img_id);

        // Clear unpinned removes image clip + unreferenced file, keeps pinned note.
        let cleared = store.clear_unpinned().unwrap();
        assert_eq!(cleared, 1);
        assert!(!img_path.exists());
        assert_eq!(store.count_clips().unwrap(), 1);

        drop(store);
        let _ = fs::remove_file(&db_path);
    }
}
