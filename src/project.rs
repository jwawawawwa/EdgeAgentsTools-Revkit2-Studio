//! Persistent reverse-engineering project state (lightweight `.idb` equivalent).
//! Stores renames, comments, bookmarks, notes, and non-destructive binary patches as JSON.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use edgetools_revkit2_rs::json::{parse_json, JsonValue};

#[derive(Debug, Clone)]
pub struct Bookmark {
    pub target: String,
    pub label: String,
    pub color: String,
}

#[derive(Debug, Clone)]
pub struct ProjectDb {
    pub sha256: String,
    pub filename: String,
    pub renames: BTreeMap<String, String>,
    pub comments: BTreeMap<String, String>,
    pub bookmarks: Vec<Bookmark>,
    pub notes: String,
    pub patches: BTreeMap<u64, u8>,
}

impl ProjectDb {
    pub fn new(sha256: &str, filename: &str) -> Self {
        Self {
            sha256: sha256.to_string(),
            filename: filename.to_string(),
            renames: BTreeMap::new(),
            comments: BTreeMap::new(),
            bookmarks: Vec::new(),
            notes: String::new(),
            patches: BTreeMap::new(),
        }
    }

    pub fn normalize_key(raw: &str) -> String {
        let s = raw.trim();
        let low = s.to_ascii_lowercase();
        if let Some(hex) = low.strip_prefix("va:0x") {
            return format!("0x{}", hex.trim_start_matches('0').max_non_empty());
        }
        if let Some(hex) = low.strip_prefix("0x") {
            return format!("0x{}", hex.trim_start_matches('0').max_non_empty());
        }
        s.to_string()
    }

    pub fn resolve_rename(&self, key: &str) -> Option<&str> {
        let norm = Self::normalize_key(key);
        self.renames
            .get(&norm)
            .or_else(|| self.renames.get(key.trim()))
            .map(|s| s.as_str())
    }

    pub fn to_json(&self) -> JsonValue {
        let renames_obj = self
            .renames
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::str_val(v)))
            .collect();
        let comments_obj = self
            .comments
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::str_val(v)))
            .collect();
        let bookmarks_arr = self
            .bookmarks
            .iter()
            .map(|b| {
                JsonValue::obj(vec![
                    ("target", JsonValue::str_val(&b.target)),
                    ("label", JsonValue::str_val(&b.label)),
                    ("color", JsonValue::str_val(&b.color)),
                ])
            })
            .collect();
        let patches_arr = self
            .patches
            .iter()
            .map(|(off, byte)| {
                JsonValue::obj(vec![
                    ("offset", JsonValue::str_val(format!("0x{:x}", off))),
                    ("offsetDec", JsonValue::Uint(*off)),
                    ("byte", JsonValue::str_val(format!("{:02x}", byte))),
                ])
            })
            .collect();

        JsonValue::obj(vec![
            ("schemaVersion", JsonValue::str_val("1.0.0")),
            ("sha256", JsonValue::str_val(&self.sha256)),
            ("filename", JsonValue::str_val(&self.filename)),
            ("renames", JsonValue::Object(renames_obj)),
            ("comments", JsonValue::Object(comments_obj)),
            ("bookmarks", JsonValue::Array(bookmarks_arr)),
            ("notes", JsonValue::str_val(&self.notes)),
            ("patches", JsonValue::Array(patches_arr)),
        ])
    }

    pub fn from_json(raw: &str, fallback_sha: &str, fallback_name: &str) -> Result<Self, String> {
        let val = parse_json(raw)?;
        let sha256 = val
            .get("sha256")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_sha)
            .to_string();
        let filename = val
            .get("filename")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_name)
            .to_string();

        let mut db = Self::new(&sha256, &filename);
        if let Some(JsonValue::Object(entries)) = val.get("renames") {
            for (k, v) in entries {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        db.renames.insert(Self::normalize_key(k), trimmed.to_string());
                    }
                }
            }
        }
        if let Some(JsonValue::Object(entries)) = val.get("comments") {
            for (k, v) in entries {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        db.comments.insert(Self::normalize_key(k), trimmed.to_string());
                    }
                }
            }
        }
        if let Some(JsonValue::Array(items)) = val.get("bookmarks") {
            for it in items {
                let target = it.get("target").and_then(|v| v.as_str()).unwrap_or("").trim();
                if target.is_empty() {
                    continue;
                }
                let label = it
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(target)
                    .trim();
                let color = it
                    .get("color")
                    .and_then(|v| v.as_str())
                    .unwrap_or("amber")
                    .trim();
                db.bookmarks.push(Bookmark {
                    target: target.to_string(),
                    label: label.to_string(),
                    color: color.to_string(),
                });
            }
        }
        if let Some(n) = val.get("notes").and_then(|v| v.as_str()) {
            db.notes = n.to_string();
        }
        if let Some(JsonValue::Array(items)) = val.get("patches") {
            for it in items {
                let off_opt = it
                    .get("offsetDec")
                    .and_then(|v| v.as_u64())
                    .or_else(|| it.get("offset").and_then(|v| v.as_str()).and_then(parse_offset));
                let byte_opt = it
                    .get("byte")
                    .and_then(|v| v.as_str())
                    .and_then(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok());
                if let (Some(off), Some(b)) = (off_opt, byte_opt) {
                    db.patches.insert(off, b);
                }
            }
        }
        Ok(db)
    }

    pub fn load_or_create(path: &Path, sha256: &str, filename: &str) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut db) = Self::from_json(&raw, sha256, filename) {
                db.sha256 = sha256.to_string();
                db.filename = filename.to_string();
                return db;
            }
        }
        Self::new(sha256, filename)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating project dir '{}': {}", parent.display(), e))?;
        }
        let body = self.to_json().to_pretty_string();
        fs::write(path, body)
            .map_err(|e| format!("failed saving project '{}': {}", path.display(), e))
    }

    pub fn apply_patches(&self, original: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = original.to_vec();
        for (&off, &byte) in &self.patches {
            let idx = usize::try_from(off).map_err(|_| format!("patch offset 0x{:x} overflows usize", off))?;
            if idx >= out.len() {
                return Err(format!(
                    "patch offset 0x{:x} exceeds file length (0x{:x})",
                    off,
                    out.len()
                ));
            }
            out[idx] = byte;
        }
        Ok(out)
    }
}

trait StrZeroFallback {
    fn max_non_empty(&self) -> &str;
}
impl StrZeroFallback for str {
    fn max_non_empty(&self) -> &str {
        if self.is_empty() { "0" } else { self }
    }
}

pub fn parse_offset(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    let s = s.strip_prefix("off:").unwrap_or(&s);
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

pub fn parse_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != ':' && *c != '-')
        .collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err("expected an even number of hex digits".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex encoding".to_string())?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte '{}'", s))?;
        out.push(b);
    }
    Ok(out)
}

pub fn project_store_path(sha256: &str, local_sample_path: Option<&Path>) -> PathBuf {
    if let Some(p) = local_sample_path {
        let mut s = p.as_os_str().to_os_string();
        s.push(".rkproj.json");
        return PathBuf::from(s);
    }
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let safe_sha: String = sha256
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(64)
        .collect();
    base.join("RevKit2")
        .join("projects")
        .join(format!("{}.rkproj.json", if safe_sha.is_empty() { "default" } else { &safe_sha }))
}
