//! RevKit2 Studio — Standalone local CTFer reverse-engineering workbench powered by `edgetools-revkit2-rs`.
//! Zero external web dependencies, zero pollution of the headless edge container image.

mod callgraph;
mod inspector;
mod ctf_crypto;
mod dbg_gdb;
mod gdb_transport;
#[cfg(target_os = "windows")]
mod dbg_win32;
mod debugger;
mod decompile;
mod project;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use edgetools_revkit2_rs::engine::dispatch;
use edgetools_revkit2_rs::engine::request::{
    parse_action_request_json, ActionKind, ActionRequest, QueryKind,
};
use edgetools_revkit2_rs::formats::native::{parse_native_rich, NativeRichInfo};
use edgetools_revkit2_rs::json::{parse_json, JsonValue};
use edgetools_revkit2_rs::sha256::sha256_hex;
use edgetools_revkit2_rs::{DEFAULT_MAX_INPUT_BYTES, TOOL_ID, TOOL_VERSION};
use iced_x86::{Decoder, DecoderOptions, Mnemonic};

use crate::ctf_crypto::{bytes_to_ascii_lossy, bytes_to_hex, solve_crypto};
use crate::debugger::DebuggerManager;
use crate::decompile::{
    build_cfg, cfg_to_json, extract_referenced_data_vas, lift_pseudocode, parse_disasm_lines,
    pseudo_to_json,
};
use crate::project::{parse_hex_bytes, parse_offset, project_store_path, Bookmark, ProjectDb};

static UI_HTML: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    include_str!("ui.html")
        .replace("/* NAVIGATION_MODULE */", include_str!("navigation.js"))
        .replace("/* WORKSPACE_MODULE */", include_str!("workspace.js"))
        .replace("/* EXPERIENCE_MODULE */", include_str!("experience.js"))
        .replace("/* BREAKPOINTS_MODULE */", include_str!("breakpoints.js"))
});
const MAX_UPLOAD_BYTES: usize = DEFAULT_MAX_INPUT_BYTES as usize;
const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 7878;

struct TempSample {
    filename: String,
    path: PathBuf,
    size: u64,
    sha256: String,
    binary_format: String,
    is_owned_temp: bool,
    project_path: PathBuf,
}

impl Drop for TempSample {
    fn drop(&mut self) {
        if self.is_owned_temp {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn debug_image(bytes: &[u8]) -> (String, Option<u64>, Option<u64>) {
    parse_native_rich(bytes).map(|n| {
        // A PIE image normally starts at VA zero. Keep it distinct from an unknown base.
        let elf = bytes.starts_with(b"\x7fELF");
        (n.format, (elf || n.image_base != 0).then_some(n.image_base),
         (elf && n.entry_va != 0).then_some(n.entry_va))
    }).unwrap_or_default()
}

struct SessionState {
    sample: Option<TempSample>,
    project: Option<ProjectDb>,
    dbg: DebuggerManager,
    temp_debug_files: Vec<PathBuf>,
    seq: u64,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.cleanup_temp_debug_files();
    }
}

impl SessionState {
    fn new() -> Self {
        Self {
            sample: None,
            project: None,
            dbg: DebuggerManager::new(),
            temp_debug_files: Vec::new(),
            seq: 0,
        }
    }

    fn cleanup_temp_debug_files(&mut self) {
        for p in self.temp_debug_files.drain(..) {
            let _ = fs::remove_file(p);
        }
    }

    fn set_owned_bytes(&mut self, filename: String, bytes: &[u8]) -> Result<(String, u64, String), String> {
        let sha = sha256_hex(bytes);
        let same = self.sample.as_ref().is_some_and(|file| file.sha256 == sha);
        if self.dbg.snapshot(None).active {
            return Err("调试会话正在使用当前样本，请先分离或停止，再打开文件".into());
        }
        self.cleanup_temp_debug_files();
        self.seq += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp_path = env::temp_dir().join(format!(
            "revkit2_webui_{}_{}_{}.bin",
            process::id(),
            nanos,
            self.seq
        ));
        fs::write(&temp_path, bytes)
            .map_err(|e| format!("failed staging uploaded binary: {}", e))?;
        let clean_name = sanitize_display_name(&filename);
        let size = bytes.len() as u64;
        let proj_path = project_store_path(&sha, None);
        let db = ProjectDb::load_or_create(&proj_path, &sha, &clean_name);
        let (binary_format, base, elf_entry) = debug_image(bytes);
        if !same { self.dbg.set_sample(base, elf_entry); }

        self.sample = Some(TempSample {
            filename: clean_name.clone(),
            path: temp_path,
            size,
            sha256: sha.clone(),
            binary_format,
            is_owned_temp: true,
            project_path: proj_path,
        });
        self.project = Some(db);
        Ok((clean_name, size, sha))
    }

    fn set_local_file(&mut self, path: &Path) -> Result<(String, u64, String), String> {
        self.cleanup_temp_debug_files();
        let meta = fs::metadata(path)
            .map_err(|e| format!("cannot stat '{}': {}", path.display(), e))?;
        if !meta.is_file() {
            return Err(format!("'{}' is not a regular file", path.display()));
        }
        if meta.len() > DEFAULT_MAX_INPUT_BYTES {
            return Err(format!("file size ({} bytes) exceeds 64 MiB limit", meta.len()));
        }
        let bytes = fs::read(path).map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
        let sha = sha256_hex(&bytes);
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(sanitize_display_name)
            .unwrap_or_else(|| "sample.bin".to_string());
        let proj_path = project_store_path(&sha, Some(path));
        let db = ProjectDb::load_or_create(&proj_path, &sha, &name);
        let (binary_format, base, elf_entry) = debug_image(&bytes);
        self.dbg.set_sample(base, elf_entry);

        self.seq += 1;
        self.sample = Some(TempSample {
            filename: name.clone(),
            path: path.to_path_buf(),
            size: meta.len(),
            sha256: sha.clone(),
            binary_format,
            is_owned_temp: false,
            project_path: proj_path,
        });
        self.project = Some(db);
        Ok((name, meta.len(), sha))
    }

    fn save_project(&self) -> Result<(), String> {
        if let (Some(sample), Some(db)) = (&self.sample, &self.project) {
            db.save_to(&sample.project_path)?;
        }
        Ok(())
    }

    fn active_sample_info(&self) -> Option<(String, u64, String, String)> {
        self.sample.as_ref().map(|s| {
            (
                s.filename.clone(),
                s.size,
                s.path.to_string_lossy().into_owned(),
                s.sha256.clone(),
            )
        })
    }

    fn active_project_clone(&self) -> Option<ProjectDb> {
        self.project.clone()
    }
}

fn sanitize_display_name(raw: &str) -> String {
    let base = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("sample.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "sample.bin".to_string()
    } else {
        cleaned
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn print_usage() {
    eprintln!(
        "edgetools-revkit2-webui v{} (RevKit2 Studio powered by {} v{})\n\
         Usage:\n\
         \x20 edgetools-revkit2-webui [sample_file] [--host 127.0.0.1] [--port 7878] [--no-open]\n\
         \x20 edgetools-revkit2-webui --export-html <input_file> <output_report.html>",
        env!("CARGO_PKG_VERSION"),
        TOOL_ID,
        TOOL_VERSION
    );
}

fn build_static_html(filename: &str, size: u64, triage_json: &JsonValue) -> String {
    let payload = JsonValue::obj(vec![
        ("filename", JsonValue::str_val(filename)),
        ("size", JsonValue::Uint(size)),
        ("triage", triage_json.clone()),
        ("static", JsonValue::Bool(true)),
    ]);
    let safe_json = payload.to_compact_string().replace("</", "<\\/");
    let inject = format!(
        "<script id=\"revkit-static-data\" type=\"application/json\">{}</script>",
        safe_json
    );
    UI_HTML.replace("<!--STATIC_SNAPSHOT-->", &inject)
}

fn export_static_html(input_path: &str, output_path: &str) -> Result<(), String> {
    let path = Path::new(input_path);
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat '{}': {}", path.display(), e))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(sanitize_display_name)
        .unwrap_or_else(|| "sample.bin".to_string());
    let req = ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(path.to_string_lossy().into_owned()),
        output_dir: None,
        emit_progress: false,
        ..ActionRequest::default()
    };
    let triage = dispatch(&req).map_err(|(m, _)| m)?;
    let html = build_static_html(&name, meta.len(), &triage);
    let mut out =
        File::create(output_path).map_err(|e| format!("cannot create '{}': {}", output_path, e))?;
    out.write_all(html.as_bytes())
        .map_err(|e| format!("failed writing '{}': {}", output_path, e))?;
    Ok(())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        status,
        content_type,
        body.len()
    )?;
    for &(k, v) in extra_headers {
        write!(stream, "{}: {}\r\n", k, v)?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_json(stream: &mut TcpStream, status: &str, val: &JsonValue) -> std::io::Result<()> {
    let body = val.to_compact_string();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        &[],
    )
}

fn write_json_error(stream: &mut TcpStream, status: &str, message: &str) -> std::io::Result<()> {
    write_json(
        stream,
        status,
        &JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::str_val(message)),
        ]),
    )
}

fn read_body_json(reader: &mut BufReader<TcpStream>, content_len: usize) -> Result<JsonValue, String> {
    if content_len > MAX_JSON_BODY_BYTES {
        return Err("request body too large".to_string());
    }
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body_bytes)
            .map_err(|e| format!("failed reading body: {}", e))?;
    }
    let raw = if body_bytes.is_empty() {
        "{}".to_string()
    } else {
        String::from_utf8_lossy(&body_bytes).into_owned()
    };
    parse_json(&raw)
}

fn extract_hex_bytes_from_disasm_lines(lines: &[JsonValue]) -> Vec<u8> {
    let mut out = Vec::new();
    for line_val in lines {
        if let Some(hex_str) = line_val.get("hex").and_then(|v| v.as_str()) {
            for tok in hex_str.split_whitespace() {
                if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if let Ok(byte) = u8::from_str_radix(tok, 16) {
                        out.push(byte);
                    }
                }
            }
            continue;
        }
        let Some(line) = line_val.as_str() else { continue };
        let Some((_, rhs)) = line.split_once(':') else { continue };
        let hex_part = rhs.split('|').next().unwrap_or(rhs);
        for tok in hex_part.split_whitespace() {
            if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                if let Ok(byte) = u8::from_str_radix(tok, 16) {
                    out.push(byte);
                }
            }
        }
    }
    out
}

fn extract_c_string(chunk: &[u8]) -> Option<String> {
    if chunk.is_empty() {
        return None;
    }
    let end = chunk.iter().position(|&b| b == 0).unwrap_or(chunk.len());
    let slice = &chunk[..end];
    if slice.len() < 2 {
        return None;
    }
    let printable_count = slice
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
        .count();
    if printable_count == slice.len() {
        String::from_utf8(slice.to_vec()).ok()
    } else {
        None
    }
}

fn parse_debug_addr(raw: &str, state: &mut SessionState) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = s.strip_prefix("va:0x").or_else(|| s.strip_prefix("va:0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok();
    }
    // Check register name in current snapshot
    let low = s.to_ascii_lowercase();
    let snap = state.dbg.snapshot(None);
    if let Some(reg) = snap.registers.iter().find(|r| r.name == low) {
        return Some(reg.value);
    }
    u64::from_str_radix(s, 16).ok()
}

fn format_live_hexdump(base_addr: u64, bytes: &[u8]) -> JsonValue {
    let mut lines = Vec::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let off = base_addr + (i * 16) as u64;
        let hex = chunk
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = chunk
            .iter()
            .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
            .collect();
        lines.push(JsonValue::obj(vec![
            ("addr", JsonValue::str_val(format!("0x{:x}", off))),
            ("hex", JsonValue::str_val(hex)),
            ("ascii", JsonValue::str_val(ascii)),
        ]));
    }
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("addr", JsonValue::str_val(format!("0x{:x}", base_addr))),
        ("length", JsonValue::Uint(bytes.len() as u64)),
        ("lines", JsonValue::Array(lines)),
    ])
}

fn parse_va_hex(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// Fast read-only fallback for stripped PE/ELF x86/x64 binaries without `.pdata`/symbols:
/// scans executable sections with `iced-x86` to collect unique direct `call` targets inside code.
fn scan_stripped_call_targets(
    bytes: &[u8],
    native: &NativeRichInfo,
    max_targets: usize,
) -> Vec<(u64, String)> {
    let bits: u32 = match native.bitness {
        32 => 32,
        64 => 64,
        _ => return Vec::new(),
    };
    if !matches!(
        native.arch.to_ascii_lowercase().as_str(),
        "x86" | "x86_64" | "amd64" | "i386" | "x64"
    ) {
        return Vec::new();
    }

    let exec_ranges: Vec<(u64, u64, String)> = native
        .sections
        .iter()
        .filter(|s| s.is_code && s.va != 0 && s.size > 0)
        .map(|s| {
            let span = s.virtual_size.max(s.size);
            (s.va, s.va.saturating_add(span), s.name.clone())
        })
        .collect();
    if exec_ranges.is_empty() {
        return Vec::new();
    }
    let target_sec = |va: u64| -> Option<&str> {
        exec_ranges
            .iter()
            .find(|(lo, hi, _)| va >= *lo && va < *hi)
            .map(|(_, _, n)| n.as_str())
    };
    let is_trampoline_stub = |va: u64| -> bool {
        let Some(sec) = native.sections.iter().find(|s| {
            s.is_code && s.va != 0 && s.size > 0 && va >= s.va && va < s.va.saturating_add(s.size)
        }) else {
            return false;
        };
        let off = sec.offset.saturating_add(va - sec.va) as usize;
        let Some(s) = bytes.get(off..) else {
            return false;
        };
        (s.len() >= 6 && s[..4] == [0x48, 0x83, 0x04, 0x24] && s[5] == 0xc3)
            || (s.len() >= 5 && s[..3] == [0x83, 0x04, 0x24] && s[4] == 0xc3)
            || (s.len() >= 9 && s[..4] == [0x48, 0x81, 0x04, 0x24] && s[8] == 0xc3)
            || (s.len() >= 8 && s[..3] == [0x81, 0x04, 0x24] && s[7] == 0xc3)
    };

    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut found: Vec<(u64, String)> = Vec::new();
    for sec in &native.sections {
        if !sec.is_code || sec.va == 0 || sec.size == 0 {
            continue;
        }
        let start = sec.offset as usize;
        let max_scan = (sec.size as usize).min(2 * 1024 * 1024);
        let Some(end) = start.checked_add(max_scan) else {
            continue;
        };
        if end > bytes.len() {
            continue;
        }
        let code = &bytes[start..end];
        let mut decoder = Decoder::with_ip(bits, code, sec.va, DecoderOptions::NONE);
        for insn in decoder.iter() {
            if insn.mnemonic() == Mnemonic::Call {
                let tgt = insn.near_branch_target();
                if tgt != 0 {
                    if let Some(tsec) = target_sec(tgt) {
                        if !is_trampoline_stub(tgt) && seen.insert(tgt) {
                            found.push((tgt, tsec.to_string()));
                            if found.len() >= max_targets {
                                return found;
                            }
                        }
                    }
                }
            }
        }
    }
    found
}

fn read_target_bytes(
    path_str: &str,
    member: Option<&str>,
    target: &str,
    length: usize,
) -> Result<Vec<u8>, String> {
    let req = ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(path_str.to_string()),
        member: member.map(ToString::to_string),
        target: Some(target.to_string()),
        length: length.clamp(16, 4096),
        transform: Some("raw".to_string()),
        output_dir: None,
        emit_progress: false,
        ..ActionRequest::default()
    };
    let res = dispatch(&req).map_err(|(m, _)| m)?;
    let lines = match res.get("lines") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err("no raw byte lines returned for target".to_string()),
    };
    let mut bytes = extract_hex_bytes_from_disasm_lines(lines);
    if bytes.len() > length {
        bytes.truncate(length);
    }
    Ok(bytes)
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<SessionState>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        return write_json_error(&mut stream, "400 Bad Request", "malformed request line");
    }
    let method = parts[0];
    let raw_target = parts[1];
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    // Browser requests modifying a local debug session must originate here.
    // Command-line clients need not invent an Origin header.
    if method == "POST" && headers.get("origin").is_some_and(|origin| {
        !headers.get("host").is_some_and(|host| origin.eq_ignore_ascii_case(&format!("http://{host}")))
    }) {
        return write_json_error(&mut stream, "403 Forbidden", "跨站请求已拒绝");
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => write_http_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            UI_HTML.as_bytes(),
            &[],
        ),
        ("GET", "/favicon.ico") => {
            write_http_response(&mut stream, "204 No Content", "image/x-icon", b"", &[])
        }
        ("GET", "/api/health") => {
            let guard = state.lock().expect("session lock");
            let mut entries = vec![
                ("ok", JsonValue::Bool(true)),
                ("tool", JsonValue::str_val(TOOL_ID)),
                ("engineVersion", JsonValue::str_val(TOOL_VERSION)),
                ("webuiVersion", JsonValue::str_val(env!("CARGO_PKG_VERSION"))),
                ("hasSample", JsonValue::Bool(guard.sample.is_some())),
            ];
            if let Some(ref s) = guard.sample {
                entries.push(("sampleName", JsonValue::str_val(&s.filename)));
                entries.push(("sampleSize", JsonValue::Uint(s.size)));
                entries.push(("sampleSha256", JsonValue::str_val(&s.sha256)));
            }
            write_json(&mut stream, "200 OK", &JsonValue::obj(entries))
        }
        ("POST", "/api/upload") => {
            if content_len == 0 {
                return write_json_error(&mut stream, "400 Bad Request", "uploaded file is empty");
            }
            if content_len > MAX_UPLOAD_BYTES {
                return write_json_error(&mut stream, "413 Payload Too Large", "file exceeds 64 MiB limit");
            }
            let mut buf = vec![0u8; content_len];
            if let Err(e) = reader.read_exact(&mut buf) {
                return write_json_error(&mut stream, "400 Bad Request", &format!("failed reading upload: {}", e));
            }
            let raw_name = headers
                .get("x-filename")
                .map(|s| percent_decode(s))
                .unwrap_or_else(|| "sample.bin".to_string());

            let (filename, size, sha, path_str, proj_json) = {
                let mut guard = state.lock().expect("session lock");
                match guard.set_owned_bytes(raw_name, &buf) {
                    Ok((name, sz, sha)) => {
                        let p = guard.sample.as_ref().unwrap().path.to_string_lossy().into_owned();
                        let pj = guard.project.as_ref().unwrap().to_json();
                        (name, sz, sha, p, pj)
                    }
                    Err(e) => return write_json_error(&mut stream, "500 Internal Server Error", &e),
                }
            };

            let req = ActionRequest {
                action: ActionKind::Triage,
                input_file: Some(path_str),
                output_dir: None,
                enable_xor_scan: Some(buf.len() <= 2 * 1024 * 1024),
                emit_progress: false,
                ..ActionRequest::default()
            };
            match dispatch(&req) {
                Ok(triage) => write_json(
                    &mut stream,
                    "200 OK",
                    &JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("filename", JsonValue::str_val(&filename)),
                        ("size", JsonValue::Uint(size)),
                        ("sha256", JsonValue::str_val(&sha)),
                        ("triage", triage),
                        ("project", proj_json),
                    ]),
                ),
                Err((msg, err_json)) => write_json(
                    &mut stream,
                    "422 Unprocessable Entity",
                    &JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("error", JsonValue::str_val(msg)),
                        ("detail", err_json),
                    ]),
                ),
            }
        }
        ("POST", "/api/action") => {
            if content_len > MAX_JSON_BODY_BYTES {
                return write_json_error(&mut stream, "413 Payload Too Large", "request body too large");
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_bytes)?;
            }
            let raw_json = if body_bytes.is_empty() {
                "{}".to_string()
            } else {
                String::from_utf8_lossy(&body_bytes).into_owned()
            };
            let mut req = match parse_action_request_json(&raw_json) {
                Ok(r) => r,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let Some((_, _, path_str, _)) = state.lock().expect("session lock").active_sample_info() else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            req.input_file = Some(path_str);
            req.output_dir = None;
            req.emit_progress = false;
            match dispatch(&req) {
                Ok(res) => write_json(&mut stream, "200 OK", &res),
                Err((_, err_json)) => write_json(&mut stream, "422 Unprocessable Entity", &err_json),
            }
        }
        ("POST", "/api/inspect") => {
            match read_body_json(&mut reader, content_len).and_then(|body| inspector::inspect(&body)) {
                Ok(result) => write_json(&mut stream, "200 OK", &result),
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e),
            }
        }
        ("POST", "/api/analyze-func") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let target = body
                .get("target")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("main")
                .to_string();
            let member = body
                .get("member")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let max_insns = body
                .get("max_insns")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(16, 300))
                .unwrap_or(180);

            let (sample_info, project_opt, bin_fmt) = {
                let guard = state.lock().expect("session lock");
                let bf = guard
                    .sample
                    .as_ref()
                    .map(|s| s.binary_format.clone())
                    .unwrap_or_default();
                (guard.active_sample_info(), guard.active_project_clone(), bf)
            };
            let Some((_, _, path_str, sha)) = sample_info else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let proj = project_opt.unwrap_or_else(|| ProjectDb::new(&sha, "sample.bin"));

            let dis_req = ActionRequest {
                action: ActionKind::Disasm,
                input_file: Some(path_str.clone()),
                member: member.clone(),
                target: Some(target.clone()),
                max_insns,
                annotate_xrefs: true,
                output_dir: None,
                emit_progress: false,
                ..ActionRequest::default()
            };
            let dis_json = match dispatch(&dis_req) {
                Ok(r) => r,
                Err((_, err_json)) => return write_json(&mut stream, "422 Unprocessable Entity", &err_json),
            };

            let arch = dis_json.get("arch").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let func_va = dis_json.get("va").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let func_sym = dis_json.get("symbol").and_then(|v| v.as_str()).unwrap_or(&target).to_string();
            let raw_lines: Vec<String> = match dis_json.get("lines") {
                Some(JsonValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect(),
                _ => Vec::new(),
            };

            let parsed_insns = parse_disasm_lines(&raw_lines);
            let (cfg_blocks, cfg_edges) = build_cfg(&parsed_insns, &proj);

            // Resolve inline data-section byte previews & printable C strings for structured decompiler
            let data_vas = extract_referenced_data_vas(&parsed_insns);
            let mut previews = Vec::new();
            let mut data_strings: BTreeMap<u64, String> = BTreeMap::new();
            for dva in data_vas {
                let tgt = format!("va:0x{:x}", dva);
                if let Ok(chunk) = read_target_bytes(&path_str, member.as_deref(), &tgt, 64) {
                    if !chunk.is_empty() {
                        if let Some(s) = extract_c_string(&chunk) {
                            data_strings.insert(dva, s);
                        }
                        if previews.len() < 12 {
                            let short = &chunk[..chunk.len().min(24)];
                            previews.push(JsonValue::obj(vec![
                                ("va", JsonValue::str_val(format!("0x{:x}", dva))),
                                ("hex", JsonValue::str_val(bytes_to_hex(short))),
                                ("ascii", JsonValue::str_val(bytes_to_ascii_lossy(short))),
                            ]));
                        }
                    }
                }
            }

            let decomp =
                lift_pseudocode(&func_sym, &arch, &bin_fmt, &parsed_insns, &proj, &data_strings);

            // Callers via xrefs against VA or symbol
            let caller_query = if !func_va.is_empty() { func_va.as_str() } else { func_sym.as_str() };
            let xref_req = ActionRequest {
                action: ActionKind::Xrefs,
                input_file: Some(path_str.clone()),
                member: member.clone(),
                target: Some(caller_query.to_string()),
                limit: 40,
                output_dir: None,
                emit_progress: false,
                ..ActionRequest::default()
            };
            let callers_arr = match dispatch(&xref_req) {
                Ok(xr) => match xr.get("items") {
                    Some(JsonValue::Array(items)) => items.clone(),
                    _ => Vec::new(),
                },
                Err(_) => Vec::new(),
            };

            let resp = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("target", JsonValue::str_val(&target)),
                ("va", JsonValue::str_val(&func_va)),
                ("symbol", JsonValue::str_val(&func_sym)),
                ("arch", JsonValue::str_val(&arch)),
                ("disasm", dis_json),
                ("cfg", cfg_to_json(&cfg_blocks, &cfg_edges)),
                ("pseudocode", pseudo_to_json(&decomp.lines)),
                (
                    "locals",
                    JsonValue::Array(decomp.locals.iter().map(JsonValue::str_val).collect()),
                ),
                (
                    "callees",
                    JsonValue::Array(decomp.callees.iter().map(JsonValue::str_val).collect()),
                ),
                ("callers", JsonValue::Array(callers_arr)),
                ("outgoingCalls", callgraph::calls_json(&parsed_insns, &proj)),
                ("dataPreviews", JsonValue::Array(previews)),
            ]);
            write_json(&mut stream, "200 OK", &resp)
        }
        ("POST", "/api/functions-all") => {
            let body = read_body_json(&mut reader, content_len).unwrap_or(JsonValue::Null);
            let member = body
                .get("member")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let Some((_, _, path_str, _)) = state.lock().expect("session lock").active_sample_info() else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };

            const MAX_ALL_FUNCS: usize = 10_000;
            const PAGE_SIZE: usize = 200;
            let mut items: Vec<JsonValue> = Vec::new();
            let mut seen_vas: BTreeSet<u64> = BTreeSet::new();
            let mut offset = 0usize;
            let mut truncated = false;
            let mut engine_total = 0usize;

            loop {
                let req = ActionRequest {
                    action: ActionKind::Query,
                    kind: Some(QueryKind::Functions),
                    input_file: Some(path_str.clone()),
                    member: member.clone(),
                    filter: "all".to_string(),
                    limit: PAGE_SIZE,
                    offset,
                    output_dir: None,
                    emit_progress: false,
                    ..ActionRequest::default()
                };
                match dispatch(&req) {
                    Ok(res) => {
                        let total = res
                            .get("budget")
                            .and_then(|b| b.get("total"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as usize;
                        engine_total = engine_total.max(total);
                        let returned = match res.get("items") {
                            Some(JsonValue::Array(arr)) => {
                                let n = arr.len();
                                for it in arr {
                                    if let Some(va) = it
                                        .get("va")
                                        .and_then(|v| v.as_str())
                                        .and_then(parse_va_hex)
                                    {
                                        seen_vas.insert(va);
                                    }
                                    items.push(it.clone());
                                }
                                n
                            }
                            _ => 0,
                        };
                        offset += returned;
                        if returned == 0 || items.len() >= total {
                            break;
                        }
                        if items.len() >= MAX_ALL_FUNCS {
                            truncated = true;
                            break;
                        }
                    }
                    Err((_, err_json)) => {
                        if items.is_empty() {
                            return write_json(&mut stream, "422 Unprocessable Entity", &err_json);
                        }
                        break;
                    }
                }
            }

            // Native metadata: tag entry point & stripped-binary call-target fallback
            let mut entry_va: Option<u64> = None;
            let mut sec_ends: BTreeMap<String, u64> = BTreeMap::new();
            if member.is_none() {
                if let Ok(bytes) = fs::read(&path_str) {
                    if let Some(native) = parse_native_rich(&bytes) {
                        for s in &native.sections {
                            if s.is_code && s.va != 0 && s.size > 0 {
                                sec_ends.insert(
                                    s.name.clone(),
                                    s.va.saturating_add(s.virtual_size.max(s.size)),
                                );
                            }
                        }
                        if native.entry_va != 0 {
                            entry_va = Some(native.entry_va);
                        }
                        if items.len() < 8 {
                            let scanned = scan_stripped_call_targets(&bytes, &native, 2000);
                            for (va, sec_name) in scanned {
                                if seen_vas.insert(va) {
                                    items.push(JsonValue::obj(vec![
                                        ("name", JsonValue::str_val(format!("sub_{:x}", va))),
                                        ("va", JsonValue::str_val(format!("0x{:x}", va))),
                                        ("size", JsonValue::Uint(0)),
                                        ("kind", JsonValue::str_val("call_target")),
                                        ("section", JsonValue::str_val(sec_name)),
                                        ("isUser", JsonValue::Bool(true)),
                                    ]));
                                    if items.len() >= MAX_ALL_FUNCS {
                                        truncated = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Annotate entry point & compute category counts
            let mut count_user = 0usize;
            let mut count_named = 0usize;
            let mut count_native = 0usize;
            let mut count_lib = 0usize;
            let mut final_items: Vec<JsonValue> = Vec::with_capacity(items.len());
            for it in items {
                let name = it.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let va_num = it.get("va").and_then(|v| v.as_str()).and_then(parse_va_hex);
                let is_user = it.get("isUser").and_then(|v| v.as_bool()).unwrap_or(false);
                let is_native = it.get("isNative").and_then(|v| v.as_bool()).unwrap_or(false);
                let is_entry = entry_va.is_some() && va_num == entry_va;
                let is_named = !name.is_empty() && !name.starts_with("sub_") && !name.starts_with('<');
                if is_user {
                    count_user += 1;
                } else {
                    count_lib += 1;
                }
                if is_named {
                    count_named += 1;
                }
                if is_native {
                    count_native += 1;
                }
                if is_entry {
                    if let JsonValue::Object(mut fields) = it {
                        fields.push(("isEntry".to_string(), JsonValue::Bool(true)));
                        final_items.push(JsonValue::Object(fields));
                    } else {
                        final_items.push(it);
                    }
                } else {
                    final_items.push(it);
                }
            }

            final_items.sort_by(|a, b| {
                let va_a = a.get("va").and_then(|v| v.as_str()).and_then(parse_va_hex);
                let va_b = b.get("va").and_then(|v| v.as_str()).and_then(parse_va_hex);
                match (va_a, va_b) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => {
                        let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        na.cmp(nb)
                    }
                }
            });

            // Estimate sizes for stripped `call_target` functions from next VA / section end
            let meta_vas: Vec<(Option<u64>, String)> = final_items
                .iter()
                .map(|it| {
                    (
                        it.get("va").and_then(|v| v.as_str()).and_then(parse_va_hex),
                        it.get("section")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .collect();
            for (idx, it) in final_items.iter_mut().enumerate() {
                let cur_sz = it.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                let is_call_tgt = it.get("kind").and_then(|v| v.as_str()) == Some("call_target");
                if cur_sz == 0 && is_call_tgt {
                    if let Some(va) = meta_vas[idx].0 {
                        let sec = &meta_vas[idx].1;
                        let sec_end = sec_ends.get(sec).copied();
                        let next_same_sec = meta_vas
                            .get(idx + 1)
                            .filter(|(nva, nsec)| nva.is_some() && nsec == sec)
                            .and_then(|(nva, _)| *nva);
                        let est_end = match (next_same_sec, sec_end) {
                            (Some(nva), Some(send)) => nva.min(send),
                            (Some(nva), None) => nva,
                            (None, Some(send)) => send,
                            (None, None) => va,
                        };
                        if est_end > va {
                            if let JsonValue::Object(ref mut fields) = it {
                                for (k, v) in fields.iter_mut() {
                                    if k == "size" {
                                        *v = JsonValue::Uint(est_end - va);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let total_out = final_items.len();
            write_json(
                &mut stream,
                "200 OK",
                &JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("total", JsonValue::Uint(total_out as u64)),
                    ("truncated", JsonValue::Bool(truncated || engine_total > total_out)),
                    (
                        "counts",
                        JsonValue::obj(vec![
                            ("all", JsonValue::Uint(total_out as u64)),
                            ("user", JsonValue::Uint(count_user as u64)),
                            ("named", JsonValue::Uint(count_named as u64)),
                            ("native", JsonValue::Uint(count_native as u64)),
                            ("library", JsonValue::Uint(count_lib as u64)),
                        ]),
                    ),
                    ("items", JsonValue::Array(final_items)),
                ]),
            )
        }
        ("POST", "/api/crypto-solve") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let algo = body.get("algo").and_then(|v| v.as_str()).unwrap_or("xor_bruteforce");
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let alphabet = body.get("alphabet").and_then(|v| v.as_str()).unwrap_or("");
            let rounds = body.get("rounds").and_then(|v| v.as_u64()).unwrap_or(32) as u32;

            let data_bytes = if let Some(hex_str) = body.get("dataHex").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                match parse_hex_bytes(hex_str) {
                    Ok(b) => b,
                    Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
                }
            } else {
                let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("off:0x0");
                let member = body.get("member").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
                let length = body.get("length").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                let Some((_, _, path_str, _)) = state.lock().expect("session lock").active_sample_info() else {
                    return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
                };
                match read_target_bytes(&path_str, member, target, length.clamp(16, 4096)) {
                    Ok(b) => b,
                    Err(e) => return write_json_error(&mut stream, "422 Unprocessable Entity", &e),
                }
            };

            match solve_crypto(algo, &data_bytes, key, alphabet, rounds) {
                Ok(res) => write_json(&mut stream, "200 OK", &res),
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e),
            }
        }
        ("GET", "/api/project") => {
            let guard = state.lock().expect("session lock");
            let Some(ref proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            write_json(&mut stream, "200 OK", &proj.to_json())
        }
        ("POST", "/api/project/rename") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim();
            let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            if key.is_empty() {
                return write_json_error(&mut stream, "400 Bad Request", "missing key");
            }
            let mut guard = state.lock().expect("session lock");
            let Some(ref mut proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let nk = ProjectDb::normalize_key(key);
            if name.is_empty() {
                proj.renames.remove(&nk);
            } else {
                proj.renames.insert(nk, name.to_string());
            }
            let out = proj.to_json();
            let _ = guard.save_project();
            write_json(&mut stream, "200 OK", &out)
        }
        ("POST", "/api/project/comment") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim();
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
            if key.is_empty() {
                return write_json_error(&mut stream, "400 Bad Request", "missing key");
            }
            let mut guard = state.lock().expect("session lock");
            let Some(ref mut proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let nk = ProjectDb::normalize_key(key);
            if text.is_empty() {
                proj.comments.remove(&nk);
            } else {
                proj.comments.insert(nk, text.to_string());
            }
            let out = proj.to_json();
            let _ = guard.save_project();
            write_json(&mut stream, "200 OK", &out)
        }
        ("POST", "/api/project/bookmark") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let op = body.get("op").and_then(|v| v.as_str()).unwrap_or("add");
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("").trim();
            if target.is_empty() {
                return write_json_error(&mut stream, "400 Bad Request", "missing target");
            }
            let mut guard = state.lock().expect("session lock");
            let Some(ref mut proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            if op == "remove" {
                proj.bookmarks.retain(|b| b.target != target);
            } else {
                let label = body.get("label").and_then(|v| v.as_str()).unwrap_or(target).trim();
                let color = body.get("color").and_then(|v| v.as_str()).unwrap_or("amber").trim();
                if let Some(existing) = proj.bookmarks.iter_mut().find(|b| b.target == target) {
                    existing.label = label.to_string();
                    existing.color = color.to_string();
                } else {
                    proj.bookmarks.push(Bookmark {
                        target: target.to_string(),
                        label: label.to_string(),
                        color: color.to_string(),
                    });
                }
            }
            let out = proj.to_json();
            let _ = guard.save_project();
            write_json(&mut stream, "200 OK", &out)
        }
        ("POST", "/api/project/notes") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let notes = body.get("notes").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut guard = state.lock().expect("session lock");
            let Some(ref mut proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            proj.notes = notes;
            let out = proj.to_json();
            let _ = guard.save_project();
            write_json(&mut stream, "200 OK", &out)
        }
        ("POST", "/api/project/patch") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let op = body.get("op").and_then(|v| v.as_str()).unwrap_or("set");
            let mut guard = state.lock().expect("session lock");
            let sample_size = guard.sample.as_ref().map(|s| s.size).unwrap_or(0);
            let Some(ref mut proj) = guard.project else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            if op == "clear" {
                proj.patches.clear();
            } else if op == "delete" {
                let Some(off) = body.get("offset").and_then(|v| v.as_str()).and_then(parse_offset) else {
                    return write_json_error(&mut stream, "400 Bad Request", "invalid offset");
                };
                proj.patches.remove(&off);
            } else {
                let Some(off) = body.get("offset").and_then(|v| v.as_str()).and_then(parse_offset) else {
                    return write_json_error(&mut stream, "400 Bad Request", "invalid offset (use 0x... or decimal)");
                };
                let hex_str = body.get("hexBytes").and_then(|v| v.as_str()).unwrap_or("");
                let bytes = match parse_hex_bytes(hex_str) {
                    Ok(b) => b,
                    Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
                };
                if off + bytes.len() as u64 > sample_size {
                    return write_json_error(&mut stream, "400 Bad Request", "patch exceeds file length");
                }
                for (i, b) in bytes.into_iter().enumerate() {
                    proj.patches.insert(off + i as u64, b);
                }
            }
            let out = proj.to_json();
            let _ = guard.save_project();
            write_json(&mut stream, "200 OK", &out)
        }
        ("GET", "/api/export-patched") => {
            let (sample_info, proj_opt) = {
                let guard = state.lock().expect("session lock");
                (guard.active_sample_info(), guard.active_project_clone())
            };
            let Some((fname, _, path_str, _)) = sample_info else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let proj = proj_opt.unwrap();
            let orig = match fs::read(&path_str) {
                Ok(b) => b,
                Err(e) => return write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
            };
            match proj.apply_patches(&orig) {
                Ok(patched) => {
                    let dl = format!("attachment; filename=\"{}.patched\"", sanitize_display_name(&fname));
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/octet-stream",
                        &patched,
                        &[("Content-Disposition", &dl)],
                    )
                }
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e),
            }
        }
        ("GET", "/api/export-project") => {
            let guard = state.lock().expect("session lock");
            let (Some(sample), Some(proj)) = (&guard.sample, &guard.project) else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let body = proj.to_json().to_pretty_string();
            let dl = format!("attachment; filename=\"{}.rkproj.json\"", sanitize_display_name(&sample.filename));
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                &[("Content-Disposition", &dl)],
            )
        }
        ("POST", "/api/import-project") => {
            if content_len > MAX_JSON_BODY_BYTES {
                return write_json_error(&mut stream, "413 Payload Too Large", "project file too large");
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_bytes)?;
            }
            let raw = String::from_utf8_lossy(&body_bytes).into_owned();
            let mut guard = state.lock().expect("session lock");
            let Some((fname, _, _, sha)) = guard.active_sample_info() else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            match ProjectDb::from_json(&raw, &sha, &fname) {
                Ok(mut db) => {
                    db.sha256 = sha;
                    db.filename = fname;
                    let out = db.to_json();
                    guard.project = Some(db);
                    let _ = guard.save_project();
                    write_json(&mut stream, "200 OK", &out)
                }
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e),
            }
        }
        ("GET", "/api/debug/state") => {
            let mut guard = state.lock().expect("session lock");
            let proj = guard.project.clone();
            let snap = guard.dbg.snapshot(proj.as_ref());
            write_json(&mut stream, "200 OK", &snap.to_json())
        }
        ("GET", "/api/debug/processes") => match DebuggerManager::list_processes() {
            Ok(list) => {
                let arr = list
                    .into_iter()
                    .map(|p| {
                        JsonValue::obj(vec![
                            ("pid", JsonValue::Uint(p.pid as u64)),
                            ("ppid", JsonValue::Uint(p.ppid as u64)),
                            ("name", JsonValue::str_val(&p.name)),
                        ])
                    })
                    .collect();
                write_json(
                    &mut stream,
                    "200 OK",
                    &JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("items", JsonValue::Array(arr))]),
                )
            }
            Err(e) => write_json_error(&mut stream, "500 Internal Server Error", &e),
        },
        ("POST", "/api/debug/launch") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let args = body.get("args").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let cwd_opt = body
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let stop_at_entry = body.get("stopAtEntry").and_then(|v| v.as_bool()).unwrap_or(true);
            let stop_at_va = body
                .get("stopAtVa")
                .and_then(|v| v.as_str())
                .and_then(parse_va_hex);
            let use_patched = body.get("usePatched").and_then(|v| v.as_bool()).unwrap_or(false);

            let mut guard = state.lock().expect("session lock");
            // A running executable cannot be overwritten on Windows. Stage the
            // replacement under a new name, then release old files after restart.
            guard.seq += 1;
            let tmp_count = guard.temp_debug_files.len();
            let launch_path = if let Some(custom_path) = body
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                PathBuf::from(custom_path)
            } else if let Some(ref sample) = guard.sample {
                if use_patched {
                    let orig = match fs::read(&sample.path) {
                        Ok(b) => b,
                        Err(e) => return write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()),
                    };
                    let patched = match guard.project.as_ref().unwrap().apply_patches(&orig) {
                        Ok(b) => b,
                        Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
                    };
                    let p_out = env::temp_dir().join(format!("revkit2_patched_{}_{}.exe", process::id(), guard.seq));
                    if let Err(e) = fs::write(&p_out, &patched) {
                        return write_json_error(&mut stream, "500 Internal Server Error", &e.to_string());
                    }
                    guard.temp_debug_files.push(p_out.clone());
                    p_out
                } else if sample.is_owned_temp {
                    // Windows CreateProcessW requires .exe extension when uploaded as .bin
                    let exe_copy = env::temp_dir().join(format!(
                        "revkit2_dbg_{}_{}.exe",
                        process::id(),
                        guard.seq
                    ));
                    if let Err(e) = fs::copy(&sample.path, &exe_copy) {
                        return write_json_error(&mut stream, "500 Internal Server Error", &e.to_string());
                    }
                    guard.temp_debug_files.push(exe_copy.clone());
                    exe_copy
                } else {
                    sample.path.clone()
                }
            } else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };

            if let Err(e) = guard
                .dbg
                .launch_win32(&launch_path, &args, cwd_opt.as_deref(), stop_at_entry, stop_at_va)
            {
                return write_json_error(&mut stream, "422 Unprocessable Entity", &e);
            }
            let mut old = guard.temp_debug_files.drain(..tmp_count).collect::<Vec<_>>();
            old.retain(|p| fs::remove_file(p).is_err() && p.exists());
            guard.temp_debug_files.extend(old);
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(180));
            let mut guard = state.lock().expect("session lock");
            let snap = guard.dbg.snapshot(proj.as_ref());
            write_json(&mut stream, "200 OK", &snap.to_json())
        }
        ("POST", "/api/debug/attach") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let Some(pid) = body.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32) else {
                return write_json_error(&mut stream, "400 Bad Request", "missing numeric 'pid'");
            };
            let mut guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.attach_win32(pid) {
                return write_json_error(&mut stream, "422 Unprocessable Entity", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(180));
            let mut guard = state.lock().expect("session lock");
            let snap = guard.dbg.snapshot(proj.as_ref());
            write_json(&mut stream, "200 OK", &snap.to_json())
        }
        ("POST", "/api/debug/connect-gdb") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let host = body.get("host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1");
            let port = match body.get("port") {
                None => 1234,
                Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
                    Some(port) if port > 0 => port,
                    _ => return write_json_error(&mut stream, "400 Bad Request", "端口必须在 1 到 65535 之间"),
                },
            };
            let arch = body.get("arch").and_then(|v| v.as_str()).unwrap_or("x86_64");
            let ubuntu = body.get("ubuntu").and_then(|v| v.as_bool()) == Some(true);
            if ubuntu && (host != "127.0.0.1" || !stream.peer_addr()?.ip().is_loopback()
                || body.get("waitLocal").and_then(|v| v.as_bool()) == Some(true)) {
                return write_json_error(&mut stream, "400 Bad Request", "Ubuntu 直连仅支持本机回环地址");
            }
            // The UI may wait for a single local WSL listener. Keep the socket that
            // actually connected: gdbserver --once only accepts one session.
            let local_stream = if body.get("waitLocal").and_then(|v| v.as_bool()) == Some(true) {
                if host != "127.0.0.1" {
                    return write_json_error(&mut stream, "400 Bad Request", "Expected loopback and a valid port");
                }
                let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                match TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(160)) {
                    Ok(s) => Some(s),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {
                        return write_json(&mut stream, "200 OK", &JsonValue::obj(vec![("waiting", JsonValue::Bool(true))]));
                    }
                    Err(e) => return write_json_error(&mut stream, "422 Unprocessable Entity", &e.to_string()),
                }
            } else { None };
            let mut guard = state.lock().expect("session lock");
            let connected = match local_stream {
                Some(socket) => guard.dbg.use_local_gdb(socket, arch),
                None if ubuntu => guard.dbg.use_ubuntu_gdb(port, arch),
                None => guard.dbg.connect_gdb(host, port, arch),
            };
            if let Err(e) = connected {
                return write_json_error(&mut stream, "422 Unprocessable Entity", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(150));
            let mut guard = state.lock().expect("session lock");
            let snap = guard.dbg.snapshot(proj.as_ref());
            write_json(&mut stream, "200 OK", &snap.to_json())
        }
        ("POST", "/api/debug/continue") => {
            let guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.continue_run() {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(80));
            let mut guard = state.lock().expect("session lock");
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/pause") => {
            let guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.pause() {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(120));
            let mut guard = state.lock().expect("session lock");
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/step-into") => {
            let guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.step_into() {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(80));
            let mut guard = state.lock().expect("session lock");
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/step-over") => {
            let guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.step_over() {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(90));
            let mut guard = state.lock().expect("session lock");
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/run-to") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let raw_addr = body.get("addr").and_then(|v| v.as_str()).unwrap_or("");
            let mut guard = state.lock().expect("session lock");
            let Some(addr) = parse_debug_addr(raw_addr, &mut guard) else {
                return write_json_error(&mut stream, "400 Bad Request", "invalid run-to address");
            };
            if let Err(e) = guard.dbg.run_to(addr) {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            drop(guard);
            thread::sleep(std::time::Duration::from_millis(90));
            let mut guard = state.lock().expect("session lock");
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/stop") => {
            let body = read_body_json(&mut reader, content_len).unwrap_or(JsonValue::Null);
            let detach = body.get("detach").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut guard = state.lock().expect("session lock");
            if let Err(e) = guard.dbg.stop(detach) {
                return write_json_error(&mut stream, "422 Unprocessable Entity", &e);
            }
            let proj = guard.project.clone();
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/bp") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let op = body.get("op").and_then(|v| v.as_str()).unwrap_or("toggle").to_string();
            let label = body.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut guard = state.lock().expect("session lock");
            let addr = body
                .get("addr")
                .and_then(|v| v.as_str())
                .and_then(|s| parse_debug_addr(s, &mut guard));
            let static_va = body
                .get("staticVa")
                .and_then(|v| v.as_str())
                .and_then(|s| parse_debug_addr(s, &mut guard));
            if let Err(e) = guard.dbg.bp_op(&op, addr, static_va, label) {
                return write_json_error(&mut stream, "400 Bad Request", &e);
            }
            let proj = guard.project.clone();
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/mem") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let raw_addr = body.get("addr").and_then(|v| v.as_str()).unwrap_or("");
            let len = body
                .get("length")
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .clamp(16, 4096) as usize;
            let mut guard = state.lock().expect("session lock");
            let Some(addr) = parse_debug_addr(raw_addr, &mut guard) else {
                return write_json_error(&mut stream, "400 Bad Request", "invalid memory address or register");
            };
            match guard.dbg.read_mem(addr, len) {
                Ok(bytes) => write_json(&mut stream, "200 OK", &format_live_hexdump(addr, &bytes)),
                Err(e) => write_json_error(&mut stream, "422 Unprocessable Entity", &e),
            }
        }
        ("POST", "/api/debug/mem-write") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let raw_addr = body.get("addr").and_then(|v| v.as_str()).unwrap_or("");
            let hex = body.get("hexBytes").and_then(|v| v.as_str()).unwrap_or("");
            let data = match parse_hex_bytes(hex) {
                Ok(b) => b,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let mut guard = state.lock().expect("session lock");
            let Some(addr) = parse_debug_addr(raw_addr, &mut guard) else {
                return write_json_error(&mut stream, "400 Bad Request", "invalid address");
            };
            match guard.dbg.write_mem(addr, &data) {
                Ok(()) => write_json(
                    &mut stream,
                    "200 OK",
                    &JsonValue::obj(vec![("ok", JsonValue::Bool(true))]),
                ),
                Err(e) => write_json_error(&mut stream, "422 Unprocessable Entity", &e),
            }
        }
        ("POST", "/api/debug/reg-write") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let raw_val = body.get("value").and_then(|v| v.as_str()).unwrap_or("");
            let mut guard = state.lock().expect("session lock");
            let Some(val) = parse_debug_addr(raw_val, &mut guard) else {
                return write_json_error(&mut stream, "400 Bad Request", "invalid register value");
            };
            if let Err(e) = guard.dbg.write_reg(&name, val) {
                return write_json_error(&mut stream, "422 Unprocessable Entity", &e);
            }
            let proj = guard.project.clone();
            write_json(&mut stream, "200 OK", &guard.dbg.snapshot(proj.as_ref()).to_json())
        }
        ("POST", "/api/debug/stdin") => {
            let body = match read_body_json(&mut reader, content_len) {
                Ok(v) => v,
                Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
            };
            let mut text = body.get("data").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_hex = body.get("hex").and_then(|v| v.as_bool()).unwrap_or(false);
            let newline = body.get("newline").and_then(|v| v.as_bool()).unwrap_or(true);
            let payload_bytes = if is_hex {
                match parse_hex_bytes(&text) {
                    Ok(b) => b,
                    Err(e) => return write_json_error(&mut stream, "400 Bad Request", &e),
                }
            } else {
                if newline && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.into_bytes()
            };
            let guard = state.lock().expect("session lock");
            match guard.dbg.send_stdin(&payload_bytes) {
                Ok(()) => write_json(
                    &mut stream,
                    "200 OK",
                    &JsonValue::obj(vec![("ok", JsonValue::Bool(true))]),
                ),
                Err(e) => write_json_error(&mut stream, "422 Unprocessable Entity", &e),
            }
        }
        ("POST", "/api/export-html") => {
            let Some((fname, fsize, path_str, _)) = state.lock().expect("session lock").active_sample_info() else {
                return write_json_error(&mut stream, "400 Bad Request", "no sample loaded yet");
            };
            let req = ActionRequest {
                action: ActionKind::Triage,
                input_file: Some(path_str),
                output_dir: None,
                enable_xor_scan: Some(fsize <= 2 * 1024 * 1024),
                emit_progress: false,
                ..ActionRequest::default()
            };
            match dispatch(&req) {
                Ok(triage) => {
                    let html = build_static_html(&fname, fsize, &triage);
                    let dl_name = format!(
                        "attachment; filename=\"{}-revkit-report.html\"",
                        sanitize_display_name(&fname)
                    );
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        html.as_bytes(),
                        &[("Content-Disposition", &dl_name)],
                    )
                }
                Err((msg, _)) => write_json_error(&mut stream, "422 Unprocessable Entity", &msg),
            }
        }
        _ => write_json_error(&mut stream, "404 Not Found", "route not found"),
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let mut host = DEFAULT_HOST.to_string();
    let mut port = DEFAULT_PORT;
    let mut explicit_port = false;
    let mut auto_open = true;
    let mut startup_file: Option<String> = None;
    let mut export_pair: Option<(String, String)> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!(
                    "edgetools-revkit2-webui {} (RevKit2 Studio / engine {} {})",
                    env!("CARGO_PKG_VERSION"),
                    TOOL_ID,
                    TOOL_VERSION
                );
                process::exit(0);
            }
            "--host" => host = args.next().unwrap_or_else(|| DEFAULT_HOST.to_string()),
            "-p" | "--port" => {
                let raw = args.next().unwrap_or_else(|| DEFAULT_PORT.to_string());
                port = raw.parse().unwrap_or(DEFAULT_PORT);
                explicit_port = true;
            }
            "--no-open" => auto_open = false,
            "--export-html" => {
                let input = args.next().unwrap_or_else(|| {
                    eprintln!("error: --export-html requires <input_file> <output_report.html>");
                    process::exit(2);
                });
                let output = args.next().unwrap_or_else(|| {
                    eprintln!("error: --export-html requires <output_report.html>");
                    process::exit(2);
                });
                export_pair = Some((input, output));
            }
            other if !other.starts_with('-') && startup_file.is_none() => {
                startup_file = Some(other.to_string());
            }
            other => {
                eprintln!("error: unknown argument '{}'", other);
                print_usage();
                process::exit(2);
            }
        }
    }

    if let Some((input, output)) = export_pair {
        match export_static_html(&input, &output) {
            Ok(()) => {
                println!("Exported offline HTML report to {}", output);
                process::exit(0);
            }
            Err(e) => {
                eprintln!("error: {}", e);
                process::exit(1);
            }
        }
    }

    let state = Arc::new(Mutex::new(SessionState::new()));
    if let Some(ref fpath) = startup_file {
        let mut guard = state.lock().expect("session lock");
        match guard.set_local_file(Path::new(fpath)) {
            Ok((name, sz, _)) => eprintln!("Loaded startup sample: {} ({} bytes)", name, sz),
            Err(e) => {
                eprintln!("error loading '{}': {}", fpath, e);
                process::exit(1);
            }
        }
    }

    let mut chosen_addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&chosen_addr) {
        Ok(l) => l,
        Err(e) if !explicit_port && e.kind() == std::io::ErrorKind::AddrInUse => {
            let mut found = None;
            for offset in 1..=20u16 {
                let cand_port = port.saturating_add(offset);
                let cand = format!("{}:{}", host, cand_port);
                if let Ok(l) = TcpListener::bind(&cand) {
                    eprintln!(
                        "Port {} in use, switched to http://{}:{}",
                        port, host, cand_port
                    );
                    chosen_addr = cand;
                    found = Some(l);
                    break;
                }
            }
            match found {
                Some(l) => l,
                None => {
                    eprintln!("error: failed to bind {}: {} (and ports {}..={})", chosen_addr, e, port + 1, port + 20);
                    process::exit(1);
                }
            }
        }
        Err(e) => {
            eprintln!("error: failed to bind {}: {}", chosen_addr, e);
            process::exit(1);
        }
    };
    let actual_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or(chosen_addr);
    let url = format!("http://{}", actual_addr);
    println!("RevKit2 Studio running at {}", url);
    println!("Press Ctrl+C to stop.");

    if auto_open {
        open_browser(&url);
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    let _ = handle_client(stream, st);
                });
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgetools_revkit2_rs::engine::model::RichSection;

    #[test]
    fn stripped_call_target_scan_finds_in_section_calls() {
        // x64 code at VA 0x401000:
        //   0x401000: e8 0b 00 00 00   call 0x401010   (inside .text -> KEEP)
        //   0x401005: e8 f6 50 00 00   call 0x406100   (outside .text -> IGNORE)
        //   0x40100a: 90 90 90 90 90 c3
        let code = vec![
            0xe8, 0x0b, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x50, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90,
            0x90, 0xc3, 0xc3,
        ];
        let native = NativeRichInfo {
            format: "PE".to_string(),
            arch: "x86_64".to_string(),
            bitness: 64,
            little_endian: true,
            subsystem: None,
            image_base: 0x400000,
            entry_va: 0x401000,
            entry_rva: 0x1000,
            entry_off: Some(0),
            sections: vec![RichSection {
                name: ".text".to_string(),
                va: 0x401000,
                rva: 0x1000,
                offset: 0,
                size: code.len() as u64,
                virtual_size: 0x100,
                permissions: "r-x".to_string(),
                entropy: 0.0,
                is_code: true,
                is_debug: false,
            }],
            symbols: Vec::new(),
            pdata_functions: Vec::new(),
            plt_stubs: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            pdb_path: None,
            rich_header: Vec::new(),
            tls_callbacks: Vec::new(),
            dot_net: None,
            go_version: None,
            interp: None,
            soname: None,
            has_dwarf: false,
            stripped: true,
            overlay: None,
            mitigations: Vec::new(),
            warnings: Vec::new(),
        };
        let hits = scan_stripped_call_targets(&code, &native, 100);
        assert_eq!(hits, vec![(0x401010, ".text".to_string())]);
    }
}
