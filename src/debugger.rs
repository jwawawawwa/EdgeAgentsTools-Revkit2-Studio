//! Shared debugger types, live disassembly/step-over helpers (`iced-x86`),
//! console ring buffer, and dual-backend `DebuggerManager`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use edgetools_revkit2_rs::json::JsonValue;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Mnemonic};

use crate::project::ProjectDb;

pub const MAX_CONSOLE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone)]
pub struct ConsoleBuffer {
    inner: Arc<Mutex<ConsoleState>>,
}

#[derive(Debug)]
struct ConsoleState {
    buf: Vec<u8>,
    seq: u64,
}

impl Default for ConsoleBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ConsoleState {
                buf: Vec::new(),
                seq: 0,
            })),
        }
    }

    pub fn append_bytes(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut st = self.inner.lock().expect("console lock");
        st.buf.extend_from_slice(data);
        if st.buf.len() > MAX_CONSOLE_BYTES {
            let excess = st.buf.len() - MAX_CONSOLE_BYTES;
            st.buf.drain(0..excess);
        }
        st.seq += 1;
    }

    pub fn append_line(&self, line: &str) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        self.append_bytes(&bytes);
    }

    pub fn snapshot(&self) -> (u64, String) {
        let st = self.inner.lock().expect("console lock");
        (st.seq, String::from_utf8_lossy(&st.buf).into_owned())
    }
}

#[derive(Debug, Clone)]
pub struct RegEntry {
    pub name: String,
    pub value: u64,
    pub width: u8,
    pub changed: bool,
    pub deref: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LiveDisasmLine {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    pub is_rip: bool,
    pub has_bp: bool,
    pub static_va: Option<u64>,
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StackSlot {
    pub addr: u64,
    pub value: u64,
    pub deref: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ModuleEntry {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct BpInfo {
    pub addr: u64,
    pub static_va: Option<u64>,
    pub enabled: bool,
    pub hits: u64,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct PendingStaticBp {
    pub static_va: u64,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct DebugSnapshot {
    pub active: bool,
    pub backend: String,
    pub state: String, // idle | running | paused | exited
    pub pid: u32,
    pub arch: String,
    pub bits: u32,
    pub image_base: u64,
    pub static_base: Option<u64>,
    pub stop_reason: String,
    pub rip: u64,
    pub registers: Vec<RegEntry>,
    pub disasm: Vec<LiveDisasmLine>,
    pub stack: Vec<StackSlot>,
    pub breakpoints: Vec<BpInfo>,
    pub pending_static_bps: Vec<PendingStaticBp>,
    pub modules: Vec<ModuleEntry>,
    pub console_seq: u64,
    pub console_text: String,
}

impl Default for DebugSnapshot {
    fn default() -> Self {
        Self {
            active: false,
            backend: "none".to_string(),
            state: "idle".to_string(),
            pid: 0,
            arch: String::new(),
            bits: 64,
            image_base: 0,
            static_base: None,
            stop_reason: String::new(),
            rip: 0,
            registers: Vec::new(),
            disasm: Vec::new(),
            stack: Vec::new(),
            breakpoints: Vec::new(),
            pending_static_bps: Vec::new(),
            modules: Vec::new(),
            console_seq: 0,
            console_text: String::new(),
        }
    }
}

impl DebugSnapshot {
    pub fn to_json(&self) -> JsonValue {
        let regs = self
            .registers
            .iter()
            .map(|r| {
                let fmt_val = if r.width == 32 {
                    format!("0x{:08x}", r.value as u32)
                } else {
                    format!("0x{:016x}", r.value)
                };
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&r.name)),
                    ("value", JsonValue::str_val(fmt_val)),
                    ("valueNum", JsonValue::Uint(r.value)),
                    ("width", JsonValue::Uint(r.width as u64)),
                    ("changed", JsonValue::Bool(r.changed)),
                    ("deref", JsonValue::opt_str(r.deref.clone())),
                ])
            })
            .collect();
        let dis = self
            .disasm
            .iter()
            .map(|d| {
                JsonValue::obj(vec![
                    ("addr", JsonValue::str_val(format!("0x{:x}", d.addr))),
                    ("bytes", JsonValue::str_val(&d.bytes)),
                    ("text", JsonValue::str_val(&d.text)),
                    ("isRip", JsonValue::Bool(d.is_rip)),
                    ("hasBp", JsonValue::Bool(d.has_bp)),
                    (
                        "staticVa",
                        JsonValue::opt_str(d.static_va.map(|v| format!("0x{:x}", v))),
                    ),
                    ("label", JsonValue::opt_str(d.label.clone())),
                ])
            })
            .collect();
        let stk = self
            .stack
            .iter()
            .map(|s| {
                JsonValue::obj(vec![
                    ("addr", JsonValue::str_val(format!("0x{:x}", s.addr))),
                    ("value", JsonValue::str_val(format!("0x{:x}", s.value))),
                    ("deref", JsonValue::opt_str(s.deref.clone())),
                ])
            })
            .collect();
        let bps = self
            .breakpoints
            .iter()
            .map(|b| {
                JsonValue::obj(vec![
                    ("addr", JsonValue::str_val(format!("0x{:x}", b.addr))),
                    (
                        "staticVa",
                        JsonValue::opt_str(b.static_va.map(|v| format!("0x{:x}", v))),
                    ),
                    ("enabled", JsonValue::Bool(b.enabled)),
                    ("hits", JsonValue::Uint(b.hits)),
                    ("label", JsonValue::str_val(&b.label)),
                ])
            })
            .collect();
        let pend = self
            .pending_static_bps
            .iter()
            .map(|b| {
                JsonValue::obj(vec![
                    (
                        "staticVa",
                        JsonValue::str_val(format!("0x{:x}", b.static_va)),
                    ),
                    ("label", JsonValue::str_val(&b.label)),
                ])
            })
            .collect();
        let mods = self
            .modules
            .iter()
            .map(|m| {
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&m.name)),
                    ("base", JsonValue::str_val(format!("0x{:x}", m.base))),
                    ("size", JsonValue::Uint(m.size)),
                ])
            })
            .collect();

        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("active", JsonValue::Bool(self.active)),
            ("backend", JsonValue::str_val(&self.backend)),
            ("state", JsonValue::str_val(&self.state)),
            ("pid", JsonValue::Uint(self.pid as u64)),
            ("arch", JsonValue::str_val(&self.arch)),
            ("bits", JsonValue::Uint(self.bits as u64)),
            (
                "imageBase",
                JsonValue::str_val(format!("0x{:x}", self.image_base)),
            ),
            (
                "staticBase",
                JsonValue::opt_str(self.static_base.map(|v| format!("0x{:x}", v))),
            ),
            ("stopReason", JsonValue::str_val(&self.stop_reason)),
            ("rip", JsonValue::str_val(format!("0x{:x}", self.rip))),
            ("registers", JsonValue::Array(regs)),
            ("disasm", JsonValue::Array(dis)),
            ("stack", JsonValue::Array(stk)),
            ("breakpoints", JsonValue::Array(bps)),
            ("pendingStaticBps", JsonValue::Array(pend)),
            ("modules", JsonValue::Array(mods)),
            ("consoleSeq", JsonValue::Uint(self.console_seq)),
            ("console", JsonValue::str_val(&self.console_text)),
        ])
    }
}

pub fn runtime_to_static(addr: u64, image_base: u64, static_base: Option<u64>) -> Option<u64> {
    let sb = static_base?;
    if image_base == 0 || addr < image_base {
        return None;
    }
    let delta = addr - image_base;
    if delta < 0x1000_0000 {
        sb.checked_add(delta)
    } else {
        None
    }
}

pub fn static_to_runtime(static_va: u64, image_base: u64, static_base: Option<u64>) -> Option<u64> {
    let sb = static_base?;
    if image_base == 0 || static_va < sb {
        return None;
    }
    image_base.checked_add(static_va - sb)
}

pub fn read_ascii_preview(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut out = String::new();
    for &b in bytes.iter().take(48) {
        if b == 0 {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            return None;
        }
    }
    if out.len() >= 3 {
        Some(out)
    } else {
        None
    }
}

pub fn disassemble_live_bytes(
    bytes: &[u8],
    base_addr: u64,
    rip: u64,
    bits: u32,
    bps: &BTreeSet<u64>,
    image_base: u64,
    static_base: Option<u64>,
    project: Option<&ProjectDb>,
    max_insns: usize,
) -> Vec<LiveDisasmLine> {
    let mut out = Vec::new();
    if bytes.is_empty() {
        return out;
    }
    if bits != 32 && bits != 64 {
        // Basic raw fallback for non-x86 arches (e.g., aarch64 GDB remote)
        for (i, chunk) in bytes.chunks(4).take(max_insns).enumerate() {
            let addr = base_addr + (i as u64) * 4;
            let bhex = chunk
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");
            let sva = runtime_to_static(addr, image_base, static_base);
            let label = sva
                .and_then(|v| project.and_then(|p| p.resolve_rename(&format!("0x{:x}", v))))
                .map(ToString::to_string);
            out.push(LiveDisasmLine {
                addr,
                bytes: bhex,
                text: "<aarch64 insn>".to_string(),
                is_rip: addr == rip,
                has_bp: bps.contains(&addr),
                static_va: sva,
                label,
            });
        }
        return out;
    }

    let mut decoder = Decoder::with_ip(bits, bytes, base_addr, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter
        .options_mut()
        .set_space_after_operand_separator(true);

    let mut text = String::new();
    for insn in decoder.iter().take(max_insns) {
        let addr = insn.ip();
        let off = (addr.saturating_sub(base_addr)) as usize;
        let len = insn.len();
        let bslice = bytes.get(off..off.saturating_add(len)).unwrap_or(&[]);
        let bhex = bslice
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        text.clear();
        formatter.format(&insn, &mut text);
        let sva = runtime_to_static(addr, image_base, static_base);
        let label = sva
            .and_then(|v| project.and_then(|p| p.resolve_rename(&format!("0x{:x}", v))))
            .map(ToString::to_string);
        out.push(LiveDisasmLine {
            addr,
            bytes: bhex,
            text: text.clone(),
            is_rip: addr == rip,
            has_bp: bps.contains(&addr),
            static_va: sva,
            label,
        });
    }
    out
}

/// Returns `Some(next_ip)` when the instruction at `rip` is a `call` or `rep*` string op
/// so `step_over` plants a temporary breakpoint at `next_ip`. Returns `None` to use single-step.
pub fn peek_insn_step_over(bytes: &[u8], rip: u64, bits: u32) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    if bits == 32 || bits == 64 {
        let mut decoder = Decoder::with_ip(bits, bytes, rip, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() {
            return None;
        }
        if insn.mnemonic() == Mnemonic::Call
            || insn.has_rep_prefix()
            || insn.has_repe_prefix()
            || insn.has_repne_prefix()
        {
            return Some(rip.saturating_add(insn.len() as u64));
        }
    }
    None
}

pub fn apply_reg_diffs(regs: &mut [RegEntry], prev: &BTreeMap<String, u64>) {
    for r in regs.iter_mut() {
        if let Some(&old) = prev.get(&r.name) {
            r.changed = old != r.value;
        } else {
            r.changed = false;
        }
    }
}

pub fn regs_to_map(regs: &[RegEntry]) -> BTreeMap<String, u64> {
    regs.iter().map(|r| (r.name.clone(), r.value)).collect()
}

pub trait DebugBackend {
    fn snapshot(&self, project: Option<&ProjectDb>) -> DebugSnapshot;
    fn continue_run(&self) -> Result<(), String>;
    fn pause(&self) -> Result<(), String>;
    fn step_into(&self) -> Result<(), String>;
    fn step_over(&self) -> Result<(), String>;
    fn stop(&mut self, detach: bool) -> Result<(), String>;
    fn set_bp(&self, addr: u64, static_va: Option<u64>, label: String) -> Result<(), String>;
    fn remove_bp(&self, addr: u64) -> Result<(), String>;
    fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>, String>;
    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), String>;
    fn write_reg(&self, name: &str, value: u64) -> Result<(), String>;
    fn send_stdin(&self, data: &[u8]) -> Result<(), String>;
}

pub struct DebuggerManager {
    backend: Option<Box<dyn DebugBackend + Send>>,
    static_base: Option<u64>,
    elf_entry: Option<u64>,
    pending_static_bps: BTreeMap<u64, PendingStaticBp>,
    temp_bp: Option<u64>,
    last_snapshot: DebugSnapshot,
}

impl Default for DebuggerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DebuggerManager {
    pub fn new() -> Self {
        Self {
            backend: None,
            static_base: None,
            elf_entry: None,
            pending_static_bps: BTreeMap::new(),
            temp_bp: None,
            last_snapshot: DebugSnapshot::default(),
        }
    }

    // Only called when switching samples. Starting or restarting a session keeps its presets.
    pub fn set_sample(&mut self, base: Option<u64>, elf_entry: Option<u64>) {
        self.stop_existing();
        self.static_base = base;
        self.elf_entry = elf_entry;
        self.pending_static_bps.clear();
        self.last_snapshot = DebugSnapshot::default();
    }

    fn gdb_target(&self) -> Result<crate::dbg_gdb::GdbTarget, String> {
        if self
            .backend
            .as_ref()
            .is_some_and(|b| b.snapshot(None).active)
        {
            return Err("请先结束当前调试会话".into());
        }
        Ok(crate::dbg_gdb::GdbTarget {
            base: self.static_base,
            entry: self.elf_entry,
            pending: self.pending_static_bps.values().cloned().collect(),
        })
    }

    pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
        #[cfg(target_os = "windows")]
        {
            crate::dbg_win32::list_processes()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err("native process enumeration is only supported on Windows".to_string())
        }
    }

    fn stop_existing(&mut self) {
        self.temp_bp = None;
        if let Some(mut b) = self.backend.take() {
            let snap = b.snapshot(None);
            self.last_snapshot = snap;
            self.last_snapshot.active = false;
            let _ = b.stop(false);
        }
    }

    pub fn launch_win32(
        &mut self,
        exe_path: &Path,
        args: &str,
        cwd: Option<&Path>,
        stop_at_entry: bool,
        stop_at_va: Option<u64>,
    ) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            self.stop_existing();
            let pending: Vec<PendingStaticBp> = self.pending_static_bps.values().cloned().collect();
            let backend = crate::dbg_win32::Win32Debugger::launch(
                exe_path,
                args,
                cwd,
                stop_at_entry,
                stop_at_va,
                self.static_base,
                pending,
            )?;
            self.backend = Some(Box::new(backend));
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (exe_path, args, cwd, stop_at_entry, stop_at_va);
            Err(
                "Win32 native debugger is only available on Windows; use GDB Remote (RSP) instead."
                    .to_string(),
            )
        }
    }

    pub fn attach_win32(&mut self, pid: u32) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            self.stop_existing();
            let pending: Vec<PendingStaticBp> = self.pending_static_bps.values().cloned().collect();
            let backend = crate::dbg_win32::Win32Debugger::attach(pid, self.static_base, pending)?;
            self.backend = Some(Box::new(backend));
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = pid;
            Err(
                "Win32 native attach is only available on Windows; use GDB Remote (RSP) instead."
                    .to_string(),
            )
        }
    }

    pub fn use_ubuntu_gdb(&mut self, port: u16, arch: &str) -> Result<(), String> {
        let target = self.gdb_target()?;
        let link = crate::gdb_transport::Link::ubuntu(port).map_err(|e| e.to_string())?;
        let backend = crate::dbg_gdb::GdbDebugger::from_link(link, arch, target)?;
        self.temp_bp = None;
        self.backend = Some(Box::new(backend));
        Ok(())
    }

    pub fn use_local_gdb(&mut self, stream: std::net::TcpStream, arch: &str) -> Result<(), String> {
        let backend = crate::dbg_gdb::GdbDebugger::from_stream(stream, arch, self.gdb_target()?)?;
        self.temp_bp = None;
        self.backend = Some(Box::new(backend));
        Ok(())
    }

    pub fn connect_gdb(&mut self, host: &str, port: u16, arch: &str) -> Result<(), String> {
        let backend = crate::dbg_gdb::GdbDebugger::connect(host, port, arch, self.gdb_target()?)?;
        self.temp_bp = None;
        self.backend = Some(Box::new(backend));
        Ok(())
    }

    pub fn snapshot(&mut self, project: Option<&ProjectDb>) -> DebugSnapshot {
        let mut snap = if let Some(ref b) = self.backend {
            let s = b.snapshot(project);
            self.last_snapshot = s.clone();
            s
        } else {
            self.last_snapshot.clone()
        };
        if let Some(taddr) = self.temp_bp {
            if snap.state == "paused" || snap.state == "exited" {
                if snap.active {
                    if let Some(b) = &self.backend {
                        let _ = b.remove_bp(taddr);
                    }
                }
                self.temp_bp = None;
                if let Some(ref b) = self.backend {
                    snap = b.snapshot(project);
                    self.last_snapshot = snap.clone();
                }
            }
        }
        if !snap.active {
            snap.breakpoints.clear();
            for row in &mut snap.disasm {
                row.has_bp = false;
            }
        }
        snap.static_base = self.static_base;
        snap.pending_static_bps = self.pending_static_bps.values().cloned().collect();
        snap
    }

    pub fn run_to(&mut self, addr: u64) -> Result<(), String> {
        let backend = self.backend.as_ref().ok_or("请先启动调试")?;
        let state = backend.snapshot(None);
        if !state.active || state.state != "paused" {
            return Err("请先暂停调试".into());
        }
        if state.rip == addr {
            return Err("已在当前指令，请选择另一条指令".into());
        }
        if !state.breakpoints.iter().any(|bp| bp.addr == addr) {
            backend.set_bp(addr, None, "run-to".into())?;
            self.temp_bp = Some(addr);
        }
        if let Err(e) = backend.continue_run() {
            if self.temp_bp.take().is_some() {
                let _ = backend.remove_bp(addr);
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn continue_run(&self) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .continue_run()
    }

    pub fn pause(&self) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .pause()
    }

    pub fn step_into(&self) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .step_into()
    }

    pub fn step_over(&self) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .step_over()
    }

    pub fn stop(&mut self, detach: bool) -> Result<(), String> {
        self.temp_bp = None;
        let Some(mut b) = self.backend.take() else {
            return Ok(());
        };
        let snap = b.snapshot(None);
        self.last_snapshot = snap;
        self.last_snapshot.active = false;
        self.last_snapshot.state = "exited".to_string();
        self.last_snapshot.stop_reason = if detach {
            "detached".to_string()
        } else {
            "terminated".to_string()
        };
        b.stop(detach)
    }

    pub fn bp_op(
        &mut self,
        op: &str,
        addr: Option<u64>,
        static_va: Option<u64>,
        label: String,
    ) -> Result<(), String> {
        // Mouse clicks carry both addresses. Hotkeys and list actions can supply
        // just one, so resolve the pair before touching either representation.
        let snap = self
            .backend
            .as_ref()
            .map(|b| b.snapshot(None))
            .filter(|s| s.active);
        let active = self.backend.as_ref().filter(|_| snap.is_some());
        let target = addr.or_else(|| {
            let va = static_va?;
            let state = snap.as_ref()?;
            state
                .breakpoints
                .iter()
                .find(|bp| bp.static_va == Some(va))
                .map(|bp| bp.addr)
                .or_else(|| static_to_runtime(va, state.image_base, self.static_base))
        });
        let existing = snap
            .as_ref()
            .and_then(|state| state.breakpoints.iter().find(|bp| Some(bp.addr) == target));
        let paired = static_va.or_else(|| existing.and_then(|bp| bp.static_va));
        let pending = paired.is_some_and(|va| self.pending_static_bps.contains_key(&va));
        let op = if op == "toggle" {
            if existing.is_some() || pending {
                "remove"
            } else {
                "add"
            }
        } else {
            op
        };
        match op {
            "add" => {
                if active.is_some() && target.is_none() {
                    return Err(
                        "静态地址尚未映射到目标进程，请确认样本和加载基址，或使用运行地址".into(),
                    );
                }
                if paired.is_none() && (active.is_none() || target.is_none()) {
                    return Err("Runtime address requires an active debugger or a static VA".into());
                }
                if let (Some(backend), Some(ta)) = (active, target) {
                    if existing.is_none() {
                        backend.set_bp(ta, static_va, label.clone())?;
                    }
                }
                if let Some(va) = static_va {
                    self.pending_static_bps.insert(
                        va,
                        PendingStaticBp {
                            static_va: va,
                            label: if label.is_empty() {
                                format!("0x{:x}", va)
                            } else {
                                label
                            },
                        },
                    );
                }
                Ok(())
            }
            "remove" => {
                if let (Some(backend), Some(bp)) = (active, existing) {
                    backend.remove_bp(bp.addr)?;
                }
                if let Some(va) = paired {
                    self.pending_static_bps.remove(&va);
                }
                Ok(())
            }
            "clear" => {
                if let (Some(backend), Some(state)) = (active, snap.as_ref()) {
                    for bp in &state.breakpoints {
                        backend.remove_bp(bp.addr)?;
                        if let Some(va) = bp.static_va {
                            self.pending_static_bps.remove(&va);
                        }
                    }
                }
                self.pending_static_bps.clear();
                Ok(())
            }
            _ => Err(format!("unknown breakpoint op '{}'", op)),
        }
    }

    pub fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .read_mem(addr, len)
    }

    pub fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .write_mem(addr, data)
    }

    pub fn write_reg(&self, name: &str, value: u64) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .write_reg(name, value)
    }

    pub fn send_stdin(&self, data: &[u8]) -> Result<(), String> {
        self.backend
            .as_ref()
            .ok_or_else(|| "no active debug session".to_string())?
            .send_stdin(data)
    }
}

#[test]
fn pending_breakpoints_do_not_survive_a_toggle_or_invalid_request() {
    let mut manager = DebuggerManager::new();
    let addr = Some(0x401000);
    manager.bp_op("toggle", None, addr, String::new()).unwrap();
    assert_eq!(manager.snapshot(None).pending_static_bps.len(), 1);
    manager.bp_op("toggle", None, addr, String::new()).unwrap();
    assert!(manager.snapshot(None).pending_static_bps.is_empty());
    assert!(manager.bp_op("add", addr, None, String::new()).is_err());
    assert!(manager.snapshot(None).pending_static_bps.is_empty());
}

#[test]
fn pie_roundtrip_and_invalid_address_arithmetic() {
    let loaded = 0x7ffff7ffc000;
    assert_eq!(
        static_to_runtime(0x1010, loaded, Some(0)),
        Some(loaded + 0x1010)
    );
    assert_eq!(
        runtime_to_static(loaded + 0x1010, loaded, Some(0)),
        Some(0x1010)
    );
    assert_eq!(static_to_runtime(0x1000, 0, Some(0)), None);
    assert_eq!(static_to_runtime(0x1000, u64::MAX, Some(0)), None);
    assert_eq!(runtime_to_static(0x1010, 0x1000, Some(u64::MAX)), None);
}

#[test]
fn reconnect_keeps_presets_and_new_sample_discards_the_old_view() {
    let mut manager = DebuggerManager::new();
    manager.set_sample(Some(0), Some(0x1000));
    manager
        .bp_op("add", None, Some(0x1005), "test".into())
        .unwrap();
    assert_eq!(manager.gdb_target().unwrap().pending.len(), 1);
    manager.stop(false).unwrap();
    assert_eq!(manager.gdb_target().unwrap().pending[0].static_va, 0x1005);
    manager.last_snapshot.rip = 0x1000;
    manager.set_sample(Some(0), Some(0x1000));
    let sn = manager.snapshot(None);
    assert!(sn.pending_static_bps.is_empty());
    assert_eq!(sn.rip, 0);
}
