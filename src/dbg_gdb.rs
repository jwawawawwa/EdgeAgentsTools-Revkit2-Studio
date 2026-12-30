//! Pure-Rust GDB Remote Serial Protocol (RSP) client over TCP (`gdbserver`, WSL, QEMU, Android).

use crate::gdb_transport::{Link, Reader, Writer};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::debugger::{
    apply_reg_diffs, disassemble_live_bytes, peek_insn_step_over, read_ascii_preview, regs_to_map,
    static_to_runtime, BpInfo, ConsoleBuffer, DebugBackend, DebugSnapshot, PendingStaticBp,
    RegEntry, StackSlot,
};
use crate::project::ProjectDb;

pub fn rsp_checksum(payload: &[u8]) -> u8 {
    payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

pub fn frame_rsp_packet(payload: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(b'$');
    out.extend_from_slice(payload.as_bytes());
    out.push(b'#');
    out.extend_from_slice(format!("{:02x}", rsp_checksum(payload.as_bytes())).as_bytes());
    out
}

// "OK" is a command reply, only O followed by hex pairs is console output.
fn console_packet(packet: &str) -> Option<&str> {
    packet.strip_prefix('O').filter(|hex| {
        !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

// RSP compresses repeated bytes in register and memory replies.
fn expand_bytes(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(payload.len());
    let mut bytes = payload.iter().copied();
    while let Some(b) = bytes.next() {
        match b {
            b'*' => {
                let prev = *out.last().ok_or("missing RSP run value")?;
                let n = bytes
                    .next()
                    .filter(|c| (32..=126).contains(c))
                    .ok_or("bad RSP count")?;
                out.resize(out.len() + usize::from(n - 29), prev);
            }
            b'}' => out.push(bytes.next().ok_or("bad RSP escape")? ^ 0x20),
            _ => out.push(b),
        }
        if out.len() > 1024 * 1024 {
            return Err("RSP reply too large".into());
        }
    }
    Ok(out)
}

fn expand_reply(payload: &[u8]) -> Result<String, String> {
    String::from_utf8(expand_bytes(payload)?).map_err(|_| "无效的 GDB 文本回复".into())
}

pub struct GdbTarget {
    pub base: Option<u64>,
    pub entry: Option<u64>,
    pub pending: Vec<PendingStaticBp>,
}

// Linux AT_ENTRY is the runtime entry of the executable, even if PC is still in ld.so.
fn elf_load_base(auxv: &[u8], bits: u32, base: u64, entry: u64) -> Option<u64> {
    let word = match bits {
        32 => 4,
        64 => 8,
        _ => return None,
    };
    for item in auxv.chunks_exact(2 * word) {
        match read_le_u64(&item[..word]) {
            0 => break,
            9 => {
                let addr = read_le_u64(&item[word..]);
                let loaded = addr.checked_sub(entry.checked_sub(base)?)?;
                return (loaded != 0 && loaded % 4096 == base % 4096).then_some(loaded);
            }
            _ => {}
        }
    }
    None
}

pub fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let s = hex.trim();
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if let (Some(h), Some(l)) = ((b[i] as char).to_digit(16), (b[i + 1] as char).to_digit(16)) {
            out.push(((h << 4) | l) as u8);
            i += 2;
        } else {
            break;
        }
    }
    out
}

pub fn encode_hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn read_le_u64(data: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    for (i, &b) in data.iter().take(8).enumerate() {
        buf[i] = b;
    }
    u64::from_le_bytes(buf)
}

fn write_le_bytes(data: &mut [u8], val: u64, width_bytes: usize) {
    let raw = val.to_le_bytes();
    for i in 0..width_bytes.min(data.len()) {
        data[i] = raw[i];
    }
}

struct RegLayout {
    name: &'static str,
    offset: usize,
    size: usize,
}

const X86_64_LAYOUT: &[RegLayout] = &[
    RegLayout {
        name: "rax",
        offset: 0,
        size: 8,
    },
    RegLayout {
        name: "rbx",
        offset: 8,
        size: 8,
    },
    RegLayout {
        name: "rcx",
        offset: 16,
        size: 8,
    },
    RegLayout {
        name: "rdx",
        offset: 24,
        size: 8,
    },
    RegLayout {
        name: "rsi",
        offset: 32,
        size: 8,
    },
    RegLayout {
        name: "rdi",
        offset: 40,
        size: 8,
    },
    RegLayout {
        name: "rbp",
        offset: 48,
        size: 8,
    },
    RegLayout {
        name: "rsp",
        offset: 56,
        size: 8,
    },
    RegLayout {
        name: "r8",
        offset: 64,
        size: 8,
    },
    RegLayout {
        name: "r9",
        offset: 72,
        size: 8,
    },
    RegLayout {
        name: "r10",
        offset: 80,
        size: 8,
    },
    RegLayout {
        name: "r11",
        offset: 88,
        size: 8,
    },
    RegLayout {
        name: "r12",
        offset: 96,
        size: 8,
    },
    RegLayout {
        name: "r13",
        offset: 104,
        size: 8,
    },
    RegLayout {
        name: "r14",
        offset: 112,
        size: 8,
    },
    RegLayout {
        name: "r15",
        offset: 120,
        size: 8,
    },
    RegLayout {
        name: "rip",
        offset: 128,
        size: 8,
    },
    RegLayout {
        name: "eflags",
        offset: 136,
        size: 4,
    },
];

const X86_LAYOUT: &[RegLayout] = &[
    RegLayout {
        name: "eax",
        offset: 0,
        size: 4,
    },
    RegLayout {
        name: "ecx",
        offset: 4,
        size: 4,
    },
    RegLayout {
        name: "edx",
        offset: 8,
        size: 4,
    },
    RegLayout {
        name: "ebx",
        offset: 12,
        size: 4,
    },
    RegLayout {
        name: "esp",
        offset: 16,
        size: 4,
    },
    RegLayout {
        name: "ebp",
        offset: 20,
        size: 4,
    },
    RegLayout {
        name: "esi",
        offset: 24,
        size: 4,
    },
    RegLayout {
        name: "edi",
        offset: 28,
        size: 4,
    },
    RegLayout {
        name: "eip",
        offset: 32,
        size: 4,
    },
    RegLayout {
        name: "eflags",
        offset: 36,
        size: 4,
    },
];

fn layout_for_arch(arch: &str) -> (&'static [RegLayout], u32, &'static str) {
    let a = arch.to_ascii_lowercase();
    if a == "x86" || a == "i386" {
        (X86_LAYOUT, 32, "x86")
    } else if a == "aarch64" || a == "arm64" {
        // Handled dynamically for 34 regs (x0..x30, sp, pc, cpsr)
        (&[], 64, "aarch64")
    } else {
        (X86_64_LAYOUT, 64, "x86_64")
    }
}

pub fn parse_g_registers(hex: &str, arch: &str) -> Vec<RegEntry> {
    let raw = decode_hex_bytes(hex);
    let (layout, _, norm) = layout_for_arch(arch);
    let mut out = Vec::new();
    if norm == "aarch64" {
        for i in 0..31usize {
            let off = i * 8;
            if off + 8 <= raw.len() {
                out.push(RegEntry {
                    name: format!("x{}", i),
                    value: read_le_u64(&raw[off..off + 8]),
                    width: 64,
                    changed: false,
                    deref: None,
                });
            }
        }
        if 32 * 8 <= raw.len() {
            out.push(RegEntry {
                name: "sp".to_string(),
                value: read_le_u64(&raw[31 * 8..32 * 8]),
                width: 64,
                changed: false,
                deref: None,
            });
        }
        if 33 * 8 <= raw.len() {
            out.push(RegEntry {
                name: "pc".to_string(),
                value: read_le_u64(&raw[32 * 8..33 * 8]),
                width: 64,
                changed: false,
                deref: None,
            });
        }
        return out;
    }
    for rl in layout {
        if rl.offset + rl.size <= raw.len() {
            let val = read_le_u64(&raw[rl.offset..rl.offset + rl.size]);
            out.push(RegEntry {
                name: rl.name.to_string(),
                value: val,
                width: (rl.size * 8) as u8,
                changed: false,
                deref: None,
            });
        }
    }
    out
}

enum GdbCmd {
    Continue,
    StepInto,
    StepOver,
    Stop {
        detach: bool,
    },
    SetBp {
        addr: u64,
        static_va: Option<u64>,
        label: String,
        reply: mpsc::Sender<Result<(), String>>,
    },
    RemoveBp {
        addr: u64,
        reply: mpsc::Sender<Result<(), String>>,
    },
    ReadMem {
        addr: u64,
        len: usize,
        reply: mpsc::Sender<Result<Vec<u8>, String>>,
    },
    WriteMem {
        addr: u64,
        data: Vec<u8>,
        reply: mpsc::Sender<Result<(), String>>,
    },
    WriteReg {
        name: String,
        value: u64,
        reply: mpsc::Sender<Result<(), String>>,
    },
}

const IO_TIMEOUT: Duration = Duration::from_secs(2);

fn valid_checksum(payload: &[u8], sum: [u8; 2]) -> bool {
    std::str::from_utf8(&sum)
        .ok()
        .and_then(|s| u8::from_str_radix(s, 16).ok())
        == Some(rsp_checksum(payload))
}

struct RspSession {
    stream: Reader,
    output: Arc<Mutex<Option<Writer>>>,
    no_ack: bool,
    console: ConsoleBuffer,
}

impl RspSession {
    fn write(&self, bytes: &[u8]) -> Result<(), String> {
        self.output
            .lock()
            .expect("gdb output")
            .as_mut()
            .ok_or("GDB 已断开")?
            .write_bytes(bytes)
            .map_err(|e| format!("gdb write failed: {e}"))
    }

    fn send_packet(&mut self, payload: &str) -> Result<(), String> {
        self.write(&frame_rsp_packet(payload))
    }

    fn raw_reply(&mut self) -> Result<Vec<u8>, String> {
        let mut b = [0u8; 1];
        loop {
            self.stream
                .read_exact(&mut b)
                .map_err(|e| format!("gdb read failed: {}", e))?;
            if b[0] == b'$' {
                break;
            }
        }
        let mut payload = Vec::new();
        loop {
            self.stream
                .read_exact(&mut b)
                .map_err(|e| format!("gdb read payload failed: {}", e))?;
            if b[0] == b'#' {
                break;
            }
            if payload.len() >= 1024 * 1024 {
                return Err("RSP packet too large".into());
            }
            payload.push(b[0]);
        }
        let mut csum = [0u8; 2];
        self.stream
            .read_exact(&mut csum)
            .map_err(|e| format!("gdb read csum failed: {}", e))?;
        if !valid_checksum(&payload, csum) {
            return Err("GDB 回复校验失败".into());
        }
        if !self.no_ack {
            self.write(b"+")?;
        }
        Ok(payload)
    }

    fn read_packet(&mut self) -> Result<String, String> {
        expand_reply(&self.raw_reply()?)
    }

    fn bp(&mut self, add: bool, addr: u64, arch: &str) -> Result<(), String> {
        let op = if add { "Z0" } else { "z0" };
        let size = if arch == "aarch64" { 4 } else { 1 };
        let reply = self.transceive(&format!("{op},{addr:x},{size}"))?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("{op} @ 0x{addr:x} 失败: {reply}"))
        }
    }

    fn load_base(&mut self, caps: &str, bits: u32, target: &GdbTarget) -> Result<u64, String> {
        let (Some(base), Some(entry)) = (target.base, target.entry) else {
            return Ok(0);
        };
        if caps.split(';').any(|x| x == "qXfer:auxv:read+") {
            self.send_packet("qXfer:auxv:read::0,800")?;
            let reply = expand_bytes(&self.raw_reply()?)?;
            if matches!(reply.first(), Some(b'l' | b'm')) {
                if let Some(loaded) = elf_load_base(&reply[1..], bits, base, entry) {
                    return Ok(loaded);
                }
                self.console
                    .append_line("[gdb] 无法核对 ELF 入口，请检查样本和目标架构");
                return Ok(0);
            }
        }
        Ok(base)
    }

    // A running program may legitimately produce no replies for an arbitrary time.
    // Bound all other exchanges, including the first handshake and post-stop reads.
    fn run(&mut self, action: &str) -> Result<String, String> {
        self.send_packet(action)?;
        self.stream
            .set_read_timeout(None)
            .map_err(|e| e.to_string())?;
        let packet = self.wait_stop();
        self.stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|e| e.to_string())?;
        packet
    }

    fn transceive(&mut self, payload: &str) -> Result<String, String> {
        self.send_packet(payload)?;
        loop {
            let pkt = self.read_packet()?;
            if let Some(hex_out) = console_packet(&pkt) {
                self.console.append_bytes(&decode_hex_bytes(hex_out));
                continue;
            }
            return Ok(pkt);
        }
    }

    fn read_mem(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let capped = len.clamp(1, 4096);
        let pkt = self.transceive(&format!("m{:x},{:x}", addr, capped))?;
        if pkt.is_empty() || pkt.len() % 2 != 0 || !pkt.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("gdb memory read failed ({})", pkt));
        }
        Ok(decode_hex_bytes(&pkt))
    }

    fn preview_mem(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        match self.read_mem(addr, size) {
            Err(e) if e.starts_with("gdb memory read failed") => Ok(Vec::new()),
            other => other,
        }
    }

    fn wait_stop(&mut self) -> Result<String, String> {
        loop {
            let pkt = self.read_packet()?;
            if let Some(hex_out) = console_packet(&pkt) {
                self.console.append_bytes(&decode_hex_bytes(hex_out));
                continue;
            }
            return Ok(pkt);
        }
    }
}

struct SharedGdbState {
    snapshot: DebugSnapshot,
    raw_code_bytes: Vec<u8>,
    raw_code_base: u64,
    bp_set: BTreeSet<u64>,
    bp_map: BTreeMap<u64, BpInfo>,
    prev_regs: BTreeMap<String, u64>,
}

pub struct GdbDebugger {
    cmd_tx: mpsc::Sender<GdbCmd>,
    interrupt_stream: Arc<Mutex<Option<Writer>>>,
    shared: Arc<Mutex<SharedGdbState>>,
    console: ConsoleBuffer,
    worker: Option<thread::JoinHandle<()>>,
}

impl GdbDebugger {
    pub fn connect(host: &str, port: u16, arch: &str, target: GdbTarget) -> Result<Self, String> {
        let addr_str = format!("{}:{}", host.trim(), port);
        let mut addrs = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("invalid gdb address '{}': {}", addr_str, e))?;
        let sock_addr = addrs
            .next()
            .ok_or_else(|| format!("cannot resolve '{}'", addr_str))?;
        let stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
            .map_err(|e| format!("failed connecting to gdbserver {}: {}", addr_str, e))?;
        Self::from_stream(stream, arch, target)
    }

    pub fn from_stream(stream: TcpStream, arch: &str, target: GdbTarget) -> Result<Self, String> {
        Self::from_link(
            Link::tcp(stream, IO_TIMEOUT).map_err(|e| e.to_string())?,
            arch,
            target,
        )
    }

    pub fn from_link(link: Link, arch: &str, target: GdbTarget) -> Result<Self, String> {
        let static_base = target.base;
        let Link {
            input: stream,
            output,
            name: addr_str,
        } = link;
        let interrupt_stream = Arc::new(Mutex::new(Some(output)));
        let console = ConsoleBuffer::new();
        console.append_line(&format!("[gdb] connected to {}", addr_str));

        let (_, bits, norm_arch) = layout_for_arch(arch);
        let shared = Arc::new(Mutex::new(SharedGdbState {
            snapshot: DebugSnapshot {
                active: true,
                backend: "gdb".to_string(),
                state: "connecting".to_string(),
                pid: 0,
                arch: norm_arch.to_string(),
                bits,
                image_base: 0,
                static_base,
                stop_reason: "正在协商 GDB 会话".to_string(),
                ..DebugSnapshot::default()
            },
            raw_code_bytes: Vec::new(),
            raw_code_base: 0,
            bp_set: BTreeSet::new(),
            bp_map: BTreeMap::new(),
            prev_regs: BTreeMap::new(),
        }));

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let shared_w = Arc::clone(&shared);
        let console_w = console.clone();
        let intr_w = Arc::clone(&interrupt_stream);
        let arch_owned = norm_arch.to_string();

        let worker = thread::spawn(move || {
            let mut rsp = RspSession {
                stream,
                output: Arc::clone(&intr_w),
                no_ack: false,
                console: console_w.clone(),
            };
            let result = gdb_loop(&mut rsp, &shared_w, &arch_owned, bits, target, cmd_rx);
            if let Err(e) = result {
                console_w.append_line(&format!("[gdb] {}", e));
                let mut st = shared_w.lock().expect("gdb state");
                st.snapshot.state = "exited".into();
                st.snapshot.active = false;
                st.snapshot.stop_reason = format!("GDB 连接已关闭 · {}", e);
            }
            *intr_w.lock().expect("intr lock") = None;
        });

        Ok(Self {
            cmd_tx,
            interrupt_stream,
            shared,
            console,
            worker: Some(worker),
        })
    }
}

fn install_bp(
    rsp: &mut RspSession,
    shared: &Mutex<SharedGdbState>,
    arch: &str,
    addr: u64,
    static_va: Option<u64>,
    label: String,
) -> Result<(), String> {
    rsp.bp(true, addr, arch)?;
    let mut st = shared.lock().expect("gdb state");
    st.bp_set.insert(addr);
    st.bp_map.insert(
        addr,
        BpInfo {
            addr,
            static_va,
            enabled: true,
            hits: 0,
            label: if label.is_empty() {
                format!("0x{addr:x}")
            } else {
                label
            },
        },
    );
    Ok(())
}

fn resume_gdb(
    rsp: &mut RspSession,
    shared: &Mutex<SharedGdbState>,
    arch: &str,
    bits: u32,
    cmd: GdbCmd,
) -> Result<(), String> {
    let (rip, at_bp, next, temp) = {
        let st = shared.lock().expect("gdb state");
        let ip = st.snapshot.rip;
        let next = if matches!(cmd, GdbCmd::StepOver) && arch != "aarch64" {
            peek_insn_step_over(&st.raw_code_bytes, ip, bits)
        } else {
            None
        };
        (
            ip,
            st.bp_set.contains(&ip),
            next,
            next.filter(|addr| !st.bp_set.contains(addr)),
        )
    };
    // Step past a stopped software breakpoint before continuing. Do not remove an
    // existing user breakpoint when F8 happens to land on the same address.
    let mut run = matches!(cmd, GdbCmd::Continue) || next.is_some();
    if let Some(addr) = temp {
        if let Err(e) = rsp.bp(true, addr, arch) {
            rsp.console
                .append_line(&format!("[gdb] 步过失败，改为单步: {e}"));
            run = false;
        }
    }
    let stop = if at_bp {
        rsp.bp(false, rip, arch)?;
        let pkt = rsp.run("s")?;
        if pkt.starts_with(['W', 'X']) {
            return capture_gdb_state(rsp, shared, arch, bits, &pkt, true);
        }
        rsp.bp(true, rip, arch)?;
        if run && matches!(pkt.get(..3), Some("T05" | "S05")) && !pkt.contains("swbreak:") {
            rsp.run("c")?
        } else {
            pkt
        }
    } else {
        rsp.run(if run { "c" } else { "s" })?
    };
    if let Some(addr) = temp.filter(|_| run && !stop.starts_with(['W', 'X'])) {
        rsp.bp(false, addr, arch)?;
    }
    capture_gdb_state(rsp, shared, arch, bits, &stop, true)
}

fn gdb_loop(
    rsp: &mut RspSession,
    shared: &Mutex<SharedGdbState>,
    arch: &str,
    bits: u32,
    target: GdbTarget,
    cmd_rx: mpsc::Receiver<GdbCmd>,
) -> Result<(), String> {
    let caps = rsp.transceive("qSupported:swbreak+;hwbreak+")?;
    if caps.split(';').any(|s| s == "QStartNoAckMode+")
        && rsp.transceive("QStartNoAckMode")? == "OK"
    {
        rsp.no_ack = true;
    }
    let stop = rsp.transceive("?")?;
    let image_base = rsp.load_base(&caps, bits, &target)?;
    shared.lock().expect("gdb state").snapshot.image_base = image_base;
    for pbp in target.pending {
        let Some(addr) = static_to_runtime(pbp.static_va, image_base, target.base) else {
            rsp.console
                .append_line(&format!("[gdb] 0x{:x} 未映射，保留预设", pbp.static_va));
            continue;
        };
        if let Err(e) = install_bp(rsp, shared, arch, addr, Some(pbp.static_va), pbp.label) {
            rsp.console
                .append_line(&format!("[gdb] 预设断点未生效: {e}"));
        }
    }
    capture_gdb_state(rsp, shared, arch, bits, &stop, false)?;
    while shared.lock().expect("gdb state").snapshot.active {
        let cmd = match cmd_rx.recv_timeout(Duration::from_millis(600)) {
            Ok(cmd) => cmd,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Observe FIN/RST while paused without sending any command to the target.
                rsp.stream.check_open().map_err(|e| e.to_string())?;
                continue;
            }
        };
        match cmd {
            GdbCmd::Continue | GdbCmd::StepInto | GdbCmd::StepOver => {
                resume_gdb(rsp, shared, arch, bits, cmd)?;
            }
            GdbCmd::Stop { detach } => {
                if detach {
                    if rsp.transceive("D")? != "OK" {
                        return Err("分离失败".into());
                    }
                } else {
                    rsp.send_packet("k")?;
                }
                break;
            }
            GdbCmd::SetBp {
                addr,
                static_va,
                label,
                reply,
            } => {
                let _ = reply.send(install_bp(rsp, shared, arch, addr, static_va, label));
            }
            GdbCmd::RemoveBp { addr, reply } => {
                let res = rsp.bp(false, addr, arch);
                if res.is_ok() {
                    let mut st = shared.lock().expect("gdb state");
                    st.bp_set.remove(&addr);
                    st.bp_map.remove(&addr);
                }
                let _ = reply.send(res);
            }
            GdbCmd::ReadMem { addr, len, reply } => {
                let _ = reply.send(rsp.read_mem(addr, len));
            }
            GdbCmd::WriteMem { addr, data, reply } => {
                let msg = format!("M{:x},{:x}:{}", addr, data.len(), encode_hex_bytes(&data));
                let res = rsp.transceive(&msg).and_then(|p| {
                    if p == "OK" {
                        Ok(())
                    } else {
                        Err(format!("M failed: {}", p))
                    }
                });
                if res.is_ok() {
                    capture_gdb_state(rsp, shared, arch, bits, "T05", false)?;
                }
                let _ = reply.send(res);
            }
            GdbCmd::WriteReg { name, value, reply } => {
                let res = write_gdb_reg(rsp, arch, &name, value);
                if res.is_ok() {
                    capture_gdb_state(rsp, shared, arch, bits, "T05", false)?;
                }
                let _ = reply.send(res);
            }
        }
    }
    Ok(())
}

fn write_gdb_reg(rsp: &mut RspSession, arch: &str, name: &str, value: u64) -> Result<(), String> {
    let g = rsp.transceive("g")?;
    let mut raw = decode_hex_bytes(&g);
    let low = name.trim().to_ascii_lowercase();
    let (layout, _, norm) = layout_for_arch(arch);
    if norm == "aarch64" {
        let idx = if low == "sp" {
            Some(31)
        } else if low == "pc" {
            Some(32)
        } else {
            low.strip_prefix('x').and_then(|s| s.parse::<usize>().ok())
        };
        if let Some(i) = idx.filter(|&i| i <= 32) {
            let off = i * 8;
            if off + 8 <= raw.len() {
                write_le_bytes(&mut raw[off..off + 8], value, 8);
                let p = rsp.transceive(&format!("G{}", encode_hex_bytes(&raw)))?;
                return if p == "OK" {
                    Ok(())
                } else {
                    Err(format!("G failed: {}", p))
                };
            }
        }
        return Err(format!("unknown register '{}'", name));
    }
    let rl = layout
        .iter()
        .find(|r| r.name == low)
        .ok_or_else(|| format!("unknown register '{}'", name))?;
    if rl.offset + rl.size > raw.len() {
        return Err("register buffer too short".to_string());
    }
    write_le_bytes(&mut raw[rl.offset..rl.offset + rl.size], value, rl.size);
    let p = rsp.transceive(&format!("G{}", encode_hex_bytes(&raw)))?;
    if p == "OK" {
        Ok(())
    } else {
        Err(format!("G failed: {}", p))
    }
}

fn capture_gdb_state(
    rsp: &mut RspSession,
    shared: &Mutex<SharedGdbState>,
    arch: &str,
    bits: u32,
    stop_pkt: &str,
    count_hit: bool,
) -> Result<(), String> {
    let (exited, reason) = if stop_pkt.starts_with('W') {
        (true, format!("exited ({})", stop_pkt))
    } else if stop_pkt.starts_with('X') {
        (true, format!("terminated ({})", stop_pkt))
    } else if matches!(stop_pkt.as_bytes().first(), Some(b'S' | b'T'))
        && stop_pkt.is_ascii()
        && stop_pkt.len() >= 3
    {
        (false, format!("signal {}", &stop_pkt[1..3]))
    } else {
        return Err(format!("目标未返回有效暂停状态: {stop_pkt}"));
    };

    if exited {
        let mut st = shared.lock().expect("gdb state");
        st.snapshot.active = false;
        st.snapshot.state = "exited".to_string();
        st.snapshot.stop_reason = reason;
        return Ok(());
    }

    let mut regs = parse_g_registers(&rsp.transceive("g")?, arch);
    let rip = regs
        .iter()
        .find(|r| matches!(r.name.as_str(), "rip" | "eip" | "pc"))
        .map(|r| r.value)
        .ok_or("无法获取指令指针，请检查目标架构")?;
    let sp = regs
        .iter()
        .find(|r| matches!(r.name.as_str(), "rsp" | "esp" | "sp"))
        .map(|r| r.value)
        .unwrap_or(0);

    let code_bytes = if rip != 0 {
        rsp.preview_mem(rip, 192)?
    } else {
        Vec::new()
    };

    let mut stack = Vec::new();
    let word = (bits / 8) as usize;
    if sp != 0 && word > 0 {
        {
            let sb = rsp.preview_mem(sp, word * 16)?;
            for (i, chunk) in sb.chunks_exact(word).enumerate() {
                let val = read_le_u64(chunk);
                let deref = if val >= 0x1000 {
                    read_ascii_preview(&rsp.preview_mem(val, 32)?)
                } else {
                    None
                };
                stack.push(StackSlot {
                    addr: sp.saturating_add((i * word) as u64),
                    value: val,
                    deref,
                });
            }
        }
    }

    let mut st = shared.lock().expect("gdb state");
    apply_reg_diffs(&mut regs, &st.prev_regs);
    st.prev_regs = regs_to_map(&regs);
    st.snapshot.state = "paused".to_string();
    st.snapshot.stop_reason = reason;
    st.snapshot.rip = rip;
    st.snapshot.registers = regs;
    st.snapshot.stack = stack;
    st.raw_code_bytes = code_bytes;
    st.raw_code_base = rip;
    if count_hit && matches!(stop_pkt.get(..3), Some("T05" | "S05")) {
        if let Some(bp) = st.bp_map.get_mut(&rip) {
            bp.hits = bp.hits.saturating_add(1);
            st.snapshot.stop_reason = format!("breakpoint {} @ 0x{:x}", bp.label, rip);
        }
    }
    Ok(())
}

impl GdbDebugger {
    fn require_paused(&self) -> Result<(), String> {
        let st = self.shared.lock().expect("gdb state");
        if !st.snapshot.active || st.snapshot.state != "paused" {
            return Err("请等待 GDB 连接完成并暂停目标后再操作".into());
        }
        Ok(())
    }

    fn resume(&self, cmd: GdbCmd) -> Result<(), String> {
        self.require_paused()?;
        let mut st = self.shared.lock().expect("gdb state");
        self.cmd_tx
            .send(cmd)
            .map_err(|_| "GDB 已断开".to_string())?;
        st.snapshot.state = "running".into();
        st.snapshot.stop_reason.clear();
        Ok(())
    }
}

impl DebugBackend for GdbDebugger {
    fn snapshot(&self, project: Option<&ProjectDb>) -> DebugSnapshot {
        let st = self.shared.lock().expect("gdb state");
        let mut snap = st.snapshot.clone();
        snap.breakpoints = st.bp_map.values().cloned().collect();
        let (cseq, ctext) = self.console.snapshot();
        snap.console_seq = cseq;
        snap.console_text = ctext;
        snap.disasm = disassemble_live_bytes(
            &st.raw_code_bytes,
            st.raw_code_base,
            snap.rip,
            if snap.arch == "aarch64" { 0 } else { snap.bits },
            &st.bp_set,
            snap.image_base,
            snap.static_base,
            project,
            32,
        );
        snap
    }

    fn continue_run(&self) -> Result<(), String> {
        self.resume(GdbCmd::Continue)
    }

    fn pause(&self) -> Result<(), String> {
        if self.shared.lock().expect("gdb state").snapshot.state != "running" {
            return Err("目标未运行".into());
        }
        let mut guard = self.interrupt_stream.lock().expect("intr lock");
        if let Some(ref mut s) = *guard {
            s.write_bytes(&[0x03])
                .map_err(|e| format!("failed sending SIGINT byte: {}", e))?;
            Ok(())
        } else {
            Err("gdb connection closed".to_string())
        }
    }

    fn step_into(&self) -> Result<(), String> {
        self.resume(GdbCmd::StepInto)
    }

    fn step_over(&self) -> Result<(), String> {
        self.resume(GdbCmd::StepOver)
    }

    fn stop(&mut self, detach: bool) -> Result<(), String> {
        let running = self.shared.lock().expect("gdb state").snapshot.state == "running";
        let _ = self.cmd_tx.send(GdbCmd::Stop { detach });
        if running {
            let _ = self.pause();
        }
        if let Some(worker) = self.worker.take() {
            let deadline = std::time::Instant::now() + IO_TIMEOUT;
            while !worker.is_finished() && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if !worker.is_finished() {
                if let Some(s) = self.interrupt_stream.lock().expect("intr lock").as_ref() {
                    s.shutdown();
                }
                return Err("GDB 未响应，已关闭连接，请核对目标状态".into());
            }
            worker
                .join()
                .map_err(|_| "GDB 工作线程异常退出".to_string())?;
        }
        Ok(())
    }

    fn set_bp(&self, addr: u64, static_va: Option<u64>, label: String) -> Result<(), String> {
        self.require_paused()?;
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(GdbCmd::SetBp {
                addr,
                static_va,
                label,
                reply: tx,
            })
            .map_err(|_| "gdb worker exited".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "gdb breakpoint timeout".to_string())?
    }

    fn remove_bp(&self, addr: u64) -> Result<(), String> {
        self.require_paused()?;
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(GdbCmd::RemoveBp { addr, reply: tx })
            .map_err(|_| "gdb worker exited".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "gdb remove bp timeout".to_string())?
    }

    fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        self.require_paused()?;
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(GdbCmd::ReadMem {
                addr,
                len,
                reply: tx,
            })
            .map_err(|_| "gdb worker exited".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "gdb read_mem timeout".to_string())?
    }

    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), String> {
        self.require_paused()?;
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(GdbCmd::WriteMem {
                addr,
                data: data.to_vec(),
                reply: tx,
            })
            .map_err(|_| "gdb worker exited".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "gdb write_mem timeout".to_string())?
    }

    fn write_reg(&self, name: &str, value: u64) -> Result<(), String> {
        self.require_paused()?;
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(GdbCmd::WriteReg {
                name: name.to_string(),
                value,
                reply: tx,
            })
            .map_err(|_| "gdb worker exited".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "gdb write_reg timeout".to_string())?
    }

    fn send_stdin(&self, _data: &[u8]) -> Result<(), String> {
        Err("GDB Remote (RSP) does not expose target stdin; type directly into the gdbserver terminal".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auxv_maps_pie_fixed_images_and_rejects_inconsistent_entries() {
        let aux: Vec<u8> = [3u64, 0x55550040, 9, 0x55551070, 0, 0]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        assert_eq!(elf_load_base(&aux, 64, 0, 0x1070), Some(0x55550000));
        assert_eq!(elf_load_base(&aux, 64, 0, 0x1071), None);
        assert_eq!(elf_load_base(&aux[..30], 64, 0, 0x1070), None);
        let aux32: Vec<u8> = [9u32, 0x8049100, 0, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(
            elf_load_base(&aux32, 32, 0x8048000, 0x8049100),
            Some(0x8048000)
        );
    }

    #[test]
    fn binary_rsp_preserves_non_utf8_and_escaped_delimiters() {
        assert_eq!(
            expand_bytes(&[b'l', 0xff, b'}', 0x03, b'}', 0x0a, 0]).unwrap(),
            &[b'l', 0xff, b'#', b'*', 0]
        );
        assert!(valid_checksum(b"g", *b"67"));
        assert!(!valid_checksum(b"g", *b"68"));
        assert!(!valid_checksum(b"g", *b"!!"));
    }

    #[test]
    fn mock_rsp_installs_presets_before_pause_and_reports_idle_disconnect() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut peer = BufReader::new(listener.accept().unwrap().0);
            peer.get_ref()
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut exchange = |request: &str, reply: &str| {
                let mut bytes = Vec::new();
                peer.read_until(b'#', &mut bytes).unwrap();
                let mut checksum = [0u8; 2];
                peer.read_exact(&mut checksum).unwrap();
                assert_eq!(
                    std::str::from_utf8(&bytes).unwrap().trim_start_matches('+'),
                    format!("${request}#")
                );
                peer.get_mut().write_all(&frame_rsp_packet(reply)).unwrap();
            };
            let mut g = [0u8; 140];
            g[128..136].copy_from_slice(&0x401000u64.to_le_bytes());
            exchange("qSupported:swbreak+;hwbreak+", "QStartNoAckMode+");
            exchange("QStartNoAckMode", "OK");
            exchange("?", "T05");
            exchange("Z0,401001,1", "OK");
            exchange("g", &encode_hex_bytes(&g));
            exchange("m401000,c0", "9090c3");
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let target = GdbTarget {
            base: Some(0x400000),
            entry: Some(0x401000),
            pending: vec![PendingStaticBp {
                static_va: 0x401001,
                label: "site".into(),
            }],
        };
        let mut gdb =
            GdbDebugger::from_stream(TcpStream::connect(addr).unwrap(), "x86_64", target).unwrap();
        let wait = |state: &str| {
            for _ in 0..200 {
                let sn = gdb.snapshot(None);
                if sn.state == state {
                    return sn;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("missing {state}: {:?}", gdb.snapshot(None));
        };
        let paused = wait("paused");
        assert_eq!(paused.breakpoints[0].hits, 0);
        assert_eq!(paused.disasm[1].static_va, Some(0x401001));
        assert!(paused.disasm[1].has_bp);
        tx.send(()).unwrap();
        server.join().unwrap();
        assert!(!wait("exited").active);
        assert!(gdb.step_into().is_err());
        gdb.stop(false).unwrap();
    }

    #[test]
    fn command_replies_and_compressed_registers() {
        assert_eq!(console_packet("OK"), None);
        assert_eq!(console_packet("O4869"), Some("4869"));
        assert_eq!(expand_reply(b"0* 41").unwrap(), "000041");
        assert!(expand_reply(b"* ").is_err());
        assert!(expand_reply(b"0*").is_err());
    }

    #[test]
    fn rsp_framing_and_checksum() {
        let pkt = frame_rsp_packet("g");
        assert_eq!(pkt, b"$g#67");
        let pkt2 = frame_rsp_packet("Z0,401000,1");
        let sum = rsp_checksum(b"Z0,401000,1");
        assert_eq!(pkt2, format!("$Z0,401000,1#{:02x}", sum).as_bytes());
    }

    #[test]
    fn parse_x86_64_registers_and_hex() {
        let mut raw = vec![0u8; 140];
        raw[0..8].copy_from_slice(&0x1122334455667788u64.to_le_bytes()); // rax
        raw[56..64].copy_from_slice(&0x7fffffffd000u64.to_le_bytes()); // rsp
        raw[128..136].copy_from_slice(&0x401234u64.to_le_bytes()); // rip
        raw[136..140].copy_from_slice(&0x246u32.to_le_bytes()); // eflags
        let hex = encode_hex_bytes(&raw);
        let regs = parse_g_registers(&hex, "x86_64");
        assert_eq!(
            regs.iter().find(|r| r.name == "rax").unwrap().value,
            0x1122334455667788
        );
        assert_eq!(
            regs.iter().find(|r| r.name == "rsp").unwrap().value,
            0x7fffffffd000
        );
        assert_eq!(
            regs.iter().find(|r| r.name == "rip").unwrap().value,
            0x401234
        );
        assert_eq!(
            regs.iter().find(|r| r.name == "eflags").unwrap().value,
            0x246
        );
    }

    #[test]
    fn decode_console_output_packet() {
        let hello = decode_hex_bytes("666c61677b6f6b7d0a");
        assert_eq!(String::from_utf8(hello).unwrap(), "flag{ok}\n");
    }
}
