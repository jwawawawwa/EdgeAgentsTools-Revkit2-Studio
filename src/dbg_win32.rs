//! Native Win32 dynamic debugging engine (`CreateProcessW` / `DebugActiveProcess`),
//! supporting x86_64 and WoW64 32-bit targets, software breakpoints, single-step re-arm,
//! step-over, register/stack/memory inspection & editing, module listing, ASLR rebasing,
//! and interactive stdin/stdout/stderr pipe console. Zero external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::debugger::{
    apply_reg_diffs, disassemble_live_bytes, peek_insn_step_over, read_ascii_preview, regs_to_map,
    runtime_to_static, static_to_runtime, BpInfo, ConsoleBuffer, DebugBackend, DebugSnapshot,
    ModuleEntry, PendingStaticBp, ProcessEntry, RegEntry, StackSlot,
};
use crate::project::ProjectDb;

type Handle = isize;
type Bool = i32;
type Dword = u32;

const INVALID_HANDLE_VALUE: Handle = -1;
const DEBUG_ONLY_THIS_PROCESS: Dword = 0x0000_0002;
const CREATE_NO_WINDOW: Dword = 0x0800_0000;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;

const DBG_CONTINUE: Dword = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: Dword = 0x8001_0001;

const EXCEPTION_DEBUG_EVENT: Dword = 1;
const CREATE_THREAD_DEBUG_EVENT: Dword = 2;
const CREATE_PROCESS_DEBUG_EVENT: Dword = 3;
const EXIT_THREAD_DEBUG_EVENT: Dword = 4;
const EXIT_PROCESS_DEBUG_EVENT: Dword = 5;
const LOAD_DLL_DEBUG_EVENT: Dword = 6;

const EXCEPTION_BREAKPOINT: Dword = 0x8000_0003;
const EXCEPTION_SINGLE_STEP: Dword = 0x8000_0004;
const STATUS_WX86_BREAKPOINT: Dword = 0x4000_001F;
const STATUS_WX86_SINGLE_STEP: Dword = 0x4000_001E;

const CONTEXT64_FLAGS_FULL: Dword = 0x0010_000B; // AMD64 | CONTROL | INTEGER | SEGMENTS
const WOW64_CONTEXT_FULL: Dword = 0x0001_0007;   // i386 | CONTROL | INTEGER | SEGMENTS

const TH32CS_SNAPPROCESS: Dword = 0x0000_0002;
const TH32CS_SNAPMODULE: Dword = 0x0000_0008;
const TH32CS_SNAPMODULE32: Dword = 0x0000_0010;

#[repr(C)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: *mut u8,
    b_inherit_handle: Bool,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: Dword,
    dw_y: Dword,
    dw_x_size: Dword,
    dw_y_size: Dword,
    dw_x_count_chars: Dword,
    dw_y_count_chars: Dword,
    dw_fill_attribute: Dword,
    dw_flags: Dword,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: Dword,
    dw_thread_id: Dword,
}

#[repr(C)]
struct DebugEvent {
    dw_debug_event_code: Dword,
    dw_process_id: Dword,
    dw_thread_id: Dword,
    _pad: Dword,
    u: [u8; 160],
}

#[repr(C, align(16))]
#[derive(Clone)]
pub struct Context64 {
    _p_home: [u64; 6],          // 0x00..0x30
    pub context_flags: Dword,   // 0x30
    pub mx_csr: Dword,          // 0x34
    pub seg_cs: u16,            // 0x38
    pub seg_ds: u16,            // 0x3A
    pub seg_es: u16,            // 0x3C
    pub seg_fs: u16,            // 0x3E
    pub seg_gs: u16,            // 0x40
    pub seg_ss: u16,            // 0x42
    pub eflags: Dword,          // 0x44
    _dr: [u64; 6],              // 0x48..0x78
    pub rax: u64,               // 0x78
    pub rcx: u64,               // 0x80
    pub rdx: u64,               // 0x88
    pub rbx: u64,               // 0x90
    pub rsp: u64,               // 0x98
    pub rbp: u64,               // 0xA0
    pub rsi: u64,               // 0xA8
    pub rdi: u64,               // 0xB0
    pub r8: u64,                // 0xB8
    pub r9: u64,                // 0xC0
    pub r10: u64,               // 0xC8
    pub r11: u64,               // 0xD0
    pub r12: u64,               // 0xD8
    pub r13: u64,               // 0xE0
    pub r14: u64,               // 0xE8
    pub r15: u64,               // 0xF0
    pub rip: u64,               // 0xF8
    _tail: [u8; 976],           // 0x100..0x4D0 (total 1232)
}

impl Default for Context64 {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, align(4))]
#[derive(Clone)]
pub struct Wow64Context {
    pub context_flags: Dword,      // 0x00
    _dr_and_float: [u8; 152],      // 0x04..0x9C
    pub edi: Dword,                // 0x9C
    pub esi: Dword,                // 0xA0
    pub ebx: Dword,                // 0xA4
    pub edx: Dword,                // 0xA8
    pub ecx: Dword,                // 0xAC
    pub eax: Dword,                // 0xB0
    pub ebp: Dword,                // 0xB4
    pub eip: Dword,                // 0xB8
    pub seg_cs: Dword,             // 0xBC
    pub eflags: Dword,             // 0xC0
    pub esp: Dword,                // 0xC4
    pub seg_ss: Dword,             // 0xC8
    _extended: [u8; 512],          // 0xCC..0x2CC (total 716)
}

impl Default for Wow64Context {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: Dword,
    cnt_usage: Dword,
    th32_process_id: Dword,
    th32_default_heap_id: usize,
    th32_module_id: Dword,
    cnt_threads: Dword,
    th32_parent_process_id: Dword,
    pc_pri_class_base: i32,
    dw_flags: Dword,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct ModuleEntry32W {
    dw_size: Dword,
    th32_module_id: Dword,
    th32_process_id: Dword,
    glblcnt_usage: Dword,
    proccnt_usage: Dword,
    mod_base_addr: *mut u8,
    mod_base_size: Dword,
    h_module: Handle,
    sz_module: [u16; 256],
    sz_exe_path: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: Dword,
    ) -> Bool;
    fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
    fn DuplicateHandle(
        h_src_proc: Handle,
        h_src: Handle,
        h_dst_proc: Handle,
        lp_dst: *mut Handle,
        dw_access: Dword,
        b_inherit: Bool,
        dw_options: Dword,
    ) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut u8,
        n_bytes: Dword,
        lp_read: *mut Dword,
        lp_overlapped: *mut u8,
    ) -> Bool;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const u8,
        n_bytes: Dword,
        lp_written: *mut Dword,
        lp_overlapped: *mut u8,
    ) -> Bool;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *const u8,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn DebugActiveProcess(dw_process_id: Dword) -> Bool;
    fn DebugActiveProcessStop(dw_process_id: Dword) -> Bool;
    fn DebugSetProcessKillOnExit(kill_on_exit: Bool) -> Bool;
    fn DebugBreakProcess(h_process: Handle) -> Bool;
    fn WaitForDebugEvent(lp_debug_event: *mut DebugEvent, dw_milliseconds: Dword) -> Bool;
    fn ContinueDebugEvent(dw_process_id: Dword, dw_thread_id: Dword, dw_continue_status: Dword) -> Bool;
    fn GetThreadContext(h_thread: Handle, lp_context: *mut Context64) -> Bool;
    fn SetThreadContext(h_thread: Handle, lp_context: *const Context64) -> Bool;
    fn Wow64GetThreadContext(h_thread: Handle, lp_context: *mut Wow64Context) -> Bool;
    fn Wow64SetThreadContext(h_thread: Handle, lp_context: *const Wow64Context) -> Bool;
    fn IsWow64Process(h_process: Handle, wow64_process: *mut Bool) -> Bool;
    fn ReadProcessMemory(
        h_process: Handle,
        lp_base_address: usize,
        lp_buffer: *mut u8,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> Bool;
    fn WriteProcessMemory(
        h_process: Handle,
        lp_base_address: usize,
        lp_buffer: *const u8,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> Bool;
    fn FlushInstructionCache(h_process: Handle, lp_base_address: usize, dw_size: usize) -> Bool;
    fn TerminateProcess(h_process: Handle, u_exit_code: Dword) -> Bool;
    fn GetLastError() -> Dword;
    fn CreateToolhelp32Snapshot(dw_flags: Dword, th32_process_id: Dword) -> Handle;
    fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
    fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
    fn Module32FirstW(h_snapshot: Handle, lpme: *mut ModuleEntry32W) -> Bool;
    fn Module32NextW(h_snapshot: Handle, lpme: *mut ModuleEntry32W) -> Bool;
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(format!("CreateToolhelp32Snapshot failed ({})", unsafe { GetLastError() }));
    }
    let mut out = Vec::new();
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as Dword;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        out.push(ProcessEntry {
            pid: entry.th32_process_id,
            ppid: entry.th32_parent_process_id,
            name: utf16_z_to_string(&entry.sz_exe_file),
        });
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then(a.pid.cmp(&b.pid)));
    Ok(out)
}

fn list_modules(pid: Dword) -> Vec<ModuleEntry> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut entry: ModuleEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as Dword;
    let mut ok = unsafe { Module32FirstW(snap, &mut entry) };
    while ok != 0 {
        out.push(ModuleEntry {
            name: utf16_z_to_string(&entry.sz_module),
            base: entry.mod_base_addr as usize as u64,
            size: entry.mod_base_size as u64,
        });
        ok = unsafe { Module32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    out
}

fn read_proc_mem(h_proc: Handle, addr: u64, len: usize) -> Result<Vec<u8>, String> {
    if h_proc == 0 || len == 0 {
        return Err("invalid process handle or length".to_string());
    }
    let capped = len.min(4096);
    let mut buf = vec![0u8; capped];
    let mut nread: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(h_proc, addr as usize, buf.as_mut_ptr(), capped, &mut nread)
    };
    if ok == 0 && nread == 0 {
        return Err(format!("ReadProcessMemory(0x{:x}) failed ({})", addr, unsafe { GetLastError() }));
    }
    buf.truncate(nread);
    Ok(buf)
}

fn write_proc_mem(h_proc: Handle, addr: u64, data: &[u8]) -> Result<(), String> {
    if h_proc == 0 || data.is_empty() {
        return Err("invalid process handle or empty data".to_string());
    }
    let mut nwritten: usize = 0;
    let ok = unsafe {
        WriteProcessMemory(h_proc, addr as usize, data.as_ptr(), data.len(), &mut nwritten)
    };
    if ok == 0 || nwritten != data.len() {
        return Err(format!("WriteProcessMemory(0x{:x}) failed ({})", addr, unsafe { GetLastError() }));
    }
    unsafe { FlushInstructionCache(h_proc, addr as usize, data.len()) };
    Ok(())
}

#[derive(Clone)]
struct SwBp {
    addr: u64,
    orig_byte: u8,
    static_va: Option<u64>,
    enabled: bool,
    is_temp: bool,
    hits: u64,
    label: String,
}

enum DbgCmd {
    Continue,
    StepInto,
    StepOver,
    Stop { detach: bool },
    SetBp { addr: u64, static_va: Option<u64>, label: String, reply: mpsc::Sender<Result<(), String>> },
    RemoveBp { addr: u64, reply: mpsc::Sender<Result<(), String>> },
    ReadMem { addr: u64, len: usize, reply: mpsc::Sender<Result<Vec<u8>, String>> },
    WriteMem { addr: u64, data: Vec<u8>, reply: mpsc::Sender<Result<(), String>> },
    WriteReg { name: String, value: u64, reply: mpsc::Sender<Result<(), String>> },
}

enum StartMode {
    Launch {
        exe_path: String,
        args: String,
        cwd: Option<String>,
        stop_at_entry: bool,
        stop_at_va: Option<u64>,
    },
    Attach {
        pid: u32,
    },
}

struct SharedWinState {
    snapshot: DebugSnapshot,
    raw_code_bytes: Vec<u8>,
    raw_code_base: u64,
    bp_set: BTreeSet<u64>,
    prev_regs: BTreeMap<String, u64>,
}

pub struct Win32Debugger {
    cmd_tx: mpsc::Sender<DbgCmd>,
    h_process_atomic: Arc<AtomicUsize>,
    stdin_write: Arc<Mutex<Handle>>,
    shared: Arc<Mutex<SharedWinState>>,
    console: ConsoleBuffer,
    worker: Option<thread::JoinHandle<()>>,
}

impl Win32Debugger {
    pub fn launch(
        exe_path: &Path,
        args: &str,
        cwd: Option<&Path>,
        stop_at_entry: bool,
        stop_at_va: Option<u64>,
        static_base: Option<u64>,
        pending_bps: Vec<PendingStaticBp>,
    ) -> Result<Self, String> {
        Self::start_worker(
            StartMode::Launch {
                exe_path: exe_path.to_string_lossy().into_owned(),
                args: args.to_string(),
                cwd: cwd.map(|p| p.to_string_lossy().into_owned()),
                stop_at_entry,
                stop_at_va,
            },
            static_base,
            pending_bps,
        )
    }

    pub fn attach(
        pid: u32,
        static_base: Option<u64>,
        pending_bps: Vec<PendingStaticBp>,
    ) -> Result<Self, String> {
        Self::start_worker(StartMode::Attach { pid }, static_base, pending_bps)
    }

    fn start_worker(
        mode: StartMode,
        static_base: Option<u64>,
        pending_bps: Vec<PendingStaticBp>,
    ) -> Result<Self, String> {
        let console = ConsoleBuffer::new();
        let h_process_atomic = Arc::new(AtomicUsize::new(0));
        let stdin_write = Arc::new(Mutex::new(0isize));
        let shared = Arc::new(Mutex::new(SharedWinState {
            snapshot: DebugSnapshot {
                active: true,
                backend: "win32".to_string(),
                state: "running".to_string(),
                static_base,
                ..DebugSnapshot::default()
            },
            raw_code_bytes: Vec::new(),
            raw_code_base: 0,
            bp_set: BTreeSet::new(),
            prev_regs: BTreeMap::new(),
        }));

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (init_tx, init_rx) = mpsc::channel::<Result<(), String>>();

        let hp_w = Arc::clone(&h_process_atomic);
        let stdin_w = Arc::clone(&stdin_write);
        let shared_w = Arc::clone(&shared);
        let console_w = console.clone();

        let worker = thread::spawn(move || {
            run_win32_loop(
                mode,
                static_base,
                pending_bps,
                cmd_rx,
                init_tx,
                hp_w,
                stdin_w,
                shared_w,
                console_w,
            );
        });

        match init_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                cmd_tx,
                h_process_atomic,
                stdin_write,
                shared,
                console,
                worker: Some(worker),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                let _ = worker.join();
                Err("debugger initialization timed out".to_string())
            }
        }
    }
}

impl Drop for Win32Debugger {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(DbgCmd::Stop { detach: false });
        let h_in = {
            let mut g = self.stdin_write.lock().expect("stdin lock");
            let v = *g;
            *g = 0;
            v
        };
        if h_in != 0 {
            unsafe { CloseHandle(h_in) };
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

fn spawn_pipe_reader(h_read: Handle, console: ConsoleBuffer) {
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            let mut nread: Dword = 0;
            let ok = unsafe {
                ReadFile(h_read, buf.as_mut_ptr(), buf.len() as Dword, &mut nread, ptr::null_mut())
            };
            if ok == 0 || nread == 0 {
                break;
            }
            console.append_bytes(&buf[..nread as usize]);
        }
        unsafe { CloseHandle(h_read) };
    });
}

fn get_regs_and_ip(h_thread: Handle, is_wow64: bool) -> Result<(Vec<RegEntry>, u64, u64), String> {
    if is_wow64 {
        let mut ctx = Wow64Context::default();
        ctx.context_flags = WOW64_CONTEXT_FULL;
        if unsafe { Wow64GetThreadContext(h_thread, &mut ctx) } == 0 {
            return Err(format!("Wow64GetThreadContext failed ({})", unsafe { GetLastError() }));
        }
        let regs = vec![
            RegEntry { name: "eax".into(), value: ctx.eax as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "ebx".into(), value: ctx.ebx as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "ecx".into(), value: ctx.ecx as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "edx".into(), value: ctx.edx as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "esi".into(), value: ctx.esi as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "edi".into(), value: ctx.edi as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "ebp".into(), value: ctx.ebp as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "esp".into(), value: ctx.esp as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "eip".into(), value: ctx.eip as u64, width: 32, changed: false, deref: None },
            RegEntry { name: "eflags".into(), value: ctx.eflags as u64, width: 32, changed: false, deref: None },
        ];
        Ok((regs, ctx.eip as u64, ctx.esp as u64))
    } else {
        let mut ctx = Context64::default();
        ctx.context_flags = CONTEXT64_FLAGS_FULL;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            return Err(format!("GetThreadContext failed ({})", unsafe { GetLastError() }));
        }
        let regs = vec![
            RegEntry { name: "rax".into(), value: ctx.rax, width: 64, changed: false, deref: None },
            RegEntry { name: "rbx".into(), value: ctx.rbx, width: 64, changed: false, deref: None },
            RegEntry { name: "rcx".into(), value: ctx.rcx, width: 64, changed: false, deref: None },
            RegEntry { name: "rdx".into(), value: ctx.rdx, width: 64, changed: false, deref: None },
            RegEntry { name: "rsi".into(), value: ctx.rsi, width: 64, changed: false, deref: None },
            RegEntry { name: "rdi".into(), value: ctx.rdi, width: 64, changed: false, deref: None },
            RegEntry { name: "rbp".into(), value: ctx.rbp, width: 64, changed: false, deref: None },
            RegEntry { name: "rsp".into(), value: ctx.rsp, width: 64, changed: false, deref: None },
            RegEntry { name: "r8".into(), value: ctx.r8, width: 64, changed: false, deref: None },
            RegEntry { name: "r9".into(), value: ctx.r9, width: 64, changed: false, deref: None },
            RegEntry { name: "r10".into(), value: ctx.r10, width: 64, changed: false, deref: None },
            RegEntry { name: "r11".into(), value: ctx.r11, width: 64, changed: false, deref: None },
            RegEntry { name: "r12".into(), value: ctx.r12, width: 64, changed: false, deref: None },
            RegEntry { name: "r13".into(), value: ctx.r13, width: 64, changed: false, deref: None },
            RegEntry { name: "r14".into(), value: ctx.r14, width: 64, changed: false, deref: None },
            RegEntry { name: "r15".into(), value: ctx.r15, width: 64, changed: false, deref: None },
            RegEntry { name: "rip".into(), value: ctx.rip, width: 64, changed: false, deref: None },
            RegEntry { name: "eflags".into(), value: ctx.eflags as u64, width: 32, changed: false, deref: None },
        ];
        Ok((regs, ctx.rip, ctx.rsp))
    }
}

fn set_ip(h_thread: Handle, is_wow64: bool, new_ip: u64) {
    if is_wow64 {
        let mut ctx = Wow64Context::default();
        ctx.context_flags = WOW64_CONTEXT_FULL;
        if unsafe { Wow64GetThreadContext(h_thread, &mut ctx) } != 0 {
            ctx.eip = new_ip as Dword;
            unsafe { Wow64SetThreadContext(h_thread, &ctx) };
        }
    } else {
        let mut ctx = Context64::default();
        ctx.context_flags = CONTEXT64_FLAGS_FULL;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } != 0 {
            ctx.rip = new_ip;
            unsafe { SetThreadContext(h_thread, &ctx) };
        }
    }
}

fn set_trap_flag(h_thread: Handle, is_wow64: bool, enable: bool) {
    if is_wow64 {
        let mut ctx = Wow64Context::default();
        ctx.context_flags = WOW64_CONTEXT_FULL;
        if unsafe { Wow64GetThreadContext(h_thread, &mut ctx) } != 0 {
            if enable { ctx.eflags |= 0x100; } else { ctx.eflags &= !0x100; }
            unsafe { Wow64SetThreadContext(h_thread, &ctx) };
        }
    } else {
        let mut ctx = Context64::default();
        ctx.context_flags = CONTEXT64_FLAGS_FULL;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } != 0 {
            if enable { ctx.eflags |= 0x100; } else { ctx.eflags &= !0x100; }
            unsafe { SetThreadContext(h_thread, &ctx) };
        }
    }
}

fn write_thread_reg(h_thread: Handle, is_wow64: bool, name: &str, value: u64) -> Result<(), String> {
    let low = name.trim().to_ascii_lowercase();
    if is_wow64 {
        let mut ctx = Wow64Context::default();
        ctx.context_flags = WOW64_CONTEXT_FULL;
        if unsafe { Wow64GetThreadContext(h_thread, &mut ctx) } == 0 {
            return Err("Wow64GetThreadContext failed".to_string());
        }
        match low.as_str() {
            "eax" | "rax" => ctx.eax = value as Dword,
            "ebx" | "rbx" => ctx.ebx = value as Dword,
            "ecx" | "rcx" => ctx.ecx = value as Dword,
            "edx" | "rdx" => ctx.edx = value as Dword,
            "esi" | "rsi" => ctx.esi = value as Dword,
            "edi" | "rdi" => ctx.edi = value as Dword,
            "ebp" | "rbp" => ctx.ebp = value as Dword,
            "esp" | "rsp" => ctx.esp = value as Dword,
            "eip" | "rip" => ctx.eip = value as Dword,
            "eflags" => ctx.eflags = value as Dword,
            _ => return Err(format!("unknown register '{}'", name)),
        }
        if unsafe { Wow64SetThreadContext(h_thread, &ctx) } == 0 {
            return Err("Wow64SetThreadContext failed".to_string());
        }
        Ok(())
    } else {
        let mut ctx = Context64::default();
        ctx.context_flags = CONTEXT64_FLAGS_FULL;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            return Err("GetThreadContext failed".to_string());
        }
        match low.as_str() {
            "rax" => ctx.rax = value,
            "rbx" => ctx.rbx = value,
            "rcx" => ctx.rcx = value,
            "rdx" => ctx.rdx = value,
            "rsi" => ctx.rsi = value,
            "rdi" => ctx.rdi = value,
            "rbp" => ctx.rbp = value,
            "rsp" => ctx.rsp = value,
            "r8" => ctx.r8 = value,
            "r9" => ctx.r9 = value,
            "r10" => ctx.r10 = value,
            "r11" => ctx.r11 = value,
            "r12" => ctx.r12 = value,
            "r13" => ctx.r13 = value,
            "r14" => ctx.r14 = value,
            "r15" => ctx.r15 = value,
            "rip" => ctx.rip = value,
            "eflags" => ctx.eflags = value as Dword,
            _ => return Err(format!("unknown register '{}'", name)),
        }
        if unsafe { SetThreadContext(h_thread, &ctx) } == 0 {
            return Err("SetThreadContext failed".to_string());
        }
        Ok(())
    }
}

fn plant_bp(
    h_proc: Handle,
    bps: &mut BTreeMap<u64, SwBp>,
    addr: u64,
    static_va: Option<u64>,
    is_temp: bool,
    label: String,
) -> Result<(), String> {
    if let Some(existing) = bps.get_mut(&addr) {
        if !existing.enabled {
            write_proc_mem(h_proc, addr, &[0xCC])?;
            existing.enabled = true;
        }
        return Ok(());
    }
    let orig = read_proc_mem(h_proc, addr, 1)?;
    if orig.is_empty() {
        return Err(format!("cannot read byte at 0x{:x}", addr));
    }
    write_proc_mem(h_proc, addr, &[0xCC])?;
    bps.insert(
        addr,
        SwBp {
            addr,
            orig_byte: orig[0],
            static_va,
            enabled: true,
            is_temp,
            hits: 0,
            label: if label.is_empty() { format!("0x{:x}", addr) } else { label },
        },
    );
    Ok(())
}

fn unplant_bp(h_proc: Handle, bps: &mut BTreeMap<u64, SwBp>, addr: u64) {
    if let Some(bp) = bps.remove(&addr) {
        if bp.enabled {
            let _ = write_proc_mem(h_proc, addr, &[bp.orig_byte]);
        }
    }
}

fn breakpoint_view(bps: &BTreeMap<u64, SwBp>, image_base: u64, static_base: Option<u64>)
    -> (Vec<BpInfo>, BTreeSet<u64>)
{
    let bp_infos: Vec<BpInfo> = bps
        .values()
        .filter(|b| !b.is_temp)
        .map(|b| BpInfo {
            addr: b.addr,
            static_va: b.static_va.or_else(|| runtime_to_static(b.addr, image_base, static_base)),
            enabled: b.enabled,
            hits: b.hits,
            label: b.label.clone(),
        })
        .collect();
    let bp_set: BTreeSet<u64> = bps.values().filter(|b| !b.is_temp).map(|b| b.addr).collect();

    (bp_infos, bp_set)
}

// Update breakpoint indicators even when the debuggee has not stopped again.
fn publish_breakpoints(shared: &Mutex<SharedWinState>, bps: &BTreeMap<u64, SwBp>,
                       image_base: u64, static_base: Option<u64>) {
    let (items, addresses) = breakpoint_view(bps, image_base, static_base);
    let mut st = shared.lock().expect("win state");
    st.snapshot.breakpoints = items;
    st.bp_set = addresses;
}

#[allow(clippy::too_many_arguments)]
fn capture_win_snapshot(
    h_proc: Handle,
    h_thread: Handle,
    pid: Dword,
    is_wow64: bool,
    image_base: u64,
    static_base: Option<u64>,
    reason: String,
    bps: &BTreeMap<u64, SwBp>,
    shared: &Arc<Mutex<SharedWinState>>,
) {
    let bits = if is_wow64 { 32 } else { 64 };
    let arch = if is_wow64 { "x86" } else { "x86_64" };
    let (mut regs, rip, rsp) = get_regs_and_ip(h_thread, is_wow64).unwrap_or_default();
    for r in regs.iter_mut() {
        if !matches!(r.name.as_str(), "rip" | "eip" | "eflags") && r.value >= 0x10000 {
            r.deref = read_proc_mem(h_proc, r.value, 32)
                .ok()
                .and_then(|b| read_ascii_preview(&b));
        }
    }
    let mut code = if rip != 0 {
        read_proc_mem(h_proc, rip, 192).unwrap_or_default()
    } else {
        Vec::new()
    };
    // Mask active INT3 bytes in code snapshot so disassembly shows original instructions
    for bp in bps.values() {
        if bp.enabled && bp.addr >= rip && bp.addr < rip + code.len() as u64 {
            code[(bp.addr - rip) as usize] = bp.orig_byte;
        }
    }

    let word = (bits / 8) as usize;
    let mut stack = Vec::new();
    if rsp != 0 {
        if let Ok(sbytes) = read_proc_mem(h_proc, rsp, word * 20) {
            for (i, chunk) in sbytes.chunks_exact(word).enumerate() {
                let val = if word == 4 {
                    u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64
                } else {
                    read_u64_le(chunk, 0)
                };
                let deref = if val >= 0x10000 {
                    read_proc_mem(h_proc, val, 32).ok().and_then(|b| read_ascii_preview(&b))
                } else {
                    None
                };
                stack.push(StackSlot {
                    addr: rsp + (i * word) as u64,
                    value: val,
                    deref,
                });
            }
        }
    }

    let modules = list_modules(pid);
    let (bp_infos, bp_set) = breakpoint_view(bps, image_base, static_base);
    let mut st = shared.lock().expect("win state");
    apply_reg_diffs(&mut regs, &st.prev_regs);
    st.prev_regs = regs_to_map(&regs);
    st.snapshot.active = true;
    st.snapshot.state = "paused".to_string();
    st.snapshot.pid = pid;
    st.snapshot.arch = arch.to_string();
    st.snapshot.bits = bits;
    st.snapshot.image_base = image_base;
    st.snapshot.stop_reason = reason;
    st.snapshot.rip = rip;
    st.snapshot.registers = regs;
    st.snapshot.stack = stack;
    st.snapshot.modules = modules;
    st.snapshot.breakpoints = bp_infos;
    st.raw_code_bytes = code;
    st.raw_code_base = rip;
    st.bp_set = bp_set;
}

#[allow(clippy::too_many_arguments)]
fn run_win32_loop(
    mode: StartMode,
    static_base: Option<u64>,
    pending_bps: Vec<PendingStaticBp>,
    cmd_rx: mpsc::Receiver<DbgCmd>,
    init_tx: mpsc::Sender<Result<(), String>>,
    h_process_atomic: Arc<AtomicUsize>,
    stdin_write_arc: Arc<Mutex<Handle>>,
    shared: Arc<Mutex<SharedWinState>>,
    console: ConsoleBuffer,
) {
    let mut h_process: Handle = 0;
    let main_pid: Dword;
    let mut stop_at_entry = false;
    let mut stop_at_va: Option<u64> = None;
    let mut is_attach = false;
    let mut threads: BTreeMap<Dword, Handle> = BTreeMap::new();
    let mut image_base: u64 = 0;
    let mut entry_point: u64 = 0;
    let mut is_wow64 = false;
    let mut initial_bp_seen = false;
    let mut initial_wow64_bp_seen = false;
    let mut entry_bp_addr: Option<u64> = None;
    let mut entry_bp_label = String::from("entry point");
    let mut bps: BTreeMap<u64, SwBp> = BTreeMap::new();
    let mut rearm_bp: Option<(u64, bool)> = None; // (addr, continue_after)

    match mode {
        StartMode::Launch { exe_path, args, cwd, stop_at_entry: sae, stop_at_va: sava } => {
            stop_at_entry = sae;
            stop_at_va = sava;
            let sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
                lp_security_descriptor: ptr::null_mut(),
                b_inherit_handle: 1,
            };
            let (mut in_r, mut in_w) = (0isize, 0isize);
            let (mut out_r, mut out_w) = (0isize, 0isize);
            if unsafe { CreatePipe(&mut in_r, &mut in_w, &sa, 0) } == 0
                || unsafe { CreatePipe(&mut out_r, &mut out_w, &sa, 0) } == 0
            {
                let _ = init_tx.send(Err("CreatePipe failed".to_string()));
                return;
            }
            unsafe {
                SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
            }
            let mut err_w: Handle = 0;
            unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    out_w,
                    GetCurrentProcess(),
                    &mut err_w,
                    0,
                    1,
                    2, // DUPLICATE_SAME_ACCESS
                );
            }

            let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
            si.cb = std::mem::size_of::<StartupInfoW>() as Dword;
            si.dw_flags = STARTF_USESTDHANDLES;
            si.h_std_input = in_r;
            si.h_std_output = out_w;
            si.h_std_error = if err_w != 0 { err_w } else { out_w };

            let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
            let cmd_str = if args.trim().is_empty() {
                format!("\"{}\"", exe_path)
            } else {
                format!("\"{}\" {}", exe_path, args.trim())
            };
            let mut cmd_w = to_wide_null(OsStr::new(&cmd_str));
            let cwd_w = cwd.as_deref().filter(|s| !s.is_empty()).map(|s| to_wide_null(OsStr::new(s)));
            let cwd_ptr = cwd_w.as_ref().map(|v| v.as_ptr()).unwrap_or(ptr::null());

            let ok = unsafe {
                CreateProcessW(
                    ptr::null(),
                    cmd_w.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    1,
                    DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW,
                    ptr::null(),
                    cwd_ptr,
                    &si,
                    &mut pi,
                )
            };
            unsafe {
                CloseHandle(in_r);
                CloseHandle(out_w);
                if err_w != 0 { CloseHandle(err_w); }
            }
            if ok == 0 {
                let err = unsafe { GetLastError() };
                unsafe { CloseHandle(in_w); CloseHandle(out_r); }
                let msg = match err {
                    193 => "不是有效的 Windows PE 可执行文件 (Win32 error 193)；若为 Linux ELF 请通过 GDB 远程连接 WSL/QEMU 的 gdbserver".to_string(),
                    5 => "权限不足 / 拒绝访问 (Win32 error 5)；请检查权限或以管理员身份运行".to_string(),
                    740 => "目标程序需要管理员权限提权启动 (Win32 error 740)".to_string(),
                    2 => "找不到目标可执行文件 (Win32 error 2)".to_string(),
                    _ => format!("CreateProcessW failed (Win32 error {})", err),
                };
                let _ = init_tx.send(Err(msg));
                return;
            }
            unsafe { DebugSetProcessKillOnExit(1) };
            h_process = pi.h_process;
            main_pid = pi.dw_process_id;
            threads.insert(pi.dw_thread_id, pi.h_thread);
            h_process_atomic.store(h_process as usize, Ordering::SeqCst);
            *stdin_write_arc.lock().expect("stdin lock") = in_w;
            spawn_pipe_reader(out_r, console.clone());
            console.append_line(&format!("[win32] launched pid={} {}", main_pid, exe_path));
        }
        StartMode::Attach { pid } => {
            is_attach = true;
            if unsafe { DebugActiveProcess(pid) } == 0 {
                let err = unsafe { GetLastError() };
                let msg = match err {
                    5 => format!("权限不足 / 拒绝访问，无法附加 PID {} (Win32 error 5)；请以管理员身份运行", pid),
                    _ => format!("DebugActiveProcess({}) failed (Win32 error {})", pid, err),
                };
                let _ = init_tx.send(Err(msg));
                return;
            }
            unsafe { DebugSetProcessKillOnExit(0) };
            main_pid = pid;
            console.append_line(&format!("[win32] attached pid={}", pid));
        }
    }

    let _ = init_tx.send(Ok(()));

    let mut ev: DebugEvent = unsafe { std::mem::zeroed() };
    let mut exit_loop = false;
    while !exit_loop {
        if unsafe { WaitForDebugEvent(&mut ev, 100) } == 0 {
            // Check stop commands while target is running
            if let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    DbgCmd::Stop { detach } => {
                        for addr in bps.keys().copied().collect::<Vec<_>>() {
                            unplant_bp(h_process, &mut bps, addr);
                        }
                        if detach || is_attach {
                            unsafe { DebugActiveProcessStop(main_pid) };
                        } else if h_process != 0 {
                            unsafe { TerminateProcess(h_process, 1) };
                        }
                        break;
                    }
                    DbgCmd::ReadMem { addr, len, reply } => {
                        let _ = reply.send(read_proc_mem(h_process, addr, len));
                    }
                    DbgCmd::WriteMem { addr, data, reply } => {
                        let _ = reply.send(write_proc_mem(h_process, addr, &data));
                    }
                    DbgCmd::SetBp { addr, static_va, label, reply } => {
                        let result = plant_bp(h_process, &mut bps, addr, static_va, false, label);
                        publish_breakpoints(&shared, &bps, image_base, static_base);
                        let _ = reply.send(result);
                    }
                    DbgCmd::RemoveBp { addr, reply } => {
                        unplant_bp(h_process, &mut bps, addr);
                        publish_breakpoints(&shared, &bps, image_base, static_base);
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
            continue;
        }

        let tid = ev.dw_thread_id;
        let mut continue_status = DBG_CONTINUE;
        let mut should_pause = false;
        let mut pause_reason = String::new();

        match ev.dw_debug_event_code {
            CREATE_PROCESS_DEBUG_EVENT => {
                let h_file = read_u64_le(&ev.u, 0x00) as Handle;
                let hp = read_u64_le(&ev.u, 0x08) as Handle;
                let ht = read_u64_le(&ev.u, 0x10) as Handle;
                image_base = read_u64_le(&ev.u, 0x18);
                entry_point = read_u64_le(&ev.u, 0x30);
                if hp != 0 {
                    h_process = hp;
                    h_process_atomic.store(h_process as usize, Ordering::SeqCst);
                }
                if ht != 0 {
                    threads.insert(tid, ht);
                }
                if h_file != 0 {
                    unsafe { CloseHandle(h_file) };
                }
                let mut w64: Bool = 0;
                if h_process != 0 && unsafe { IsWow64Process(h_process, &mut w64) } != 0 {
                    is_wow64 = w64 != 0;
                }
                let mut st = shared.lock().expect("win state");
                st.snapshot.pid = main_pid;
                st.snapshot.image_base = image_base;
                st.snapshot.bits = if is_wow64 { 32 } else { 64 };
                st.snapshot.arch = if is_wow64 { "x86".into() } else { "x86_64".into() };
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let ht = read_u64_le(&ev.u, 0x00) as Handle;
                if ht != 0 {
                    threads.insert(tid, ht);
                }
            }
            EXIT_THREAD_DEBUG_EVENT => {
                threads.remove(&tid);
            }
            LOAD_DLL_DEBUG_EVENT => {
                let h_file = read_u64_le(&ev.u, 0x00) as Handle;
                if h_file != 0 {
                    unsafe { CloseHandle(h_file) };
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = read_u32_le(&ev.u, 0);
                console.append_line(&format!("[win32] process exited with code {} (0x{:x})", code, code));
                let mut st = shared.lock().expect("win state");
                st.snapshot.active = false;
                st.snapshot.state = "exited".to_string();
                st.snapshot.stop_reason = format!("exited ({})", code);
                unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                break;
            }
            EXCEPTION_DEBUG_EVENT => {
                let exc_code = read_u32_le(&ev.u, 0x00);
                let exc_addr = read_u64_le(&ev.u, 0x10);
                let first_chance = read_u32_le(&ev.u, 0x98) != 0;
                let h_thread = threads.get(&tid).copied().unwrap_or(0);

                let is_bp = exc_code == EXCEPTION_BREAKPOINT || exc_code == STATUS_WX86_BREAKPOINT;
                let is_ss = exc_code == EXCEPTION_SINGLE_STEP || exc_code == STATUS_WX86_SINGLE_STEP;

                if is_bp {
                    if !initial_bp_seen {
                        initial_bp_seen = true;
                        if exc_code == STATUS_WX86_BREAKPOINT {
                            initial_wow64_bp_seen = true;
                        }
                        // Install any pending static-VA breakpoints rebased against actual image_base
                        for pbp in &pending_bps {
                            if let Some(rva) = static_to_runtime(pbp.static_va, image_base, static_base) {
                                if let Err(e) = plant_bp(h_process, &mut bps, rva, Some(pbp.static_va), false, pbp.label.clone()) {
                                    console.append_line(&format!("[win32] 预设断点 0x{:x} 未生效: {}", pbp.static_va, e));
                                }
                            }
                        }
                        publish_breakpoints(&shared, &bps, image_base, static_base);
                        // Prefer direct stop-at-main (`stop_at_va`), then PE entry point, otherwise run freely
                        let startup_target = if let Some(sva) = stop_at_va {
                            let rva = static_to_runtime(sva, image_base, static_base).unwrap_or(sva);
                            Some((rva, "main"))
                        } else if stop_at_entry && entry_point != 0 {
                            Some((entry_point, "entry point"))
                        } else {
                            None
                        };
                        if let Some((taddr, lbl)) = startup_target {
                            if plant_bp(h_process, &mut bps, taddr, None, true, lbl.into()).is_ok() {
                                entry_bp_addr = Some(taddr);
                                entry_bp_label = lbl.to_string();
                                unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                                continue;
                            }
                        }
                        if !is_attach && !stop_at_entry && stop_at_va.is_none() {
                            unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                            continue;
                        }
                        if is_wow64 && !initial_wow64_bp_seen {
                            unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                            continue;
                        }
                        should_pause = true;
                        pause_reason = if is_attach { "attached (break)".into() } else { "initial loader breakpoint".into() };
                    } else if is_wow64 && exc_code == STATUS_WX86_BREAKPOINT && !initial_wow64_bp_seen {
                        initial_wow64_bp_seen = true;
                        if !is_attach && ((!stop_at_entry && stop_at_va.is_none()) || entry_bp_addr.is_some()) {
                            unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                            continue;
                        }
                        should_pause = true;
                        pause_reason = if is_attach { "attached (wow64 break)".into() } else { "initial wow64 loader breakpoint".into() };
                    } else if entry_bp_addr == Some(exc_addr) && bps.get(&exc_addr).is_some_and(|b| b.is_temp) {
                        entry_bp_addr = None;
                        unplant_bp(h_process, &mut bps, exc_addr);
                        if h_thread != 0 {
                            set_ip(h_thread, is_wow64, exc_addr);
                        }
                        should_pause = true;
                        pause_reason = entry_bp_label.clone();
                    } else if bps.contains_key(&exc_addr) {
                        if entry_bp_addr == Some(exc_addr) { entry_bp_addr = None; }
                        let (is_temp, orig, lbl) = {
                            let bp = bps.get_mut(&exc_addr).unwrap();
                            bp.hits += 1;
                            (bp.is_temp, bp.orig_byte, bp.label.clone())
                        };
                        let _ = write_proc_mem(h_process, exc_addr, &[orig]);
                        if h_thread != 0 {
                            set_ip(h_thread, is_wow64, exc_addr);
                        }
                        if is_temp {
                            bps.remove(&exc_addr);
                            pause_reason = format!("step over @ 0x{:x}", exc_addr);
                        } else {
                            rearm_bp = Some((exc_addr, false));
                            pause_reason = format!("breakpoint {} @ 0x{:x}", lbl, exc_addr);
                        }
                        should_pause = true;
                    } else {
                        should_pause = true;
                        pause_reason = format!("int3 @ 0x{:x}", exc_addr);
                    }
                } else if is_ss {
                    if let Some((bp_addr, auto_cont)) = rearm_bp.take() {
                        if let Some(bp) = bps.get(&bp_addr) {
                            if bp.enabled {
                                let _ = write_proc_mem(h_process, bp_addr, &[0xCC]);
                            }
                        }
                        if h_thread != 0 {
                            set_trap_flag(h_thread, is_wow64, false);
                        }
                        if auto_cont {
                            unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                            continue;
                        }
                    }
                    if h_thread != 0 {
                        set_trap_flag(h_thread, is_wow64, false);
                    }
                    should_pause = true;
                    pause_reason = format!("single step @ 0x{:x}", exc_addr);
                } else if !first_chance {
                    should_pause = true;
                    pause_reason = format!("exception 0x{:08x} @ 0x{:x}", exc_code, exc_addr);
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                } else {
                    // Forward common first-chance exceptions unless fatal
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            _ => {}
        }

        if should_pause {
            let h_thread = threads.get(&tid).copied().unwrap_or(0);
            capture_win_snapshot(
                h_process,
                h_thread,
                main_pid,
                is_wow64,
                image_base,
                static_base,
                pause_reason,
                &bps,
                &shared,
            );

            // Command loop while paused on this debug event
            loop {
                match cmd_rx.recv() {
                    Ok(DbgCmd::Continue) => {
                        if let Some((bp_addr, _)) = rearm_bp {
                            rearm_bp = Some((bp_addr, true));
                            if h_thread != 0 {
                                set_trap_flag(h_thread, is_wow64, true);
                            }
                        }
                        shared.lock().expect("win state").snapshot.state = "running".to_string();
                        break;
                    }
                    Ok(DbgCmd::StepInto) => {
                        if h_thread != 0 {
                            set_trap_flag(h_thread, is_wow64, true);
                        }
                        if let Some((bp_addr, _)) = rearm_bp {
                            rearm_bp = Some((bp_addr, false));
                        }
                        shared.lock().expect("win state").snapshot.state = "running".to_string();
                        break;
                    }
                    Ok(DbgCmd::StepOver) => {
                        let (rip, code, base) = {
                            let st = shared.lock().expect("win state");
                            (st.snapshot.rip, st.raw_code_bytes.clone(), st.raw_code_base)
                        };
                        let bits = if is_wow64 { 32 } else { 64 };
                        let off = rip.saturating_sub(base) as usize;
                        let next_ip = code
                            .get(off..)
                            .and_then(|s| peek_insn_step_over(s, rip, bits));
                        if let Some(target_ip) = next_ip {
                            let _ = plant_bp(h_process, &mut bps, target_ip, None, true, "step_over".into());
                            if let Some((bp_addr, _)) = rearm_bp {
                                rearm_bp = Some((bp_addr, true));
                                if h_thread != 0 {
                                    set_trap_flag(h_thread, is_wow64, true);
                                }
                            }
                        } else if h_thread != 0 {
                            set_trap_flag(h_thread, is_wow64, true);
                            if let Some((bp_addr, _)) = rearm_bp {
                                rearm_bp = Some((bp_addr, false));
                            }
                        }
                        shared.lock().expect("win state").snapshot.state = "running".to_string();
                        break;
                    }
                    Ok(DbgCmd::Stop { detach }) => {
                        for addr in bps.keys().copied().collect::<Vec<_>>() {
                            unplant_bp(h_process, &mut bps, addr);
                        }
                        unsafe { ContinueDebugEvent(ev.dw_process_id, tid, DBG_CONTINUE) };
                        if detach || is_attach {
                            unsafe { DebugActiveProcessStop(main_pid) };
                        } else if h_process != 0 {
                            unsafe { TerminateProcess(h_process, 1) };
                        }
                        exit_loop = true;
                        break;
                    }
                    Ok(DbgCmd::SetBp { addr, static_va, label, reply }) => {
                        let res = plant_bp(h_process, &mut bps, addr, static_va, false, label);
                        if res.is_ok() {
                            publish_breakpoints(&shared, &bps, image_base, static_base);
                        }
                        let _ = reply.send(res);
                    }
                    Ok(DbgCmd::RemoveBp { addr, reply }) => {
                        unplant_bp(h_process, &mut bps, addr);
                        if rearm_bp.map(|(a, _)| a) == Some(addr) {
                            rearm_bp = None;
                        }
                        publish_breakpoints(&shared, &bps, image_base, static_base);
                        let _ = reply.send(Ok(()));
                    }
                    Ok(DbgCmd::ReadMem { addr, len, reply }) => {
                        let _ = reply.send(read_proc_mem(h_process, addr, len));
                    }
                    Ok(DbgCmd::WriteMem { addr, data, reply }) => {
                        let res = write_proc_mem(h_process, addr, &data);
                        if res.is_ok() {
                            capture_win_snapshot(h_process, h_thread, main_pid, is_wow64, image_base, static_base, "mem updated".into(), &bps, &shared);
                        }
                        let _ = reply.send(res);
                    }
                    Ok(DbgCmd::WriteReg { name, value, reply }) => {
                        let res = write_thread_reg(h_thread, is_wow64, &name, value);
                        if res.is_ok() {
                            capture_win_snapshot(h_process, h_thread, main_pid, is_wow64, image_base, static_base, "reg updated".into(), &bps, &shared);
                        }
                        let _ = reply.send(res);
                    }
                    Err(_) => {
                        if !is_attach && h_process != 0 {
                            unsafe { TerminateProcess(h_process, 1) };
                        }
                        exit_loop = true;
                        break;
                    }
                }
            }
        }

        if !exit_loop {
            unsafe { ContinueDebugEvent(ev.dw_process_id, tid, continue_status) };
        }
    }

    h_process_atomic.store(0, Ordering::SeqCst);
    for (_, ht) in threads {
        unsafe { CloseHandle(ht) };
    }
    if h_process != 0 {
        unsafe { CloseHandle(h_process) };
    }
    let mut st = shared.lock().expect("win state");
    st.snapshot.active = false;
    if st.snapshot.state != "exited" {
        st.snapshot.state = "exited".to_string();
    }
}

impl Win32Debugger {
    fn resume(&self, cmd: DbgCmd) -> Result<(), String> {
        let mut state = self.shared.lock().expect("win state");
        if !state.snapshot.active || state.snapshot.state != "paused" {
            return Err("请先暂停调试".into());
        }
        self.cmd_tx.send(cmd).map_err(|_| "debugger stopped".to_string())?;
        // Publish before returning, otherwise run-to can see the previous stop and remove its BP.
        state.snapshot.state = "running".into();
        state.snapshot.stop_reason.clear();
        Ok(())
    }
}

impl DebugBackend for Win32Debugger {
    fn snapshot(&self, project: Option<&ProjectDb>) -> DebugSnapshot {
        let st = self.shared.lock().expect("win state");
        let mut snap = st.snapshot.clone();
        let (cseq, ctext) = self.console.snapshot();
        snap.console_seq = cseq;
        snap.console_text = ctext;
        snap.disasm = disassemble_live_bytes(
            &st.raw_code_bytes,
            st.raw_code_base,
            snap.rip,
            snap.bits,
            &st.bp_set,
            snap.image_base,
            snap.static_base,
            project,
            32,
        );
        snap
    }

    fn continue_run(&self) -> Result<(), String> {
        self.resume(DbgCmd::Continue)
    }

    fn pause(&self) -> Result<(), String> {
        let hp = self.h_process_atomic.load(Ordering::SeqCst) as Handle;
        if hp == 0 {
            return Err("no active process to pause".to_string());
        }
        if unsafe { DebugBreakProcess(hp) } == 0 {
            return Err(format!("DebugBreakProcess failed ({})", unsafe { GetLastError() }));
        }
        Ok(())
    }

    fn step_into(&self) -> Result<(), String> {
        self.resume(DbgCmd::StepInto)
    }

    fn step_over(&self) -> Result<(), String> {
        self.resume(DbgCmd::StepOver)
    }

    fn stop(&mut self, detach: bool) -> Result<(), String> {
        let _ = self.cmd_tx.send(DbgCmd::Stop { detach });
        let h_in = {
            let mut g = self.stdin_write.lock().expect("stdin lock");
            let v = *g;
            *g = 0;
            v
        };
        if h_in != 0 {
            unsafe { CloseHandle(h_in) };
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        Ok(())
    }

    fn set_bp(&self, addr: u64, static_va: Option<u64>, label: String) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(DbgCmd::SetBp { addr, static_va, label, reply: tx })
            .map_err(|_| "debugger stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "set_bp timeout".to_string())?
    }

    fn remove_bp(&self, addr: u64) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(DbgCmd::RemoveBp { addr, reply: tx })
            .map_err(|_| "debugger stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "remove_bp timeout".to_string())?
    }

    fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(DbgCmd::ReadMem { addr, len, reply: tx })
            .map_err(|_| "debugger stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "read_mem timeout".to_string())?
    }

    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(DbgCmd::WriteMem { addr, data: data.to_vec(), reply: tx })
            .map_err(|_| "debugger stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "write_mem timeout".to_string())?
    }

    fn write_reg(&self, name: &str, value: u64) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(DbgCmd::WriteReg { name: name.to_string(), value, reply: tx })
            .map_err(|_| "debugger stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(3))
            .map_err(|_| "write_reg timeout".to_string())?
    }

    fn send_stdin(&self, data: &[u8]) -> Result<(), String> {
        let h_in = *self.stdin_write.lock().expect("stdin lock");
        if h_in == 0 {
            return Err("target stdin pipe is not available (attach mode or exited)".to_string());
        }
        let mut written: Dword = 0;
        let ok = unsafe {
            WriteFile(h_in, data.as_ptr(), data.len() as Dword, &mut written, ptr::null_mut())
        };
        if ok == 0 {
            return Err(format!("WriteFile stdin failed ({})", unsafe { GetLastError() }));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn context64_matches_windows_abi() {
        assert_eq!(size_of::<Context64>(), 1232);
        assert_eq!(offset_of!(Context64, context_flags), 0x30);
        assert_eq!(offset_of!(Context64, eflags), 0x44);
        assert_eq!(offset_of!(Context64, rax), 0x78);
        assert_eq!(offset_of!(Context64, rcx), 0x80);
        assert_eq!(offset_of!(Context64, rdx), 0x88);
        assert_eq!(offset_of!(Context64, rbx), 0x90);
        assert_eq!(offset_of!(Context64, rsp), 0x98);
        assert_eq!(offset_of!(Context64, rbp), 0xA0);
        assert_eq!(offset_of!(Context64, rsi), 0xA8);
        assert_eq!(offset_of!(Context64, rdi), 0xB0);
        assert_eq!(offset_of!(Context64, r8), 0xB8);
        assert_eq!(offset_of!(Context64, r15), 0xF0);
        assert_eq!(offset_of!(Context64, rip), 0xF8);
    }

    #[test]
    fn wow64_context_matches_windows_abi() {
        assert_eq!(size_of::<Wow64Context>(), 716);
        assert_eq!(offset_of!(Wow64Context, context_flags), 0x00);
        assert_eq!(offset_of!(Wow64Context, edi), 0x9C);
        assert_eq!(offset_of!(Wow64Context, esi), 0xA0);
        assert_eq!(offset_of!(Wow64Context, ebx), 0xA4);
        assert_eq!(offset_of!(Wow64Context, edx), 0xA8);
        assert_eq!(offset_of!(Wow64Context, ecx), 0xAC);
        assert_eq!(offset_of!(Wow64Context, eax), 0xB0);
        assert_eq!(offset_of!(Wow64Context, ebp), 0xB4);
        assert_eq!(offset_of!(Wow64Context, eip), 0xB8);
        assert_eq!(offset_of!(Wow64Context, eflags), 0xC0);
        assert_eq!(offset_of!(Wow64Context, esp), 0xC4);
    }

    #[test]
    fn debug_event_and_toolhelp_sizes() {
        assert_eq!(size_of::<DebugEvent>(), 176);
        assert_eq!(size_of::<ProcessEntry32W>(), 568);
        assert_eq!(size_of::<ModuleEntry32W>(), 1080);
        assert_eq!(size_of::<StartupInfoW>(), 104);
    }
}
