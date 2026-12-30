//! Basic-block CFG builder (with deterministic layered layout), pure-Rust offline structured
//! decompiler (`F` pseudocode view), and bidirectional call/reference extraction built over
//! `edgetools-revkit2-rs` output.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use edgetools_revkit2_rs::json::JsonValue;

use crate::project::ProjectDb;

#[derive(Debug, Clone)]
pub struct ParsedInsn {
    pub va_str: String,
    pub va_num: Option<u64>,
    pub mnem: String,
    pub ops: String,
    pub comment: String,
    pub branch_target: Option<u64>,
    pub is_call: bool,
    pub is_ret: bool,
    pub is_uncond_jmp: bool,
    pub is_cond_jmp: bool,
}

#[derive(Debug, Clone)]
pub struct CfgBlock {
    pub id: usize,
    pub label: String,
    pub start_va: String,
    pub end_va: String,
    pub kind: &'static str, // entry | return | branch | normal
    pub lines: Vec<String>,
    pub va_list: Vec<String>,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone)]
pub struct CfgEdge {
    pub from: usize,
    pub to: usize,
    pub kind: &'static str, // uncond | true | false | back
}

#[derive(Debug, Clone)]
pub struct PseudoLine {
    pub va: String,
    pub text: String,
    pub indent: usize,
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let s = raw
        .trim()
        .trim_start_matches('#')
        .trim_end_matches([',', ';', ']', ')']);
    let s = s.strip_prefix('[').unwrap_or(s).trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        None
    }
}

fn parse_unsigned_imm(raw: &str) -> Option<u64> {
    let s = raw.trim().trim_start_matches('#');
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

fn is_cond_branch(mnem: &str) -> bool {
    matches!(
        mnem,
        "je" | "jne"
            | "jz"
            | "jnz"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "js"
            | "jns"
            | "jo"
            | "jno"
            | "jp"
            | "jnp"
            | "jcxz"
            | "jecxz"
            | "jrcxz"
            | "loop"
            | "loope"
            | "loopne"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
    ) || mnem.starts_with("b.")
}

fn is_uncond_branch(mnem: &str) -> bool {
    matches!(mnem, "jmp" | "b" | "goto" | "JUMP_ABSOLUTE" | "JUMP_FORWARD")
}

fn is_call_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "call"
            | "bl"
            | "blr"
            | "invokevirtual"
            | "invokestatic"
            | "invokespecial"
            | "invokeinterface"
            | "invoke-virtual"
            | "invoke-static"
            | "invoke-direct"
            | "invoke-interface"
            | "CALL"
    )
}

fn is_ret_mnem(mnem: &str) -> bool {
    matches!(
        mnem,
        "ret"
            | "retn"
            | "retf"
            | "RETURN_VALUE"
            | "return"
            | "ireturn"
            | "lreturn"
            | "areturn"
            | "return-void"
            | "return-object"
    )
}

fn extract_branch_target(mnem: &str, ops: &str) -> Option<u64> {
    if is_cond_branch(mnem) || is_uncond_branch(mnem) {
        for tok in ops.split([',', ' ']).rev() {
            if let Some(addr) = parse_hex_u64(tok) {
                return Some(addr);
            }
        }
    }
    None
}

pub fn parse_disasm_lines(lines: &[String]) -> Vec<ParsedInsn> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (va_str, va_num, rest) = if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let l = lhs.trim();
            if let Some(num) = parse_hex_u64(l) {
                (format!("0x{:x}", num), Some(num), rhs.trim())
            } else if l.chars().all(|c| c.is_ascii_digit()) && !l.is_empty() {
                (l.to_string(), l.parse::<u64>().ok(), rhs.trim())
            } else {
                ("".to_string(), None, trimmed)
            }
        } else {
            ("".to_string(), None, trimmed)
        };

        let (code_part, comment) = if let Some((c, cm)) = rest.split_once(';') {
            (c.trim(), cm.trim().to_string())
        } else {
            (rest, String::new())
        };

        let mut parts = code_part.splitn(2, char::is_whitespace);
        let mnem = parts.next().unwrap_or("").to_string();
        let mnem_low = mnem.to_ascii_lowercase();
        let ops = parts.next().unwrap_or("").trim().to_string();

        let is_call = is_call_mnem(&mnem_low) || is_call_mnem(&mnem);
        let is_ret = is_ret_mnem(&mnem_low) || is_ret_mnem(&mnem);
        let is_cond_jmp = is_cond_branch(&mnem_low) || is_cond_branch(&mnem);
        let is_uncond_jmp = is_uncond_branch(&mnem_low) || is_uncond_branch(&mnem);
        let branch_target = extract_branch_target(&mnem_low, &ops);

        out.push(ParsedInsn {
            va_str,
            va_num,
            mnem,
            ops,
            comment,
            branch_target,
            is_call,
            is_ret,
            is_uncond_jmp,
            is_cond_jmp,
        });
    }
    out
}

pub fn build_cfg(insns: &[ParsedInsn], project: &ProjectDb) -> (Vec<CfgBlock>, Vec<CfgEdge>) {
    if insns.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut va_to_idx: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, ins) in insns.iter().enumerate() {
        if let Some(va) = ins.va_num {
            va_to_idx.entry(va).or_insert(i);
        }
    }

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (i, ins) in insns.iter().enumerate() {
        if ins.is_cond_jmp || ins.is_uncond_jmp {
            if let Some(tgt) = ins.branch_target {
                if let Some(&ti) = va_to_idx.get(&tgt) {
                    leaders.insert(ti);
                }
            }
            if i + 1 < insns.len() {
                leaders.insert(i + 1);
            }
        } else if ins.is_ret && i + 1 < insns.len() {
            leaders.insert(i + 1);
        }
    }

    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut start_to_block: BTreeMap<usize, usize> = BTreeMap::new();
    for (bid, &start_i) in leader_vec.iter().enumerate() {
        start_to_block.insert(start_i, bid);
    }

    let mut blocks: Vec<CfgBlock> = Vec::with_capacity(leader_vec.len());
    let mut edges: Vec<CfgEdge> = Vec::new();
    let mut block_end_idx: Vec<usize> = Vec::with_capacity(leader_vec.len());

    for (bid, &start_i) in leader_vec.iter().enumerate() {
        let end_i = leader_vec
            .get(bid + 1)
            .copied()
            .unwrap_or(insns.len())
            .saturating_sub(1);
        block_end_idx.push(end_i);

        let mut blines = Vec::new();
        let mut bvas = Vec::new();
        let mut max_line_len = 22usize;
        for ins in &insns[start_i..=end_i] {
            let mut text = if ins.ops.is_empty() {
                ins.mnem.clone()
            } else {
                format!("{} {}", ins.mnem, ins.ops)
            };
            if let Some(renamed) =
                (!ins.va_str.is_empty()).then(|| project.resolve_rename(&ins.va_str)).flatten()
            {
                text.push_str(&format!("  ; [{}]", renamed));
            }
            if !ins.comment.is_empty() {
                text.push_str(&format!("  ; {}", ins.comment));
            }
            if let Some(cmt) = project.comments.get(&ProjectDb::normalize_key(&ins.va_str)) {
                text.push_str(&format!("  // {}", cmt));
            }
            if text.len() > 64 {
                text.truncate(61);
                text.push_str("...");
            }
            max_line_len = max_line_len.max(text.chars().count());
            blines.push(text);
            bvas.push(ins.va_str.clone());
        }

        let last = &insns[end_i];
        let kind = if bid == 0 {
            "entry"
        } else if last.is_ret {
            "return"
        } else if last.is_cond_jmp {
            "branch"
        } else {
            "normal"
        };

        let start_va = insns[start_i].va_str.clone();
        let end_va = last.va_str.clone();
        let label = project
            .resolve_rename(&start_va)
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if !start_va.is_empty() {
                    format!("loc_{}", start_va.trim_start_matches("0x"))
                } else {
                    format!("B{}", bid)
                }
            });

        let width = ((max_line_len as i32) * 7 + 34).clamp(210, 420);
        let height = 28 + (blines.len() as i32) * 17 + 12;
        blocks.push(CfgBlock {
            id: bid,
            label,
            start_va,
            end_va,
            kind,
            lines: blines,
            va_list: bvas,
            x: 0,
            y: 0,
            width,
            height,
        });
    }

    for (bid, &end_i) in block_end_idx.iter().enumerate() {
        let last = &insns[end_i];
        if last.is_ret {
            continue;
        }
        let next_bid = if bid + 1 < blocks.len() {
            Some(bid + 1)
        } else {
            None
        };
        if last.is_cond_jmp {
            if let Some(tgt) = last.branch_target {
                if let Some(&ti) = va_to_idx.get(&tgt) {
                    if let Some(&tbid) = start_to_block.get(&ti) {
                        let e_kind = if tbid <= bid { "back" } else { "true" };
                        edges.push(CfgEdge {
                            from: bid,
                            to: tbid,
                            kind: e_kind,
                        });
                    }
                }
            }
            if let Some(nb) = next_bid {
                edges.push(CfgEdge {
                    from: bid,
                    to: nb,
                    kind: "false",
                });
            }
        } else if last.is_uncond_jmp {
            if let Some(tgt) = last.branch_target {
                if let Some(&ti) = va_to_idx.get(&tgt) {
                    if let Some(&tbid) = start_to_block.get(&ti) {
                        let e_kind = if tbid <= bid { "back" } else { "uncond" };
                        edges.push(CfgEdge {
                            from: bid,
                            to: tbid,
                            kind: e_kind,
                        });
                    }
                }
            }
        } else if let Some(nb) = next_bid {
            edges.push(CfgEdge {
                from: bid,
                to: nb,
                kind: "uncond",
            });
        }
    }

    // BFS depth layering for deterministic clean SVG layout.
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for e in &edges {
        if e.kind != "back" {
            adj[e.from].push(e.to);
        }
    }
    let mut depth: Vec<Option<usize>> = vec![None; blocks.len()];
    let mut q = VecDeque::new();
    depth[0] = Some(0);
    q.push_back(0usize);
    while let Some(u) = q.pop_front() {
        let d = depth[u].unwrap_or(0);
        for &v in &adj[u] {
            if depth[v].is_none() {
                depth[v] = Some(d + 1);
                q.push_back(v);
            }
        }
    }
    let max_seen = depth.iter().flatten().copied().max().unwrap_or(0);
    for (i, d) in depth.iter_mut().enumerate() {
        if d.is_none() {
            *d = Some(max_seen.min(i));
        }
    }

    let mut layers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (bid, d) in depth.iter().enumerate() {
        layers.entry(d.unwrap_or(0)).or_default().push(bid);
    }

    let gap_x = 46i32;
    let gap_y = 44i32;
    let mut max_row_w = 0i32;
    let mut row_widths: BTreeMap<usize, i32> = BTreeMap::new();
    for (&lvl, bids) in &layers {
        let total_w: i32 = bids.iter().map(|&b| blocks[b].width).sum::<i32>()
            + gap_x * (bids.len().saturating_sub(1) as i32);
        row_widths.insert(lvl, total_w);
        max_row_w = max_row_w.max(total_w);
    }

    let mut cur_y = 32i32;
    for (&lvl, bids) in &layers {
        let rw = row_widths.get(&lvl).copied().unwrap_or(0);
        let mut cur_x = 40 + (max_row_w - rw) / 2;
        let mut row_h = 0i32;
        for &bid in bids {
            blocks[bid].x = cur_x;
            blocks[bid].y = cur_y;
            cur_x += blocks[bid].width + gap_x;
            row_h = row_h.max(blocks[bid].height);
        }
        cur_y += row_h + gap_y;
    }

    (blocks, edges)
}

// ---------------------------------------------------------------------------
// Data reference extraction (for inline string/constant previews)
// ---------------------------------------------------------------------------

fn extract_hex_tokens(s: &str, out: &mut BTreeSet<u64>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let prev_ok = i == 0
                || !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_';
            if prev_ok {
                let start = i + 2;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end > start && end - start <= 16 {
                    if let Ok(v) = u64::from_str_radix(&s[start..end], 16) {
                        // Filter out tiny immediate constants like 0x10 / 0x28
                        if v >= 0x1000 {
                            out.insert(v);
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

pub fn extract_referenced_data_vas(insns: &[ParsedInsn]) -> Vec<u64> {
    let mut vas = BTreeSet::new();
    for ins in insns {
        if ins.is_call || ins.is_cond_jmp || ins.is_uncond_jmp {
            continue;
        }
        let m = ins.mnem.to_ascii_lowercase();
        let ops = ins.ops.as_str();
        // Bracketed memory refs like [0x429000]
        let mut search = ops;
        while let Some(open) = search.find('[') {
            if let Some(close) = search[open + 1..].find(']') {
                let inside = search[open + 1..open + 1 + close].trim();
                if let Some(va) = parse_hex_u64(inside) {
                    if va >= 0x1000 {
                        vas.insert(va);
                    }
                }
                search = &search[open + 1 + close + 1..];
            } else {
                break;
            }
        }
        // Standalone hex immediates in lea/mov/push/adrp/add (typical x86 32-bit or resolved RIP-rel)
        if matches!(m.as_str(), "lea" | "mov" | "push" | "cmp" | "adr" | "adrp" | "add") {
            extract_hex_tokens(ops, &mut vas);
        }
        if !ins.comment.is_empty() {
            extract_hex_tokens(&ins.comment, &mut vas);
        }
    }
    vas.into_iter().take(32).collect()
}

// ---------------------------------------------------------------------------
// Pure-Rust offline structured decompiler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abi {
    Win64,
    SysV64,
    X86,
    Arm64,
}

impl Abi {
    fn arg_regs(self) -> &'static [&'static str] {
        match self {
            Abi::Win64 => &["rcx", "rdx", "r8", "r9"],
            Abi::SysV64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            Abi::Arm64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            Abi::X86 => &[],
        }
    }

    fn caller_saved(self) -> &'static [&'static str] {
        match self {
            Abi::Win64 => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
            Abi::SysV64 => &["rax", "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11"],
            Abi::Arm64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17",
            ],
            Abi::X86 => &["rax", "rcx", "rdx"],
        }
    }

    fn ret_reg(self) -> &'static str {
        match self {
            Abi::Arm64 => "x0",
            _ => "rax",
        }
    }
}

fn canonical_reg(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rax" | "eax" | "ax" | "al" | "ah" => Some("rax"),
        "rbx" | "ebx" | "bx" | "bl" | "bh" => Some("rbx"),
        "rcx" | "ecx" | "cx" | "cl" | "ch" => Some("rcx"),
        "rdx" | "edx" | "dx" | "dl" | "dh" => Some("rdx"),
        "rsi" | "esi" | "si" | "sil" => Some("rsi"),
        "rdi" | "edi" | "di" | "dil" => Some("rdi"),
        "rbp" | "ebp" | "bp" | "bpl" => Some("rbp"),
        "rsp" | "esp" | "sp" | "spl" => Some("rsp"),
        "r8" | "r8d" | "r8w" | "r8b" => Some("r8"),
        "r9" | "r9d" | "r9w" | "r9b" => Some("r9"),
        "r10" | "r10d" | "r10w" | "r10b" => Some("r10"),
        "r11" | "r11d" | "r11w" | "r11b" => Some("r11"),
        "r12" | "r12d" | "r12w" | "r12b" => Some("r12"),
        "r13" | "r13d" | "r13w" | "r13b" => Some("r13"),
        "r14" | "r14d" | "r14w" | "r14b" => Some("r14"),
        "r15" | "r15d" | "r15w" | "r15b" => Some("r15"),
        "x0" | "w0" => Some("x0"),
        "x1" | "w1" => Some("x1"),
        "x2" | "w2" => Some("x2"),
        "x3" | "w3" => Some("x3"),
        "x4" | "w4" => Some("x4"),
        "x5" | "w5" => Some("x5"),
        "x6" | "w6" => Some("x6"),
        "x7" | "w7" => Some("x7"),
        "x8" | "w8" => Some("x8"),
        "x9" | "w9" => Some("x9"),
        "x10" | "w10" => Some("x10"),
        "x11" | "w11" => Some("x11"),
        "x12" | "w12" => Some("x12"),
        "x13" | "w13" => Some("x13"),
        "x14" | "w14" => Some("x14"),
        "x15" | "w15" => Some("x15"),
        "x16" | "w16" => Some("x16"),
        "x17" | "w17" => Some("x17"),
        "x19" | "w19" => Some("x19"),
        "x20" | "w20" => Some("x20"),
        "x21" | "w21" => Some("x21"),
        "x22" | "w22" => Some("x22"),
        "x23" | "w23" => Some("x23"),
        "x24" | "w24" => Some("x24"),
        "x25" | "w25" => Some("x25"),
        "x26" | "w26" => Some("x26"),
        "x27" | "w27" => Some("x27"),
        "x28" | "w28" => Some("x28"),
        "x29" | "w29" => Some("x29"),
        "x30" | "w30" => Some("x30"),
        _ => None,
    }
}

fn reg_width_type(raw: &str) -> &'static str {
    let low = raw.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl"
    ) || (low.starts_with('r') && low.ends_with('b'))
    {
        "uint8_t"
    } else if matches!(low.as_str(), "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp")
        || (low.starts_with('r') && low.ends_with('w'))
    {
        "uint16_t"
    } else if low.starts_with('e')
        || (low.starts_with('r') && low.ends_with('d'))
        || (low.starts_with('w') && low[1..].bytes().all(|b| b.is_ascii_digit()))
    {
        "int32_t"
    } else {
        "int64_t"
    }
}

fn type_rank(t: &str) -> u8 {
    match t {
        "uint8_t" => 1,
        "uint16_t" => 2,
        "int32_t" => 3,
        "int64_t" => 4,
        "char*" => 5,
        _ => 3,
    }
}

fn detect_abi(arch: &str, binary_format: &str, insns: &[ParsedInsn]) -> Abi {
    let a = arch.to_ascii_lowercase();
    let f = binary_format.to_ascii_lowercase();
    if a.contains("aarch64") || a.contains("arm64") {
        return Abi::Arm64;
    }
    let is_32 = a == "x86"
        || a.contains("i386")
        || a.contains("i686")
        || (a.contains("x86") && !a.contains("64") && !a.contains("amd64"));
    if is_32 {
        return Abi::X86;
    }
    if f.contains("pe") || f.contains("windows") || f.contains("coff") {
        return Abi::Win64;
    }
    if f.contains("elf") || f.contains("mach") {
        return Abi::SysV64;
    }
    // Heuristic from first reads before writes
    let mut written: BTreeSet<&'static str> = BTreeSet::new();
    let mut win_read = false;
    let mut sysv_read = false;
    for ins in insns.iter().take(24) {
        let parts: Vec<&str> = ins.ops.split(',').map(str::trim).collect();
        if parts.len() == 2 {
            for r in find_regs_in_str(parts[1]) {
                if !written.contains(r) {
                    if matches!(r, "rcx" | "r8" | "r9") {
                        win_read = true;
                    }
                    if matches!(r, "rdi" | "rsi") {
                        sysv_read = true;
                    }
                }
            }
            if let Some(d) = canonical_reg(parts[0]) {
                written.insert(d);
            }
        }
        if ins.is_call {
            if written.contains("rcx") && !written.contains("rdi") {
                return Abi::Win64;
            }
            if written.contains("rdi") && !written.contains("rcx") {
                return Abi::SysV64;
            }
        }
    }
    if win_read && !sysv_read {
        Abi::Win64
    } else {
        Abi::SysV64
    }
}

fn find_regs_in_str(s: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for tok in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if !tok.is_empty() {
            if let Some(r) = canonical_reg(tok) {
                out.push(r);
            }
        }
    }
    out
}

fn is_callee_saved_reg(reg: &str) -> bool {
    matches!(
        reg,
        "rbp" | "rbx" | "r12" | "r13" | "r14" | "r15" | "x19" | "x20" | "x21" | "x22" | "x23"
            | "x24" | "x25" | "x26" | "x27" | "x28" | "x29" | "x30"
    )
}

fn is_scratch_reg(abi: Abi, reg: &str) -> bool {
    abi.caller_saved().contains(&reg)
}

fn strip_mem_ptr_prefix(s: &str) -> (Option<&'static str>, &str) {
    let t = s.trim();
    let low = t.to_ascii_lowercase();
    for (pfx, ty) in [
        ("qword ptr ", Some("int64_t")),
        ("dword ptr ", Some("int32_t")),
        ("word ptr ", Some("uint16_t")),
        ("byte ptr ", Some("uint8_t")),
        ("xmmword ptr ", Some("int64_t")),
        ("oword ptr ", Some("int64_t")),
    ] {
        if low.starts_with(pfx) {
            return (ty, t[pfx.len()..].trim());
        }
    }
    (None, t)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum StackSlotKey {
    FrameLocal(i64), // negative offset from rbp/ebp
    FrameArg(i64),   // positive offset from rbp/ebp (>= 8)
    SpSlot(i64),     // offset from rsp/sp
}

/// Extract a stack frame slot from an operand like `dword ptr [rbp-0x4]`, `[ebp+8]`, `[rsp+0x20]`, `[sp, #0x10]`.
fn parse_stack_slot(op: &str) -> Option<(StackSlotKey, Option<&'static str>)> {
    let (ty, inner_raw) = strip_mem_ptr_prefix(op);
    let inner = inner_raw.strip_prefix('[')?.strip_suffix(']')?.trim();
    let low = inner.to_ascii_lowercase();
    let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = compact.strip_prefix("rbp-") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::FrameLocal(-off), ty));
    }
    if let Some(rest) = compact.strip_prefix("ebp-") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::FrameLocal(-off), ty));
    }
    if let Some(rest) = compact.strip_prefix("rbp+") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::FrameArg(off), ty));
    }
    if let Some(rest) = compact.strip_prefix("ebp+") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::FrameArg(off), ty));
    }
    if compact == "rbp" || compact == "ebp" {
        return None;
    }
    if let Some(rest) = compact.strip_prefix("rsp+") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::SpSlot(off), ty));
    }
    if let Some(rest) = compact.strip_prefix("esp+") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::SpSlot(off), ty));
    }
    if compact == "rsp" || compact == "esp" {
        return Some((StackSlotKey::SpSlot(0), ty));
    }
    if let Some(rest) = compact.strip_prefix("sp,#") {
        let off = parse_unsigned_imm(rest)? as i64;
        return Some((StackSlotKey::SpSlot(off), ty));
    }
    if compact == "sp" {
        return Some((StackSlotKey::SpSlot(0), ty));
    }
    None
}

fn quote_c_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut count = 0usize;
    for ch in s.chars() {
        if count >= 64 {
            out.push_str("...");
            break;
        }
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
        count += 1;
    }
    out.push('"');
    out
}

fn extract_quoted_from_comment(comment: &str) -> Option<String> {
    let c = comment.trim();
    if c.is_empty() {
        return None;
    }
    if let Some(start) = c.find('"') {
        if let Some(end) = c[start + 1..].find('"') {
            let s = &c[start + 1..start + 1 + end];
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn format_imm_pretty(v: u64) -> String {
    if v <= 9 {
        format!("{}", v)
    } else {
        format!("0x{:x}", v)
    }
}

#[derive(Debug, Clone)]
struct FrameInfo {
    abi: Abi,
    func_key: String,
    slot_names: BTreeMap<StackSlotKey, String>,
    slot_raw_names: BTreeMap<StackSlotKey, String>,
    buffers: BTreeSet<String>,
    slot_types: BTreeMap<StackSlotKey, &'static str>,
    slot_descs: BTreeMap<StackSlotKey, String>,
    arg_count: usize,
    arg_names: Vec<String>,
}

impl FrameInfo {
    fn resolve_var_name(&self, raw_name: &str, project: &ProjectDb) -> String {
        let scoped = format!("{}::{}", self.func_key, raw_name);
        project
            .resolve_rename(&scoped)
            .or_else(|| project.resolve_rename(raw_name))
            .unwrap_or(raw_name)
            .to_string()
    }

    fn slot_name(&self, key: &StackSlotKey) -> Option<&str> {
        self.slot_names.get(key).map(|s| s.as_str())
    }

    fn record_slot_type(&mut self, key: &StackSlotKey, ty: &'static str) {
        let entry = self.slot_types.entry(key.clone()).or_insert(ty);
        if type_rank(ty) > type_rank(entry) {
            *entry = ty;
        }
    }
}

// Win64 compilers can establish a biased frame pointer inside the local allocation.
// Only trust a constant allocation and a matching LEA in the straight-line prologue.
fn biased_frame(insns: &[ParsedInsn]) -> Option<(usize, i64)> {
    let mut allocation = None;
    for (i, ins) in insns.iter().take(12).enumerate() {
        if ins.is_call || ins.is_cond_jmp || ins.is_uncond_jmp || ins.is_ret { break; }
        let Some((dst, src)) = ins.ops.split_once(',') else { continue; };
        match (ins.mnem.as_str(), dst.trim()) {
            ("sub", "rsp") => allocation = Some(i64::try_from(parse_unsigned_imm(src.trim())?).ok()?),
            ("lea", "rbp") => {
                let (StackSlotKey::SpSlot(bias), _) = parse_stack_slot(src.trim())? else { return None; };
                let size = allocation?;
                if bias >= 0 && bias < size { return Some((i, size - bias)); }
                return None;
            }
            (_, "rsp" | "rbp") => return None,
            _ => {}
        }
    }
    None
}

fn call_result_type(name: &str) -> &'static str {
    match name.trim_start_matches('_').split('@').next().unwrap_or("") {
        "memcmp" | "strcmp" | "strncmp" | "strcasecmp" | "stricmp" | "wcscmp" |
        "scanf" | "printf" | "puts" | "getchar" | "rand" => "int32_t",
        "strlen" | "strnlen" | "strcspn" | "strspn" | "fread" | "fwrite" => "size_t",
        "fgets" | "strcpy" | "strcat" | "strchr" | "strstr" => "char*",
        "malloc" | "calloc" | "realloc" | "memcpy" | "memset" => "void*",
        _ => "int64_t",
    }
}

fn analyze_frame(
    abi: Abi,
    func_key: &str,
    insns: &[ParsedInsn],
    project: &ProjectDb,
) -> FrameInfo {
    let biased = if abi == Abi::Win64 { biased_frame(insns) } else { None };
    let mut positive_locals = BTreeSet::new();
    let mut locals: BTreeSet<i64> = BTreeSet::new();
    let mut args: BTreeSet<i64> = BTreeSet::new();
    let mut sp_slots: BTreeSet<i64> = BTreeSet::new();
    let mut slot_hints: BTreeMap<StackSlotKey, &'static str> = BTreeMap::new();

    for (index, ins) in insns.iter().enumerate() {
        if biased.is_some_and(|(setup, _)| setup == index) { continue; }
        let ops_parts: Vec<&str> = ins
            .ops
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let peer_ty = if ops_parts.len() == 2 && !matches!(ins.mnem.as_str(), "lea" | "movzx" | "movsx" | "movsxd") {
            if canonical_reg(ops_parts[0]).is_some() {
                Some(reg_width_type(ops_parts[0]))
            } else if canonical_reg(ops_parts[1]).is_some() {
                Some(reg_width_type(ops_parts[1]))
            } else {
                None
            }
        } else {
            None
        };
        for p in &ops_parts {
            if let Some((slot, mem_ty)) = parse_stack_slot(p) {
                match &slot {
                    StackSlotKey::FrameLocal(off) => {
                        locals.insert(*off);
                    }
                    StackSlotKey::FrameArg(off) => {
                        if biased.is_some_and(|(_, end)| *off >= 0 && *off < end) {
                            positive_locals.insert(*off);
                        } else if *off >= 8 || abi == Abi::X86 {
                            args.insert(*off);
                        }
                    }
                    StackSlotKey::SpSlot(off) => {
                        sp_slots.insert(*off);
                    }
                }
                let Some(ty) = mem_ty.or(peer_ty) else { continue; };
                let e = slot_hints.entry(slot).or_insert(ty);
                if type_rank(ty) > type_rank(e) {
                    *e = ty;
                }
            }
        }
    }

    let mut slot_names = BTreeMap::new();
    let mut slot_raw_names = BTreeMap::new();
    let mut slot_types = BTreeMap::new();
    let mut slot_descs = BTreeMap::new();

    let mut v_idx = 1usize;
    // Order locals closest to frame pointer first (-0x4, -0x8, -0xc...)
    for off in locals.into_iter().rev() {
        let key = StackSlotKey::FrameLocal(off);
        let raw = format!("v{}", v_idx);
        v_idx += 1;
        let scoped = format!("{}::{}", func_key, raw);
        let name = project
            .resolve_rename(&scoped)
            .or_else(|| project.resolve_rename(&raw))
            .unwrap_or(&raw)
            .to_string();
        let desc = if matches!(abi, Abi::X86) {
            format!("[ebp-0x{:x}]", -off)
        } else {
            format!("[rbp-0x{:x}]", -off)
        };
        slot_types.insert(key.clone(), *slot_hints.get(&key).unwrap_or(&"int32_t"));
        slot_descs.insert(key.clone(), desc);
        slot_raw_names.insert(key.clone(), raw);
        slot_names.insert(key, name);
    }

    // Track explicit stack-pointer slots separately.
    for off in sp_slots {
        let key = StackSlotKey::SpSlot(off);
        let raw = format!("v{}", v_idx);
        v_idx += 1;
        let scoped = format!("{}::{}", func_key, raw);
        let name = project
            .resolve_rename(&scoped)
            .or_else(|| project.resolve_rename(&raw))
            .unwrap_or(&raw)
            .to_string();
        let desc = if abi == Abi::Arm64 {
            format!("[sp+0x{:x}]", off)
        } else {
            format!("[rsp+0x{:x}]", off)
        };
        slot_types.insert(key.clone(), *slot_hints.get(&key).unwrap_or(&"int32_t"));
        slot_descs.insert(key.clone(), desc);
        slot_raw_names.insert(key.clone(), raw);
        slot_names.insert(key, name);
    }

    for off in positive_locals {
        let key = StackSlotKey::FrameArg(off);
        let raw = format!("v{}", v_idx);
        v_idx += 1;
        let scoped = format!("{}::{}", func_key, raw);
        let name = project.resolve_rename(&scoped).or_else(|| project.resolve_rename(&raw))
            .unwrap_or(&raw).to_string();
        slot_types.insert(key.clone(), *slot_hints.get(&key).unwrap_or(&"int32_t"));
        slot_descs.insert(key.clone(), format!("[rbp+0x{:x}]", off));
        slot_raw_names.insert(key.clone(), raw);
        slot_names.insert(key, name);
    }
    let mut arg_names = Vec::new();
    let mut a_idx = 1usize;
    if abi == Abi::X86 {
        for off in args {
            let key = StackSlotKey::FrameArg(off);
            let raw = format!("a{}", a_idx);
            a_idx += 1;
            let scoped = format!("{}::{}", func_key, raw);
            let name = project
                .resolve_rename(&scoped)
                .or_else(|| project.resolve_rename(&raw))
                .unwrap_or(&raw)
                .to_string();
            slot_types.insert(key.clone(), *slot_hints.get(&key).unwrap_or(&"int32_t"));
            slot_descs.insert(key.clone(), format!("[ebp+0x{:x}]", off));
            slot_raw_names.insert(key.clone(), raw);
            slot_names.insert(key, name.clone());
            arg_names.push(name);
        }
    } else {
        // Detect register args read before written in entry section
        let mut written: BTreeSet<&'static str> = BTreeSet::new();
        let mut used_max = 0usize;
        let arg_regs = abi.arg_regs();
        for ins in insns.iter().take(48) {
            if ins.is_call {
                break;
            }
            let m = ins.mnem.to_ascii_lowercase();
            let ops_parts: Vec<&str> = ins.ops.split(',').map(str::trim).collect();
            let read_slice = if ops_parts.len() >= 2 && !matches!(m.as_str(), "cmp" | "test") {
                &ops_parts[1..]
            } else {
                &ops_parts[..]
            };
            for part in read_slice {
                for r in find_regs_in_str(part) {
                    if !written.contains(r) {
                        if let Some(pos) = arg_regs.iter().position(|&ar| ar == r) {
                            used_max = used_max.max(pos + 1);
                        }
                    }
                }
            }
            if !ops_parts.is_empty() && !matches!(m.as_str(), "cmp" | "test" | "push") {
                if let Some(dr) = canonical_reg(ops_parts[0]) {
                    if !(m == "xor" && ops_parts.len() == 2 && ops_parts[0].eq_ignore_ascii_case(ops_parts[1])) {
                        written.insert(dr);
                    } else {
                        written.insert(dr);
                    }
                }
            }
            if ins.is_cond_jmp || ins.is_uncond_jmp || ins.is_ret {
                break;
            }
        }
        // Also handle Win64 shadow-space spills: [rbp+0x10]=rcx, [rbp+0x18]=rdx
        for off in args {
            let key = StackSlotKey::FrameArg(off);
            let adjusted = off.saturating_sub(biased.map_or(0, |(_, end)| end));
            let idx_from_off = if abi == Abi::Win64 && (0x10..=0x108).contains(&adjusted) {
                ((adjusted - 0x10) / 8 + 1) as usize
            } else {
                a_idx
            };
            let raw = format!("a{}", idx_from_off);
            a_idx = a_idx.max(idx_from_off + 1);
            used_max = used_max.max(idx_from_off);
            let scoped = format!("{}::{}", func_key, raw);
            let name = project
                .resolve_rename(&scoped)
                .or_else(|| project.resolve_rename(&raw))
                .unwrap_or(&raw)
                .to_string();
            slot_types.insert(key.clone(), *slot_hints.get(&key).unwrap_or(&"int64_t"));
            slot_descs.insert(key.clone(), format!("[rbp+0x{:x}]", off));
            slot_raw_names.insert(key.clone(), raw);
            slot_names.insert(key, name);
        }
        for i in 1..=used_max {
            let raw = format!("a{}", i);
            let scoped = format!("{}::{}", func_key, raw);
            let name = project
                .resolve_rename(&scoped)
                .or_else(|| project.resolve_rename(&raw))
                .unwrap_or(&raw)
                .to_string();
            arg_names.push(name);
        }
    }

    let arg_count = arg_names.len();
    FrameInfo {
        abi,
        func_key: func_key.to_string(),
        slot_names,
        slot_raw_names,
        buffers: BTreeSet::new(),
        slot_types,
        slot_descs,
        arg_count,
        arg_names,
    }
}

fn is_noise_insn(ins: &ParsedInsn, is_entry_block: bool, is_exit_block: bool) -> bool {
    let m = ins.mnem.to_ascii_lowercase();
    let ops_low = ins.ops.to_ascii_lowercase();
    let ops_parts: Vec<&str> = ops_low.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();

    if matches!(m.as_str(), "nop" | "endbr64" | "endbr32" | "int3" | "leave" | "cdqe" | "cltq" | "db") {
        return true;
    }
    if m == "push" && ops_parts.len() == 1 {
        if ops_parts[0] == "rbp" || ops_parts[0] == "ebp" {
            return true;
        }
        if is_entry_block {
            if let Some(r) = canonical_reg(ops_parts[0]) {
                if is_callee_saved_reg(r) {
                    return true;
                }
            }
        }
    }
    if m == "pop" && ops_parts.len() == 1 {
        if ops_parts[0] == "rbp" || ops_parts[0] == "ebp" {
            return true;
        }
        if is_exit_block {
            if let Some(r) = canonical_reg(ops_parts[0]) {
                if is_callee_saved_reg(r) {
                    return true;
                }
            }
        }
    }
    if m == "mov" && ops_parts.len() == 2 {
        if (ops_parts[0] == "rbp" && ops_parts[1] == "rsp")
            || (ops_parts[0] == "ebp" && ops_parts[1] == "esp")
            || (ops_parts[0] == "rsp" && ops_parts[1] == "rbp")
            || (ops_parts[0] == "esp" && ops_parts[1] == "ebp")
        {
            return true;
        }
    }
    if matches!(m.as_str(), "sub" | "add" | "and") && ops_parts.len() == 2 {
        if ops_parts[0] == "rsp" || ops_parts[0] == "esp" {
            return true;
        }
    }
    if ins.is_call {
        let tgt = format!("{} {}", ins.ops, ins.comment).to_ascii_lowercase();
        if tgt.contains("__main")
            || tgt.contains("__stack_chk_fail")
            || tgt.contains("__security_check_cookie")
        {
            return true;
        }
    }
    if ops_low.contains("fs:[0x28]") || ops_low.contains("__security_cookie") || ops_low.contains("gs:[0x") {
        return true;
    }
    if m == "stp" && is_entry_block && (ops_low.contains("x29, x30") || ops_low.contains("fp, lr")) {
        return true;
    }
    if m == "ldp" && is_exit_block && (ops_low.contains("x29, x30") || ops_low.contains("fp, lr")) {
        return true;
    }
    if m == "mov" && ops_low == "x29, sp" {
        return true;
    }
    false
}

fn invert_cond(cond: &str) -> String {
    let c = cond.trim();
    if let Some(rest) = c.strip_prefix('!') {
        if rest.starts_with('(') && rest.ends_with(')') {
            return rest[1..rest.len() - 1].to_string();
        }
        return rest.to_string();
    }
    // Flip top-level binary comparison operator (outside nested parens)
    let mut depth = 0i32;
    let bytes = c.as_bytes();
    for (i, _) in c.char_indices() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 => {
                if c[i..].starts_with(" == ") {
                    return format!("{} != {}", &c[..i], &c[i + 4..]);
                }
                if c[i..].starts_with(" != ") {
                    return format!("{} == {}", &c[..i], &c[i + 4..]);
                }
                if c[i..].starts_with(" <= ") {
                    return format!("{} > {}", &c[..i], &c[i + 4..]);
                }
                if c[i..].starts_with(" >= ") {
                    return format!("{} < {}", &c[..i], &c[i + 4..]);
                }
                if c[i..].starts_with(" < ") {
                    return format!("{} >= {}", &c[..i], &c[i + 3..]);
                }
                if c[i..].starts_with(" > ") {
                    return format!("{} <= {}", &c[..i], &c[i + 3..]);
                }
            }
            _ => {}
        }
    }
    format!("!({})", c)
}

fn wrap_low_prec(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('(') && t.ends_with(')') {
        let mut depth = 0i32;
        let mut balanced_outer = true;
        for (idx, ch) in t.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && idx + ch.len_utf8() < t.len() {
                        balanced_outer = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if balanced_outer {
            return t.to_string();
        }
    }
    let mut depth = 0i32;
    for op in [" ^ ", " | ", " & ", " << ", " >> "] {
        for (i, _) in t.match_indices(op) {
            let prefix = &t[..i];
            depth = prefix.bytes().filter(|&b| b == b'(').count() as i32
                - prefix.bytes().filter(|&b| b == b')').count() as i32;
            if depth == 0 {
                return format!("({})", t);
            }
        }
    }
    let _ = depth;
    t.to_string()
}

fn cond_expr(mnem: &str, lhs: &str, rhs: &str) -> String {
    let l = wrap_low_prec(lhs);
    let r = wrap_low_prec(rhs);
    match mnem {
        "je" | "jz" | "b.eq" => format!("{} == {}", l, r),
        "jne" | "jnz" | "b.ne" => format!("{} != {}", l, r),
        "jl" | "jb" | "b.lt" | "b.lo" => format!("{} < {}", l, r),
        "jle" | "jbe" | "b.le" | "b.ls" => format!("{} <= {}", l, r),
        "jg" | "ja" | "b.gt" | "b.hi" => format!("{} > {}", l, r),
        "jge" | "jae" | "b.ge" | "b.hs" => format!("{} >= {}", l, r),
        "js" => format!("{} < 0", l),
        "jns" => format!("{} >= 0", l),
        _ => format!("{} /* {} {} */", mnem, l, r),
    }
}

fn is_simple_atom(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && !t.contains(' ')
        && !t.contains('+')
        && !t.contains('-')
        && !t.contains('*')
        && !t.contains('&')
        && !t.contains('|')
        && !t.contains('^')
}

fn simplify_add(a: &str, b: &str) -> String {
    if b == "0" {
        return a.to_string();
    }
    if a == "0" {
        return b.to_string();
    }
    format!("{} + {}", a, b)
}

fn resolve_data_string(
    va: u64,
    comment: &str,
    data_strings: &BTreeMap<u64, String>,
) -> Option<String> {
    if let Some(s) = data_strings.get(&va) {
        if !s.is_empty() {
            return Some(quote_c_string(s));
        }
    }
    if let Some(s) = extract_quoted_from_comment(comment) {
        return Some(quote_c_string(&s));
    }
    None
}

fn format_operand_expr(
    raw: &str,
    comment: &str,
    frame: &FrameInfo,
    reg_expr: &BTreeMap<String, String>,
    project: &ProjectDb,
    data_strings: &BTreeMap<u64, String>,
    read_regs: bool,
) -> String {
    let t = raw.trim();
    if let Some((slot, _)) = parse_stack_slot(t) {
        if let Some(name) = frame.slot_name(&slot) {
            return name.to_string();
        }
    }
    let (_, inner_op) = strip_mem_ptr_prefix(t);
    if let Some(va) = parse_hex_u64(inner_op) {
        if inner_op.trim().starts_with('[') && inner_op.trim().ends_with(']') {
            let k = format!("0x{:x}", va);
            if let Some(rname) = project.resolve_rename(&k) {
                return rname.to_string();
            }
            if let Some(s) = resolve_data_string(va, comment, data_strings) {
                return s;
            }
            return format!("*(uint64_t*){}", k);
        } else {
            let k = format!("0x{:x}", va);
            if let Some(rname) = project.resolve_rename(&k) {
                return rname.to_string();
            }
            if let Some(s) = resolve_data_string(va, comment, data_strings) {
                return s;
            }
            return format_imm_pretty(va);
        }
    }
    if let Some(v) = parse_unsigned_imm(inner_op) {
        return format_imm_pretty(v);
    }
    if let Some(r) = canonical_reg(inner_op) {
        if read_regs {
            if let Some(expr) = reg_expr.get(r) {
                return expr.clone();
            }
        }
        return r.to_string();
    }
    // Bracketed address arithmetic like `[rax + rcx*4 + 0x10]` or `[rbx]`
    if let Some(inside) = inner_op.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        let simplified = simplify_bracket_expr(inside, frame, reg_expr, project);
        let (ptr_ty, _) = strip_mem_ptr_prefix(t);
        if let Some(ty) = ptr_ty {
            if ty == "uint8_t" && inside.contains('+') {
                let parts: Vec<&str> = inside.split('+').map(str::trim).collect();
                if parts.len() == 2 {
                    if parse_hex_u64(parts[1]).is_some() && parse_hex_u64(parts[0]).is_none() {
                        let base = format_operand_expr(parts[1], comment, frame, reg_expr, project, data_strings, true);
                        let idx = format_operand_expr(parts[0], "", frame, reg_expr, project, data_strings, true);
                        return format!("{}[{}]", base, idx);
                    }
                    let base = format_operand_expr(parts[0], comment, frame, reg_expr, project, data_strings, true);
                    let idx = format_operand_expr(parts[1], "", frame, reg_expr, project, data_strings, true);
                    return format!("{}[{}]", base, idx);
                }
            }
            return format!("*({}*){}", ty, if is_simple_atom(&simplified) { simplified } else { format!("({})", simplified) });
        }
        return format!("*({})", simplified);
    }
    if let Some(s) = extract_quoted_from_comment(comment) {
        return quote_c_string(&s);
    }
    inner_op.to_string()
}

fn simplify_bracket_expr(
    inside: &str,
    frame: &FrameInfo,
    reg_expr: &BTreeMap<String, String>,
    project: &ProjectDb,
) -> String {
    let mut terms = Vec::new();
    for raw_term in inside.split('+') {
        let t = raw_term.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = t.split_once('-') {
            let l = eval_term(lhs.trim(), frame, reg_expr, project);
            let r = eval_term(rhs.trim(), frame, reg_expr, project);
            terms.push(format!("{} - {}", l, r));
        } else {
            terms.push(eval_term(t, frame, reg_expr, project));
        }
    }
    if terms.is_empty() {
        inside.to_string()
    } else {
        terms.join(" + ")
    }
}

fn eval_term(
    tok: &str,
    frame: &FrameInfo,
    reg_expr: &BTreeMap<String, String>,
    project: &ProjectDb,
) -> String {
    let t = tok.trim();
    if let Some((a, b)) = t.split_once('*') {
        let la = eval_term(a, frame, reg_expr, project);
        let rb = eval_term(b, frame, reg_expr, project);
        let lw = if is_simple_atom(&la) { la } else { format!("({})", la) };
        let rw = if is_simple_atom(&rb) { rb } else { format!("({})", rb) };
        return format!("{} * {}", lw, rw);
    }
    if let Some(r) = canonical_reg(t) {
        return reg_expr.get(r).cloned().unwrap_or_else(|| r.to_string());
    }
    if let Some(v) = parse_unsigned_imm(t) {
        let k = format!("0x{:x}", v);
        if let Some(rn) = project.resolve_rename(&k) {
            return rn.to_string();
        }
        return format_imm_pretty(v);
    }
    let _ = frame;
    t.to_string()
}

#[derive(Debug, Clone)]
struct LiftedStmt {
    va: String,
    text: String,
}

#[derive(Debug, Clone)]
pub struct DecompileOutput {
    pub lines: Vec<PseudoLine>,
    pub callees: Vec<String>,
    pub locals: Vec<String>,
}

#[derive(Debug, Clone)]
struct LiftedBlock {
    id: usize,
    stmts: Vec<LiftedStmt>,
    cond: Option<String>,
    cond_va: String,
    true_tgt: Option<usize>,
    false_tgt: Option<usize>,
    uncond_tgt: Option<usize>,
    is_ret: bool,
    ret_expr: Option<String>,
    exit_ret_expr: Option<String>,
    ret_va: String,
}

fn lift_single_block(
    bid: usize,
    slice: &[ParsedInsn],
    is_entry: bool,
    is_exit: bool,
    frame: &mut FrameInfo,
    project: &ProjectDb,
    data_strings: &BTreeMap<u64, String>,
    va_to_block: &BTreeMap<u64, usize>,
    next_block: Option<usize>,
    ret_counter: &mut usize,
    callees: &mut BTreeSet<String>,
    is_ret_reg_read_later: bool,
) -> LiftedBlock {
    let abi = frame.abi;
    let mut reg_expr: BTreeMap<String, String> = BTreeMap::new();
    // Pre-seed argument registers in entry block so first uses show `a1`, `a2`, ...
    if is_entry && abi != Abi::X86 {
        let arg_regs = abi.arg_regs();
        for (i, name) in frame.arg_names.iter().enumerate() {
            if let Some(&ar) = arg_regs.get(i) {
                reg_expr.insert(ar.to_string(), name.clone());
            }
        }
    }

    let mut stmts: Vec<LiftedStmt> = Vec::new();
    // Pending scratch register assignments we suppress if consumed by a store/call/cmp/ret
    let mut pending_reg_assign: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut args_written_since_call: BTreeSet<&'static str> = BTreeSet::new();
    if is_entry && abi != Abi::X86 {
        for (i, _) in frame.arg_names.iter().enumerate() {
            if let Some(&ar) = abi.arg_regs().get(i) {
                args_written_since_call.insert(ar);
            }
        }
    }
    let mut rax_used_as_store_ptr = false;
    let mut last_cmp: Option<(String, String)> = None;
    let mut pushed_args: Vec<String> = Vec::new();
    let mut cond: Option<String> = None;
    let mut cond_va = String::new();
    let mut true_tgt = None;
    let mut false_tgt = None;
    let mut uncond_tgt = None;
    let mut is_ret = false;
    let mut ret_expr = None;
    let mut ret_va = String::new();

    for (idx, ins) in slice.iter().enumerate() {
        let is_last = idx + 1 == slice.len();
        if is_noise_insn(ins, is_entry, is_exit) {
            continue;
        }
        let m = ins.mnem.to_ascii_lowercase();
        let ops_parts: Vec<&str> = ins
            .ops
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let u_cmt = (!ins.va_str.is_empty())
            .then(|| project.comments.get(&ProjectDb::normalize_key(&ins.va_str)))
            .flatten();

        // Always flush user comments as visible annotation if present
        let cmt_suffix = u_cmt.map(|c| format!("  // {}", c)).unwrap_or_default();

        if ins.is_ret {
            is_ret = true;
            ret_va = ins.va_str.clone();
            let rr = abi.ret_reg();
            let rv = if rr == "rax" && rax_used_as_store_ptr {
                None
            } else {
                reg_expr.get(rr).cloned()
            };
            ret_expr = rv;
            pending_reg_assign.remove(rr);
            if !cmt_suffix.is_empty() {
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("//{}", cmt_suffix.trim_start_matches("  //")),
                });
            }
            continue;
        }

        if m == "syscall" {
            let sys_num = reg_expr.get("rax").map(|s| s.trim()).unwrap_or("");
            let parsed_num = parse_unsigned_imm(sys_num).or_else(|| sys_num.parse::<u64>().ok());
            let arg = |r: &str| reg_expr.get(r).cloned().unwrap_or_else(|| r.to_string());
            let (name, args, produces_ret, is_exit_sys) = match parsed_num {
                Some(0) => ("read", vec![arg("rdi"), arg("rsi"), arg("rdx")], true, false),
                Some(1) => ("write", vec![arg("rdi"), arg("rsi"), arg("rdx")], false, false),
                Some(2) => ("open", vec![arg("rdi"), arg("rsi"), arg("rdx")], true, false),
                Some(3) => ("close", vec![arg("rdi")], false, false),
                Some(4) => ("stat", vec![arg("rdi"), arg("rsi")], true, false),
                Some(5) => ("fstat", vec![arg("rdi"), arg("rsi")], true, false),
                Some(8) => ("lseek", vec![arg("rdi"), arg("rsi"), arg("rdx")], true, false),
                Some(9) => ("mmap", vec![arg("rdi"), arg("rsi"), arg("rdx"), arg("r10"), arg("r8"), arg("r9")], true, false),
                Some(10) => ("mprotect", vec![arg("rdi"), arg("rsi"), arg("rdx")], true, false),
                Some(12) => ("brk", vec![arg("rdi")], true, false),
                Some(35) => ("nanosleep", vec![arg("rdi"), arg("rsi")], true, false),
                Some(39) => ("getpid", Vec::new(), true, false),
                Some(59) => ("execve", vec![arg("rdi"), arg("rsi"), arg("rdx")], true, false),
                Some(60) | Some(231) => ("exit", vec![arg("rdi")], false, true),
                Some(63) => ("uname", vec![arg("rdi")], true, false),
                Some(101) => ("ptrace", vec![arg("rdi"), arg("rsi"), arg("rdx"), arg("r10")], true, false),
                Some(157) => ("prctl", vec![arg("rdi"), arg("rsi"), arg("rdx"), arg("r10"), arg("r8")], true, false),
                Some(n) => {
                    let v = format!("0x{:x}", n);
                    let _ = v;
                    ("syscall", vec![arg("rax"), arg("rdi"), arg("rsi"), arg("rdx")], true, false)
                }
                None => ("syscall", vec![arg("rax"), arg("rdi"), arg("rsi"), arg("rdx")], true, false),
            };
            let call_expr = format!("{}({})", name, args.join(", "));
            if is_exit_sys {
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("{};{}", call_expr, cmt_suffix),
                });
                is_ret = true;
                ret_va = ins.va_str.clone();
                reg_expr.remove("rax");
                pending_reg_assign.remove("rax");
                continue;
            }
            if produces_ret {
                *ret_counter += 1;
                let rvar = format!("r{}", *ret_counter);
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("int64_t {} = {};{}", rvar, call_expr, cmt_suffix),
                });
                reg_expr.insert("rax".to_string(), rvar);
            } else {
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("{};{}", call_expr, cmt_suffix),
                });
                reg_expr.remove("rax");
            }
            pending_reg_assign.remove("rax");
            continue;
        }

        if ins.is_call {
            let raw_tgt = if !ins.comment.is_empty() {
                ins.comment.split(',').next().unwrap_or(&ins.ops).trim()
            } else {
                ins.ops.trim()
            };
            let fn_label = project
                .resolve_rename(&ins.ops)
                .or_else(|| project.resolve_rename(raw_tgt))
                .unwrap_or(raw_tgt)
                .to_string();
            let fn_raw = if fn_label.is_empty() {
                ins.ops.clone()
            } else {
                fn_label
            };
            let fn_clean = if let Some(hex) = fn_raw.strip_prefix("0x") {
                format!("sub_{}", hex)
            } else {
                fn_raw
            };
            callees.insert(fn_clean.clone());

            let mut call_args = Vec::new();
            if abi == Abi::X86 {
                // Reverse order since cdecl pushes right-to-left
                call_args.extend(pushed_args.iter().rev().cloned());
                pushed_args.clear();
            } else {
                for &ar in abi.arg_regs() {
                    if !args_written_since_call.contains(ar) && !is_entry {
                        break;
                    }
                    if let Some(val) = reg_expr.get(ar) {
                        if !args_written_since_call.contains(ar) {
                            break;
                        }
                        call_args.push(val.clone());
                    } else {
                        break;
                    }
                }
            }
            args_written_since_call.clear();
            rax_used_as_store_ptr = false;
            // Infer a string buffer only from an address passed to a known string parameter.
            let positions: &[usize] = match raw_tgt.trim_start_matches('_').split('@').next().unwrap_or("") {
                "fgets" | "gets" | "puts" | "strlen" | "strnlen" | "strchr" => &[0],
                "strcmp" | "strncmp" | "strcpy" | "strcat" | "strcspn" | "strspn" => &[0, 1],
                _ => &[],
            };
            for &pos in positions {
                if let Some(name) = call_args.get(pos).and_then(|a| a.strip_prefix('&')) {
                    if frame.slot_names.values().any(|n| n == name) {
                        frame.buffers.insert(name.to_string());
                    }
                }
            }
            for arg in &mut call_args {
                if arg.strip_prefix('&').is_some_and(|n| frame.buffers.contains(n)) {
                    arg.remove(0);
                }
            }
            let call_expr = format!("{}({})", fn_clean, call_args.join(", "));
            // Determine if return value is actually used in remaining block insns (or later blocks)
            let rr = abi.ret_reg();
            let mut ret_used = false;
            for later in &slice[idx + 1..] {
                let lm = later.mnem.to_ascii_lowercase();
                let lops: Vec<&str> = later.ops.split(',').map(str::trim).collect();
                if later.is_ret {
                    ret_used = is_ret_reg_read_later || lm.starts_with("ret");
                    break;
                }
                if later.is_call {
                    if abi != Abi::X86 && abi.arg_regs().contains(&rr) {
                        ret_used = true;
                    }
                    break;
                }
                if matches!(lm.as_str(), "cmp" | "test") {
                    if find_regs_in_str(&later.ops).contains(&rr) {
                        ret_used = true;
                        break;
                    }
                } else if lops.len() >= 2 {
                    if lm == "xor" && lops[0].eq_ignore_ascii_case(lops[1]) && canonical_reg(lops[0]) == Some(rr) {
                        break;
                    }
                    if (lops[0].contains('[') && find_regs_in_str(lops[0]).contains(&rr))
                        || find_regs_in_str(lops[1]).contains(&rr) {
                        ret_used = true;
                        break;
                    }
                    if canonical_reg(lops[0]) == Some(rr)
                        && !matches!(lm.as_str(), "add" | "sub" | "xor" | "and" | "or" | "imul")
                    {
                        break;
                    }
                }
            }
            if is_last && is_ret_reg_read_later {
                ret_used = true;
            }
            // Also don't invent `r1 = puts(...)` for common void/print functions when unused
            if ret_used {
                *ret_counter += 1;
                let rvar = format!("r{}", *ret_counter);
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("{} {} = {};{}", call_result_type(raw_tgt), rvar, call_expr, cmt_suffix),
                });
                reg_expr.insert(rr.to_string(), rvar);
            } else {
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: format!("{};{}", call_expr, cmt_suffix),
                });
                reg_expr.remove(rr);
            }
            // Clear volatile regs
            for &cr in abi.caller_saved() {
                if cr != rr {
                    reg_expr.remove(cr);
                }
                pending_reg_assign.remove(cr);
            }
            continue;
        }

        if m == "push" && ops_parts.len() == 1 && abi == Abi::X86 {
            let val = format_operand_expr(
                ops_parts[0],
                &ins.comment,
                frame,
                &reg_expr,
                project,
                data_strings,
                true,
            );
            pushed_args.push(val);
            continue;
        }

        if m == "cmp" && ops_parts.len() == 2 {
            let a = format_operand_expr(ops_parts[0], &ins.comment, frame, &reg_expr, project, data_strings, true);
            let b = format_operand_expr(ops_parts[1], &ins.comment, frame, &reg_expr, project, data_strings, true);
            last_cmp = Some((a, b));
            continue;
        }

        if m == "test" && ops_parts.len() == 2 {
            let a = format_operand_expr(ops_parts[0], &ins.comment, frame, &reg_expr, project, data_strings, true);
            let b = format_operand_expr(ops_parts[1], &ins.comment, frame, &reg_expr, project, data_strings, true);
            if a == b {
                last_cmp = Some((a, "0".to_string()));
            } else {
                last_cmp = Some((format!("({} & {})", a, b), "0".to_string()));
            }
            continue;
        }

        if ins.is_cond_jmp {
            cond_va = ins.va_str.clone();
            let c_str = if m == "cbz" && !ops_parts.is_empty() {
                let a = format_operand_expr(ops_parts[0], "", frame, &reg_expr, project, data_strings, true);
                format!("{} == 0", a)
            } else if m == "cbnz" && !ops_parts.is_empty() {
                let a = format_operand_expr(ops_parts[0], "", frame, &reg_expr, project, data_strings, true);
                format!("{} != 0", a)
            } else if let Some((a, b)) = last_cmp.clone() {
                cond_expr(&m, &a, &b)
            } else {
                format!("cond_{}", m)
            };
            cond = Some(c_str);
            if let Some(tva) = ins.branch_target {
                true_tgt = va_to_block.get(&tva).copied();
            }
            false_tgt = next_block;
            continue;
        }

        if ins.is_uncond_jmp {
            if let Some(tva) = ins.branch_target {
                uncond_tgt = va_to_block.get(&tva).copied();
            }
            continue;
        }

        if (m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd" || m == "lea" || m == "adr" || m == "adrp")
            && ops_parts.len() == 2
        {
            let dst_raw = ops_parts[0];
            let src_raw = ops_parts[1];
            let src_expr = if m == "lea" {
                let (_, inner) = strip_mem_ptr_prefix(src_raw);
                if let Some(va) = parse_hex_u64(inner) {
                    if let Some(s) = resolve_data_string(va, &ins.comment, data_strings) {
                        s
                    } else {
                        let k = format!("0x{:x}", va);
                        project.resolve_rename(&k).map(|s| s.to_string()).unwrap_or(k)
                    }
                } else if let Some(s) = extract_quoted_from_comment(&ins.comment) {
                    quote_c_string(&s)
                } else if let Some((slot, _)) = parse_stack_slot(src_raw) {
                    if let Some(name) = frame.slot_name(&slot) {
                        format!("&{}", name)
                    } else {
                        format!("&({})", inner)
                    }
                } else if let Some(inside) = inner.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                    simplify_bracket_expr(inside, frame, &reg_expr, project)
                } else {
                    format_operand_expr(src_raw, &ins.comment, frame, &reg_expr, project, data_strings, true)
                }
            } else {
                format_operand_expr(src_raw, &ins.comment, frame, &reg_expr, project, data_strings, true)
            };

            if let Some(slot) = parse_stack_slot(dst_raw).map(|(k, _)| k) {
                let is_str_src = src_expr.starts_with('"');
                let inferred = if let Some(explicit) = strip_mem_ptr_prefix(dst_raw).0 {
                    explicit
                } else if is_str_src {
                    "char*"
                } else if let Some(r) = canonical_reg(src_raw) {
                    let _ = r;
                    reg_width_type(src_raw)
                } else {
                    strip_mem_ptr_prefix(dst_raw).0.unwrap_or("int32_t")
                };
                frame.record_slot_type(&slot, inferred);
                let vname = frame.slot_name(&slot).unwrap_or("var").to_string();
                // Emit clean `v1 += k;` or `v1++;` if expression is `v1 + k`
                let stmt_text = if let Some(rest) = src_expr.strip_prefix(&format!("{} + ", vname)) {
                    if rest == "1" {
                        format!("{}++;{}", vname, cmt_suffix)
                    } else {
                        format!("{} += {};{}", vname, rest, cmt_suffix)
                    }
                } else if let Some(rest) = src_expr.strip_prefix(&format!("{} - ", vname)) {
                    if rest == "1" {
                        format!("{}--;{}", vname, cmt_suffix)
                    } else {
                        format!("{} -= {};{}", vname, rest, cmt_suffix)
                    }
                } else if src_expr == vname {
                    continue;
                } else {
                    format!("{} = {};{}", vname, src_expr, cmt_suffix)
                };
                stmts.push(LiftedStmt {
                    va: ins.va_str.clone(),
                    text: stmt_text,
                });
                // Clear scratch reg tracking for `vname` if it was pending
                pending_reg_assign.retain(|_, (_, rhs)| rhs != &vname);
                continue;
            }

            if let Some(dr) = canonical_reg(dst_raw) {
                reg_expr.insert(dr.to_string(), src_expr.clone());
                args_written_since_call.insert(dr);
                if dr == "rax" {
                    rax_used_as_store_ptr = false;
                }
                if is_scratch_reg(abi, dr) && u_cmt.is_none() {
                    // Track silently for folding into store/call/cmp/ret
                    pending_reg_assign.insert(dr.to_string(), (ins.va_str.clone(), src_expr));
                } else {
                    stmts.push(LiftedStmt {
                        va: ins.va_str.clone(),
                        text: format!("{} = {};{}", dr, src_expr, cmt_suffix),
                    });
                }
                continue;
            }

            // Memory store like `mov byte ptr [rax], cl`
            if find_regs_in_str(dst_raw).contains(&"rax") {
                rax_used_as_store_ptr = true;
            }
            let dst_expr = format_operand_expr(dst_raw, &ins.comment, frame, &reg_expr, project, data_strings, true);
            stmts.push(LiftedStmt {
                va: ins.va_str.clone(),
                text: format!("{} = {};{}", dst_expr, src_expr, cmt_suffix),
            });
            continue;
        }

        if (m == "div" || m == "idiv") && ops_parts.len() == 1 {
            let rhs = format_operand_expr(ops_parts[0], &ins.comment, frame, &reg_expr, project, data_strings, true);
            let lhs = reg_expr.get("rax").cloned().unwrap_or_else(|| "rax".to_string());
            let lw = if is_simple_atom(&lhs) { lhs } else { format!("({})", lhs) };
            let rw = if is_simple_atom(&rhs) { rhs } else { format!("({})", rhs) };
            reg_expr.insert("rax".to_string(), format!("{} / {}", lw, rw));
            reg_expr.insert("rdx".to_string(), format!("{} % {}", lw, rw));
            args_written_since_call.insert("rax");
            args_written_since_call.insert("rdx");
            pending_reg_assign.remove("rax");
            pending_reg_assign.remove("rdx");
            continue;
        }

        if m == "mul" && ops_parts.len() == 1 {
            let rhs = format_operand_expr(ops_parts[0], &ins.comment, frame, &reg_expr, project, data_strings, true);
            let lhs = reg_expr.get("rax").cloned().unwrap_or_else(|| "rax".to_string());
            let lw = if is_simple_atom(&lhs) { lhs.clone() } else { format!("({})", lhs) };
            let rw = if is_simple_atom(&rhs) { rhs.clone() } else { format!("({})", rhs) };
            reg_expr.insert("rax".to_string(), format!("{} * {}", lw, rw));
            reg_expr.insert("rdx".to_string(), format!("mulhi({}, {})", lhs, rhs));
            args_written_since_call.insert("rax");
            args_written_since_call.insert("rdx");
            pending_reg_assign.remove("rax");
            pending_reg_assign.remove("rdx");
            continue;
        }

        if matches!(m.as_str(), "cqo" | "cdq" | "cwd" | "cbw") {
            continue;
        }

        if m == "xor" && ops_parts.len() == 2 && ops_parts[0].eq_ignore_ascii_case(ops_parts[1]) {
            if let Some(dr) = canonical_reg(ops_parts[0]) {
                reg_expr.insert(dr.to_string(), "0".to_string());
                args_written_since_call.insert(dr);
                if dr == "rax" {
                    rax_used_as_store_ptr = false;
                }
                if is_scratch_reg(abi, dr) && u_cmt.is_none() {
                    pending_reg_assign.insert(dr.to_string(), (ins.va_str.clone(), "0".to_string()));
                } else {
                    stmts.push(LiftedStmt {
                        va: ins.va_str.clone(),
                        text: format!("{} = 0;{}", dr, cmt_suffix),
                    });
                }
                continue;
            }
        }

        if matches!(
            m.as_str(),
            "add" | "sub" | "xor" | "and" | "or" | "shl" | "shr" | "sar" | "imul"
        ) && ops_parts.len() == 2
        {
            let op = match m.as_str() {
                "add" => "+",
                "sub" => "-",
                "xor" => "^",
                "and" => "&",
                "or" => "|",
                "shl" => "<<",
                "shr" | "sar" => ">>",
                "imul" => "*",
                _ => "+",
            };
            let compound = format!("{}=", op);
            let src = format_operand_expr(ops_parts[1], &ins.comment, frame, &reg_expr, project, data_strings, true);
            if let Some(slot) = parse_stack_slot(ops_parts[0]).map(|(k, _)| k) {
                let vname = frame.slot_name(&slot).unwrap_or("var").to_string();
                let line = if m == "add" && src == "1" {
                    format!("{}++;{}", vname, cmt_suffix)
                } else if m == "sub" && src == "1" {
                    format!("{}--;{}", vname, cmt_suffix)
                } else {
                    format!("{} {} {};{}", vname, compound, src, cmt_suffix)
                };
                stmts.push(LiftedStmt { va: ins.va_str.clone(), text: line });
                continue;
            }
            if let Some(dr) = canonical_reg(ops_parts[0]) {
                let cur = reg_expr.get(dr).cloned().unwrap_or_else(|| dr.to_string());
                let folded = if m == "add" {
                    simplify_add(&wrap_low_prec(&cur), &wrap_low_prec(&src))
                } else if is_simple_atom(&cur) && is_simple_atom(&src) {
                    format!("{} {} {}", cur, op, src)
                } else {
                    format!("({}) {} ({})", cur, op, src)
                };
                args_written_since_call.insert(dr);
                if dr == "rax" {
                    rax_used_as_store_ptr = false;
                }
                if is_scratch_reg(abi, dr) && folded.len() <= 48 && u_cmt.is_none() {
                    reg_expr.insert(dr.to_string(), folded.clone());
                    pending_reg_assign.insert(dr.to_string(), (ins.va_str.clone(), folded.clone()));
                } else {
                    if cur != dr && cur.starts_with("mulhi(") {
                        reg_expr.insert(dr.to_string(), folded.clone());
                        pending_reg_assign.insert(dr.to_string(), (ins.va_str.clone(), folded.clone()));
                    } else {
                        reg_expr.insert(dr.to_string(), dr.to_string());
                        stmts.push(LiftedStmt {
                            va: ins.va_str.clone(),
                            text: format!("{} {} {};{}", dr, compound, src, cmt_suffix),
                        });
                    }
                }
                if matches!(m.as_str(), "add" | "sub" | "xor" | "and" | "or") {
                    last_cmp = Some((dr.to_string(), "0".to_string()));
                }
                continue;
            }
            let dst = format_operand_expr(ops_parts[0], &ins.comment, frame, &reg_expr, project, data_strings, true);
            stmts.push(LiftedStmt {
                va: ins.va_str.clone(),
                text: format!("{} {} {};{}", dst, compound, src, cmt_suffix),
            });
            continue;
        }

        if matches!(m.as_str(), "add" | "sub" | "eor" | "and" | "orr" | "lsl" | "lsr" | "mul")
            && ops_parts.len() == 3
        {
            let op = match m.as_str() {
                "add" => "+",
                "sub" => "-",
                "eor" => "^",
                "and" => "&",
                "orr" => "|",
                "lsl" => "<<",
                "lsr" => ">>",
                "mul" => "*",
                _ => "?",
            };
            let a = format_operand_expr(ops_parts[1], "", frame, &reg_expr, project, data_strings, true);
            let b = format_operand_expr(ops_parts[2], "", frame, &reg_expr, project, data_strings, true);
            if let Some(dr) = canonical_reg(ops_parts[0]) {
                let expr = format!("{} {} {}", a, op, b);
                if is_scratch_reg(abi, dr) && expr.len() <= 48 && u_cmt.is_none() {
                    reg_expr.insert(dr.to_string(), expr);
                } else {
                    stmts.push(LiftedStmt {
                        va: ins.va_str.clone(),
                        text: format!("{} = {};{}", dr, expr, cmt_suffix),
                    });
                }
                continue;
            }
        }

        if (m == "inc" || m == "dec") && ops_parts.len() == 1 {
            let sym = if m == "inc" { "++" } else { "--" };
            let target = format_operand_expr(ops_parts[0], "", frame, &reg_expr, project, data_strings, false);
            if let Some(dr) = canonical_reg(ops_parts[0]) {
                reg_expr.remove(dr);
            }
            last_cmp = Some((target.clone(), "0".to_string()));
            stmts.push(LiftedStmt {
                va: ins.va_str.clone(),
                text: format!("{}{};{}", target, sym, cmt_suffix),
            });
            continue;
        }

        if (m == "neg" || m == "not") && ops_parts.len() == 1 {
            let sym = if m == "neg" { "-" } else { "~" };
            let target = format_operand_expr(ops_parts[0], "", frame, &reg_expr, project, data_strings, true);
            if let Some(dr) = canonical_reg(ops_parts[0]) {
                if is_scratch_reg(abi, dr) {
                    reg_expr.insert(dr.to_string(), format!("{}{}", sym, target));
                    continue;
                }
            }
            stmts.push(LiftedStmt {
                va: ins.va_str.clone(),
                text: format!("{} = {}{};{}", target, sym, target, cmt_suffix),
            });
            continue;
        }

        if m.starts_with("set") && ops_parts.len() == 1 {
            if let Some((a, b)) = last_cmp.clone() {
                let c_mnem = match &m[3..] {
                    "e" | "z" => "je",
                    "ne" | "nz" => "jne",
                    "l" | "b" => "jl",
                    "le" | "be" => "jle",
                    "g" | "a" => "jg",
                    "ge" | "ae" => "jge",
                    _ => "je",
                };
                let expr = format!("({})", cond_expr(c_mnem, &a, &b));
                if let Some(dr) = canonical_reg(ops_parts[0]) {
                    reg_expr.insert(dr.to_string(), expr);
                    continue;
                }
            }
        }

        // Fallback instruction
        let inline_cmt = if !ins.comment.is_empty() {
            format!("  /* {} */", ins.comment)
        } else {
            String::new()
        };
        stmts.push(LiftedStmt {
            va: ins.va_str.clone(),
            text: format!("{} {};{}{}", ins.mnem, ins.ops, inline_cmt, cmt_suffix),
        });
    }

    if !is_ret && cond.is_none() && uncond_tgt.is_none() {
        uncond_tgt = next_block;
    }

    // Preserve `mov eax, 0; jmp epilogue;` return expressions when jumping to a bare `ret` block
    let exit_ret_expr = if !is_ret && cond.is_none() && uncond_tgt.is_some() {
        let rr = abi.ret_reg();
        reg_expr
            .get(rr)
            .filter(|e| !e.is_empty() && !e.contains("/*"))
            .cloned()
    } else {
        None
    };

    // Flush unconsumed scratch register assignments in pure join-branch blocks
    // (e.g. `if (cond) rcx = 0xd3; else rcx = 0x4f;` or `rax = "Accepted.";`).
    if !is_ret && cond.is_none() && uncond_tgt.is_some() && !pending_reg_assign.is_empty() && stmts.is_empty() {
        for (reg, (va, expr)) in &pending_reg_assign {
            if matches!(reg.as_str(), "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9") {
                stmts.push(LiftedStmt {
                    va: va.clone(),
                    text: format!("{} = {};", reg, expr),
                });
            }
        }
    }

    LiftedBlock {
        id: bid,
        stmts,
        cond,
        cond_va,
        true_tgt,
        false_tgt,
        uncond_tgt,
        is_ret,
        ret_expr,
        exit_ret_expr,
        ret_va,
    }
}

// ---------------------------------------------------------------------------
// Dominators, Natural Loops, Post-Dominators & Region Structuring
// ---------------------------------------------------------------------------

fn compute_dominators(n: usize, succs: &[Vec<usize>], entry: usize) -> Vec<BTreeSet<usize>> {
    let all: BTreeSet<usize> = (0..n).collect();
    let mut dom = vec![all.clone(); n];
    dom[entry] = BTreeSet::from([entry]);

    let mut preds = vec![Vec::new(); n];
    for (u, list) in succs.iter().enumerate() {
        for &v in list {
            if !preds[v].contains(&u) {
                preds[v].push(u);
            }
        }
    }

    let mut changed = true;
    let mut iter = 0;
    while changed && iter < 64 {
        changed = false;
        iter += 1;
        for b in 0..n {
            if b == entry || preds[b].is_empty() {
                continue;
            }
            let mut inter = all.clone();
            let mut has_pred = false;
            for &p in &preds[b] {
                inter = inter.intersection(&dom[p]).copied().collect();
                has_pred = true;
            }
            if has_pred {
                inter.insert(b);
                if inter != dom[b] {
                    dom[b] = inter;
                    changed = true;
                }
            }
        }
    }
    dom
}

fn compute_post_dominators(n: usize, succs: &[Vec<usize>]) -> Vec<BTreeSet<usize>> {
    let vexit = n;
    let total = n + 1;
    let all: BTreeSet<usize> = (0..total).collect();
    let mut pdom = vec![all.clone(); total];
    pdom[vexit] = BTreeSet::from([vexit]);

    let mut rsuccs: Vec<Vec<usize>> = vec![Vec::new(); total];
    for (u, list) in succs.iter().enumerate() {
        if list.is_empty() {
            rsuccs[u].push(vexit);
        } else {
            rsuccs[u].extend(list.iter().copied());
        }
    }

    let mut changed = true;
    let mut iter = 0;
    while changed && iter < 64 {
        changed = false;
        iter += 1;
        for b in (0..n).rev() {
            if rsuccs[b].is_empty() {
                continue;
            }
            let mut inter = all.clone();
            for &s in &rsuccs[b] {
                inter = inter.intersection(&pdom[s]).copied().collect();
            }
            inter.insert(b);
            if inter != pdom[b] {
                pdom[b] = inter;
                changed = true;
            }
        }
    }
    pdom
}

fn immediate_post_dom(pdom: &[BTreeSet<usize>], b: usize, n: usize) -> Option<usize> {
    let candidates: Vec<usize> = pdom[b]
        .iter()
        .copied()
        .filter(|&x| x != b && x < n)
        .collect();
    for &cand in &candidates {
        let mut is_closest = true;
        for &other in &candidates {
            if other != cand && pdom[other].contains(&cand) {
                is_closest = false;
                break;
            }
        }
        if is_closest {
            return Some(cand);
        }
    }
    None
}

fn collect_natural_loop(header: usize, latch: usize, preds: &[Vec<usize>]) -> BTreeSet<usize> {
    let mut body = BTreeSet::new();
    body.insert(header);
    if latch != header {
        body.insert(latch);
        let mut stack = vec![latch];
        while let Some(u) = stack.pop() {
            for &p in &preds[u] {
                if body.insert(p) {
                    stack.push(p);
                }
            }
        }
    }
    body
}

#[derive(Debug, Clone)]
struct LoopInfo {
    header: usize,
    body: BTreeSet<usize>,
    exit: Option<usize>,
}

struct Structurer<'a> {
    blocks: &'a [LiftedBlock],
    block_vas: &'a [String],
    block_labels: &'a [String],
    loops: BTreeMap<usize, LoopInfo>,
    pdom: Vec<BTreeSet<usize>>,
    n: usize,
    out: Vec<PseudoLine>,
    needed_labels: BTreeSet<usize>,
    emitted_blocks: BTreeSet<usize>,
    label_insert_pos: BTreeMap<usize, usize>,
}

impl<'a> Structurer<'a> {
    fn emit_line(&mut self, va: &str, text: String, indent: usize) {
        self.out.push(PseudoLine {
            va: va.to_string(),
            text,
            indent,
        });
    }

    fn emit_block_stmts(&mut self, bid: usize, indent: usize) {
        if !self.label_insert_pos.contains_key(&bid) {
            self.label_insert_pos.insert(bid, self.out.len());
        }
        for s in &self.blocks[bid].stmts {
            self.emit_line(&s.va, s.text.clone(), indent);
        }
    }

    fn is_tiny_terminator(&self, bid: usize, loop_ctx: Option<&LoopInfo>) -> Option<Vec<(String, String)>> {
        let blk = &self.blocks[bid];
        if blk.stmts.len() > 2 || blk.cond.is_some() {
            return None;
        }
        if blk.is_ret {
            let mut lines: Vec<(String, String)> = blk
                .stmts
                .iter()
                .map(|s| (s.va.clone(), s.text.clone()))
                .collect();
            let ret_line = match &blk.ret_expr {
                Some(e) => format!("return {};", e),
                None => "return;".to_string(),
            };
            lines.push((blk.ret_va.clone(), ret_line));
            return Some(lines);
        }
        if let Some(lp) = loop_ctx {
            if blk.uncond_tgt == lp.exit {
                let mut lines: Vec<(String, String)> = blk
                    .stmts
                    .iter()
                    .map(|s| (s.va.clone(), s.text.clone()))
                    .collect();
                lines.push((self.block_vas[bid].clone(), "break;".to_string()));
                return Some(lines);
            }
            if blk.uncond_tgt == Some(lp.header) {
                let mut lines: Vec<(String, String)> = blk
                    .stmts
                    .iter()
                    .map(|s| (s.va.clone(), s.text.clone()))
                    .collect();
                lines.push((self.block_vas[bid].clone(), "continue;".to_string()));
                return Some(lines);
            }
        }
        None
    }

    fn is_bare_epilogue(&self, bid: usize) -> bool {
        let blk = &self.blocks[bid];
        blk.is_ret && blk.stmts.is_empty() && blk.cond.is_none() && blk.ret_expr.is_none()
    }

    fn emit_edge_jump(&mut self, from_va: &str, target: usize, stop_bid: Option<usize>, loop_ctx: Option<&LoopInfo>, indent: usize) {
        if stop_bid == Some(target) {
            return;
        }
        if let Some(lp) = loop_ctx {
            if lp.exit == Some(target) {
                self.emit_line(from_va, "break;".to_string(), indent);
                return;
            }
            if lp.header == target {
                self.emit_line(from_va, "continue;".to_string(), indent);
                return;
            }
        }
        if self.emitted_blocks.contains(&target) {
            self.needed_labels.insert(target);
            self.emit_line(from_va, format!("goto {};", self.block_labels[target]), indent);
        } else {
            self.emit_region(target, stop_bid, loop_ctx, indent, 0);
        }
    }

    fn emit_region(
        &mut self,
        start_bid: usize,
        stop_bid: Option<usize>,
        loop_ctx: Option<&LoopInfo>,
        indent: usize,
        depth: usize,
    ) {
        if depth > 48 {
            self.needed_labels.insert(start_bid);
            self.emit_line(&self.block_vas[start_bid], format!("goto {};", self.block_labels[start_bid]), indent);
            return;
        }
        let mut cur = Some(start_bid);
        let mut steps = 0usize;
        while let Some(bid) = cur {
            steps += 1;
            if steps > 128 {
                break;
            }
            if stop_bid == Some(bid) {
                break;
            }
            if let Some(lp) = loop_ctx {
                if lp.exit == Some(bid) {
                    self.emit_line(&self.block_vas[bid], "break;".to_string(), indent);
                    break;
                }
                if !lp.body.contains(&bid) {
                    self.needed_labels.insert(bid);
                    self.emit_line(&self.block_vas[bid], format!("goto {};", self.block_labels[bid]), indent);
                    break;
                }
            }
            if self.emitted_blocks.contains(&bid) {
                self.needed_labels.insert(bid);
                self.emit_line(&self.block_vas[bid], format!("goto {};", self.block_labels[bid]), indent);
                break;
            }

            // Check if this block is a natural loop header (not already the active loop)
            if let Some(lp) = self.loops.get(&bid).cloned() {
                if loop_ctx.map(|l| l.header) != Some(bid) {
                    self.emitted_blocks.insert(bid);
                    let blk = &self.blocks[bid];
                    // `while (cond)` when header itself branches into body / exit
                    let is_while_header = if let (Some(c), Some(tt), Some(ft)) =
                        (&blk.cond, blk.true_tgt, blk.false_tgt)
                    {
                        let t_in = lp.body.contains(&tt);
                        let f_in = lp.body.contains(&ft);
                        if t_in && !f_in {
                            self.emit_block_stmts(bid, indent);
                            self.emit_line(&blk.cond_va, format!("while ({}) {{", c), indent);
                            self.emit_region(tt, Some(bid), Some(&lp), indent + 1, depth + 1);
                            self.emit_line(&blk.cond_va, "}".to_string(), indent);
                            cur = lp.exit;
                            continue;
                        } else if f_in && !t_in {
                            self.emit_block_stmts(bid, indent);
                            self.emit_line(&blk.cond_va, format!("while ({}) {{", invert_cond(c)), indent);
                            self.emit_region(ft, Some(bid), Some(&lp), indent + 1, depth + 1);
                            self.emit_line(&blk.cond_va, "}".to_string(), indent);
                            cur = lp.exit;
                            continue;
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !is_while_header {
                        self.emit_line(&self.block_vas[bid], "while (1) {".to_string(), indent);
                        self.emit_block_stmts(bid, indent + 1);
                        if let (Some(c), Some(tt), Some(ft)) = (&blk.cond, blk.true_tgt, blk.false_tgt) {
                            self.emit_line(&blk.cond_va, format!("if ({}) {{", c), indent + 1);
                            self.emit_edge_jump(&blk.cond_va, tt, None, Some(&lp), indent + 2);
                            self.emit_line(&blk.cond_va, "} else {".to_string(), indent + 1);
                            self.emit_edge_jump(&blk.cond_va, ft, None, Some(&lp), indent + 2);
                            self.emit_line(&blk.cond_va, "}".to_string(), indent + 1);
                        } else if let Some(next_b) = blk.uncond_tgt {
                            self.emit_edge_jump(&self.block_vas[bid], next_b, Some(bid), Some(&lp), indent + 1);
                        }
                        self.emit_line(&self.block_vas[bid], "}".to_string(), indent);
                        cur = lp.exit;
                        continue;
                    }
                }
            }

            self.emitted_blocks.insert(bid);
            self.emit_block_stmts(bid, indent);
            let blk = &self.blocks[bid];

            if blk.is_ret {
                let ret_line = match &blk.ret_expr {
                    Some(e) => format!("return {};", e),
                    None => "return;".to_string(),
                };
                self.emit_line(&blk.ret_va, ret_line, indent);
                break;
            }

            if let Some(c) = &blk.cond {
                let (Some(tt), Some(ft)) = (blk.true_tgt, blk.false_tgt) else {
                    if let Some(tt) = blk.true_tgt {
                        self.emit_line(&blk.cond_va, format!("if ({}) {{", c), indent);
                        self.emit_edge_jump(&blk.cond_va, tt, stop_bid, loop_ctx, indent + 1);
                        self.emit_line(&blk.cond_va, "}".to_string(), indent);
                    }
                    break;
                };

                // Guard clause optimization: short return/break/continue branch
                // Skip when the other arm falls straight into the terminator (shared tail `if (c) { body } tail;`)
                let ft_flows_to_tt = self.blocks[ft].uncond_tgt == Some(tt);
                let tt_flows_to_ft = self.blocks[tt].uncond_tgt == Some(ft);
                if tt != ft && !ft_flows_to_tt && !tt_flows_to_ft {
                    if let Some(tiny) = self.is_tiny_terminator(tt, loop_ctx) {
                        if !self.emitted_blocks.contains(&tt) && ft != stop_bid.unwrap_or(usize::MAX) {
                            self.emitted_blocks.insert(tt);
                            self.emit_line(&blk.cond_va, format!("if ({}) {{", c), indent);
                            for (va, line) in tiny {
                                self.emit_line(&va, line, indent + 1);
                            }
                            self.emit_line(&blk.cond_va, "}".to_string(), indent);
                            cur = Some(ft);
                            continue;
                        }
                    }
                    if let Some(tiny) = self.is_tiny_terminator(ft, loop_ctx) {
                        if !self.emitted_blocks.contains(&ft) && tt != stop_bid.unwrap_or(usize::MAX) {
                            self.emitted_blocks.insert(ft);
                            self.emit_line(&blk.cond_va, format!("if ({}) {{", invert_cond(c)), indent);
                            for (va, line) in tiny {
                                self.emit_line(&va, line, indent + 1);
                            }
                            self.emit_line(&blk.cond_va, "}".to_string(), indent);
                            cur = Some(tt);
                            continue;
                        }
                    }
                }

                let mut merge = immediate_post_dom(&self.pdom, bid, self.n);
                if let Some(m) = merge {
                    if Some(m) == stop_bid || m == bid {
                        merge = stop_bid;
                    } else if let Some(lp) = loop_ctx {
                        if !lp.body.contains(&m) {
                            merge = stop_bid;
                        }
                    }
                } else {
                    merge = stop_bid;
                }

                if Some(ft) == merge || (loop_ctx.and_then(|l| l.exit) == Some(ft)) {
                    self.emit_line(&blk.cond_va, format!("if ({}) {{", c), indent);
                    self.emit_edge_jump(&blk.cond_va, tt, merge, loop_ctx, indent + 1);
                    self.emit_line(&blk.cond_va, "}".to_string(), indent);
                    cur = merge;
                } else if Some(tt) == merge || (loop_ctx.and_then(|l| l.exit) == Some(tt)) {
                    self.emit_line(&blk.cond_va, format!("if ({}) {{", invert_cond(c)), indent);
                    self.emit_edge_jump(&blk.cond_va, ft, merge, loop_ctx, indent + 1);
                    self.emit_line(&blk.cond_va, "}".to_string(), indent);
                    cur = merge;
                } else {
                    self.emit_line(&blk.cond_va, format!("if ({}) {{", c), indent);
                    self.emit_edge_jump(&blk.cond_va, tt, merge, loop_ctx, indent + 1);
                    self.emit_line(&blk.cond_va, "} else {".to_string(), indent);
                    self.emit_edge_jump(&blk.cond_va, ft, merge, loop_ctx, indent + 1);
                    self.emit_line(&blk.cond_va, "}".to_string(), indent);
                    cur = merge;
                }
                continue;
            }

            if let Some(next_b) = blk.uncond_tgt {
                if self.is_bare_epilogue(next_b) {
                    if let Some(re) = &blk.exit_ret_expr {
                        self.emit_line(&self.block_vas[bid], format!("return {};", re), indent);
                        break;
                    }
                }
                if let Some(lp) = loop_ctx {
                    if next_b == lp.header {
                        if blk.id != lp.header {
                            // Normal loop back-edge at end of body — implicit
                        }
                        break;
                    }
                }
                cur = Some(next_b);
            } else {
                break;
            }
        }
    }
}

/// Pure-Rust offline structured decompiler (`F` pseudocode view).
fn strip_flower_trampolines(insns: &[ParsedInsn]) -> Vec<ParsedInsn> {
    let mut skip = vec![false; insns.len()];
    for k in 0..insns.len().saturating_sub(1) {
        if insns[k].is_call
            && insns[k + 1].mnem.eq_ignore_ascii_case("db")
            && insns[k + 1].comment.contains("call+add[sp]+ret")
        {
            skip[k] = true;
        }
    }
    let mut i = 0;
    while i + 5 < insns.len() {
        let p = &insns[i];
        let x = &insns[i + 1];
        let t = &insns[i + 2];
        let pm = p.mnem.to_ascii_lowercase();
        let xm = x.mnem.to_ascii_lowercase();
        let tm = t.mnem.to_ascii_lowercase();
        if pm == "push" && xm == "xor" && tm == "test" {
            let r = canonical_reg(&p.ops);
            let xops: Vec<&str> = x.ops.split(',').map(str::trim).collect();
            let tops: Vec<&str> = t.ops.split(',').map(str::trim).collect();
            if let Some(reg) = r {
                if xops.len() == 2
                    && tops.len() == 2
                    && canonical_reg(xops[0]) == Some(reg)
                    && canonical_reg(xops[1]) == Some(reg)
                    && canonical_reg(tops[0]) == Some(reg)
                    && canonical_reg(tops[1]) == Some(reg)
                {
                    let mut j = i + 3;
                    let mut saw_branch = false;
                    while j < insns.len() && j <= i + 7 {
                        let jm = insns[j].mnem.to_ascii_lowercase();
                        if insns[j].is_cond_jmp || jm == "db" {
                            if insns[j].is_cond_jmp {
                                saw_branch = true;
                            }
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    if saw_branch
                        && j < insns.len()
                        && insns[j].mnem.eq_ignore_ascii_case("pop")
                        && canonical_reg(&insns[j].ops) == Some(reg)
                    {
                        // Ensure no branch outside [i..=j] jumps inside [i+1..=j]
                        let inner_vas: BTreeSet<u64> = insns[i + 1..=j]
                            .iter()
                            .filter_map(|ins| ins.va_num)
                            .collect();
                        let external_hit = insns.iter().enumerate().any(|(k, ins)| {
                            (k < i || k > j)
                                && ins
                                    .branch_target
                                    .map(|tgt| inner_vas.contains(&tgt))
                                    .unwrap_or(false)
                        });
                        if !external_hit {
                            for k in i..=j {
                                skip[k] = true;
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    insns
        .iter()
        .enumerate()
        .filter(|(idx, _)| !skip[*idx])
        .map(|(_, ins)| ins.clone())
        .collect()
}

// Work only on complete, label-free if/else regions. At least one arm must return.
// Move a short failure arm first so the main path can stay at the parent's depth.
fn simplify_return_branches(body: &mut Vec<PseudoLine>) {
    if body.iter().any(|l| l.text.starts_with("goto ") || l.text.ends_with(':')) { return; }
    let mut i = 0;
    while i < body.len() {
        let Some(cond) = body[i].text.strip_prefix("if (").and_then(|s| s.strip_suffix(") {")) else {
            i += 1; continue;
        };
        let cond = cond.to_owned();
        let depth = body[i].indent;
        let mut peers = (i + 1..body.len()).filter(|&j| body[j].indent <= depth);
        let (Some(mid), Some(end)) = (peers.next(), peers.next()) else { i += 1; continue; };
        if body[mid].text != "} else {" || body[end].text != "}" || mid <= i+1 || end <= mid+1 {
            i += 1; continue;
        }
        let returns = |l: &PseudoLine| l.indent == depth + 1 &&
            (l.text.starts_with("return ") || l.text == "return;");
        let left = returns(&body[mid-1]);
        let right = returns(&body[end-1]);
        if !left && !right { i += 1; continue; }
        // Keep symmetric short alternatives visible. Eliminate an unreachable shared epilogue.
        if left && right && body.get(end+1).is_some_and(|l| l.indent == depth && l.text == "return;") {
            body.remove(end+1);
        }
        if left && right && mid-i <= 4 && end-mid <= 4 { i += 1; continue; }
        let swap = right && (!left || end-mid < mid-i);
        let (guard, rest) = if swap { (mid+1..end, i+1..mid) } else { (i+1..mid, mid+1..end) };
        let mut first = body[i].clone();
        if swap { first.text = format!("if ({}) {{", invert_cond(&cond)); }
        let mut replacement = vec![first];
        replacement.extend_from_slice(&body[guard]);
        replacement.push(body[end].clone());
        replacement.extend(body[rest].iter().cloned().map(|mut l| { l.indent -= 1; l }));
        body.splice(i..=end, replacement);
        i += 1;
    }

    // Fold `if (c) { rax = A; } else { rax = B; } return;` -> `if (c) { return A; } else { return B; }`
    let mut k = 0;
    while k + 5 < body.len() {
        let d = body[k].indent;
        let is_if = body[k].text.starts_with("if (") && body[k].text.ends_with(") {");
        let a_expr = body[k + 1]
            .text
            .strip_prefix("rax = ")
            .and_then(|s| s.strip_suffix(';'))
            .map(ToOwned::to_owned);
        let b_expr = body[k + 3]
            .text
            .strip_prefix("rax = ")
            .and_then(|s| s.strip_suffix(';'))
            .map(ToOwned::to_owned);
        if is_if
            && body[k + 1].indent == d + 1
            && body[k + 2].indent == d
            && body[k + 2].text == "} else {"
            && body[k + 3].indent == d + 1
            && body[k + 4].indent == d
            && body[k + 4].text == "}"
            && body[k + 5].indent == d
            && body[k + 5].text == "return;"
        {
            if let (Some(a), Some(b)) = (a_expr, b_expr) {
                body[k + 1].text = format!("return {};", a);
                body[k + 3].text = format!("return {};", b);
                body.remove(k + 5);
                k += 5;
                continue;
            }
        }
        k += 1;
    }

    // Remove redundant `rax = X;` immediately preceding `return X;`
    let mut r = 0;
    while r + 1 < body.len() {
        if body[r].indent == body[r + 1].indent {
            if let (Some(lhs), Some(ret)) = (
                body[r].text.strip_prefix("rax = ").and_then(|s| s.strip_suffix(';')),
                body[r + 1].text.strip_prefix("return ").and_then(|s| s.strip_suffix(';')),
            ) {
                if lhs == ret {
                    body.remove(r);
                    continue;
                }
            }
        }
        r += 1;
    }
}

/// Trim a linear disassembly window down to the single function starting at `insns[0]`.
/// Stops after a `ret` (plus any trailing `int3`/`nop` padding) once all earlier branch targets
/// have already been passed and the following instruction starts a new function (`endbr64`,
/// `push rbp`, etc.) — preventing neighboring functions' locals from leaking in.
fn truncate_to_single_func(insns: &[ParsedInsn]) -> &[ParsedInsn] {
    if insns.len() <= 2 {
        return insns;
    }
    let mut max_fwd_target: u64 = 0;
    for (i, ins) in insns.iter().enumerate() {
        if let Some(t) = ins.branch_target {
            if t > max_fwd_target {
                max_fwd_target = t;
            }
        }
        if ins.is_ret {
            let mut j = i + 1;
            while j < insns.len()
                && matches!(
                    insns[j].mnem.to_ascii_lowercase().as_str(),
                    "int3" | "nop" | "nopw" | "nopl" | "data16"
                )
            {
                j += 1;
            }
            if j >= insns.len() {
                return &insns[..=i];
            }
            let next_va = insns[j].va_num.unwrap_or(u64::MAX);
            if next_va > max_fwd_target {
                let nm = insns[j].mnem.to_ascii_lowercase();
                let starts_new_fn = nm == "endbr64"
                    || (nm == "push" && insns[j].ops.trim().eq_ignore_ascii_case("rbp"))
                    || (j > i + 1);
                if starts_new_fn {
                    return &insns[..=i];
                }
            }
        }
    }
    insns
}

pub fn lift_pseudocode(
    func_name: &str,
    arch: &str,
    binary_format: &str,
    raw_insns: &[ParsedInsn],
    project: &ProjectDb,
    data_strings: &BTreeMap<u64, String>,
) -> DecompileOutput {
    if raw_insns.is_empty() {
        return DecompileOutput {
            lines: Vec::new(),
            callees: Vec::new(),
            locals: Vec::new(),
        };
    }

    let cleaned = strip_flower_trampolines(raw_insns);
    let cleaned_slice: &[ParsedInsn] = if cleaned.is_empty() { raw_insns } else { &cleaned };
    let insns: &[ParsedInsn] = truncate_to_single_func(cleaned_slice);

    let first_va = insns.first().map(|i| i.va_str.clone()).unwrap_or_default();
    let func_key = if !first_va.is_empty() {
        ProjectDb::normalize_key(&first_va)
    } else {
        func_name.to_string()
    };
    let raw_display = project
        .resolve_rename(&first_va)
        .or_else(|| project.resolve_rename(func_name))
        .unwrap_or(func_name)
        .to_string();
    let display_name = if let Some(hex) = raw_display.strip_prefix("0x") {
        format!("sub_{}", hex)
    } else {
        raw_display
    };

    let abi = detect_abi(arch, binary_format, insns);
    let mut frame = analyze_frame(abi, &func_key, insns, project);
    // Keep original addresses in CFG and assembly. Suppress only the proven frame setup in the lift.
    let mut normalized;
    let insns = if let Some((setup, _)) = (abi == Abi::Win64).then(|| biased_frame(insns)).flatten() {
        normalized = insns.to_vec();
        normalized[setup].mnem = "nop".into();
        normalized[setup].ops.clear();
        &normalized[..]
    } else { insns };

    // Build basic block partitioning
    let mut va_to_idx: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, ins) in insns.iter().enumerate() {
        if let Some(va) = ins.va_num {
            va_to_idx.entry(va).or_insert(i);
        }
    }
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (i, ins) in insns.iter().enumerate() {
        if ins.is_cond_jmp || ins.is_uncond_jmp {
            if let Some(tgt) = ins.branch_target {
                if let Some(&ti) = va_to_idx.get(&tgt) {
                    leaders.insert(ti);
                }
            }
            if i + 1 < insns.len() {
                leaders.insert(i + 1);
            }
        } else if ins.is_ret && i + 1 < insns.len() {
            leaders.insert(i + 1);
        }
    }
    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut va_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    let mut block_vas: Vec<String> = Vec::with_capacity(leader_vec.len());
    let mut block_labels: Vec<String> = Vec::with_capacity(leader_vec.len());
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(leader_vec.len());

    for (bid, &start_i) in leader_vec.iter().enumerate() {
        let end_i = leader_vec
            .get(bid + 1)
            .copied()
            .unwrap_or(insns.len())
            .saturating_sub(1);
        ranges.push((start_i, end_i));
        let sva = insns[start_i].va_str.clone();
        if let Some(va) = insns[start_i].va_num {
            va_to_block.insert(va, bid);
        }
        let lbl = project
            .resolve_rename(&sva)
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if !sva.is_empty() {
                    format!("loc_{}", sva.trim_start_matches("0x"))
                } else {
                    format!("B{}", bid)
                }
            });
        block_vas.push(sva);
        block_labels.push(lbl);
    }

    let n = ranges.len();
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut block_is_ret: Vec<bool> = vec![false; n];
    for (bid, &(si, ei)) in ranges.iter().enumerate() {
        let last = &insns[ei];
        let _ = si;
        if last.is_ret {
            block_is_ret[bid] = true;
            continue;
        }
        let nb = (bid + 1 < n).then_some(bid + 1);
        if last.is_cond_jmp {
            if let Some(tva) = last.branch_target {
                if let Some(&tbid) = va_to_block.get(&tva) {
                    succs[bid].push(tbid);
                }
            }
            if let Some(n_id) = nb {
                if !succs[bid].contains(&n_id) {
                    succs[bid].push(n_id);
                }
            }
        } else if last.is_uncond_jmp {
            if let Some(tva) = last.branch_target {
                if let Some(&tbid) = va_to_block.get(&tva) {
                    succs[bid].push(tbid);
                }
            }
        } else if let Some(n_id) = nb {
            succs[bid].push(n_id);
        }
    }
    for (u, list) in succs.iter().enumerate() {
        for &v in list {
            if !preds[v].contains(&u) {
                preds[v].push(u);
            }
        }
    }

    // Lift each basic block
    let mut lifted: Vec<LiftedBlock> = Vec::with_capacity(n);
    let mut callees: BTreeSet<String> = BTreeSet::new();
    let mut ret_counter = 0usize;
    for (bid, &(si, ei)) in ranges.iter().enumerate() {
        let nb = (bid + 1 < n).then_some(bid + 1);
        // Check if any successor block starts by reading ret_reg before writing
        let rr = abi.ret_reg();
        let ret_read_later = succs[bid].iter().any(|&sb| {
            let (ssi, sei) = ranges[sb];
            for li in &insns[ssi..=sei] {
                if li.is_ret {
                    return true;
                }
                let lm = li.mnem.to_ascii_lowercase();
                if matches!(lm.as_str(), "cmp" | "test") && find_regs_in_str(&li.ops).contains(&rr) {
                    return true;
                }
                let lp: Vec<&str> = li.ops.split(',').map(str::trim).collect();
                if lp.len() >= 2 && lm == "xor" && lp[0].eq_ignore_ascii_case(lp[1]) && canonical_reg(lp[0]) == Some(rr) {
                    return false;
                }
                if lp.len() >= 2 && find_regs_in_str(lp[1]).contains(&rr) {
                    return true;
                }
                if lp.len() >= 1 && canonical_reg(lp[0]) == Some(rr) {
                    return false;
                }
            }
            false
        });
        let lb = lift_single_block(
            bid,
            &insns[si..=ei],
            bid == 0,
            block_is_ret[bid],
            &mut frame,
            project,
            data_strings,
            &va_to_block,
            nb,
            &mut ret_counter,
            &mut callees,
            ret_read_later,
        );
        lifted.push(lb);
    }

    // Compute reachable blocks from entry (ignore unreachable EH landing pads like `_Unwind_Resume`)
    let mut reachable: BTreeSet<usize> = BTreeSet::new();
    let mut rq = VecDeque::new();
    if n > 0 {
        reachable.insert(0);
        rq.push_back(0usize);
    }
    while let Some(u) = rq.pop_front() {
        for &v in &succs[u] {
            if reachable.insert(v) {
                rq.push_back(v);
            }
        }
    }

    // Compute dominators, natural loops & post-dominators
    let dom = compute_dominators(n, &succs, 0);
    let pdom = compute_post_dominators(n, &succs);

    let mut loops: BTreeMap<usize, LoopInfo> = BTreeMap::new();
    for u in 0..n {
        if !reachable.contains(&u) {
            continue;
        }
        for &h in &succs[u] {
            if reachable.contains(&h) && dom[u].contains(&h) {
                let body = collect_natural_loop(h, u, &preds);
                let entry = loops.entry(h).or_insert_with(|| LoopInfo {
                    header: h,
                    body: BTreeSet::new(),
                    exit: None,
                });
                entry.body.extend(body);
            }
        }
    }
    for lp in loops.values_mut() {
        // Prefer the loop header's outgoing non-loop edge (true exit) over early-return exits inside body.
        for &s in &succs[lp.header] {
            if !lp.body.contains(&s) {
                lp.exit = Some(s);
                break;
            }
        }
        if lp.exit.is_some() {
            continue;
        }
        for &b in &lp.body {
            for &s in &succs[b] {
                if !lp.body.contains(&s) {
                    lp.exit = Some(s);
                    break;
                }
            }
            if lp.exit.is_some() {
                break;
            }
        }
    }

    // Function signature
    let sig_args = if frame.arg_count == 0 {
        "void".to_string()
    } else {
        frame
            .arg_names
            .iter()
            .map(|a| format!("int64_t {}", a))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let abi_label = match abi {
        Abi::Win64 => "Win64",
        Abi::SysV64 => "SysV x86_64",
        Abi::X86 => "x86 cdecl",
        Abi::Arm64 => "AArch64",
    };

    let mut header_lines: Vec<PseudoLine> = Vec::new();
    header_lines.push(PseudoLine {
        va: first_va.clone(),
        text: format!(
            "int64_t {}({}) {{  // {} · {}",
            display_name,
            sig_args,
            abi_label,
            if arch.is_empty() { "unknown" } else { arch }
        ),
        indent: 0,
    });

    // Local variable declarations (excluding params already in signature)
    for (slot, name) in &frame.slot_names {
        if frame.slot_raw_names.get(slot).is_some_and(|raw| raw.starts_with('a')) {
            continue;
        }
        let ty = frame.slot_types.get(slot).copied().unwrap_or("int32_t");
        let desc = frame.slot_descs.get(slot).map(|s| s.as_str()).unwrap_or("");
        header_lines.push(PseudoLine {
            va: first_va.clone(),
            text: if frame.buffers.contains(name) {
                format!("char {}[];  // {} string buffer (inferred)", name, desc)
            } else {
                format!("{} {};  // {}", ty, name, desc)
            },
            indent: 1,
        });
    }
    if header_lines.len() > 1 {
        header_lines.push(PseudoLine {
            va: first_va.clone(),
            text: String::new(),
            indent: 0,
        });
    }

    // Structure CFG into clean C control flow
    let mut structurer = Structurer {
        blocks: &lifted,
        block_vas: &block_vas,
        block_labels: &block_labels,
        loops,
        pdom,
        n,
        out: Vec::new(),
        needed_labels: BTreeSet::new(),
        emitted_blocks: BTreeSet::new(),
        label_insert_pos: BTreeMap::new(),
    };
    structurer.emit_region(0, None, None, 1, 0);

    // Emit any block referenced by a `goto` that structured traversal missed (prevents dangling labels)
    loop {
        let missing: Option<usize> = structurer
            .needed_labels
            .iter()
            .copied()
            .find(|bid| !structurer.emitted_blocks.contains(bid));
        let Some(bid) = missing else { break; };
        structurer.emit_region(bid, None, None, 1, 0);
    }

    // Insert labels ONLY for blocks targeted by fallback `goto`
    let mut body = structurer.out;
    let mut inserts: Vec<(usize, usize)> = structurer
        .needed_labels
        .iter()
        .filter_map(|&bid| structurer.label_insert_pos.get(&bid).map(|&pos| (pos, bid)))
        .collect();
    inserts.sort_by(|a, b| b.0.cmp(&a.0));
    for (pos, bid) in inserts {
        body.insert(
            pos,
            PseudoLine {
                va: block_vas[bid].clone(),
                text: format!("{}:", block_labels[bid]),
                indent: 0,
            },
        );
    }

    simplify_return_branches(&mut body);
    let mut result = header_lines;
    result.extend(body);
    result.push(PseudoLine {
        va: insns.last().map(|i| i.va_str.clone()).unwrap_or_default(),
        text: "}".to_string(),
        indent: 0,
    });

    let mut locals_seen: BTreeSet<String> = BTreeSet::new();
    let mut locals: Vec<String> = Vec::new();
    for a in &frame.arg_names {
        if !a.is_empty() && locals_seen.insert(a.clone()) {
            locals.push(a.clone());
        }
    }
    for v in frame.slot_names.values() {
        if !v.is_empty() && locals_seen.insert(v.clone()) {
            locals.push(v.clone());
        }
    }

    let _ = frame.resolve_var_name("", project);


    DecompileOutput {
        lines: result,
        callees: callees.into_iter().collect(),
        locals,
    }
}

pub fn cfg_to_json(blocks: &[CfgBlock], edges: &[CfgEdge]) -> JsonValue {
    let max_x = blocks.iter().map(|b| b.x + b.width).max().unwrap_or(400) + 40;
    let max_y = blocks.iter().map(|b| b.y + b.height).max().unwrap_or(240) + 40;
    let b_arr = blocks
        .iter()
        .map(|b| {
            JsonValue::obj(vec![
                ("id", JsonValue::Uint(b.id as u64)),
                ("label", JsonValue::str_val(&b.label)),
                ("startVa", JsonValue::str_val(&b.start_va)),
                ("endVa", JsonValue::str_val(&b.end_va)),
                ("kind", JsonValue::str_val(b.kind)),
                ("x", JsonValue::Uint(b.x.max(0) as u64)),
                ("y", JsonValue::Uint(b.y.max(0) as u64)),
                ("width", JsonValue::Uint(b.width.max(0) as u64)),
                ("height", JsonValue::Uint(b.height.max(0) as u64)),
                (
                    "lines",
                    JsonValue::Array(b.lines.iter().map(JsonValue::str_val).collect()),
                ),
                (
                    "vas",
                    JsonValue::Array(b.va_list.iter().map(JsonValue::str_val).collect()),
                ),
            ])
        })
        .collect();
    let e_arr = edges
        .iter()
        .map(|e| {
            JsonValue::obj(vec![
                ("from", JsonValue::Uint(e.from as u64)),
                ("to", JsonValue::Uint(e.to as u64)),
                ("kind", JsonValue::str_val(e.kind)),
            ])
        })
        .collect();
    JsonValue::obj(vec![
        ("width", JsonValue::Uint(max_x.max(400) as u64)),
        ("height", JsonValue::Uint(max_y.max(240) as u64)),
        ("blocks", JsonValue::Array(b_arr)),
        ("edges", JsonValue::Array(e_arr)),
    ])
}

pub fn pseudo_to_json(lines: &[PseudoLine]) -> JsonValue {
    JsonValue::Array(
        lines
            .iter()
            .map(|l| {
                JsonValue::obj(vec![
                    ("va", JsonValue::str_val(&l.va)),
                    ("text", JsonValue::str_val(&l.text)),
                    ("indent", JsonValue::Uint(l.indent as u64)),
                ])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_proj() -> ProjectDb {
        ProjectDb::new("deadbeef", "test.exe")
    }

    #[test]
    fn biased_win64_frame_and_width_hints() {
        let lines = ["0x10: push rbp", "0x11: sub rsp, 0x1b0", "0x12: lea rbp, [rsp+0x80]",
            "0x13: lea rcx, [rbp+0xa0]", "0x14: call strlen",
            "0x15: mov [rbp+0x128], rax", "0x16: mov byte ptr [rbp-1], 1",
            "0x17: lea rdx, [rbp-4]", "0x18: mov eax, [rbp-4]", "0x19: ret"].map(String::from);
        let out = lift_pseudocode("main", "x86_64", "PE", &parse_disasm_lines(&lines), &empty_proj(), &BTreeMap::new());
        let text = out.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
        for expected in ["main(void)", "uint8_t v1;", "int32_t v2;", "size_t r1 = strlen(v3)", "[rbp+0x128]"] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
    }

    #[test]
    fn early_return_guard_preserves_unicode_and_sites() {
        let mut body = ["if (长度 != 0) {","work();","} else {","return 1;","}","return 0;"]
            .iter().enumerate().map(|(i,t)| PseudoLine { va:i.to_string(),text:t.to_string(),
                indent:if i==1 || i==3 {2} else {1} }).collect::<Vec<_>>();
        simplify_return_branches(&mut body);
        assert_eq!(body[0].text, "if (长度 == 0) {");
        assert_eq!(body[1].va,"3");
        assert_eq!(body[3].va,"1");
        assert_eq!(body[3].indent,1);
    }

    #[test]
    fn structures_if_else_without_goto() {
        let raw = vec![
            "0x401000: push rbp",
            "0x401001: mov rbp, rsp",
            "0x401004: mov eax, dword ptr [rbp-0x4]",
            "0x401007: cmp eax, 0x10",
            "0x40100a: jne 0x401018",
            "0x40100c: lea rcx, [0x429000]",
            "0x401013: call puts",
            "0x401018: lea rcx, [0x429020]",
            "0x40101f: call puts",
            "0x401024: xor eax, eax",
            "0x401026: pop rbp",
            "0x401027: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let mut strings = BTreeMap::new();
        strings.insert(0x429000, "flag{ok}".to_string());
        strings.insert(0x429020, "nope".to_string());
        let out = lift_pseudocode("check", "x86_64", "PE", &insns, &empty_proj(), &strings);
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("if (v1 == 0x10)"), "got:\n{}", text);
        assert!(text.contains("puts(\"flag{ok}\");"), "got:\n{}", text);
        assert!(text.contains("puts(\"nope\");"), "got:\n{}", text);
        assert!(text.contains("return 0;"), "got:\n{}", text);
        assert!(!text.contains("goto "), "unexpected goto in:\n{}", text);
    }

    #[test]
    fn structures_while_loop_and_folds_increment() {
        let raw = vec![
            "0x401100: push rbp",
            "0x401101: mov rbp, rsp",
            "0x401104: mov dword ptr [rbp-0x4], 0",
            "0x40110b: cmp dword ptr [rbp-0x4], 0x10",
            "0x40110f: jge 0x40111f",
            "0x401111: mov eax, dword ptr [rbp-0x4]",
            "0x401114: add eax, 1",
            "0x401117: mov dword ptr [rbp-0x4], eax",
            "0x40111a: jmp 0x40110b",
            "0x40111f: xor eax, eax",
            "0x401121: pop rbp",
            "0x401122: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("loop_fn", "x86_64", "PE", &insns, &empty_proj(), &BTreeMap::new());
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("while (v1 < 0x10)"), "got:\n{}", text);
        assert!(text.contains("v1++;"), "got:\n{}", text);
        assert!(text.contains("return 0;"), "got:\n{}", text);
        assert!(!text.contains("goto "), "unexpected goto in:\n{}", text);
    }

    #[test]
    fn win64_inline_string_call_and_local_rename() {
        let raw = vec![
            "0x401200: push rbp",
            "0x401201: mov rbp, rsp",
            "0x401204: sub rsp, 0x20",
            "0x401208: lea rcx, [0x429005]",
            "0x40120f: call puts",
            "0x401214: mov dword ptr [rbp-0x4], 1",
            "0x40121b: mov eax, dword ptr [rbp-0x4]",
            "0x40121e: add rsp, 0x20",
            "0x401222: pop rbp",
            "0x401223: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let mut proj = empty_proj();
        proj.renames.insert("0x401200::v1".to_string(), "result_code".to_string());
        let mut strings = BTreeMap::new();
        strings.insert(0x429005, "flag{this_Is_a_EaSyRe}".to_string());
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("main", "x86_64", "PE", &insns, &proj, &strings);
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("puts(\"flag{this_Is_a_EaSyRe}\");"), "got:\n{}", text);
        assert!(text.contains("result_code = 1;"), "got:\n{}", text);
        assert!(text.contains("return result_code;"), "got:\n{}", text);
        assert!(out.locals.contains(&"result_code".to_string()), "locals: {:?}", out.locals);
    }

    #[test]
    fn sysv64_call_args_and_return_zero() {
        let raw = vec![
            "0x1000: endbr64",
            "0x1004: push rbp",
            "0x1005: mov rbp, rsp",
            "0x1008: lea rdi, [0x2004]",
            "0x100f: mov esi, 0x2a",
            "0x1014: call printf",
            "0x1019: xor eax, eax",
            "0x101b: pop rbp",
            "0x101c: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let mut strings = BTreeMap::new();
        strings.insert(0x2004, "val=%d\n".to_string());
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("main", "x86_64", "ELF", &insns, &empty_proj(), &strings);
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("printf(\"val=%d\\n\", 0x2a);"), "got:\n{}", text);
        assert!(text.contains("return 0;"), "got:\n{}", text);
    }

    #[test]
    fn propagates_return_value_across_jmp_to_bare_epilogue() {
        let raw = vec![
            "0x402000: push rbp",
            "0x402001: mov rbp, rsp",
            "0x402004: cmp ecx, 1",
            "0x402007: jne 0x402013",
            "0x402009: mov eax, 0x2a",
            "0x40200e: jmp 0x402018",
            "0x402013: mov eax, 0",
            "0x402018: pop rbp",
            "0x402019: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("pick", "x86_64", "PE", &insns, &empty_proj(), &BTreeMap::new());
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("return 0x2a;"), "got:\n{}", text);
        assert!(text.contains("return 0;"), "got:\n{}", text);
    }

    #[test]
    fn lifts_syscalls_strips_flowers_and_fixes_xor_precedence() {
        let raw = [
            "0x401000: push rbx",
            "0x401001: xor rbx, rbx",
            "0x401004: test rbx, rbx",
            "0x401007: jne short 0x40100b",
            "0x401009: je short 0x40100c",
            "0x40100b: db 0xe8 ; [anti-disasm] auto-skipped 1 flower byte(s)",
            "0x40100c: pop rbx",
            "0x40100d: mov eax, 0",
            "0x401012: mov edi, 0",
            "0x401017: mov rsi, rsp",
            "0x40101a: mov edx, 0x200",
            "0x40101f: syscall",
            "0x401021: mov rbx, rax",
            "0x401024: cmp rbx, 0",
            "0x401028: jle short 0x401040",
            "0x40102a: mov al, [rdi]",
            "0x40102c: xor al, 0x55",
            "0x40102e: cmp al, [rsi]",
            "0x401030: jne short 0x401040",
            "0x401032: dec rcx",
            "0x401035: jne short 0x40102a",
            "0x401040: mov eax, 0x3c",
            "0x401045: mov edi, 0",
            "0x40104a: syscall",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("0x401000", "x86_64", "ELF64", &insns, &empty_proj(), &BTreeMap::new());
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("sub_401000"), "got:\n{}", text);
        assert!(text.contains("read(0, rsp, 0x200)"), "got:\n{}", text);
        assert!(text.contains("exit(0);"), "got:\n{}", text);
        assert!(!text.contains("if (0 != 0)"), "flower leaked:\n{}", text);
        assert!(!text.contains("0 <= 0"), "stale rax leaked:\n{}", text);
        assert!(!text.contains("cond_jne"), "raw cond_jne leaked:\n{}", text);
        assert!(text.contains("rcx != 0"), "missing dec flag:\n{}", text);
    }

    #[test]
    fn handles_div_ptrace_loop_exit_join_assign_and_func_truncation() {
        let raw = vec![
            "0x401000: endbr64",
            "0x401004: push rbp",
            "0x401005: mov rbp, rsp",
            "0x401008: sub rsp, 0x20",
            "0x40100c: mov [rbp-0x18], rdi",
            "0x401010: mov qword ptr [rbp-8], 0",
            "0x401018: jmp short 0x401030",
            "0x40101a: mov rdx, [rbp-0x18]",
            "0x40101e: mov rax, [rbp-8]",
            "0x401022: cmp byte ptr [rdx+rax], 0x41",
            "0x401026: je short 0x40102c",
            "0x401028: mov eax, 0",
            "0x40102a: jmp short 0x401070",
            "0x40102c: add qword ptr [rbp-8], 1",
            "0x401030: cmp qword ptr [rbp-8], 5",
            "0x401035: jb short 0x40101a",
            "0x401037: mov rdx, 0",
            "0x40103e: mov rax, [rbp-8]",
            "0x401042: mov rcx, 7",
            "0x401049: div rcx",
            "0x40104c: movzx eax, byte ptr [rdx+0x402020]",
            "0x401053: call 0x4013db",
            "0x401058: db 0x83, 0x48, 0x83, 0x04, 0x24, 0x08, 0xc3, 0xf3 ; [anti-disasm] auto-skipped call+add[sp]+ret trampoline (8 byte(s) -> 0x401060)",
            "0x401060: mov r10, 0",
            "0x401067: mov eax, 0x65",
            "0x40106c: syscall",
            "0x40106e: mov eax, 1",
            "0x401070: leave",
            "0x401071: ret",
            // Adjacent function that must NOT leak locals
            "0x401072: endbr64",
            "0x401076: push rbp",
            "0x401077: mov rbp, rsp",
            "0x40107a: mov [rbp-0x68], rdi",
            "0x40107e: pop rbp",
            "0x40107f: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("0x401000", "x86_64", "ELF64", &insns, &empty_proj(), &BTreeMap::new());
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("ptrace("), "expected ptrace syscall:\n{}", text);
        assert!(text.contains(" % 7"), "expected modulo from div:\n{}", text);
        assert!(!text.contains("sub_4013db"), "trampoline call leaked:\n{}", text);
        assert!(!text.contains("0x68"), "adjacent function local leaked:\n{}", text);
    }

    #[test]
    fn reverses_static_base_index_lifts_mul_and_folds_rax_return_branch() {
        let mut ds = BTreeMap::new();
        ds.insert(0x402020u64, "receipt".to_string());
        let raw = vec![
            "0x401000: push rbp",
            "0x401001: mov rbp, rsp",
            "0x401004: mov [rbp-0x10], rdi",
            "0x401008: mov rdx, 0",
            "0x40100f: mov rax, [rbp-0x10]",
            "0x401013: mov rcx, 7",
            "0x40101a: div rcx",
            "0x40101d: movzx eax, byte ptr [rdx+0x402020]",
            "0x401020: mov [rbp-0x18], eax",
            "0x401024: mov rdx, 0xaaaaaaaaaaaaaaab",
            "0x40102e: mul rdx",
            "0x401031: shr rdx, 4",
            "0x401034: mov [rbp-0x20], rdx",
            "0x401035: cmp qword ptr [rbp-0x10], 0",
            "0x40103a: je short 0x401043",
            "0x40103c: mov eax, 0",
            "0x401041: jmp short 0x401048",
            "0x401043: mov eax, 1",
            "0x401048: pop rbp",
            "0x401049: ret",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        let insns = parse_disasm_lines(&raw);
        let out = lift_pseudocode("0x401000", "x86_64", "ELF64", &insns, &empty_proj(), &ds);
        let text = out
            .lines
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("\"receipt\"["), "expected string-base indexing:\n{}", text);
        assert!(!text.contains("mul rdx;"), "raw mul leaked:\n{}", text);
        assert!(text.contains("mulhi("), "expected mulhi expression:\n{}", text);
        assert!(text.contains("return 1;") && text.contains("return 0;"), "expected folded return branch:\n{}", text);
    }
}
