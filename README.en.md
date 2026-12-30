# EdgeAgentsTools-Revkit2-Studio

**Graphical CTF reverse-engineering workbench built on top of the official reference engine [EdgeAgentsTools-Revkit2](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2) (`edgetools-revkit2-webui` v0.9.0). 100% offline, zero AI calls, single-binary embedded Web UI.**

<p>
  <img src="./docs/assets/badges/role.svg" alt="role: CTF GUI branch" height="20">
  <img src="./docs/assets/badges/version.svg" alt="release: v0.9.0" height="20">
  <img src="./docs/assets/badges/engine.svg" alt="engine: revkit2-rs v0.4.0" height="20">
  <img src="./docs/assets/badges/mode.svg" alt="mode: 100% offline / no AI" height="20">
  <img src="./docs/assets/badges/tests.svg" alt="tests: 27 Rust + 16 JS" height="20">
  <img src="./docs/assets/badges/license.svg" alt="license: PolyForm-NC-SA" height="20">
</p>

[中文](./README.md) · **English (current)**

[Screenshot](#interface-preview) · [Role & Upstream](#role-and-upstream-relationship) · [Capabilities](#capabilities) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Shortcuts](#shortcuts-and-deep-reference) · [Limitations](#known-limitations-and-safety) · [License](#license)

> [!IMPORTANT]
> This repository is the **graphical CTF branch** built on top of **[EdgeAgentsTools-Revkit2](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2)** (`edgetools-revkit2-rs` v0.4.0), the official open-source reference tool for **[EdgeAgentsTools](https://edgetools.xyz)**.
>
> - The upstream reference repository targets **AI Agent sandboxes** (headless `cli-json`, `FROM scratch`, static-only, deterministic `<= 16 KiB` JSON).
> - This repository extends that exact engine for **human CTF players** with an interactive Web workbench, structured `F` pseudocode, interactive CFG, dual-backend Win32/GDB dynamic debugging, crypto utilities, non-destructive patching, and project persistence.

---

## Interface Preview

<p>
  <img src="./docs/assets/workspace-split.png" alt="RevKit2 Studio split workspace: function browser on the left, synced assembly and structured F pseudocode on the right" width="100%">
</p>

<sub>Pure-dark <code>custom-graphite</code> theme · Split workspace (assembly with function separators + structured <code>F</code> pseudocode) · Semantic syntax legend · Restrained gold <code>#f5c84c</code> flag/entry highlights · <code>tape · ELF64 x86_64</code> · Proportional <code>rem</code> scaling (16 / 18 / 20px)</sub>

---

## Role and Upstream Relationship

| Dimension | [`EdgeAgentsTools-Revkit2`](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2) (upstream core) | `EdgeAgentsTools-Revkit2-Studio` (this repo) |
| :--- | :--- | :--- |
| **Role** | **Official reference implementation** (`official-open-source`) | **Graphical CTF branch** (interactive human workbench) |
| **Audience** | AI Agent sandboxes / EdgeAgentsTools orchestrators / tool authors | Human CTF players / reverse engineers |
| **Runtime** | Headless `cli-json` CLI + `FROM scratch` OCI image | Single local EXE Web UI (default `http://127.0.0.1:7878`) |
| **Network & LLM** | `network: none` · `llm.allowGateway: false` | 100% offline · zero AI / zero external requests |
| **Scope** | Static only (`triage` / `disasm` / `xrefs` / `query` / `bytes`) | Static analysis + `F` pseudocode + Win32 / WSL GDB debugging + patching |
| **Persistence** | Stateless deterministic output; overflow saved to `/outputs` | `.rkproj.json` project state + standalone offline HTML reports |
| **Portable Build** | `edgetools-revkit2-rs-v0.4.0-windows-x86_64.exe` (`1.12 MiB`) | `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe` (`2.72 MiB`) |
| **Release** | [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) | Published alongside at [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) |

---

## Capabilities

| Area | Summary |
| :--- | :--- |
| **4-View Function Workspace** | `Split V` (click-synced asm + pseudocode) · `ASM A` (function separators, dimmed padding, `+1B`/`+2B` resync) · `Interactive CFG Space` (zoom/pan) · `Pseudocode F` (structured lifting, local highlight/rename, block folding) |
| **Structured Decompiler** | Single-function boundary truncation prevents cross-function variable bleed; strips `call + junk + add [rsp/esp], imm; ret` trampolines; fixes loop exits; lifts `div`/`idiv`/`mul`(`mulhi`), shift/index precedence, `if/else` return folding, and common Linux x86_64 CTF syscalls |
| **Semantic Highlighting & Cheat Sheet (`?`)** | Applied consistently across assembly, pseudocode, CFG SVG, live debugger, tables, and Hex viewer; click any token to highlight all occurrences; built-in modal for color legend, shortcuts, searchable ASCII, ABI, jumps, and crypto constants |
| **Auto-Decode & Clue Navigation** | Surfaces core engine `decodedStrings` (Base64 / URL-safe / `base64+xor_1byte`) and `xorDecoded`; persistent left function browser with stripped PE/ELF fallback; Overview clues filter by function/content/address and jump straight to xref instructions |
| **Dual-Backend Dynamic Debugger** | **Native Win32** (launches local PE x64/WoW64 after explicit confirmation, or attaches by PID) and **WSL / Remote GDB** (pure-Rust RSP client); software breakpoints, step in/over, run-to-cursor, register/memory diffs, and automatic re-application of static presets |
| **Bookmarks, Hex, Crypto & Patch** | Always-visible sidebar bookmarks synced with Notes table; SHA-256-keyed `.rkproj.json` persistence for renames/comments/bookmarks/writeups; offline solver for XOR / RC4 / TEA / XTEA / XXTEA / custom Base64 / ROT13 + Python script export; non-destructive `.patched` export & debugging |
| **4K Scaling & Fast Navigation** | One-click footer scaling (`16px / 18px / 20px`, persisted in `localStorage`); collapsible sidebar (`\`); `Ctrl+K` / `g` fuzzy jump across functions, bookmarks, strings, and views |

---

## Quick Start

### Option 1: Portable Windows Executable (Recommended)

Download `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe` from **[Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0)**. No runtime dependencies required.

### Option 2: Build from Source

Keep **`edgetools-revkit2-webui` and `edgetools-revkit2-rs` as sibling directories** (`Cargo.toml` links `path = "../edgetools-revkit2-rs"`):

```powershell
# Launch helper (uses target\release\edgetools-revkit2-webui.exe; builds if missing)
.\re.bat
.\re.bat C:\path\to\sample.exe

# Manual build and launch
cargo build --release --locked
.\target\release\edgetools-revkit2-webui.exe [sample_file] [--port 7878] [--no-open]

# Headless standalone offline HTML report export
.\target\release\edgetools-revkit2-webui.exe --export-html C:\path\to\sample.exe .\report.html
```

- Binds `http://127.0.0.1:7878` by default. When `--port` is omitted and `7878` is busy, it automatically falls back to `7879..=7898` and prints the active URL.

---

## Architecture

```mermaid
flowchart LR
    Core["edgetools-revkit2-rs (v0.4.0)<br/>Formats · Disasm · xrefs · Hunter"] --> Srv["main.rs (HTTP Server)<br/>Auto Port 7878..7898"]
    Srv --> Dec["decompile.rs · callgraph.rs<br/>inspector.rs · ctf_crypto.rs · project.rs"]
    Srv --> Dbg["debugger.rs<br/>dbg_win32.rs · dbg_gdb.rs · gdb_transport.rs"]
    Srv --> UI["Embedded Offline Frontend<br/>ui.html · workspace.js · navigation.js<br/>experience.js · breakpoints.js"]
    UI --> Browser["Local Browser<br/>100% Offline · Zero AI"]
```

---

## Shortcuts and Deep Reference

<details>
<summary>Global Keyboard Shortcuts</summary>

| Category | Keys | Action |
| :--- | :--- | :--- |
| **Views** | `1` – `8` | Overview / Workspace / Debugger / Functions / Strings / Crypto & Imports / Hex·Crypto·Patch / Notes |
| **Views** | `D` / `H` | Jump directly to Debugger / Hex·Crypto (carries selected VA) |
| **Quick Search** | `Shift+S` / `Shift+F` / `Shift+C` / `Shift+H` / `Shift+N` | Strings / Sidebar Functions / Crypto & Imports / Hex / Notes editor |
| **Workspace Modes** | `F` / `Space` / `A` / `V` | Pseudocode / CFG / ASM / Split (avoids browser `F5` reload) |
| **RE Actions** | `M` / `X` / `N` / `;` / `\` | Main / Xrefs / Rename / Comment / Toggle sidebar |
| **Navigation** | `[` / `]` or `Alt+←/→` · `g` / `Ctrl+K` · `/` · `?` · `Esc` | History · Fuzzy jump · Filter · Cheat sheet · Close modal/back |
| **Debugger** | `F2`/`b` · `F7`/`s` · `F8`/`o` · `F9`/`c` · `p` · `r` · `Shift+F2` | Breakpoint · Step in · Step over · Continue · Pause · Run to cursor · Preset panel |

</details>

<details>
<summary><code>v0.9.0</code> Highlights</summary>

- **Auto-decode integration**: topbar hit readout and Overview clue cards now surface `highlights.decodedStrings` and `xorDecoded` with one-click copy.
- **Workspace & bookmarks**: adds function-start separators (`.dis-fn-sep`) and dimmed padding rows; tightens toolbar groups to reduce wrapping; always-visible sidebar bookmarks synced with the Notes table.
- **Decompiler upgrades (`src/decompile.rs`)**: single-function truncation, trampoline fake-call removal, loop exit fixes, scratch-reg flushing at join branches, `div`/`idiv`/`mul`(`mulhi`) lifting, static base/index reversal (e.g. `"receipt"[v2 % v5]`), `if/else` return folding, and Linux x86_64 CTF syscall naming.
- **Stripped lists & startup reliability**: classifies functions by target section, filters trampolines, falls back across ports `7878..=7898`, and aligns `re.bat` with `target\release`.

</details>

<details>
<summary>Repository Layout, Tests & Verification Notes</summary>

```text
EdgeAgentsTools-Revkit2-Studio/
├── Cargo.toml              # Sibling path dep ../edgetools-revkit2-rs + iced-x86 1.21 (v0.9.0)
├── re.bat                  # Windows launcher targeting target\release
├── LICENSE                 # LicenseRef-PolyForm-NC-SA
├── DEBUG-VERIFICATION.md   # Historical live debugger verification notes
├── docs/assets/            # workspace-split.png screenshot & local SVG engineering badges
├── src/
│   ├── main.rs             # Local HTTP server, analysis API & port fallback
│   ├── decompile.rs        # Structured pseudocode lifter
│   ├── callgraph.rs        # Callgraph builder
│   ├── ctf_crypto.rs       # Offline crypto decoders & Python script generator
│   ├── inspector.rs        # Typed byte inspector
│   ├── project.rs          # .rkproj.json persistence
│   ├── debugger.rs / dbg_win32.rs / dbg_gdb.rs / gdb_transport.rs
│   └── ui.html / navigation.js / workspace.js / experience.js / breakpoints.js
└── tests/                  # 4 JS suites (16 passed) + 27 Rust unit tests
```

```powershell
cargo test --offline --locked   # 27 passed
node --test tests/*.test.cjs    # 16 passed
```

See [`DEBUG-VERIFICATION.md`](./DEBUG-VERIFICATION.md) for historical live debugger verification records.

</details>

---

## Known Limitations and Safety

- **Sibling checkout required for source builds**: `edgetools-revkit2-rs` must sit beside this directory. Use the prebuilt portable EXE from Releases if you do not want to compile from source.
- **Debugger safety**: never installs tools or executes untrusted binaries automatically. The Win32 backend prompts before launching a local PE; WSL/GDB requires distro `Ubuntu` and `/usr/bin/nc` (not exhaustively regression-tested across all WSL setups).
- **Stripped entrypoints**: inherits upstream core heuristics; heavily obfuscated stripped binaries may label `entry_point` as `mainCandidate`. Use the sidebar function browser and string xrefs instead.
- **License status**: `LicenseRef-PolyForm-NC-SA` is a custom source-available license, **not** an OSI-approved open-source license.

---

## License

This project uses **`LicenseRef-PolyForm-NC-SA`** (see [`LICENSE`](./LICENSE)), combining the unmodified **PolyForm Noncommercial License 1.0.0** with mandatory Share-Alike terms:

- **Noncommercial only**: permitted strictly for noncommercial purposes; any commercial use requires prior written permission from the copyright holder.
- **Mandatory open-source derivatives**: any modified version, fork, derivative work, or hosted service must remain under this exact license and provide the complete corresponding source code, build scripts, and copyright notices free of charge.
- **Commercial licensing & PRs**: open an Issue to request commercial permission; expect a brief CLA notice before external pull requests are merged.
