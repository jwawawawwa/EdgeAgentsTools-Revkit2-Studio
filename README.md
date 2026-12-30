# EdgeAgentsTools-Revkit2-Studio

**基于官方参考工具 [EdgeAgentsTools-Revkit2](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2) 延伸的图形化 CTF 逆向分支工作台（`edgetools-revkit2-webui` v0.9.0）。100% 离线、零 AI 调用、单可执行文件内嵌全部前端资源。**

<p>
  <img src="./docs/assets/badges/role.svg" alt="role: CTF GUI branch" height="20">
  <img src="./docs/assets/badges/version.svg" alt="release: v0.9.0" height="20">
  <img src="./docs/assets/badges/engine.svg" alt="engine: revkit2-rs v0.4.0" height="20">
  <img src="./docs/assets/badges/mode.svg" alt="mode: 100% offline / no AI" height="20">
  <img src="./docs/assets/badges/tests.svg" alt="tests: 27 Rust + 16 JS" height="20">
  <img src="./docs/assets/badges/license.svg" alt="license: PolyForm-NC-SA" height="20">
</p>

**中文（当前）** · [English](./README.en.md)

[界面实拍](#界面实拍) · [定位与关系](#定位与上游关系) · [核心能力](#核心能力) · [快速启动](#快速启动) · [架构](#架构与模块关系) · [快捷键](#快捷键与深度参考) · [已知限制](#已知限制与安全边界) · [许可协议](#许可协议)

> [!IMPORTANT]
> 本项目是 **[EdgeAgentsTools](https://edgetools.xyz)** 官方开源参考引擎 **[EdgeAgentsTools-Revkit2](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2)** (`edgetools-revkit2-rs` v0.4.0) 配套的**图形化 CTF 分支工具**。
>
> - 上游参考仓库专注于 **Agent 沙箱**（无头 `cli-json`、`FROM scratch`、纯静态、`<= 16 KiB` 确定性 JSON）；
> - 本仓库在此内核之上为 **人类 CTFer** 额外提供了交互式 Web 工作台、结构化伪代码 `F`、交互式 CFG、双后端动态调试（Win32 / WSL GDB）、CTF 解密台、非破坏性 Patch 与项目持久化。

---

## 界面实拍

<p>
  <img src="./docs/assets/workspace-split.png" alt="RevKit2 Studio 函数工作区分屏视图：左侧函数浏览器，右侧汇编与结构化伪代码双向同步" width="100%">
</p>

<sub>纯暗色 <code>custom-graphite</code> 界面 · 函数工作区分屏视图（左：反汇编与函数分隔头；右：结构化伪代码 <code>F</code>）· 语义高亮对照条 · 克制暖金 <code>#f5c84c</code> 标记 FLAG/入口 · <code>tape · ELF64 x86_64</code> · 底部支持标准/舒适/大字比例缩放</sub>

---

## 定位与上游关系

| 维度 | [`EdgeAgentsTools-Revkit2`](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2)（上游核心） | `EdgeAgentsTools-Revkit2-Studio`（本仓库） |
| :--- | :--- | :--- |
| **角色定位** | **官方开源参考实现**（`official-open-source`） | **图形化 CTF 分支工具**（面向人类交互式逆向） |
| **面向用户** | AI Agent 沙箱 / EdgeAgentsTools 调度器 / 工具开发者 | 人类 CTFer / 逆向分析人员 |
| **运行形态** | 无头 `cli-json` CLI + `FROM scratch` OCI 容器 | 本地单 EXE Web 工作台（默认 `http://127.0.0.1:7878`） |
| **网络与 LLM** | `network: none` · `llm.allowGateway: false` | 100% 离线运行 · 零 AI / 零外网依赖 |
| **分析边界** | 纯静态（`triage` / `disasm` / `xrefs` / `query` / `bytes`） | 静态分析 + 结构化伪代码 `F` + Win32 / WSL GDB 动态调试 + Patch |
| **持久化与报告** | 无状态确定性输出，超限落盘 `/outputs` | `.rkproj.json` 项目持久化 + 离线单页 HTML 报告导出 |
| **预编译产物** | `edgetools-revkit2-rs-v0.4.0-windows-x86_64.exe`（`1.12 MiB`） | `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe`（`2.72 MiB`） |
| **下载入口** | [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) | 同步发布于 [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) |

---

## 核心能力

| 模块 | 能力摘要 |
| :--- | :--- |
| **四视图函数工作区** | `分屏 V`（汇编 + 伪代码点击双向同步）· `汇编 A`（函数分隔头、填充行弱化、`+1B`/`+2B` 重同步解码）· `交互式 CFG Space`（缩放/平移）· `伪代码 F`（结构化提升、局部变量高亮/重命名、块折叠） |
| **结构化反编译器** | 按函数边界截断输入消除串台；自动跳过 `call + junk + add [rsp/esp], imm; ret` 花指令跳板；循环出口优先取非循环边；支持 `div`/`idiv`/`mul`(`mulhi`)、移位/索引优先级修正、`if/else` 返回折叠与常用 Linux x86_64 CTF syscall 命名 |
| **语义高亮与对照表 (`?`)** | 覆盖汇编、伪代码、CFG SVG、调试视图、函数/字符串表与 Hex 查看器；单击任意 Token 全局高亮；内置颜色语义、快捷键、可搜索 ASCII、ABI、条件跳转与加密魔数速查弹窗 |
| **自动解码与解题线索** | 同步展示核心引擎 `decodedStrings`（Base64 / URL-safe / `base64+xor_1byte`）与 `xorDecoded`；左侧函数浏览器支持剥离 PE/ELF 兜底扫描；总览线索卡按引用函数/内容/地址筛选并直达引用指令 |
| **双后端动态调试** | **原生 Win32**（启动本机 PE x64/WoW64 或按 PID 附加，首次弹安全确认）与 **WSL / 远程 GDB**（纯 Rust RSP 客户端，支持等待 WSL 与 Ubuntu 直连）；软件断点、步入/步过、运行至光标、寄存器/内存对比、静态断点启动自动重应用 |
| **书签、Hex、解密与 Patch** | 侧栏常显「书签」并在 Notes 页汇总跳转/删除；按文件 `SHA-256` 自动保存重命名、注释、书签与笔记至 `.rkproj.json`；解密台内置 XOR / RC4 / TEA / XTEA / XXTEA / 魔改 Base64 / ROT13 与 Python 脚本生成；非破坏性 Patch 支持导出 `.patched` 或直接调试 Patch 版 |
| **4K 比例缩放与高效导航** | 底部一键切换 `标准 16px / 舒适 18px / 大字 20px`（持久化至 `localStorage`）；侧栏支持 `\` 折叠；`Ctrl+K` / `g` 跨函数、书签、字符串与视图模糊跳转 |

---

## 快速启动

### 方式 1：直接下载预编译便携 EXE（推荐）

从 **[Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0)** 下载 `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe`，无需安装运行时，双击或命令行传入样本即可启动。

### 方式 2：从源码构建

工程要求 **`edgetools-revkit2-webui` 与 `edgetools-revkit2-rs` 保持为同级目录**（`Cargo.toml` 通过 `path = "../edgetools-revkit2-rs"` 直接复用核心引擎库）：

```powershell
# 启动脚本（默认使用 target\release\edgetools-revkit2-webui.exe，缺失时自动编译）
.\re.bat
.\re.bat C:\path\to\sample.exe

# 手动编译并启动
cargo build --release --locked
.\target\release\edgetools-revkit2-webui.exe [sample_file] [--port 7878] [--no-open]

# 无头导出离线单页 HTML 报告
.\target\release\edgetools-revkit2-webui.exe --export-html C:\path\to\sample.exe .\report.html
```

- 默认绑定 `http://127.0.0.1:7878`。**未显式指定 `--port` 且 `7878` 被占用时**，自动顺延绑定 `7879..=7898` 并在终端打印实际 URL，不再因端口冲突闪退。

---

## 架构与模块关系

```mermaid
flowchart LR
    Core["edgetools-revkit2-rs (v0.4.0)<br/>Formats · Disasm · xrefs · Hunter"] --> Srv["main.rs (HTTP Server)<br/>Auto Port 7878..7898"]
    Srv --> Dec["decompile.rs · callgraph.rs<br/>inspector.rs · ctf_crypto.rs · project.rs"]
    Srv --> Dbg["debugger.rs<br/>dbg_win32.rs · dbg_gdb.rs · gdb_transport.rs"]
    Srv --> UI["Embedded Offline Frontend<br/>ui.html · workspace.js · navigation.js<br/>experience.js · breakpoints.js"]
    UI --> Browser["Local Browser<br/>100% Offline · Zero AI"]
```

---

## 快捷键与深度参考

<details>
<summary>全局快捷键速查表</summary>

| 类别 | 按键 | 作用 |
| :--- | :--- | :--- |
| **视图直达** | `1` – `8` | 总览 / 函数工作区 / 动态调试 / 函数列表 / 字符串 / 加密与导入 / Hex·解密·Patch / 笔记 |
| **视图直达** | `D` / `H` | 直达动态调试 / Hex·解密台（若已选中 VA 自动带上） |
| **快捷搜索** | `Shift+S` / `Shift+F` / `Shift+C` / `Shift+H` / `Shift+N` | 字符串搜索 / 侧栏函数搜索 / 加密与导入 / Hex / 笔记编辑 |
| **工作区模式** | `F` / `Space` / `A` / `V` | 伪代码 / CFG 图 / 汇编 / 分屏（避免与浏览器 `F5` 刷新冲突） |
| **逆向操作** | `M` / `X` / `N` / `;` / `\` | 主函数 / 查 Xrefs / 重命名 / 添加注释 / 折叠或展开侧栏 |
| **导航与弹窗** | `[` / `]` 或 `Alt+←/→` · `g` / `Ctrl+K` · `/` · `?` · `Esc` | 后退前进 · 模糊跳转 · 过滤 · 速查对照表 · 关闭弹窗/返回 |
| **动态调试** | `F2`/`b` · `F7`/`s` · `F8`/`o` · `F9`/`c` · `p` · `r` · `Shift+F2` | 断点 · 步入 · 步过 · 继续 · 暂停 · 运行至光标 · 断点面板 |

</details>

<details>
<summary><code>v0.9.0</code> 主要更新</summary>

- **自动解码接入**：顶部命中条与总览线索卡同步接入核心引擎 `highlights.decodedStrings` 与 `xorDecoded`，支持一键复制。
- **工作区与书签优化**：新增函数起始分隔头（`.dis-fn-sep`）与填充行弱化；精简工作区工具栏分组减少换行；侧栏书签常显并与 Notes 表格联动。
- **反编译器升级 (`src/decompile.rs`)**：单函数边界截断、花指令跳板假调用剔除、循环出口修复、汇合分支暂存寄存器刷出、`div`/`idiv`/`mul`(`mulhi`) 提升、静态数组基址/下标反转（如 `"receipt"[v2 % v5]`）、`if/else` 返回折叠、常用 CTF syscall 命名。
- **剥离函数列表与启动体验**：函数归属段按目标地址判定并过滤跳板；端口被占用时自动顺延 `7879..=7898`；`re.bat` 统一指向 `target\release`。

</details>

<details>
<summary>目录结构、测试命令与验证记录</summary>

```text
EdgeAgentsTools-Revkit2-Studio/
├── Cargo.toml              # 依赖同级 ../edgetools-revkit2-rs 与 iced-x86 1.21 (v0.9.0)
├── re.bat                  # Windows 一键启动脚本（指向 target\release）
├── LICENSE                 # LicenseRef-PolyForm-NC-SA
├── DEBUG-VERIFICATION.md   # 历史动态调试实测验证记录
├── docs/assets/            # 实机截图 workspace-split.png 与本地静态工程 SVG 徽章
├── src/
│   ├── main.rs             # 本地 HTTP 服务、静态分析 API 与端口顺延
│   ├── decompile.rs        # 结构化伪代码提升引擎
│   ├── callgraph.rs        # 调用图构建
│   ├── ctf_crypto.rs       # 离线解密与脚本生成
│   ├── inspector.rs        # 取数检查器
│   ├── project.rs          # .rkproj.json 项目持久化
│   ├── debugger.rs / dbg_win32.rs / dbg_gdb.rs / gdb_transport.rs
│   └── ui.html / navigation.js / workspace.js / experience.js / breakpoints.js
└── tests/                  # 4 个 JS 测试套件（16 passed）+ 27 项 Rust 单元测试
```

```powershell
cargo test --offline --locked   # 27 passed
node --test tests/*.test.cjs    # 16 passed
```

历史调试验证记录见 [`DEBUG-VERIFICATION.md`](./DEBUG-VERIFICATION.md)。

</details>

---

## 已知限制与安全边界

- **本地目录依赖**：从源码编译时必须把 `edgetools-revkit2-rs` 放在同级目录；不想自行编译请直接下载 Releases 中的便携单 EXE。
- **动态调试安全策略**：工具**不会**自动安装或主动运行任何不可信样本。Win32 后端首次启动本地 PE 会弹出安全确认；WSL/GDB 后端需要系统已安装发行版 `Ubuntu` 与 `/usr/bin/nc`（且未在所有 WSL 环境完成自动化端到端回归）。
- **剥离入口识别**：继承上游核心引擎限制，极少数自定义混淆启动代码的剥离样本可能把 `mainCandidate` 标为 `entry_point`，可直接在左侧函数浏览器中按字符串引用定位。
- **协议性质**：`LicenseRef-PolyForm-NC-SA` 属于自定义源码可用协议，**并非 OSI 认证的开源许可证**。

---

## 许可协议

本项目采用 **`LicenseRef-PolyForm-NC-SA`**（完整条款见 [`LICENSE`](./LICENSE)），由未经修改的 **PolyForm Noncommercial License 1.0.0** 原文与「同协议强制开源（Share-Alike）」附加条款组成：

- **禁止商业用途**：仅限非商业用途（学习、研究、个人/教育/公益等）；任何商业使用须事先获得著作权人书面授权。
- **二开必须开源**：任何基于本项目的修改版、分支、衍生作品或对外提供的服务，若分发、发布或对外开放访问，必须整体继续采用本协议，并免费公开完整对应的源代码、构建脚本与版权声明。
- **商业授权与贡献**：如你有商业使用或合作需求，请在仓库提交 Issue 联系作者；提交外部 PR 前请留意后续可能补充的贡献者协议（CLA）说明。
