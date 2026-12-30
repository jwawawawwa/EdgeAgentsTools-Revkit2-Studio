# RevKit2 Studio (`edgetools-revkit2-webui` v0.9.0)

专为 **CTFer 静态 + 动态逆向分析** 打造的零依赖本地 Web 工作台，直接复用同级目录的 **[EdgeAgentsTools-Revkit2](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2)** (`edgetools-revkit2-rs` v0.4.0) 核心引擎。**100% 离线运行、零 AI 联网调用、单 EXE 内嵌全部前端资源。**

- **预编译便携包下载**：[EdgeAgentsTools-Revkit2 Releases](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases)
- **许可协议**：[`LicenseRef-PolyForm-NC-SA`](./LICENSE) — 基于 **PolyForm Noncommercial License 1.0.0** 并附加同协议强制开源条款：**禁止任何商业用途**；**任何二开、修改版、分支或对外服务必须沿用本协议并免费公开完整源码**。

---

## 快速启动

工程需保持 `edgetools-revkit2-webui` 和 `edgetools-revkit2-rs` 为同级目录。

```powershell
# 方式 1：双击或命令行运行 re.bat（使用 target\release\edgetools-revkit2-webui.exe，缺失时自动编译）
.\re.bat
.\re.bat C:\path\to\sample.exe

# 方式 2：自行编译并运行
cargo build --release --locked
.\target\release\edgetools-revkit2-webui.exe [sample_file] [--port 7878] [--no-open]

# 方式 3：无头导出离线单页 HTML 报告
.\target\release\edgetools-revkit2-webui.exe --export-html C:\path\to\sample.exe .\report.html
```

- 默认绑定 `http://127.0.0.1:7878`。**未显式指定 `--port` 且 `7878` 被占用时**，自动顺延绑定 `7879..=7898` 并在终端打印实际地址，不再闪退。

---

## `v0.9.0` 重点更新

- **自动解码线索接入（Base64 / `Base64+XOR` / Hex / ROT13 / 单字节 XOR）**：顶部命中条与总览线索卡同步展示引擎 `highlights.decodedStrings` 与 `xorDecoded`，支持一键复制。
- **纯暗色 `custom-graphite` 界面与 4K 比例缩放**：锁定深色高对比主题，克制暖金 `#f5c84c` 标记 FLAG/命中入口，底部状态栏一键切换 **标准 `16px` / 舒适 `18px` / 大字 `20px`**（记忆于 `localStorage`）；侧栏支持 `\` 折叠为图标轨。
- **函数工作区与书签体系**：
  - 汇编区新增函数起始分隔头（`.dis-fn-sep`）、结束/填充行虚线分隔与弱化显示；
  - 函数工作区顶部工具栏精简分组（`+1B`/`+2B`、`紧凑`/`专注` 分段按钮），降低换行概率；
  - 侧栏「书签」空态常显、支持双向一键切换与高亮，Notes 笔记页新增「已收藏书签」表格（跳转 + 删除）。
- **结构化反编译器升级 (`src/decompile.rs`)**：
  - 按函数边界截断反编译输入，消除相邻函数局部变量串台；
  - 识别并剔除 `call + 花字节 + add [rsp/esp], imm; ret` 反反汇编跳板假调用；
  - 循环出口优先取循环头非循环边，修复前缀校验循环后半段丢失问题；
  - 刷出纯赋值汇合分支挂起的寄存器赋值，折叠 `if/else` 返回分支并去除冗余 `rax = X;`；
  - 支持 `div`/`idiv`/`mul`（`mulhi`）提升、修正移位与索引优先级、反转静态地址基址/下标顺序（如 `"receipt"[v2 % v5]`）；
  - 补充常用 Linux x86_64 CTF syscall 命名（`ptrace` 4 参、`prctl`、`execve`、`getpid`、`lseek`、`brk`、`uname`、`stat`、`fstat`、`nanosleep`）。
- **剥离二进制函数列表修正**：函数归属段按**目标地址**判定、过滤反反汇编跳板目标并估算函数大小。
- **启动与仓库规范**：`re.bat` 统一指向 `target\release`，补齐 `.gitignore` 与 `LICENSE`。

---

## 核心功能概览

- **语义高亮与速查对照表（`?`）**：覆盖汇编、伪代码（`F`）、CFG SVG、实时调试汇编、函数/字符串表与 Hex 查看器；单击任意 Token 全局高亮出现位置，双击函数跳入；内置颜色语义、快捷键、可搜索 ASCII 与 ABI/条件跳转/加密魔数速查弹窗。
- **函数工作区（四视图 + 双向同步）**：`分屏 V`（汇编 + 伪代码点击双向同步滚动）| `汇编 A` | `交互式 CFG Space`（滚轮缩放/拖动平移）| `伪代码 F`（高亮与重命名局部变量、块折叠）；顶部支持调用图、取数检查器（Hex/大小端整数/浮点/UTF-8/UTF-16/Python bytes/C 数组复制）与 `+1B`/`+2B` 重同步解码。
- **全量函数枚举与解题导航**：左侧常驻可拖拽调宽的函数浏览器（支持剥离 PE/ELF 兜底扫描、过滤/搜索）；总览「解题线索」按引用函数/内容/地址筛选，点击直达引用指令。
- **双后端动态调试（独立「动态调试」Tab）**：
  - **原生 Win32 后端**：直接启动本机 PE（x64 / WoW64 32位，首次弹安全确认）或按 PID 附加；支持软件断点、单步步入/步过、运行至光标、寄存器/内存读写与固定对比、交互式 stdin/stdout/stderr 控制台。
  - **WSL / 远程 GDB Backend**：纯 Rust GDB Remote (RSP) 客户端，支持「等待 WSL」与「Ubuntu 内直连」（需发行版 `Ubuntu` 及 `/usr/bin/nc`）；不自动安装或运行任何样本。
  - **静态/动态断点联动**：在总览、工作区、伪代码、CFG 与函数列表预设断点，启动/重启样本自动重应用；`Shift+F2` 打开断点管理器。
- **项目持久化、Hex 与非破坏性 Patch**：按文件 `SHA-256` 自动保存重命名、注释、书签、Writeup 笔记与 Patch 至 `.rkproj.json`（支持导入/导出）；解密台内置单字节/循环 XOR、RC4、TEA/XTEA/XXTEA、魔改 Base64、ROT13 与 Python 脚本生成；Patch 不改原文件，可导出 `.patched` 或直接调试 Patch 版。
- **模糊跳转（`Ctrl+K` / `g`）**：跨全部函数、书签、字符串与视图快速检索跳转。

---

## 快捷键（支持全局直达）

| 类别 | 按键 | 作用 |
| :--- | :--- | :--- |
| 视图直达 | `1` – `8` | 总览 / 函数工作区 / 动态调试 / 函数列表 / 字符串 / 加密与导入 / Hex·解密·Patch / 笔记 |
| 视图直达 | `D` / `H` | 直达动态调试 / Hex·解密台（若已选中 VA 自动带上） |
| 视图直达 | `Shift+S` / `Shift+F` / `Shift+C` / `Shift+H` / `Shift+N` | 字符串搜索 / 侧栏函数搜索 / 加密与导入 / Hex / 笔记编辑 |
| 功能直达 | `F` / `Space` / `A` / `V` | 直达或切换 **伪代码 / CFG 图 / 汇编 / 分屏**（避开 `F5` 刷新冲突） |
| 功能直达 | `M` / `X` / `N` / `;` / `\` | 主函数 / 查 Xrefs / 重命名 / 添加注释 / 折叠或展开侧栏 |
| 导航与面板 | `[` / `]` 或 `Alt+←/→`、`g` / `Ctrl+K`、`/`、`?`、`Esc` | 后退前进 / 模糊跳转 / 过滤 / 速查弹窗 / 关闭弹窗或返回 |
| 动态调试 | `F2` / `b`、`F7`/`s`、`F8`/`o`、`F9`/`c`、`p`、`r`、`Shift+F2` | 断点 / 步入 / 步过 / 继续 / 暂停 / 运行至光标 / 断点面板 |

---

## 测试与开发

```powershell
cargo test --offline --locked
node --test tests/*.test.cjs
```

- 后端与反编译器：`src/main.rs`、`src/decompile.rs`、`src/callgraph.rs`、`src/ctf_crypto.rs`、`src/project.rs`、`src/inspector.rs`、`src/debugger.rs`、`src/dbg_win32.rs`、`src/dbg_gdb.rs`、`src/gdb_transport.rs`
- 内嵌前端：`src/ui.html`、`src/navigation.js`、`src/workspace.js`、`src/experience.js`、`src/breakpoints.js`
- 历史调试实测记录见 [`DEBUG-VERIFICATION.md`](./DEBUG-VERIFICATION.md)。

---

## 许可协议

本项目采用 **`LicenseRef-PolyForm-NC-SA`**（见 [LICENSE](./LICENSE)）：基于 **PolyForm Noncommercial License 1.0.0** 原文并附加同协议强制开源条款：
- **禁止商用**：仅限非商业用途；任何商业使用须事先获得作者书面授权。
- **二开必须开源**：任何修改版、分支、衍生作品或对外提供的服务，必须继续整体采用本协议，并免费公开完整对应的源代码、构建脚本与版权声明。
