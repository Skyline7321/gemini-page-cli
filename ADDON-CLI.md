# 附加块 · CLI 功能清单

附加块是在基础网关配对、冻结 13 工具整链完成后的纯 CLI 功能扩展：不做图形界面，所有能力均提供一次性命令，并由交互 REPL 壳与 Windows 独立 exe 入口共享同一套实现。

## 命令清单与状态

> **独立包与源码安装命令前缀说明**：下表 `page-cli` / `gemini-gateway` 简写假设已激活源码安装虚拟环境（命令在系统 `PATH` 中）。使用 Windows 独立包时（exe 默认不在 `PATH` 中），请在**解压后的包目录内**打开终端，并在可执行文件名之前加 `.\`（如 `.\gemini-page-cli.exe show-chrome`、`.\page-cli.exe doctor`、`.\gemini-gateway.exe status`）；首次手动登录首选直接双击包目录里的 **`open-login-window.bat`**，无需开终端。

| 命令 | 做什么 | 状态 |
|---|---|---|
| `page-cli ask` | 发问并取回答；扩展 `--file`（读提示词正文）、`--attach`（多附件上传，预检不过整条不发）、`--model`（切档回读）、`--continue <尾段\|last>`（会话续接） | 已实现（2026-12-13） |
| `page-cli doctor` | 适配器、账号守卫（含加载等待重试）、网关、工具目录、额度可读性、模型徽标、附件限额、权限持久化、入口状态、配对状态、日志脱敏自检 | 已实现（2026-12-13） |
| `page-cli status` / `tools` / `perms` / `diff` | 只读状态（含额度、入口、权限、配对摘要）、工具目录、权限快照、工作区差异 | 已实现（2026-12-13） |
| `page-cli new` | 新开或复位对话（`--new-tab`、`--mode task\|chat`），尊重受保护对话红线 | 已实现（2026-12-13） |
| `page-cli model [tier\|keep]` | 只读查看或切换模型档位（具体标签与可用性以 Gemini 网页版页面为准；只读 `tiers[].available` 为 `true/false/null` 三态，别名未映射时 `verified=false`），切后回读徽标验证；旧对话锁定报 `model_locked` 且不点击、不发送 | 已实现（2026-12-13）；离线单测通过，在线切档待专用环境验收 |
| `page-cli quota` | 额度三档诚实呈现：只读解析当前页面 DOM 明确暴露的数字、命中限额提示显示限额事件、读不到显示「未知」；严禁估算 | 已实现（2026-12-13） |
| `page-cli sessions` | 列出最近对话（标题、URL 尾段、时间），过滤受保护对话，配合 `ask --continue` 恢复会话 | 已实现（2026-12-13） |
| `page-cli logs` / `gemini-gateway logs` | 只读日志尾随、过滤与脱敏导出（导出前二次敏感串扫描，命中拦截） | 已实现（2026-12-13） |
| `page-cli queue [--clear --confirm]` / `rollback` | 查看单飞队列状态、经人工确认短语清队或按任务快照回滚（取单飞锁，确认短语 `rollback <task_id> <snapshot_id>`） | 已实现（2026-12-13） |
| `page-cli repl` | 纯终端交互 REPL 壳（支持 `--profile`，需 TTY；裸 `page-cli` 仍只输出帮助），壳内动作均对应一次性命令 | 已实现（2026-12-13） |
| `gemini-page-cli.exe` | Windows onedir 独立包入口：内置 `./workspace`、`./chrome-profile`、`data/` 独立状态模板与同级登录脚本 `open-login-window.bat`，开箱即用；默认无参双击进入前台 REPL 模式（专用 Chrome 完全无窗口静默启动、不闪窗、任务栏无图标属正常；终端关闭自动干净停止本次启动的专用 Chrome 与本地网关，零残留，保留 profile 登录态）；在包目录终端支持通用后台常驻 `.\gemini-page-cli.exe --background` / `.\gemini-page-cli.exe start --background`、窗口唤出/收起 `.\gemini-page-cli.exe show-chrome` / `.\gemini-page-cli.exe hide-chrome` 与 `.\gemini-page-cli.exe stop`；常驻运行时双击明确复用且关终端不停后台；带其他参数透传一次性 `page-cli` 命令且不等待输入（需预装 Google Chrome，包不附带 Chrome 本体） | 已实现并完成静默启动、双击登录脚本、唤出/收起、双模式与多实例隔离冒烟；无 Python 干净虚拟机未实测 |
| `open-login-window.bat` | Windows 独立包根目录（与 `gemini-page-cli.exe` 同级）双击脚本：以自身所在目录（`%~dp0`）定位同级 `gemini-page-cli.exe` 执行 `show-chrome`，不依赖 `PATH` 与当前工作目录，复制文件夹改名多开仍指向自身副本；只唤出专用 Chrome 供手动登录（绝不自动登录），有明确执行反馈，失败时停住显示原因（`pause`）不秒关 | 已实现并完成隔离目录外置 cwd 双击冒烟（2026-12-14） |
| `gemini-gateway perms <readonly\|standard\|advanced>` | 持久化三档权限（`permissions.json` + `.bak`），重启/`init`/`setup`/`start` 不重置；`advanced` 逐项二次确认（`--yes` 仍打印风险并写审计）；支持 `--repair` | 已实现（2026-12-13） |
| `gemini-gateway pair [--check] [--force]` | 生成 120 秒一次性配对码（默认校验存在待审批授权请求）；`--check` 核验网关存活、有效 token 与 `gateway_ping` 真实工具回执 | 已实现（2026-12-13） |
| `gemini-gateway setup <tailscale\|domain\|local>` | 公网入口编排：检测、开启/启动受管隧道、回读真实公网基址、四探针验证、失败自动回滚到切换前入口、成功关闭旧入口 | 已实现（2026-12-13）；离线桩与回滚单测通过，**尚未在线公网实测**（块 7 网关曾于干净 tailnet 手动 Funnel 整链实测；`domain` 需本机安装并登录 `cloudflared` 且未在线实测） |
| `gemini-gateway start\|stop\|status\|show-chrome\|hide-chrome` | 依次拉起/复用（含专用 profile 与账号守卫校验）静默专用 Chrome → 本地网关 → 入口，支持 `--background` 显式常驻与 `--show-chrome` 唤出；`show-chrome` / `hide-chrome` 按需就地唤出或无痕收起专用 Chrome 窗口（未运行时 `show-chrome` 可见拉起）；`stop` 校验映射归属并优先经 CDP `Browser.close` 优雅停干净专用 Chrome 与网关（不删 profile） | 已实现（2026-12-14） |

## 功能要点

- **专用 Chrome 静默启动、命令唤出与双生命周期模式**：
  - 需本机预装 Google Chrome（发布包不附带 Chrome 本体；未安装时明确报 `chrome_not_found` 并给出安装或 `CHROME_PATH` 指引）。
  - **完全无动静启动**：专用 Chrome 默认以 `window_mode="hidden"`（Windows `STARTUPINFO` `SW_HIDE` + 正常屏幕内窗口几何 + 抗节流参数，非 `-32000,-32000` 离屏窗口且非 `HeadlessChrome` UA）静默启动，不闪窗、无可见窗口、任务栏无图标属正常现象；同时启动前自动探测本地系统代理对 Google 静态/图标字体域名的连通性，仅在代理断链且直连可达时自动旁路对应静态域名，避免图标字体乱码。
  - **双击脚本与命令唤出/收起**：首次未登录或排障时，**首选直接双击解压目录里的 `open-login-window.bat`**（自动按脚本目录定位同级 `gemini-page-cli.exe`，无需开终端、不依赖 `PATH`/cwd，失败时窗口停住显示原因不秒关）；备选命令可在解压后的包目录内打开终端运行 `.\gemini-page-cli.exe show-chrome`（或 `.\gemini-gateway.exe show-chrome` / `.\gemini-page-cli.exe start --show-chrome`；源码安装加入 `PATH` 后可省略 `.\` 与 `.exe`）将专用 Chrome 窗口唤出到前台（已运行时就地唤出不丢标签，未运行时可见拉起）；登录完成后直接关闭该窗口再重新双击 `gemini-page-cli.exe`，或在包目录终端运行 `.\gemini-page-cli.exe hide-chrome`（或 `.\gemini-gateway.exe hide-chrome`）无痕收起回静默后台。
  - **前台双击 REPL 模式（默认）**：终端退出（`/quit`、`/exit`、Ctrl+C、启动失败关闭或直接点窗口 `X`）时自动优雅关闭本次启动的专用 Chrome 与网关（配 Windows Job Object `KILL_ON_JOB_CLOSE` 兜底），零残留且保留 `chrome-profile` 登录态。
  - **通用后台常驻模式**：在解压后的包目录内打开终端运行 `.\gemini-page-cli.exe --background` / `.\gemini-page-cli.exe start --background` / `.\gemini-gateway.exe start --background`（源码安装加入 `PATH` 后可直接运行 `gemini-gateway start --background`），启动终端关闭不影响常驻；停止时在包目录终端运行 `.\gemini-page-cli.exe stop --yes` 或 `.\gemini-gateway.exe stop --yes` 一次停干净。
  - **互不串策略**：后台常驻运行时双击同一目录明确复用且关前台终端不停后台；前台 REPL 运行时拒绝 `--background` 冲突启动；多实例 A/B 完全隔离。
- **模型档位切换**：支持查看当前页面档位并在新对话切换；切后必须回读页面模型按钮徽标确认，若对不上则报 `adapter_broken` 停止；若账号不支持目标档位（出现升级提示）报 `model_unavailable`；旧对话直接报 `model_locked`（退出码 `3`）且不点击、不发送。
- **额度诚实呈现**：网页版暴露多少显示多少。实测当前 Gemini 网页版未在主页面 DOM 展示剩余额度数字，因此正常情况下显示 `unknown`（未知），触发页面限额提示时显示 `limit_reached`，绝不以本地计数估算。
- **提示词文件与附件上传严格分离**：
  - `ask --file <path>`：读取 UTF-8 文本文件作为提示词正文（与位置参数或 stdin 互斥）。
  - `ask --attach <path>`：可重复，支持图片、视频、音频、文档；先执行本地预检（文件存在、非 UNC/符号链接策略、去重、数量上限 10、单文件上限 100 MB、视频上限 2 GB、总大小本机保护上限、ZIP 内嵌文件检查与视频时长检查），再通过 CDP `DOM.setFileInputFiles` 上传并等待页面就绪。任一环节失败则清理页面草稿并中止，绝不降级为纯文本发送；日志只记录文件名、大小与哈希。
- **会话恢复与账号守卫等待**：`sessions` 列最近对话，`ask --continue <尾段|last>` 续问；受保护对话不列入且拒绝恢复。新建标签刚加载时账号守卫支持在配置窗口（`account.guard_retry_ms`）内短时重试，减少页面未渲染完导致的误拦。
- **权限持久化**：`permissions.json` 为 owner-only ACL 文件，只由 `gemini-gateway perms` 写入；损坏时停止启动，不静默回退。REPL 壳内 `/perms` 为只读视图，不提供改档。
- **配对时序守卫与日志脱敏**：默认要求存在待审批授权请求才签发配对码（显式 `--force` 可覆盖）；`pair --check` 只认库内有效 token 与 `gateway_ping` 真实回执。`logs --export` 导出前执行二次扫描，命中密钥、邮箱、配对码或对话正文标记即拦截导出。
- **REPL 壳边界**：支持 `/help`、`/status`、`/doctor`、`/new`、`/sessions`、`/list`、`/resume`、`/continue`、`/model`、`/quota`、`/attach`、`/perms`、`/tools`、`/diff`、`/logs`、`/queue`、`/rollback`、`/copy`、`/quit`、`/exit [--stop]`；不支持 `/setup`、`/pair`、`/start`、`/stop`、`/perms <mode>`，避免壳内误操作或敏感码落入输入历史。双击独立前台模式下退出壳自动关闭本次启动的 Chrome 与网关；`page-cli repl` 独立附着或复用后台常驻实例时，退出壳不停止后台服务。

## 设计不变项

- 工具面冻结 13 件，不因附加块新增第 14 件。
- `ask --json` 22 字段信封、退出码（`0/2/3/4/64/130`）、单飞锁、`UNKNOWN` 语义、stdout/stderr 纪律保持不变；新命令一律支持 `--json`。
- 裸 `page-cli` 仅输出帮助文本，不进入交互壳。
- 红线不变：不提取会话、不导出 cookie、不自动登录、不代点确认框、撞限额或验证立即停止；多开须复制全新解压包并各自独立端口/状态，不复制已登录或已配对的文件夹。
- 图标仅用于可执行包与快捷方式（含 16/24/32/48/64/128/256 多尺寸 `.ico`），不做 GUI 内嵌。
