# gemini-page-cli

中文 | [English](README.en.md)

![version](https://img.shields.io/badge/version-v0.3.0-blue)
![platform](https://img.shields.io/badge/platform-Windows-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)
![tests](https://img.shields.io/badge/tests-295%20passed-brightgreen)

gemini–page–cli:为了满足大多数人对Gemini网页端的操作需求，该项目应运而生，它可以让你以操作终端的方式去使用网页端的Gemini，我也给它配备了一些功能来调用本地工具，现在，它可以如其它cli一样，在电脑里面为你工作了

## 特性

- **终端对话**：在终端里和网页版 Gemini 对话，不用一直开着浏览器窗口
- **文件附件**：把本地文件发给 Gemini 看，图片、视频都可以
- **本地工具**：Gemini 能调用本地工具，读文件、写文件、搜代码、跑命令、查网页
- **模型与额度**：切换模型、看额度、看会话记录，都有对应命令
- **静默浏览器**：专用浏览器后台静默运行，不抢前台、不闪窗口；终端关了浏览器跟着关，登录态保留
- **开箱即用**：包里带好默认工作区和专用浏览器数据目录，不用手动配置路径
- **多开隔离**：复制整个文件夹改名即可多开，每份工作区、登录态、端口独立
- **权限三档**：只读 / 标准 / advanced，切一次就记住
- **公网入口**：可选 Tailscale Funnel 或自有域名隧道，让网页端从外网连回本地工具
- **诚实报错**：撞限额、未登录、页面改版都停下来说明，不静默降级、不自动重试

## 架构

```mermaid
flowchart LR
    U[用户终端<br/>gemini-page-cli.exe] -->|ask / REPL| P[page-cli<br/>页面驱动]
    P -->|CDP 遥控| C[专用 Chrome<br/>已登录 Gemini 网页]
    C -->|自定义 MCP 连接器| G[本地网关<br/>gemini-gateway]
    G --> T[13 件本地工具<br/>文件 / 命令 / 网页]
    G -.可选公网入口.-> F[Tailscale Funnel<br/>或域名隧道]
    F -.-> C
```

三部分分工：

- `gemini-page-cli.exe`：主程序，双击进入对话，普通用户只点它
- `page-cli.exe`：底层页面驱动，负责发问、读回复、自检
- `gemini-gateway.exe`：本地网关，给 Gemini 网页端提供 MCP 工具

## 快速开始

### 前提

- Windows
- 已安装 Chrome 浏览器（本包不附带 Chrome 本体，需要你电脑上已经有）

### 步骤

1. 下载 zip 包，解压到任意文件夹（不要放在 Git 仓库里面）
2. 双击 `open-login-window.bat`，在弹出的专用 Chrome 窗口里手动登录 Gemini（软件绝不自动登录）
3. 登录完关掉该窗口
4. 双击 `gemini-page-cli.exe`，等六步自检走完：
   - `[1/6]` 配置与权限
   - `[2/6]` 专用 Chrome 启动（静默无窗口，任务栏无图标属正常）
   - `[3/6]` 本地网关启动
   - `[4/6]` 公网入口（默认 local，只在本机用不需要配）
   - `[5/6]` 自检（页面加载中会限时等待，最多 30 秒）
   - `[6/6]` ready，进入对话
5. 直接打字就是发问，`/doctor`、`/quota` 等斜杠命令看状态

包里已经带好默认工作区 `workspace/` 和专用浏览器数据目录 `chrome-profile/`，不用手动配置路径。

### 多开多个账号

默认配一份。想多开，就把整个文件夹复制一份改个名字，每份的工作区、登录态、端口都独立，互不干扰。

注意：只能复制全新未登录的包，不要复制已经登录配对过的文件夹。

### 后台常驻

双击是前台模式，终端关浏览器跟着关。想让浏览器和网关常驻后台（供网页端随时调用工具）：

```powershell
.\gemini-page-cli.exe --background
.\gemini-page-cli.exe stop
```

## 命令

| 命令 | 说明 |
|---|---|
| `gemini-page-cli.exe` | 双击或无参数启动，进入对话 |
| `ask "问题"` | 单次发问 |
| `ask --file <路径>` | 带本地文件发问，图片、视频都可以 |
| `ask --model <模型>` | 指定模型发问 |
| `ask --continue` | 继续上一段对话 |
| `model` | 查看 / 切换模型 |
| `quota` | 查看额度（页面不暴露数字时诚实显示 unknown） |
| `sessions` | 查看会话记录 |
| `logs` | 查看日志 |
| `doctor` | 全面自检 |
| `perms` | 查看 / 切换权限档 |
| `setup tailscale` | 配置 Tailscale Funnel 公网入口 |
| `setup domain` | 配置自有域名隧道入口 |
| `setup local` | 只在本机使用 |
| `pair` | 与 Gemini 网页端配对连接器 |
| `show-chrome` | 唤出专用 Chrome 窗口（登录用） |
| `hide-chrome` | 把专用 Chrome 收回静默后台 |
| `start` / `stop` / `status` | 后台常驻启停与状态 |

在解压后的包目录内开终端运行，命令带 `.\` 前缀，例如 `.\gemini-page-cli.exe show-chrome`。

## 本地工具（13 件）

Gemini 网页端经自定义 MCP 连接器调用，工具确认框由你本人点：

| 工具 | 说明 |
|---|---|
| `gateway_ping` | 网关探活 |
| `fs_read` | 读本地文件 |
| `fs_write` | 写本地文件 |
| `code_search` | 搜代码 |
| `command_run` | 跑本地命令 |
| `process_manage` | 管理本地进程 |
| `web_research` | 查网页资料 |
| `browser_read` | 读浏览器页面 |
| `browser_act` | 操作浏览器页面 |
| `ask_human` | 向用户提问确认 |
| `generate_image` | 图片生成（预留） |
| `dispatch_task` | 派发本地任务 |
| `task_board` | 任务看板 |

## 权限三档

控制 Gemini 能干什么，切一次就记住，不再动就一直保持：

| 档位 | 能看 | 能写文件 | 能跑命令 / 派活 |
|---|---|---|---|
| 只读（默认） | ✅ | ❌ | ❌ |
| 标准 | ✅ | ✅ | ❌ |
| advanced | ✅ | ✅ | ✅ |

默认只读，需要时再切。切到 advanced 会二次确认。权限文件损坏时会停下来报错，不会静默降级。

## 配置说明

- `workspace/`：默认工作区，Gemini 读写文件的范围
- `chrome-profile/`：专用浏览器数据目录，登录态存在这里，不要外传、不要复制已登录的
- `data/`：本实例的状态、配对、日志、端口记录
- 端口首次启动自动分配空闲端口并记住，多开不冲突
- 公网入口配置保存在本实例内，隧道冲突会明确报错，不静默共用

## 公网入口

想让 Gemini 网页端从外网连回你的电脑调用本地工具，可以配公网入口：

- Tailscale Funnel（推荐）
- 自有域名隧道

在包目录终端里运行 `.\gemini-page-cli.exe setup tailscale` 或 `setup domain` 按提示配。只在本机用不需要配。

## FAQ

**为什么启动后看不到浏览器窗口？**
专用 Chrome 默认完全无窗口静默启动，不闪、不抢前台，任务栏无图标属正常。需要登录时双击 `open-login-window.bat` 唤出。

**每次启动都要重新登录吗？**
不用。登录态保存在 `chrome-profile/`，登一次以后每次都是已登录。

**终端关了浏览器会怎样？**
双击前台模式下跟着关，登录态保留。后台常驻模式下不关，用 `stop` 停。

**能多开几个账号吗？**
能。复制全新未登录的整个文件夹改名，每份独立。不要复制已登录的文件夹。

**没有 Chrome 能用吗？**
不能。包里只有浏览器数据目录空壳，Chrome 本体要用你电脑已装的。Edge 等其它浏览器暂未适配，欢迎 fork 自己做。

**额度为什么显示 unknown？**
Gemini 页面不暴露剩余额度数字时诚实显示 unknown，不估算。

**自检第 5 步等很久？**
页面冷启动加载慢，自检会限时等待页面就绪（最多 30 秒），等完自动通过。

## 故障排查

| 现象 | 处理 |
|---|---|
| 双击后报未登录 | 双击 `open-login-window.bat` 手动登录，关窗口再双击主程序 |
| 图标显示乱码 | 多为代理断了字体域名，程序已自动直连绕过；仍乱码检查代理规则 |
| 放在 Git 仓库里被拒绝启动 | 移到仓库外的普通文件夹，这是防令牌误提交的防护 |
| 命令报找不到 | 在包目录内开终端，命令带 `.\` 前缀 |
| 页面改版后选择器失效 | 程序会明确报适配失效并停下，不静默降级；等更新或提 issue |
| 撞限额 / 出现验证 | 程序会停下来，不自动重试；等限额恢复或手动处理验证 |

详细自检：包目录终端运行 `.\page-cli.exe doctor`。

## 使用说明与红线

- 只用你自己的 Gemini 账号，登录全程手动，软件不抠会话、不导 cookie、不绕过限额
- 撞到限额或验证会停下来，不自动重试
- 工具调用的确认框由你本人点，不自动点允许
- 请遵守 Gemini 的服务条款，本项目不提供多账号批量、转售等用途

## 路线图

- [ ] 自检速度优化
- [ ] 更多浏览器内核适配（欢迎贡献）
- [ ] 图片生成工具接通
- [ ] 干净 Windows 环境全量实测

## 贡献

欢迎 issue 和 PR。改页面适配相关代码时，请说明 Gemini 页面当前结构与验证方式。提交前请跑通全部测试。

## 许可证

MIT

## 致谢

感谢所有试用、反馈和提建议的朋友。
</content>
</atem:invoke>
</atem:function_calls>