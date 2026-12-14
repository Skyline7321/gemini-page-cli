# Tailscale Funnel 发布路径说明

发布版网关的公网入口默认走 Tailscale Funnel，不要求用户购买域名或拥有公网 IP。本文写清前提、自动与手动配置步骤、安全含义与四探针自查方法。

> **实测状态（区分网关整链与自动编排命令）：**
> - **网关整链（已公网实测，2026-12-13）**：在使用默认官方 DERP（Tailscale 全球中继网络）的干净 tailnet 上，网关只读档已通过手动 Tailscale Funnel 完成四探针、配对与真实工具调用整链验证。注意：仅保留自建 DERP 的 tailnet 无法建立 Funnel 公网跳，须使用默认官方 DERP。请按文末四探针自查，任一探针不通过时不要配对。
> - **附加块 `gemini-gateway setup tailscale` / `setup domain` 命令（尚未在线公网实测）**：已完成分步检测、映射归属校验、四探针与回滚离线桩单测；因测试机 443 端口已有其他活跃 Funnel 且未安装 `cloudflared`，尚未在线改写 Funnel 规则或实测真实域名隧道。

## 原理

网关只监听本机 `127.0.0.1:8790`。Funnel 将公网 HTTPS 流量转发至本机端口：

```text
Gemini 网页版
   │  https://<machine>.<tailnet>.ts.net/mcp
   ▼
Tailscale Funnel 入口（官方 DERP 区）
   │  加密隧道
   ▼
本机 tailscaled ──► 127.0.0.1:8790（gemini-gateway）
```

命令 `tailscale funnel --bg 8790` 的参数是本机目标端口，公网监听默认 443（并非将 8790 直接暴露到公网）；Funnel 公网端口仅允许 `443` / `8443` / `10000`。

## 前提

- Tailscale 客户端 ≥ 1.38.3，已登录你自己的 tailnet。
- tailnet 已开启 MagicDNS。
- 管理后台 DNS 页已开启 HTTPS Certificates。注意：开启 HTTPS 证书会把机器名写入公开证书透明日志，请勿在机器名中使用敏感信息。
- 策略文件给节点授予 `funnel` 属性，例如：

  ```json
  "nodeAttrs": [{"target": ["autogroup:member"], "attr": ["funnel"]}]
  ```

- 组网使用默认官方 DERP。若 tailnet 配置了仅自建 DERP（如 `OmitDefaultRegions` 策略），Funnel 公网大概率不通，请先恢复默认 DERP。

## 推荐方式：使用 `gemini-gateway setup tailscale`

> **独立包写法提示**：下文 `gemini-gateway ...` 示例假设你已激活源码虚拟环境（`gemini-gateway` 在系统 `PATH` 中）。若使用 Windows 独立包（默认不在 `PATH` 中），请先在**解压后的包目录内**打开终端，并将 `gemini-gateway` 改写为 `.\gemini-gateway.exe`（例如 `.\gemini-gateway.exe setup tailscale`、`.\gemini-gateway.exe status`、`.\gemini-gateway.exe pair`）。

附加块提供一条命令完成检测、开启、回读真实基址与四探针验证，任一步失败自动回滚到切换前入口：

```powershell
gemini-gateway setup tailscale
```

查看当前入口与服务状态：

```powershell
gemini-gateway status
```

切回纯本机模式并关闭公网入口：

```powershell
gemini-gateway setup local
```

## 手动步骤（参考）

1. 启动网关并确认本机健康：`curl http://127.0.0.1:8790/health` 返回 JSON 含 `"ok": true`。
2. 开启 Funnel：

   ```text
   tailscale funnel --bg 8790
   ```

3. 回读真实公网地址（不要手工拼接）：

   ```text
   tailscale funnel status
   ```

   记下 `https://<machine>.<tailnet>.ts.net`，MCP 连接器地址为其后加 `/mcp`。
4. 使用该基址设置网关 `--public-url` 并重启网关（未配 `--public-url` 时，发现元数据不会返回 200 且公网 `/mcp` 会被 Host 校验拒绝）。
5. 跑完四探针（见下节）后再到 Gemini 网页版配对。
6. 配对顺序：先在 Gemini「自定义 MCP 连接器」新增应用、填 `https://<machine>.<tailnet>.ts.net/mcp`、client ID / secret 留空并进入授权页，再运行 `gemini-gateway pair` 生成 120 秒一次性配对码；批准时只点击 `Allow once`，绝不点击 `Always allow`。完成后运行 `gemini-gateway pair --check` 核验。

手动关闭入口：`tailscale funnel --https=443 off`。关闭后公网连接器立即不可用，本机服务不受影响。

## 四探针（配对前自查）

从公网侧逐条验证（不要仅在本机回环验证）：

| 探针 | 请求 | 期望 |
|---|---|---|
| 健康 | `GET /health` | 200，正文仅为 `{"ok":true}` |
| OAuth 发现 | `GET /.well-known/oauth-authorization-server`（及受保护资源元数据） | 200，`issuer` / `resource` 与 Funnel 基址一致 |
| 未认证拦截 | 无令牌 `POST /mcp` | 401 |
| 控制面不外露 | `GET /ui`、`/v1/*` 等控制路径 | 全部 404 |

任一探针不符即停止排查，不要配对。常见原因：未安装或未登录 Tailscale、MagicDNS 未开启、HTTPS 证书未开启、节点缺少 `funnel` 属性、443 端口已被其他规则占用、仅配置自建 DERP、网关未以真实 `--public-url` 重启。

## 安全含义

- Funnel 是真公网入口，并非仅 tailnet 内可见。防线是网关自身的 OAuth 2.1、120 秒一次性配对码与持久化权限门（默认禁止主令牌经公网访问 `/mcp` 或审批授权页）。发布版默认只读档，写与执行开关按需逐项开启。
- 经 Funnel 转发的请求在本机侧表现为回环来源，DCR 限流与配对失败锁定在公网入口下为全局共享配额。
- 机器名会进入公开证书透明日志，地址本身不是秘密。
- 不用时运行 `gemini-gateway setup local` 或 `gemini-gateway stop` 关闭入口。

## 替代入口：自有域名隧道

如拥有自有域名并已安装、登录 `cloudflared` 且创建隧道，可使用 `gemini-gateway setup domain --hostname <域名> --tunnel-name <隧道名>`（该命令会启动受管 `cloudflared tunnel run` 进程并执行四探针与回滚；尚未在线实测，需本机已有 `cloudflared` 环境），或手动将隧道指向 `127.0.0.1:8790`。其余流程（`--public-url`、四探针、配对顺序）完全一致。同一时刻只启用一条公网入口。

## 多实例入口限制

- Windows 独立包每份文件夹各自保存 `data/gateway/entry.json` 与独立的本机网关端口。
- 单台机器上 Tailscale Funnel 仅支持 `443`、`8443`、`10000` 三个公网端口，同一端口不能被多个实例共用；多实例并行需要各自指定不同的 `--https-port`（最多 3 份并发），或仅为主实例开启 Funnel、其余实例保持 `local` 模式。
- 使用 `cloudflared` 自有域名隧道时，同一域名/隧道不可由多份实例同时复用，每份并行实例须配置独立的域名与独立隧道名。启动时若检测到端口或域名已被其他实例占用，会明确报错停止，不会静默覆盖或共用。

## 常见坑

- 登录 Tailscale 遇 403 `session expired`：更换身份提供商重试。
- Funnel 未在管理后台启用时运行开启命令会阻塞：先按提示链接在管理台开启 HTTPS 证书与 Funnel 策略，再重跑；`gemini-gateway setup tailscale` 对该命令设置了超时保护，不会无限挂死。
