"""Embedded local-only Web Console HTML renderer (Block 7-7d, Task 2).

Security & redline invariants (CON-R1..CON-R10):
- Zero external resources (no CDN, no external CSS/JS/fonts/images); 100% inline HTML/CSS/JS.
- Read-only display of /health, /v1/catalog, /v1/perms, /v1/processes, /v1/audit (10s polling).
- Emergency stop requires an explicit two-step confirmation dialog and uses a single-purpose
  ephemeral emergency-stop token (NEVER embeds or exposes the gateway master_token).
- All API data rendered strictly via textContent / DOM nodes (zero untrusted innerHTML).
"""
from __future__ import annotations

import json

CONSOLE_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def render_console_html(*, emergency_action_token: str, console_path_prefix: str = "/ui") -> str:
    """Render the self-contained local Web Console HTML document."""
    js_token = json.dumps(emergency_action_token)
    js_prefix = json.dumps(console_path_prefix)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gemini Page Gateway — Local Console</title>
<style>
  :root {{
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #0b1220;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
    --accent: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding-bottom: 16px;
    margin-bottom: 18px;
    border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 20px; font-weight: 600; }}
  .subtitle {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
  .toolbar {{ display: flex; align-items: center; gap: 10px; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    font-family: var(--mono);
  }}
  .badge-ok {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .badge-warn {{ background: rgba(245, 158, 11, 0.16); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }}
  .badge-danger {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); }}
  .badge-info {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.4); }}
  button {{
    cursor: pointer;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--text);
    padding: 7px 13px;
    font-size: 13px;
    font-weight: 500;
  }}
  button:hover {{ border-color: var(--accent); }}
  .btn-danger {{
    background: #991b1b;
    border-color: #ef4444;
    color: #fff;
    font-weight: 600;
  }}
  .btn-danger:hover {{ background: #b91c1c; border-color: #f87171; }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
    gap: 16px;
    margin-bottom: 16px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    overflow: hidden;
  }}
  .card-full {{ grid-column: 1 / -1; }}
  .card h2 {{
    margin: 0 0 10px 0;
    font-size: 15px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }}
  .kv-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 10px;
  }}
  .kv {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
  }}
  .kv-label {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kv-val {{ font-family: var(--mono); font-size: 13px; margin-top: 2px; word-break: break-all; }}
  .table-wrap {{ overflow-x: auto; max-height: 360px; overflow-y: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--panel); }}
  td code {{ font-family: var(--mono); font-size: 12px; }}
  .audit-controls {{ display: flex; gap: 8px; align-items: center; margin-bottom: 8px; flex-wrap: wrap; }}
  input[type="text"] {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text);
    padding: 6px 10px;
    font-size: 13px;
    font-family: var(--mono);
  }}
  .banner {{
    display: none;
    padding: 10px 14px;
    border-radius: 8px;
    margin-bottom: 14px;
    font-size: 13px;
  }}
  .banner.show {{ display: block; }}
  .banner-ok {{ background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.45); color: #bbf7d0; }}
  .banner-err {{ background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.5); color: #fecaca; }}
  .modal-backdrop {{
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.78);
    align-items: center;
    justify-content: center;
    z-index: 100;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal {{
    background: var(--panel);
    border: 1px solid #ef4444;
    border-radius: 10px;
    padding: 18px 20px;
    max-width: 440px;
    width: 92%;
  }}
  .modal h3 {{ margin: 0 0 8px 0; color: #fca5a5; }}
  .modal p {{ margin: 0 0 14px 0; color: var(--text); font-size: 13px; }}
  .modal-actions {{ display: flex; justify-content: flex-end; gap: 10px; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
</style>
</head>
<body>
  <header>
    <div>
      <h1>Gemini Page Gateway — 本地只读控制台</h1>
      <div class="subtitle">仅限 127.0.0.1 本机访问 · 无外部资源依赖 · 每 10 秒自动轮询刷新</div>
    </div>
    <div class="toolbar">
      <span id="last-refresh" class="muted">等待刷新...</span>
      <button id="btn-refresh" type="button">立即刷新</button>
      <button id="btn-emergency" class="btn-danger" type="button">紧急急停 (Emergency Stop)</button>
    </div>
  </header>

  <div id="status-banner" class="banner" role="status" aria-live="polite"></div>

  <div class="grid">
    <section class="card" id="sec-overview">
      <h2>状态概览 <span id="badge-health" class="badge badge-info">LOADING</span></h2>
      <div id="overview-grid" class="kv-grid"></div>
    </section>

    <section class="card" id="sec-perms">
      <h2>权限策略 <span id="badge-mode" class="badge badge-info">-</span></h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>策略项</th><th>当前值</th></tr></thead>
          <tbody id="perms-body"></tbody>
        </table>
      </div>
    </section>

    <section class="card card-full" id="sec-tools">
      <h2>工具面 <span id="badge-tools" class="badge badge-info">0 / 13</span></h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>工具名</th><th>权限级别</th><th>Mutating</th><th>确认策略</th><th>说明</th></tr>
          </thead>
          <tbody id="tools-body"></tbody>
        </table>
      </div>
    </section>

    <section class="card card-full" id="sec-processes">
      <h2>进程状态 <span id="badge-procs" class="badge badge-info">0 running</span></h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Process ID</th><th>命令</th><th>状态</th><th>TTL (s)</th><th>运行时间 (s)</th></tr>
          </thead>
          <tbody id="procs-body"></tbody>
        </table>
      </div>
    </section>

    <section class="card card-full" id="sec-audit">
      <h2>审计日志（最近 100 条） <span id="badge-audit" class="badge badge-info">0</span></h2>
      <div class="audit-controls">
        <input id="audit-type-filter" type="text" placeholder="按事件类型过滤，如 control / tool.receipt">
        <button id="btn-audit-filter" type="button">筛选</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>时间 (UTC)</th><th>事件</th><th>状态</th><th>主体</th><th>摘要</th></tr>
          </thead>
          <tbody id="audit-body"></tbody>
        </table>
      </div>
    </section>
  </div>

  <div id="emergency-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="em-title">
    <div class="modal">
      <h3 id="em-title">确认执行紧急急停？</h3>
      <p>此操作将立即暂停所有写入（持久化 write_paused.flag）并强制终止全部受管后台进程树。确认继续？</p>
      <div class="modal-actions">
        <button id="btn-em-cancel" type="button">取消</button>
        <button id="btn-em-confirm" class="btn-danger" type="button">确认急停</button>
      </div>
    </div>
  </div>

<script>
(function() {{
  "use strict";
  const EMERGENCY_TOKEN = {js_token};
  const CONSOLE_PREFIX = {js_prefix};
  const POLL_MS = 10000;

  const $ = (id) => document.getElementById(id);

  function showBanner(msg, isError) {{
    const el = $("status-banner");
    el.textContent = msg;
    el.className = "banner show " + (isError ? "banner-err" : "banner-ok");
  }}

  function clearNode(node) {{
    while (node.firstChild) {{
      node.removeChild(node.firstChild);
    }}
  }}

  function makeBadge(text, cls) {{
    const sp = document.createElement("span");
    sp.className = "badge " + cls;
    sp.textContent = String(text);
    return sp;
  }}

  function makeCell(content, isCode) {{
    const td = document.createElement("td");
    if (content instanceof Node) {{
      td.appendChild(content);
    }} else if (isCode) {{
      const code = document.createElement("code");
      code.textContent = String(content);
      td.appendChild(code);
    }} else {{
      td.textContent = String(content);
    }}
    return td;
  }}

  async function fetchJson(url) {{
    const resp = await fetch(url, {{
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: {{ "Accept": "application/json" }}
    }});
    if (!resp.ok) {{
      throw new Error(url + " -> HTTP " + resp.status);
    }}
    return await resp.json();
  }}

  function formatUptime(sec) {{
    if (typeof sec !== "number" || !isFinite(sec)) return "-";
    const s = Math.max(0, Math.floor(sec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    return h + "h " + m + "m " + r + "s";
  }}

  function renderHealth(data) {{
    const grid = $("overview-grid");
    clearNode(grid);
    const badge = $("badge-health");
    badge.textContent = data.ok ? "HEALTHY" : "ERROR";
    badge.className = "badge " + (data.ok ? "badge-ok" : "badge-danger");

    const items = [
      ["Gateway 版本", data.version || "-"],
      ["运行时间", formatUptime(data.uptime_s)],
      ["绑定地址", (data.bind || "127.0.0.1") + ":" + (data.port || "-")],
      ["只读模式", data.read_only ? "read_only=true" : "read_only=false"],
      ["写入暂停", data.write_paused ? "PAUSED" : "active"],
      ["工具数量", String(data.tool_count ?? "-")],
      ["执行中工具", String(data.in_flight_count ?? 0)],
      ["控制台挂载", CONSOLE_PREFIX + "/console"]
    ];
    for (const [label, val] of items) {{
      const box = document.createElement("div");
      box.className = "kv";
      const k = document.createElement("div");
      k.className = "kv-label";
      k.textContent = label;
      const v = document.createElement("div");
      v.className = "kv-val";
      v.textContent = val;
      box.appendChild(k);
      box.appendChild(v);
      grid.appendChild(box);
    }}
  }}

  function renderPerms(data) {{
    const tbody = $("perms-body");
    clearNode(tbody);
    const policy = (data && data.policy) || {{}};
    const modeBadge = $("badge-mode");
    modeBadge.textContent = policy.mode || "-";
    modeBadge.className = "badge " + (policy.mode === "read_only" ? "badge-ok" : "badge-warn");

    const rows = [
      ["read_only", String(Boolean(policy.read_only ?? (policy.mode === "read_only")))],
      ["write_pause", String(Boolean(policy.write_pause))],
      ["allow_exec", String(Boolean(policy.allow_exec))],
      ["allow_browser_write", String(Boolean(policy.allow_browser_write))],
      ["allow_dispatch", String(Boolean(policy.allow_dispatch))],
      ["browser_allowed_domains", (policy.browser_allowed_domains || []).join(", ") || "(empty / fail-closed)"],
      ["browser_cdp_port", policy.browser_cdp_port != null ? String(policy.browser_cdp_port) : "(unset)"],
      ["browser_expected_profile_bound", String(Boolean(policy.browser_expected_profile_bound))],
      ["web_fetch_allowed_domains", (policy.web_fetch_allowed_domains || []).join(", ") || "(empty / fail-closed)"],
      ["searxng_configured", String(Boolean(policy.searxng_configured))],
      ["workspace_configured", String(Boolean(policy.workspace_configured))],
      ["always_allow_offered", String(Boolean(policy.always_allow_offered))]
    ];
    for (const [k, v] of rows) {{
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(k, true));
      tr.appendChild(makeCell(v, true));
      tbody.appendChild(tr);
    }}
  }}

  function renderCatalog(data) {{
    const tbody = $("tools-body");
    clearNode(tbody);
    const tools = (data && data.tools) || [];
    $("badge-tools").textContent = tools.length + " / " + (data.max_tools || 13);
    for (const t of tools) {{
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(t.name || "", true));
      tr.appendChild(makeCell(makeBadge(t.permission_level || "-", t.mutating ? "badge-warn" : "badge-info")));
      tr.appendChild(makeCell(makeBadge(t.mutating ? "mutating" : "read-only", t.mutating ? "badge-danger" : "badge-ok")));
      tr.appendChild(makeCell(t.confirmation || "-", true));
      tr.appendChild(makeCell(t.title || t.description || "", false));
      tbody.appendChild(tr);
    }}
  }}

  function renderProcesses(data) {{
    const tbody = $("procs-body");
    clearNode(tbody);
    const procs = (data && data.processes) || [];
    const running = (data && data.running_count) || 0;
    const badge = $("badge-procs");
    badge.textContent = running + " running / " + procs.length + " total";
    badge.className = "badge " + (running > 0 ? "badge-warn" : "badge-ok");
    if (procs.length === 0) {{
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "当前无受管后台进程";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }}
    for (const p of procs) {{
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(p.process_id || "-", true));
      tr.appendChild(makeCell(p.program || (Array.isArray(p.argv) ? p.argv.join(" ") : "-"), true));
      tr.appendChild(makeCell(makeBadge(p.state || p.status || "-", p.running ? "badge-warn" : "badge-info")));
      tr.appendChild(makeCell(p.ttl_s != null ? String(p.ttl_s) : "-", true));
      tr.appendChild(makeCell(p.elapsed_s != null ? String(p.elapsed_s) : "-", true));
      tbody.appendChild(tr);
    }}
  }}

  function renderAudit(data) {{
    const tbody = $("audit-body");
    clearNode(tbody);
    const events = (data && data.events) || [];
    $("badge-audit").textContent = events.length + " / " + (data.total ?? events.length);
    if (events.length === 0) {{
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "暂无匹配的审计事件";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }}
    for (const ev of events) {{
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(ev.ts || "-", true));
      tr.appendChild(makeCell(ev.event || "-", true));
      tr.appendChild(makeCell(makeBadge(ev.ok ? "ok" : "fail", ev.ok ? "badge-ok" : "badge-danger")));
      tr.appendChild(makeCell(ev.actor || "-", true));
      const detailStr = ev.detail ? JSON.stringify(ev.detail) : "";
      tr.appendChild(makeCell(detailStr.slice(0, 220), true));
      tbody.appendChild(tr);
    }}
  }}

  async function refreshAll() {{
    const typeFilter = ($("audit-type-filter").value || "").trim();
    const auditUrl = "/v1/audit?limit=100" + (typeFilter ? "&type=" + encodeURIComponent(typeFilter) : "");
    try {{
      const [health, perms, catalog, procs, audit] = await Promise.all([
        fetchJson("/health"),
        fetchJson("/v1/perms"),
        fetchJson("/v1/catalog"),
        fetchJson("/v1/processes"),
        fetchJson(auditUrl)
      ]);
      renderHealth(health);
      renderPerms(perms);
      renderCatalog(catalog);
      renderProcesses(procs);
      renderAudit(audit);
      $("last-refresh").textContent = "最近刷新: " + new Date().toLocaleTimeString();
    }} catch (err) {{
      showBanner("刷新失败: " + (err && err.message ? err.message : String(err)), true);
    }}
  }}

  async function triggerEmergencyStop() {{
    const modal = $("emergency-modal");
    modal.classList.remove("open");
    try {{
      const resp = await fetch("/v1/control/emergency-stop", {{
        method: "POST",
        credentials: "same-origin",
        headers: {{
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-Console-Emergency-Token": EMERGENCY_TOKEN
        }},
        body: JSON.stringify({{ confirm: "EMERGENCY_STOP" }})
      }});
      const body = await resp.json().catch(() => ({{}}));
      if (!resp.ok) {{
        showBanner("急停失败 (HTTP " + resp.status + "): " + (body.error || "unknown"), true);
        return;
      }}
      showBanner(
        "急停已生效：写入已暂停 (write_paused=true)，已终止受管进程数=" + (body.killed_count ?? 0),
        false
      );
      await refreshAll();
    }} catch (err) {{
      showBanner("急停请求异常: " + (err && err.message ? err.message : String(err)), true);
    }}
  }}

  $("btn-refresh").addEventListener("click", refreshAll);
  $("btn-audit-filter").addEventListener("click", refreshAll);
  $("audit-type-filter").addEventListener("keydown", function(e) {{
    if (e.key === "Enter") refreshAll();
  }});
  $("btn-emergency").addEventListener("click", function() {{
    $("emergency-modal").classList.add("open");
  }});
  $("btn-em-cancel").addEventListener("click", function() {{
    $("emergency-modal").classList.remove("open");
  }});
  $("btn-em-confirm").addEventListener("click", triggerEmergencyStop);

  refreshAll();
  setInterval(refreshAll, POLL_MS);
}})();
</script>
</body>
</html>
"""
