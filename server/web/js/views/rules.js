import { escapeHtml } from "../../markdown.js";
import { apiFetch, handleApiError } from "../api.js";
import { els, state } from "../state.js";
import { severityBadge, showBanner } from "../ui.js";
import { syncAlertRuleOptions } from "./telemetry.js";

const RULE_TEMPLATES = {
  match_web: `id: custom-web-admin-probe
title: Phát hiện truy cập đường dẫn quản trị nhạy cảm (Nginx/Apache)
level: high
enabled: true
description: Cảnh báo khi phát hiện yêu cầu HTTP nhắm vào /secret-admin hoặc /.env từ IP bên ngoài.
author: SOC Analyst
tags:
  - attack.t1190
  - custom.web
selection:
  event.dataset|in:
    - nginx.access
    - apache.access
  url.original|icontains:
    - /secret-admin
    - /.env
    - /wp-config
filter:
  source.ip|cidr:
    - 127.0.0.0/8
    - 10.0.0.0/8
detection:
  type: match
`,
  event_count_win: `id: custom-win-rdp-bruteforce
title: Windows Security 4625 Brute Force (Custom)
level: high
enabled: true
description: Phát hiện >= 5 lần đăng nhập Windows thất bại trong 3 phút từ cùng 1 IP.
author: SOC Analyst
tags:
  - attack.t1110
  - windows.security
cooldown: 5m
selection:
  event.dataset: windows.security
  winlog.event_id: 4625
filter:
  source.ip|cidr:
    - 127.0.0.0/8
detection:
  type: event_count
  group_by:
    - source.ip
  timespan: 3m
  condition:
    gte: 5
`,
  value_count_fw: `id: custom-fw-port-sweep
title: Phát hiện quét nhiều cổng Firewall (Custom)
level: medium
enabled: true
description: Cảnh báo khi IP nguồn bị UFW/iptables chặn >= 10 cổng đích khác nhau trong 2 phút.
author: SOC Analyst
tags:
  - attack.t1046
  - linux.firewall
cooldown: 5m
selection:
  event.dataset: linux.firewall
  event.action: firewall_block
detection:
  type: value_count
  group_by:
    - source.ip
  timespan: 2m
  condition:
    field: destination.port
    gte: 10
`,
  sequence_auth: `id: custom-win-bruteforce-success
title: Windows Brute Force rồi đăng nhập thành công
level: critical
enabled: true
description: Chuỗi 3 lần 4625 thất bại theo sau bởi 1 lần 4624 thành công từ cùng IP.
author: SOC Analyst
tags:
  - attack.t1110
  - windows.security
cooldown: 15m
detection:
  type: sequence
  group_by:
    - source.ip
  timespan: 10m
  steps:
    - selection:
        event.dataset: windows.security
        winlog.event_id: 4625
      min_count: 3
    - selection:
        event.dataset: windows.security
        winlog.event_id: 4624
      min_count: 1
`,
};

const SANDBOX_SAMPLES = {
  winevent: `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2026-11-24T10:00:01.000000Z"/><EventRecordID>9001</EventRecordID><Channel>Security</Channel><Computer>WIN-DC01</Computer></System><EventData><Data Name="TargetUserName">Administrator</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">203.0.113.88</Data><Data Name="IpPort">54001</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID><TimeCreated SystemTime="2026-11-24T10:00:05.000000Z"/><EventRecordID>9002</EventRecordID><Channel>Microsoft-Windows-PowerShell/Operational</Channel><Computer>WIN-DC01</Computer></System><EventData><Data Name="ScriptBlockText">powershell.exe -NoP -EncodedCommand SQBFAFgA</Data></EventData></Event>`,
  nginx: `198.51.100.66 - - [24/Nov/2026:10:00:01 +0000] "GET /api/item?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 200 512 "-" "sqlmap/1.7"
198.51.100.66 - - [24/Nov/2026:10:00:02 +0000] "GET /secret-admin/.env HTTP/1.1" 404 153 "-" "curl/8.0"`,
  firewall: `Nov 24 10:00:01 fw-01 kernel: [1200.1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.200 DST=10.0.0.10 PROTO=TCP SPT=44001 DPT=22 SYN
Nov 24 10:00:02 fw-01 kernel: [1200.2] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.200 DST=10.0.0.10 PROTO=TCP SPT=44002 DPT=80 SYN
Nov 24 10:00:03 fw-01 kernel: [1200.3] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.200 DST=10.0.0.10 PROTO=TCP SPT=44003 DPT=443 SYN`,
  auth: `Nov 24 10:00:01 web-01 sshd[1001]: Failed password for root from 203.0.113.77 port 50111 ssh2
Nov 24 10:00:02 web-01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash`,
  apache: `198.51.100.44 - - [24/Nov/2026:10:00:01 +0000] "GET /../../etc/passwd HTTP/1.1" 404 432 "-" "curl/7.81.0"`,
  audit: `type=USER_CMD msg=audit(1795400000.100:101): pid=1234 uid=1000 auid=1000 ses=1 msg='cwd="/home/ubuntu" cmd=636174202f6574632f736861646f77 terminal=pts/0 res=success'`,
  syslog: `Nov 24 10:00:01 web-01 systemd[1]: Failed to start database.service`,
};

const ECS_FIELD_OPTIONS = [
  "event.dataset",
  "event.action",
  "event.outcome",
  "source.ip",
  "destination.ip",
  "destination.port",
  "user.name",
  "process.name",
  "process.args",
  "url.original",
  "http.request.method",
  "http.response.status_code",
  "winlog.event_id",
  "winlog.channel",
  "host.name",
  "message",
];

const OP_OPTIONS = [
  { val: "eq", label: "bằng (=)" },
  { val: "icontains", label: "chứa (icontains)" },
  { val: "contains", label: "chứa phân biệt hoa thường" },
  { val: "ire", label: "regex (ire)" },
  { val: "in", label: "trong danh sách (in)" },
  { val: "cidr", label: "dải mạng (cidr)" },
  { val: "startswith", label: "bắt đầu bằng" },
  { val: "endswith", label: "kết thúc bằng" },
  { val: "gte", label: ">=" },
  { val: "lte", label: "<=" },
  { val: "exists", label: "tồn tại (true/false)" },
];

function createBuilderRow(container, { field = "event.dataset", op = "eq", value = "" } = {}) {
  const row = document.createElement("div");
  row.className = "builder-row";
  const fieldOpts = ECS_FIELD_OPTIONS.map(
    (f) => `<option value="${f}" ${f === field ? "selected" : ""}>${f}</option>`
  ).join("");
  const opOpts = OP_OPTIONS.map(
    (o) => `<option value="${o.val}" ${o.val === op ? "selected" : ""}>${o.label}</option>`
  ).join("");

  row.innerHTML = `
    <select class="rb-row-field mono">${fieldOpts}</select>
    <select class="rb-row-op">${opOpts}</select>
    <input type="text" class="rb-row-val mono" placeholder="Giá trị (nhiều giá trị ngăn cách dấu ,)" value="${escapeHtml(value)}" />
    <button type="button" class="btn btn-ghost btn-sm rb-row-del" title="Xóa dòng">×</button>
  `;
  row.querySelector(".rb-row-del").addEventListener("click", () => row.remove());
  container.appendChild(row);
}

function yamlScalar(val) {
  const trimmed = String(val).trim();
  if (trimmed === "true" || trimmed === "false") return trimmed;
  if (/^-?\d+$/.test(trimmed)) return trimmed;
  if (/[:#\[\]{},&*!?|>'"%@`]/.test(trimmed) || trimmed.includes(" ")) {
    return JSON.stringify(trimmed);
  }
  return trimmed;
}

function serializeConditionRows(rowsEl, indent = "  ") {
  const lines = [];
  rowsEl.querySelectorAll(".builder-row").forEach((row) => {
    const field = row.querySelector(".rb-row-field")?.value?.trim();
    const op = row.querySelector(".rb-row-op")?.value?.trim();
    const rawVal = row.querySelector(".rb-row-val")?.value?.trim();
    if (!field || !rawVal) return;
    const key = op && op !== "eq" ? `${field}|${op}` : field;
    const isList = (op === "in" || op === "cidr" || op === "icontains" || op === "contains") && rawVal.includes(",");
    if (isList) {
      lines.push(`${indent}${key}:`);
      rawVal
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .forEach((item) => lines.push(`${indent}  - ${yamlScalar(item)}`));
    } else {
      lines.push(`${indent}${key}: ${yamlScalar(rawVal)}`);
    }
  });
  return lines;
}

function buildYamlFromForm() {
  const id = (els.rbId.value.trim() || "custom-rule-01").toLowerCase().replace(/[^a-z0-9_-]/g, "-");
  const title = els.rbTitle.value.trim() || "Custom Detection Rule";
  const level = els.rbLevel.value || "high";
  const type = els.rbType.value || "match";
  const desc = els.rbDesc.value.trim();
  const tags = els.rbTags.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const lines = [`id: ${id}`, `title: ${yamlScalar(title)}`, `level: ${level}`, `enabled: true`];
  if (desc) lines.push(`description: ${yamlScalar(desc)}`);
  lines.push(`author: SOC Analyst`);
  if (tags.length) {
    lines.push("tags:");
    tags.forEach((t) => lines.push(`  - ${t}`));
  }
  if (type !== "match" && els.rbCooldown.value.trim()) {
    lines.push(`cooldown: ${els.rbCooldown.value.trim()}`);
  }

  const selLines = serializeConditionRows(els.rbCondRows, "  ");
  lines.push("selection:");
  if (selLines.length) {
    lines.push(...selLines);
  } else {
    lines.push("  event.dataset: nginx.access");
  }

  const filterLines = serializeConditionRows(els.rbFilterRows, "  ");
  if (filterLines.length) {
    lines.push("filter:");
    lines.push(...filterLines);
  }

  lines.push("detection:");
  lines.push(`  type: ${type}`);
  if (type !== "match") {
    const groups = els.rbGroupBy.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    lines.push("  group_by:");
    (groups.length ? groups : ["source.ip"]).forEach((g) => lines.push(`    - ${g}`));
    lines.push(`  timespan: ${els.rbTimespan.value.trim() || "5m"}`);
    lines.push("  condition:");
    if (type === "value_count") {
      lines.push(`    field: ${els.rbVcField.value.trim() || "destination.port"}`);
    }
    lines.push(`    gte: ${Math.max(1, Number(els.rbThreshold.value) || 5)}`);
  }

  return lines.join("\n") + "\n";
}

function updateBuilderStatefulVisibility() {
  const type = els.rbType.value;
  els.rbStatefulRow.classList.toggle("hidden", type === "match");
  els.rbVcFieldWrap.classList.toggle("hidden", type !== "value_count");
}

function populateFormFromRule(rule) {
  const spec = rule?.spec || {};
  els.rbId.value = rule?.id || "";
  els.rbTitle.value = rule?.title || "";
  els.rbLevel.value = rule?.level || "high";
  const detType = rule?.type || "match";
  els.rbType.value = detType === "sequence" ? "match" : detType;
  els.rbTags.value = (rule?.tags || []).join(", ");
  els.rbDesc.value = rule?.description || "";
  els.rbGroupBy.value = (spec.detection?.group_by || ["source.ip"]).join(", ");
  els.rbTimespan.value = spec.detection?.timespan || "5m";
  els.rbCooldown.value = rule?.cooldown || "10m";
  els.rbThreshold.value = String(spec.detection?.condition?.gte || 5);
  els.rbVcField.value = spec.detection?.condition?.field || "destination.port";
  updateBuilderStatefulVisibility();

  els.rbCondRows.innerHTML = "";
  const sel = spec.selection || {};
  const entries = Object.entries(sel);
  if (entries.length) {
    entries.forEach(([rawKey, val]) => {
      const [field, op] = rawKey.includes("|") ? rawKey.split("|", 2) : [rawKey, "eq"];
      const valStr = Array.isArray(val) ? val.join(", ") : String(val);
      createBuilderRow(els.rbCondRows, { field, op, value: valStr });
    });
  } else {
    createBuilderRow(els.rbCondRows, { field: "event.dataset", op: "eq", value: "nginx.access" });
  }

  els.rbFilterRows.innerHTML = "";
  const flt = spec.filter;
  const fltObj = Array.isArray(flt) ? flt[0] || {} : flt || {};
  Object.entries(fltObj).forEach(([rawKey, val]) => {
    const [field, op] = rawKey.includes("|") ? rawKey.split("|", 2) : [rawKey, "eq"];
    const valStr = Array.isArray(val) ? val.join(", ") : String(val);
    createBuilderRow(els.rbFilterRows, { field, op, value: valStr });
  });
}

function setEditorMode(mode) {
  state.ruleEditorMode = mode;
  els.ruleModeBtns.forEach((btn) => btn.classList.toggle("active", btn.dataset.mode === mode));
  els.ruleFormBuilder.classList.toggle("hidden", mode !== "builder");
  els.ruleYamlWrap.classList.toggle("hidden", mode !== "yaml");
}

function setSandboxMode(mode) {
  state.sandboxMode = mode;
  els.sandboxModeBtns.forEach((btn) => btn.classList.toggle("active", btn.dataset.smode === mode));
  els.sandboxRawWrap.classList.toggle("hidden", mode !== "raw");
  els.sandboxDbWrap.classList.toggle("hidden", mode !== "db");
}

export function selectRule(ruleId) {
  state.selectedRuleId = ruleId;
  const rule = state.rules.find((r) => r.id === ruleId) || null;
  renderRulesList();

  if (!rule) {
    els.ruleEditorHeading.textContent = "Tạo Detection Rule Mới";
    els.ruleEditorSub.textContent = "Nhập YAML trực tiếp hoặc dùng Form Builder rồi kiểm thử Sandbox trước khi lưu";
    els.ruleEditorStatus.textContent = "Chế độ tạo mới (POST /api/v1/rules)";
    els.ruleYamlTextarea.value = RULE_TEMPLATES.match_web;
    els.ruleDeleteBtn.classList.add("hidden");
    populateFormFromRule(null);
    return;
  }

  els.ruleEditorHeading.textContent = `${rule.id} — ${rule.title}`;
  els.ruleEditorSub.textContent = `${rule.is_builtin ? "Built-in Rule" : "Custom Rule"} • File: ${rule.file_name} • Kiểu: ${rule.type}`;
  els.ruleEditorStatus.textContent = `Đang chỉnh sửa '${rule.id}' (PUT /api/v1/rules/${rule.id})`;
  els.ruleYamlTextarea.value = rule.raw_yaml;
  els.ruleDeleteBtn.classList.toggle("hidden", rule.is_builtin);
  populateFormFromRule(rule);
}

export function renderRulesList() {
  const q = (els.rulesSearchInput?.value || "").trim().toLowerCase();
  const lvl = els.rulesFilterLevel?.value || "";

  const filtered = state.rules.filter((r) => {
    if (lvl && r.level !== lvl) return false;
    if (!q) return true;
    return (
      r.id.toLowerCase().includes(q) ||
      r.title.toLowerCase().includes(q) ||
      (r.tags || []).some((t) => t.toLowerCase().includes(q))
    );
  });

  const enabledCount = state.rules.filter((r) => r.enabled).length;
  els.navBadgeRules.textContent = String(enabledCount);
  els.rulesCountLabel.textContent = `${filtered.length}/${state.rules.length}`;

  if (!filtered.length) {
    els.rulesList.innerHTML = '<div class="empty-placeholder">Không có rule nào khớp bộ lọc.</div>';
    return;
  }

  els.rulesList.innerHTML = filtered
    .map(
      (r) => `
      <div class="rule-item ${r.id === state.selectedRuleId ? "active" : ""} ${r.enabled ? "" : "rule-disabled"}" data-rule-id="${escapeHtml(r.id)}">
        <div class="rule-item-top">
          <div class="rule-item-badges">
            ${severityBadge(r.level)}
            <span class="chip">${escapeHtml(r.type)}</span>
            <span class="chip ${r.is_builtin ? "" : "chip-custom"}">${r.is_builtin ? "Built-in" : "Custom"}</span>
          </div>
          <label class="switch-mini" title="${r.enabled ? "Đang bật" : "Đang tắt"}">
            <input type="checkbox" class="rule-toggle-chk" data-rule-id="${escapeHtml(r.id)}" ${r.enabled ? "checked" : ""} />
            <span class="switch-mini-track"></span>
          </label>
        </div>
        <div class="rule-item-id mono">${escapeHtml(r.id)}</div>
        <div class="rule-item-title">${escapeHtml(r.title)}</div>
        ${
          (r.tags || []).length
            ? `<div class="rule-item-tags">${r.tags.slice(0, 3).map((t) => `<span class="tag-pill">${escapeHtml(t)}</span>`).join("")}</div>`
            : ""
        }
      </div>
    `
    )
    .join("");

  els.rulesList.querySelectorAll(".rule-item").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (e.target.closest(".switch-mini")) return;
      selectRule(el.dataset.ruleId);
    });
  });

  els.rulesList.querySelectorAll(".rule-toggle-chk").forEach((chk) => {
    chk.addEventListener("change", async (e) => {
      const ruleId = e.target.dataset.ruleId;
      const nextEnabled = e.target.checked;
      try {
        await apiFetch(`/api/v1/rules/${encodeURIComponent(ruleId)}/toggle`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: nextEnabled }),
        });
        showBanner(`Đã ${nextEnabled ? "BẬT" : "TẮT"} rule '${ruleId}' và Hot-Reload Engine.`, "info");
        await loadRules({ preserveSelection: true });
      } catch (err) {
        e.target.checked = !nextEnabled;
        handleApiError(err);
      }
    });
  });
}

export async function loadRules({ preserveSelection = true } = {}) {
  if (!state.token) return;
  const rules = await apiFetch("/api/v1/rules");
  state.rules = rules;
  syncAlertRuleOptions(rules);
  renderRulesList();

  if (preserveSelection && state.selectedRuleId && rules.some((r) => r.id === state.selectedRuleId)) {
    selectRule(state.selectedRuleId);
  } else if (rules.length && state.selectedRuleId === null && !els.ruleYamlTextarea.value.trim()) {
    selectRule(rules[0].id);
  }
}

async function saveCurrentRule() {
  if (state.ruleEditorMode === "builder") {
    els.ruleYamlTextarea.value = buildYamlFromForm();
  }
  const rawYaml = els.ruleYamlTextarea.value.trim();
  if (!rawYaml) {
    showBanner("Nội dung YAML không được để trống.", "error");
    return;
  }

  try {
    let saved;
    if (state.selectedRuleId) {
      saved = await apiFetch(`/api/v1/rules/${encodeURIComponent(state.selectedRuleId)}`, {
        method: "PUT",
        body: JSON.stringify({ raw_yaml: rawYaml }),
      });
      showBanner(`Đã cập nhật & Hot-Reload rule '${saved.id}' thành công!`, "info");
    } else {
      saved = await apiFetch("/api/v1/rules", {
        method: "POST",
        body: JSON.stringify({ raw_yaml: rawYaml }),
      });
      showBanner(`Đã tạo mới & Hot-Reload rule '${saved.id}' thành công!`, "info");
    }
    state.selectedRuleId = saved.id;
    await loadRules({ preserveSelection: true });
    setEditorMode("yaml");
  } catch (err) {
    handleApiError(err);
  }
}

async function deleteCurrentRule() {
  const id = state.selectedRuleId;
  if (!id) return;
  if (!window.confirm(`Bạn có chắc muốn xóa custom rule '${id}' không?`)) return;
  try {
    await apiFetch(`/api/v1/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
    showBanner(`Đã xóa rule '${id}' và Hot-Reload Engine.`, "info");
    state.selectedRuleId = null;
    await loadRules({ preserveSelection: false });
    if (state.rules.length) selectRule(state.rules[0].id);
    else selectRule(null);
  } catch (err) {
    handleApiError(err);
  }
}

async function runSandboxTest(useDb) {
  if (state.ruleEditorMode === "builder") {
    els.ruleYamlTextarea.value = buildYamlFromForm();
  }
  const rawYaml = els.ruleYamlTextarea.value.trim();
  if (!rawYaml) {
    showBanner("Vui lòng nhập nội dung Rule YAML trước khi chạy thử.", "error");
    return;
  }

  const payload = useDb
    ? {
        raw_yaml: rawYaml,
        test_against_db: true,
        dataset: els.sandboxDbDataset.value || null,
        limit: Number(els.sandboxDbLimit.value) || 500,
      }
    : {
        raw_yaml: rawYaml,
        test_against_db: false,
        log_type: els.sandboxLogType.value,
        raw_lines: els.sandboxRawLines.value.split(/\r?\n/).filter((l) => l.trim()),
      };

  if (!useDb && payload.raw_lines.length === 0) {
    showBanner("Hãy dán ít nhất 1 dòng log mẫu hoặc bấm 'Điền log mẫu nhanh'.", "info");
    return;
  }

  els.sandboxResult.innerHTML = '<div class="empty-placeholder">Đang chạy mô phỏng Rule trên Sandbox...</div>';
  try {
    const res = await apiFetch("/api/v1/rules/test", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    renderSandboxResult(res);
  } catch (err) {
    els.sandboxResult.innerHTML = `<div class="sandbox-err">Lỗi kiểm thử Rule: ${escapeHtml(err.message)}</div>`;
  }
}

function renderSandboxResult(res) {
  const alertsHtml = res.alerts?.length
    ? `
      <div class="sandbox-alerts-list">
        ${res.alerts
          .map(
            (a) => `
          <div class="sandbox-alert-card">
            <div class="sandbox-alert-top">
              ${severityBadge(a.level)}
              <strong class="mono">${escapeHtml(a.rule_id)}</strong>
              <span>${escapeHtml(a.title || "")}</span>
              <span class="chip">${a.event_count} events</span>
            </div>
            <div class="mono" style="font-size:12px;color:var(--text-muted);margin-top:4px;">
              group_key: ${escapeHtml(JSON.stringify(a.group_key || {}))}
            </div>
          </div>
        `
          )
          .join("")}
      </div>
    `
    : `<div class="panel-hint" style="padding:8px 0;">Chưa có Alert mô phỏng nào được kích hoạt (khớp ${res.matched_event_count} sự kiện đơn lẻ).</div>`;

  const sampleJson = res.sample_events?.length
    ? `<details class="sandbox-details"><summary>Xem JSON ECS đã chuẩn hóa (${res.sample_events.length} mẫu đầu)</summary><pre class="code-block">${escapeHtml(JSON.stringify(res.sample_events.slice(0, 5), null, 2))}</pre></details>`
    : "";

  els.sandboxResult.innerHTML = `
    <div class="sandbox-summary-bar">
      <span class="chip">Đã test: <strong>${res.total_events_tested}</strong> events</span>
      <span class="chip">Parse OK: <strong>${res.parsed_ok}</strong></span>
      <span class="chip">Unparsed: <strong>${res.unparsed}</strong></span>
      <span class="chip">Khớp điều kiện: <strong>${res.matched_event_count}</strong></span>
      <span class="chip ${res.alerts.length ? "chip-alert-hit" : ""}">Alert nổ: <strong>${res.alerts.length}</strong></span>
    </div>
    ${alertsHtml}
    ${sampleJson}
  `;
}

export function bindRuleStudioEvents() {
  els.rulesSearchInput.addEventListener("input", renderRulesList);
  els.rulesFilterLevel.addEventListener("change", renderRulesList);

  els.rulesNewBtn.addEventListener("click", () => {
    selectRule(null);
    setEditorMode("builder");
  });

  els.rulesReloadBtn.addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/rules/reload", { method: "POST" });
      showBanner(`Hot-Reload hoàn tất: đã nạp ${res.rule_count} rules vào Engine.`, "info");
      await loadRules({ preserveSelection: true });
    } catch (err) {
      handleApiError(err);
    }
  });

  els.ruleModeBtns.forEach((btn) => {
    btn.addEventListener("click", () => setEditorMode(btn.dataset.mode));
  });

  els.sandboxModeBtns.forEach((btn) => {
    btn.addEventListener("click", () => setSandboxMode(btn.dataset.smode));
  });

  els.ruleTemplateSelect.addEventListener("change", (e) => {
    const key = e.target.value;
    if (key && RULE_TEMPLATES[key]) {
      state.selectedRuleId = null;
      renderRulesList();
      els.ruleEditorHeading.textContent = "Tạo Rule mới từ Template";
      els.ruleEditorStatus.textContent = "Chế độ tạo mới (chỉnh sửa rồi bấm Lưu & Hot-Reload)";
      els.ruleYamlTextarea.value = RULE_TEMPLATES[key];
      els.ruleDeleteBtn.classList.add("hidden");
      setEditorMode("yaml");
    }
    e.target.value = "";
  });

  els.rbType.addEventListener("change", updateBuilderStatefulVisibility);
  els.rbAddCondBtn.addEventListener("click", () => createBuilderRow(els.rbCondRows));
  els.rbAddFilterBtn.addEventListener("click", () =>
    createBuilderRow(els.rbFilterRows, { field: "source.ip", op: "cidr", value: "10.0.0.0/8" })
  );
  els.rbSyncYamlBtn.addEventListener("click", () => {
    els.ruleYamlTextarea.value = buildYamlFromForm();
    setEditorMode("yaml");
    showBanner("Đã sinh YAML từ Form Builder. Bạn có thể chạy thử Sandbox hoặc bấm Lưu & Hot-Reload.", "info");
  });

  els.ruleSaveBtn.addEventListener("click", saveCurrentRule);
  els.ruleDeleteBtn.addEventListener("click", deleteCurrentRule);

  els.sandboxFillSampleBtn.addEventListener("click", () => {
    const lt = els.sandboxLogType.value;
    els.sandboxRawLines.value = SANDBOX_SAMPLES[lt] || SANDBOX_SAMPLES.auth;
  });
  els.sandboxRunBtn.addEventListener("click", () => runSandboxTest(false));
  els.sandboxRunDbBtn.addEventListener("click", () => runSandboxTest(true));

  // Initialize one default builder row
  createBuilderRow(els.rbCondRows, { field: "event.dataset", op: "eq", value: "nginx.access" });
}
