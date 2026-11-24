import { useEffect, useMemo, useState } from "react";
import { Play, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { socApi } from "../api/client";
import { SeverityPill } from "../components/ui/Badges";
import type { AlertLevel, RuleSummary, RuleTestResponse } from "../types/soc";

interface Props {
  token: string;
  rules: RuleSummary[];
  onRefreshRules: () => Promise<void>;
  onNotify: (msg: string, type?: "info" | "error") => void;
}

interface CondRow {
  field: string;
  op: string;
  val: string;
}

const TEMPLATES: Record<string, string> = {
  web: `id: custom-web-admin-probe
title: Truy cập đường dẫn quản trị nhạy cảm
level: high
enabled: true
tags:
  - attack.t1190
selection:
  event.dataset|in:
    - nginx.access
    - apache.access
  url.original|icontains:
    - /secret-admin
    - /.env
filter:
  source.ip|cidr:
    - 127.0.0.0/8
detection:
  type: match
`,
  win4625: `id: custom-win-rdp-bruteforce
title: Windows Security 4625 Brute Force
level: high
enabled: true
tags:
  - attack.t1110
cooldown: 5m
selection:
  event.dataset: windows.security
  winlog.event_id: 4625
detection:
  type: event_count
  group_by:
    - source.ip
  timespan: 3m
  condition:
    gte: 5
`,
  fwscan: `id: custom-fw-port-sweep
title: Rà quét cổng Firewall (UFW)
level: medium
enabled: true
tags:
  - attack.t1046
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
};

const SAMPLES: Record<string, string> = {
  winevent: `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2026-11-24T10:00:01Z"/><EventRecordID>9001</EventRecordID><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">Administrator</Data><Data Name="IpAddress">203.0.113.88</Data></EventData></Event>`,
  nginx: `198.51.100.66 - - [24/Nov/2026:10:00:01 +0000] "GET /secret-admin/.env HTTP/1.1" 404 153 "-" "curl/8.0"`,
  firewall: `Nov 24 10:00:01 fw-01 kernel: [1200.1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.200 DST=10.0.0.10 PROTO=TCP SPT=44001 DPT=22 SYN`,
  auth: `Nov 24 10:00:01 web-01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash`,
  apache: `198.51.100.44 - - [24/Nov/2026:10:00:01 +0000] "GET /../../etc/passwd HTTP/1.1" 404 432 "-" "curl/7.81.0"`,
};

const ECS_FIELDS = [
  "event.dataset",
  "event.action",
  "source.ip",
  "destination.port",
  "user.name",
  "process.args",
  "url.original",
  "http.response.status_code",
  "winlog.event_id",
];

function yamlScalar(v: string): string {
  const s = v.trim();
  if (s === "true" || s === "false" || /^-?\d+$/.test(s)) return s;
  if (/[:#[\]{},&*!?|>'"%@` ]/.test(s)) return JSON.stringify(s);
  return s;
}

export function RulesPage({ token, rules, onRefreshRules, onNotify }: Props) {
  const [search, setSearch] = useState("");
  const [levelFilter, setLevelFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(rules[0]?.id ?? null);
  const [editorMode, setEditorMode] = useState<"yaml" | "builder">("yaml");
  const [yamlText, setYamlText] = useState(rules[0]?.raw_yaml || TEMPLATES.web);

  // Builder state
  const [rbId, setRbId] = useState("custom-rule-01");
  const [rbTitle, setRbTitle] = useState("Luật phát hiện tùy chỉnh");
  const [rbLevel, setRbLevel] = useState<AlertLevel>("high");
  const [rbType, setRbType] = useState<"match" | "event_count" | "value_count">("match");
  const [rbGroupBy, setRbGroupBy] = useState("source.ip");
  const [rbTimespan, setRbTimespan] = useState("5m");
  const [rbThreshold, setRbThreshold] = useState("5");
  const [rbVcField, setRbVcField] = useState("destination.port");
  const [condRows, setCondRows] = useState<CondRow[]>([
    { field: "event.dataset", op: "eq", val: "nginx.access" },
    { field: "url.original", op: "icontains", val: "/secret-admin" },
  ]);

  // Sandbox state
  const [sbMode, setSbMode] = useState<"raw" | "db">("raw");
  const [sbLogType, setSbLogType] = useState("nginx");
  const [sbLines, setSbLines] = useState(SAMPLES.nginx);
  const [sbDataset, setSbDataset] = useState("");
  const [sbResult, setSbResult] = useState<RuleTestResponse | null>(null);
  const [sbLoading, setSbLoading] = useState(false);

  const selectedRule = useMemo(
    () => rules.find((r) => r.id === selectedId) || null,
    [rules, selectedId]
  );

  useEffect(() => {
    if (selectedRule) {
      setYamlText(selectedRule.raw_yaml);
    }
  }, [selectedRule?.id]);

  const filteredRules = useMemo(
    () =>
      rules.filter((r) => {
        if (levelFilter && r.level !== levelFilter) return false;
        if (!search.trim()) return true;
        const q = search.toLowerCase();
        return r.id.toLowerCase().includes(q) || r.title.toLowerCase().includes(q);
      }),
    [rules, search, levelFilter]
  );

  const buildYamlFromBuilder = () => {
    const cleanId = rbId.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "-") || "custom-rule-01";
    const lines = [
      `id: ${cleanId}`,
      `title: ${yamlScalar(rbTitle || "Custom Rule")}`,
      `level: ${rbLevel}`,
      `enabled: true`,
      `selection:`,
    ];
    condRows.forEach((r) => {
      if (!r.field || !r.val.trim()) return;
      const key = r.op === "eq" ? r.field : `${r.field}|${r.op}`;
      lines.push(`  ${key}: ${yamlScalar(r.val)}`);
    });
    lines.push("detection:", `  type: ${rbType}`);
    if (rbType !== "match") {
      lines.push("  group_by:", `    - ${rbGroupBy.trim() || "source.ip"}`);
      lines.push(`  timespan: ${rbTimespan.trim() || "5m"}`);
      lines.push("  condition:");
      if (rbType === "value_count") lines.push(`    field: ${rbVcField.trim() || "destination.port"}`);
      lines.push(`    gte: ${Math.max(1, Number(rbThreshold) || 5)}`);
    }
    return lines.join("\n") + "\n";
  };

  const handleSave = async () => {
    const payload = editorMode === "builder" ? buildYamlFromBuilder() : yamlText;
    if (editorMode === "builder") {
      setYamlText(payload);
      setEditorMode("yaml");
    }
    try {
      const saved = selectedRule
        ? await socApi.updateRule(token, selectedRule.id, payload)
        : await socApi.createRule(token, payload);
      setSelectedId(saved.id);
      await onRefreshRules();
      onNotify(`Đã lưu & Hot-Reload '${saved.id}'`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "Lỗi lưu Rule", "error");
    }
  };

  const handleToggle = async (r: RuleSummary) => {
    try {
      await socApi.toggleRule(token, r.id, !r.enabled);
      await onRefreshRules();
      onNotify(`${!r.enabled ? "Bật" : "Tắt"} '${r.id}'`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "Lỗi bật/tắt", "error");
    }
  };

  const handleDelete = async () => {
    if (!selectedRule || selectedRule.is_builtin) return;
    if (!window.confirm(`Xóa custom rule '${selectedRule.id}'?`)) return;
    try {
      await socApi.deleteRule(token, selectedRule.id);
      setSelectedId(null);
      setYamlText(TEMPLATES.web);
      await onRefreshRules();
      onNotify(`Đã xóa '${selectedRule.id}'`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "Lỗi xóa Rule", "error");
    }
  };

  const handleRunSandbox = async () => {
    const draft = editorMode === "builder" ? buildYamlFromBuilder() : yamlText;
    setSbLoading(true);
    try {
      const body =
        sbMode === "db"
          ? { raw_yaml: draft, test_against_db: true, dataset: sbDataset || null, limit: 500 }
          : {
              raw_yaml: draft,
              test_against_db: false,
              log_type: sbLogType,
              raw_lines: sbLines.split(/\r?\n/).filter((l) => l.trim()),
            };
      const res = await socApi.testRule(token, body);
      setSbResult(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "Lỗi Sandbox", "error");
    } finally {
      setSbLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left Catalog */}
      <aside className="v-card flex max-h-[calc(100vh-185px)] flex-col p-4 lg:col-span-4">
        <div className="mb-3 flex items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Tìm Rule..."
            className="w-full rounded-full border border-slate-200 bg-slate-50 px-3.5 py-1.5 text-xs focus:border-teal-400 focus:bg-white focus:outline-none"
          />
          <select
            value={levelFilter}
            onChange={(e) => setLevelFilter(e.target.value)}
            className="rounded-full border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-600"
          >
            <option value="">Mức</option>
            <option value="critical">Crit</option>
            <option value="high">High</option>
            <option value="medium">Med</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="mb-3 flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setSelectedId(null);
              setYamlText(TEMPLATES.web);
              setEditorMode("builder");
            }}
            className="v-pill-active inline-flex flex-1 items-center justify-center gap-1 rounded-full py-1.5 text-xs font-bold"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Tạo Rule</span>
          </button>
          <button
            type="button"
            onClick={async () => {
              try {
                const res = await socApi.reloadRules(token);
                await onRefreshRules();
                onNotify(`Hot-Reload: ${res.rule_count} rules`, "info");
              } catch (err) {
                onNotify(err instanceof Error ? err.message : "Lỗi Reload", "error");
              }
            }}
            className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-teal-300"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Reload</span>
          </button>
        </div>

        <div className="flex-1 space-y-2 overflow-y-auto pr-1">
          {filteredRules.map((r) => (
            <div
              key={r.id}
              onClick={() => {
                setSelectedId(r.id);
                setYamlText(r.raw_yaml);
                setEditorMode("yaml");
              }}
              className={`cursor-pointer rounded-2xl border p-3 transition ${
                selectedId === r.id
                  ? "border-teal-400 bg-teal-50/60"
                  : "border-slate-100 bg-slate-50/70 hover:bg-white"
              } ${r.enabled ? "" : "opacity-55"}`}
            >
              <div className="mb-1 flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <SeverityPill level={r.level} />
                  <span className="rounded-full bg-white px-2 py-0.5 font-mono text-[10.5px] text-slate-500">
                    {r.type}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    handleToggle(r);
                  }}
                  aria-label="Toggle rule"
                  className={`relative h-5 w-9 rounded-full transition ${
                    r.enabled ? "bg-teal-400" : "bg-slate-300"
                  }`}
                >
                  <span
                    className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-xs transition ${
                      r.enabled ? "left-4.5" : "left-0.5"
                    }`}
                  />
                </button>
              </div>
              <div className="font-mono text-[11px] text-slate-400">{r.id}</div>
              <div className="truncate text-[13px] font-semibold text-slate-800">{r.title}</div>
            </div>
          ))}
        </div>
      </aside>

      {/* Right Editor + Sandbox */}
      <div className="space-y-5 lg:col-span-8">
        <div className="v-card p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-full bg-slate-100 p-1 text-xs font-bold">
              <button
                type="button"
                onClick={() => setEditorMode("yaml")}
                className={`rounded-full px-3.5 py-1 ${
                  editorMode === "yaml" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                }`}
              >
                YAML
              </button>
              <button
                type="button"
                onClick={() => setEditorMode("builder")}
                className={`rounded-full px-3.5 py-1 ${
                  editorMode === "builder" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                }`}
              >
                Form Builder
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                defaultValue=""
                onChange={(e) => {
                  if (e.target.value && TEMPLATES[e.target.value]) {
                    setSelectedId(null);
                    setYamlText(TEMPLATES[e.target.value]);
                    setEditorMode("yaml");
                  }
                  e.target.value = "";
                }}
                className="rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-600"
              >
                <option value="">Template mẫu...</option>
                <option value="web">Web Admin Probe</option>
                <option value="win4625">Windows 4625 Brute Force</option>
                <option value="fwscan">UFW Port Scan</option>
              </select>

              {selectedRule && !selectedRule.is_builtin && (
                <button
                  type="button"
                  onClick={handleDelete}
                  className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-600 hover:bg-rose-100"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Xóa</span>
                </button>
              )}

              <button
                type="button"
                onClick={handleSave}
                className="v-pill-active inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-xs font-bold"
              >
                <Save className="h-3.5 w-3.5" />
                <span>Lưu &amp; Hot-Reload</span>
              </button>
            </div>
          </div>

          {editorMode === "yaml" ? (
            <textarea
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              rows={13}
              spellCheck={false}
              className="w-full rounded-2xl bg-[#0d161e] p-4 font-mono text-xs leading-relaxed text-teal-100 focus:outline-none focus:ring-2 focus:ring-teal-400"
            />
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <input
                  value={rbId}
                  onChange={(e) => setRbId(e.target.value)}
                  placeholder="Rule ID"
                  className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs"
                />
                <input
                  value={rbTitle}
                  onChange={(e) => setRbTitle(e.target.value)}
                  placeholder="Tiêu đề"
                  className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                />
                <select
                  value={rbLevel}
                  onChange={(e) => setRbLevel(e.target.value as AlertLevel)}
                  className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
                <select
                  value={rbType}
                  onChange={(e) =>
                    setRbType(e.target.value as "match" | "event_count" | "value_count")
                  }
                  className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold"
                >
                  <option value="match">match</option>
                  <option value="event_count">event_count</option>
                  <option value="value_count">value_count</option>
                </select>
              </div>

              {rbType !== "match" && (
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <input
                    value={rbGroupBy}
                    onChange={(e) => setRbGroupBy(e.target.value)}
                    placeholder="group_by"
                    className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs"
                  />
                  <input
                    value={rbTimespan}
                    onChange={(e) => setRbTimespan(e.target.value)}
                    placeholder="timespan"
                    className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs"
                  />
                  <input
                    type="number"
                    value={rbThreshold}
                    onChange={(e) => setRbThreshold(e.target.value)}
                    placeholder="gte"
                    className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs"
                  />
                  {rbType === "value_count" && (
                    <input
                      value={rbVcField}
                      onChange={(e) => setRbVcField(e.target.value)}
                      placeholder="distinct field"
                      className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs"
                    />
                  )}
                </div>
              )}

              <div className="space-y-2 rounded-2xl bg-slate-50 p-3">
                <div className="flex items-center justify-between text-xs font-bold text-slate-600">
                  <span>Điều kiện (AND)</span>
                  <button
                    type="button"
                    onClick={() =>
                      setCondRows((rows) => [...rows, { field: "event.action", op: "eq", val: "" }])
                    }
                    className="text-teal-600 hover:underline"
                  >
                    + Thêm
                  </button>
                </div>
                {condRows.map((row, idx) => (
                  <div key={idx} className="grid grid-cols-[1fr_110px_1fr_28px] gap-2">
                    <select
                      value={row.field}
                      onChange={(e) =>
                        setCondRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, field: e.target.value } : r))
                        )
                      }
                      className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs"
                    >
                      {ECS_FIELDS.map((f) => (
                        <option key={f} value={f}>
                          {f}
                        </option>
                      ))}
                    </select>
                    <select
                      value={row.op}
                      onChange={(e) =>
                        setCondRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, op: e.target.value } : r))
                        )
                      }
                      className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs"
                    >
                      {["eq", "icontains", "ire", "cidr", "in", "gte", "lte"].map((o) => (
                        <option key={o} value={o}>
                          {o}
                        </option>
                      ))}
                    </select>
                    <input
                      value={row.val}
                      onChange={(e) =>
                        setCondRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, val: e.target.value } : r))
                        )
                      }
                      placeholder="Giá trị"
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => setCondRows((prev) => prev.filter((_, i) => i !== idx))}
                      className="rounded-lg text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Live Sandbox */}
        <div className="v-card p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-bold text-slate-800">Sandbox Kiểm thử</span>
            <div className="flex items-center gap-2">
              <div className="inline-flex rounded-full bg-slate-100 p-0.5 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => setSbMode("raw")}
                  className={`rounded-full px-3 py-1 ${
                    sbMode === "raw" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                  }`}
                >
                  Log mẫu
                </button>
                <button
                  type="button"
                  onClick={() => setSbMode("db")}
                  className={`rounded-full px-3 py-1 ${
                    sbMode === "db" ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                  }`}
                >
                  DB lịch sử
                </button>
              </div>
              <button
                type="button"
                disabled={sbLoading}
                onClick={handleRunSandbox}
                className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-4 py-1.5 text-xs font-bold text-teal-300 hover:bg-slate-800"
              >
                <Play className="h-3 w-3" />
                <span>{sbLoading ? "..." : "Chạy thử"}</span>
              </button>
            </div>
          </div>

          {sbMode === "raw" ? (
            <div className="space-y-2.5">
              <div className="flex items-center gap-2">
                <select
                  value={sbLogType}
                  onChange={(e) => {
                    setSbLogType(e.target.value);
                    if (SAMPLES[e.target.value]) setSbLines(SAMPLES[e.target.value]);
                  }}
                  className="rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-semibold text-slate-700"
                >
                  <option value="nginx">nginx</option>
                  <option value="winevent">winevent</option>
                  <option value="firewall">firewall</option>
                  <option value="auth">auth</option>
                  <option value="apache">apache</option>
                  <option value="audit">audit</option>
                </select>
              </div>
              <textarea
                value={sbLines}
                onChange={(e) => setSbLines(e.target.value)}
                rows={3}
                spellCheck={false}
                className="w-full rounded-2xl bg-[#0d161e] p-3 font-mono text-xs text-slate-200 focus:outline-none"
              />
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <select
                value={sbDataset}
                onChange={(e) => setSbDataset(e.target.value)}
                className="rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700"
              >
                <option value="">Tất cả Dataset (500 gần nhất)</option>
                <option value="windows.security">windows.security</option>
                <option value="windows.powershell">windows.powershell</option>
                <option value="nginx.access">nginx.access</option>
                <option value="linux.firewall">linux.firewall</option>
                <option value="linux.auth">linux.auth</option>
              </select>
            </div>
          )}

          {sbResult && (
            <div className="mt-3 space-y-2 rounded-2xl bg-slate-50 p-3.5 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="rounded-full bg-white px-2.5 py-0.5 text-slate-600">
                  Test: <strong>{sbResult.total_events_tested}</strong>
                </span>
                <span className="rounded-full bg-white px-2.5 py-0.5 text-slate-600">
                  Parse OK: <strong>{sbResult.parsed_ok}</strong>
                </span>
                <span className="rounded-full bg-white px-2.5 py-0.5 text-slate-600">
                  Khớp: <strong>{sbResult.matched_event_count}</strong>
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 font-bold ${
                    sbResult.alerts.length
                      ? "bg-rose-100 text-rose-600"
                      : "bg-slate-200 text-slate-600"
                  }`}
                >
                  Alerts: {sbResult.alerts.length}
                </span>
              </div>
              {sbResult.alerts.map((al, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between rounded-xl border border-rose-200 bg-rose-50/70 px-3 py-2"
                >
                  <div className="flex items-center gap-2">
                    <SeverityPill level={al.level} />
                    <span className="font-mono font-bold text-slate-800">{al.rule_id}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {JSON.stringify(al.group_key)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
