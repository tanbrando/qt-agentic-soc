import { useEffect, useState } from "react";
import { RotateCcw, Search, X } from "lucide-react";
import { socApi } from "../api/client";
import { VelocityLineChart } from "../components/charts/VelocityLineChart";
import { SeverityPill } from "../components/ui/Badges";
import type { AlertItem, ECSEventItem, EventStats, RuleSummary } from "../types/soc";
import { formatDateTime } from "../utils/format";

interface Props {
  token: string;
  initialKql: string;
  initialAgentId: string;
  rules: RuleSummary[];
  stats: EventStats | null;
  allAlerts: AlertItem[];
  onJumpCase: (caseId: number) => void;
  onError: (err: unknown) => void;
}

const QUICK_KQL = [
  { label: "Win 4625", q: "event.dataset:windows.security AND winlog.event_id:4625" },
  { label: "PowerShell 4104", q: "event.dataset:windows.powershell OR winlog.event_id:4104" },
  { label: "UFW Block", q: "event.action:firewall_block" },
  { label: "HTTP >= 400", q: "http.response.status_code>=400" },
  { label: "Web SQLi/LFI", q: "url.original:*select* OR url.original:*passwd*" },
  { label: "SSH Fail", q: "event.action:ssh_login_failed" },
];

const DATASETS = [
  "linux.auth",
  "linux.syslog",
  "linux.audit",
  "linux.firewall",
  "apache.access",
  "nginx.access",
  "nginx.error",
  "windows.security",
  "windows.powershell",
  "windows.sysmon",
  "windows.system",
];

export function ThreatsPage({
  token,
  initialKql,
  initialAgentId,
  rules,
  stats,
  allAlerts,
  onJumpCase,
  onError,
}: Props) {
  const [subtab, setSubtab] = useState<"events" | "alerts">("events");
  const [kql, setKql] = useState(initialKql);
  const [dataset, setDataset] = useState("");
  const [agentId, setAgentId] = useState(initialAgentId);
  const [ruleFilter, setRuleFilter] = useState("");
  const [levelFilter, setLevelFilter] = useState("");

  const [events, setEvents] = useState<ECSEventItem[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>(allAlerts);
  const [loading, setLoading] = useState(false);
  const [inspectedEvent, setInspectedEvent] = useState<ECSEventItem | null>(null);

  useEffect(() => {
    setKql(initialKql);
  }, [initialKql]);

  useEffect(() => {
    setAgentId(initialAgentId);
  }, [initialAgentId]);

  const fetchEvents = async (overrideQ?: string, overrideAgent?: string, overrideDs?: string) => {
    if (!token) return;
    setLoading(true);
    try {
      const params: Record<string, string> = { limit: "200" };
      const qVal = (overrideQ !== undefined ? overrideQ : kql).trim();
      const agVal = (overrideAgent !== undefined ? overrideAgent : agentId).trim();
      const dsVal = overrideDs !== undefined ? overrideDs : dataset;
      if (qVal) params.q = qVal;
      if (agVal) params.agent_id = agVal;
      if (dsVal) params.dataset = dsVal;
      const rows = await socApi.listEvents(token, params);
      setEvents(rows);
    } catch (err) {
      onError(err);
    } finally {
      setLoading(false);
    }
  };

  const fetchAlerts = async () => {
    if (!token) return;
    setLoading(true);
    try {
      const params: Record<string, string> = { limit: "200" };
      if (ruleFilter) params.rule_id = ruleFilter;
      if (levelFilter) params.level = levelFilter;
      const rows = await socApi.listAlerts(token, params);
      setAlerts(rows);
    } catch (err) {
      onError(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (subtab === "events") fetchEvents();
    else fetchAlerts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, subtab, initialKql, initialAgentId]);

  return (
    <div className="space-y-5">
      <VelocityLineChart stats={stats} alerts={allAlerts} compact />

      <div className="v-card p-5">
        {/* Top Mode & Quick Filters */}
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex rounded-full bg-slate-100 p-1">
            <button
              type="button"
              onClick={() => setSubtab("events")}
              className={`rounded-full px-4 py-1.5 text-xs font-bold transition ${
                subtab === "events" ? "v-pill-active" : "text-slate-500 hover:text-slate-800"
              }`}
            >
              ECS Logs ({events.length})
            </button>
            <button
              type="button"
              onClick={() => setSubtab("alerts")}
              className={`rounded-full px-4 py-1.5 text-xs font-bold transition ${
                subtab === "alerts" ? "v-pill-active" : "text-slate-500 hover:text-slate-800"
              }`}
            >
              Cảnh báo ({alerts.length})
            </button>
          </div>

          {subtab === "events" ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                fetchEvents();
              }}
              className="flex flex-1 flex-wrap items-center justify-end gap-2"
            >
              <div className="flex min-w-[260px] flex-1 items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3.5 py-1.5 focus-within:border-teal-400 focus-within:bg-white">
                <Search className="h-3.5 w-3.5 text-slate-400" />
                <input
                  type="text"
                  value={kql}
                  onChange={(e) => setKql(e.target.value)}
                  placeholder="KQL: event.dataset:windows.security AND winlog.event_id:4625"
                  className="w-full bg-transparent font-mono text-xs text-slate-800 placeholder-slate-400 focus:outline-none"
                />
              </div>

              <select
                value={dataset}
                onChange={(e) => {
                  setDataset(e.target.value);
                  fetchEvents(undefined, undefined, e.target.value);
                }}
                className="rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 focus:border-teal-400 focus:outline-none"
              >
                <option value="">Dataset: Tất cả</option>
                {DATASETS.map((ds) => (
                  <option key={ds} value={ds}>
                    {ds}
                  </option>
                ))}
              </select>

              <input
                type="text"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                placeholder="Agent ID"
                className="w-28 rounded-full border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-700 focus:border-teal-400 focus:outline-none"
              />

              <button
                type="submit"
                className="v-pill-active rounded-full px-4 py-1.5 text-xs font-bold"
              >
                {loading ? "..." : "Lọc"}
              </button>
              <button
                type="button"
                onClick={() => {
                  setKql("");
                  setDataset("");
                  setAgentId("");
                  fetchEvents("", "", "");
                }}
                title="Đặt lại"
                className="rounded-full bg-slate-100 p-2 text-slate-500 hover:bg-slate-200"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
            </form>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={ruleFilter}
                onChange={(e) => setRuleFilter(e.target.value)}
                className="rounded-full border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-700"
              >
                <option value="">Tất cả Rule</option>
                {rules.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id}
                  </option>
                ))}
              </select>
              <select
                value={levelFilter}
                onChange={(e) => setLevelFilter(e.target.value)}
                className="rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700"
              >
                <option value="">Mức độ: Tất cả</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <button
                type="button"
                onClick={fetchAlerts}
                className="v-pill-active rounded-full px-4 py-1.5 text-xs font-bold"
              >
                Lọc
              </button>
            </div>
          )}
        </div>

        {/* Quick KQL Chips */}
        {subtab === "events" && (
          <div className="mb-4 flex flex-wrap items-center gap-1.5">
            {QUICK_KQL.map((chip) => (
              <button
                key={chip.label}
                type="button"
                onClick={() => {
                  setKql(chip.q);
                  fetchEvents(chip.q);
                }}
                className="rounded-full border border-slate-200/80 bg-slate-50 px-3 py-1 text-[11.5px] font-semibold text-slate-600 transition hover:border-teal-300 hover:bg-teal-50 hover:text-teal-700"
              >
                {chip.label}
              </button>
            ))}
          </div>
        )}

        {/* Data Table */}
        <div className="overflow-x-auto">
          {subtab === "events" ? (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 text-[11px] font-semibold text-slate-400">
                  <th className="pb-2.5 pr-3">Thời gian</th>
                  <th className="pb-2.5 pr-3">Máy</th>
                  <th className="pb-2.5 pr-3">IP Nguồn</th>
                  <th className="pb-2.5 pr-3">User</th>
                  <th className="pb-2.5 pr-3">Hành động</th>
                  <th className="pb-2.5 pr-3">Dataset</th>
                  <th className="pb-2.5">Nội dung</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-10 text-center text-slate-400">
                      Không có bản ghi phù hợp.
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => {
                    const preview = ev.message || ev.event?.original || "";
                    return (
                      <tr
                        key={ev.event.id}
                        onClick={() => setInspectedEvent(ev)}
                        className="cursor-pointer transition hover:bg-teal-50/50"
                      >
                        <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-slate-500">
                          {formatDateTime(ev["@timestamp"])}
                        </td>
                        <td className="py-2.5 pr-3 font-medium text-slate-700">
                          {ev.host?.name || "--"}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-teal-700">
                          {ev.source?.ip || "--"}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-600">
                          {ev.user?.name || "--"}
                        </td>
                        <td className="py-2.5 pr-3 font-mono font-semibold text-slate-800">
                          {ev.event.action}
                        </td>
                        <td className="py-2.5 pr-3">
                          <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-mono text-[11px] text-slate-600">
                            {ev.event.dataset}
                          </span>
                        </td>
                        <td className="max-w-[340px] truncate py-2.5 font-mono text-slate-500">
                          {preview}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 text-[11px] font-semibold text-slate-400">
                  <th className="pb-2.5 pr-3">ID</th>
                  <th className="pb-2.5 pr-3">Mức độ</th>
                  <th className="pb-2.5 pr-3">Rule</th>
                  <th className="pb-2.5 pr-3">Tiêu đề</th>
                  <th className="pb-2.5 pr-3">Events</th>
                  <th className="pb-2.5 pr-3">Thời điểm</th>
                  <th className="pb-2.5 text-right">Sự cố</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {alerts.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-10 text-center text-slate-400">
                      Chưa có cảnh báo nào.
                    </td>
                  </tr>
                ) : (
                  alerts.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-3 font-mono text-slate-500">#{a.id}</td>
                      <td className="py-2.5 pr-3">
                        <SeverityPill level={a.level} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono font-semibold text-slate-700">
                        {a.rule_id}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-800">{a.title || "--"}</td>
                      <td className="py-2.5 pr-3 font-mono font-bold text-slate-900">
                        {a.event_count}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-500">
                        {formatDateTime(a.window_end || a.created_at)}
                      </td>
                      <td className="py-2.5 text-right">
                        {a.case_id ? (
                          <button
                            type="button"
                            onClick={() => onJumpCase(a.case_id!)}
                            className="font-semibold text-teal-600 hover:underline"
                          >
                            Case #{a.case_id} →
                          </button>
                        ) : (
                          "--"
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Slide-Over ECS JSON Drawer */}
      {inspectedEvent && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 backdrop-blur-xs"
          onClick={() => setInspectedEvent(null)}
        >
          <div
            className="flex h-full w-full max-w-2xl flex-col bg-white p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="rounded-full bg-teal-50 px-3 py-1 font-mono text-xs font-bold text-teal-700">
                  {inspectedEvent.event.dataset}
                </span>
                <span className="font-mono text-xs text-slate-500">
                  {inspectedEvent.event.action}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setInspectedEvent(null)}
                className="rounded-full p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mb-3">
              <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                Raw Log
              </div>
              <pre className="max-h-36 overflow-auto rounded-2xl bg-[#0d161e] p-3.5 font-mono text-xs text-teal-200">
                {inspectedEvent.event.original || inspectedEvent.message || ""}
              </pre>
            </div>

            <div className="flex min-h-0 flex-1 flex-col">
              <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                Normalized ECS JSON
              </div>
              <pre className="flex-1 overflow-auto rounded-2xl bg-[#0d161e] p-4 font-mono text-xs text-slate-200">
                {JSON.stringify(inspectedEvent, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
