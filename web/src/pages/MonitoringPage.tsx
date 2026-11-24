import { useEffect, useRef, useState } from "react";
import { Bot, Cpu, Play, RotateCcw, Server } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { VerdictPill } from "../components/ui/Badges";
import type { AgentHealth, CaseItem } from "../types/soc";
import { formatNumberCompact, formatRelativeTime } from "../utils/format";

interface Props {
  cases: CaseItem[];
  selectedCase: CaseItem | null;
  agents: AgentHealth[];
  isInvestigating: boolean;
  onSelectCase: (id: number) => void;
  onInvestigate: (id: number) => void;
  onJumpAgentLogs: (agentId: string) => void;
}

const LG_NODES = [
  { id: "load_case_context", label: "1. Ngữ cảnh" },
  { id: "agent_reasoning", label: "2. Suy luận LLM" },
  { id: "tool_execution", label: "3. Thực thi Tool" },
  { id: "synthesize_verdict", label: "4. Tổng hợp" },
];

const AGENT_STATUS: Record<string, { label: string; dot: string; pill: string }> = {
  online: { label: "Online", dot: "bg-emerald-500", pill: "bg-emerald-50 text-emerald-700" },
  silent: { label: "Silent", dot: "bg-amber-500", pill: "bg-amber-50 text-amber-700" },
  never_seen: { label: "Chưa gửi", dot: "bg-slate-400", pill: "bg-slate-100 text-slate-600" },
  revoked: { label: "Thu hồi", dot: "bg-rose-500", pill: "bg-rose-50 text-rose-600" },
};

export function MonitoringPage({
  cases,
  selectedCase,
  agents,
  isInvestigating,
  onSelectCase,
  onInvestigate,
  onJumpAgentLogs,
}: Props) {
  const [section, setSection] = useState<"fleet" | "ai">("fleet");
  const [replayIdx, setReplayIdx] = useState<number | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current);
    };
  }, []);

  const steps = selectedCase?.ai_report?.trace_steps || [];
  const breakdown = selectedCase?.ai_report?.forensic_breakdown;

  const startReplay = () => {
    if (!steps.length) return;
    if (timerRef.current) window.clearInterval(timerRef.current);
    let idx = 0;
    setReplayIdx(0);
    timerRef.current = window.setInterval(() => {
      idx += 1;
      if (idx >= steps.length) {
        if (timerRef.current) window.clearInterval(timerRef.current);
        setReplayIdx(null);
      } else {
        setReplayIdx(idx);
      }
    }, 800);
  };

  const online = agents.filter((a) => a.status === "online").length;
  const silent = agents.filter((a) => a.status === "silent").length;
  const totalEvents = agents.reduce((acc, a) => acc + a.total_events, 0);
  const last1h = agents.reduce((acc, a) => acc + a.events_last_hour, 0);

  const agentChartData = agents.map((a) => ({
    name: a.id,
    Total: a.total_events,
    "1h": a.events_last_hour,
  }));

  return (
    <div className="space-y-5">
      {/* Sub-navigation Pill */}
      <div className="inline-flex rounded-full border border-slate-200/80 bg-white/90 p-1 shadow-xs">
        <button
          type="button"
          onClick={() => setSection("fleet")}
          className={`inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-xs font-bold transition ${
            section === "fleet" ? "v-pill-active" : "text-slate-500 hover:text-slate-800"
          }`}
        >
          <Server className="h-3.5 w-3.5" />
          <span>Đội hình Agent ({agents.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSection("ai")}
          className={`inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-xs font-bold transition ${
            section === "ai" ? "v-pill-active" : "text-slate-500 hover:text-slate-800"
          }`}
        >
          <Cpu className="h-3.5 w-3.5" />
          <span>Luồng AI (LangGraph)</span>
        </button>
      </div>

      {section === "fleet" ? (
        <div className="space-y-5">
          {/* Fleet KPIs */}
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <div className="v-card p-4">
              <div className="text-xs font-semibold text-slate-400">Tổng Agent</div>
              <div className="mt-1 text-3xl font-bold text-slate-900">{agents.length}</div>
            </div>
            <div className="v-card p-4">
              <div className="text-xs font-semibold text-slate-400">Online (≤ 90s)</div>
              <div className="mt-1 text-3xl font-bold text-emerald-600">{online}</div>
            </div>
            <div className="v-card p-4">
              <div className="text-xs font-semibold text-slate-400">Silent</div>
              <div className="mt-1 text-3xl font-bold text-amber-500">{silent}</div>
            </div>
            <div className="v-card p-4">
              <div className="text-xs font-semibold text-slate-400">Tổng Log / 1g</div>
              <div className="mt-1 text-3xl font-bold text-slate-900">
                {formatNumberCompact(totalEvents)}
                <span className="ml-2 text-sm font-semibold text-teal-600">
                  +{formatNumberCompact(last1h)}
                </span>
              </div>
            </div>
          </div>

          {/* Agent Volume Bar Chart */}
          {agentChartData.length > 0 && (
            <div className="v-card p-5">
              <div className="mb-3 text-sm font-bold text-slate-800">Lưu lượng theo Agent</div>
              <div className="h-[175px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={agentChartData} margin={{ top: 6, right: 8, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 4" vertical={false} stroke="#e2e8f0" />
                    <XAxis
                      dataKey="name"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "#64748b", fontSize: 11.5 }}
                    />
                    <YAxis
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f1c24",
                        border: "1px solid rgba(45,212,191,0.22)",
                        borderRadius: "12px",
                        color: "#fff",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="Total" fill="#2dd4bf" radius={[8, 8, 0, 0]} maxBarSize={42} />
                    <Bar dataKey="1h" fill="#0ea5e9" radius={[8, 8, 0, 0]} maxBarSize={42} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Fleet Table */}
          <div className="v-card overflow-x-auto p-5">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-100 text-[11px] font-semibold text-slate-400">
                  <th className="pb-2.5 pr-3">Trạng thái</th>
                  <th className="pb-2.5 pr-3">Agent ID</th>
                  <th className="pb-2.5 pr-3">Hostname</th>
                  <th className="pb-2.5 pr-3">IP</th>
                  <th className="pb-2.5 pr-3">Datasets</th>
                  <th className="pb-2.5 pr-3">Events</th>
                  <th className="pb-2.5 pr-3">Heartbeat</th>
                  <th className="pb-2.5 text-right">Log</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {agents.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-10 text-center text-slate-400">
                      Chưa có Agent nào.
                    </td>
                  </tr>
                ) : (
                  agents.map((ag) => {
                    const st = AGENT_STATUS[ag.status] || AGENT_STATUS.never_seen;
                    return (
                      <tr key={ag.id} className="hover:bg-slate-50">
                        <td className="py-3 pr-3">
                          <span
                            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-bold ${st.pill}`}
                          >
                            <span className={`h-1.5 w-1.5 rounded-full ${st.dot}`} />
                            {st.label}
                          </span>
                        </td>
                        <td className="py-3 pr-3 font-mono font-bold text-slate-800">{ag.id}</td>
                        <td className="py-3 pr-3 text-slate-600">{ag.hostname || "--"}</td>
                        <td className="py-3 pr-3 font-mono text-slate-600">
                          {ag.ip_addresses?.join(", ") || "--"}
                        </td>
                        <td className="py-3 pr-3">
                          <div className="flex flex-wrap gap-1">
                            {ag.datasets.slice(0, 4).map((d) => (
                              <span
                                key={d}
                                className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[10.5px] text-slate-600"
                              >
                                {d}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-3 pr-3 font-mono font-bold text-slate-900">
                          {ag.total_events.toLocaleString()}
                        </td>
                        <td className="py-3 pr-3 text-slate-500">
                          {formatRelativeTime(ag.last_seen)}
                        </td>
                        <td className="py-3 text-right">
                          <button
                            type="button"
                            onClick={() => onJumpAgentLogs(ag.id)}
                            className="font-semibold text-teal-600 hover:underline"
                          >
                            Xem →
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          {/* AI Flow Toolbar */}
          <div className="v-card flex flex-wrap items-center justify-between gap-3 p-4">
            <select
              value={selectedCase?.id ?? ""}
              onChange={(e) => {
                const id = Number(e.target.value);
                if (id) onSelectCase(id);
              }}
              className="rounded-full border border-slate-200 bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-800"
            >
              {cases.length === 0 && <option value="">Chưa có Case</option>}
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  Case #{c.id} · {c.source_ip || c.case_key} ({c.agent_verdict || "Pending"})
                </option>
              ))}
            </select>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={startReplay}
                disabled={!steps.length}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Phát lại</span>
              </button>
              <button
                type="button"
                disabled={!selectedCase || isInvestigating}
                onClick={() => selectedCase && onInvestigate(selectedCase.id)}
                className="v-pill-active inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-bold disabled:opacity-50"
              >
                {isInvestigating ? <Bot className="h-3.5 w-3.5 animate-pulse" /> : <Play className="h-3.5 w-3.5" />}
                <span>Chạy AI</span>
              </button>
            </div>
          </div>

          {/* 4-Node StateGraph Visual */}
          <div className="v-card-dark p-6 text-white">
            <div className="mb-4 flex items-center justify-between">
              <span className="text-sm font-bold text-white">LangGraph StateFlow</span>
              <VerdictPill verdict={selectedCase?.agent_verdict} />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
              {LG_NODES.map((n) => {
                const nodeSteps = steps.filter((s) => s.node === n.id);
                const activeStep = replayIdx !== null ? steps[replayIdx] : null;
                const isActive = activeStep?.node === n.id || (isInvestigating && n.id === "agent_reasoning");
                const isDone = nodeSteps.length > 0 && !isActive;
                const ms = nodeSteps.reduce((a, b) => a + Number(b.duration_ms || 0), 0);

                return (
                  <div
                    key={n.id}
                    className={`rounded-2xl border p-4 transition ${
                      isActive
                        ? "border-teal-300 bg-teal-400/20 shadow-[0_0_24px_rgba(45,212,191,0.3)]"
                        : isDone
                        ? "border-teal-500/35 bg-white/8"
                        : "border-white/10 bg-white/4"
                    }`}
                  >
                    <div className="text-xs font-bold text-teal-200">{n.label}</div>
                    <div className="mt-2 font-mono text-[11.5px] text-slate-300">
                      {nodeSteps.length ? `${nodeSteps.length} lượt · ${ms.toFixed(0)}ms` : "Chờ"}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Trace & Forensic Grid */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="v-card p-5 lg:col-span-7">
              <div className="mb-3 text-sm font-bold text-slate-800">
                Execution Trace ({steps.length})
              </div>
              <div className="space-y-2.5">
                {steps.length === 0 ? (
                  <div className="py-8 text-center text-xs text-slate-400">Chưa có trace.</div>
                ) : (
                  steps.map((s, idx) => (
                    <div
                      key={idx}
                      className={`rounded-2xl border p-3.5 text-xs ${
                        replayIdx === idx
                          ? "border-teal-400 bg-teal-50/70"
                          : "border-slate-100 bg-slate-50/70"
                      }`}
                    >
                      <div className="flex items-center justify-between font-bold text-slate-800">
                        <span>
                          #{s.step} · {s.title}
                        </span>
                        <span className="font-mono text-slate-400">
                          {Number(s.duration_ms || 0).toFixed(1)} ms
                        </span>
                      </div>
                      {s.summary && <div className="mt-1 text-slate-600">{s.summary}</div>}
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="v-card p-5 lg:col-span-5">
              <div className="mb-3 text-sm font-bold text-slate-800">Điểm Forensic</div>
              {breakdown ? (
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-slate-400">Độ tin cậy</div>
                    <div className="mt-1 text-base font-bold text-slate-900">
                      {breakdown.confidence != null
                        ? `${(breakdown.confidence * 100).toFixed(0)}%`
                        : "--"}
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-slate-400">Threat Intel</div>
                    <div className="mt-1 text-base font-bold text-slate-900">
                      {breakdown.max_reputation_score ?? 0}/100
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-slate-400">Bằng chứng</div>
                    <div className="mt-1 text-base font-bold text-slate-900">
                      {breakdown.evidence_count ?? 0} logs
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-slate-400">IoCs</div>
                    <div className="mt-1 text-base font-bold text-slate-900">
                      {breakdown.artifact_count ?? 0}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="py-8 text-center text-xs text-slate-400">Chưa có dữ liệu.</div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
