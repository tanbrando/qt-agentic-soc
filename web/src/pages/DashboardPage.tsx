import { useMemo, useState } from "react";
import { AlertTriangle, ArrowUpDown, Filter, Lock, ShieldAlert, Terminal, Wifi } from "lucide-react";
import { ActiveThreatsCard } from "../components/charts/ActiveThreatsCard";
import { MitreHeatmapCard } from "../components/charts/MitreHeatmapCard";
import { ProtectionGaugeCard } from "../components/charts/ProtectionGaugeCard";
import { SeverityTrendLineChart } from "../components/charts/SeverityTrendLineChart";
import { TelemetryLineChart } from "../components/charts/TelemetryLineChart";
import { ThreatGlobeCard } from "../components/charts/ThreatGlobeCard";
import { VelocityLineChart } from "../components/charts/VelocityLineChart";
import { StatusPill } from "../components/ui/Badges";
import { SegmentedRiskBar } from "../components/ui/SegmentedRiskBar";
import type { AgentHealth, AlertItem, CaseItem, EventStats, RuleSummary } from "../types/soc";

interface Props {
  cases: CaseItem[];
  alerts: AlertItem[];
  stats: EventStats | null;
  rules: RuleSummary[];
  agents: AgentHealth[];
  onOpenCase: (caseId: number) => void;
  onInspectIp: (ip: string) => void;
}

const LEVEL_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

function threatIcon(title: string, level: string) {
  const t = title.toLowerCase();
  const bg =
    level === "critical"
      ? "bg-rose-100/80 text-rose-600"
      : level === "high"
      ? "bg-teal-100/80 text-teal-700"
      : level === "medium"
      ? "bg-sky-100/80 text-sky-600"
      : "bg-slate-100 text-slate-600";

  let Icon = ShieldAlert;
  if (t.includes("ssh") || t.includes("logon") || t.includes("brute")) Icon = Lock;
  else if (t.includes("powershell") || t.includes("sudo") || t.includes("shell")) Icon = Terminal;
  else if (t.includes("scan") || t.includes("firewall") || t.includes("web")) Icon = Wifi;

  return (
    <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${bg}`}>
      <Icon className="h-4 w-4" />
    </span>
  );
}

export function DashboardPage({
  cases,
  alerts,
  stats,
  rules,
  agents,
  onOpenCase,
  onInspectIp,
}: Props) {
  const [sortBy, setSortBy] = useState<"severity" | "recent">("severity");
  const [onlyOpen, setOnlyOpen] = useState(false);

  const tableRows = useMemo(() => {
    const base = onlyOpen ? cases.filter((c) => c.status === "open") : cases;
    return [...base]
      .sort((a, b) => {
        if (sortBy === "severity") {
          return (LEVEL_RANK[b.level] || 0) - (LEVEL_RANK[a.level] || 0) || b.id - a.id;
        }
        return b.id - a.id;
      })
      .slice(0, 6);
  }, [cases, sortBy, onlyOpen]);

  return (
    <div className="space-y-5">
      {/* Bento Row 1: Cyber Globe + Stacked KPIs + MITRE Heatmap */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <ThreatGlobeCard cases={cases} agents={agents} onInspectIp={onInspectIp} />
        </div>
        <div className="flex flex-col justify-between gap-4 lg:col-span-3">
          <ActiveThreatsCard cases={cases} alerts={alerts} />
          <ProtectionGaugeCard cases={cases} agents={agents} />
        </div>
        <div className="lg:col-span-4">
          <MitreHeatmapCard alerts={alerts} rules={rules} />
        </div>
      </div>

      {/* Bento Row 2: Security Threats Table + Multi-Series Telemetry Line Chart */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="v-card flex flex-col justify-between p-5 lg:col-span-6">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
                <AlertTriangle className="h-3.5 w-3.5" />
              </span>
              <span className="text-[15px] font-semibold text-slate-800">Cảnh báo Trọng điểm</span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setSortBy((s) => (s === "severity" ? "recent" : "severity"))}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-200/80 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-600 transition hover:border-teal-300 hover:text-slate-900"
              >
                <ArrowUpDown className="h-3 w-3" />
                <span>{sortBy === "severity" ? "Mức độ" : "Mới nhất"}</span>
              </button>
              <button
                type="button"
                onClick={() => setOnlyOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${
                  onlyOpen
                    ? "border-teal-300 bg-teal-50 text-teal-700"
                    : "border-slate-200/80 bg-slate-50 text-slate-600 hover:text-slate-900"
                }`}
              >
                <Filter className="h-3 w-3" />
                <span>{onlyOpen ? "Đang mở" : "Tất cả"}</span>
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-separate border-spacing-y-2 text-left">
              <thead>
                <tr className="text-[11.5px] font-semibold text-slate-400">
                  <th className="pb-1 pl-2">Loại đe dọa</th>
                  <th className="pb-1">Nguồn / Máy</th>
                  <th className="pb-1">Mức rủi ro</th>
                  <th className="pb-1 pr-2 text-right">Trạng thái</th>
                </tr>
              </thead>
              <tbody>
                {tableRows.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-10 text-center text-sm text-slate-400">
                      Chưa có sự cố nào được ghi nhận.
                    </td>
                  </tr>
                ) : (
                  tableRows.map((c) => {
                    const cleanTitle = (c.title || c.case_key).replace(/^Security Incident:\s*/i, "");
                    const firstRule = c.alerts?.[0]?.rule_id || `CASE-${c.id}`;
                    return (
                      <tr
                        key={c.id}
                        onClick={() => onOpenCase(c.id)}
                        className="cursor-pointer rounded-2xl bg-slate-50/75 transition hover:bg-teal-50/60"
                      >
                        <td className="rounded-l-2xl py-2.5 pl-2.5 pr-3">
                          <div className="flex items-center gap-2.5">
                            {threatIcon(cleanTitle, c.level)}
                            <div className="min-w-0">
                              <div className="max-w-[200px] truncate text-[13.5px] font-semibold text-slate-800">
                                {cleanTitle}
                              </div>
                              <div className="font-mono text-[11px] text-slate-400">
                                #{c.id} · {firstRule}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[12.5px] text-slate-600">
                          {c.source_ip || c.case_key}
                        </td>
                        <td className="py-2.5 pr-3">
                          <SegmentedRiskBar level={c.level} />
                        </td>
                        <td className="rounded-r-2xl py-2.5 pr-2.5 text-right">
                          <StatusPill status={c.status} />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-6">
          <TelemetryLineChart stats={stats} />
        </div>
      </div>

      {/* Bento Row 3: Additional Line Charts (Severity Trend + Event/Alert Velocity) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <SeverityTrendLineChart alerts={alerts} />
        <VelocityLineChart stats={stats} alerts={alerts} />
      </div>
    </div>
  );
}
