import { Activity } from "lucide-react";
import type { AlertItem, CaseItem } from "../../types/soc";

interface Props {
  cases: CaseItem[];
  alerts: AlertItem[];
}

export function ActiveThreatsCard({ cases, alerts }: Props) {
  const openCases = cases.filter((c) => c.status === "open").length;
  const criticalHigh = cases.filter(
    (c) => c.status === "open" && (c.level === "critical" || c.level === "high")
  ).length;

  // Build 18 compact sparkline bars from alert distribution (or smooth baseline)
  const bars = Array.from({ length: 18 }).map((_, i) => {
    const sliceVal = alerts.filter((_, idx) => idx % 18 === i).length;
    const base = alerts.length > 0 ? Math.min(34, 8 + sliceVal * 7) : 8 + ((i * 7) % 18);
    const offset = (i % 4) * 3;
    return {
      h: base,
      y: Math.max(4, 38 - base - offset),
      teal: i % 2 === 0,
    };
  });

  const ratioPct =
    cases.length > 0 ? Math.round((openCases / Math.max(1, cases.length)) * 100) : 0;

  return (
    <div className="v-card flex h-[140px] flex-col justify-between p-4">
      <div className="flex items-center gap-2">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
          <Activity className="h-3.5 w-3.5" />
        </span>
        <span className="text-[14px] font-semibold text-slate-800">Mối đe dọa</span>
      </div>

      <div className="flex items-end justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-[34px] font-bold leading-none tracking-tight text-slate-900">
              {alerts.length}
            </span>
            <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-bold text-emerald-600">
              ↑ {ratioPct}%
            </span>
          </div>
          <div className="mt-1.5 text-[12px] font-medium text-slate-400">
            {openCases} sự cố · {criticalHigh} mức cao
          </div>
        </div>

        {/* Mini Dual-Tone Sparkline */}
        <svg viewBox="0 0 116 44" className="h-11 w-[112px] shrink-0">
          {bars.map((b, idx) => (
            <rect
              key={idx}
              x={idx * 6.4}
              y={b.y}
              width="3.2"
              height={b.h}
              rx="1.6"
              fill={b.teal ? "#2dd4bf" : "#38bdf8"}
              opacity={idx > 11 ? 0.95 : 0.65}
            />
          ))}
        </svg>
      </div>
    </div>
  );
}
