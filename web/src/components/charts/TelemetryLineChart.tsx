import { useMemo } from "react";
import { BarChart3 } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { EventStats } from "../../types/soc";
import { formatNumberCompact, formatShortClock } from "../../utils/format";

interface Props {
  stats: EventStats | null;
}

interface TooltipPayloadItem {
  name?: string;
  value?: number;
  color?: string;
}

function DarkGlassTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  const total = payload.reduce((acc, p) => acc + Number(p.value || 0), 0);

  return (
    <div className="min-w-[148px] rounded-2xl border border-teal-400/20 bg-[#0f1c24]/95 px-3.5 py-2.5 text-white shadow-xl backdrop-blur-md">
      <div className="text-[11px] font-medium text-slate-400">{label}</div>
      <div className="my-1 text-lg font-bold tracking-tight text-white">
        {formatNumberCompact(total)}
      </div>
      <div className="space-y-1 border-t border-white/10 pt-1.5">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-3 text-[11.5px]">
            <span className="flex items-center gap-1.5 text-slate-300">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-semibold text-white">
              {formatNumberCompact(Number(entry.value || 0))}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function TelemetryLineChart({ stats }: Props) {
  const data = useMemo(() => {
    const raw = stats?.timeline || [];
    if (raw.length >= 2) {
      return raw.map((pt) => ({
        time: formatShortClock(pt.bucket),
        Linux: pt.linux ?? pt.count ?? 0,
        Windows: pt.windows ?? 0,
        "Web & FW": (pt.web ?? 0) + (pt.network ?? 0),
      }));
    }
    if (raw.length === 1) {
      const pt = raw[0];
      return [
        { time: "Trước", Linux: 0, Windows: 0, "Web & FW": 0 },
        {
          time: formatShortClock(pt.bucket),
          Linux: pt.linux ?? pt.count ?? 0,
          Windows: pt.windows ?? 0,
          "Web & FW": (pt.web ?? 0) + (pt.network ?? 0),
        },
      ];
    }
    return [
      { time: "00:00", Linux: 0, Windows: 0, "Web & FW": 0 },
      { time: "06:00", Linux: 0, Windows: 0, "Web & FW": 0 },
      { time: "12:00", Linux: 0, Windows: 0, "Web & FW": 0 },
      { time: "18:00", Linux: 0, Windows: 0, "Web & FW": 0 },
    ];
  }, [stats]);

  const total = stats?.total_events ?? 0;
  const last24h = stats?.events_last_24h ?? 0;

  return (
    <div className="v-card flex h-full flex-col justify-between p-5">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
            <BarChart3 className="h-3.5 w-3.5" />
          </span>
          <span className="text-[15px] font-semibold text-slate-800">Lưu lượng Hệ thống</span>
        </div>

        <div className="flex items-center gap-3 text-[11.5px] font-semibold text-slate-500">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-sky-500" />
            Linux
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-teal-400" />
            Windows
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-indigo-400" />
            Web &amp; FW
          </span>
        </div>
      </div>

      <div className="mb-3 flex items-center gap-2.5">
        <span className="text-[26px] font-bold tracking-tight text-slate-900">
          {formatNumberCompact(total)}
        </span>
        <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-bold text-emerald-600">
          24g: +{formatNumberCompact(last24h)}
        </span>
      </div>

      <div className="h-[205px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="gradLinux" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#0ea5e9" stopOpacity={0.28} />
                <stop offset="100%" stopColor="#0ea5e9" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradWin" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#2dd4bf" stopOpacity={0.28} />
                <stop offset="100%" stopColor="#2dd4bf" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradWeb" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#6366f1" stopOpacity={0.22} />
                <stop offset="100%" stopColor="#6366f1" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 4" vertical={false} stroke="#e2e8f0" />
            <XAxis
              dataKey="time"
              axisLine={false}
              tickLine={false}
              tick={{ fill: "#94a3b8", fontSize: 11 }}
            />
            <YAxis
              axisLine={false}
              tickLine={false}
              tick={{ fill: "#94a3b8", fontSize: 11 }}
              allowDecimals={false}
            />
            <Tooltip
              content={<DarkGlassTooltip />}
              cursor={{ stroke: "#38bdf8", strokeWidth: 28, strokeOpacity: 0.1 }}
            />
            <Area
              type="monotone"
              dataKey="Linux"
              stroke="#0ea5e9"
              strokeWidth={2.4}
              fill="url(#gradLinux)"
              activeDot={{ r: 5, stroke: "#fff", strokeWidth: 2 }}
            />
            <Area
              type="monotone"
              dataKey="Windows"
              stroke="#2dd4bf"
              strokeWidth={2.4}
              fill="url(#gradWin)"
              activeDot={{ r: 5, stroke: "#fff", strokeWidth: 2 }}
            />
            <Area
              type="monotone"
              dataKey="Web & FW"
              stroke="#6366f1"
              strokeWidth={2.1}
              fill="url(#gradWeb)"
              activeDot={{ r: 4.5, stroke: "#fff", strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
