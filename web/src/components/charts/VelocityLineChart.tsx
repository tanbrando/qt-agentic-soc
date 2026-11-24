import { useMemo } from "react";
import { Waves } from "lucide-react";
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AlertItem, EventStats } from "../../types/soc";
import { formatShortClock } from "../../utils/format";

interface Props {
  stats: EventStats | null;
  alerts: AlertItem[];
  compact?: boolean;
}

export function VelocityLineChart({ stats, alerts, compact = false }: Props) {
  const data = useMemo(() => {
    const alertByHour = new Map<string, number>();
    alerts.forEach((a) => {
      const lbl = formatShortClock(a.window_end || a.created_at);
      if (lbl !== "--") {
        const hourKey = `${lbl.slice(0, 2)}:00`;
        alertByHour.set(hourKey, (alertByHour.get(hourKey) || 0) + 1);
      }
    });

    const tl = stats?.timeline || [];
    if (tl.length >= 2) {
      return tl.map((pt) => {
        const lbl = formatShortClock(pt.bucket);
        const hourKey = `${lbl.slice(0, 2)}:00`;
        return {
          time: lbl,
          Events: pt.count,
          Alerts: alertByHour.get(hourKey) || 0,
        };
      });
    }
    if (tl.length === 1) {
      const lbl = formatShortClock(tl[0].bucket);
      return [
        { time: "Trước", Events: 0, Alerts: 0 },
        { time: lbl, Events: tl[0].count, Alerts: alerts.length },
      ];
    }
    return [
      { time: "00:00", Events: 0, Alerts: 0 },
      { time: "08:00", Events: 0, Alerts: 0 },
      { time: "16:00", Events: 0, Alerts: 0 },
    ];
  }, [stats, alerts]);

  return (
    <div className="v-card flex flex-col justify-between p-5">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
            <Waves className="h-3.5 w-3.5" />
          </span>
          <span className="text-[15px] font-semibold text-slate-800">
            Nhịp độ Sự kiện &amp; Phát hiện
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-semibold text-slate-500">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-teal-400" />
            ECS Events
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            Alerts
          </span>
        </div>
      </div>

      <div className={compact ? "h-[145px] w-full" : "h-[195px] w-full"}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
            <defs>
              <linearGradient id="velGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#14b8a6" stopOpacity={0.28} />
                <stop offset="100%" stopColor="#14b8a6" stopOpacity={0.02} />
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
              yAxisId="left"
              axisLine={false}
              tickLine={false}
              tick={{ fill: "#94a3b8", fontSize: 11 }}
              allowDecimals={false}
            />
            <YAxis
              yAxisId="right"
              orientation="right"
              hide
              allowDecimals={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: "#0f1c24",
                border: "1px solid rgba(45,212,191,0.22)",
                borderRadius: "14px",
                color: "#fff",
                fontSize: "12px",
              }}
              labelStyle={{ color: "#94a3b8", marginBottom: 4 }}
            />
            <Area
              yAxisId="left"
              type="monotone"
              dataKey="Events"
              stroke="#14b8a6"
              strokeWidth={2.4}
              fill="url(#velGrad)"
            />
            <Line
              yAxisId="right"
              type="monotone"
              dataKey="Alerts"
              stroke="#f43f5e"
              strokeWidth={2.4}
              dot={{ r: 3, fill: "#f43f5e" }}
            />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
