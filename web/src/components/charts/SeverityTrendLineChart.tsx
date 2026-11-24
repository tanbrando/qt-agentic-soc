import { useMemo } from "react";
import { TrendingUp } from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AlertItem } from "../../types/soc";

interface Props {
  alerts: AlertItem[];
}

interface TipEntry {
  name?: string;
  value?: number;
  color?: string;
}

function SeverityTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TipEntry[];
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-2xl border border-white/10 bg-[#0f1c24]/95 px-3.5 py-2.5 text-white shadow-xl">
      <div className="mb-1 text-[11px] font-medium text-slate-400">{label}</div>
      <div className="space-y-1">
        {payload.map((p, i) => (
          <div key={i} className="flex items-center justify-between gap-4 text-[11.5px]">
            <span className="flex items-center gap-1.5 text-slate-200">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: p.color }} />
              {p.name}
            </span>
            <span className="font-mono font-bold">{p.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SeverityTrendLineChart({ alerts }: Props) {
  const data = useMemo(() => {
    const map = new Map<
      string,
      { time: string; Nghiêm_trọng: number; Cao: number; Trung_bình: number; Thấp: number }
    >();

    const sorted = [...alerts].sort(
      (a, b) =>
        new Date(a.window_end || a.created_at).getTime() -
        new Date(b.window_end || b.created_at).getTime()
    );

    sorted.forEach((al) => {
      const d = new Date(al.window_end || al.created_at);
      if (Number.isNaN(d.getTime())) return;
      const key = `${String(d.getHours()).padStart(2, "0")}:${String(
        Math.floor(d.getMinutes() / 15) * 15
      ).padStart(2, "0")}`;
      const cur = map.get(key) || {
        time: key,
        Nghiêm_trọng: 0,
        Cao: 0,
        Trung_bình: 0,
        Thấp: 0,
      };
      if (al.level === "critical") cur.Nghiêm_trọng += 1;
      else if (al.level === "high") cur.Cao += 1;
      else if (al.level === "medium") cur.Trung_bình += 1;
      else cur.Thấp += 1;
      map.set(key, cur);
    });

    const rows = Array.from(map.values()).slice(-12);
    if (rows.length >= 2) return rows;
    if (rows.length === 1) {
      return [
        { time: "Trước", Nghiêm_trọng: 0, Cao: 0, Trung_bình: 0, Thấp: 0 },
        rows[0],
      ];
    }
    return [
      { time: "08:00", Nghiêm_trọng: 0, Cao: 0, Trung_bình: 0, Thấp: 0 },
      { time: "12:00", Nghiêm_trọng: 0, Cao: 0, Trung_bình: 0, Thấp: 0 },
      { time: "16:00", Nghiêm_trọng: 0, Cao: 0, Trung_bình: 0, Thấp: 0 },
    ];
  }, [alerts]);

  return (
    <div className="v-card flex flex-col justify-between p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
            <TrendingUp className="h-3.5 w-3.5" />
          </span>
          <span className="text-[15px] font-semibold text-slate-800">
            Xu hướng Mức độ Cảnh báo
          </span>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-semibold text-slate-500">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            Critical
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-orange-500" />
            High
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            Medium
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-sky-400" />
            Low
          </span>
        </div>
      </div>

      <div className="h-[195px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 10, left: -22, bottom: 0 }}>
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
            <Tooltip content={<SeverityTooltip />} />
            <Line
              type="monotone"
              dataKey="Nghiêm_trọng"
              name="Nghiêm trọng"
              stroke="#f43f5e"
              strokeWidth={2.5}
              dot={{ r: 3, fill: "#f43f5e" }}
              activeDot={{ r: 5 }}
            />
            <Line
              type="monotone"
              dataKey="Cao"
              name="Cao"
              stroke="#f97316"
              strokeWidth={2.3}
              dot={{ r: 3, fill: "#f97316" }}
              activeDot={{ r: 5 }}
            />
            <Line
              type="monotone"
              dataKey="Trung_bình"
              name="Trung bình"
              stroke="#eab308"
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4.5 }}
            />
            <Line
              type="monotone"
              dataKey="Thấp"
              name="Thấp"
              stroke="#38bdf8"
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4.5 }}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
