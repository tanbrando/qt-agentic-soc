import { useMemo } from "react";
import { LayoutGrid } from "lucide-react";
import type { AlertItem, RuleSummary } from "../../types/soc";

interface Props {
  alerts: AlertItem[];
  rules: RuleSummary[];
}

const TACTICS = [
  { key: "credential", label: "Đánh cắp MK", match: ["t1110", "bruteforce", "spray", "logon"] },
  { key: "execution", label: "Thực thi mã", match: ["t1059", "powershell", "root-shell", "exec"] },
  { key: "discovery", label: "Dò quét", match: ["t1046", "t1595", "scan", "404"] },
  { key: "privilege", label: "Leo đặc quyền", match: ["t1548", "sudo", "priv"] },
  { key: "initial", label: "Khai thác Web", match: ["t1190", "sqli", "xss", "lfi", "web"] },
];

const DAYS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

function cellColor(val: number, max: number): string {
  if (val <= 0) return "#f1f5f9";
  const r = val / Math.max(1, max);
  if (r > 0.72) return "#14b8a6";
  if (r > 0.45) return "#2dd4bf";
  if (r > 0.2) return "#7cf0e4";
  return "#ccfbf1";
}

export function MitreHeatmapCard({ alerts, rules }: Props) {
  const { matrix, maxVal } = useMemo(() => {
    const ruleTags = new Map<string, string[]>();
    rules.forEach((r) => ruleTags.set(r.id, r.tags || []));

    const grid: number[][] = TACTICS.map(() => Array(7).fill(0));
    alerts.forEach((a) => {
      const tags = [...(a.tags || []), ...(ruleTags.get(a.rule_id) || [])].join(" ").toLowerCase();
      const hay = `${a.rule_id} ${a.title || ""} ${tags}`.toLowerCase();

      let rowIdx = TACTICS.findIndex((t) => t.match.some((m) => hay.includes(m)));
      if (rowIdx === -1) rowIdx = 0;

      const d = new Date(a.window_end || a.created_at);
      const jsDay = Number.isNaN(d.getTime()) ? 0 : d.getDay(); // 0=Sun..6=Sat
      const colIdx = jsDay === 0 ? 6 : jsDay - 1;
      grid[rowIdx][colIdx] += 1;
    });

    let max = 1;
    grid.forEach((row) => row.forEach((v) => (max = Math.max(max, v))));
    return { matrix: grid, maxVal: max };
  }, [alerts, rules]);

  return (
    <div className="v-card flex h-[296px] flex-col justify-between p-5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
            <LayoutGrid className="h-3.5 w-3.5" />
          </span>
          <span className="text-[14.5px] font-semibold text-slate-800">Chiến thuật MITRE</span>
        </div>
        <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-slate-500">
          {alerts.length} sự kiện
        </span>
      </div>

      {/* Legend */}
      <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
        <div className="flex items-center gap-1.5">
          <span>Ít</span>
          {["#f1f5f9", "#ccfbf1", "#7cf0e4", "#2dd4bf", "#14b8a6"].map((c) => (
            <span
              key={c}
              className="h-2.5 w-2.5 rounded-[3px]"
              style={{ backgroundColor: c }}
            />
          ))}
          <span>Nhiều</span>
        </div>
        <span className="font-mono text-slate-500">ATT&amp;CK</span>
      </div>

      {/* Matrix */}
      <div className="space-y-1.5">
        {TACTICS.map((tactic, rIdx) => (
          <div key={tactic.key} className="grid grid-cols-[88px_1fr] items-center gap-2">
            <span className="truncate text-[11.5px] font-medium text-slate-500">
              {tactic.label}
            </span>
            <div className="grid grid-cols-7 gap-1.5">
              {matrix[rIdx].map((val, cIdx) => (
                <div
                  key={cIdx}
                  title={`${tactic.label} (${DAYS[cIdx]}): ${val} cảnh báo`}
                  className="h-6 rounded-[7px] transition-transform duration-150 hover:scale-110"
                  style={{
                    backgroundColor: cellColor(val, maxVal),
                    boxShadow: val > 0 ? "inset 0 1px 0 rgba(255,255,255,0.45)" : undefined,
                  }}
                />
              ))}
            </div>
          </div>
        ))}
        <div className="grid grid-cols-[88px_1fr] gap-2 pt-0.5">
          <span />
          <div className="grid grid-cols-7 gap-1.5 text-center text-[10.5px] font-semibold text-slate-400">
            {DAYS.map((d) => (
              <span key={d}>{d}</span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
