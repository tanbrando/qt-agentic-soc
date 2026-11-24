import { ShieldAlert } from "lucide-react";
import type { AgentHealth, CaseItem } from "../../types/soc";

interface Props {
  cases: CaseItem[];
  agents: AgentHealth[];
}

export function ProtectionGaugeCard({ cases, agents }: Props) {
  const openCrit = cases.filter((c) => c.status === "open" && c.level === "critical").length;
  const openHigh = cases.filter((c) => c.status === "open" && c.level === "high").length;
  const silentAgents = agents.filter((a) => a.status === "silent").length;

  const penalty = Math.min(72, openCrit * 14 + openHigh * 6 + silentAgents * 5);
  const score = Math.max(18, 100 - penalty);

  // Needle angle from -90 deg (left, 0%) to +90 deg (right, 100%)
  const angleDeg = -90 + (score / 100) * 180;
  const angleRad = ((angleDeg - 90) * Math.PI) / 180;
  const needleX = 70 + Math.cos(angleRad) * 34;
  const needleY = 66 + Math.sin(angleRad) * 34;

  const arcLen = Math.PI * 50; // semi-circle circumference for r=50
  const filledLen = (score / 100) * arcLen;

  return (
    <div className="v-card flex h-[140px] flex-col justify-between p-4">
      <div className="flex items-center gap-2">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-slate-900 text-teal-300">
          <ShieldAlert className="h-3.5 w-3.5" />
        </span>
        <span className="text-[14px] font-semibold text-slate-800">Điểm Bảo vệ</span>
      </div>

      <div className="flex items-end justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-[34px] font-bold leading-none tracking-tight text-slate-900">
              {score}%
            </span>
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                score >= 75
                  ? "bg-emerald-50 text-emerald-600"
                  : "bg-rose-50 text-rose-500"
              }`}
            >
              {score >= 75 ? "Ổn định" : `-${penalty}%`}
            </span>
          </div>
          <div className="mt-1.5 text-[12px] font-medium text-slate-400">
            Chỉ số an toàn mạng
          </div>
        </div>

        {/* Semi-Circle Speedometer Gauge */}
        <svg viewBox="0 0 140 78" className="h-[68px] w-[124px] shrink-0">
          <defs>
            <linearGradient id="gaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#38bdf8" />
              <stop offset="55%" stopColor="#2dd4bf" />
              <stop offset="100%" stopColor="#99f6e4" />
            </linearGradient>
          </defs>
          {/* Track */}
          <path
            d="M 20 66 A 50 50 0 0 1 120 66"
            fill="none"
            stroke="#e2e8f0"
            strokeWidth="12"
            strokeLinecap="round"
          />
          {/* Value Arc */}
          <path
            d="M 20 66 A 50 50 0 0 1 120 66"
            fill="none"
            stroke="url(#gaugeGrad)"
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={`${filledLen} ${arcLen}`}
          />
          {/* Subtle inner glow ring */}
          <path
            d="M 33 66 A 37 37 0 0 1 107 66"
            fill="none"
            stroke="#bae6fd"
            strokeWidth="1.5"
            strokeDasharray="2 5"
          />
          {/* Needle */}
          <line
            x1="70"
            y1="66"
            x2={needleX}
            y2={needleY}
            stroke="#0f172a"
            strokeWidth="2.4"
            strokeLinecap="round"
          />
          <circle cx="70" cy="66" r="4.5" fill="#0f172a" />
          <circle cx="70" cy="66" r="1.8" fill="#5eead4" />
        </svg>
      </div>
    </div>
  );
}
