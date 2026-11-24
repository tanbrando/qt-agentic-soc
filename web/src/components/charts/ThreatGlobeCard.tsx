import { useMemo, useState } from "react";
import { Globe, Maximize2, Minus, Plus } from "lucide-react";
import type { AgentHealth, CaseItem } from "../../types/soc";

interface Props {
  cases: CaseItem[];
  agents: AgentHealth[];
  onInspectIp: (ip: string) => void;
}

interface DotPoint {
  x: number;
  y: number;
  r: number;
  opacity: number;
}

const NODE_POSITIONS = [
  { x: 112, y: 158 },
  { x: 356, y: 112 },
  { x: 148, y: 92 },
  { x: 332, y: 196 },
  { x: 245, y: 84 },
];

export function ThreatGlobeCard({ cases, agents, onInspectIp }: Props) {
  const [zoom, setZoom] = useState(1);

  const dots = useMemo<DotPoint[]>(() => {
    const pts: DotPoint[] = [];
    const cx = 235;
    const cy = 152;
    const radius = 128;
    const rows = 22;

    for (let i = 1; i < rows; i++) {
      const phi = (i / rows) * Math.PI - Math.PI / 2;
      const ringRadius = Math.cos(phi) * radius;
      const y = cy + Math.sin(phi) * radius;
      const cols = Math.max(8, Math.round(ringRadius * 0.42));
      for (let j = 0; j < cols; j++) {
        const theta = (j / cols) * Math.PI * 2;
        const z = Math.sin(theta);
        if (z < -0.15) continue;
        const x = cx + Math.cos(theta) * ringRadius;
        const depth = (z + 0.15) / 1.15;
        // Subtle land-mass clustering modulation
        const cluster =
          Math.sin(phi * 3.1 + theta * 2.2) * Math.cos(theta * 1.7 - phi * 1.8);
        const bright = cluster > 0.12;
        pts.push({
          x,
          y,
          r: bright ? 1.45 + depth * 0.85 : 0.85 + depth * 0.45,
          opacity: bright ? 0.35 + depth * 0.55 : 0.12 + depth * 0.2,
        });
      }
    }
    return pts;
  }, []);

  const activeTargets = useMemo(() => {
    const items = cases
      .filter((c) => c.source_ip)
      .slice(0, 4)
      .map((c, idx) => ({
        ip: c.source_ip || "unknown",
        level: c.level,
        title: c.title || c.case_key,
        pos: NODE_POSITIONS[idx % NODE_POSITIONS.length],
      }));
    if (items.length === 0) {
      return [
        { ip: "198.51.100.44", level: "medium" as const, title: "Giám sát lưu lượng", pos: NODE_POSITIONS[0] },
        { ip: "203.0.113.77", level: "high" as const, title: "Sẵn sàng phát hiện", pos: NODE_POSITIONS[1] },
      ];
    }
    return items;
  }, [cases]);

  const primaryAgent = agents.find((a) => a.status === "online")?.id || agents[0]?.id || "soc-core";
  const topThreat = activeTargets[0];
  const hub = { x: 242, y: 146 };

  return (
    <div className="v-card-dark relative flex h-[296px] flex-col justify-between overflow-hidden p-5 text-white">
      {/* Header */}
      <div className="relative z-10 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <span className="flex h-7 w-7 items-center justify-center rounded-full bg-white/10 text-teal-300 backdrop-blur-xs">
            <Globe className="h-4 w-4" />
          </span>
          <span className="text-[15px] font-semibold tracking-tight text-white/95">
            Hoạt động Đe dọa
          </span>
        </div>
        <span className="rounded-full border border-teal-400/25 bg-teal-400/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-teal-200">
          {cases.filter((c) => c.status === "open").length} mở · {agents.filter((a) => a.status === "online").length} agent
        </span>
      </div>

      {/* Dotted Globe & Live Attack Arcs */}
      <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
        <svg
          viewBox="0 0 470 280"
          className="h-full w-full transition-transform duration-300"
          style={{ transform: `scale(${zoom})` }}
        >
          <defs>
            <radialGradient id="globeGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.22" />
              <stop offset="65%" stopColor="#0ea5e9" stopOpacity="0.08" />
              <stop offset="100%" stopColor="#081016" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="arcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#38efdf" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.55" />
            </linearGradient>
          </defs>

          <circle cx="235" cy="152" r="142" fill="url(#globeGlow)" />

          {dots.map((d, idx) => (
            <circle
              key={idx}
              cx={d.x}
              cy={d.y}
              r={d.r}
              fill="#38bdf8"
              opacity={d.opacity}
            />
          ))}

          {/* Attack Arcs from Source IPs to SOC Hub */}
          {activeTargets.map((t, idx) => {
            const ctrlX = (t.pos.x + hub.x) / 2;
            const ctrlY = Math.min(t.pos.y, hub.y) - 46 - idx * 8;
            return (
              <g key={t.ip + idx}>
                <path
                  d={`M ${t.pos.x} ${t.pos.y} Q ${ctrlX} ${ctrlY} ${hub.x} ${hub.y}`}
                  fill="none"
                  stroke="url(#arcGrad)"
                  strokeWidth={idx === 0 ? 1.8 : 1.2}
                  strokeDasharray={idx === 0 ? undefined : "4 4"}
                  opacity={0.85}
                />
                <circle
                  cx={t.pos.x}
                  cy={t.pos.y}
                  r="14"
                  fill={t.level === "critical" ? "#fb7185" : "#2dd4bf"}
                  opacity="0.18"
                  className="globe-pulse"
                />
                <circle
                  cx={t.pos.x}
                  cy={t.pos.y}
                  r="7"
                  fill="#0b1922"
                  stroke={t.level === "critical" ? "#fb7185" : "#5eead4"}
                  strokeWidth="1.6"
                />
                <circle
                  cx={t.pos.x}
                  cy={t.pos.y}
                  r="2.6"
                  fill={t.level === "critical" ? "#fda4af" : "#99f6e4"}
                />
              </g>
            );
          })}

          {/* Central Agent Hub */}
          <circle cx={hub.x} cy={hub.y} r="18" fill="#38efdf" opacity="0.15" className="globe-pulse" />
          <circle cx={hub.x} cy={hub.y} r="9" fill="#0d232d" stroke="#5eead4" strokeWidth="2" />
          <circle cx={hub.x} cy={hub.y} r="3.5" fill="#5eead4" />
        </svg>
      </div>

      {/* Bottom Controls */}
      <div className="relative z-10 flex items-end justify-between gap-2">
        <button
          type="button"
          onClick={() => topThreat && onInspectIp(topThreat.ip)}
          className="flex items-center gap-2 rounded-xl border border-white/12 bg-slate-950/70 px-3.5 py-2 text-left text-xs backdrop-blur-md transition hover:border-teal-400/50"
        >
          <span className="h-2 w-2 rounded-full bg-teal-400 shadow-[0_0_8px_#2dd4bf]" />
          <span className="font-medium text-white/90">Nghi vấn</span>
          <span className="text-white/40">•</span>
          <span className="font-mono text-teal-300">{topThreat?.ip}</span>
          <span className="hidden text-white/40 sm:inline">→</span>
          <span className="hidden font-mono text-white/80 sm:inline">{primaryAgent}</span>
        </button>

        <div className="flex flex-col gap-1.5">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(1.28, Number((z + 0.12).toFixed(2))))}
            aria-label="Phóng to"
            className="flex h-7 w-7 items-center justify-center rounded-full border border-white/15 bg-slate-900/75 text-white/80 hover:border-teal-300 hover:text-white"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.85, Number((z - 0.12).toFixed(2))))}
            aria-label="Thu nhỏ"
            className="flex h-7 w-7 items-center justify-center rounded-full border border-white/15 bg-slate-900/75 text-white/80 hover:border-teal-300 hover:text-white"
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom(1)}
            aria-label="Mặc định"
            className="flex h-7 w-7 items-center justify-center rounded-full border border-white/15 bg-slate-900/75 text-white/80 hover:border-teal-300 hover:text-white"
          >
            <Maximize2 className="h-3 w-3" />
          </button>
        </div>
      </div>
    </div>
  );
}
