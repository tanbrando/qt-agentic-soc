import type { AlertLevel } from "../../types/soc";

interface Props {
  level?: AlertLevel;
  score?: number; // 0..100 override
  segments?: number;
}

const LEVEL_SEGMENTS: Record<AlertLevel, { filled: number; color: string }> = {
  low: { filled: 3, color: "#38bdf8" },
  medium: { filled: 6, color: "#14b8a6" },
  high: { filled: 9, color: "#f97316" },
  critical: { filled: 12, color: "#ef4444" },
};

export function SegmentedRiskBar({ level = "medium", score, segments = 12 }: Props) {
  let filled = LEVEL_SEGMENTS[level]?.filled ?? 6;
  let color = LEVEL_SEGMENTS[level]?.color ?? "#14b8a6";

  if (typeof score === "number") {
    filled = Math.max(1, Math.min(segments, Math.round((score / 100) * segments)));
    color = score >= 80 ? "#ef4444" : score >= 55 ? "#f97316" : score >= 30 ? "#0ea5e9" : "#14b8a6";
  }

  return (
    <div className="inline-flex items-center gap-[3px]" aria-label={`Risk ${level}`}>
      {Array.from({ length: segments }).map((_, idx) => (
        <span
          key={idx}
          className="h-3.5 w-[3px] rounded-full transition-colors"
          style={{
            backgroundColor: idx < filled ? color : "#e2e8f0",
            opacity: idx < filled ? 0.92 : 0.75,
          }}
        />
      ))}
    </div>
  );
}
