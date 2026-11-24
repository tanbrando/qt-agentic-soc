import type { AlertLevel, CaseStatus } from "../../types/soc";

const LEVEL_STYLES: Record<AlertLevel, string> = {
  critical: "bg-rose-50 text-rose-600 border-rose-200/80",
  high: "bg-orange-50 text-orange-600 border-orange-200/80",
  medium: "bg-amber-50 text-amber-700 border-amber-200/80",
  low: "bg-sky-50 text-sky-600 border-sky-200/80",
};

const LEVEL_LABEL: Record<AlertLevel, string> = {
  critical: "Nghiêm trọng",
  high: "Cao",
  medium: "Trung bình",
  low: "Thấp",
};

export function SeverityPill({ level }: { level: AlertLevel }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
        LEVEL_STYLES[level] || LEVEL_STYLES.low
      }`}
    >
      {LEVEL_LABEL[level] || level}
    </span>
  );
}

export function StatusPill({ status }: { status: CaseStatus | string }) {
  const isClosed = status === "closed" || status === "resolved";
  return (
    <span
      className={`inline-flex items-center rounded-full px-3 py-1 text-[11.5px] font-semibold ${
        isClosed
          ? "bg-rose-50 text-rose-500"
          : "bg-emerald-50 text-emerald-600"
      }`}
    >
      {isClosed ? "Đã đóng" : "Đang xử lý"}
    </span>
  );
}

export function VerdictPill({ verdict }: { verdict?: string | null }) {
  if (!verdict) {
    return (
      <span className="inline-flex items-center rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-500">
        Chờ AI
      </span>
    );
  }
  const low = verdict.toLowerCase();
  if (low.includes("true")) {
    return (
      <span className="inline-flex items-center rounded-full bg-rose-50 px-2.5 py-0.5 text-[11px] font-semibold text-rose-600">
        True Positive
      </span>
    );
  }
  if (low.includes("false")) {
    return (
      <span className="inline-flex items-center rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-600">
        False Positive
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-full bg-amber-50 px-2.5 py-0.5 text-[11px] font-semibold text-amber-700">
      {verdict}
    </span>
  );
}
