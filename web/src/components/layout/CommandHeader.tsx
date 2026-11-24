import { useEffect, useRef } from "react";
import { RefreshCw, Search } from "lucide-react";
import type { NavTab, TimeRangeKey } from "../../types/soc";

interface Props {
  activeTab: NavTab;
  globalQuery: string;
  onChangeGlobalQuery: (q: string) => void;
  onSubmitGlobalQuery: () => void;
  timeRange: TimeRangeKey;
  onChangeTimeRange: (range: TimeRangeKey) => void;
  loading: boolean;
  onRefresh: () => void;
}

const TAB_TITLES: Record<NavTab, string> = {
  dashboard: "Trung tâm Đe dọa",
  threats: "Khám phá & Cảnh báo",
  incidents: "Hồ sơ Sự cố",
  rules: "Luật Phát hiện",
  monitoring: "Giám sát Hệ thống",
};

const RANGES: { id: TimeRangeKey; label: string }[] = [
  { id: "1h", label: "1g" },
  { id: "6h", label: "6g" },
  { id: "24h", label: "24g" },
  { id: "all", label: "Tất cả" },
];

export function CommandHeader({
  activeTab,
  globalQuery,
  onChangeGlobalQuery,
  onSubmitGlobalQuery,
  timeRange,
  onChangeTimeRange,
  loading,
  onRefresh,
}: Props) {
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  return (
    <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
      <div className="flex flex-1 flex-wrap items-center gap-5">
        <h1 className="text-[28px] font-bold tracking-tight text-slate-900">
          {TAB_TITLES[activeTab]}
        </h1>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSubmitGlobalQuery();
          }}
          className="flex min-w-[260px] max-w-[440px] flex-1 items-center gap-2 rounded-full border border-slate-200/80 bg-white/95 px-4 py-2 shadow-xs focus-within:border-teal-400 focus-within:ring-2 focus-within:ring-teal-200/50"
        >
          <Search className="h-4 w-4 shrink-0 text-slate-400" />
          <input
            ref={inputRef}
            type="text"
            value={globalQuery}
            onChange={(e) => onChangeGlobalQuery(e.target.value)}
            placeholder="Tìm KQL, IP, user..."
            className="w-full bg-transparent text-[13.5px] text-slate-800 placeholder-slate-400 focus:outline-none"
          />
          <kbd className="hidden shrink-0 rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-500 sm:inline-block">
            Ctrl + K
          </kbd>
        </form>
      </div>

      <div className="flex items-center gap-2">
        <div className="flex items-center rounded-full border border-slate-200/80 bg-white/90 p-1 shadow-xs">
          {RANGES.map((r) => (
            <button
              key={r.id}
              type="button"
              onClick={() => onChangeTimeRange(r.id)}
              className={`rounded-full px-3 py-1 text-xs font-semibold transition ${
                timeRange === r.id
                  ? "bg-slate-900 text-white"
                  : "text-slate-500 hover:text-slate-800"
              }`}
            >
              {r.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={onRefresh}
          title="Làm mới dữ liệu"
          className="flex h-9 w-9 items-center justify-center rounded-full border border-slate-200/80 bg-white/95 text-slate-600 shadow-xs transition hover:border-teal-300 hover:text-teal-700"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin text-teal-600" : ""}`} />
        </button>
      </div>
    </div>
  );
}
