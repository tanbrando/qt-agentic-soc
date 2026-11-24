import { Bell, KeyRound, ShieldCheck, Wifi, WifiOff } from "lucide-react";
import type { NavTab } from "../../types/soc";

interface Props {
  activeTab: NavTab;
  onChangeTab: (tab: NavTab) => void;
  serverOnline: boolean;
  hasToken: boolean;
  openCasesCount: number;
  onlineAgentsCount: number;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  onOpenTokenModal: () => void;
}

const TABS: { id: NavTab; label: string }[] = [
  { id: "dashboard", label: "Tổng quan" },
  { id: "threats", label: "Mối đe dọa" },
  { id: "incidents", label: "Sự cố" },
  { id: "rules", label: "Luật phát hiện" },
  { id: "monitoring", label: "Giám sát" },
];

export function TopNavBar({
  activeTab,
  onChangeTab,
  serverOnline,
  hasToken,
  openCasesCount,
  onlineAgentsCount,
  autoRefresh,
  onToggleAutoRefresh,
  onOpenTokenModal,
}: Props) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-4 pb-4">
      {/* Brand */}
      <button
        type="button"
        onClick={() => onChangeTab("dashboard")}
        className="flex items-center gap-2.5 text-left focus:outline-none"
      >
        <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-teal-300 to-cyan-400 text-slate-900 shadow-sm shadow-teal-300/50">
          <ShieldCheck className="h-5 w-5 stroke-[2.3]" />
        </span>
        <span className="text-[19px] font-bold tracking-tight text-slate-900">
          ASP <span className="font-semibold text-teal-600">SOC</span>
        </span>
      </button>

      {/* Center Floating Pill Nav */}
      <nav
        aria-label="Điều hướng chính"
        className="flex flex-wrap items-center gap-1 rounded-full border border-white/80 bg-white/90 p-1.5 shadow-[0_8px_24px_-10px_rgba(15,23,42,0.08)] backdrop-blur-md"
      >
        {TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          const badge =
            tab.id === "incidents" && openCasesCount > 0
              ? openCasesCount
              : tab.id === "monitoring" && onlineAgentsCount > 0
              ? onlineAgentsCount
              : null;

          return (
            <button
              key={tab.id}
              type="button"
              data-tab={tab.id}
              onClick={() => onChangeTab(tab.id)}
              className={`relative flex items-center gap-1.5 rounded-full px-4 py-2 text-[13.5px] font-semibold transition-all duration-200 ${
                isActive
                  ? "v-pill-active"
                  : "text-slate-500 hover:bg-slate-100/70 hover:text-slate-800"
              }`}
            >
              <span>{tab.label}</span>
              {badge !== null && (
                <span
                  className={`rounded-full px-1.5 py-0.2 text-[10.5px] font-bold ${
                    isActive
                      ? "bg-slate-900/15 text-slate-900"
                      : "bg-teal-50 text-teal-700"
                  }`}
                >
                  {badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Right Utility Controls */}
      <div className="flex items-center gap-2.5">
        <button
          type="button"
          onClick={onToggleAutoRefresh}
          title="Tự động đồng bộ mỗi 10 giây"
          className={`flex h-10 items-center gap-1.5 rounded-full border px-3 text-xs font-semibold transition-all ${
            autoRefresh
              ? "border-teal-200 bg-teal-50 text-teal-700"
              : "border-slate-200/80 bg-white/90 text-slate-500 hover:text-slate-800"
          }`}
        >
          <span
            className={`h-2 w-2 rounded-full ${
              autoRefresh ? "animate-pulse bg-teal-500" : "bg-slate-300"
            }`}
          />
          <span>10s</span>
        </button>

        <div
          title={serverOnline ? "Server Online" : "Server Offline"}
          className="flex h-10 w-10 items-center justify-center rounded-full border border-slate-200/80 bg-white/90 shadow-xs"
        >
          {serverOnline ? (
            <div className="relative">
              <Bell className="h-4 w-4 text-slate-600" />
              <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-emerald-400 ring-2 ring-white" />
            </div>
          ) : (
            <WifiOff className="h-4 w-4 text-rose-500" />
          )}
        </div>

        <button
          type="button"
          onClick={onOpenTokenModal}
          className="flex h-10 items-center gap-2.5 rounded-full border border-slate-200/80 bg-white/95 pl-2 pr-3.5 shadow-xs transition hover:border-teal-300"
        >
          <span
            className={`flex h-7 w-7 items-center justify-center rounded-full ${
              hasToken
                ? "bg-slate-900 text-teal-300"
                : "bg-amber-100 text-amber-700"
            }`}
          >
            {hasToken ? <Wifi className="h-3.5 w-3.5" /> : <KeyRound className="h-3.5 w-3.5" />}
          </span>
          <div className="text-left leading-tight">
            <div className="text-[11px] font-medium text-slate-400">
              {hasToken ? "@operator" : "Chưa xác thực"}
            </div>
            <div className="text-[12.5px] font-bold text-slate-800">
              {hasToken ? "SOC Analyst" : "Nhập Token"}
            </div>
          </div>
        </button>
      </div>
    </header>
  );
}
