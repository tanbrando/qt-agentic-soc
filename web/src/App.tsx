import { useCallback, useEffect, useState } from "react";
import { KeyRound, X } from "lucide-react";
import { ApiError, fetchHealth, socApi, TOKEN_STORAGE_KEY } from "./api/client";
import { CommandHeader } from "./components/layout/CommandHeader";
import { TokenModal } from "./components/layout/TokenModal";
import { TopNavBar } from "./components/layout/TopNavBar";
import { DashboardPage } from "./pages/DashboardPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { MonitoringPage } from "./pages/MonitoringPage";
import { RulesPage } from "./pages/RulesPage";
import { ThreatsPage } from "./pages/ThreatsPage";
import type {
  AgentHealth,
  AlertItem,
  CaseItem,
  EventStats,
  NavTab,
  RuleSummary,
  TimeRangeKey,
} from "./types/soc";
import { timeRangeToBucketMinutes, timeRangeToSinceIso } from "./utils/format";

export function App() {
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_STORAGE_KEY) || "");
  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  const [timeRange, setTimeRange] = useState<TimeRangeKey>("24h");
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [serverOnline, setServerOnline] = useState(true);
  const [loading, setLoading] = useState(false);

  const [globalQuery, setGlobalQuery] = useState("");
  const [discoverKql, setDiscoverKql] = useState("");
  const [discoverAgentId, setDiscoverAgentId] = useState("");

  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCase, setSelectedCase] = useState<CaseItem | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [stats, setStats] = useState<EventStats | null>(null);
  const [rules, setRules] = useState<RuleSummary[]>([]);
  const [agents, setAgents] = useState<AgentHealth[]>([]);
  const [isInvestigating, setIsInvestigating] = useState(false);
  const [banner, setBanner] = useState<{ msg: string; type: "info" | "error" } | null>(null);

  const notify = useCallback((msg: string, type: "info" | "error" = "info") => {
    setBanner({ msg, type });
  }, []);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        notify(`Lỗi xác thực (${err.status}): ${err.message}`, "error");
        return;
      }
      notify(err instanceof Error ? err.message : "Lỗi kết nối API", "error");
    },
    [notify]
  );

  const loadCoreData = useCallback(async () => {
    const ok = await fetchHealth();
    setServerOnline(ok);
    if (!token.trim()) return;

    setLoading(true);
    try {
      const sinceIso = timeRangeToSinceIso(timeRange);
      const statsParams: Record<string, string> = {
        bucket_minutes: String(timeRangeToBucketMinutes(timeRange)),
      };
      if (sinceIso) statsParams.since = sinceIso;

      const [cList, aList, evStats, rList, agList] = await Promise.all([
        socApi.listCases(token),
        socApi.listAlerts(token),
        socApi.getEventStats(token, statsParams),
        socApi.listRules(token).catch(() => []),
        socApi.listAgents(token).catch(() => []),
      ]);

      setCases(cList);
      setAlerts(aList);
      setStats(evStats);
      setRules(rList);
      setAgents(agList);

      if (cList.length > 0) {
        const targetId = selectedCase?.id && cList.some((c) => c.id === selectedCase.id)
          ? selectedCase.id
          : cList[0].id;
        const full = await socApi.getCase(token, targetId);
        setSelectedCase(full);
      } else {
        setSelectedCase(null);
      }
    } catch (err) {
      handleApiError(err);
    } finally {
      setLoading(false);
    }
  }, [token, timeRange, selectedCase?.id, handleApiError]);

  useEffect(() => {
    loadCoreData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, timeRange]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => {
      if (!isInvestigating && activeTab !== "rules") {
        loadCoreData();
      }
    }, 10_000);
    return () => window.clearInterval(id);
  }, [autoRefresh, isInvestigating, activeTab, loadCoreData]);

  const handleSelectCase = async (id: number) => {
    try {
      const full = await socApi.getCase(token, id);
      setSelectedCase(full);
    } catch (err) {
      handleApiError(err);
    }
  };

  const handleOpenCase = async (id: number) => {
    setActiveTab("incidents");
    await handleSelectCase(id);
  };

  const handleInvestigate = async (id: number) => {
    if (isInvestigating) return;
    setIsInvestigating(true);
    try {
      const updated = await socApi.investigateCase(token, id);
      setSelectedCase(updated);
      await loadCoreData();
      notify(`Hoàn tất điều tra AI cho Case #${id}`, "info");
    } catch (err) {
      handleApiError(err);
    } finally {
      setIsInvestigating(false);
    }
  };

  const handleToggleCaseStatus = async (id: number, next: "open" | "closed") => {
    try {
      const updated = await socApi.updateCaseStatus(token, id, next);
      setSelectedCase(updated);
      await loadCoreData();
      notify(`Case #${id} → ${next === "closed" ? "Đã đóng" : "Mở lại"}`, "info");
    } catch (err) {
      handleApiError(err);
    }
  };

  const handleInspectIp = (ip: string) => {
    setDiscoverAgentId("");
    setDiscoverKql(`source.ip:${ip}`);
    setGlobalQuery(`source.ip:${ip}`);
    setActiveTab("threats");
  };

  const handleJumpAgentLogs = (agentId: string) => {
    setDiscoverKql("");
    setDiscoverAgentId(agentId);
    setActiveTab("threats");
  };

  const handleGlobalSearch = () => {
    setDiscoverAgentId("");
    setDiscoverKql(globalQuery.trim());
    setActiveTab("threats");
  };

  const openCasesCount = cases.filter((c) => c.status === "open").length;
  const onlineAgentsCount = agents.filter((a) => a.status === "online").length;

  return (
    <div className="mx-auto max-w-[1440px] px-4 py-5 sm:px-6 lg:px-8">
      <TopNavBar
        activeTab={activeTab}
        onChangeTab={setActiveTab}
        serverOnline={serverOnline}
        hasToken={Boolean(token.trim())}
        openCasesCount={openCasesCount}
        onlineAgentsCount={onlineAgentsCount}
        autoRefresh={autoRefresh}
        onToggleAutoRefresh={() => setAutoRefresh((v) => !v)}
        onOpenTokenModal={() => setTokenModalOpen(true)}
      />

      <CommandHeader
        activeTab={activeTab}
        globalQuery={globalQuery}
        onChangeGlobalQuery={setGlobalQuery}
        onSubmitGlobalQuery={handleGlobalSearch}
        timeRange={timeRange}
        onChangeTimeRange={setTimeRange}
        loading={loading}
        onRefresh={loadCoreData}
      />

      {banner && (
        <div
          className={`mb-4 flex items-center justify-between rounded-2xl border px-4 py-2.5 text-xs font-semibold ${
            banner.type === "error"
              ? "border-rose-200 bg-rose-50 text-rose-700"
              : "border-teal-200 bg-teal-50 text-teal-800"
          }`}
        >
          <span>{banner.msg}</span>
          <button type="button" onClick={() => setBanner(null)} className="p-0.5 opacity-70 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {!token.trim() ? (
        <div className="v-card mx-auto my-12 max-w-md p-8 text-center">
          <span className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-teal-50 text-teal-600">
            <KeyRound className="h-6 w-6" />
          </span>
          <h2 className="text-lg font-bold text-slate-900">Kết nối ASP SOC</h2>
          <button
            type="button"
            onClick={() => setTokenModalOpen(true)}
            className="v-pill-active mt-5 rounded-full px-6 py-2.5 text-xs font-bold"
          >
            Nhập Operator Token
          </button>
        </div>
      ) : (
        <main>
          {activeTab === "dashboard" && (
            <DashboardPage
              cases={cases}
              alerts={alerts}
              stats={stats}
              rules={rules}
              agents={agents}
              onOpenCase={handleOpenCase}
              onInspectIp={handleInspectIp}
            />
          )}

          {activeTab === "threats" && (
            <ThreatsPage
              token={token}
              initialKql={discoverKql}
              initialAgentId={discoverAgentId}
              rules={rules}
              stats={stats}
              allAlerts={alerts}
              onJumpCase={handleOpenCase}
              onError={handleApiError}
            />
          )}

          {activeTab === "incidents" && (
            <IncidentsPage
              cases={cases}
              selectedCase={selectedCase}
              isInvestigating={isInvestigating}
              onSelectCase={handleSelectCase}
              onInvestigate={handleInvestigate}
              onToggleStatus={handleToggleCaseStatus}
              onOpenAiFlow={() => setActiveTab("monitoring")}
              onInspectIp={handleInspectIp}
            />
          )}

          {activeTab === "rules" && (
            <RulesPage
              token={token}
              rules={rules}
              onRefreshRules={async () => {
                const next = await socApi.listRules(token);
                setRules(next);
              }}
              onNotify={notify}
            />
          )}

          {activeTab === "monitoring" && (
            <MonitoringPage
              cases={cases}
              selectedCase={selectedCase}
              agents={agents}
              isInvestigating={isInvestigating}
              onSelectCase={handleSelectCase}
              onInvestigate={handleInvestigate}
              onJumpAgentLogs={handleJumpAgentLogs}
            />
          )}
        </main>
      )}

      <TokenModal
        open={tokenModalOpen}
        initialToken={token}
        onClose={() => setTokenModalOpen(false)}
        onSave={(nextTok) => {
          setToken(nextTok);
          localStorage.setItem(TOKEN_STORAGE_KEY, nextTok);
          setTokenModalOpen(false);
          setBanner(null);
        }}
        onClear={() => {
          setToken("");
          localStorage.removeItem(TOKEN_STORAGE_KEY);
          setTokenModalOpen(false);
        }}
      />
    </div>
  );
}
export default App;
