import { useMemo, useState } from "react";
import { Bot, CheckCircle2, ExternalLink, GitBranch, Loader2, RotateCcw } from "lucide-react";
import { marked } from "marked";
import { SeverityPill, StatusPill, VerdictPill } from "../components/ui/Badges";
import { SegmentedRiskBar } from "../components/ui/SegmentedRiskBar";
import type { CaseItem } from "../types/soc";
import { formatDateTime } from "../utils/format";

interface Props {
  cases: CaseItem[];
  selectedCase: CaseItem | null;
  isInvestigating: boolean;
  onSelectCase: (id: number) => void;
  onInvestigate: (id: number) => void;
  onToggleStatus: (id: number, next: "open" | "closed") => void;
  onOpenAiFlow: () => void;
  onInspectIp: (ip: string) => void;
}

export function IncidentsPage({
  cases,
  selectedCase,
  isInvestigating,
  onSelectCase,
  onInvestigate,
  onToggleStatus,
  onOpenAiFlow,
  onInspectIp,
}: Props) {
  const [statusFilter, setStatusFilter] = useState<"" | "open" | "closed">("");
  const [levelFilter, setLevelFilter] = useState("");
  const [detailTab, setDetailTab] = useState<"report" | "iocs" | "alerts">("report");

  const filtered = useMemo(
    () =>
      cases.filter((c) => {
        if (statusFilter && c.status !== statusFilter) return false;
        if (levelFilter && c.level !== levelFilter) return false;
        return true;
      }),
    [cases, statusFilter, levelFilter]
  );

  const reportHtml = useMemo(() => {
    if (!selectedCase?.agent_report_markdown) return "";
    return marked.parse(selectedCase.agent_report_markdown, { async: false }) as string;
  }, [selectedCase?.agent_report_markdown]);

  const artifacts = selectedCase?.artifacts?.length
    ? selectedCase.artifacts
    : selectedCase?.ai_report?.extracted_artifacts || [];
  const alerts = selectedCase?.alerts || [];
  const confPct =
    selectedCase?.agent_confidence != null ? Math.round(selectedCase.agent_confidence * 100) : 0;

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left Case Queue */}
      <aside className="v-card flex max-h-[calc(100vh-185px)] flex-col p-4 lg:col-span-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex rounded-full bg-slate-100 p-0.5 text-xs font-semibold">
            {(["", "open", "closed"] as const).map((st) => (
              <button
                key={st || "all"}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded-full px-3 py-1 transition ${
                  statusFilter === st ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                }`}
              >
                {st === "" ? `Tất cả (${cases.length})` : st === "open" ? "Mở" : "Đóng"}
              </button>
            ))}
          </div>

          <select
            value={levelFilter}
            onChange={(e) => setLevelFilter(e.target.value)}
            className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-600"
          >
            <option value="">Mức độ</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="flex-1 space-y-2 overflow-y-auto pr-1">
          {filtered.length === 0 ? (
            <div className="py-12 text-center text-sm text-slate-400">Không có sự cố nào.</div>
          ) : (
            filtered.map((c) => {
              const active = selectedCase?.id === c.id;
              const cleanTitle = (c.title || c.case_key).replace(/^Security Incident:\s*/i, "");
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => onSelectCase(c.id)}
                  className={`w-full rounded-2xl border p-3.5 text-left transition ${
                    active
                      ? "border-teal-400 bg-teal-50/60 shadow-xs"
                      : "border-slate-100 bg-slate-50/70 hover:border-slate-200 hover:bg-white"
                  }`}
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="font-mono text-[11.5px] font-semibold text-slate-400">
                      #{c.id} · {c.source_ip || c.case_key}
                    </span>
                    <SeverityPill level={c.level} />
                  </div>
                  <div className="mb-2.5 truncate text-[13.5px] font-bold text-slate-800">
                    {cleanTitle}
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <SegmentedRiskBar level={c.level} />
                    <div className="flex items-center gap-1.5">
                      <VerdictPill verdict={c.agent_verdict} />
                      <StatusPill status={c.status} />
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Right Investigation Detail */}
      <section className="v-card min-h-[540px] p-6 lg:col-span-8">
        {!selectedCase ? (
          <div className="flex h-full items-center justify-center text-sm text-slate-400">
            Chọn một sự cố để xem chi tiết.
          </div>
        ) : (
          <div className="space-y-5">
            {/* Header */}
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4">
              <div>
                <div className="mb-1.5 flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-bold text-slate-400">
                    CASE #{selectedCase.id}
                  </span>
                  <SeverityPill level={selectedCase.level} />
                  <StatusPill status={selectedCase.status} />
                  {selectedCase.source_ip && (
                    <button
                      type="button"
                      onClick={() => onInspectIp(selectedCase.source_ip!)}
                      className="inline-flex items-center gap-1 rounded-full bg-teal-50 px-2.5 py-0.5 font-mono text-xs font-semibold text-teal-700 hover:bg-teal-100"
                    >
                      {selectedCase.source_ip}
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  )}
                </div>
                <h2 className="text-lg font-bold text-slate-900">
                  {(selectedCase.title || selectedCase.case_key).replace(
                    /^Security Incident:\s*/i,
                    ""
                  )}
                </h2>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={onOpenAiFlow}
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-teal-300"
                >
                  <GitBranch className="h-3.5 w-3.5" />
                  <span>Luồng AI</span>
                </button>
                <button
                  type="button"
                  disabled={isInvestigating}
                  onClick={() => onInvestigate(selectedCase.id)}
                  className="v-pill-active inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-bold disabled:opacity-60"
                >
                  {isInvestigating ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Bot className="h-3.5 w-3.5" />
                  )}
                  <span>{isInvestigating ? "Đang điều tra..." : "Chạy AI"}</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onToggleStatus(
                      selectedCase.id,
                      selectedCase.status === "open" ? "closed" : "open"
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  {selectedCase.status === "open" ? (
                    <>
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>Đóng</span>
                    </>
                  ) : (
                    <>
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>Mở lại</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* 4 Compact Metrics */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-2xl bg-slate-50 p-3.5">
                <div className="text-[11px] font-semibold text-slate-400">Kết luận AI</div>
                <div className="mt-1.5">
                  <VerdictPill verdict={selectedCase.agent_verdict} />
                </div>
              </div>
              <div className="rounded-2xl bg-slate-50 p-3.5">
                <div className="text-[11px] font-semibold text-slate-400">Độ tin cậy</div>
                <div className="mt-1 flex items-center justify-between">
                  <span className="text-lg font-bold text-slate-900">
                    {selectedCase.agent_confidence != null ? `${confPct}%` : "--"}
                  </span>
                  <SegmentedRiskBar score={confPct} segments={8} />
                </div>
              </div>
              <div className="rounded-2xl bg-slate-50 p-3.5">
                <div className="text-[11px] font-semibold text-slate-400">Hoạt động cuối</div>
                <div className="mt-1.5 font-mono text-xs font-semibold text-slate-700">
                  {formatDateTime(selectedCase.last_activity_at)}
                </div>
              </div>
              <div className="rounded-2xl bg-slate-50 p-3.5">
                <div className="text-[11px] font-semibold text-slate-400">Cảnh báo / IoC</div>
                <div className="mt-1 text-lg font-bold text-slate-900">
                  {alerts.length} <span className="text-sm font-medium text-slate-400">/ {artifacts.length}</span>
                </div>
              </div>
            </div>

            {/* Detail Sub-tabs */}
            <div className="inline-flex rounded-full bg-slate-100 p-1 text-xs font-semibold">
              {[
                { id: "report" as const, label: "Báo cáo AI" },
                { id: "iocs" as const, label: `IoC (${artifacts.length})` },
                { id: "alerts" as const, label: `Cảnh báo (${alerts.length})` },
              ].map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setDetailTab(t.id)}
                  className={`rounded-full px-4 py-1.5 transition ${
                    detailTab === t.id ? "bg-white text-slate-900 shadow-xs" : "text-slate-500"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {detailTab === "report" && (
              <div className="rounded-2xl border border-slate-100 bg-slate-50/50 p-5">
                {reportHtml ? (
                  <div
                    className="md-report"
                    dangerouslySetInnerHTML={{ __html: reportHtml }}
                  />
                ) : (
                  <div className="py-10 text-center text-sm text-slate-400">
                    Chưa có báo cáo AI. Bấm <strong>Chạy AI</strong> ở góc phải.
                  </div>
                )}
              </div>
            )}

            {detailTab === "iocs" && (
              <div className="space-y-2.5">
                {artifacts.length === 0 ? (
                  <div className="py-10 text-center text-sm text-slate-400">Chưa có IoC.</div>
                ) : (
                  artifacts.map((art, i) => (
                    <div
                      key={i}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-slate-100 bg-slate-50/80 px-4 py-3"
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="rounded-full bg-slate-900 px-2.5 py-0.5 font-mono text-[10.5px] font-bold text-teal-300">
                          {art.artifact_type}
                        </span>
                        <span className="font-mono text-xs font-bold text-slate-800">
                          {art.value}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 text-xs text-slate-500">
                        <span>{art.reputation_vendor || "Local"}</span>
                        <span className="font-mono font-bold text-slate-900">
                          {art.reputation_score != null ? `${art.reputation_score}/100` : "--"}
                        </span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {detailTab === "alerts" && (
              <div className="space-y-2.5">
                {alerts.map((a) => (
                  <div
                    key={a.id}
                    className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityPill level={a.level} />
                        <span className="text-xs font-bold text-slate-800">
                          {a.title || a.rule_id}
                        </span>
                        <span className="font-mono text-[11px] text-slate-400">{a.rule_id}</span>
                      </div>
                      <span className="font-mono text-xs font-semibold text-slate-500">
                        {a.event_count} events · {formatDateTime(a.window_end)}
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-[11px] text-slate-500">
                      {JSON.stringify(a.group_key || {})}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
