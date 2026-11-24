import type {
  AgentHealth,
  AlertItem,
  CaseItem,
  ECSEventItem,
  EventStats,
  RuleSummary,
  RuleTestResponse,
} from "../types/soc";

export const TOKEN_STORAGE_KEY = "asp_op_token";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(
  path: string,
  token: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (token.trim()) {
    headers.set("Authorization", `Bearer ${token.trim()}`);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, { ...options, headers });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const payload = await resp.json();
      if (payload?.detail) {
        detail = typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail);
      }
    } catch {
      // ignore non-JSON body
    }
    throw new ApiError(detail, resp.status);
  }
  if (resp.status === 204) {
    return undefined as unknown as T;
  }
  return resp.json() as Promise<T>;
}

export async function fetchHealth(): Promise<boolean> {
  try {
    const resp = await fetch("/api/v1/health");
    if (!resp.ok) return false;
    const data = await resp.json();
    return data?.status === "ok";
  } catch {
    return false;
  }
}

export const socApi = {
  listCases: (token: string, params?: Record<string, string>) => {
    const qs = new URLSearchParams({ limit: "300", ...(params || {}) });
    return apiFetch<CaseItem[]>(`/api/v1/cases?${qs.toString()}`, token);
  },
  getCase: (token: string, id: number) => apiFetch<CaseItem>(`/api/v1/cases/${id}`, token),
  investigateCase: (token: string, id: number) =>
    apiFetch<CaseItem>(`/api/v1/cases/${id}/investigate`, token, { method: "POST" }),
  updateCaseStatus: (token: string, id: number, status: "open" | "closed") =>
    apiFetch<CaseItem>(`/api/v1/cases/${id}`, token, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  listAlerts: (token: string, params?: Record<string, string>) => {
    const qs = new URLSearchParams({ limit: "400", ...(params || {}) });
    return apiFetch<AlertItem[]>(`/api/v1/alerts?${qs.toString()}`, token);
  },
  listEvents: (token: string, params?: Record<string, string>) => {
    const qs = new URLSearchParams({ limit: "200", ...(params || {}) });
    return apiFetch<ECSEventItem[]>(`/api/v1/events?${qs.toString()}`, token);
  },
  getEventStats: (token: string, params?: Record<string, string>) => {
    const qs = new URLSearchParams(params || {});
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<EventStats>(`/api/v1/events/stats${suffix}`, token);
  },
  listRules: (token: string) => apiFetch<RuleSummary[]>("/api/v1/rules", token),
  createRule: (token: string, raw_yaml: string) =>
    apiFetch<RuleSummary>("/api/v1/rules", token, {
      method: "POST",
      body: JSON.stringify({ raw_yaml }),
    }),
  updateRule: (token: string, ruleId: string, raw_yaml: string) =>
    apiFetch<RuleSummary>(`/api/v1/rules/${encodeURIComponent(ruleId)}`, token, {
      method: "PUT",
      body: JSON.stringify({ raw_yaml }),
    }),
  toggleRule: (token: string, ruleId: string, enabled: boolean) =>
    apiFetch<RuleSummary>(`/api/v1/rules/${encodeURIComponent(ruleId)}/toggle`, token, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  deleteRule: (token: string, ruleId: string) =>
    apiFetch<void>(`/api/v1/rules/${encodeURIComponent(ruleId)}`, token, { method: "DELETE" }),
  reloadRules: (token: string) =>
    apiFetch<{ status: string; rule_count: number }>("/api/v1/rules/reload", token, {
      method: "POST",
    }),
  testRule: (token: string, body: Record<string, unknown>) =>
    apiFetch<RuleTestResponse>("/api/v1/rules/test", token, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAgents: (token: string) => apiFetch<AgentHealth[]>("/api/v1/agents", token),
};
