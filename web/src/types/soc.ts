export type AlertLevel = "low" | "medium" | "high" | "critical";
export type CaseStatus = "open" | "closed";
export type NavTab = "dashboard" | "threats" | "incidents" | "rules" | "monitoring";
export type TimeRangeKey = "1h" | "6h" | "24h" | "all";

export interface AlertItem {
  id: number;
  alert_key: string;
  rule_id: string;
  title?: string | null;
  level: AlertLevel;
  created_at: string;
  window_start?: string | null;
  window_end?: string | null;
  group_key: Record<string, unknown>;
  event_count: number;
  event_uids: string[];
  status: string;
  case_id?: number | null;
  tags?: string[];
}

export interface ArtifactItem {
  artifact_type: string;
  value: string;
  reputation_score?: number | null;
  reputation_vendor?: string | null;
  metadata?: Record<string, unknown>;
}

export interface TraceToolEntry {
  tool: string;
  args?: Record<string, unknown>;
  duration_ms?: number;
  output_summary?: string;
}

export interface TraceStep {
  step: number;
  node: string;
  title: string;
  status?: string;
  duration_ms?: number;
  summary?: string;
  details?: {
    tools?: TraceToolEntry[];
    [key: string]: unknown;
  };
}

export interface ForensicBreakdown {
  verdict?: string;
  confidence?: number;
  max_reputation_score?: number;
  is_private_source_ip?: boolean;
  evidence_count?: number;
  artifact_count?: number;
  matched_rules?: string[];
  root_cause?: string;
}

export interface CaseItem {
  id: number;
  case_key: string;
  source_ip?: string | null;
  level: AlertLevel;
  status: CaseStatus;
  first_activity_at: string;
  last_activity_at: string;
  created_at: string;
  updated_at: string;
  title?: string | null;
  agent_verdict?: string | null;
  agent_confidence?: number | null;
  agent_report_markdown?: string | null;
  ai_investigated_at?: string | null;
  ai_report?: {
    trace_steps?: TraceStep[];
    forensic_breakdown?: ForensicBreakdown;
    llm_analysis?: string;
    llm_class?: string;
    iteration_count?: number;
    extracted_artifacts?: ArtifactItem[];
    [key: string]: unknown;
  } | null;
  alerts?: AlertItem[];
  artifacts?: ArtifactItem[];
}

export interface ECSEventItem {
  "@timestamp": string;
  event: {
    id: string;
    action: string;
    dataset: string;
    outcome?: string;
    original: string;
    category?: string[];
    type?: string[];
    created?: string;
  };
  host?: { name?: string; ip?: string[] };
  agent?: { id?: string; version?: string };
  source?: { ip?: string; port?: number };
  destination?: { ip?: string; port?: number };
  network?: { transport?: string; protocol?: string; direction?: string };
  winlog?: { channel?: string; event_id?: number; record_id?: number; provider_name?: string };
  user?: { name?: string };
  process?: { name?: string; pid?: number; args?: string };
  http?: { request?: { method?: string }; response?: { status_code?: number } };
  url?: { original?: string };
  message?: string;
  asp?: { parse_status?: string; parser?: string; [key: string]: unknown };
}

export interface TimelinePoint {
  bucket: string;
  count: number;
  linux?: number;
  windows?: number;
  web?: number;
  network?: number;
}

export interface EventStats {
  total_events: number;
  events_last_24h: number;
  parse_status_counts: Record<string, number>;
  datasets: { label: string; count: number }[];
  top_source_ips: { label: string; count: number }[];
  top_actions: { label: string; count: number }[];
  timeline: TimelinePoint[];
}

export interface RuleSummary {
  id: string;
  title: string;
  level: AlertLevel;
  type: "match" | "event_count" | "value_count" | "sequence";
  enabled: boolean;
  is_builtin: boolean;
  file_name: string;
  tags: string[];
  description?: string | null;
  author?: string | null;
  cooldown?: string | null;
  timespan?: string | null;
  raw_yaml: string;
  spec: Record<string, unknown>;
}

export interface RuleTestResponse {
  valid: boolean;
  rule_id: string;
  rule_type: string;
  total_events_tested: number;
  parsed_ok: number;
  unparsed: number;
  parse_errors: number;
  matched_event_count: number;
  alerts: AlertItem[];
  sample_events: Record<string, unknown>[];
}

export interface AgentHealth {
  id: string;
  hostname?: string | null;
  ip_addresses: string[];
  agent_version?: string | null;
  status: "online" | "silent" | "never_seen" | "revoked";
  created_at?: string | null;
  last_seen?: string | null;
  revoked_at?: string | null;
  total_events: number;
  events_last_hour: number;
  datasets: string[];
}
