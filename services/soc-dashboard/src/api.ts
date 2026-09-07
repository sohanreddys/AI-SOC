// Thin fetch wrapper — no data-fetching library (React Query, SWR, etc.).
// The dashboard's data needs are simple enough (a handful of GET endpoints,
// refetched on an interval by useAutoRefresh) that a caching/invalidation
// library would be solving a problem this app doesn't have. If the surface
// area grows past what a few `useState`/`useEffect` hooks can hold clearly,
// that's the signal to revisit — not before.

import type {
  Alert,
  AlertExplanation,
  AlertFilters,
  AlertListResponse,
  CategoryCount,
  ConfidenceDistributionInfo,
  DriftReportInfo,
  EntityRiskInfo,
  EntityScoreInfo,
  IncidentClusterSummary,
  MetricSnapshotInfo,
  MitreHeatmapCell,
  ModelVersionInfo,
  NetworkGraph,
  OverviewStats,
  SeverityCount,
  SoarAuditEntry,
  SoarPendingApproval,
  SoarPlaybookDetail,
  SoarPlaybookSummary,
  SoarRunDetail,
  SoarRunSummary,
  SystemHealthResponse,
  TimeseriesPoint,
  TopAttacker,
  UEBAEntityGraph,
  UEBAFindingInfo,
} from "./types";

// Defaults to same-origin — correct behind nginx's path-based reverse
// proxy in production (see docker/nginx/nginx.conf), where the dashboard
// and the API are served from the same host. Local dev overrides this via
// .env.development (Vite dev server and the API run on different ports).
const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? window.location.origin;

// Shared secret matching the API's AISOC_API_TOKEN (see
// services/soc-dashboard-api/app/auth.py). Empty by default, matching the
// API's own "unset = no auth enforced" degradation — see that module's
// docstring and docs/ENTERPRISE_SECURITY_REVIEW.md §2.2 for why this
// exists at all. Baked in at build time via VITE_API_TOKEN, same as
// VITE_API_BASE_URL — this is a shared-secret-for-a-small-trusted-team
// model, not real per-user identity (see docs/FUTURE_SCOPE.md §6); anyone
// who can read this bundle's source can read the token, same caveat that
// applies to any client-side secret.
const API_TOKEN = import.meta.env.VITE_API_TOKEN ?? "";

function authHeaders(): HeadersInit {
  return API_TOKEN ? { Authorization: `Bearer ${API_TOKEN}` } : {};
}

async function getJSON<T>(path: string): Promise<T> {
  const response = await fetch(`${BASE_URL}${path}`, { headers: authHeaders() });
  if (!response.ok) {
    throw new Error(`${path} -> HTTP ${response.status}`);
  }
  return (await response.json()) as T;
}

// The soar.* actions below are this dashboard's only writes (approving/
// rejecting a pending playbook step, triggering a run) -- every other
// section of this app is read-only. See app/routers/soar.py's own
// docstring on the backend side of that same distinction.
async function postJSON<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${BASE_URL}${path}`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`${path} -> HTTP ${response.status}${detail ? `: ${detail}` : ""}`);
  }
  return (await response.json()) as T;
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, String(value));
  }
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}

export const api = {
  listAlerts: (filters: AlertFilters, limit: number, offset: number) =>
    getJSON<AlertListResponse>(`/api/alerts${query({ ...filters, limit, offset })}`),

  getAlert: (id: string) => getJSON<Alert>(`/api/alerts/${encodeURIComponent(id)}`),

  overview: () => getJSON<OverviewStats>("/api/stats/overview"),

  timeseries: (hours = 48, bucketMinutes = 60) =>
    getJSON<TimeseriesPoint[]>(`/api/stats/timeseries${query({ hours, bucket_minutes: bucketMinutes })}`),

  severityCounts: () => getJSON<SeverityCount[]>("/api/stats/severity"),

  categoryCounts: () => getJSON<CategoryCount[]>("/api/stats/category"),

  mitreHeatmap: () => getJSON<MitreHeatmapCell[]>("/api/mitre/heatmap"),

  topAttackers: (limit = 10) => getJSON<TopAttacker[]>(`/api/attackers/top${query({ limit })}`),

  networkGraph: () => getJSON<NetworkGraph>("/api/network/graph"),

  incidentTimeline: () => getJSON<IncidentClusterSummary[]>("/api/incidents/timeline"),

  systemHealth: () => getJSON<SystemHealthResponse>("/api/system/health"),

  modelMonitorModels: () => getJSON<string[]>("/api/model-monitoring/models"),

  modelMonitorVersions: (modelName: string) =>
    getJSON<ModelVersionInfo[]>(`/api/model-monitoring/models/${encodeURIComponent(modelName)}/versions`),

  modelMonitorMetrics: (modelName: string, version: number, limit = 50) =>
    getJSON<MetricSnapshotInfo[]>(
      `/api/model-monitoring/models/${encodeURIComponent(modelName)}/versions/${version}/metrics${query({ limit })}`,
    ),

  modelMonitorDrift: (modelName: string, version: number) =>
    getJSON<DriftReportInfo[]>(`/api/model-monitoring/models/${encodeURIComponent(modelName)}/versions/${version}/drift`),

  modelMonitorConfidence: (modelName: string, version: number, windowSeconds = 86400) =>
    getJSON<ConfidenceDistributionInfo>(
      `/api/model-monitoring/models/${encodeURIComponent(modelName)}/versions/${version}/confidence${query({ window_seconds: windowSeconds })}`,
    ),

  explainAlert: (detectionId: string) => getJSON<AlertExplanation>(`/api/explain/${encodeURIComponent(detectionId)}`),

  uebaEntities: (entityType?: string, limit = 20) =>
    getJSON<EntityRiskInfo[]>(`/api/ueba/entities${query({ entity_type: entityType, limit })}`),

  uebaEntityScores: (entityType: string, entityId: string, limit = 100) =>
    getJSON<EntityScoreInfo[]>(
      `/api/ueba/entities/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}/scores${query({ limit })}`,
    ),

  uebaFindings: (entityType?: string, entityId?: string, limit = 50) =>
    getJSON<UEBAFindingInfo[]>(
      `/api/ueba/findings${query({ entity_type: entityType, entity_id: entityId, limit })}`,
    ),

  uebaGraph: (windowHours = 168, limit = 300) =>
    getJSON<UEBAEntityGraph>(`/api/ueba/graph${query({ window_hours: windowHours, limit })}`),

  soarPlaybooks: (status?: "enabled" | "disabled") =>
    getJSON<SoarPlaybookSummary[]>(`/api/soar/playbooks${query({ status })}`),

  soarPlaybook: (playbookId: string) =>
    getJSON<SoarPlaybookDetail>(`/api/soar/playbooks/${encodeURIComponent(playbookId)}`),

  soarRuns: (playbookId?: string, status?: string, limit = 50) =>
    getJSON<SoarRunSummary[]>(`/api/soar/runs${query({ playbook_id: playbookId, status, limit })}`),

  soarRun: (runId: string) => getJSON<SoarRunDetail>(`/api/soar/runs/${encodeURIComponent(runId)}`),

  soarTriggerRun: (playbookId: string, detection: Record<string, unknown>, simulate: boolean) =>
    postJSON<SoarRunSummary>("/api/soar/runs", { playbook_id: playbookId, detection, simulate }),

  soarPendingApprovals: () => getJSON<SoarPendingApproval[]>("/api/soar/approvals/pending"),

  soarApproveStep: (stepExecutionId: string, actor: string, reason?: string) =>
    postJSON<{ status: string }>(`/api/soar/steps/${encodeURIComponent(stepExecutionId)}/approve`, { actor, reason }),

  soarRejectStep: (stepExecutionId: string, actor: string, reason?: string) =>
    postJSON<{ status: string }>(`/api/soar/steps/${encodeURIComponent(stepExecutionId)}/reject`, { actor, reason }),

  soarAudit: (runId?: string, playbookId?: string, limit = 100) =>
    getJSON<SoarAuditEntry[]>(`/api/soar/audit${query({ run_id: runId, playbook_id: playbookId, limit })}`),
};

export function liveSocketUrl(): string {
  const url = new URL(BASE_URL);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = "/ws/live";
  // Browsers' native WebSocket API cannot set an Authorization header, so
  // the token travels as a query param here — see app/auth.py's
  // authorize_websocket() docstring, and docker/nginx/nginx.conf's /ws/
  // location for why this doesn't end up in a plaintext access log.
  if (API_TOKEN) url.searchParams.set("token", API_TOKEN);
  return url.toString();
}
