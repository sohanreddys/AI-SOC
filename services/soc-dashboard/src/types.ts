// Mirrors app/schemas.py on the backend field-for-field. Kept as one file,
// like the backend's own schemas.py, since these are pure data shapes with
// nothing to isolate from each other.

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface MitreTechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: string;
}

export interface Evidence {
  event_id: string;
  timestamp: string;
  summary: string;
}

export interface Alert {
  id: string;
  timestamp: string;
  host: string;
  user: string | null;
  process: Record<string, unknown> | null;
  category: string;
  engine: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  risk_score: number;
  mitre_mapping: MitreTechnique[];
  evidence: Evidence[];
  false_positive_probability: number | null;
  ai_summary: string | null;
}

export interface AlertListResponse {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface OverviewStats {
  total_alerts: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  avg_risk_score: number;
  overall_risk_score: number;
  active_hosts: number;
  is_demo_data: boolean;
  last_updated: string | null;
}

export interface TimeseriesPoint {
  bucket: string;
  count: number;
  avg_risk: number;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface SeverityCount {
  severity: Severity;
  count: number;
}

export interface MitreHeatmapCell {
  technique_id: string;
  technique_name: string;
  tactic: string;
  count: number;
}

export interface TopAttacker {
  host: string;
  alert_count: number;
  max_risk_score: number;
  categories: string[];
  last_seen: string;
}

export interface NetworkNode {
  id: string;
  label: string;
  type: "host" | "remote";
  risk: number;
}

export interface NetworkEdge {
  source: string;
  target: string;
  weight: number;
  suspicious: boolean;
}

export interface NetworkGraph {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
}

export interface IncidentClusterSummary {
  cluster_id: string;
  host: string;
  start_time: string;
  end_time: string;
  categories: string[];
  max_severity: Severity;
  max_risk_score: number;
  detection_count: number;
  alert_ids: string[];
}

export interface ServiceHealth {
  service: string;
  status: "healthy" | "stale" | "unknown";
  last_event_at: string | null;
  events_last_hour: number;
}

export interface SystemHealthResponse {
  services: ServiceHealth[];
  is_demo_data: boolean;
}

export interface AlertFilters {
  severity?: string;
  category?: string;
  host?: string;
  search?: string;
}

export interface LiveMessage {
  type: "new_alert";
  data: Alert;
}

export type DeploymentStage = "staging" | "shadow" | "canary" | "production" | "archived";

export interface ModelVersionInfo {
  model_name: string;
  version: number;
  artifact_path: string;
  stage: DeploymentStage;
  training_metrics: Record<string, number>;
  canary_traffic_pct: number;
  registered_at: number;
  promoted_at: number | null;
}

export interface MetricSnapshotInfo {
  window_start: number;
  window_end: number;
  n_samples: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  computed_at: number;
  avg_latency_ms: number | null;
}

export type DriftType = "data" | "concept" | "prediction";

export interface DriftReportInfo {
  drift_type: DriftType;
  score: number;
  threshold: number;
  is_drifting: boolean;
  detail: Record<string, unknown>;
  computed_at: number;
}

export interface ConfidenceDistributionInfo {
  n_samples: number;
  bin_edges: number[];
  bin_counts: number[];
  mean: number;
}

// Mirrors services/ueba-engine/ueba_engine/models.py's EntityType/DetectionCategory
// and services/soc-dashboard-api/app/schemas.py's UEBA response models.
export type UEBAEntityType = "user" | "device" | "process" | "application" | "host" | "network_destination";

export type UEBADetectionCategory =
  | "insider_threat"
  | "compromised_account"
  | "credential_abuse"
  | "lateral_movement"
  | "abnormal_login";

export interface EntityRiskInfo {
  entity_type: UEBAEntityType;
  entity_id: string;
  total_score: number;
  isolation_forest_score: number | null;
  scored_at: number;
}

export interface RiskFactorInfo {
  name: string;
  points: number;
  description: string;
}

export interface EntityScoreInfo {
  entity_type: UEBAEntityType;
  entity_id: string;
  total_score: number;
  isolation_forest_score: number | null;
  z_scores: Record<string, number>;
  factors: RiskFactorInfo[];
  scored_at: number;
}

export interface UEBAFindingInfo {
  category: UEBADetectionCategory;
  entity_type: UEBAEntityType;
  entity_id: string;
  title: string;
  description: string;
  severity_points: number;
  evidence: Record<string, unknown>;
  detected_at: number;
}

export interface UEBAGraphNode {
  id: string;
  entity_type: UEBAEntityType;
  entity_id: string;
  total_score: number;
  isolation_forest_score: number | null;
}

export interface UEBAGraphEdge {
  source: string;
  target: string;
  weight: number;
  last_seen: number;
}

export interface UEBAEntityGraph {
  nodes: UEBAGraphNode[];
  edges: UEBAGraphEdge[];
}

// Mirrors services/explainable-ai/explainable_ai/models.py's AlertExplanation
// field-for-field, reached via soc-dashboard-api's /api/explain/{id} proxy
// (see app/routers/explain.py's own docstring on why this is forwarded
// rather than read off a shared volume like model-monitor's data).

export interface FeatureContribution {
  feature_name: string;
  value: number;
  contribution: number;
  direction: "increased_risk" | "decreased_risk";
}

export interface DecisionPathStep {
  feature_name: string;
  threshold: number;
  actual_value: number;
  direction: string;
  node_samples: number;
}

export interface HistoricalComparison {
  feature_name: string;
  current_value: number;
  baseline_mean: number;
  baseline_std: number;
  z_score: number;
  deviation_label: string;
  n_historical_samples: number;
}

export interface MitreExplanation {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: string;
  narrative: string;
}

export interface RiskFactor {
  name: string;
  contribution_points: number;
  description: string;
}

export interface RiskReasoning {
  total_risk_score: number;
  factors: RiskFactor[];
}

export interface RemediationStep {
  priority: number;
  action: string;
  rationale: string;
}

export interface AlertExplanation {
  detection_id: string;
  generated_at: number;
  trigger_reason: string;
  model_name: string | null;
  model_confidence: number | null;
  feature_contributions: FeatureContribution[];
  decision_path: DecisionPathStep[];
  historical_comparisons: HistoricalComparison[];
  behavioral_deviation_summary: string;
  mitre_explanations: MitreExplanation[];
  risk_reasoning: RiskReasoning;
  remediation: RemediationStep[];
  analyst_summary: string;
  executive_summary: string;
  llm_generated: boolean;
  warnings: string[];
}

// Mirrors services/soar-engine/soar_engine/models.py + service.py's response
// shapes, reached via soc-dashboard-api's /api/soar/* proxy (see
// app/routers/soar.py's own docstring on why this forwards rather than
// reads a shared volume -- soar-engine's routes include real writes).

export type SoarActionName =
  | "isolate_endpoint"
  | "kill_process"
  | "block_ip"
  | "disable_account"
  | "quarantine_file"
  | "notify_slack"
  | "notify_teams"
  | "open_jira_ticket"
  | "generate_servicenow_incident";

export type SoarRunStatus = "running" | "waiting_approval" | "completed" | "failed" | "rejected" | "expired";

export type SoarStepStatus =
  | "pending"
  | "awaiting_approval"
  | "approved"
  | "rejected"
  | "simulated"
  | "executed"
  | "failed"
  | "rolled_back"
  | "expired";

export interface SoarPlaybookStep {
  step_id: string;
  action: SoarActionName;
  params: Record<string, unknown>;
  requires_approval: boolean;
  description: string;
}

export interface SoarPlaybookCondition {
  field: string;
  operator: string;
  value: unknown;
}

export interface SoarPlaybookSummary {
  playbook_id: string;
  name: string;
  latest_version: number;
  status: "enabled" | "disabled";
  created_at: number;
  updated_at: number;
}

export interface SoarPlaybookDetail {
  playbook_id: string;
  name: string;
  description: string;
  trigger_match: "all" | "any";
  version: number;
  status: "enabled" | "disabled";
  conditions: SoarPlaybookCondition[];
  steps: SoarPlaybookStep[];
}

export interface SoarRunSummary {
  id: string;
  playbook_id: string;
  version: number;
  trigger_detection_id: string | null;
  simulate: boolean;
  status: SoarRunStatus;
  started_at: number;
  completed_at: number | null;
}

export interface SoarActionResultInfo {
  success: boolean;
  simulated: boolean;
  message: string;
  detail: Record<string, unknown>;
  rollback_token: Record<string, unknown> | null;
  reversible: boolean;
}

export interface SoarStepExecution {
  id: string;
  run_id: string;
  step_index: number;
  step_id: string;
  action: SoarActionName;
  params: Record<string, unknown>;
  requires_approval: boolean;
  simulate: boolean;
  status: SoarStepStatus;
  result: SoarActionResultInfo | null;
  error: string | null;
  approved_by: string | null;
  approved_at: number | null;
  executed_at: number | null;
  rolled_back_at: number | null;
}

export interface SoarRunDetail extends SoarRunSummary {
  steps: SoarStepExecution[];
}

export interface SoarPendingApproval {
  id: string;
  run_id: string;
  step_execution_id: string;
  status: "pending" | "approved" | "rejected" | "expired";
  requested_at: number;
  expires_at: number | null;
  decided_by: string | null;
  decided_at: number | null;
  reason: string | null;
}

export interface SoarAuditEntry {
  id: string;
  event_type: string;
  actor: string;
  detail: Record<string, unknown>;
  run_id: string | null;
  step_execution_id: string | null;
  playbook_id: string | null;
  created_at: number;
}
