// Model monitoring: registry/versioning, precision/recall/F1/ROC-AUC/
// FPR/FNR, confidence distribution, and drift (data/concept/prediction)
// for whichever model+version an operator selects. Reads
// services/model-monitor's SQLite stores via soc-dashboard-api's
// /api/model-monitoring/* endpoints (see that router's own docstring on
// why this is a read-only view onto a separate service's data, the same
// "communicate through the published data contract" principle every
// other widget in this dashboard already follows for JSONL.

import { useEffect, useState } from "react";
import { Bar, Line } from "react-chartjs-2";
import { api } from "../api";
import { usePolling } from "../hooks";
import type { DeploymentStage, DriftType } from "../types";

const POLL_MS = 10000;

const STAGE_STYLES: Record<DeploymentStage, { text: string; bg: string; ring: string }> = {
  production: { text: "text-severity-low", bg: "bg-severity-low/10", ring: "ring-severity-low/30" },
  canary: { text: "text-severity-medium", bg: "bg-severity-medium/10", ring: "ring-severity-medium/30" },
  shadow: { text: "text-accent-300", bg: "bg-accent-500/10", ring: "ring-accent-500/30" },
  staging: { text: "text-base-300", bg: "bg-base-700/40", ring: "ring-base-600/40" },
  archived: { text: "text-base-500", bg: "bg-base-800", ring: "ring-base-700/40" },
};

const DRIFT_LABELS: Record<DriftType, string> = {
  data: "Data Drift",
  concept: "Concept Drift",
  prediction: "Prediction Drift",
};

function StageBadge({ stage }: { stage: DeploymentStage }) {
  const style = STAGE_STYLES[stage];
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-mono uppercase tracking-wide ring-1 ${style.bg} ${style.text} ${style.ring}`}>
      {stage}
    </span>
  );
}

function MetricCard({ label, value }: { label: string; value: string }) {
  return (
    <div className="panel px-4 py-3.5">
      <div className="text-xs font-mono uppercase tracking-wider text-base-400">{label}</div>
      <div className="mt-1.5 text-2xl font-semibold tabular-nums text-base-100">{value}</div>
    </div>
  );
}

function formatEpoch(seconds: number | null): string {
  if (!seconds) return "—";
  const deltaMs = Date.now() - seconds * 1000;
  const minutes = Math.round(deltaMs / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function ModelMonitoring() {
  const [modelName, setModelName] = useState<string | null>(null);
  const [version, setVersion] = useState<number | null>(null);

  const models = usePolling(() => api.modelMonitorModels(), POLL_MS);
  const versions = usePolling(
    () => (modelName ? api.modelMonitorVersions(modelName) : Promise.resolve([])),
    POLL_MS,
    [modelName],
  );
  const metricsHistory = usePolling(
    () => (modelName && version ? api.modelMonitorMetrics(modelName, version, 30) : Promise.resolve([])),
    POLL_MS,
    [modelName, version],
  );
  const drift = usePolling(
    () => (modelName && version ? api.modelMonitorDrift(modelName, version) : Promise.resolve([])),
    POLL_MS,
    [modelName, version],
  );
  const confidence = usePolling(
    () => (modelName && version ? api.modelMonitorConfidence(modelName, version) : Promise.resolve(null)),
    POLL_MS,
    [modelName, version],
  );

  // Default to the first model once the list loads; default to the
  // PRODUCTION version once versions load, falling back to the latest.
  useEffect(() => {
    if (!modelName && models.data && models.data.length > 0) setModelName(models.data[0]);
  }, [models.data, modelName]);

  useEffect(() => {
    if (!versions.data || versions.data.length === 0) return;
    const production = versions.data.find((v) => v.stage === "production");
    setVersion((current) =>
      current && versions.data!.some((v) => v.version === current) ? current : (production ?? versions.data![0]).version,
    );
  }, [versions.data]);

  if (models.data && models.data.length === 0) {
    return (
      <div className="panel px-4 py-8 text-center text-sm text-base-400">
        No models registered yet — see services/model-monitor/README.md to register a model version and start
        recording predictions.
      </div>
    );
  }

  const latestMetrics = metricsHistory.data?.[0] ?? null;
  const selectedVersionInfo = versions.data?.find((v) => v.version === version) ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={modelName ?? ""}
          onChange={(e) => {
            setModelName(e.target.value);
            setVersion(null);
          }}
          className="rounded border border-base-700 bg-base-900 px-3 py-1.5 text-sm text-base-100"
        >
          {(models.data ?? []).map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>
        <select
          value={version ?? ""}
          onChange={(e) => setVersion(Number(e.target.value))}
          className="rounded border border-base-700 bg-base-900 px-3 py-1.5 text-sm text-base-100"
        >
          {(versions.data ?? []).map((v) => (
            <option key={v.version} value={v.version}>
              v{v.version} ({v.stage})
            </option>
          ))}
        </select>
        {selectedVersionInfo && <StageBadge stage={selectedVersionInfo.stage} />}
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-4">
        <MetricCard label="Precision" value={latestMetrics ? latestMetrics.precision.toFixed(3) : "—"} />
        <MetricCard label="Recall" value={latestMetrics ? latestMetrics.recall.toFixed(3) : "—"} />
        <MetricCard label="F1 Score" value={latestMetrics ? latestMetrics.f1.toFixed(3) : "—"} />
        <MetricCard label="ROC-AUC" value={latestMetrics?.roc_auc != null ? latestMetrics.roc_auc.toFixed(3) : "—"} />
        <MetricCard label="False Positive Rate" value={latestMetrics ? latestMetrics.false_positive_rate.toFixed(3) : "—"} />
        <MetricCard label="False Negative Rate" value={latestMetrics ? latestMetrics.false_negative_rate.toFixed(3) : "—"} />
        <MetricCard label="Predictions" value={latestMetrics ? latestMetrics.n_samples.toLocaleString() : "—"} />
        <MetricCard
          label="Avg Latency"
          value={latestMetrics?.avg_latency_ms != null ? `${latestMetrics.avg_latency_ms.toFixed(2)}ms` : "—"}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="panel">
          <div className="panel-title">F1 Trend</div>
          <div className="px-4 pb-4">
            {metricsHistory.data && metricsHistory.data.length > 0 ? (
              <Line
                data={{
                  labels: [...metricsHistory.data].reverse().map((m) => formatEpoch(m.computed_at)),
                  datasets: [
                    {
                      label: "F1",
                      data: [...metricsHistory.data].reverse().map((m) => m.f1),
                      borderColor: "#4d8fc4",
                      backgroundColor: "rgba(77,143,196,0.15)",
                      fill: true,
                      tension: 0.25,
                    },
                  ],
                }}
                options={{ scales: { y: { min: 0, max: 1 } }, plugins: { legend: { display: false } } }}
                height={180}
              />
            ) : (
              <div className="py-8 text-center text-sm text-base-500">No metric snapshots yet for this version.</div>
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-title">Confidence Distribution</div>
          <div className="px-4 pb-4">
            {confidence.data && confidence.data.n_samples > 0 ? (
              <Bar
                data={{
                  labels: confidence.data.bin_edges.slice(0, -1).map((edge, i) => `${edge.toFixed(1)}–${confidence.data!.bin_edges[i + 1].toFixed(1)}`),
                  datasets: [{ label: "Predictions", data: confidence.data.bin_counts, backgroundColor: "#4d8fc4" }],
                }}
                options={{ plugins: { legend: { display: false } } }}
                height={180}
              />
            ) : (
              <div className="py-8 text-center text-sm text-base-500">No predictions recorded yet for this version.</div>
            )}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title">Drift</div>
        <div className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-3">
          {(["data", "concept", "prediction"] as DriftType[]).map((type) => {
            const report = drift.data?.find((r) => r.drift_type === type);
            return (
              <div key={type} className="rounded border border-base-700/60 bg-base-900 px-3 py-3">
                <div className="text-xs font-mono uppercase tracking-wider text-base-400">{DRIFT_LABELS[type]}</div>
                {report ? (
                  <>
                    <div className={`mt-1 text-xl font-semibold tabular-nums ${report.is_drifting ? "text-severity-high" : "text-severity-low"}`}>
                      {report.score.toFixed(3)}
                    </div>
                    <div className="text-[11px] text-base-500">
                      threshold {report.threshold.toFixed(3)} · {report.is_drifting ? "drifting" : "stable"}
                    </div>
                  </>
                ) : (
                  <div className="mt-1 text-sm text-base-500">not yet evaluated</div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      <div className="panel">
        <div className="panel-title">Model Registry</div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
                <th className="px-4 py-2">Version</th>
                <th className="px-4 py-2">Stage</th>
                <th className="px-4 py-2">Training F1</th>
                <th className="px-4 py-2">Canary %</th>
                <th className="px-4 py-2">Registered</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-base-800">
              {(versions.data ?? []).map((v) => (
                <tr key={v.version} className={v.version === version ? "bg-base-800/40" : undefined}>
                  <td className="px-4 py-2 font-mono text-base-200">v{v.version}</td>
                  <td className="px-4 py-2">
                    <StageBadge stage={v.stage} />
                  </td>
                  <td className="px-4 py-2 tabular-nums text-base-300">
                    {v.training_metrics.f1 != null ? v.training_metrics.f1.toFixed(3) : "—"}
                  </td>
                  <td className="px-4 py-2 tabular-nums text-base-300">
                    {v.stage === "canary" ? `${Math.round(v.canary_traffic_pct * 100)}%` : "—"}
                  </td>
                  <td className="px-4 py-2 text-base-500">{formatEpoch(v.registered_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
