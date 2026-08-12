// UEBA: risk-ranked entities across all six behavioral entity types,
// a per-entity baseline-vs-actual score history chart, and the findings
// that drove those scores. Reads services/ueba-engine's SQLite store via
// soc-dashboard-api's /api/ueba/* endpoints -- same read-only-view-onto-
// another-service's-data pattern as ModelMonitoring.tsx.

import { useEffect, useState } from "react";
import { Line } from "react-chartjs-2";
import { api } from "../api";
import { usePolling } from "../hooks";
import type { EntityRiskInfo, UEBADetectionCategory, UEBAEntityType } from "../types";
import { EntityGraph } from "./EntityGraph";
import { UEBATimeline } from "./UEBATimeline";

const POLL_MS = 10000;

const ENTITY_TYPES: { id: UEBAEntityType | ""; label: string }[] = [
  { id: "", label: "All entity types" },
  { id: "user", label: "User" },
  { id: "device", label: "Device" },
  { id: "process", label: "Process" },
  { id: "application", label: "Application" },
  { id: "host", label: "Host" },
  { id: "network_destination", label: "Network Destination" },
];

const CATEGORY_LABELS: Record<UEBADetectionCategory, string> = {
  insider_threat: "Insider Threat",
  compromised_account: "Compromised Account",
  credential_abuse: "Credential Abuse",
  lateral_movement: "Lateral Movement",
  abnormal_login: "Abnormal Login",
};

function scoreStyle(score: number): { text: string; bg: string; ring: string } {
  if (score >= 70) return { text: "text-severity-critical", bg: "bg-severity-critical/10", ring: "ring-severity-critical/30" };
  if (score >= 40) return { text: "text-severity-high", bg: "bg-severity-high/10", ring: "ring-severity-high/30" };
  if (score >= 15) return { text: "text-severity-medium", bg: "bg-severity-medium/10", ring: "ring-severity-medium/30" };
  return { text: "text-severity-low", bg: "bg-severity-low/10", ring: "ring-severity-low/30" };
}

function ScoreBadge({ score }: { score: number }) {
  const style = scoreStyle(score);
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-mono tabular-nums ring-1 ${style.bg} ${style.text} ${style.ring}`}>
      {score.toFixed(1)}
    </span>
  );
}

function formatEpoch(seconds: number | null | undefined): string {
  if (!seconds) return "—";
  const deltaMs = Date.now() - seconds * 1000;
  const minutes = Math.round(deltaMs / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function UEBA() {
  const [entityTypeFilter, setEntityTypeFilter] = useState<UEBAEntityType | "">("");
  const [selected, setSelected] = useState<{ entityType: UEBAEntityType; entityId: string } | null>(null);

  const entities = usePolling(
    () => api.uebaEntities(entityTypeFilter || undefined, 50),
    POLL_MS,
    [entityTypeFilter],
  );
  const scoreHistory = usePolling(
    () => (selected ? api.uebaEntityScores(selected.entityType, selected.entityId, 50) : Promise.resolve([])),
    POLL_MS,
    [selected?.entityType, selected?.entityId],
  );
  const findings = usePolling(
    () => api.uebaFindings(selected?.entityType, selected?.entityId, 50),
    POLL_MS,
    [selected?.entityType, selected?.entityId],
  );
  // Unscoped, unlike `findings` above -- the timeline is a whole-fleet
  // "what happened, in order" feed, not tied to whichever entity happens
  // to be selected in the table.
  const allFindings = usePolling(() => api.uebaFindings(undefined, undefined, 30), POLL_MS);
  const graph = usePolling(() => api.uebaGraph(), POLL_MS);

  // Default to the highest-risk entity once the list loads.
  useEffect(() => {
    if (!selected && entities.data && entities.data.length > 0) {
      const top = entities.data[0];
      setSelected({ entityType: top.entity_type, entityId: top.entity_id });
    }
  }, [entities.data, selected]);

  const selectEntity = (row: EntityRiskInfo) => setSelected({ entityType: row.entity_type, entityId: row.entity_id });

  if (entities.data && entities.data.length === 0) {
    return (
      <div className="panel px-4 py-8 text-center text-sm text-base-400">
        No entities scored yet — services/ueba-engine needs at least one closed behavioral window (default 5
        minutes) before entities appear here. See services/ueba-engine/README.md.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={entityTypeFilter}
          onChange={(e) => setEntityTypeFilter(e.target.value as UEBAEntityType | "")}
          className="rounded border border-base-700 bg-base-900 px-3 py-1.5 text-sm text-base-100"
        >
          {ENTITY_TYPES.map((t) => (
            <option key={t.id} value={t.id}>
              {t.label}
            </option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="panel">
          <div className="panel-title">Risk-Ranked Entities</div>
          <div className="max-h-[420px] overflow-y-auto overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
                  <th className="px-4 py-2">Entity</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2">Score</th>
                  <th className="px-4 py-2">IF Score</th>
                  <th className="px-4 py-2">Last Scored</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-base-800">
                {(entities.data ?? []).map((row) => (
                  <tr
                    key={`${row.entity_type}:${row.entity_id}`}
                    onClick={() => selectEntity(row)}
                    className={`cursor-pointer ${
                      selected?.entityType === row.entity_type && selected?.entityId === row.entity_id
                        ? "bg-base-800/40"
                        : "hover:bg-base-800/20"
                    }`}
                  >
                    <td className="px-4 py-2 font-mono text-base-200">{row.entity_id}</td>
                    <td className="px-4 py-2 text-base-400">{row.entity_type}</td>
                    <td className="px-4 py-2">
                      <ScoreBadge score={row.total_score} />
                    </td>
                    <td className="px-4 py-2 tabular-nums text-base-300">
                      {row.isolation_forest_score != null ? row.isolation_forest_score.toFixed(1) : "—"}
                    </td>
                    <td className="px-4 py-2 text-base-500">{formatEpoch(row.scored_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-title">
            {selected ? `Score History — ${selected.entityType}/${selected.entityId}` : "Score History"}
          </div>
          <div className="px-4 pb-4">
            {scoreHistory.data && scoreHistory.data.length > 0 ? (
              <Line
                data={{
                  labels: scoreHistory.data.map((s) => formatEpoch(s.scored_at)),
                  datasets: [
                    {
                      label: "Risk Score",
                      data: scoreHistory.data.map((s) => s.total_score),
                      borderColor: "#e2823a",
                      backgroundColor: "rgba(226,130,58,0.15)",
                      fill: true,
                      tension: 0.25,
                    },
                  ],
                }}
                options={{ scales: { y: { min: 0, max: 100 } }, plugins: { legend: { display: false } } }}
                height={180}
              />
            ) : (
              <div className="py-8 text-center text-sm text-base-500">
                {selected ? "No score history yet for this entity." : "Select an entity to see its score history."}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <EntityGraph graph={graph.data ?? { nodes: [], edges: [] }} loading={graph.loading} />
        <UEBATimeline findings={allFindings.data ?? []} loading={allFindings.loading} />
      </div>

      <div className="panel">
        <div className="panel-title">{selected ? `Findings — ${selected.entityId}` : "Recent Findings"}</div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
                <th className="px-4 py-2">Category</th>
                <th className="px-4 py-2">Entity</th>
                <th className="px-4 py-2">Title</th>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2">Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-base-800">
              {(findings.data ?? []).map((f, i) => (
                <tr key={`${f.entity_type}:${f.entity_id}:${f.detected_at}:${i}`}>
                  <td className="px-4 py-2 text-base-300">{CATEGORY_LABELS[f.category]}</td>
                  <td className="px-4 py-2 font-mono text-base-200">
                    {f.entity_type}/{f.entity_id}
                  </td>
                  <td className="px-4 py-2 text-base-300">{f.title}</td>
                  <td className="px-4 py-2 tabular-nums text-base-300">{f.severity_points.toFixed(1)}</td>
                  <td className="px-4 py-2 text-base-500">{formatEpoch(f.detected_at)}</td>
                </tr>
              ))}
              {findings.data && findings.data.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-base-500">
                    No findings recorded.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
