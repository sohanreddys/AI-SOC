// Clusters (built server-side by aggregation.py's cluster_detections, via
// the /api/incidents/timeline endpoint) group related detections on the
// same host within a time window — a vertical timeline reads naturally
// as "what happened, in order" rather than a flat alert list would.

import type { IncidentClusterSummary } from "../types";
import { formatClockTime } from "../format";
import { CategoryBadge, SeverityDot } from "./Badges";

export function IncidentTimeline({ clusters, loading }: { clusters: IncidentClusterSummary[]; loading: boolean }) {
  if (loading && clusters.length === 0) {
    return <div className="panel h-64 animate-pulse" />;
  }

  return (
    <div className="panel">
      <div className="panel-title">Incident Timeline</div>
      <div className="max-h-[520px] overflow-y-auto px-4 pb-4">
        {clusters.length === 0 && <p className="py-6 text-center text-sm text-base-500">No clustered incidents.</p>}
        <ol className="relative ml-2 space-y-5 border-l border-base-700/60 pl-5">
          {clusters.map((cluster) => (
            <li key={cluster.cluster_id} className="relative">
              <span className="absolute -left-[26px] top-1 flex h-3 w-3 items-center justify-center">
                <SeverityDot severity={cluster.max_severity} />
              </span>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="font-mono text-sm font-semibold text-base-100">{cluster.host}</span>
                <span className="text-xs text-base-500">
                  {formatClockTime(cluster.start_time)} – {formatClockTime(cluster.end_time)}
                </span>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {cluster.categories.map((cat) => (
                  <CategoryBadge key={cat} category={cat} />
                ))}
              </div>
              <div className="mt-1.5 text-xs text-base-400">
                {cluster.detection_count} detection{cluster.detection_count === 1 ? "" : "s"} · max risk{" "}
                <span className="font-mono text-base-200">{Math.round(cluster.max_risk_score)}</span>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
