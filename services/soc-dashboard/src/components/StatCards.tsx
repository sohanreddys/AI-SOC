// Top-row KPI strip. `overall_risk_score` is a recency+severity weighted
// score computed server-side (see data_store.py's overview_stats docstring)
// — deliberately not just "count of critical alerts" so a single old
// critical doesn't dominate the headline number forever.

import type { OverviewStats } from "../types";
import { riskColor } from "../format";

function Card({ label, value, accent }: { label: string; value: string | number; accent?: string }) {
  return (
    <div className="panel px-4 py-3.5">
      <div className="text-xs font-mono uppercase tracking-wider text-base-400">{label}</div>
      <div className={`mt-1.5 text-2xl font-semibold tabular-nums ${accent ?? "text-base-100"}`}>{value}</div>
    </div>
  );
}

export function StatCards({ stats, loading }: { stats: OverviewStats | null; loading: boolean }) {
  if (loading && !stats) {
    return (
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-6">
        {Array.from({ length: 6 }).map((_, i) => (
          <div key={i} className="panel h-[74px] animate-pulse px-4 py-3.5" />
        ))}
      </div>
    );
  }
  if (!stats) return null;

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-6">
      <Card label="Overall Risk" value={Math.round(stats.overall_risk_score)} accent={riskColor(stats.overall_risk_score)} />
      <Card label="Total Alerts" value={stats.total_alerts} />
      <Card label="Critical" value={stats.critical_count} accent="text-severity-critical" />
      <Card label="High" value={stats.high_count} accent="text-severity-high" />
      <Card label="Avg Risk" value={stats.avg_risk_score.toFixed(1)} />
      <Card label="Active Hosts" value={stats.active_hosts} />
    </div>
  );
}
