import type { TopAttacker } from "../types";
import { formatRelativeTime, riskColor } from "../format";
import { CategoryBadge } from "./Badges";

export function TopAttackers({ attackers, loading }: { attackers: TopAttacker[]; loading: boolean }) {
  if (loading && attackers.length === 0) {
    return <div className="panel h-64 animate-pulse" />;
  }

  const maxCount = Math.max(1, ...attackers.map((a) => a.alert_count));

  return (
    <div className="panel">
      <div className="panel-title">Top Attackers</div>
      <div className="space-y-3 px-4 pb-4">
        {attackers.length === 0 && <p className="py-6 text-center text-sm text-base-500">No attacker activity.</p>}
        {attackers.map((attacker, i) => (
          <div key={attacker.host} className="flex items-center gap-3">
            <span className="w-4 text-xs font-mono text-base-500">{i + 1}</span>
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline justify-between gap-2">
                <span className="truncate font-mono text-sm text-base-100">{attacker.host}</span>
                <span className={`font-mono text-sm font-semibold ${riskColor(attacker.max_risk_score)}`}>
                  {Math.round(attacker.max_risk_score)}
                </span>
              </div>
              <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-base-800">
                <div
                  className="h-full rounded-full bg-accent-500"
                  style={{ width: `${(attacker.alert_count / maxCount) * 100}%` }}
                />
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                <span className="text-xs text-base-500">
                  {attacker.alert_count} alerts · {formatRelativeTime(attacker.last_seen)}
                </span>
                {attacker.categories.slice(0, 3).map((cat) => (
                  <CategoryBadge key={cat} category={cat} />
                ))}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
