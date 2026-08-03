// Grouped by tactic (the ATT&CK kill-chain phase) rather than a flat grid
// of technique IDs — a SOC analyst scanning for coverage gaps thinks in
// terms of "which phases of the kill chain are we seeing," not raw IDs.

import type { MitreHeatmapCell } from "../types";

function intensityClass(count: number, max: number): string {
  const ratio = max === 0 ? 0 : count / max;
  if (ratio >= 0.75) return "bg-severity-critical/70 text-white";
  if (ratio >= 0.5) return "bg-severity-high/60 text-white";
  if (ratio >= 0.25) return "bg-severity-medium/50 text-base-900";
  if (ratio > 0) return "bg-accent-500/30 text-base-100";
  return "bg-base-800 text-base-500";
}

export function MitreHeatmap({ cells, loading }: { cells: MitreHeatmapCell[]; loading: boolean }) {
  if (loading && cells.length === 0) {
    return <div className="panel h-64 animate-pulse" />;
  }

  const max = Math.max(1, ...cells.map((c) => c.count));
  const byTactic = new Map<string, MitreHeatmapCell[]>();
  for (const cell of cells) {
    const list = byTactic.get(cell.tactic) ?? [];
    list.push(cell);
    byTactic.set(cell.tactic, list);
  }

  return (
    <div className="panel">
      <div className="panel-title">MITRE ATT&CK Heatmap</div>
      <div className="space-y-3 px-4 pb-4">
        {cells.length === 0 && <p className="py-6 text-center text-sm text-base-500">No technique data yet.</p>}
        {[...byTactic.entries()].map(([tactic, tacticCells]) => (
          <div key={tactic}>
            <div className="mb-1.5 text-xs font-mono uppercase tracking-wider text-base-400">
              {tactic.replace(/-/g, " ")}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {tacticCells.map((cell) => (
                <div
                  key={cell.technique_id}
                  title={`${cell.technique_name} — ${cell.count} detection${cell.count === 1 ? "" : "s"}`}
                  className={`flex h-12 w-16 flex-col items-center justify-center rounded text-xs font-mono ${intensityClass(cell.count, max)}`}
                >
                  <span>{cell.technique_id}</span>
                  <span className="text-[10px] opacity-80">{cell.count}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
