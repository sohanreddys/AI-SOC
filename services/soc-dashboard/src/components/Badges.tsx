// Small, reusable visual atoms shared by every widget. Kept in one file
// since none of these is more than a few lines — splitting them out further
// would just add import noise for no organizational benefit.

import type { Severity } from "../types";
import { SEVERITY_STYLES, categoryLabel, riskColor } from "../format";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium ring-1 ${style.bg} ${style.text} ${style.ring}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
      {severity}
    </span>
  );
}

export function SeverityDot({ severity }: { severity: Severity }) {
  return <span className={`inline-block h-2 w-2 rounded-full ${SEVERITY_STYLES[severity].dot}`} />;
}

export function CategoryBadge({ category }: { category: string }) {
  return (
    <span className="inline-flex items-center rounded bg-base-800 px-2 py-0.5 text-xs font-mono text-base-300 ring-1 ring-base-600/60">
      {categoryLabel(category)}
    </span>
  );
}

export function RiskScore({ score }: { score: number }) {
  return <span className={`font-mono font-semibold tabular-nums ${riskColor(score)}`}>{Math.round(score)}</span>;
}

export function DemoDataBadge({ isDemo }: { isDemo: boolean }) {
  if (!isDemo) return null;
  return (
    <span className="inline-flex items-center gap-1.5 rounded bg-severity-medium/10 px-2.5 py-1 text-xs font-mono font-medium uppercase tracking-wider text-severity-medium ring-1 ring-severity-medium/30">
      <span className="h-1.5 w-1.5 rounded-full bg-severity-medium animate-pulse" />
      Demo Data
    </span>
  );
}

export function LiveDot({ connected }: { connected: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-mono text-base-400">
      <span
        className={`h-1.5 w-1.5 rounded-full ${connected ? "bg-severity-low animate-pulse" : "bg-base-500"}`}
      />
      {connected ? "live" : "offline"}
    </span>
  );
}

export function MitreChip({ techniqueId, techniqueName }: { techniqueId: string; techniqueName: string }) {
  return (
    <span
      title={techniqueName}
      className="inline-flex items-center rounded bg-accent-500/10 px-2 py-0.5 text-xs font-mono text-accent-300 ring-1 ring-accent-500/30"
    >
      {techniqueId}
    </span>
  );
}
