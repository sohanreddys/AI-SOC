// Same vertical-timeline convention IncidentTimeline.tsx already
// establishes for detection clusters, applied here to UEBA findings --
// "what happened, to whom, in order" reads naturally as a timeline in a
// way the flat findings table (still useful for scanning/filtering)
// doesn't.

import type { UEBADetectionCategory, UEBAFindingInfo } from "../types";

const CATEGORY_LABELS: Record<UEBADetectionCategory, string> = {
  insider_threat: "Insider Threat",
  compromised_account: "Compromised Account",
  credential_abuse: "Credential Abuse",
  lateral_movement: "Lateral Movement",
  abnormal_login: "Abnormal Login",
};

function severityColor(points: number): string {
  if (points >= 35) return "bg-severity-critical";
  if (points >= 25) return "bg-severity-high";
  if (points >= 15) return "bg-severity-medium";
  return "bg-severity-low";
}

function formatClockTime(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

export function UEBATimeline({ findings, loading }: { findings: UEBAFindingInfo[]; loading: boolean }) {
  if (loading && findings.length === 0) {
    return <div className="panel h-64 animate-pulse" />;
  }

  return (
    <div className="panel">
      <div className="panel-title">Behavioral Timeline</div>
      <div className="max-h-[420px] overflow-y-auto px-4 pb-4">
        {findings.length === 0 && <p className="py-6 text-center text-sm text-base-500">No findings yet.</p>}
        <ol className="relative ml-2 space-y-5 border-l border-base-700/60 pl-5">
          {findings.map((f, i) => (
            <li key={`${f.entity_type}:${f.entity_id}:${f.detected_at}:${i}`} className="relative">
              <span className="absolute -left-[26px] top-1 flex h-3 w-3 items-center justify-center">
                <span className={`h-2 w-2 rounded-full ${severityColor(f.severity_points)}`} />
              </span>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="font-mono text-sm font-semibold text-base-100">
                  {f.entity_type}/{f.entity_id}
                </span>
                <span className="text-xs text-base-500">{formatClockTime(f.detected_at)}</span>
              </div>
              <div className="mt-1 text-sm text-base-300">{f.title}</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-mono uppercase tracking-wide ring-1 ring-base-600/40 text-base-300">
                  {CATEGORY_LABELS[f.category]}
                </span>
                <span className="text-xs text-base-500">severity {f.severity_points.toFixed(1)}</span>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
