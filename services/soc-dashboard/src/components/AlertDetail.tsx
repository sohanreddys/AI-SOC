// Slide-over rather than a routed page — alerts are inspected in the
// context of whatever list produced them (filtered table, timeline
// cluster, attacker profile), so keeping selection as local state avoids
// losing that context on navigation.

import type { Alert } from "../types";
import { formatClockTime } from "../format";
import { CategoryBadge, MitreChip, RiskScore, SeverityBadge } from "./Badges";
import { AlertExplanationPanel } from "./AlertExplanation";

export function AlertDetail({ alert, onClose }: { alert: Alert | null; onClose: () => void }) {
  if (!alert) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" onClick={onClose}>
      <div
        className="h-full w-full max-w-lg overflow-y-auto border-l border-base-700/60 bg-base-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-base-700/60 px-5 py-4">
          <div>
            <div className="mb-1.5 flex items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <CategoryBadge category={alert.category} />
            </div>
            <h2 className="text-base font-semibold text-base-100">{alert.title}</h2>
          </div>
          <button onClick={onClose} className="rounded p-1 text-base-400 hover:bg-base-800 hover:text-base-100">
            ✕
          </button>
        </div>

        <div className="space-y-5 px-5 py-4">
          <p className="text-sm leading-relaxed text-base-300">{alert.description}</p>

          {alert.ai_summary && (
            <div className="rounded-md border border-accent-500/30 bg-accent-500/5 px-3 py-2.5">
              <div className="mb-1 text-xs font-mono uppercase tracking-wider text-accent-300">AI Summary</div>
              <p className="text-sm text-base-200">{alert.ai_summary}</p>
            </div>
          )}

          <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-sm">
            <div>
              <dt className="text-xs text-base-500">Risk Score</dt>
              <dd className="mt-0.5">
                <RiskScore score={alert.risk_score} />
              </dd>
            </div>
            <div>
              <dt className="text-xs text-base-500">False Positive Prob.</dt>
              <dd className="mt-0.5 font-mono text-base-200">
                {alert.false_positive_probability != null ? `${(alert.false_positive_probability * 100).toFixed(0)}%` : "—"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-base-500">Host</dt>
              <dd className="mt-0.5 font-mono text-base-200">{alert.host}</dd>
            </div>
            <div>
              <dt className="text-xs text-base-500">User</dt>
              <dd className="mt-0.5 font-mono text-base-200">{alert.user ?? "—"}</dd>
            </div>
            <div>
              <dt className="text-xs text-base-500">Engine</dt>
              <dd className="mt-0.5 font-mono text-base-200">{alert.engine}</dd>
            </div>
            <div>
              <dt className="text-xs text-base-500">Rule ID</dt>
              <dd className="mt-0.5 font-mono text-base-200">{alert.rule_id}</dd>
            </div>
            <div className="col-span-2">
              <dt className="text-xs text-base-500">Timestamp</dt>
              <dd className="mt-0.5 font-mono text-base-200">{formatClockTime(alert.timestamp)}</dd>
            </div>
          </dl>

          {alert.mitre_mapping.length > 0 && (
            <div>
              <div className="mb-1.5 text-xs font-mono uppercase tracking-wider text-base-400">MITRE ATT&CK</div>
              <div className="flex flex-wrap gap-1.5">
                {alert.mitre_mapping.map((m) => (
                  <MitreChip key={m.technique_id} techniqueId={m.technique_id} techniqueName={m.technique_name} />
                ))}
              </div>
            </div>
          )}

          {alert.evidence.length > 0 && (
            <div>
              <div className="mb-1.5 text-xs font-mono uppercase tracking-wider text-base-400">Evidence</div>
              <div className="space-y-1.5">
                {alert.evidence.map((e) => (
                  <div key={e.event_id} className="rounded border border-base-700/60 bg-base-850 px-2.5 py-2 text-xs">
                    <div className="mb-0.5 flex justify-between text-base-500">
                      <span className="font-mono">{e.event_id}</span>
                      <span>{formatClockTime(e.timestamp)}</span>
                    </div>
                    <div className="text-base-300">{e.summary}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <AlertExplanationPanel key={alert.id} detectionId={alert.id} />
        </div>
      </div>
    </div>
  );
}
