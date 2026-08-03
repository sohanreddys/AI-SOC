// "unknown" is a distinct, honestly-rendered state from "healthy" — in
// demo mode there are no real per-service output files to check mtimes on,
// and data_store.py's system_health() deliberately reports "unknown"
// rather than faking "healthy" (see its docstring). The UI mirrors that:
// unknown gets its own neutral color, never green.

import type { ServiceHealth, SystemHealthResponse } from "../types";
import { formatRelativeTime } from "../format";

const STATUS_STYLES: Record<ServiceHealth["status"], { dot: string; text: string; label: string }> = {
  healthy: { dot: "bg-severity-low", text: "text-severity-low", label: "healthy" },
  stale: { dot: "bg-severity-medium", text: "text-severity-medium", label: "stale" },
  unknown: { dot: "bg-base-500", text: "text-base-400", label: "unknown" },
};

function serviceLabel(service: string): string {
  return service
    .split(/[-_]/)
    .map((w) => w[0]?.toUpperCase() + w.slice(1))
    .join(" ");
}

export function SystemHealth({ health, loading }: { health: SystemHealthResponse | null; loading: boolean }) {
  if (loading && !health) {
    return <div className="panel h-64 animate-pulse" />;
  }
  if (!health) return null;

  return (
    <div className="panel">
      <div className="panel-title">System Health</div>
      <div className="divide-y divide-base-800 px-4 pb-2">
        {health.services.map((svc) => {
          const style = STATUS_STYLES[svc.status];
          return (
            <div key={svc.service} className="flex items-center justify-between gap-3 py-2.5">
              <div className="flex items-center gap-2.5">
                <span className={`h-2 w-2 rounded-full ${style.dot}`} />
                <span className="text-sm text-base-100">{serviceLabel(svc.service)}</span>
              </div>
              <div className="text-right">
                <div className={`text-xs font-mono uppercase ${style.text}`}>{style.label}</div>
                <div className="text-[11px] text-base-500">
                  {svc.last_event_at ? formatRelativeTime(svc.last_event_at) : "no data"} · {svc.events_last_hour}/hr
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
