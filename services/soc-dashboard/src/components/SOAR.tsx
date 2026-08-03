// SOAR: playbook list, pending approvals with real approve/reject
// actions, run history with per-step execution timeline, and the audit
// log. Reads/writes soc-dashboard-api's /api/soar/* proxy onto
// services/soar-engine's own FastAPI app -- the dashboard's only
// write path (approve/reject/trigger), same distinction app/routers/
// soar.py's own docstring draws.

import { Fragment, useState } from "react";
import { api } from "../api";
import { usePolling } from "../hooks";
import type { SoarPendingApproval, SoarRunSummary } from "../types";

const POLL_MS = 5000;
const APPROVER_STORAGE_KEY = "aisoc_soar_approver_name";

function statusStyle(status: string): { text: string; bg: string; ring: string } {
  if (["completed", "executed", "simulated", "approved"].includes(status)) {
    return { text: "text-severity-low", bg: "bg-severity-low/10", ring: "ring-severity-low/30" };
  }
  if (["failed", "rejected", "expired"].includes(status)) {
    return { text: "text-severity-critical", bg: "bg-severity-critical/10", ring: "ring-severity-critical/30" };
  }
  if (["waiting_approval", "awaiting_approval", "pending"].includes(status)) {
    return { text: "text-severity-medium", bg: "bg-severity-medium/10", ring: "ring-severity-medium/30" };
  }
  return { text: "text-base-400", bg: "bg-base-800/40", ring: "ring-base-700" };
}

function StatusBadge({ status }: { status: string }) {
  const style = statusStyle(status);
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-mono uppercase tracking-wide ring-1 ${style.bg} ${style.text} ${style.ring}`}>
      {status.replace(/_/g, " ")}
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

function ApprovalsPanel({ onDecided }: { onDecided: () => void }) {
  const pending = usePolling(() => api.soarPendingApprovals(), POLL_MS);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [approver, setApprover] = useState(() => window.localStorage.getItem(APPROVER_STORAGE_KEY) ?? "");
  const [error, setError] = useState<string | null>(null);

  const decide = async (approval: SoarPendingApproval, approve: boolean) => {
    const actor = approver.trim();
    if (!actor) {
      setError("Enter your name before approving or rejecting a step.");
      return;
    }
    window.localStorage.setItem(APPROVER_STORAGE_KEY, actor);
    setError(null);
    setBusyId(approval.id);
    try {
      if (approve) {
        await api.soarApproveStep(approval.step_execution_id, actor);
      } else {
        await api.soarRejectStep(approval.step_execution_id, actor);
      }
      pending.refetch();
      onDecided();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="panel">
      <div className="panel-title flex items-center justify-between">
        <span>Pending Approvals</span>
        <input
          value={approver}
          onChange={(e) => setApprover(e.target.value)}
          placeholder="Your name"
          className="rounded border border-base-700 bg-base-900 px-2 py-1 text-xs text-base-100"
        />
      </div>
      {error && <div className="px-4 pb-2 text-xs text-severity-critical">{error}</div>}
      {pending.data && pending.data.length === 0 ? (
        <div className="px-4 py-8 text-center text-sm text-base-400">No steps are waiting on approval right now.</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
                <th className="px-4 py-2">Run</th>
                <th className="px-4 py-2">Step</th>
                <th className="px-4 py-2">Requested</th>
                <th className="px-4 py-2">Expires</th>
                <th className="px-4 py-2">Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-base-800">
              {(pending.data ?? []).map((approval) => (
                <tr key={approval.id}>
                  <td className="px-4 py-2 font-mono text-xs text-base-300">{approval.run_id.slice(0, 8)}</td>
                  <td className="px-4 py-2 font-mono text-xs text-base-300">{approval.step_execution_id.slice(0, 8)}</td>
                  <td className="px-4 py-2 text-base-500">{formatEpoch(approval.requested_at)}</td>
                  <td className="px-4 py-2 text-base-500">{formatEpoch(approval.expires_at)}</td>
                  <td className="px-4 py-2">
                    <div className="flex gap-2">
                      <button
                        disabled={busyId === approval.id}
                        onClick={() => decide(approval, true)}
                        className="rounded bg-severity-low/15 px-2 py-1 text-xs font-medium text-severity-low ring-1 ring-severity-low/30 hover:bg-severity-low/25 disabled:opacity-50"
                      >
                        Approve
                      </button>
                      <button
                        disabled={busyId === approval.id}
                        onClick={() => decide(approval, false)}
                        className="rounded bg-severity-critical/15 px-2 py-1 text-xs font-medium text-severity-critical ring-1 ring-severity-critical/30 hover:bg-severity-critical/25 disabled:opacity-50"
                      >
                        Reject
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function PlaybooksPanel() {
  const playbooks = usePolling(() => api.soarPlaybooks(), POLL_MS);
  return (
    <div className="panel">
      <div className="panel-title">Playbooks</div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
              <th className="px-4 py-2">Name</th>
              <th className="px-4 py-2">Version</th>
              <th className="px-4 py-2">Status</th>
              <th className="px-4 py-2">Updated</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-base-800">
            {(playbooks.data ?? []).map((pb) => (
              <tr key={pb.playbook_id}>
                <td className="px-4 py-2 text-base-200">
                  {pb.name}
                  <div className="font-mono text-xs text-base-500">{pb.playbook_id}</div>
                </td>
                <td className="px-4 py-2 tabular-nums text-base-300">v{pb.latest_version}</td>
                <td className="px-4 py-2">
                  <StatusBadge status={pb.status} />
                </td>
                <td className="px-4 py-2 text-base-500">{formatEpoch(pb.updated_at)}</td>
              </tr>
            ))}
            {playbooks.data && playbooks.data.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-base-500">
                  No playbooks yet — see services/soar-engine/playbooks/ for samples covering all 9 actions.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RunStepList({ runId }: { runId: string }) {
  const detail = usePolling(() => api.soarRun(runId), POLL_MS, [runId]);
  if (!detail.data) return null;
  return (
    <tr>
      <td colSpan={5} className="bg-base-900/60 px-4 py-3">
        <div className="space-y-1">
          {detail.data.steps.map((step) => (
            <div key={step.id} className="flex items-center justify-between rounded border border-base-800 px-3 py-1.5 text-xs">
              <span className="font-mono text-base-300">
                {step.step_index + 1}. {step.step_id} <span className="text-base-500">({step.action})</span>
              </span>
              <span className="flex items-center gap-2">
                {step.result?.message && <span className="max-w-xs truncate text-base-500">{step.result.message}</span>}
                <StatusBadge status={step.status} />
              </span>
            </div>
          ))}
        </div>
      </td>
    </tr>
  );
}

function RunsPanel({ refreshKey }: { refreshKey: number }) {
  const runs = usePolling(() => api.soarRuns(undefined, undefined, 30), POLL_MS, [refreshKey]);
  const [expanded, setExpanded] = useState<string | null>(null);

  const toggle = (run: SoarRunSummary) => setExpanded((current) => (current === run.id ? null : run.id));

  return (
    <div className="panel">
      <div className="panel-title">Recent Runs</div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
              <th className="px-4 py-2">Playbook</th>
              <th className="px-4 py-2">Mode</th>
              <th className="px-4 py-2">Status</th>
              <th className="px-4 py-2">Started</th>
              <th className="px-4 py-2">Trigger</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-base-800">
            {(runs.data ?? []).map((run) => (
              <Fragment key={run.id}>
                <tr onClick={() => toggle(run)} className="cursor-pointer hover:bg-base-800/20">
                  <td className="px-4 py-2 font-mono text-base-200">{run.playbook_id}</td>
                  <td className="px-4 py-2 text-base-400">{run.simulate ? "simulate" : "real"}</td>
                  <td className="px-4 py-2">
                    <StatusBadge status={run.status} />
                  </td>
                  <td className="px-4 py-2 text-base-500">{formatEpoch(run.started_at)}</td>
                  <td className="px-4 py-2 font-mono text-xs text-base-500">
                    {run.trigger_detection_id ? run.trigger_detection_id.slice(0, 12) : "manual"}
                  </td>
                </tr>
                {expanded === run.id && <RunStepList runId={run.id} />}
              </Fragment>
            ))}
            {runs.data && runs.data.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-base-500">
                  No playbook runs yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function AuditPanel({ refreshKey }: { refreshKey: number }) {
  const audit = usePolling(() => api.soarAudit(undefined, undefined, 50), POLL_MS, [refreshKey]);
  return (
    <div className="panel">
      <div className="panel-title">Audit Log</div>
      <div className="max-h-[320px] overflow-y-auto overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-base-800 text-left text-xs font-mono uppercase tracking-wider text-base-400">
              <th className="px-4 py-2">Event</th>
              <th className="px-4 py-2">Actor</th>
              <th className="px-4 py-2">Playbook</th>
              <th className="px-4 py-2">When</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-base-800">
            {(audit.data ?? []).map((entry) => (
              <tr key={entry.id}>
                <td className="px-4 py-2 font-mono text-xs text-base-300">{entry.event_type}</td>
                <td className="px-4 py-2 text-base-400">{entry.actor}</td>
                <td className="px-4 py-2 font-mono text-xs text-base-500">{entry.playbook_id ?? "—"}</td>
                <td className="px-4 py-2 text-base-500">{formatEpoch(entry.created_at)}</td>
              </tr>
            ))}
            {audit.data && audit.data.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-base-500">
                  No audit entries yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SOAR() {
  const [refreshKey, setRefreshKey] = useState(0);
  const bumpRefresh = () => setRefreshKey((n) => n + 1);

  return (
    <div className="space-y-4">
      <ApprovalsPanel onDecided={bumpRefresh} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <PlaybooksPanel />
        <AuditPanel refreshKey={refreshKey} />
      </div>
      <RunsPanel refreshKey={refreshKey} />
    </div>
  );
}
