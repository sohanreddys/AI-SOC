// Filtering happens server-side (see api.ts's listAlerts -> GET /api/alerts
// with query params) rather than filtering an in-memory list client-side —
// this keeps the table correct even when the backend holds far more alerts
// than are loaded into the browser at once (pagination via limit/offset).

import { useState } from "react";
import type { Alert, AlertFilters, Severity } from "../types";
import { formatRelativeTime } from "../format";
import { CategoryBadge, RiskScore, SeverityBadge } from "./Badges";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

interface AlertsTableProps {
  alerts: Alert[];
  total: number;
  filters: AlertFilters;
  onFiltersChange: (filters: AlertFilters) => void;
  loading: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onSelectAlert: (alert: Alert) => void;
}

export function AlertsTable({
  alerts,
  total,
  filters,
  onFiltersChange,
  loading,
  page,
  pageSize,
  onPageChange,
  onSelectAlert,
}: AlertsTableProps) {
  const [categoryInput, setCategoryInput] = useState(filters.category ?? "");
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="panel overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b border-base-700/60 px-4 py-3">
        <span className="panel-title !p-0">Alerts</span>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <select
            value={filters.severity ?? ""}
            onChange={(e) => onFiltersChange({ ...filters, severity: e.target.value || undefined })}
            className="rounded border border-base-600/60 bg-base-800 px-2 py-1 text-xs text-base-200 focus:outline-none focus:ring-1 focus:ring-accent-500"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input
            value={categoryInput}
            onChange={(e) => setCategoryInput(e.target.value)}
            onBlur={() => onFiltersChange({ ...filters, category: categoryInput || undefined })}
            onKeyDown={(e) => e.key === "Enter" && onFiltersChange({ ...filters, category: categoryInput || undefined })}
            placeholder="category…"
            className="w-32 rounded border border-base-600/60 bg-base-800 px-2 py-1 text-xs text-base-200 placeholder:text-base-500 focus:outline-none focus:ring-1 focus:ring-accent-500"
          />
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-base-700/60 text-left text-xs font-mono uppercase tracking-wider text-base-500">
              <th className="px-4 py-2 font-medium">Severity</th>
              <th className="px-4 py-2 font-medium">Risk</th>
              <th className="px-4 py-2 font-medium">Title</th>
              <th className="px-4 py-2 font-medium">Host</th>
              <th className="px-4 py-2 font-medium">Category</th>
              <th className="px-4 py-2 font-medium">When</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((alert) => (
              <tr
                key={alert.id}
                onClick={() => onSelectAlert(alert)}
                className="cursor-pointer border-b border-base-800 last:border-0 hover:bg-base-800/60"
              >
                <td className="px-4 py-2.5">
                  <SeverityBadge severity={alert.severity} />
                </td>
                <td className="px-4 py-2.5">
                  <RiskScore score={alert.risk_score} />
                </td>
                <td className="max-w-xs truncate px-4 py-2.5 text-base-100">{alert.title}</td>
                <td className="px-4 py-2.5 font-mono text-xs text-base-300">{alert.host}</td>
                <td className="px-4 py-2.5">
                  <CategoryBadge category={alert.category} />
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 text-xs text-base-400">
                  {formatRelativeTime(alert.timestamp)}
                </td>
              </tr>
            ))}
            {!loading && alerts.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-sm text-base-500">
                  No alerts match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between border-t border-base-700/60 px-4 py-2.5 text-xs text-base-400">
        <span>
          {total === 0 ? "0" : `${page * pageSize + 1}–${Math.min(total, (page + 1) * pageSize)}`} of {total}
        </span>
        <div className="flex gap-1">
          <button
            disabled={page === 0}
            onClick={() => onPageChange(page - 1)}
            className="rounded px-2 py-1 hover:bg-base-800 disabled:opacity-30"
          >
            ‹ prev
          </button>
          <button
            disabled={page >= totalPages - 1}
            onClick={() => onPageChange(page + 1)}
            className="rounded px-2 py-1 hover:bg-base-800 disabled:opacity-30"
          >
            next ›
          </button>
        </div>
      </div>
    </div>
  );
}
