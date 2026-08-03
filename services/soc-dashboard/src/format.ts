import type { Severity } from "./types";

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";
  const diffSeconds = Math.round((Date.now() - then) / 1000);
  if (diffSeconds < 5) return "just now";
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const minutes = Math.round(diffSeconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  return `${days}d ago`;
}

export function formatClockTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function sortBySeverity<T extends { severity: Severity }>(items: T[]): T[] {
  return [...items].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

export const SEVERITY_STYLES: Record<Severity, { dot: string; text: string; bg: string; ring: string }> = {
  critical: { dot: "bg-severity-critical", text: "text-severity-critical", bg: "bg-severity-critical/10", ring: "ring-severity-critical/30" },
  high: { dot: "bg-severity-high", text: "text-severity-high", bg: "bg-severity-high/10", ring: "ring-severity-high/30" },
  medium: { dot: "bg-severity-medium", text: "text-severity-medium", bg: "bg-severity-medium/10", ring: "ring-severity-medium/30" },
  low: { dot: "bg-severity-low", text: "text-severity-low", bg: "bg-severity-low/10", ring: "ring-severity-low/30" },
  info: { dot: "bg-severity-info", text: "text-severity-info", bg: "bg-severity-info/10", ring: "ring-severity-info/30" },
};

export function riskColor(score: number): string {
  if (score >= 85) return "text-severity-critical";
  if (score >= 65) return "text-severity-high";
  if (score >= 40) return "text-severity-medium";
  return "text-severity-low";
}

export function categoryLabel(category: string): string {
  return category
    .split("_")
    .map((word) => word[0]?.toUpperCase() + word.slice(1))
    .join(" ");
}
