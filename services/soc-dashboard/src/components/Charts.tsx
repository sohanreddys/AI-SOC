// Chart.js registration lives here, once, so every chart component just
// imports react-chartjs-2 without repeating the controller/element setup.

import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import type { CategoryCount, SeverityCount, TimeseriesPoint } from "../types";
import { categoryLabel } from "../format";

ChartJS.register(
  ArcElement,
  BarElement,
  CategoryScale,
  LinearScale,
  LineElement,
  PointElement,
  Filler,
  Legend,
  Tooltip,
);

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#e0475c",
  high: "#e2823a",
  medium: "#d6b23c",
  low: "#4d8fc4",
  info: "#64748b",
};

const TOOLTIP_BASE = {
  backgroundColor: "#111722",
  borderColor: "#1f2937",
  borderWidth: 1,
  titleColor: "#e7edf5",
  bodyColor: "#cbd5e1",
  padding: 8,
  boxPadding: 4,
};

export function SeverityDoughnut({ data }: { data: SeverityCount[] }) {
  const ordered = ["critical", "high", "medium", "low", "info"].map(
    (sev) => data.find((d) => d.severity === sev)?.count ?? 0,
  );
  return (
    <Doughnut
      data={{
        labels: ["Critical", "High", "Medium", "Low", "Info"],
        datasets: [
          {
            data: ordered,
            backgroundColor: Object.values(SEVERITY_COLORS),
            borderColor: "#0d1117",
            borderWidth: 2,
          },
        ],
      }}
      options={{
        plugins: {
          legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 10, font: { size: 11 } } },
          tooltip: TOOLTIP_BASE,
        },
        cutout: "65%",
      }}
    />
  );
}

export function AlertsTimeseriesChart({ data }: { data: TimeseriesPoint[] }) {
  return (
    <Line
      data={{
        labels: data.map((p) => new Date(p.bucket).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })),
        datasets: [
          {
            label: "Alerts",
            data: data.map((p) => p.count),
            borderColor: "#6ea8d8",
            backgroundColor: "rgba(110,168,216,0.15)",
            fill: true,
            tension: 0.3,
            pointRadius: 0,
            borderWidth: 2,
          },
        ],
      }}
      options={{
        plugins: { legend: { display: false }, tooltip: TOOLTIP_BASE },
        scales: {
          x: { ticks: { color: "#64748b", maxTicksLimit: 8, font: { size: 10 } }, grid: { color: "#1f2937" } },
          y: { ticks: { color: "#64748b", font: { size: 10 } }, grid: { color: "#1f2937" }, beginAtZero: true },
        },
      }}
    />
  );
}

export function CategoryBarChart({ data }: { data: CategoryCount[] }) {
  const sorted = [...data].sort((a, b) => b.count - a.count).slice(0, 8);
  return (
    <Bar
      data={{
        labels: sorted.map((d) => categoryLabel(d.category)),
        datasets: [
          {
            label: "Detections",
            data: sorted.map((d) => d.count),
            backgroundColor: "#4d8fc4",
            borderRadius: 3,
          },
        ],
      }}
      options={{
        indexAxis: "y" as const,
        plugins: { legend: { display: false }, tooltip: TOOLTIP_BASE },
        scales: {
          x: { ticks: { color: "#64748b", font: { size: 10 } }, grid: { color: "#1f2937" }, beginAtZero: true },
          y: { ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { display: false } },
        },
      }}
    />
  );
}
