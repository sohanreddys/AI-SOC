// App shell: a fixed sidebar for section navigation and a topbar carrying
// global, cross-section state (search, live/demo indicators). Kept as plain
// state lifted into App.tsx rather than a router — this is a single-page
// operator console with a handful of sections, not a multi-route app, so
// react-router would add a dependency without buying anything.

import type { ReactNode } from "react";
import { DemoDataBadge, LiveDot } from "./Badges";

export const SECTIONS = [
  { id: "overview", label: "Overview", icon: "◧" },
  { id: "alerts", label: "Alerts", icon: "▲" },
  { id: "timeline", label: "Incident Timeline", icon: "≋" },
  { id: "mitre", label: "MITRE Heatmap", icon: "▦" },
  { id: "network", label: "Network Graph", icon: "◈" },
  { id: "attackers", label: "Top Attackers", icon: "☠" },
  { id: "models", label: "Model Monitoring", icon: "◎" },
  { id: "ueba", label: "UEBA", icon: "◭" },
  { id: "soar", label: "SOAR", icon: "⚙" },
  { id: "health", label: "System Health", icon: "♥" },
] as const;

export type SectionId = (typeof SECTIONS)[number]["id"];

interface LayoutProps {
  activeSection: SectionId;
  onSelectSection: (id: SectionId) => void;
  isDemoData: boolean;
  liveConnected: boolean;
  lastUpdated: string | null;
  searchValue: string;
  onSearchChange: (value: string) => void;
  children: ReactNode;
}

export function Layout({
  activeSection,
  onSelectSection,
  isDemoData,
  liveConnected,
  lastUpdated,
  searchValue,
  onSearchChange,
  children,
}: LayoutProps) {
  return (
    <div className="flex h-screen overflow-hidden bg-base-950">
      <aside className="flex w-56 flex-shrink-0 flex-col border-r border-base-700/60 bg-base-900">
        <div className="flex items-center gap-2 px-4 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded bg-accent-500/15 font-mono text-accent-300">
            AI
          </div>
          <div>
            <div className="text-sm font-semibold text-base-100">AI-SOC</div>
            <div className="text-[11px] text-base-400">Security Operations</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 px-2 py-2">
          {SECTIONS.map((section) => (
            <button
              key={section.id}
              onClick={() => onSelectSection(section.id)}
              className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm transition-colors ${
                activeSection === section.id
                  ? "bg-accent-500/15 text-accent-300"
                  : "text-base-300 hover:bg-base-800 hover:text-base-100"
              }`}
            >
              <span className="w-4 text-center text-base-400">{section.icon}</span>
              {section.label}
            </button>
          ))}
        </nav>
        <div className="border-t border-base-700/60 px-4 py-3 text-[11px] text-base-500">
          Phase 7 · SOC Dashboard
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-shrink-0 items-center gap-4 border-b border-base-700/60 bg-base-900/60 px-6 py-3">
          <div className="relative flex-1 max-w-md">
            <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-base-500">⌕</span>
            <input
              value={searchValue}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search alerts, hosts, MITRE IDs…"
              className="w-full rounded-md border border-base-600/60 bg-base-800 py-1.5 pl-9 pr-3 text-sm text-base-100 placeholder:text-base-500 focus:border-accent-500 focus:outline-none focus:ring-1 focus:ring-accent-500"
            />
          </div>
          <div className="flex items-center gap-4">
            <DemoDataBadge isDemo={isDemoData} />
            <LiveDot connected={liveConnected} />
            <span className="text-[11px] text-base-500">
              {lastUpdated ? `updated ${new Date(lastUpdated).toLocaleTimeString()}` : ""}
            </span>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-6 py-5">{children}</main>
      </div>
    </div>
  );
}
