// Two refresh mechanisms by design (per the Phase 7 brief's "Live
// monitoring" + "Auto refresh" as separate requirements): usePolling below
// is the baseline every section relies on, matching the backend's own
// REFRESH_INTERVAL_SECONDS=5s (see soc-dashboard-api/app/config.py).
// useLiveSocket is additive — when a new_alert frame arrives it just
// nudges the alerts/overview refetch to happen immediately instead of
// waiting for the next tick, so the UI doesn't feel laggy on a fresh
// detection while still degrading gracefully to polling-only if the
// socket can't connect (e.g. behind a proxy that blocks websockets).

import { useCallback, useState } from "react";
import { Layout, SECTIONS, type SectionId } from "./components/Layout";
import { StatCards } from "./components/StatCards";
import { AlertsTimeseriesChart, CategoryBarChart, SeverityDoughnut } from "./components/Charts";
import { AlertsTable } from "./components/AlertsTable";
import { AlertDetail } from "./components/AlertDetail";
import { IncidentTimeline } from "./components/IncidentTimeline";
import { MitreHeatmap } from "./components/MitreHeatmap";
import { NetworkGraph } from "./components/NetworkGraph";
import { TopAttackers } from "./components/TopAttackers";
import { SystemHealth } from "./components/SystemHealth";
import { ModelMonitoring } from "./components/ModelMonitoring";
import { UEBA } from "./components/UEBA";
import { SOAR } from "./components/SOAR";
import { usePolling, useLiveSocket, useDebouncedValue } from "./hooks";
import { api } from "./api";
import type { Alert, AlertFilters, LiveMessage } from "./types";

const POLL_MS = 5000;
const PAGE_SIZE = 25;

export default function App() {
  const [activeSection, setActiveSection] = useState<SectionId>("overview");
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput, 300);
  const [filters, setFilters] = useState<AlertFilters>({});
  const [page, setPage] = useState(0);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [liveBumps, setLiveBumps] = useState(0);

  const effectiveFilters: AlertFilters = { ...filters, search: search || undefined };

  const overview = usePolling(() => api.overview(), POLL_MS, [liveBumps]);
  const alerts = usePolling(
    () => api.listAlerts(effectiveFilters, PAGE_SIZE, page * PAGE_SIZE),
    POLL_MS,
    [effectiveFilters.severity, effectiveFilters.category, effectiveFilters.host, effectiveFilters.search, page, liveBumps],
  );
  const timeseries = usePolling(() => api.timeseries(), POLL_MS, [liveBumps]);
  const severityCounts = usePolling(() => api.severityCounts(), POLL_MS, [liveBumps]);
  const categoryCounts = usePolling(() => api.categoryCounts(), POLL_MS, [liveBumps]);
  const mitreHeatmap = usePolling(() => api.mitreHeatmap(), POLL_MS, [liveBumps]);
  const topAttackers = usePolling(() => api.topAttackers(), POLL_MS, [liveBumps]);
  const networkGraph = usePolling(() => api.networkGraph(), POLL_MS, [liveBumps]);
  const incidentTimeline = usePolling(() => api.incidentTimeline(), POLL_MS, [liveBumps]);
  const systemHealth = usePolling(() => api.systemHealth(), POLL_MS, [liveBumps]);

  const handleLiveMessage = useCallback((message: LiveMessage) => {
    if (message.type === "new_alert") {
      setLiveBumps((n) => n + 1);
    }
  }, []);
  const { connected: liveConnected } = useLiveSocket(handleLiveMessage);

  const handleFiltersChange = (next: AlertFilters) => {
    setFilters(next);
    setPage(0);
  };

  const isDemoData = overview.data?.is_demo_data ?? false;

  return (
    <Layout
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      isDemoData={isDemoData}
      liveConnected={liveConnected}
      lastUpdated={overview.data?.last_updated ?? null}
      searchValue={searchInput}
      onSearchChange={(v) => {
        setSearchInput(v);
        setPage(0);
      }}
    >
      <div className="mb-5 text-sm text-base-400">
        {SECTIONS.find((s) => s.id === activeSection)?.label}
      </div>

      {activeSection === "overview" && (
        <div className="space-y-5">
          <StatCards stats={overview.data} loading={overview.loading} />
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="panel lg:col-span-2">
              <div className="panel-title">Alert Volume (48h)</div>
              <div className="h-56 px-4 pb-4">
                {timeseries.data && <AlertsTimeseriesChart data={timeseries.data} />}
              </div>
            </div>
            <div className="panel">
              <div className="panel-title">Severity Distribution</div>
              <div className="h-56 px-4 pb-4">
                {severityCounts.data && <SeverityDoughnut data={severityCounts.data} />}
              </div>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="panel">
              <div className="panel-title">Top Categories</div>
              <div className="h-64 px-4 pb-4">
                {categoryCounts.data && <CategoryBarChart data={categoryCounts.data} />}
              </div>
            </div>
            <SystemHealth health={systemHealth.data} loading={systemHealth.loading} />
          </div>
        </div>
      )}

      {activeSection === "alerts" && (
        <AlertsTable
          alerts={alerts.data?.items ?? []}
          total={alerts.data?.total ?? 0}
          filters={filters}
          onFiltersChange={handleFiltersChange}
          loading={alerts.loading}
          page={page}
          pageSize={PAGE_SIZE}
          onPageChange={setPage}
          onSelectAlert={setSelectedAlert}
        />
      )}

      {activeSection === "timeline" && (
        <IncidentTimeline clusters={incidentTimeline.data ?? []} loading={incidentTimeline.loading} />
      )}

      {activeSection === "mitre" && <MitreHeatmap cells={mitreHeatmap.data ?? []} loading={mitreHeatmap.loading} />}

      {activeSection === "network" && (
        <NetworkGraph graph={networkGraph.data ?? { nodes: [], edges: [] }} loading={networkGraph.loading} />
      )}

      {activeSection === "attackers" && (
        <TopAttackers attackers={topAttackers.data ?? []} loading={topAttackers.loading} />
      )}

      {activeSection === "models" && <ModelMonitoring />}

      {activeSection === "ueba" && <UEBA />}

      {activeSection === "soar" && <SOAR />}

      {activeSection === "health" && <SystemHealth health={systemHealth.data} loading={systemHealth.loading} />}

      <AlertDetail alert={selectedAlert} onClose={() => setSelectedAlert(null)} />
    </Layout>
  );
}
