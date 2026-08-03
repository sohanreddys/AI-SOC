// Explainable AI panel for one alert: why it fired, which features drove
// a classical model's own read on the same event, how it compares to this
// host's history, the MITRE narrative, the risk-score breakdown, and
// remediation — everything services/explainable-ai's AlertExplanation
// carries, reached via soc-dashboard-api's /api/explain/{id} proxy.
//
// Design decision — fetched on demand, not eagerly on every alert click:
// generating an explanation is real SHAP computation plus an optional
// live Claude call (see docs/EXPLAINABLE_AI_ARCHITECTURE.md §2), not a
// free read off a cache — so this only fires when an analyst explicitly
// asks "why," the same on-demand posture that service's own API embodies.

import { useState } from "react";
import { api } from "../api";
import { MitreChip } from "./Badges";
import { riskColor } from "../format";
import type { AlertExplanation, FeatureContribution } from "../types";

function FeatureBar({ feature, maxAbs }: { feature: FeatureContribution; maxAbs: number }) {
  const widthPct = maxAbs > 0 ? (Math.abs(feature.contribution) / maxAbs) * 100 : 0;
  const isPositive = feature.direction === "increased_risk";
  return (
    <div className="flex items-center gap-2 text-xs">
      <div className="w-40 shrink-0 truncate font-mono text-base-400" title={feature.feature_name}>
        {feature.feature_name}
      </div>
      <div className="flex h-4 flex-1 items-center">
        <div className="h-2.5 w-full overflow-hidden rounded-sm bg-base-800">
          <div
            className={`h-full ${isPositive ? "bg-severity-high" : "bg-severity-low"}`}
            style={{ width: `${widthPct}%` }}
          />
        </div>
      </div>
      <div className={`w-16 shrink-0 text-right font-mono tabular-nums ${isPositive ? "text-severity-high" : "text-severity-low"}`}>
        {isPositive ? "+" : ""}
        {feature.contribution.toFixed(3)}
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 text-xs font-mono uppercase tracking-wider text-base-400">{title}</div>
      {children}
    </div>
  );
}

function ExplanationBody({ explanation }: { explanation: AlertExplanation }) {
  const maxAbs = Math.max(1e-9, ...explanation.feature_contributions.map((f) => Math.abs(f.contribution)));

  return (
    <div className="space-y-4 border-t border-base-700/60 pt-4">
      {explanation.warnings.length > 0 && (
        <div className="space-y-1 rounded-md border border-severity-medium/30 bg-severity-medium/5 px-3 py-2 text-xs text-severity-medium">
          {explanation.warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}

      <Section title="Why It Was Triggered">
        <p className="text-sm text-base-200">{explanation.trigger_reason}</p>
      </Section>

      {explanation.feature_contributions.length > 0 && (
        <Section
          title={`Feature Contributions${explanation.model_name ? ` — ${explanation.model_name}` : ""}${
            explanation.model_confidence != null ? ` (${(explanation.model_confidence * 100).toFixed(0)}% confidence)` : ""
          }`}
        >
          <div className="space-y-1.5">
            {explanation.feature_contributions.slice(0, 8).map((f) => (
              <FeatureBar key={f.feature_name} feature={f} maxAbs={maxAbs} />
            ))}
          </div>
        </Section>
      )}

      {explanation.decision_path.length > 0 && (
        <Section title="Decision Path">
          <ol className="space-y-1 text-xs text-base-300">
            {explanation.decision_path.map((step, i) => (
              <li key={i} className="font-mono">
                <span className="text-base-500">{i + 1}.</span> {step.feature_name} {step.direction}{" "}
                {step.threshold.toFixed(2)}{" "}
                <span className="text-base-500">(actual: {step.actual_value.toFixed(2)}, {step.node_samples} samples)</span>
              </li>
            ))}
          </ol>
        </Section>
      )}

      {(explanation.historical_comparisons.length > 0 || explanation.behavioral_deviation_summary) && (
        <Section title="Historical Comparison & Behavioral Deviation">
          <p className="mb-1.5 text-sm text-base-300">{explanation.behavioral_deviation_summary}</p>
          {explanation.historical_comparisons.length > 0 && (
            <div className="space-y-1 text-xs">
              {explanation.historical_comparisons.map((h) => (
                <div key={h.feature_name} className="rounded border border-base-700/60 bg-base-850 px-2.5 py-1.5">
                  <div className="font-mono text-base-400">{h.feature_name}</div>
                  <div className="mt-0.5 text-base-300">
                    {h.current_value.toFixed(2)} vs baseline {h.baseline_mean.toFixed(2)} · {h.deviation_label}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Section>
      )}

      {explanation.mitre_explanations.length > 0 && (
        <Section title="MITRE ATT&CK">
          <div className="space-y-2">
            {explanation.mitre_explanations.map((m) => (
              <div key={m.technique_id} className="rounded border border-base-700/60 bg-base-850 px-2.5 py-2">
                <div className="mb-1 flex items-center gap-2">
                  <MitreChip techniqueId={m.technique_id} techniqueName={m.technique_name} />
                  <span className="text-xs text-base-500">{m.tactic}</span>
                </div>
                <p className="text-xs text-base-300">{m.narrative}</p>
              </div>
            ))}
          </div>
        </Section>
      )}

      <Section title="Risk Reasoning">
        <div className="mb-1.5 flex items-baseline gap-2">
          <span className={`font-mono text-lg font-semibold tabular-nums ${riskColor(explanation.risk_reasoning.total_risk_score)}`}>
            {explanation.risk_reasoning.total_risk_score}
          </span>
          <span className="text-xs text-base-500">total risk score</span>
        </div>
        <div className="space-y-1">
          {explanation.risk_reasoning.factors.map((f) => (
            <div key={f.name} className="flex items-start justify-between gap-3 text-xs">
              <div>
                <div className="text-base-300">{f.name}</div>
                <div className="text-base-500">{f.description}</div>
              </div>
              <div className="shrink-0 font-mono tabular-nums text-base-200">+{f.contribution_points}</div>
            </div>
          ))}
        </div>
      </Section>

      {explanation.remediation.length > 0 && (
        <Section title="Recommended Remediation">
          <ol className="space-y-1.5">
            {explanation.remediation.map((r) => (
              <li key={r.priority} className="text-xs">
                <span className="font-mono text-base-500">{r.priority}.</span>{" "}
                <span className="font-medium text-base-200">{r.action}</span>
                <div className="ml-4 text-base-400">{r.rationale}</div>
              </li>
            ))}
          </ol>
        </Section>
      )}

      <Section title="Analyst Summary">
        <p className="text-sm leading-relaxed text-base-300">{explanation.analyst_summary}</p>
      </Section>

      <Section title="Executive Summary">
        <p className="text-sm leading-relaxed text-base-300">{explanation.executive_summary}</p>
      </Section>

      <div className="flex items-center gap-1.5 text-[11px] text-base-500">
        <span className={`h-1.5 w-1.5 rounded-full ${explanation.llm_generated ? "bg-accent-400" : "bg-base-600"}`} />
        {explanation.llm_generated ? "Summaries generated by Claude" : "Summaries generated from a template (no LLM call)"}
      </div>
    </div>
  );
}

export function AlertExplanationPanel({ detectionId }: { detectionId: string }) {
  const [state, setState] = useState<
    { status: "idle" } | { status: "loading" } | { status: "error"; message: string } | { status: "loaded"; data: AlertExplanation }
  >({ status: "idle" });

  const load = () => {
    setState({ status: "loading" });
    api
      .explainAlert(detectionId)
      .then((data) => setState({ status: "loaded", data }))
      .catch((err: unknown) => setState({ status: "error", message: err instanceof Error ? err.message : String(err) }));
  };

  if (state.status === "idle") {
    return (
      <button
        onClick={load}
        className="w-full rounded-md border border-accent-500/30 bg-accent-500/5 px-3 py-2.5 text-left text-sm font-medium text-accent-300 hover:bg-accent-500/10"
      >
        Explain this alert →
      </button>
    );
  }

  if (state.status === "loading") {
    return (
      <div className="rounded-md border border-base-700/60 bg-base-850 px-3 py-4 text-center text-sm text-base-400">
        Computing SHAP attribution, historical comparison, and summaries…
      </div>
    );
  }

  if (state.status === "error") {
    return (
      <div className="space-y-2 rounded-md border border-severity-critical/30 bg-severity-critical/5 px-3 py-3 text-sm">
        <div className="text-severity-critical">Failed to generate explanation: {state.message}</div>
        <button onClick={load} className="text-xs font-medium text-accent-300 hover:underline">
          Retry
        </button>
      </div>
    );
  }

  return <ExplanationBody explanation={state.data} />;
}
