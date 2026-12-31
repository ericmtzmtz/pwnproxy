/**
 * What each Dashboard card shows, decided here so every rule can be tested
 * without a browser.
 *
 * The rule of the whole page: a figure the server did not send is never shown
 * as a zero. A card is either loading, carries a real number from the server,
 * or reads "Unavailable" with the fixed reason line. Each card follows its own
 * source, so a failing endpoint blanks only the cards that needed it.
 */
import type { StatsSummary } from "../../api/stats/types.ts";
import type { SourceResult } from "../../utils/sourceResult.ts";

/** The severity levels the UI knows, in display order. */
export const KNOWN_SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export interface SeverityLine {
  name: string;
  count: number;
  /** Known levels keep their tone; any other stored value uses the muted one. */
  known: boolean;
}

export type CardPhase = "loading" | "ready" | "unavailable";

export interface TrafficCard {
  phase: CardPhase;
  value: number | null;
  detail: string;
}

export interface FindingsCard {
  phase: CardPhase;
  value: number | null;
  severities: SeverityLine[];
  detail: string;
}

export interface ScannersCard {
  phase: CardPhase;
  value: number | null;
  detail: string;
}

export interface ScopeCard {
  phase: CardPhase;
  value: number | null;
  detail: string;
}

export interface StatCardsView {
  traffic: TrafficCard;
  findings: FindingsCard;
  scanners: ScannersCard;
  scope: ScopeCard;
}

/** Facts the Scanners card needs from the plugin catalog. */
export interface PluginsFacts {
  enabled: number;
  total: number;
}

/** Facts the Scope card needs from the scope endpoint. */
export interface ScopeFacts {
  enabled: boolean;
  includeRules: number;
}

export interface StatCardsSources {
  /** `GET /stats/summary`; `null` while the request is in flight. */
  summary: SourceResult<StatsSummary> | null;
  /** `GET /plugins` (already checked for the catalog's own error field). */
  plugins: SourceResult<PluginsFacts> | null;
  /** `GET /sessions/scope`. */
  scope: SourceResult<ScopeFacts> | null;
}

const LOADING = "Loading…";

/**
 * The severity breakdown, in a fixed order: the five known levels first, then
 * any other stored value alphabetically. Levels with no findings are left
 * out, so what is shown always adds up to the number above it.
 */
export function severityLines(bySeverity: Record<string, number>): SeverityLine[] {
  const known: SeverityLine[] = [];
  for (const name of KNOWN_SEVERITIES) {
    const count = bySeverity[name] ?? 0;
    if (count > 0) known.push({ name, count, known: true });
  }
  const extra = Object.keys(bySeverity)
    .filter(
      (name) =>
        !(KNOWN_SEVERITIES as readonly string[]).includes(name) && (bySeverity[name] ?? 0) > 0,
    )
    .sort()
    .map((name) => ({ name, count: bySeverity[name], known: false }));
  return [...known, ...extra];
}

function trafficCard(summary: SourceResult<StatsSummary> | null): TrafficCard {
  if (summary === null) return { phase: "loading", value: null, detail: LOADING };
  if (!summary.ok) return { phase: "unavailable", value: null, detail: summary.detail };
  return { phase: "ready", value: summary.value.flow_count, detail: "flows captured" };
}

function findingsCard(summary: SourceResult<StatsSummary> | null): FindingsCard {
  if (summary === null) {
    return { phase: "loading", value: null, severities: [], detail: LOADING };
  }
  if (!summary.ok) {
    return { phase: "unavailable", value: null, severities: [], detail: summary.detail };
  }
  const summaryValue = summary.value;
  return {
    phase: "ready",
    value: summaryValue.finding_count,
    severities: severityLines(summaryValue.findings_by_severity),
    detail: summaryValue.finding_count === 0 ? "no findings yet" : "",
  };
}

function scannersCard(plugins: SourceResult<PluginsFacts> | null): ScannersCard {
  if (plugins === null) return { phase: "loading", value: null, detail: LOADING };
  if (!plugins.ok) return { phase: "unavailable", value: null, detail: plugins.detail };
  const { enabled, total } = plugins.value;
  return { phase: "ready", value: enabled, detail: `active of ${total} installed` };
}

function scopeCard(scope: SourceResult<ScopeFacts> | null): ScopeCard {
  if (scope === null) return { phase: "loading", value: null, detail: LOADING };
  if (!scope.ok) return { phase: "unavailable", value: null, detail: scope.detail };
  const { enabled, includeRules } = scope.value;
  return {
    phase: "ready",
    value: includeRules,
    detail: `include rules · scope ${enabled ? "on" : "off"}`,
  };
}

export function statCardsView(sources: StatCardsSources): StatCardsView {
  return {
    traffic: trafficCard(sources.summary),
    findings: findingsCard(sources.summary),
    scanners: scannersCard(sources.plugins),
    scope: scopeCard(sources.scope),
  };
}
