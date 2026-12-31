import type { SeverityLine, StatCardsView } from "./statCardsState";

interface StatCardsProps {
  view: StatCardsView;
  onRetry: (source: "summary" | "plugins" | "scope") => void;
}

const CARD = "rounded-lg border border-neutral-800 bg-neutral-900 p-4";
const TITLE = "text-xs font-semibold uppercase tracking-wider text-neutral-400";
const RETRY_BUTTON =
  "mt-2 rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-700";

const SEVERITY_TONE: Record<string, string> = {
  critical: "text-red-400",
  high: "text-orange-400",
  medium: "text-yellow-400",
  low: "text-blue-400",
  info: "text-muted-500",
};

function Unavailable({ detail, onRetry }: { detail: string; onRetry: () => void }) {
  return (
    <div>
      <p class="mt-1 text-sm font-semibold text-neutral-300">Unavailable</p>
      <p class="mt-1 text-xs text-muted-500">{detail}</p>
      <button type="button" onClick={onRetry} class={RETRY_BUTTON}>
        Retry
      </button>
    </div>
  );
}

function SeverityChips({ severities }: { severities: SeverityLine[] }) {
  if (severities.length === 0) return null;
  return (
    <div class="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
      {severities.map((line) => (
        <span
          key={line.name}
          class={line.known ? (SEVERITY_TONE[line.name] ?? "text-muted-500") : "text-muted-500"}
        >
          {line.count} {line.name}
        </span>
      ))}
    </div>
  );
}

export function StatCards({ view, onRetry }: StatCardsProps) {
  const { traffic, findings, scanners, scope } = view;
  return (
    <div class="grid grid-cols-2 gap-4 md:grid-cols-4">
      <div class={CARD} aria-busy={traffic.phase === "loading" ? "true" : "false"}>
        <p class={TITLE}>Proxy Traffic</p>
        {traffic.phase === "loading" && <p class="mt-1 text-sm text-muted-500">Loading…</p>}
        {traffic.phase === "unavailable" && (
          <Unavailable detail={traffic.detail} onRetry={() => onRetry("summary")} />
        )}
        {traffic.phase === "ready" && (
          <>
            <p class="mt-1 text-2xl font-bold text-neutral-50">{traffic.value}</p>
            <p class="mt-1 text-xs text-muted-500">{traffic.detail}</p>
          </>
        )}
      </div>

      <div class={CARD} aria-busy={findings.phase === "loading" ? "true" : "false"}>
        <p class={TITLE}>Findings</p>
        {findings.phase === "loading" && <p class="mt-1 text-sm text-muted-500">Loading…</p>}
        {findings.phase === "unavailable" && (
          <Unavailable detail={findings.detail} onRetry={() => onRetry("summary")} />
        )}
        {findings.phase === "ready" && (
          <>
            <p class="mt-1 text-2xl font-bold text-neutral-50">{findings.value}</p>
            <SeverityChips severities={findings.severities} />
            {findings.detail.length > 0 && (
              <p class="mt-1 text-xs text-muted-500">{findings.detail}</p>
            )}
          </>
        )}
      </div>

      <div class={CARD} aria-busy={scanners.phase === "loading" ? "true" : "false"}>
        <p class={TITLE}>Scanners</p>
        {scanners.phase === "loading" && <p class="mt-1 text-sm text-muted-500">Loading…</p>}
        {scanners.phase === "unavailable" && (
          <Unavailable detail={scanners.detail} onRetry={() => onRetry("plugins")} />
        )}
        {scanners.phase === "ready" && (
          <>
            <p class="mt-1 text-2xl font-bold text-neutral-50">{scanners.value}</p>
            <p class="mt-1 text-xs text-muted-500">{scanners.detail}</p>
          </>
        )}
      </div>

      <div class={CARD} aria-busy={scope.phase === "loading" ? "true" : "false"}>
        <p class={TITLE}>Scope</p>
        {scope.phase === "loading" && <p class="mt-1 text-sm text-muted-500">Loading…</p>}
        {scope.phase === "unavailable" && (
          <Unavailable detail={scope.detail} onRetry={() => onRetry("scope")} />
        )}
        {scope.phase === "ready" && (
          <>
            <p class="mt-1 text-2xl font-bold text-neutral-50">{scope.value}</p>
            <p class="mt-1 text-xs text-muted-500">{scope.detail}</p>
          </>
        )}
      </div>
    </div>
  );
}
