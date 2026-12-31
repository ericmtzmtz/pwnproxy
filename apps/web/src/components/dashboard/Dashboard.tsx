import { useEffect, useRef, useState } from "preact/hooks";
import { StatCards } from "./StatCards";
import { statCardsView } from "./statCardsState";
import type { PluginsFacts, ScopeFacts } from "./statCardsState";
import { FindingsSection } from "./FindingsSection";
import { DiscoveredSection } from "./DiscoveredSection";
import { WorkersStrip } from "@/components/workers/WorkersStrip";
import { listFlows } from "@/api/traffic/calls";
import { listPlugins } from "@/api/plugins/calls";
import { getScope } from "@/api/scope/calls";
import { getStatsSummary } from "@/api/stats/calls";
import { failureDetail } from "@/utils/sourceResult";
import type { SourceResult } from "@/utils/sourceResult";
import { createLatestGuard } from "@/utils/latestOnly";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import type { FlowSummary } from "@/api/traffic/types";
import type { StatsSummary } from "@/api/stats/types";

/** How many of the newest flows Recent Activity lists. */
const RECENT_LIMIT = 5;

export function Dashboard() {
  // Each source settles on its own: one failing endpoint blanks only the
  // cards that read from it. `null` means the request is still in flight;
  // a failure carries its fixed reason, never a zero.
  const [summary, setSummary] = useState<SourceResult<StatsSummary> | null>(null);
  const [plugins, setPlugins] = useState<SourceResult<PluginsFacts> | null>(null);
  const [scope, setScope] = useState<SourceResult<ScopeFacts> | null>(null);
  const [recent, setRecent] = useState<SourceResult<FlowSummary[]> | null>(null);

  const summaryGuard = useRef(createLatestGuard());
  const pluginsGuard = useRef(createLatestGuard());
  const scopeGuard = useRef(createLatestGuard());
  const recentGuard = useRef(createLatestGuard());
  const startedRef = useRef(false);

  function loadSummary() {
    const ticket = summaryGuard.current.next();
    setSummary(null);
    getStatsSummary()
      .then((value) => {
        if (summaryGuard.current.isCurrent(ticket)) setSummary({ ok: true, value });
      })
      .catch((err) => {
        if (summaryGuard.current.isCurrent(ticket)) {
          setSummary({ ok: false, detail: failureDetail(err) });
        }
      });
  }

  function loadPlugins() {
    const ticket = pluginsGuard.current.next();
    setPlugins(null);
    listPlugins()
      .then((data) => {
        if (!pluginsGuard.current.isCurrent(ticket)) return;
        if (data.error !== null) {
          setPlugins({ ok: false, detail: "Plugin catalog could not be built" });
          return;
        }
        setPlugins({
          ok: true,
          value: {
            enabled: data.plugins.filter((p) => p.enabled).length,
            total: data.plugins.length,
          },
        });
      })
      .catch((err) => {
        if (pluginsGuard.current.isCurrent(ticket)) {
          setPlugins({ ok: false, detail: failureDetail(err) });
        }
      });
  }

  function loadScope() {
    const ticket = scopeGuard.current.next();
    setScope(null);
    getScope()
      .then((data) => {
        if (scopeGuard.current.isCurrent(ticket)) {
          setScope({
            ok: true,
            value: { enabled: data.enabled, includeRules: data.in_scope.length },
          });
        }
      })
      .catch((err) => {
        if (scopeGuard.current.isCurrent(ticket)) {
          setScope({ ok: false, detail: failureDetail(err) });
        }
      });
  }

  function loadRecent() {
    const ticket = recentGuard.current.next();
    setRecent(null);
    listFlows(RECENT_LIMIT, 0)
      .then((flows) => {
        if (recentGuard.current.isCurrent(ticket)) {
          setRecent({ ok: true, value: flows.slice(0, RECENT_LIMIT) });
        }
      })
      .catch((err) => {
        if (recentGuard.current.isCurrent(ticket)) {
          setRecent({ ok: false, detail: failureDetail(err) });
        }
      });
  }

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    loadSummary();
    loadPlugins();
    loadScope();
    loadRecent();
  }, []);

  const view = statCardsView({ summary, plugins, scope });

  return (
    <div>
      <div class="mb-6">
        <h1 class="text-xl font-bold text-neutral-50">Dashboard</h1>
        <p class="mt-0.5 text-sm text-neutral-400">Security metrics overview</p>
      </div>

      <div class="mb-4">
        <WorkersStrip />
      </div>

      <StatCards
        view={view}
        onRetry={(source) => {
          if (source === "summary") loadSummary();
          else if (source === "plugins") loadPlugins();
          else loadScope();
        }}
      />

      <div class="mt-8">
        <FindingsSection />
      </div>

      <div class="mt-8">
        <DiscoveredSection showCrawlerLink />
      </div>

      <div class="mt-6">
        <h2 class="mb-3 text-sm font-semibold text-neutral-200">Recent Activity</h2>
        {recent === null && (
          <p class="text-xs text-muted-500" aria-busy="true">
            Loading recent traffic…
          </p>
        )}
        {recent !== null && !recent.ok && (
          <div class="rounded-md border border-neutral-800 bg-neutral-950 p-3">
            <p class="text-sm font-semibold text-neutral-300">Unavailable</p>
            <p class="mt-1 text-xs text-muted-500">{recent.detail}</p>
            <button
              type="button"
              onClick={loadRecent}
              class="mt-2 rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-700"
            >
              Retry
            </button>
          </div>
        )}
        {recent !== null && recent.ok && recent.value.length === 0 && (
          <p class="text-xs text-muted-500">
            No traffic captured yet.{" "}
            <a href="/proxy" class="text-primary-400 hover:underline">
              Open Proxy
            </a>{" "}
            to capture flows.
          </p>
        )}
        {recent !== null && recent.ok && recent.value.length > 0 && (
          <div class="space-y-1">
            {recent.value.map((f) => (
              <div
                key={f.id}
                class="flex items-center gap-3 rounded-md border border-neutral-800 bg-neutral-950 px-3 py-2 text-xs"
              >
                <span
                  class="w-32 shrink-0 whitespace-nowrap text-muted-500"
                  title={formatTimestamp(f.timestamp)}
                >
                  {formatDateTimeShort(f.timestamp)}
                </span>
                <span
                  class={`w-12 shrink-0 font-semibold ${
                    f.status_code && f.status_code >= 400
                      ? "text-danger-500"
                      : f.status_code && f.status_code >= 200
                        ? "text-success-500"
                        : "text-neutral-400"
                  }`}
                >
                  {f.status_code ?? "—"}
                </span>
                <span class="w-12 shrink-0 font-semibold uppercase text-neutral-400">{f.method}</span>
                <span class="min-w-0 truncate text-neutral-300">{f.url}</span>
                {f.tls && <span class="shrink-0 text-xs text-green-500">HTTPS</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
