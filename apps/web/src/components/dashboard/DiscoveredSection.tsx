import { useEffect, useRef, useState } from "preact/hooks";
import { listDiscoveredUrls } from "@/api/crawler/calls";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import { createLatestGuard } from "@/utils/latestOnly";
import { failureDetail } from "@/utils/sourceResult";
import type { DiscoveredUrl } from "@/api/crawler/types";
import { EmptyState } from "@/components/EmptyState";

const SOURCE_BADGE: Record<string, string> = {
  a: "bg-blue-900/40 text-blue-400",
  form: "bg-purple-900/40 text-purple-400",
  script: "bg-yellow-900/40 text-yellow-400",
  js: "bg-amber-900/40 text-amber-400",
  img: "bg-cyan-900/40 text-cyan-400",
  iframe: "bg-red-900/40 text-red-400",
  link: "bg-teal-900/40 text-teal-400",
  source: "bg-pink-900/40 text-pink-400",
  area: "bg-green-900/40 text-green-400",
  location: "bg-orange-900/40 text-orange-400",
};

function SourceBadge({ source }: { source: string }) {
  const cls = SOURCE_BADGE[source] ?? "bg-neutral-800 text-neutral-400";
  return (
    <span class={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${cls}`}>
      {source}
    </span>
  );
}

function truncateUrl(url: string, max = 60): string {
  if (url.length <= max) return url;
  return url.slice(0, max) + "…";
}

/**
 * Discovered URLs for the Dashboard. The counter starts unknown (never 0):
 * until the server answers there is no total to show, and a failed request
 * says "Unavailable" with a Retry instead of "No URLs discovered yet".
 *
 * `showCrawlerLink` adds the one real next step when the empty list is
 * somewhere else (Dashboard, Bruteforce): the Crawler page. On the Crawler
 * page itself the link is left out - it would point at the page one is on.
 */
export function DiscoveredSection({ showCrawlerLink = false }: { showCrawlerLink?: boolean }) {
  const [phase, setPhase] = useState<"loading" | "ready" | "unavailable">("loading");
  const [urls, setUrls] = useState<DiscoveredUrl[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [detail, setDetail] = useState("");
  const [liveIds, setLiveIds] = useState<Set<number>>(new Set());
  const [reload, setReload] = useState(0);
  const seen = useRef<Set<number>>(new Set());
  const guard = useRef(createLatestGuard());

  useEffect(() => {
    const ticket = guard.current.next();
    setPhase("loading");
    listDiscoveredUrls(1, 50)
      .then((res) => {
        if (!guard.current.isCurrent(ticket)) return;
        for (const item of res.items) seen.current.add(item.id);
        setUrls(res.items);
        setTotal(res.total);
        setPhase("ready");
      })
      .catch((err) => {
        if (!guard.current.isCurrent(ticket)) return;
        setDetail(failureDetail(err));
        setPhase("unavailable");
      });
  }, [reload]);

  useEffect(() => {
    const handler = (e: Event) => {
      const d = (e as CustomEvent).detail as Partial<DiscoveredUrl> | undefined;
      if (!d || typeof d.id !== "number" || typeof d.url !== "string" || d.url.length === 0) return;
      // A URL already counted is not counted again, even after it scrolled
      // out of the 50 shown rows.
      const id = d.id;
      if (seen.current.has(id)) return;
      seen.current.add(id);
      const newItem: DiscoveredUrl = {
        id,
        url: d.url,
        base_url: d.base_url ?? "",
        method: d.method ?? "GET",
        source: d.source ?? "",
        timestamp: d.timestamp ?? new Date().toISOString(),
      };
      setUrls((prev) => [newItem, ...prev].slice(0, 50));
      setTotal((t) => (t === null ? null : t + 1));
      setLiveIds((prev) => new Set(prev).add(id));
    };
    window.addEventListener("pwnproxy-crawler-url", handler);
    return () => window.removeEventListener("pwnproxy-crawler-url", handler);
  }, []);

  const totalLabel =
    phase === "loading" ? "…" : phase === "unavailable" ? "Unavailable" : `${total} total`;

  return (
    <div>
      <div class="mb-3 flex items-center justify-between">
        <h2 class="text-sm font-semibold text-neutral-200">Discovered URLs</h2>
        <span class="text-xs text-muted-500">{totalLabel}</span>
      </div>

      {phase === "loading" && (
        <p class="text-xs text-muted-500" aria-busy="true">
          Loading discovered URLs…
        </p>
      )}

      {phase === "unavailable" && (
        <div class="rounded-md border border-neutral-800 bg-neutral-950 p-3" role="alert">
          <p class="text-sm font-semibold text-neutral-300">Discovered URLs unavailable</p>
          <p class="mt-1 text-xs text-muted-500">{detail}</p>
          <button
            type="button"
            onClick={() => setReload((r) => r + 1)}
            class="mt-2 rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-700"
          >
            Retry
          </button>
        </div>
      )}

      {phase === "ready" &&
        (urls.length === 0 ? (
          <EmptyState
            compact
            title="No URLs discovered yet."
            hint="Traffic passing through the proxy is scanned for endpoints, and the crawler adds what it finds."
            action={showCrawlerLink ? { kind: "link", label: "Open Crawler", href: "/crawler" } : null}
          />
        ) : (
          <div class="max-h-64 space-y-1 overflow-y-auto pr-1">
            {urls.map((u) => (
              <div
                key={u.id}
                class={`flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs ${
                  liveIds.has(u.id)
                    ? "border-green-900/40 bg-green-950/20"
                    : "border-neutral-800 bg-neutral-950"
                }`}
              >
                <span
                  class="w-32 shrink-0 whitespace-nowrap text-muted-500"
                  title={formatTimestamp(u.timestamp)}
                >
                  {formatDateTimeShort(u.timestamp)}
                </span>
                <span class="w-10 shrink-0 font-semibold uppercase text-neutral-400">
                  {u.method}
                </span>
                <SourceBadge source={u.source} />
                <span class="min-w-0 truncate text-neutral-300" title={u.url}>
                  {truncateUrl(u.url)}
                </span>
              </div>
            ))}
          </div>
        ))}
    </div>
  );
}
