import { useEffect, useRef, useState } from "preact/hooks";
import { SeverityFilter } from "./SeverityFilter";
import { FindingsTable } from "./FindingsTable";
import { listFindings } from "@/api/findings/calls";
import { createLatestGuard } from "@/utils/latestOnly";
import { failureDetail } from "@/utils/sourceResult";
import { pageRange, pageRangeLabel } from "@/utils/pagination";
import type { Finding } from "@/api/findings/types";

function readParams() {
  if (typeof window === "undefined") return { severity: null, verdict: null, page: 1 };
  const p = new URLSearchParams(location.search);
  return {
    severity: p.get("severity") ?? null,
    verdict: p.get("verdict") ?? null,
    page: parseInt(p.get("page") ?? "1", 10) || 1,
  };
}

function writeParams(severity: string | null, verdict: string | null, page: number) {
  if (typeof window === "undefined") return;
  const p = new URLSearchParams();
  if (severity) p.set("severity", severity);
  if (verdict) p.set("verdict", verdict);
  if (page > 1) p.set("page", String(page));
  const qs = p.toString();
  const url = qs ? `${location.pathname}?${qs}` : location.pathname;
  // Keep the ClientRouter's history state (index, sequence, scroll): replacing
  // it with null would make the router ignore the entry on back/forward.
  history.replaceState(history.state, "", url);
}

const VERDICT_OPTIONS = [
  { value: "", label: "All verdicts" },
  { value: "true_positive", label: "True positives" },
  { value: "false_positive", label: "False positives" },
  { value: "uncertain", label: "Uncertain" },
];

const PER_PAGE = 15;

/**
 * Findings table for the Dashboard. The filters and the page are applied by
 * the server (`GET /findings?severity=…&verdict=…&page=…`), so the rows, the
 * total and the page numbers all describe the same query — the table used to
 * filter a 500-row snapshot in the browser and page over a total it was not
 * applying to the rows.
 */
export function FindingsSection() {
  const init = useRef(readParams());
  const [severity, setSeverity] = useState<string | null>(init.current.severity);
  const [verdict, setVerdict] = useState<string | null>(init.current.verdict);
  const [page, setPage] = useState(init.current.page);
  const [items, setItems] = useState<Finding[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [phase, setPhase] = useState<"loading" | "ready" | "unavailable">("loading");
  const [detail, setDetail] = useState("");
  const [reload, setReload] = useState(0);
  const guard = useRef(createLatestGuard());

  useEffect(() => {
    setPage(1);
  }, [severity, verdict]);

  useEffect(() => {
    writeParams(severity, verdict, page);
    const ticket = guard.current.next();
    setPhase("loading");
    setTotal(null);
    listFindings(page, PER_PAGE, severity ?? undefined, verdict ?? undefined)
      .then((res) => {
        if (!guard.current.isCurrent(ticket)) return;
        const lastPage = Math.max(1, Math.ceil(res.total / PER_PAGE));
        if (page > lastPage) {
          // The URL asked for a page past the end: go to the last real page.
          setPage(lastPage);
          return;
        }
        setItems(res.items);
        setTotal(res.total);
        setPhase("ready");
      })
      .catch((err) => {
        if (!guard.current.isCurrent(ticket)) return;
        setItems([]);
        setDetail(failureDetail(err));
        setPhase("unavailable");
      });
  }, [page, severity, verdict, reload]);

  const handleDeleted = (id: number) => {
    setItems((prev) => prev.filter((f) => f.id !== id));
    setTotal((t) => (t === null ? null : Math.max(0, t - 1)));
  };

  const range = total === null ? null : pageRange(page, PER_PAGE, total);
  const totalLabel =
    phase === "loading" ? "…" : phase === "unavailable" ? "Unavailable" : `${total} total`;
  const clearFilters = () => {
    setSeverity(null);
    setVerdict(null);
  };
  const filtersActive = severity !== null || verdict !== null;
  const emptyMessage = filtersActive
    ? "No findings match these filters"
    : "No findings yet — scanned traffic will show up here";

  return (
    <div>
      <div class="mb-3 flex items-center justify-between">
        <h2 class="text-sm font-semibold text-neutral-200">Findings</h2>
        <span class="text-xs text-muted-500">{totalLabel}</span>
      </div>
      <div class="mb-3 flex items-center gap-3">
        <SeverityFilter selected={severity} onChange={(s) => setSeverity(s)} />
        <select
          value={verdict ?? ""}
          onChange={(e) => setVerdict((e.target as HTMLSelectElement).value || null)}
          aria-label="Filter by triage verdict"
          class="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-xs text-neutral-300 focus:border-primary-500 focus:outline-none"
        >
          {VERDICT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>

      {phase === "loading" && (
        <div
          class="flex items-center justify-center rounded-lg border border-dashed border-neutral-800 py-12"
          aria-busy="true"
        >
          <p class="text-sm text-muted-500">Loading findings…</p>
        </div>
      )}

      {phase === "unavailable" && (
        <div class="rounded-md border border-neutral-800 bg-neutral-950 p-3" role="alert">
          <p class="text-sm font-semibold text-neutral-300">Findings unavailable</p>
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

      {phase === "ready" && (
        <FindingsTable
          findings={items}
          onDeleted={handleDeleted}
          emptyMessage={emptyMessage}
          emptyHint=
            {filtersActive
              ? "Clear the severity or verdict filter to see every finding again."
              : "Findings come from scans: run one from Scanners, or pick a flow in Proxy and send it there."}
          emptyAction={
            filtersActive ? (
              <button
                type="button"
                onClick={clearFilters}
                class="cursor-pointer rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
              >
                Clear filters
              </button>
            ) : (
              <a
                href="/scanners"
                class="inline-flex items-center rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
              >
                Open Scanners
              </a>
            )
          }
        />
      )}

      {phase === "ready" && range !== null && range.total > 0 && (
        <div class="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-500">
          <span>{pageRangeLabel(range)}</span>
          {range.totalPages > 1 && (
            <div class="flex items-center gap-2">
              <button
                type="button"
                aria-label="Previous page"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={range.page <= 1}
                class="rounded px-2 py-1 hover:bg-neutral-800 disabled:opacity-40 disabled:hover:bg-transparent"
              >
                ◀ Prev
              </button>
              <span>
                Page {range.page} of {range.totalPages}
              </span>
              <button
                type="button"
                aria-label="Next page"
                onClick={() => setPage((p) => Math.min(range.totalPages, p + 1))}
                disabled={range.page >= range.totalPages}
                class="rounded px-2 py-1 hover:bg-neutral-800 disabled:opacity-40 disabled:hover:bg-transparent"
              >
                Next ▶
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
