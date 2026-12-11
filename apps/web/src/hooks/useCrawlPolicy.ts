/**
 * The target-policy verdict for crawl/bruteforce starts (`GET /workers`).
 *
 * The client never recomputes the rule: when `allowed` is false the pages
 * disable «Start» and show `reason` — a sentence owned by the server
 * (`build_target_blocked_message`), displayed verbatim. Fetched on mount,
 * like every other status in this MPA (pages remount on navigation); the
 * server-side gate still applies per-request, so a stale `true` here can
 * only produce the structured 409/422 refusal, never real traffic.
 */
import { useEffect, useState } from "preact/hooks";
import { getWorkers } from "@/api/workers/calls";

export interface CrawlPolicy {
  /** Whether self-generated-traffic jobs may start at all. */
  allowed: boolean;
  /** Server-owned reason sentence; null when allowed. */
  reason: string | null;
}

export function useCrawlPolicy(): CrawlPolicy {
  const [policy, setPolicy] = useState<CrawlPolicy>({ allowed: true, reason: null });

  useEffect(() => {
    let alive = true;
    getWorkers()
      .then((w) => {
        if (!alive) return;
        setPolicy({ allowed: w.crawl_allowed, reason: w.crawl_blocked_reason });
      })
      .catch(() => {
        // Unreachable status endpoint: leave the button enabled — the API
        // gate remains the authority and will refuse with 409/422 anyway.
      });
    return () => {
      alive = false;
    };
  }, []);

  return policy;
}
